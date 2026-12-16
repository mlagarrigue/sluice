package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// copySignature opens a binary COPY stream: the eleven bytes PostgreSQL uses
// to recognise the format and to reject a file that went through a
// line-ending conversion — the \r\n and the high bit are there to be
// corrupted by exactly that.
var copySignature = []byte("PGCOPY\n\xff\r\n\x00")

// ErrCopyRefused reports a server that answered a COPY with something other
// than CopyInResponse — almost always an error naming a missing table or a
// column mismatch, which is then wrapped here.
var ErrCopyRefused = errors.New("postgres: the server did not enter copy mode")

// CopyConfig states how a copy is cut into transactions.
//
// There is no default for [CopyConfig.RowsPerTx], and that is the point of the
// type. The obvious first implementation of a bulk load — one transaction
// around the whole thing — is not a slow option, it is a defect that only
// shows at scale, and it is the one everybody writes first.
type CopyConfig struct {
	// RowsPerTx is how many rows one transaction carries at least before it
	// is committed. It is required and positive.
	//
	// It is a floor, not a cap: the copier commits at the end of the
	// [Copier.WriteTuples] call that reaches it, and it does not split a
	// batch, so a transaction holds up to RowsPerTx plus one batch less a
	// row. Keep batches small next to RowsPerTx when the bound must be tight.
	//
	// Three things go wrong with "all of them", and only the first is
	// obvious. **Nothing is durable until the end**: eight hours of work and
	// one network blip lose all of it. **A long transaction pins the vacuum
	// horizon for the whole database**, not just for this table — dead rows
	// from unrelated workloads cannot be reclaimed while it runs, so a bulk
	// load degrades everything else on the server in a way no amount of
	// in-pipeline correctness addresses. And **restart is all or nothing**.
	//
	// Against that, a small value costs a transaction's overhead per chunk
	// and gives up atomicity across the load: after a failure the table holds
	// a prefix, and the caller needs its own way to resume. That is the trade
	// this parameter exists to make the caller take knowingly. 100 000 rows
	// is a reasonable starting point on a wide table.
	//
	// An early failure costs little whatever its value. The server's answer
	// is read while the rows go out, so a row it refuses — a duplicate key —
	// is reported by the next [Copier.WriteTuples], after at most what the
	// socket buffers held when the error was sent.
	RowsPerTx int

	// ChunkBytes is how many bytes accumulate in one CopyData before it is
	// sent. Message boundaries need not fall on row boundaries — the server
	// concatenates them — so this is purely a buffering choice. Zero means
	// 64 KiB; a negative value is refused. It bounds what is written; what is
	// read from the server is bounded by [Config.MaxMessageBytes], a separate number.
	ChunkBytes int
}

// defaultChunkBytes is the CopyData size when [CopyConfig.ChunkBytes] is zero.
const defaultChunkBytes = 64 << 10

// AppendTupleHeader begins one row of a binary COPY stream by writing its
// field count.
//
//	buf = AppendTupleHeader(buf, 2)
//	scratch = pgtype.AppendInt8(scratch[:0], id)
//	buf = AppendField(buf, scratch)
//	buf = AppendFieldNull(buf)
//
// The row is built into a caller-owned buffer rather than through a stateful
// writer, so a batch of rows is one buffer filled in one pass with no
// allocation per row — and there is no order to remember beyond the one the
// bytes themselves impose.
func AppendTupleHeader(dst []byte, fields int) []byte {
	return binary.BigEndian.AppendUint16(dst, uint16(fields)) //nolint:gosec // G115: a table's column count
}

// AppendField appends one field: its length, then its bytes.
//
// A field longer than the four-byte length can say — past 2 GiB, beyond what
// PostgreSQL holds in one value anyway — is written with the length -2,
// which the server refuses ("invalid field size") and which ends the COPY.
// Its true length, wrapped, would have had the server read the field's tail
// as the rows after it: a batch is cut into as many CopyData messages as it
// needs, so the bound of one message no longer stops such a field.
func AppendField(dst, v []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, fieldLength(len(v)))
	return append(dst, v...)
}

// maxFieldBytes is the longest field whose length the four-byte header
// holds; a variable so that a test can lower it.
var maxFieldBytes = 1<<31 - 1

// refusedFieldLength is the length a field past maxFieldBytes is written
// with: negative, and not the -1 of NULL, so the server refuses the COPY.
const refusedFieldLength = ^uint32(1)

// fieldLength is the four-byte length of an n-byte field.
func fieldLength(n int) uint32 {
	if n > maxFieldBytes {
		return refusedFieldLength
	}
	return uint32(n) //nolint:gosec // G115: at most maxFieldBytes, checked above
}

// AppendFieldNull appends a NULL field, which is a length of -1 and no bytes.
func AppendFieldNull(dst []byte) []byte {
	return binary.BigEndian.AppendUint32(dst, ^uint32(0))
}

// BeginField starts a field whose length is not known until it is written, and
// returns the offset [EndField] needs.
//
//	buf, at := BeginField(buf)
//	buf = pgtype.AppendArray(buf, tags, pgtype.Int8Codec())
//	buf = EndField(buf, at)
//
// [AppendField] takes bytes that already exist, so an array field costs an
// encode into a scratch buffer and then a copy of the whole thing into the
// tuple. This writes it once, in place — the same trick the wire writer's Begin plays
// for a Bind carrying a batch of parameters, and for the same reason: the
// value is the size of a batch, so copying it per row is copying the load.
//
// The reserved length is four bytes of zero until EndField fills it in. A
// tuple sent without the matching EndField declares a zero-length field, which
// the server reads as an empty value rather than as an error — so the two
// belong together at the same nesting, the way an open brace does.
func BeginField(dst []byte) (out []byte, at int) {
	at = len(dst)
	return binary.BigEndian.AppendUint32(dst, 0), at
}

// EndField writes the length of the field [BeginField] opened at. A field
// too long for it is written as [AppendField] writes one: a length the
// server refuses.
func EndField(dst []byte, at int) []byte {
	binary.BigEndian.PutUint32(dst[at:at+4], fieldLength(len(dst)-at-4))
	return dst
}

// Copier writes rows into a table with binary COPY, cutting the load into
// transactions of the size the caller chose.
//
// One transaction cannot span several COPY statements and a COPY cannot be
// committed part-way, so a transaction boundary is a whole cycle: BEGIN, COPY,
// the rows, CopyDone, COMMIT. That is why [CopyConfig.RowsPerTx] drives a loop
// rather than setting a flag — the parameter is not a tuning knob laid over
// one long stream, it changes the shape of the conversation.
//
// # Delivery semantics
//
// At-least-once, and the caller owns the idempotence. A copy interrupted after
// its third commit leaves three transactions' rows in the table and no record
// of where it stopped; resuming means either a key the load can delete past,
// or a target that tolerates the repeat. This package does not persist a
// watermark, because a watermark that is not committed in the same transaction
// as the data is a second source of truth — and one that is would have to know
// the caller's schema.
//
// # Index after, not during
//
// Loading into an indexed table costs roughly twice loading into a bare one
// and rebuilding after. Drop what can be dropped, copy, then rebuild — this
// package cannot do it for the caller, since only the caller knows which
// indexes may go.
//
// # One conversation at a time
//
// While a COPY is open — from the first WriteTuples of a transaction to the
// commit that ends it — the connection belongs to the copier. Every other
// method of the [Conn] that talks to the server is refused with an error
// matching [ErrConnBusy], and the copy stays finishable: a statement sent
// in copy-in mode would not run, it would end the COPY with an error.
type Copier struct {
	conn   *Conn
	ctx    context.Context
	sql    string
	cfg    CopyConfig
	buf    []byte      // tuples waiting for a CopyData
	inTx   bool        // a transaction and a COPY are open
	rd     *copyReader // the server's side of the open COPY; nil when none is open
	rowsTx int         // rows written in the open transaction
	total  int64
	err    error
}

// CopyFrom starts a binary copy into the target named by sql, which must be a
// complete COPY statement:
//
//	cp, err := conn.CopyFrom(ctx,
//	    "COPY orders (id, total) FROM STDIN WITH (FORMAT BINARY)",
//	    CopyConfig{RowsPerTx: 100_000})
//
// The statement is the caller's rather than assembled from a table name and
// columns, because assembling it would mean quoting identifiers, which this
// package does not do: the architecture's "Security by construction" keeps
// SQL text the caller's, and names a generated catalog of identifiers as the
// way to build it, not built yet.
//
// # What ctx stops
//
// ctx is checked once per [Copier.WriteTuples] — the same per-batch
// granularity [Conn.Query] uses, and for the same reason: a batch of tuples is
// the unit that goes on the wire, so there is nothing finer to stop between.
// On a connection opened by [Connect], ctx ending *during* a WriteTuples that
// waits on the server sends a [CancelRequest], as for [Conn.Query], and the
// server aborts the COPY. Waiting for its answer — the transaction opening,
// the commit at RowsPerTx and the triggers it runs — WriteTuples returns
// ctx.Err() wrapped, with the transaction rolled back. Waiting on a full
// socket, it returns once the server has drained it, and the abort is read
// by the Close or Abort that follows.
//
// A copy cancelled between two batches leaves the open transaction **open**,
// deliberately. The caller decides what a half-loaded transaction is worth:
// [Copier.Abort] rolls it back and tells the server why, [Copier.Close]
// commits what got through. Neither consults this ctx — a cleanup path that
// refuses to run because the context is cancelled is how a transaction is
// left open for the vacuum horizon to trip over, which is the failure this
// type spends its documentation avoiding. Close takes a ctx of its own for
// the commit, as [Tx.Commit] does; Abort is bounded by [Config.CancelTimeout],
// as [Tx.Rollback] is, so `defer cp.Abort(…)` beside a Close on the success
// path is the copy's `defer tx.Rollback()`.
func (c *Conn) CopyFrom(ctx context.Context, sql string, cfg CopyConfig) (*Copier, error) {
	if c.broken != nil {
		return nil, c.broken
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("abandoning the copy before it was started: %w", err)
	}
	if err := checkSQLText(sql); err != nil {
		return nil, err
	}
	if cfg.RowsPerTx <= 0 {
		return nil, errors.New("postgres: CopyConfig.RowsPerTx must be positive — a transaction granularity nobody chose is one nobody owns")
	}
	if cfg.ChunkBytes < 0 {
		return nil, fmt.Errorf("postgres: CopyConfig.ChunkBytes %d is negative — zero means the default, %d", cfg.ChunkBytes, defaultChunkBytes)
	}
	if cfg.ChunkBytes == 0 {
		cfg.ChunkBytes = defaultChunkBytes
	}
	return &Copier{conn: c, ctx: ctx, sql: sql, cfg: cfg}, nil
}

// Rows reports how many rows have been handed to the copier.
func (cp *Copier) Rows() int64 { return cp.total }

// WriteTuples appends rows already encoded with [AppendTupleHeader],
// [AppendField] and [AppendFieldNull], and reports how many of them there
// are so the copier can honour its transaction size.
//
// The buffer is copied out before returning, so the caller may reuse it for
// the next batch — the batch contract, applied to the one place in this
// package where the caller owns the bytes.
//
// An empty batch, no bytes and no rows, writes nothing and is no error.
// Bytes with a count of zero, or a negative count, are refused: dropped,
// they would leave Rows saying nothing was written. The copy is untouched by
// the refusal and stays finishable.
func (cp *Copier) WriteTuples(tuples []byte, rows int) error {
	if cp.err != nil {
		return cp.err
	}
	if rows < 0 || rows == 0 && len(tuples) > 0 {
		return fmt.Errorf("postgres: WriteTuples given %d bytes for %d rows: the count says how many tuples the bytes hold", len(tuples), rows)
	}
	if rows == 0 {
		return nil
	}
	// Deliberately not routed through fail: fail clears inTx, which would
	// leave Abort with nothing to roll back and the transaction open on a
	// connection that is otherwise healthy. A cancelled copy is a copy the
	// caller must still finish or abandon, and both paths need inTx intact.
	if err := cp.ctx.Err(); err != nil {
		return fmt.Errorf("abandoning the copy: %w", err)
	}
	// Refused, not fail()ed, like the cancellation above: a WriteTuples
	// issued from inside a consumer's callback is the caller's bug, and its
	// CopyData landing mid-result would corrupt the outer query's stream —
	// but the copy itself is untouched and stays finishable.
	// Watched like a statement, from before the claim: the claim reads the
	// ReadyForQuery a batched read left owed, the batch may open the
	// transaction, wait on a server that has stopped reading, or commit — and
	// a commit is where the server runs what the rows set off, triggers and
	// constraints.
	w := cp.conn.watchCancel(cp.ctx)
	if err := cp.conn.claim(cp); err != nil {
		return cp.conn.settleCancel(cp.ctx, w, err)
	}
	defer cp.conn.endBusy()
	if err := cp.ctx.Err(); err != nil {
		// Ended while the claim read an owed ReadyForQuery: the
		// cancellation went to a backend with nothing of this batch to
		// cancel, and the BEGIN, the COPY or the rows written now would run
		// past it (Conn.settleOwed). Abandoned as on arrival, the copy
		// still finishable.
		return cp.conn.settleCancel(cp.ctx, w, fmt.Errorf("abandoning the copy: %w", err))
	}
	err := cp.conn.settleCancel(cp.ctx, w, cp.write(tuples, rows))
	// ErrTxOpen is beginTx refusing because a transaction was open before
	// this copy: that block is the caller's, and a ROLLBACK here would
	// throw away what it wrote while its Commit still returned nil.
	if c := cp.conn; err != nil && !errors.Is(err, ErrTxOpen) && c.broken == nil && c.inTx && !cp.inTx {
		// The COMMIT RowsPerTx sent was cancelled after the backend read it
		// and before it ran it: the copy had given its transaction up
		// (commitTx), and the block is still open, aborted — nothing would
		// end it, neither Abort nor Close, and the next Begin would answer
		// ErrTxOpen. Ended here, as Close and Tx.Commit end theirs.
		if rbErr := c.rollbackLeftBlock(); rbErr != nil {
			err = errors.Join(err, rbErr)
		}
	}
	if err != nil {
		return cp.fail(err)
	}
	return nil
}

// write is WriteTuples once the batch is accepted: everything that talks to
// the server.
func (cp *Copier) write(tuples []byte, rows int) error {
	if !cp.inTx {
		if err := cp.beginTx(); err != nil {
			return err
		}
	} else if err := cp.serverEnded(); err != nil {
		return err
	}

	cp.total += int64(rows)
	cp.rowsTx += rows

	if len(cp.buf) == 0 && len(tuples) >= cp.cfg.ChunkBytes {
		// Nothing is waiting and this batch already exceeds the threshold, so
		// copying it into cp.buf only to copy it straight back out is two
		// passes over the same megabytes. Profiling a bulk COPY put **18% of
		// its time in memmove**, and this is one of the two copies.
		//
		// Safe for the caller's buffer: the write below is synchronous, so by
		// the time WriteTuples returns the bytes are gone and `tuples` is
		// theirs again — which is the contract this method already promises.
		if err := cp.writeData(tuples); err != nil {
			return err
		}
	} else {
		cp.buf = append(cp.buf, tuples...)
		if len(cp.buf) >= cp.cfg.ChunkBytes {
			if err := cp.flushData(); err != nil {
				return err
			}
		}
	}
	// The transaction is closed on the row count, not on the byte count: the
	// bound the caller chose is about durability and the vacuum horizon, and
	// both are counted in rows. It is checked after the batch rather than
	// within it, which is what makes RowsPerTx a floor: splitting the
	// caller's bytes at a row boundary would mean parsing every tuple.
	if cp.rowsTx >= cp.cfg.RowsPerTx {
		return cp.commitTx()
	}
	return nil
}

// Close finishes the copy: the open transaction, if any, is committed.
//
// A copier that is not closed leaves a transaction open on the connection,
// which is the vacuum horizon problem in its most avoidable form. Close is
// idempotent.
//
// ctx bounds the commit as it bounds [Tx.Commit]: the last batch's rows, the
// constraints and triggers they set off, and the COMMIT. A ctx already done
// abandons the commit without sending it, and the transaction stays open
// until [Copier.Abort]; one that ends while the server works cancels it, and
// the transaction is rolled back. The copy's own ctx, given to
// [Conn.CopyFrom], is not consulted: a copy cancelled between batches can
// still be committed, under a ctx of the caller's choosing.
func (cp *Copier) Close(ctx context.Context) error {
	if cp.err != nil {
		return cp.err
	}
	if !cp.inTx {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("abandoning the commit: %w", err)
	}
	c := cp.conn
	w := c.watchCancel(ctx)
	if err := c.claim(cp); err != nil {
		return c.settleCancel(ctx, w, err)
	}
	defer c.endBusy()
	err := c.settleCancel(ctx, w, cp.commitTx())
	if c.broken == nil && c.inTx {
		// The cancellation reached the backend after it read the COMMIT and
		// before it ran it: the block is still open, aborted, as after a
		// Tx.Commit cancelled the same way.
		if rbErr := c.rollbackLeftBlock(); rbErr != nil {
			err = errors.Join(err, rbErr)
		}
	}
	if err != nil {
		return cp.fail(err)
	}
	return nil
}

// Abort ends the copy without committing the open transaction, telling the
// server why through CopyFail so the reason appears in its log rather than
// only in the client's.
//
// It takes no context, as [Tx.Rollback] does not, and is bounded as it is,
// by [Config.CancelTimeout]: a server that has not answered the CopyFail and
// the ROLLBACK by then is sent a cancellation, and one that still does not
// has the connection closed under it, which rolls the transaction back on
// the server and leaves [ErrConnBroken] here.
func (cp *Copier) Abort(reason string) error {
	if !cp.inTx {
		return cp.err
	}
	c := cp.conn
	ctx, cancel := context.WithTimeout(context.Background(), c.cancelBound())
	defer cancel()
	w := c.watchCancel(ctx)
	// Claimed before any state is cleared, so a nested Abort leaves the
	// copier exactly as it found it — still abortable once the outer result
	// is finished.
	if err := c.claim(cp); err != nil {
		return c.settleCancel(ctx, w, err)
	}
	defer c.endBusy()
	err := c.settleCancel(ctx, w, cp.abortTx(reason))
	if c.broken == nil && c.inTx {
		// The cancellation reached the backend after it read the ROLLBACK
		// and before it ran it: the block is still open, aborted, and the
		// copier no longer owns it. Ended here, as Close ends the one a
		// cancelled COMMIT leaves.
		if rbErr := c.rollbackLeftBlock(); rbErr != nil {
			err = errors.Join(err, rbErr)
		}
	}
	if err != nil {
		return cp.fail(err)
	}
	return nil
}

// abortTx is Abort once the connection is claimed: the CopyFail, the end of
// the copy, and the ROLLBACK.
func (cp *Copier) abortTx(reason string) error {
	cp.inTx = false
	cp.buf = cp.buf[:0]
	c := cp.conn

	// The reason travels as a C string, so a NUL in it would cut the
	// server's log line short; it is spelled out instead.
	c.w.Message(pgwire.FrontendCopyFail, append([]byte(strings.ReplaceAll(reason, "\x00", `\x00`)), 0))
	if err := c.w.Flush(); err != nil {
		return cp.writeFailed("failing the copy", err)
	}
	// The server answers CopyFail with an ErrorResponse: that is the
	// acknowledgement, not a failure, so it is discarded here where everywhere
	// else it would be surfaced. Only a connection-level failure — which is
	// what breaks the connection — still counts.
	if err := cp.endCopy(); err != nil && c.broken != nil {
		return err
	}
	c.inTx = false
	return c.exec("ROLLBACK")
}

func (cp *Copier) beginTx() error {
	c := cp.conn
	// A copy opens its own transactions, so it has to agree with [Conn.Begin]
	// about whether one is already open — otherwise the nested BEGIN is
	// ignored by the server and this copy's COMMIT closes the caller's
	// transaction instead of its own.
	if c.inTx {
		return ErrTxOpen
	}
	if err := c.exec("BEGIN"); err != nil {
		return err
	}
	c.inTx = true
	c.w.Query(cp.sql)
	if err := c.w.Flush(); err != nil {
		return c.writeFailed("starting the copy", err)
	}
	// The server enters copy mode with CopyInResponse; anything else — almost
	// always an ErrorResponse about a missing table — ends this here.
	for {
		m, err := c.r.Next()
		if err != nil {
			return c.breakConn(fmt.Errorf("starting the copy: %w", eofToUnexpected(err)))
		}
		switch m.Type {
		case pgwire.BackendCopyInResponse:
			// The body opens with the overall format, 0 for text and 1 for
			// binary (Message Formats, CopyInResponse). This copier writes binary rows, and the
			// statement is the caller's: one that does not say FORMAT BINARY
			// puts the server in text mode, where the signature would come
			// back as a server error about malformed text. Refused here, by
			// name, before a row is sent; CopyFail ends the copy-in the
			// server is waiting in, and its ErrorResponse is the answer.
			if len(m.Body) < 1 {
				return c.breakConn(fmt.Errorf("%w: an empty CopyInResponse", ErrProtocol))
			}
			if m.Body[0] != 1 {
				c.w.Message(pgwire.FrontendCopyFail, append([]byte(copyTextReason), 0))
				if err := c.w.Flush(); err != nil {
					return c.writeFailed("refusing a text-format copy", err)
				}
				if err := c.drainToReady(); err != nil && c.broken != nil {
					return err
				}
				cp.rollback()
				return fmt.Errorf("%w: the server copies in text format; the statement needs FORMAT BINARY, the rows this copier writes are binary", ErrCopyRefused)
			}
			cp.inTx, cp.rowsTx = true, 0
			cp.buf = append(cp.buf[:0], copySignature...)
			cp.buf = binary.BigEndian.AppendUint32(cp.buf, 0) // flags
			cp.buf = binary.BigEndian.AppendUint32(cp.buf, 0) // header extension
			cp.rd, c.copier = startCopyReader(c.r), cp
			return nil
		case pgwire.BackendErrorResponse:
			serverErr, parseErr := parseError(m.Body)
			if parseErr != nil {
				// Same rule: the copy is refused either way, and an error
				// whose payload could not be read says nothing about the
				// position. Recover it and report what happened.
				drained := c.drainToReady()
				if c.broken != nil {
					return drained
				}
				cp.rollback()
				return fmt.Errorf("%w: %w", ErrCopyRefused, parseErr)
			}
			// A drain error that did not break the connection is a later
			// server message this package could not read — secondary to the
			// refusal, and no reason to leave the transaction open.
			if _, err := c.drainToReadyRolledBack(serverErr); err != nil && c.broken != nil {
				return err
			}
			cp.rollback()
			return fmt.Errorf("%w: %w", ErrCopyRefused, serverErr)
		case pgwire.BackendNoticeResponse:
		case pgwire.BackendParameterStatus:
			// A ParameterStatus is legal at any point in a session, and this
			// window is where a SIGHUP config reload lands when it races the
			// COPY statement: tolerating it is the difference between a
			// reload and a dead bulk load.
			if err := c.recordParameter(m.Body); err != nil {
				return c.breakConn(err)
			}
		case pgwire.BackendNotificationResponse:
			// Possible after a LISTEN earlier on this connection; discarded
			// like everywhere else, there being no API to hand it to.
		default:
			return c.breakConn(fmt.Errorf("%w: %q where CopyInResponse was expected", ErrProtocol, m.Type))
		}
	}
}

// commitTx ends the COPY and commits it. What the server said about the
// transaction's rows has been read all along by the copy's reader; this is
// where the last of it — the verdict on CopyDone — is waited for.
func (cp *Copier) commitTx() error {
	c := cp.conn
	// The trailer says "no more tuples": a field count of -1.
	cp.buf = binary.BigEndian.AppendUint16(cp.buf, ^uint16(0))
	if err := cp.flushData(); err != nil {
		return err
	}
	c.w.Message(pgwire.FrontendCopyDone, nil)
	if err := c.w.Flush(); err != nil {
		return cp.writeFailed("ending the copy", err)
	}
	if err := cp.endCopy(); err != nil {
		if c.broken != nil {
			return err
		}
		// The COPY failed at completion — a constraint, a trigger, the
		// server's last look at the data — on a connection whose position is
		// still known. Returning with the transaction flags still set would
		// wedge the connection: fail clears the copier's flag but not the
		// Conn's, so Abort would find nothing to roll back and every later
		// Begin or CopyFrom would refuse with ErrTxOpen, forever, on a healthy
		// socket. Roll back instead, and let the statement's failure be what
		// the caller sees.
		cp.rollback()
		return err
	}
	cp.inTx, cp.rowsTx = false, 0
	c.inTx = false
	return c.exec("COMMIT")
}

// copyReader reads the server for the length of one COPY, from
// CopyInResponse to the ReadyForQuery that ends it, and is the only reader of
// the connection while it runs.
//
// It exists because a server in copy-in mode is not silent. A trigger that
// raises a NOTICE per row sends one message per row the client writes, and a
// client that only reads at CopyDone lets them pile up until the server's
// socket is full: the server then blocks writing the notice, stops reading
// CopyData, and the client blocks writing the next one — each waiting for the
// other, seen on PostgreSQL 17 after about 100 000 rows. libpq avoids it
// the same way, by reading whenever a write would block (pqSendSome); a
// goroutine is how Go reads while a write blocks.
//
// It also brings a refused row back early: the server reports it as soon as
// it meets it, ends the COPY with ReadyForQuery, and drops every CopyData
// after that (§53.2.6), so the next WriteTuples returns the error instead of
// sending the rest of the transaction into the void.
//
// It shares nothing with the copier's goroutine but the Reader, handed over
// at start and taken back by endCopy after done: what it saw is kept here and
// applied to the connection there, so no Conn field is written by two
// goroutines. A copier abandoned without Close or Abort leaves it blocked in a
// read until [Conn.Close] closes the socket under it.
type copyReader struct {
	done chan struct{}

	// Written by the goroutine before done is closed, read only after.
	serverErr error  // the first ErrorResponse, or why its payload could not be read
	lastErr   error  // the latest ErrorResponse, for closedAfter: the FATAL that ends the stream comes last
	broken    error  // a transport or protocol failure: the position is lost
	status    []byte // the ReadyForQuery body
	// params is the ParameterStatus bodies seen, by name, the last one of
	// a name winning as recordParameter has it; paramBytes is their names
	// and values together. Both are bounded here (queueParameter), by the
	// numbers recordParameter enforces, because recordParameter runs only
	// in endCopy, once the COPY is over, and a load runs for hours: a
	// server announcing parameters while the client writes its rows is
	// otherwise one body per message, up to MaxMessageBytes each, with nothing
	// reading the queue before the end.
	params     map[string][]byte
	paramBytes int
}

func startCopyReader(r *pgwire.Reader) *copyReader {
	rd := &copyReader{done: make(chan struct{})}
	go rd.run(r)
	return rd
}

func (rd *copyReader) run(r *pgwire.Reader) {
	defer close(rd.done)
	for {
		m, err := r.Next()
		if err != nil {
			rd.broken = eofToUnexpected(err)
			return
		}
		// Every body is copied out before the next read: the Message borrows
		// the Reader's buffer.
		switch m.Type {
		case pgwire.BackendReadyForQuery:
			rd.status = bytes.Clone(m.Body)
			return
		case pgwire.BackendErrorResponse:
			e, parseErr := parseError(m.Body)
			if parseErr == nil {
				rd.lastErr = e
			}
			if rd.serverErr == nil {
				if parseErr != nil {
					rd.serverErr = parseErr
				} else {
					rd.serverErr = e // the first error is the cause; later ones follow from it
				}
			}
		case pgwire.BackendParameterStatus:
			if rd.broken = rd.queueParameter(m.Body); rd.broken != nil {
				return
			}
		case pgwire.BackendCommandComplete, pgwire.BackendNoticeResponse, pgwire.BackendNotificationResponse:
			// The COPY's tag, and two kinds of out-of-band messages discarded
			// here as everywhere else in the package: there is no API to hand
			// them to.
		default:
			rd.broken = fmt.Errorf("%w: %q during copy-in", ErrProtocol, m.Type)
			return
		}
	}
}

// queueParameter keeps a ParameterStatus body for endCopy, under the two
// bounds recordParameter applies — maxServerParameters distinct names,
// maxServerParameterBytes of names and values — so that what waits for the
// end of the COPY is never more than what the connection would keep.
// Beyond either, the server is not a PostgreSQL, and the reader stops as it
// does on any protocol failure: the next WriteTuples or Close breaks the
// connection with ErrProtocol.
func (rd *copyReader) queueParameter(body []byte) error {
	name, val, err := parseParameterStatus(body)
	if err != nil {
		return err
	}
	total := rd.paramBytes + len(name) + len(val)
	old, known := rd.params[name]
	if known {
		total -= len(old) - 2 // replaced, not added: a body is its name and value plus two NULs
	}
	if total > maxServerParameterBytes {
		return fmt.Errorf("%w: a ParameterStatus of %d bytes takes the parameters queued during copy-in past their %d-byte budget", ErrProtocol, len(name)+len(val), maxServerParameterBytes)
	}
	if !known && len(rd.params) >= maxServerParameters {
		return fmt.Errorf("%w: the server announced more than %d distinct runtime parameters during copy-in", ErrProtocol, maxServerParameters)
	}
	if rd.params == nil {
		rd.params = make(map[string][]byte)
	}
	rd.params[name] = bytes.Clone(body)
	rd.paramBytes = total
	return nil
}

// endCopy waits for the copy's reader to reach ReadyForQuery and folds what
// it saw into the connection, returning what drainToReady would have: the
// server's error, with the connection still usable, or the reason it broke.
func (cp *Copier) endCopy() error {
	c, rd := cp.conn, cp.rd
	<-rd.done
	cp.rd, c.copier = nil, nil
	var paramErr error
	for _, body := range rd.params {
		if err := c.recordParameter(body); err != nil && paramErr == nil {
			paramErr = err
		}
	}
	if rd.broken != nil {
		if closed := c.closedAfter(rd.lastErr, rd.broken); closed != nil {
			return closed
		}
		return c.breakConn(rd.broken)
	}
	if c.broken != nil {
		return c.broken // an encoding nobody asked for
	}
	c.noteTxStatus(rd.status)
	if rd.serverErr != nil {
		return rd.serverErr
	}
	return paramErr
}

// serverEnded reports a COPY the server has already ended — a refused row, a
// cancellation — before another byte is written into it. The connection is
// at ReadyForQuery, in an aborted block, so the transaction is rolled back
// and the server's error is what the caller sees.
func (cp *Copier) serverEnded() error {
	select {
	case <-cp.rd.done:
	default:
		return nil
	}
	err := cp.endCopy()
	if cp.conn.broken != nil {
		return err
	}
	cp.rollback()
	if err == nil {
		// ReadyForQuery with no error, before CopyDone was sent: not a
		// conversation this package can place.
		return cp.conn.breakConn(fmt.Errorf("%w: the server ended the COPY before CopyDone", ErrProtocol))
	}
	return err
}

// rollback ends the open transaction after a failure, clearing both the
// copier's and the connection's view of it before telling the server. It is
// the one spelling of the un-wedge sequence: four sites needed it, and the
// copies had already started to disagree about which flags to clear.
//
// ROLLBACK's own error is discarded — every caller is already carrying a more
// specific one, and whether the copier stays usable is the caller's decision
// (the write paths route theirs through fail; beginTx's refusal does not).
func (cp *Copier) rollback() {
	cp.inTx, cp.rowsTx = false, 0
	cp.conn.inTx = false
	_ = cp.conn.exec("ROLLBACK")
}

// flushData sends what is buffered as one CopyData. Message boundaries need
// not fall on row boundaries — the server concatenates them — which is what
// lets a batch of rows leave as one message rather than one per row.
func (cp *Copier) flushData() error {
	if len(cp.buf) == 0 {
		return nil
	}
	if err := cp.writeData(cp.buf); err != nil {
		return err
	}
	cp.buf = cp.buf[:0]
	return nil
}

// writeData sends body, which may be the copier's own buffer or the
// caller's, as CopyData: one message, or several when body is more than one
// message may carry. The frontend may "divide the data stream arbitrarily"
// (PostgreSQL 18 §54.7, CopyData), and a batch of WriteTuples over the
// outgoing bound sent as one message was refused at Flush and the
// connection broken.
func (cp *Copier) writeData(body []byte) error {
	c := cp.conn
	for most := maxOutgoing - pgwire.LengthSize; len(body) > most; body = body[most:] {
		c.w.Message(pgwire.FrontendCopyData, body[:most])
	}
	c.w.Message(pgwire.FrontendCopyData, body)
	if err := c.w.Flush(); err != nil {
		return cp.writeFailed("sending rows", err)
	}
	return nil
}

// writeFailed is [Conn.writeFailed] for a write made while the copy's reader
// runs: the reader is waited for, up to the close a failed write arms (see
// sender), and what it saw is folded in as endCopy does. The server's reason,
// when it gave one, is the cause; the write's failure stands only when the
// reader found nothing of its own.
//
// A reader that had already stopped, at the ReadyForQuery of a COPY the
// server ended on a refused row, never read what followed: that is read here,
// for a FATAL. The refusal endCopy returned comes first in the error reported,
// as it does from the WriteTuples that meets it, and the close after it;
// [Conn.Err] keeps the close.
func (cp *Copier) writeFailed(what string, werr error) error {
	c := cp.conn
	if errors.Is(werr, pgwire.ErrOutgoingTooLarge) {
		return c.breakConn(fmt.Errorf("%s: %w", what, werr))
	}
	s := &sender{c: c, what: what, done: make(chan error, 1), fired: make(chan struct{})}
	s.settle(werr)
	refusal := cp.endCopy()
	if c.broken == nil {
		c.readServersReason()
	}
	_ = c.joinSender(s)
	if refusal != nil && !errors.Is(refusal, ErrConnBroken) {
		return fmt.Errorf("%w; the connection was then closed: %w", refusal, c.broken)
	}
	return c.broken
}

// fail records why the copy stopped, so a caller that ignores one error cannot
// keep writing into a copy that is already over.
func (cp *Copier) fail(err error) error {
	if cp.err == nil {
		cp.err = err
	}
	cp.inTx = false
	return cp.err
}

// exec runs a statement that returns no rows and waits for the connection to
// be ready again.
func (c *Conn) exec(sql string) error {
	_, err := c.execRolledBack(sql)
	return err
}

// execRolledBack is exec reporting whether the statement completed as
// "ROLLBACK", for the one caller that has to know: a COMMIT in an aborted
// block.
func (c *Conn) execRolledBack(sql string) (rolledBack bool, err error) {
	c.w.Query(sql)
	if err := c.w.Flush(); err != nil {
		return false, c.writeFailed(fmt.Sprintf("sending a statement of %d bytes", len(sql)), err)
	}
	return c.drainToReadyRolledBack(nil)
}

// errCopyFromStdin and errCopyToStdout report a COPY statement issued through
// a path that cannot carry it. They are statement errors, not broken
// connections: in both cases the conversation is steered back to ReadyForQuery
// and the connection stays usable.
var (
	errCopyFromStdin = errors.New("postgres: the statement is a COPY ... FROM STDIN, which Exec, Query and Tx.Pipeline cannot run — use Conn.CopyFrom")
	errCopyToStdout  = errors.New("postgres: the statement is a COPY ... TO STDOUT, which this package has no API to receive — the statement failed rather than have its data silently discarded")
)

// copyFailReason is what the server logs when a COPY reached a path that
// refuses it; the client-side explanation is errCopyFromStdin.
const copyFailReason = "the client issued COPY FROM STDIN outside CopyFrom and cannot supply data on this path"

// copyTextReason is what the server's log says when CopyFrom refuses a
// statement without FORMAT BINARY.
const copyTextReason = "the client writes binary rows and the COPY statement does not say FORMAT BINARY"

// refuseCopyIn answers an unexpected CopyInResponse with CopyFail.
//
// Sending something is not optional: the backend is now waiting for CopyData
// and *ignores Flush and Sync while it waits* (§53.2.6), so a drain that
// merely skips the message never sees another ReadyForQuery and the
// connection hangs until its deadline. CopyFail is the one message that ends
// copy-in from here; the ErrorResponse it draws is the acknowledgement.
//
// synced says the Sync that was to end the sequence left with the query —
// the FetchAll shape, which ExecParams always takes. Whether that Sync was
// ignored cannot be told from here: a backend still waiting for CopyData
// ignored it, and CopyFail then makes it skip to the next Sync; one that
// failed straight after the CopyInResponse (a view as the target, FREEZE on a
// table the transaction did not create, a statement trigger that raises) had
// skipped to it and answered ReadyForQuery already, and takes the CopyFail
// for what a frontend may still send after a failed COPY — accepted, ignored.
// The two orders leave one or two ReadyForQuery to read, and counting one
// reads every later answer a statement late. So the refusal ends in a
// position of its own: CopyFail, a Sync, and an empty Query whose
// EmptyQueryResponse no earlier statement can have drawn, then everything up
// to and including the ReadyForQuery after it is read here. The caller finds
// the connection idle and must not wait for a ReadyForQuery. A batched read
// has no Sync out yet and sends its own in resync, which answers once in
// either order; a simple Query has none to send, the backend reports ready
// on its own.
func (c *Conn) refuseCopyIn(synced bool) error {
	if c.sending != nil {
		// Met while a pipelined write may still be flushing: the Writer is
		// the sender's until it has returned. A server in copy-in mode is
		// reading, so the flush ends.
		if err := c.sending(); err != nil {
			return err // c.broken, which the join has set
		}
	}
	c.w.Message(pgwire.FrontendCopyFail, append([]byte(copyFailReason), 0))
	if synced {
		c.w.Sync()
		c.w.Query("")
	}
	if err := c.w.Flush(); err != nil {
		return c.writeFailed("refusing an unexpected copy-in", err)
	}
	if synced {
		return c.drainToEmptyQuery()
	}
	return nil
}

// drainToEmptyQuery reads and drops everything up to the ReadyForQuery that
// follows an EmptyQueryResponse — the end of refuseCopyIn's sequence. Every
// ReadyForQuery before it belongs to the refused statement or to the Sync
// that preceded the empty Query; the last one's transaction status is the one
// kept.
//
// The server errors that come before the first ReadyForQuery are the
// refusal's own echo (the CopyFail's, or the statement's failure) and are
// dropped. One that comes after it is ambiguous: the Sync may have drawn it,
// which leaves the empty Query's two answers to read, or the empty Query may
// have been cancelled or timed out, which leaves it none — the
// EmptyQueryResponse never comes, and waiting for it waits for ever. Taking
// it for either would leave an answer too many or hang, so the connection is
// closed instead, with the error named.
func (c *Conn) drainToEmptyQuery() error {
	var (
		empty   bool
		ready   int
		lastErr error // the latest, for closedAfter: a FATAL ends the stream, and comes after the echo of the refusal
	)
	for {
		m, err := c.r.Next()
		if err != nil {
			if closed := c.closedAfter(lastErr, err); closed != nil {
				return closed
			}
			return c.breakConn(eofToUnexpected(err))
		}
		switch m.Type {
		case pgwire.BackendEmptyQuery:
			empty = true
		case pgwire.BackendReadyForQuery:
			c.noteTxStatus(m.Body)
			ready++
			if empty {
				return nil
			}
		case pgwire.BackendErrorResponse:
			var e error
			e, parseErr := parseError(m.Body)
			if parseErr != nil {
				e = parseErr
			}
			lastErr = e
			if ready > 0 {
				return c.breakConn(fmt.Errorf("postgres: refusing a COPY ... FROM STDIN: the server answered an error after its first ReadyForQuery, so how many answers are still owed is unknown: %w", e))
			}
		case pgwire.BackendParameterStatus:
			if err := c.recordParameter(m.Body); err != nil && c.broken != nil {
				return err
			}
		default:
			if !pgwire.KnownBackendType(m.Type) {
				return c.breakConn(fmt.Errorf("%w: unexpected message type %q while refusing a COPY", ErrProtocol, m.Type))
			}
		}
	}
}

// drainToReady reads to the next ReadyForQuery, returning a server error if
// one appeared on the way.
//
// The error is returned but the connection is not broken by it: the server
// finishes what it was doing and reports ready, so the position stays known —
// which is the difference between a statement that failed and a connection
// that cannot be used.
func (c *Conn) drainToReady() error {
	_, err := c.drainToReadyRolledBack(nil)
	return err
}

// drainToReadyRolledBack is drainToReady reporting whether the first
// CommandComplete on the way was "ROLLBACK" — the first, because in an
// aborted block only a transaction-control statement completes at all, so
// the first completion is the one that ended the block. An error is not the only way a
// statement can fail to do what it says: a COMMIT in an aborted block
// completes as "ROLLBACK" with no ErrorResponse at all, and the tag is the
// only place the server says so. The tag is tested in place rather than
// copied out: the Message borrows the reader's buffer, and a copy on every
// Exec would pay for the one caller that reads it.
//
// told is an ErrorResponse the caller has already read, or nil: a FATAL among
// them ends the stream, and is the reason the read that meets its end reports.
func (c *Conn) drainToReadyRolledBack(told error) (rolledBack bool, err error) {
	var (
		serverErr error
		lastErr   = told // the latest ErrorResponse, for closedAfter: the FATAL that ends the stream comes last
		completed bool
	)
	for {
		m, err := c.r.Next()
		if err != nil {
			if closed := c.closedAfter(lastErr, err); closed != nil {
				return rolledBack, closed
			}
			return rolledBack, c.breakConn(eofToUnexpected(err))
		}
		switch m.Type {
		case pgwire.BackendReadyForQuery:
			c.noteTxStatus(m.Body)
			return rolledBack, serverErr
		case pgwire.BackendCommandComplete:
			if !completed {
				completed = true
				rolledBack = string(m.Body) == "ROLLBACK\x00"
			}
		case pgwire.BackendCopyInResponse:
			if c.inPipeline {
				return rolledBack, c.pipelinedCopy(false)
			}
			// Exec met a COPY ... FROM STDIN. Refused with CopyFail — see
			// refuseCopyIn for why silence here is a deadlock, not a skip.
			if err := c.refuseCopyIn(false); err != nil {
				return rolledBack, err
			}
			if serverErr == nil {
				// Claimed before the ErrorResponse the CopyFail draws, so the
				// caller reads the actionable explanation rather than the
				// server echoing the refusal back.
				serverErr = errCopyFromStdin
			}
		case pgwire.BackendCopyOutResponse:
			if c.inPipeline {
				return rolledBack, c.pipelinedCopy(true)
			}
			// COPY ... TO STDOUT through Exec. The data that follows is
			// unwanted and legally discardable (§53.2.6), and the loop's
			// default case does discard it — but the statement must fail
			// rather than "succeed" with its entire output thrown away.
			if serverErr == nil {
				serverErr = errCopyToStdout
			}
		case pgwire.BackendParameterStatus:
			if err := c.recordParameter(m.Body); err != nil {
				// A payload this package cannot read is not a lost
				// connection: the reader framed the message whole, so the
				// position is still known and this drain can carry on to the
				// ReadyForQuery it came for. Giving up here would break a
				// connection *while recovering it*, which is the one place
				// that has to succeed. Unless recordParameter broke it: an
				// encoding nobody asked for leaves nothing worth recovering.
				if c.broken != nil {
					return rolledBack, err
				}
				if serverErr == nil {
					serverErr = err
				}
			}
		case pgwire.BackendErrorResponse:
			e, parseErr := parseError(m.Body)
			if parseErr != nil {
				if serverErr == nil {
					serverErr = parseErr
				}
				continue
			}
			lastErr = e
			if serverErr == nil {
				serverErr = e // the first error is the cause; later ones follow from it
			}
		default:
			// As in query.resync: a type the backend defines is skipped on
			// the way to ReadyForQuery, one it does not define has probably
			// lost the message boundary (§54.2.9) and breaks the connection.
			if !pgwire.KnownBackendType(m.Type) {
				return rolledBack, c.breakConn(fmt.Errorf("%w: unexpected message type %q while recovering", ErrProtocol, m.Type))
			}
		}
	}
}

func eofToUnexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
