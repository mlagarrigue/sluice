// Where to find what in this package's source. The package documentation
// (doc.go) says what it does; this says which file does it.
//
//	connect.go       Connect and its dialers: TCP, TLS, direct TLS
//	auth.go          Config, the startup and authentication
//	scram.go         SCRAM-SHA-256; saslprep*.go the password's SASLprep
//	conn.go          Conn: queries, RowBlock, batches asked for ahead
//	arg.go           ParamOf, ArrayParamOf: a parameter from a codec
//	pool.go          Pool: a fixed number of connections, a broken one replaced;
//	                 idle_peek.go, idle_other.go look at an idle one before a lend
//	messages.go      backend messages parsed, the server's Error
//	scan.go          Scan*: a batch's column into Go values
//	prepare.go       the statement cache
//	tx.go            transactions and Exec
//	pipeline.go      Pipeline: several statements in one round trip
//	copy.go          COPY FROM: CopyFrom and the binary tuple encoders
//	copy_statement.go  stdioCopy: a COPY ... FROM STDIN or TO STDOUT in statement text
//	cancel.go        cancellation: CancelKey, the second connection
//	listen.go        LISTEN and NOTIFY
//	replicate.go     logical replication; pgoutput.go its messages, LSN
//	types.go         LookupType: a type's OID by name
//	phase.go         PhaseStore: long jobs' records and locks (package phase)

package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sync/atomic"
	"time"
	"weak"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/pgwire"
	"github.com/mlagarrigue/sluice/pushdown"
)

// Row is one row of a result: a view into the flat storage its batch shares,
// not a copy of it.
//
// It is where the row lives, which one it is, and which batch it belonged
// to, so a batch of them is one reused slice and the values stay packed end
// to end where a generated hydration function can walk a column across every
// row. Like every batch in this library, a Row is valid only for the
// duration of the call that received its batch: read later, it panics with
// [ErrRowRetained].
//
// Copying a Row copies the view, not the values. So an operator that holds
// elements from one batch to the next — [sluice.Coalesce], [sluice.Split],
// [sluice.Collect], [sluice.First], those of join, window and parallel — goes
// behind the stage that decodes the rows ([sluice.Convert], a hydration
// function), never in front of it. Behind parallel or window.CoalesceWithin
// the panic is not guaranteed: two goroutines share the storage, one refills
// it while the other reads the Row, a data race.
type Row struct {
	rows *RowBlock
	idx  int

	// gen is the accumulator's generation when this view was made. The
	// accumulator is the connection's scratch, refilled by the next batch
	// and by the next query on the same connection: without the check below,
	// a Row retained past its batch would silently read another row's bytes
	// — past its query and under row-level security, another tenant's. The
	// check keeps the violation a deterministic crash rather than plausible
	// wrong data.
	gen uint32
}

// ErrRowRetained is what a [Row] panics with when read after its batch: it
// was valid only for the duration of the call that received it, and the
// storage it viewed now belongs to a later batch or a later result. Decode or
// hydrate the rows before an operator that holds elements, [sluice.Coalesce]
// for one.
var ErrRowRetained = errors.New("postgres: Row read after its batch — a batch is valid only for the duration of the call that received it; decode or copy what must be retained")

// Value returns the bytes of one column, and whether it is NULL. The slice
// borrows the batch's storage.
//
// It panics with [IndexError] for a column the answer does not have. How many
// it has is what the server announced ([Row.Fields]), not what the statement
// selects: [QueryConfig.Columns] has an answer of another width refused with
// an error, before its rows reach a read by position.
//
// The bytes are PostgreSQL's binary encoding, not a Go value: turn one into
// a value with its decoder in
// [github.com/mlagarrigue/sluice/database/postgres/pgtype] — DecodeInt8,
// DecodeText, DecodeTimestampTZ, one per type — and never by reading the
// bytes by hand, which is how an endianness or an epoch ends up wrong in a
// caller. A whole column of the batch at once is [ScanInt8] and its
// siblings, reached through [Row.Block]; that is the faster shape and the one
// to prefer when every row is wanted.
func (r Row) Value(col int) (b []byte, isNull bool) {
	if r.gen != r.rows.gen {
		panic(ErrRowRetained)
	}
	return r.rows.Value(r.idx, col)
}

// Block returns the storage this row is a view into, for the column scanners
// ([ScanInt8] and its siblings), which walk a whole block at once rather than
// a row at a time. Every Row of one [sluice.Batch] a query delivers views the
// same RowBlock, so one call on any item — the first, say — reaches it.
//
// The block holds every row the query read for that batch. An operator
// between the query and the reader — [sluice.Take], [sluice.Drop],
// [sluice.Filter] — leaves rows out of the batch's Items, never out of the
// block: behind one, read the Items, each at its [Row.Index], as the
// hydration functions sluicegen generates do. Like [Row.Value], Block refuses
// a row retained past its batch.
func (r Row) Block() *RowBlock {
	if r.gen != r.rows.gen {
		panic(ErrRowRetained)
	}
	return r.rows
}

// Index is the row's position in its [Row.Block], what [RowBlock.Value] takes
// to read it: reading several columns of a row through the block checks once,
// in Block, what [Row.Value] checks for each.
func (r Row) Index() int { return r.idx }

// Fields describes the columns, in order. It is the same slice for every row
// of a result, which is why a column is addressed by index in the hot path and
// looked up by name only when discovering a shape.
func (r Row) Fields() []Field {
	if r.gen != r.rows.gen {
		panic(ErrRowRetained)
	}
	return r.rows.desc
}

// ErrConnBroken reports a connection whose position in the protocol is no
// longer known — a malformed message, a failed write, a read that stopped
// mid-message.
//
// There is no recovery, and pretending otherwise is worse than failing: the
// next query on such a connection would read the previous one's leftovers and
// return them as its own answer, which is a wrong result rather than an error.
var ErrConnBroken = errors.New("postgres: connection is out of sync and cannot be reused")

// ErrConnBusy reports a query started while another is still being consumed on
// the same connection — typically from inside a consumer's own callback.
//
// The protocol allows one conversation at a time, so this is always a mistake;
// what makes it an error rather than a documented caveat is that the read path
// reuses per-query buffers. A nested query would rewrite the storage the outer
// query's delivered rows still point into, which is a wrong answer where this
// is merely a refused one.
var ErrConnBusy = errors.New("postgres: a query is already in progress on this connection")

// Conn is one connection: one conversation, one query at a time.
//
// It is not a pool and not a driver. Pooling is a policy — how many, how long,
// what to do when they run out — and a policy belongs where the application's
// constraints are known, not inside a protocol implementation.
//
// A Conn is not safe for concurrent use. The protocol is a sequence of
// messages with a position in it, so two goroutines sharing one connection
// interleave two conversations into nonsense; that is a protocol violation
// before it is a data race, and no mutex would make it mean anything.
//
// Where a context can end, the connection keeps watching it after the
// statement, so it holds two contexts at most, the first and the last of a
// run of statements sharing a Done, until a watched statement whose Done
// differs, or Close; a [Pool] lets go of them on take-back.
type Conn struct {
	rw io.ReadWriteCloser
	// rwClosed says the transport has been closed, by Close or by one of the
	// package's own closes (a failed write's deferred close, a cancellation
	// that could not be confirmed, a ctx that ended): closing it again would
	// report "use of closed network connection" for a close that was the
	// package's doing, and release nothing.
	rwClosed atomic.Bool
	r        *pgwire.Reader
	w        *pgwire.Writer
	broken   error

	// params holds the ParameterStatus values the server announced during
	// startup. It is empty for a Conn built by NewConn, which never saw them.
	params serverParameters

	// encodingChosen is set when the caller named client_encoding in
	// [Config.Params]. Without it, setParameter breaks the
	// connection on any client_encoding other than UTF8, whenever the server
	// announces it: at startup, or after a SET mid-session.
	encodingChosen bool

	// cancelKey is the pgwire.BackendKeyData the server sent during startup. Written
	// once, there, and read-only afterwards — which is what makes
	// [Conn.CancelKey] the one method another goroutine may call while a
	// query is running. Zero for a Conn built by NewConn.
	//
	// It is a pointer on purpose: fmt prints a *Conn found inside a struct
	// under %s by dumping its fields, whatever methods Conn has, and the
	// secret must then show an address and not itself. Read it through
	// backendKey, which is the zero key when none was sent.
	cancelKey *CancelKey

	// protocol is the version the server settled on during startup, written
	// once there, like cancelKey. Zero for a Conn built by NewConn.
	protocol ProtocolVersion

	// cancelDial is the recipe [Connect] was given, kept so a context that
	// ends mid-statement can reach the server through a second connection.
	// Nil for a Conn built by NewConn.
	cancelDial DialFunc

	// watchReg is the registration on the context of the last statement
	// watched, spareWatch a watch of it ended unfired and ready for the next
	// statement, and watching the watch armed on it now: see [ctxWatch].
	// weakSelf is what the registration reaches the connection by, made once.
	watchReg   *ctxWatch
	spareWatch *cancelWatch
	watching   atomic.Pointer[cancelWatch]
	weakSelf   weak.Pointer[Conn]

	// cancelTimeout and logger are [Config.CancelTimeout] and
	// [Config.Logger] as given, zero and nil included; [Conn.sendCancel]
	// and [Conn.log] read the defaults into them.
	cancelTimeout time.Duration
	logger        *slog.Logger

	// inTx records that a transaction is open, whether it was opened by
	// [Conn.Begin] or by a [Copier]. It exists so a second BEGIN is refused:
	// PostgreSQL answers a nested one with a warning and ignores it, and the
	// COMMIT that follows then closes a transaction its author never opened.
	inTx bool

	// txFailed records that the open block is aborted: the server answered
	// ReadyForQuery with 'E'. A COMMIT sent in that state is answered with
	// CommandComplete "ROLLBACK" and no ErrorResponse, so without this byte
	// a Commit that persisted nothing would report success.
	txFailed bool

	// txGen counts finished transactions. A [Tx] captures it and its lazy
	// Sources compare it on consumption, which turns "this stream outlived
	// its transaction" from a wrong answer into an error.
	txGen uint64

	// sending joins the goroutine that flushes the pipelined write of
	// Tx.Savepoints while the answers are read, nil otherwise. The Writer's
	// buffer is that goroutine's until it has returned, so a write the read
	// must make — refusing a copy-in it did not ask for (refuseCopyIn) —
	// waits for it first. Tx.Pipeline has such a goroutine too, but its read
	// never writes: a COPY it meets closes the connection.
	sending func() error

	// inPipeline is true while [Tx.Pipeline] has its Sync out: whatever the
	// connection drains then is answered by that one Sync, so a COPY the
	// drain meets cannot be refused (the CopyFail would wait on a Sync the
	// backend has already ignored) and breaks the connection instead.
	inPipeline bool

	// stmts is the prepared-statement cache, nil when off. See
	// [Config.StatementCacheSize] — including the two places where it loses.
	stmts *stmtCache

	// pendingParse marks a cache entry recorded by prepareFor whose Parse the
	// server has not yet acknowledged. See [Conn.settleParse].
	pendingParse bool
	pendingKey   stmtKey

	// closesSent and closesDone count the evictions prepareFor pipelined in
	// front of the current query's Parse, and how many the server confirmed.
	// See [Conn.settleParse].
	closesSent, closesDone int

	// busy guards the per-query scratch below: a second query started from
	// inside a consumer's callback would silently rewrite the buffers the
	// outer query's delivered rows point into. See [Conn.beginBusy].
	busy bool

	// rtt is the shortest round trip a batched read on this connection
	// timed, from its write to its BindComplete; zero until one did. It
	// sets how many batches the next ones keep asked for: see [depth].
	rtt time.Duration

	// readyOwed says a batched read ended with its Sync sent and the
	// ReadyForQuery that answers it still unread: see [query.oweReady]. The
	// next entry point reads it, and query.run does so after writing its own
	// query. It never changes the transaction state the connection knows:
	// only a read in a transaction of its own leaves it owed, and its
	// ReadyForQuery says 'I' whatever else comes before it.
	readyOwed bool

	// copier is the [Copier] whose COPY is open, nil when none is: from its
	// CopyInResponse to the ReadyForQuery that ends it, the copier's reader
	// goroutine owns r, and every other entry point is refused. See
	// [Conn.claim].
	copier *Copier

	// Per-query scratch, reused across queries: a connection runs one query
	// at a time, and a point-read workload otherwise pays a fresh row
	// accumulator and view slice — the row buffer alone is BatchRows-sized —
	// for every query. The batch contract already forbids retaining any of
	// it beyond the call that received it, and [Row]'s generation check turns
	// a retention that crosses into the next batch or the next query from
	// silent wrong data into a panic. Measured on the replayed-read
	// benchmarks, paired A/B against scratch allocated per query:
	// BenchmarkPGReadRows 20.5 ns/element against 51.0 and 6 allocations per
	// query against 36, BenchmarkPGPrepareHit −32%.
	//
	// The reuse protocol lives in [Conn.beginResult] and [Conn.emitRows],
	// which both query.run and readPipeline go through — it is
	// aliasing-sensitive, and two hand-rolled copies of it would drift.
	rowsScratch  RowBlock
	itemsScratch []Row
	// oidsScratch and valuesScratch lay a query's parameters out the way the
	// wire carries them, types in the Parse and values in the Bind, without
	// an allocation per query. See [Conn.declaredOIDs] and [Conn.writeBind].
	oidsScratch   []uint32
	valuesScratch [][]byte
	// cutLogged records that the current result's byte-bound cut has been
	// logged, so a wide result warns once rather than once per batch. Reset
	// by [Conn.beginResult].
	cutLogged bool
}

// beginBusy claims the connection for one result's lifetime, refusing a
// nested claim. A query started from inside a consumer's callback would
// rewrite the shared scratch, the buffers the outer query's delivered rows
// point into — silent wrong data. One boolean turns that into an immediate
// error. The caller releases with endBusy on every path out.
func (c *Conn) beginBusy() error { return c.claim(nil) }

// errCopyOpen refuses a statement while a COPY is open on the connection. It
// matches [ErrConnBusy], the family it belongs to, rather than standing as a
// sentinel of its own: the remedy is the same — finish the other
// conversation first — and the message says which one.
var errCopyOpen = fmt.Errorf("%w: a COPY is open on this connection — Close or Abort the Copier first", ErrConnBusy)

// claim is beginBusy for an entry point that may run while a COPY is open:
// owner is the [Copier] that holds it, nil everywhere else.
//
// The refusal is what keeps the COPY finishable. A statement written in
// copy-in mode does not run — the server takes it for a broken COPY and
// aborts the transaction — and its reply would be read by the copy's reader
// goroutine, which owns the connection's Reader until the COPY ends.
//
// A ReadyForQuery a batched read left owed is read here, before the caller
// writes anything; query.run alone reserves instead and reads it once its own
// query has left.
func (c *Conn) claim(owner *Copier) error {
	if err := c.reserve(owner); err != nil {
		return err
	}
	if err := c.settleReady(); err != nil {
		c.busy = false
		return err
	}
	return nil
}

// reserve is claim leaving an owed ReadyForQuery unread.
func (c *Conn) reserve(owner *Copier) error {
	// Every wire-touching entry point comes through here, so this is the one
	// place a broken connection is refused before a byte is written or read.
	if c.broken != nil {
		return c.broken
	}
	if c.copier != nil && c.copier != owner {
		return errCopyOpen
	}
	if c.busy {
		return fmt.Errorf("%w: one conversation at a time, and not from inside a consumer's callback", ErrConnBusy)
	}
	c.busy = true
	return nil
}

func (c *Conn) endBusy() { c.busy = false }

// settleReady reads the ReadyForQuery a batched read left owed, and does
// nothing when none is. What comes before it is the empty answer of the
// Executes asked for past the end, and rarely an error: the read's
// transaction of its own failing after its last row — a function the
// SELECT called whose deferred constraint fails at commit, or a statement
// timeout landing between the result and the Sync. It belongs to a read
// already reported complete, and not to the statement this connection runs
// next, so it is logged rather than returned. Only a lost connection is.
func (c *Conn) settleReady() error {
	if !c.readyOwed {
		return nil
	}
	c.readyOwed = false
	if err := c.drainToReady(); err != nil && c.broken == nil {
		c.log().LogAttrs(context.Background(), slog.LevelWarn, "postgres: a read reported complete failed after its last row",
			slog.String("error", err.Error()))
	}
	return c.broken
}

// settleOwed reads the ReadyForQuery a batched read left owed, under the
// watch its caller armed, and then reads ctx again. A ctx that ends during
// that read sends the cancellation to a backend that has no statement of
// this call to cancel — nothing of it is written yet — and the server's
// confirmation spends it; the statement written next would then run with
// its ctx over and nothing left to stop it, which every entry point's
// "a context already done abandons" excludes. So the statement is abandoned
// here, before a byte of it leaves, as it is when ctx is done on arrival.
func (c *Conn) settleOwed(ctx context.Context) error {
	if !c.readyOwed {
		return nil
	}
	if err := c.claim(nil); err != nil {
		return err
	}
	c.endBusy()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("abandoning the statement: %w", err)
	}
	return nil
}

// execBusy is exec behind the busy guard, for the simple-statement entry
// points. The guard covers every entry point, not only query.run and
// Tx.Pipeline, because the gap is not harmless: an Exec issued from inside a
// consumer's callback would go straight to the wire mid-result, and the outer
// query's reader would take the nested statement's answer for its own —
// swapped result streams, reported as ordinary rows. The internal callers that run while a query legitimately
// holds the connection (statement-cache eviction, the Copier's own
// choreography) keep using exec directly, which is why the guard lives in a
// wrapper rather than in exec itself.
func (c *Conn) execBusy(sql string) error {
	if err := c.beginBusy(); err != nil {
		return err
	}
	defer c.endBusy()
	return c.exec(sql)
}

// beginResult readies the connection's per-query scratch for a result with
// the given description, returning the accumulator and the truncated view
// slice to accumulate into.
//
// desc is a fresh slice per result, not scratch: [Row.Fields] hands it out,
// and rewriting a retained description in place would corrupt it silently
// where a fresh one leaves it stale but stable. It is one small allocation
// per query, against the accumulator's buffers — the expensive part — which
// are reused.
func (c *Conn) beginResult(desc []Field, batchRows, batchBytes int) (*RowBlock, []Row) {
	c.rowsScratch.start(desc, batchRows, batchBytes)
	c.cutLogged = false
	return &c.rowsScratch, c.itemsScratch[:0]
}

// emitRows hands the accumulated rows to deliver as one batch of row views
// and resets the accumulator. It returns the view slice — written back to the
// scratch so the next result starts from the grown capacity — and whether the
// consumer wants more. A nil or empty accumulator delivers nothing and
// reports true.
//
// The first batch of a result that the byte bound cut is logged, once: a
// result whose rows are so wide that BatchBytes closes batches before
// BatchRows is a result the caller sized for something else. ctx is the
// statement's, and serves the log alone.
func (c *Conn) emitRows(ctx context.Context, rows *RowBlock, items []Row, deliver func(sluice.Batch[Row]) bool) ([]Row, bool) {
	if rows == nil || rows.Len() == 0 {
		return items, true
	}
	if !c.cutLogged && rows.fullOnBytes() {
		c.cutLogged = true
		c.log().LogAttrs(context.WithoutCancel(ctx), slog.LevelWarn, "postgres: batch cut by its byte bound before its row limit",
			slog.Int("rows", rows.Len()),
			slog.Int("bytes", len(rows.buf)),
			slog.Int("largest_row_bytes", rows.largestRow()),
			slog.Int("batch_rows", rows.maxRows),
			slog.Int("batch_bytes", rows.maxBytes))
	}
	items = items[:0]
	for i := range rows.Len() {
		items = append(items, Row{rows: rows, idx: i, gen: rows.gen})
	}
	c.itemsScratch = items
	ok := deliver(sluice.Batch[Row]{Items: items})
	rows.reset()
	return items, ok
}

// NewConn wraps a connection whose startup exchange the caller has already
// completed — a net.Conn, a TLS connection, or anything else with the same
// shape.
//
// Use [Connect] instead unless you have a reason not to: it dials, performs
// the startup packet and authentication, and hands back the same thing —
// with cancellation, which a Conn built here does not have. NewConn is
// for a caller who has done that themselves, or who is speaking to something
// that is already past it.
//
// A Conn built this way reports nothing from [Conn.Parameter], because the
// ParameterStatus messages went past before it existed. It holds the one
// parameter it judges to the same rule as a [Connect] without
// client_encoding in its Params: a later announcement of any encoding other
// than UTF8 breaks it.
//
// cfg is read for what still applies once the startup is past:
// [Config.StatementCacheSize], [Config.MaxMessageBytes],
// [Config.CancelTimeout] and [Config.Logger], with the defaults their zero
// values name (a negative CancelTimeout too: NewConn has no error to refuse
// it with), so a connection built here differs
// from one [Connect] builds by its defaults, never by what it can be set
// to. The other fields are the startup's, already done, and are not read.
// NewConn panics on a MaxMessageBytes [Config.Validate] refuses: a value written
// in the code is a programmer's mistake.
//
// rw is read on one goroutine while it is written on another during a
// [Copier]'s COPY, as a [net.Conn] allows: the server's notices and errors
// are read while the rows go out.
func NewConn(rw io.ReadWriteCloser, cfg Config) *Conn {
	if m := cfg.MaxMessageBytes; m != 0 && (m < maxStartupMessage || m > maxMaxMessage) {
		panic(fmt.Sprintf("postgres: NewConn: Config.MaxMessageBytes %d is outside %d..%d bytes", m, maxStartupMessage, maxMaxMessage))
	}
	c := &Conn{
		rw: rw, r: pgwire.NewReaderSize(rw, readBufferSize), w: pgwire.NewWriter(rw),
		stmts: newStmtCache(defaultStatementCacheBound), logger: cfg.Logger,
	}
	switch n := cfg.StatementCacheSize; {
	case n < 0:
		c.stmts = nil
	case n > 0:
		c.stmts = newStmtCache(n)
	}
	if cfg.MaxMessageBytes != 0 {
		c.r.SetMaxMessage(cfg.MaxMessageBytes)
	}
	if cfg.CancelTimeout > 0 {
		c.cancelTimeout = cfg.CancelTimeout
	}
	return c
}

// readBufferSize is how much of the stream a connection pulls in one read.
//
// It exists because the protocol's messages are small and numerous: a result
// of twenty thousand rows is twenty thousand DataRows, and reading each one
// straight from a socket costs two system calls — one for the five-byte
// header, one for the body. Profiling a wide scan put **79% of its time in
// those calls** and 3% in decoding, which is not where anyone would have
// looked. Buffering took that scan from 33.5 ms to 13.5 ms, and a 1000-key
// `= ANY` from 1.80 ms to 0.69 ms.
//
// Every transport is read this way, not only a [net.Conn]: an ssh.Channel or
// a wrapper of the caller's own reaches a socket underneath too, and would pay
// the same two reads per message. A message that fits in the buffer is handed
// over where it lies, with no copy, which made the in-memory replay of a
// thousand rows 25% faster than reading the transport directly.
//
// Sixty-four kilobytes per connection, and a connection is already an
// expensive thing to hold.
const readBufferSize = 64 << 10

// Close closes the underlying connection, sending a Terminate first when the
// protocol position still allows it. A Conn is not safe for concurrent use:
// call Close from the goroutine that uses it, once its last stream has ended,
// and end a stream that is still running through its context.
//
// A connection that is already closed, by an earlier Close or by the package
// itself (a write that failed, a cancellation the server did not confirm, a
// context that ended), is not closed again: the call returns nil.
func (c *Conn) Close() error {
	c.dropWatch()
	if c.broken == nil {
		c.w.Terminate()
		_ = c.w.Flush() // best effort: the socket is closing either way
	}
	return c.closeRW()
}

// closeRW closes the transport once: the first call returns what the
// transport's Close says, a later one nil. It is safe from any goroutine.
func (c *Conn) closeRW() error {
	if c.rwClosed.Swap(true) {
		return nil
	}
	return c.rw.Close()
}

// Err reports the failure that broke the connection, or nil.
func (c *Conn) Err() error { return c.broken }

// Parameter returns a runtime parameter the server announced during startup —
// server_version, server_encoding, integer_datetimes, TimeZone — or the empty
// string for one it did not send.
//
// These are the server describing itself, and the values the binary codecs are
// decoded against: a client that assumes UTF-8 and microsecond timestamps can
// check here rather than assume. A Conn from [NewConn] has none of them.
//
// A parameter a statement changed is reported as the server last announced
// it. The server announces just before the ReadyForQuery that ends the
// statement, so a read that left that ReadyForQuery owed has it read here
// first: a SELECT that calls set_config is seen as soon as it returns.
//
// That read is bounded by [Config.CancelTimeout]: a server that took the
// read's Sync and does not answer in that time has the connection closed
// under it, which [Conn.Err] then reports. No cancellation is sent: there is
// no statement of this call to cancel.
func (c *Conn) Parameter(name string) string {
	if c.readyOwed && c.broken == nil {
		c.settleWithinBound()
	}
	return c.params.values[name]
}

// settleWithinBound reads the owed ReadyForQuery within [Config.CancelTimeout].
// Nothing of this call is written, so there is no statement to cancel, and a
// cancellation would only be spent on an idle backend: a timer closes the
// transport instead, which ends the read whatever the connection has (no
// recipe, no key) and whatever the server does. A connection the timer closed
// is broken, even if the read finished in the same instant.
func (c *Conn) settleWithinBound() {
	bound := c.cancelBound()
	t := time.AfterFunc(bound, func() { _ = c.closeRW() })
	_ = c.settleReady()
	if t.Stop() {
		return
	}
	// The close is ours, whether the read met it or had just finished: what
	// the read reports of it is not the cause. A break for another reason
	// stands.
	_ = c.closeRW()
	cause := fmt.Errorf("the ReadyForQuery a batched read left owed did not come within %v of being waited for, so the connection was closed", bound)
	if c.broken == nil || closedByReader(c.broken) {
		c.broken = fmt.Errorf("%w: %w", ErrConnBroken, cause)
	}
	c.log().LogAttrs(context.Background(), slog.LevelWarn, "postgres: "+cause.Error())
}

// Protocol returns the protocol version the server settled on during
// startup: [Config.MaxProtocol], or the older version a
// NegotiateProtocolVersion named in its place — [Protocol30] from any
// PostgreSQL before 18 asked for 3.2. A Conn from [NewConn] reports zero, it
// never saw a startup.
func (c *Conn) Protocol() ProtocolVersion { return c.protocol }

// Fetch says how a query asks the server for its rows: in batches, or all at
// once. The zero value, FetchAuto, decides per statement.
type Fetch uint8

const (
	// FetchAuto asks for every row at once when the statement is known to
	// fit in one batch, and in batches otherwise.
	//
	// "Known" means the statement cache remembers it: its last execution on
	// this connection was read to the end and produced at most BatchRows rows.
	// A point read, a lookup, an INSERT ... RETURNING then cost one round
	// trip, as with FetchAll, from their second execution on. A statement run
	// for the first time, one whose last result was larger, or one whose last
	// execution was stopped early or failed is fetched in batches, so a scan
	// keeps its cheap early stop. With the cache off (a negative
	// [Config.StatementCacheSize]) nothing is known and every query is fetched
	// in batches.
	//
	// # Where it loses, which is not a footnote
	//
	// A statement that usually returns a handful of rows, called with a
	// parameter for which it returns millions, **and** abandoned by its
	// consumer partway, pays once what [FetchAll] costs on an early stop: a
	// cancellation for a read outside a transaction block, the whole rest
	// drained for anything else. The statement is then known to be large and
	// fetched in batches the next time. A caller who cannot pay that once
	// sets [FetchBatches].
	FetchAuto Fetch = iota

	// FetchAll asks the server for the whole result at once, saving a round
	// trip and giving up a cheap early stop.
	//
	// # What it saves
	//
	// The batched sequence is Execute-with-a-row-limit, then Flush to make the
	// backend deliver without closing the portal, then a Sync to end the
	// sequence. That Sync is a **second round trip**, and on a result that fit
	// in one batch it buys nothing: the portal was already finished. Measured
	// on loopback, where a round trip is 130 µs, a point read cost 280 µs in
	// batches and 155 µs all at once — the difference is exactly one trip.
	//
	// A batched read of SELECT, VALUES or TABLE outside a transaction block
	// does not wait for that trip: it sends its Sync and returns, and the
	// answer is read behind whatever the connection sends next. A statement
	// that may write, and any read inside a block, still pays it, because
	// an error can follow the last row there: see the function-that-writes
	// case below.
	//
	// # What it costs
	//
	// An early stop costs more. With a row limit, a consumer that stops
	// pulling leaves the batches asked for ahead to drain — two on loopback,
	// about one round trip of the server's work further away, see BatchRows. With FetchAll the server has been told to produce
	// everything, and has to be told to stop.
	//
	// When the statement opens with SELECT, VALUES or TABLE and no
	// transaction block is open, the rest is cancelled: two batches are read
	// past the stop, the floor a batched read drains, then a [CancelRequest] goes out by the recipe [Connect]
	// was given while the read goes on to the server's query_canceled, which
	// is not reported. The stop costs those two batches, the cancellation's
	// round trips and what was in flight, not the rest of the result. A
	// cancellation the server does not confirm within [Config.CancelTimeout]
	// closes the connection, as it does for a context.
	//
	// Anything else is drained to its end: inside a transaction block,
	// because a cancellation would abort the whole block; WITH, INSERT ...
	// RETURNING, CALL, because a cancellation would roll back what reading to
	// the end commits; and on a Conn from [NewConn], which has no recipe to
	// cancel with. There, abandoning a ten-million-row result means draining
	// ten million rows to get the connection back to a known position — or
	// closing it.
	//
	// A SELECT that calls a function which writes is cancelled like any
	// SELECT, and its writes are rolled back with it where a drain would
	// have committed them. Fetched in batches outside a block, it is
	// reported complete at its last row, before its commit: a commit that
	// fails then — a deferred constraint — is logged, not returned. Run such
	// a statement in a [Tx], whose Commit reports it.
	//
	// Client memory is still bounded by BatchRows either way, because rows are
	// decoded and handed on a batch at a time and TCP stops the server when
	// nobody reads. What changes is the cost of not finishing.
	//
	// So: set it for reads whose result is small and always consumed whole,
	// when even the first execution should cost one round trip. [FetchAuto]
	// does the same from the second execution on without being told.
	FetchAll

	// FetchBatches always asks for BatchRows rows at a time, whatever the
	// statement returned before: an early stop drains the batches asked
	// for ahead — at least two, about one round trip of the server's work
	// (see the prefetch depth in the query loop) — and a read that fits in
	// one batch pays a second round trip.
	FetchBatches
)

// defaultBatchBytes is the byte bound on a batch when [QueryConfig.BatchBytes]
// is zero: the same 64 MiB as a message from the server, so the two defaults
// bound memory by one number.
const defaultBatchBytes = 64 << 20

// maxBatchBytes is the largest byte bound a batch accepts. A batch closes
// with the row that crossed its bound in it, and that row is at most
// [maxMaxMessage], so a bound of 1 GiB keeps the batch under the 2 GiB its
// int32 offsets allow: past it, RowBlock.appendRow would refuse a row the bound
// was meant to cut, not fail on.
const maxBatchBytes = 1 << 30

// batchBounds resolves a QueryConfig's row and byte bounds, zero to its
// default and anything else out of range to an error: a typo behind a
// fallback runs with a bound nobody chose and cannot be found from the
// behaviour it produces (ADR 0018).
func batchBounds(cfg QueryConfig) (rows, size int, err error) {
	rows, size = cfg.BatchRows, cfg.BatchBytes
	if rows < 0 {
		return 0, 0, fmt.Errorf("postgres: QueryConfig.BatchRows %d is negative — zero means the default, %d", rows, sluice.DefaultBatchSize)
	}
	if int64(rows) > math.MaxInt32 {
		// Execute carries the row limit as an Int32, which the server reads
		// signed and takes for "no limit" at zero and below: a larger value
		// would ask for every row, and nothing in the behaviour would point
		// back to it.
		return 0, 0, fmt.Errorf("postgres: QueryConfig.BatchRows %d is over %d, the most one Execute can ask for", rows, math.MaxInt32)
	}
	if size < 0 || size > maxBatchBytes {
		return 0, 0, fmt.Errorf("postgres: QueryConfig.BatchBytes %d is outside 1..%d bytes — zero means the default, %d", size, maxBatchBytes, defaultBatchBytes)
	}
	if rows == 0 {
		rows = sluice.DefaultBatchSize
	}
	if size == 0 {
		size = defaultBatchBytes
	}
	return rows, size, nil
}

// Param is one parameter of a statement — the value of a $1, a $2 — in the
// binary encoding the codec functions write ([pgtype.AppendInt8], [pgtype.AppendText] and
// their siblings), with its type beside it.
//
//	params := []postgres.Param{
//		{OID: pgtype.OIDInt8, Value: pgtype.AppendInt8(nil, id)},
//		{Value: pgtype.AppendText(nil, name)}, // the server infers the type
//	}
//
// A nil Value is NULL: the protocol tells a missing value from an empty one,
// and so does this. An OID of zero leaves the type to the server, which
// infers it from where the parameter appears. Inference is usually right and
// occasionally surprising: an integer literal compared against a bigint
// column can be inferred as int4, and the query then fails on a value that
// does not fit. State the OID where the type matters.
//
// The type travels with its value so the two cannot disagree in number or
// in order, which two parallel lists allowed.
type Param struct {
	OID   uint32
	Value []byte
}

// declaredOIDs returns the types a Parse of params declares, in the
// connection's scratch, valid until the next call. The protocol lets a
// frontend declare the types of a prefix of the parameters and leaves the
// rest to inference, so the declaration stops at the last nonzero OID, and a
// query that states none declares none. With the SQL text, the declared
// types name the statement in the cache.
func (c *Conn) declaredOIDs(params []Param) []uint32 {
	n := len(params)
	for n > 0 && params[n-1].OID == 0 {
		n--
	}
	oids := c.oidsScratch[:0]
	for _, p := range params[:n] {
		oids = append(oids, p.OID)
	}
	c.oidsScratch = oids
	return oids
}

// maxStmtName is the longest name prepare.go gives a statement.
const maxStmtName = "sluice_18446744073709551615"

// maxOutgoing is the bound checkBindLen holds a Bind to: the wire layer's,
// a variable so that a test can lower it.
var maxOutgoing = pgwire.MaxOutgoingMessage

// checkBindLen refuses, before anything is buffered, a Bind the wire layer
// would refuse at Flush: a parameter past what a server accepts. Found at
// Flush, the refusal comes after the statement cache and the query's state
// have moved for a batch that never leaves, and the connection is broken
// for a stream that is intact. The statement name is counted at its
// longest, so the answer does not depend on the cache.
func checkBindLen(params []Param) error {
	n := pgwire.BindLen("", maxStmtName, nil)
	for _, p := range params {
		n += 4 + len(p.Value)
	}
	if n > maxOutgoing {
		return fmt.Errorf("%w: a %d-byte Bind, over the %d bytes a server accepts in one message", pgwire.ErrOutgoingTooLarge, n, maxOutgoing)
	}
	return nil
}

// checkParseLen refuses, before anything is buffered, a Parse of sql
// declaring nParams types that the wire layer would refuse at Flush: under
// the longest statement name, its length is the text, the name, the type
// count and four bytes a type. With no parameter it bounds a simple Query's
// text too, which checkSQLText relies on.
func checkParseLen(sql string, nParams int) error {
	n := pgwire.LengthSize + len(maxStmtName) + 1 + len(sql) + 1 + 2 + 4*nParams
	if n > maxOutgoing {
		return fmt.Errorf("%w: a %d-byte statement message for a SQL text of %d bytes, over the %d bytes a server accepts in one message",
			pgwire.ErrOutgoingTooLarge, n, len(sql), maxOutgoing)
	}
	return nil
}

// writeBind queues a Bind of the unnamed portal to stmt with the values of
// params. The scratch is cleared once the values are buffered, so the
// connection does not keep the caller's bytes alive until its next query.
func (c *Conn) writeBind(stmt string, params []Param) {
	values := c.valuesScratch[:0]
	for _, p := range params {
		values = append(values, p.Value)
	}
	c.w.BindBinary("", stmt, values)
	clear(values)
	c.valuesScratch = values[:0]
}

// QueryConfig states the bounds a query runs under. They are the caller's,
// per the architecture's S1: none has a value that suits every result.
type QueryConfig struct {
	// BatchRows is how many rows a batch holds, and — because the server is
	// asked for exactly that many at a time — what bounds the rows in flight.
	// Zero means [sluice.DefaultBatchSize]; a negative value is refused.
	//
	// # Batches in flight
	//
	// The next batches are asked for before the current one reaches the
	// consumer, so the server keeps producing while the consumer works:
	// without that, every batch waits one round trip, measured at 3.0 ms of a
	// wide read's 3.5 ms gap with pgx. How many is set once per query, at the
	// end of its first batch: enough to cover one round trip of the connection
	// — the shortest it measured — in batches the size of the first, plus one,
	// and never fewer than two or more than 64. On loopback that is two; at a
	// 10 ms round trip, a wide read of 1,024-row batches keeps about twenty. A
	// statement whose portal suspended before sends that many with the query
	// itself, so its second batch is not a round trip behind its first. A
	// consumer that stops early leaves that many batches to drain, about one
	// round trip of the server's work.
	//
	// The drained batches are executed like any other: a server error in
	// them — a division by zero further down the scan — is reported by the
	// query, and inside a transaction it aborts the transaction, though the
	// consumer never asked for those rows. With a Demand set, the next batch
	// is asked for after delivery instead, one at a time, because the
	// request depends on what the consumer says once it has the batch.
	//
	// # Do not set it to exactly the number of rows you expect
	//
	// Asking for N rows from a query that returns N costs an extra round trip.
	// The server sends the N rows and then PortalSuspended, because it has
	// produced everything it was asked for and cannot know whether more
	// follow; this client then sends another Execute to be told there are
	// none. Measured on loopback, a point read with BatchRows: 1 took 405 µs
	// against 280 µs with BatchRows: 2 — one whole round trip, bought by
	// asking for one row less than you could have.
	//
	// So bound it by what memory allows, not by what the result holds. The
	// trap is gone once the statement is known to fit — [FetchAuto] then asks
	// for every row — but the first execution still falls into it.
	BatchRows int

	// BatchBytes bounds what a batch holds, in bytes: its values, and the
	// four bytes of offset each field takes, a NULL's included. BatchRows bounds
	// a batch in rows, which says nothing about its size: a thousand rows of
	// a megabyte each are a gigabyte, held until the batch is delivered — and
	// a server, pooler or man in the middle can make every row that wide. A
	// batch that reaches BatchBytes is delivered with the row that
	// crossed the bound in it, and the next row opens the next batch; nothing
	// fails, the consumer sees more and smaller batches, and [Config.Logger]
	// receives one warning per result. A single row wider than the bound
	// travels in a batch of its own — it is bounded by [Config.MaxMessageBytes] —
	// so memory per batch is at most BatchBytes plus one row.
	//
	// Zero means 64 MiB, the same default as a message from the server; a
	// negative value or one above 1 GiB is refused, the ceiling keeping a
	// batch and its last row within the 2 GiB a batch can address. The cut is on
	// this side of the wire: the server still sends BatchRows rows per round
	// trip.
	BatchBytes int

	// Fetch says whether the rows are asked for in batches of BatchRows or
	// all at once. The zero value, [FetchAuto], asks for everything when the
	// statement is known to fit in one batch, and in batches otherwise.
	Fetch Fetch

	// Demand, when set, lets the consumer tell this query what it no longer
	// needs. It is consulted once per batch — one atomic load, the mechanism
	// [pushdown] exists for — and both of its fields are pushed down:
	//
	//   - The **limit** becomes the row count of the next Execute, so the
	//     server produces exactly what is still wanted and the stream ends
	//     without draining a batch nobody asked for. The figure is the
	//     consumer's: it says how many rows it still wants, republished as it
	//     takes them. Since a limit only falls, this query also counts the
	//     rows it delivers against the last figure, and never delivers past
	//     it: a batch asked for before the limit appeared is cut to it, and
	//     the query ends where the count runs out. A demand with nothing
	//     left to want ends the query at the next batch boundary; one that
	//     wants nothing from the start sends nothing to the server at all.
	//   - The **lower bound** is bound, as it is, to the parameter KeyParam
	//     names, and the portal is re-bound: `WHERE id > $1 ORDER BY id`
	//     then resumes from the bound instead of walking the rows below it.
	//     The bound's bytes are the parameter's binary encoding — big-endian
	//     for an integer key, which is what [pushdown.AdvanceBy]'s key
	//     function produces when it encodes the key the way the wire does.
	//
	// The demand carries no column set: the SQL is the caller's, and its
	// select list already says which columns travel.
	//
	// # What the query must look like
	//
	// It is the caller's SQL that makes a bound mean "skip": the query is
	// ordered by the key, the key is unique, and the parameter KeyParam names
	// compares against it. Whether the comparison is `>` or `>=` depends on
	// who publishes the bound. [pushdown.AdvanceBy] publishes the key of the
	// last row delivered, so `>` resumes right after it; a bound published by
	// hand that names the first key still wanted takes `>=`, which is the
	// reading [pushdown.Snapshot.LowerBound] documents. The parameter's own
	// value in params stands until the first bound arrives — the floor of the
	// key space, typically.
	//
	// # What it costs
	//
	// A re-bind is a Bind and an Execute in the write the next batch's request
	// was already making — no extra round trip, by the protocol's own rule
	// that binding the unnamed portal again destroys the previous one. It
	// does start the query over from the bound, which on an index scan is one
	// seek. A publisher that advances on every batch, AdvanceBy among them,
	// therefore re-binds on every batch; that is cheap, and what makes the
	// skip real when the bound jumps ahead, but a demand nothing advances
	// costs nothing beyond the atomic load.
	//
	// While nothing moves and no limit is set, the next batches are asked
	// for ahead, as without a demand, so a distant server is not left idle
	// for a round trip per batch. A bound that moves while they are on their
	// way makes them worthless — they continue the old portal — and they are
	// read and dropped: about one round trip of the server's work, what an
	// early stop drains. A moved bound then asks for one batch, so a
	// publisher that advances on every batch pays that once per query. A
	// limit asks for one batch at a time, sized to what it still allows.
	//
	// A demand always fetches in batches, whatever [FetchAuto] knows of the
	// statement. Demand and [FetchAll] are exclusive: FetchAll asks for every
	// row at once, which is the one thing a demand is there to avoid.
	Demand *pushdown.Demand

	// KeyParam is the 1-based index of the parameter the demand's lower bound
	// replaces: 1 for `$1`. Zero means the bound is not pushed down, and only
	// the limit is. It is only read when Demand is set.
	KeyParam int

	// Tag, when set, receives the statement's command tag: an
	// UPDATE ... RETURNING read as a stream delivers its rows and leaves
	// "UPDATE 3" here, whose count [CommandTag.RowsAffected] reads. It is
	// written when the result is read to its CommandComplete, so read it
	// once the source is consumed, next to [sluice.Source.Err].
	//
	// The count is the whole result's. Read in batches, the server's own tag
	// counts only the last one — five rows in batches of two complete as
	// "UPDATE 1" — so the rows of the batches before it are added; the verb
	// is the server's.
	//
	// A query that failed, or whose consumer stopped before the last batch,
	// leaves it empty: the count is unknown, and a tag next to an error
	// would report writes the server may have rolled back.
	// Nil, the default, copies nothing, so a query that does not ask for the
	// tag pays no allocation for it.
	Tag *CommandTag

	// Columns is how many columns the program reads by position, with
	// [Row.Value] or a Scan function. How many an answer has is the server's
	// word, not the statement's: one of another width breaks the connection
	// with [ErrProtocol] before any of its rows is delivered, where reading a
	// column it does not have would panic with [IndexError]. An answer without
	// rows is judged too, and a statement that returns no result has zero
	// columns. The refusal undoes nothing: outside a transaction, a statement
	// that writes may have been committed.
	//
	// Zero checks nothing; a negative value is refused. Name the columns in the
	// statement: the width of a SELECT * changes with its table. The functions
	// sluicegen generates bind columns by name and do not need it.
	Columns int
}

// Query runs sql with the given binary parameters and returns its rows as a
// stream.
//
//	ids := ArrayParamOf(pgtype.Int8Codec(), keys) // one parameter, a thousand keys
//	src := conn.Query(ctx, "SELECT id, total FROM orders WHERE id = ANY($1)",
//	    []Param{ids}, QueryConfig{BatchRows: 1024, Columns: 2})
//	for b := range src.Stream() {
//	    for _, row := range b.Items { ... }
//	}
//	if err := src.Err(); err != nil { ... }
//
// That shape is the point of this package: a thousand keys leave as one
// parameter in one round trip, no value ever touches SQL text (architecture,
// "Security by construction"), and the rows come back as batches the rest of
// the library already knows how to operate on.
//
// The width of the answer is the one the server announces. Columns says how
// many the loop reads by position, so that an answer of another width is the
// source's error and not an [IndexError] panic in the loop: see
// [QueryConfig.Columns].
//
// # What ctx stops, and what it does not
//
// ctx is checked **once per batch** — before the query is sent, and after
// each batch is delivered. That granularity is not a compromise, it is the
// one the protocol already imposes: rows arrive in groups of BatchRows
// because Execute names a count, so a batch is the smallest unit of work
// there is to interrupt. Checking per row would add a branch to the decode
// loop and buy no earlier stop.
//
// A cancelled query **does not break the connection**. The stream ends, the
// connection is resynchronised to the next ReadyForQuery — past the batches
// already asked for, 64 at most whatever their size, or as [FetchAll]
// says for a result asked for whole — and the next query on it works.
// [sluice.Source.Err] reports ctx.Err() wrapped, so errors.Is against
// [context.Canceled] and [context.DeadlineExceeded] answers.
//
// What ctx cannot do on its own is interrupt a statement the server is still
// executing. Between sending a query and the first row, this client is
// blocked in a read and the server is doing work no context of ours reaches.
// A Conn opened by [Connect] closes that gap: a ctx that ends during that
// read opens a second connection with the same recipe and sends
// [CancelRequest], the server aborts the statement, and the stream ends with
// ctx.Err() wrapped — a round trip later rather than when the statement
// would have finished — on a connection that stays usable. When the server
// sent no key to cancel with, or does not confirm, the connection is closed
// and the stream ends with [ErrConnBroken] too: see [Connect]. A Conn built by
// [NewConn] has no recipe, and two things bound its statement, neither of
// them ctx: a server-side statement timeout, and a [CancelRequest] the
// caller sends itself.
//
// # The consumer's pull reaches the server
//
// Rows are asked for a batch at a time — Execute names the count, the server
// sends that many and suspends — so a consumer that stops pulling stops the
// server a few batches later, and memory is bounded by BatchRows rather than
// by the size of the result. A statement known to fit in one batch is the
// exception: it is asked for whole, in one round trip ([FetchAuto]). The next
// batches are asked for before the current one is delivered — as many as
// cover one round trip — so the server keeps producing while the consumer
// works and the read pays no round trip per batch (see
// [QueryConfig.BatchRows]). That is the deliberate trade: a result of ten
// million rows is readable at all, and back-pressure is real rather than a
// buffer that fills.
//
// # Errors
//
// A [github.com/mlagarrigue/sluice.Source] carries them, which is what it
// exists for (architecture, "Errors outside the stream"): a query that fails to
// start produced no row to attach an error to, and one that fails at the end
// has already produced all of them. Consume, then check [sluice.Source.Err]. A
// server error arrives as [*Error] with its SQLSTATE.
//
// An early stop is safe: the connection is resynchronised to the next
// ReadyForQuery before Query's stream returns, so the connection stays usable.
// That drain is bounded by the batches already asked for, which
// is the other reason the server is asked a batch at a time. A query fetched
// whole drains the rest of its result instead; [FetchAuto] says when that
// happens without being asked.
func (c *Conn) Query(ctx context.Context, sql string, params []Param, cfg QueryConfig) sluice.Source[Row] {
	// queryErr is what Source.Err reports. It is written by the stream below
	// and read after consumption, on the same goroutine: a Stream is
	// synchronous, so there is nothing to synchronise.
	var queryErr error

	stream := sluice.Stream[Row](func(yield func(sluice.Batch[Row]) bool) {
		// Cleared on both sides: a stream runs the query again each time it
		// is read, and a tag left by the last run must not stand for this one.
		if cfg.Tag != nil {
			*cfg.Tag = ""
		}
		queryErr = c.runQuery(ctx, sql, params, cfg, yield)
		if queryErr != nil && cfg.Tag != nil {
			*cfg.Tag = ""
		}
	})

	return sluice.NewSource(stream, func() error { return queryErr })
}

// runQuery is one execution of [Conn.Query], delivering to yield. A non-nil
// [QueryConfig.Tag] receives the statement's CommandComplete tag; nil copies
// nothing, so a streamed query pays for no tag it was not asked for.
func (c *Conn) runQuery(ctx context.Context, sql string, params []Param, cfg QueryConfig, yield func(sluice.Batch[Row]) bool) error {
	if c.broken != nil {
		return c.broken
	}
	// Checked before anything is written: a caller who has already given
	// up should cost the server nothing at all, not one wasted round trip
	// followed by a resynchronisation.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("abandoning the query before it was sent: %w", err)
	}
	if cfg.Fetch > FetchBatches {
		return fmt.Errorf("postgres: QueryConfig.Fetch %d is not FetchAuto, FetchAll or FetchBatches", cfg.Fetch)
	}
	batchRows, batchBytes, err := batchBounds(cfg)
	if err != nil {
		return err
	}
	if cfg.Columns < 0 {
		return fmt.Errorf("postgres: QueryConfig.Columns %d is negative — zero means no check", cfg.Columns)
	}
	q := &query{conn: c, ctx: ctx, batchRows: batchRows, batchBytes: batchBytes, columns: cfg.Columns, fetch: cfg.Fetch, entry: -1, tag: cfg.Tag, ahead: minAhead, allowed: -1}
	if cfg.Demand != nil {
		if cfg.Fetch == FetchAll {
			return errors.New("postgres: QueryConfig.Demand and FetchAll are exclusive")
		}
		if cfg.KeyParam < 0 || cfg.KeyParam > len(params) {
			return fmt.Errorf("postgres: QueryConfig.KeyParam %d names no parameter among %d", cfg.KeyParam, len(params))
		}
		q.demand, q.keyParam = pushdown.NewReader(cfg.Demand), cfg.KeyParam
	}
	w := c.watchCancel(ctx)
	defer w.disarm()
	queryErr := c.settleCancel(ctx, w, q.run(sql, params, yield))
	q.recordRows(queryErr)
	// Settled after the deferred resync has read to ReadyForQuery, so the
	// cache's provisional entry is confirmed or dropped on the server's
	// last word — see [Conn.settleParse] for what a kept-but-unparsed
	// entry would poison.
	if err := c.settleParse(queryErr); err != nil {
		queryErr = err
	}
	// A plan the server rejected as stale is dropped here rather than
	// retried: the retry would usually work and would hide that something
	// migrated the schema under a live connection. The entry is gone, so
	// the caller's own retry re-prepares and succeeds. The server still
	// holds the statement, so its Close is queued for that retry.
	if isStalePlan(queryErr) {
		c.forgetStatement(sql, q.oids, true)
		queryErr = fmt.Errorf("%w: %w", ErrStalePlan, queryErr)
	}
	// A statement the server says it does not hold is dropped for the
	// same reason, from the other direction: this happens on a cache hit
	// whose server-side half has vanished — a pooler's DISCARD ALL, a
	// swapped backend — and keeping the entry re-binds the dead name
	// forever. Nothing to close: the server has no statement under the
	// name. See [isMissingStatement].
	if isMissingStatement(queryErr) {
		c.forgetStatement(sql, q.oids, false)
	}
	return queryErr
}

// checkWidth refuses an answer of another width than the columns the program
// said it reads, zero for a program that said nothing. It is asked once per
// description, so the rows pay nothing for it.
func checkWidth(got, want int) error {
	if want == 0 || got == want {
		return nil
	}
	return fmt.Errorf("%w: the answer has %d columns where Columns says the program reads %d", ErrProtocol, got, want)
}

// query holds one execution's state, so Conn keeps none between calls.
type query struct {
	conn       *Conn
	ctx        context.Context
	batchRows  int
	batchBytes int
	columns    int // [QueryConfig.Columns]
	fetch      Fetch
	allRows    bool  // decided in run: every row asked for at once
	synced     bool  // the Sync went out with the query, so resync must not send another
	lastErr    error // the latest ErrorResponse readChunk met, for closedAfter: a FATAL ends the stream
	mayOwe     bool  // read to its end, the query may leave its ReadyForQuery owed: see [query.oweReady]
	stopped    bool  // the consumer stopped before the end of the result
	rows       *RowBlock
	items      []Row // reused: one Row view per row of the current batch

	// cancelOnStop says an early stop may cancel the rest of a result asked
	// for whole rather than read it, if sql only reads: see [query.resync]
	// for when. The verb is read at the stop, never on the way out.
	cancelOnStop bool
	sql          string

	// The pushdown side, nil without a QueryConfig.Demand. stmt and params
	// are kept so a bound can re-bind the portal; bound is the one last
	// bound, so a demand whose generation moved for its limit alone does not
	// re-plan. rowsWanted is the row count the next Execute asks for, and
	// allowed how many rows the limit still lets through, counted down as
	// they are delivered: -1 without a limit.
	demand     *pushdown.Reader
	keyParam   int
	stmt       string
	params     []Param
	oids       []uint32 // the types the Parse declared; see [Conn.declaredOIDs]
	bound      []byte
	rowsWanted int
	allowed    int64

	// stale says the rows arriving belong to a portal a re-bind destroyed:
	// the batches asked ahead of it, which are read and dropped until the
	// re-bind's BindComplete. held keeps the accumulator meanwhile, so the
	// DataRow case tells them apart by its nil check alone. See [query.run].
	stale bool
	held  *RowBlock

	// moved says the bound moved at the last batch boundary: until it holds
	// again, nothing is asked ahead before delivery, where the next move
	// would make it worthless.
	moved bool

	// asked counts the Executes sent whose batch has not ended yet; ahead is
	// how many a query keeps asked for, set by [depth] at its first
	// PortalSuspended. sentAt and boundAt time the round trip and
	// the first batch it is set from: the write, then the BindComplete; each
	// is zero once read, and both are for a query that times nothing.
	asked, ahead    int
	sentAt, boundAt time.Time

	// entry is the statement's place in the cache, -1 without one; rowsRead
	// counts the rows of the result and complete says it was read to its
	// CommandComplete. Together they are what [FetchAuto] knows next time.
	entry    int
	rowsRead int
	complete bool

	// tag receives the CommandComplete tag, nil when nobody asked for it;
	// suspendedRows counts the rows of the Executes the portal suspended,
	// which the server's tag does not.
	tag           *CommandTag
	suspendedRows int
}

// recordRows tells the cache how many rows this execution produced, or that
// nobody knows: an execution stopped early or failed says nothing about the
// statement's size, and must not let the next one be asked for whole.
//
// A query under a demand records nothing. Its limit and its re-bound portal
// shape the result, so its count is not the statement's.
func (q *query) recordRows(err error) {
	c := q.conn
	if q.entry < 0 || q.demand != nil || c.stmts == nil {
		return
	}
	n := -1
	if err == nil && q.complete {
		n = q.rowsRead
	}
	c.stmts.entries[q.entry].lastRows = n
}

// run executes one query and hands its rows to yield, in this order: refuse
// what cannot be written (parameter count, SQL text, bind length) and a
// demand that already wants nothing; mark the connection busy; ask the
// statement cache what to bind against and decide the fetch; write Parse,
// Bind, Describe and the first Execute in one flush; settle a ReadyForQuery
// the previous read left owed; arm the resync that puts the connection back
// at a known position on every way out; then loop, one batch per turn —
// readChunk, the context checked at the boundary, the demand read and the
// portal re-bound or the next batches asked for.
func (q *query) run(sql string, params []Param, yield func(sluice.Batch[Row]) bool) (err error) {
	c := q.conn

	// Refused before a byte is buffered: a count past uint16 would be written
	// truncated, which is stream corruption rather than an error.
	if err := pgwire.CheckParamCount(len(params)); err != nil {
		return err
	}
	if err := checkSQLText(sql); err != nil {
		return err
	}
	if err := checkBindLen(params); err != nil {
		return err
	}
	if err := checkParseLen(sql, len(params)); err != nil {
		return err
	}
	// A consumer that already wants nothing costs the server nothing: no
	// statement is prepared, no byte leaves. Checked before beginBusy so the
	// connection is not even marked.
	if q.demand != nil && q.demand.Exhausted() {
		return nil
	}
	if err := c.reserve(nil); err != nil {
		return err
	}
	defer c.endBusy()

	// The statement cache decides what gets bound against. A hit binds a
	// statement the server already parsed and planned — which is the whole
	// point, since re-parsing the same SQL for every batch measures the parser
	// rather than the transport.
	q.oids = c.declaredOIDs(params)
	stmt, needsParse, entry := c.prepareFor(sql, q.oids)
	q.entry = entry
	// The fetch is decided here, once the cache has said what it knows. A
	// statement whose last complete execution fit in one batch is asked for
	// whole: one round trip instead of two — see [FetchAuto].
	switch q.fetch {
	case FetchAll:
		q.allRows = true
	case FetchAuto:
		if entry >= 0 && q.demand == nil {
			last := c.stmts.entries[entry].lastRows
			q.allRows = last >= 0 && last <= q.batchRows
		}
	}

	// Parse, Bind, Describe and the first Execute leave together: the
	// pipelining of the architecture's "Pipelining and COPY", and the reason a
	// query costs two round trips rather than eleven. No Sync yet — Sync ends
	// the sequence, and the portal must stay open for the Executes that follow.
	if needsParse {
		c.w.Parse(stmt, sql, q.oids)
	}
	q.stmt, q.params, q.rowsWanted = stmt, params, q.batchRows
	if q.demand != nil {
		// A limit or a bound published before the first batch shapes the
		// first request: the Execute asks for what is wanted, the key
		// parameter carries the bound. Nothing to re-bind yet, so the plan
		// is folded into the one Bind that was going out anyway.
		q.replan()
	}
	c.writeBind(stmt, q.params)
	c.w.Describe('P', "")
	if q.allRows {
		// No row limit and a Sync rather than a Flush: the backend produces
		// everything and ends the sequence itself, so the answer and the
		// ReadyForQuery arrive together. One round trip instead of two — see
		// [FetchAll] for what that gives up.
		c.w.Execute("", 0)
		c.w.Sync()
		q.synced = true
		q.cancelOnStop, q.sql = !c.inTx, sql
	} else {
		c.w.Execute("", uint32(q.rowsWanted)) //nolint:gosec // G115: a caller's batch size
		q.asked = 1
		q.mayOwe = !c.inTx && readsOnly(sql)
		// Asking ahead is safe only for a portal that suspends — see the
		// PortalSuspended case of readChunk — and a statement whose portal
		// suspended before is one: the kind of portal is fixed by the
		// statement. So its Executes leave with the query, and the second
		// batch is not a round trip behind the first. A demand's limit asks
		// for nothing ahead: see [query.run].
		if entry >= 0 && q.allowed < 0 {
			if n := c.stmts.entries[entry].ahead; n > 0 {
				q.askAhead(n)
			}
		}
		q.sentAt = time.Now()
		// Without this the backend holds everything it has produced until a
		// Sync, and a Sync would close the portal the next Execute needs. See
		// [Writer.FlushMessage].
		c.w.FlushMessage()
	}
	if err := c.w.Flush(); err != nil {
		return c.writeFailed("sending the query", err)
	}
	// The previous read's ReadyForQuery, if it left one owed, is read behind
	// this query rather than in front of it: it was on its way while this
	// query travelled, so the round trip it would have cost overlaps this
	// one's.
	if err := c.settleReady(); err != nil {
		return err
	}

	// resync runs on every path out, including an early stop and a panic in
	// the consumer: a connection left mid-result would hand the next query
	// this one's rows (S10 meeting the protocol's own requirement). An error
	// the drain uncovers — typically the server aborting the statement after
	// the consumer stopped reading — becomes the query's own when nothing
	// more specific already is; swallowing it reported success for a
	// statement the server rolled back.
	defer func() {
		if c.broken != nil {
			return
		}
		// A context that has ended takes the long way: its watch may be
		// cancelling, and the paths that settle a cancellation read to the
		// ReadyForQuery.
		if err == nil && q.complete && q.mayOwe && q.ctx.Err() == nil {
			err = q.oweReady()
			return
		}
		if rerr := q.resync(); rerr != nil && err == nil {
			err = rerr
		}
	}()

	for {
		done, err := q.readChunk(yield)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		// The batch boundary, which is where cancellation lands. Returning
		// here leaves the deferred resync to put the connection back at a
		// known position, so the caller loses the query and keeps the
		// connection.
		if err := q.ctx.Err(); err != nil {
			return fmt.Errorf("abandoning the query: %w", err)
		}
		// Without a demand the next batches were asked for before this one
		// was delivered — see the PortalSuspended case of readChunk.
		if q.demand == nil {
			continue
		}
		// The demand is read here, once per batch: the consumer that has
		// just taken a batch may have said it wants nothing more — the
		// query ends, the deferred resync drains the portal — or that it
		// wants less, or from further on. A limit the delivered rows used
		// up ends the query too: the limit only falls, so nothing past it
		// can be wanted.
		if q.demand.Exhausted() || q.allowed == 0 {
			return nil
		}
		n := 1
		switch {
		case q.replan():
			// The bound moved: the unnamed portal is bound again, which
			// the protocol says destroys the suspended one, so no Sync
			// and no round trip sit between the two. The statement is
			// the same, so no Describe either — the rows keep the shape
			// the first one announced.
			//
			// The Executes already sent reach the old portal before the
			// Bind, and their rows start where it stood, below the bound
			// or ahead of where the new one starts again: either way
			// rows the consumer must not see twice or at all. They are
			// dropped whole up to the re-bind's BindComplete, which is
			// the server's own marker of where the new portal begins —
			// no row is decoded to decide, and none can slip through.
			// What that costs is the batches asked ahead, the bound an
			// early stop drains; a publisher that advances on every
			// batch pays it once, since a moved bound asks for one batch
			// and asks ahead again only once it holds.
			if q.asked > 0 {
				q.stale, q.held, q.rows = true, q.rows, nil
			}
			q.moved = true
			c.writeBind(q.stmt, q.params)
		case q.allowed >= 0:
			// A limit asks for one batch at a time, sized to what is still
			// wanted, so the server produces no row past it. Batches asked
			// before the limit appeared are still on their way; emit cuts
			// them to it, and nothing more is asked until they are in.
			if q.asked > 0 {
				continue
			}
		default:
			// Nothing moved: the demand asks ahead like a query without
			// one. After a move, this is where asking ahead resumes; from
			// then on readChunk tops up before delivery.
			q.moved = false
			if n = q.ahead - q.asked; n <= 0 {
				continue
			}
		}
		// The portal suspended with rows still to come, and the consumer is
		// still taking them: ask for the next batches. This is the pull
		// reaching the server.
		if err := q.askNext(n); err != nil {
			return err
		}
	}
}

// minAhead and maxAhead bound how many batches a query without a demand keeps
// asked for beyond the one being delivered: see [depth].
const (
	minAhead = 2
	maxAhead = 64
)

// depth is how many batches a query without a demand keeps asked for, from
// the connection's round trip and the time its first batch took to arrive:
// enough Executes that, while one travels, the server still has work queued,
// so it never idles waiting to hear of the next batch. That is one round
// trip's worth of batches, rounded up, plus the one being produced.
//
// Two is the floor, and does not do as a constant: measured on a wide read
// through a delay proxy, it matches FetchAll on loopback but is 1.6 times
// slower at a 1 ms round trip and 6.3 times at 10 ms, where the server spends
// most of each round trip waiting. A constant large enough for 10 ms would
// make every early stop on loopback drain that many batches for nothing;
// scaled by the round trip, the batches in flight stay about one round trip of
// the server's work, which is also what a stop drains. The ceiling bounds what
// a slow network and a cheap batch would otherwise ask for.
//
// The batch is the shortest first batch the statement has timed, as the round
// trip is the shortest the connection has: one sample is the server's work
// plus whatever delayed this side, and only the second varies. Timed on its
// latest read alone, the same statement on a 10 ms link was given depths
// from 11 to 31 for one result of 20 batches; a read of 98 batches was 12%
// behind FetchAll, the server idle for part of every round trip, and within
// 1% of it timed by the shortest, measured. The same depth makes a consumer
// that stops at the first batch wait 20% longer at 10 ms and 28% at 1 ms, the
// extra batches it drains: that is the round trip of the server's work it was
// meant to cost, which the shallower depth undercut.
//
// A clock that did not move — a round trip of zero — gives the floor: there
// is nothing to scale by. A batch of zero under a round trip that is not
// gives the ceiling.
func depth(rtt, batch time.Duration) int {
	switch {
	case rtt <= 0:
		return minAhead
	case batch <= 0:
		return maxAhead
	}
	n := int((rtt+batch-1)/batch) + 1
	return min(max(n, minAhead), maxAhead)
}

// askAhead buffers n Executes for the next n batches.
func (q *query) askAhead(n int) {
	for range n {
		q.conn.w.Execute("", uint32(q.rowsWanted)) //nolint:gosec // G115: a caller's batch size
	}
	q.asked += n
}

// askNext asks the suspended portal for the next n batches, in one write.
func (q *query) askNext(n int) error {
	c := q.conn
	q.askAhead(n)
	c.w.FlushMessage()
	if err := c.w.Flush(); err != nil {
		return c.writeFailed("asking for the next batch", err)
	}
	return nil
}

// replan brings the next request in line with the demand, and reports whether
// the portal must be bound again — that is, whether the lower bound moved.
//
// The limit does not need a re-bind: it becomes the row count of the next
// Execute, which the suspended portal honours as it is. Only a bound changes
// what the server would produce next, and only when KeyParam names where it
// goes. A limit below BatchRows caps the request so the server stops exactly
// where the consumer will; a snapshot is taken only when the demand's
// generation moved, so the common batch costs the atomic load and nothing
// else.
//
// The published limit counts from the consumer's position, which is never
// past the rows delivered, so it and the count [query.emit] keeps down are
// both ceilings on what is still wanted: the lower one is kept.
func (q *query) replan() (rebind bool) {
	snap, changed := q.demand.Current()
	if !changed {
		return false
	}
	if snap.Limit != pushdown.Unlimited && (q.allowed < 0 || snap.Limit < q.allowed) {
		// At least one row, never zero: Execute reads a row count of 0 as
		// every row. The callers check Exhausted first, but a Demand is
		// tightened concurrently, and a LimitTo(0) can land between that check
		// and this read. The row asked for is cut by emit, which honours
		// allowed, and the check before the next batch ends the query.
		q.allowed = snap.Limit
		q.rowsWanted = int(max(1, min(int64(q.batchRows), q.allowed)))
	}
	if q.keyParam == 0 || snap.LowerBound == nil || bytes.Equal(snap.LowerBound, q.bound) {
		return false
	}
	// The caller's slice is not written to: the bound replaces one value
	// in a copy, taken once, that the query then owns.
	if q.bound == nil {
		q.params = append([]Param(nil), q.params...)
	}
	q.bound = snap.LowerBound
	q.params[q.keyParam-1].Value = q.bound
	return true
}

// readChunk reads messages until the portal suspends or the query ends,
// yielding whatever rows accumulate. It reports whether the query is finished.
//
// One loop, one case per backend message: RowDescription starts a result,
// DataRow fills the batch and hands it over when it is full;
// PortalSuspended ends a batch of the portal and asks for the next ones
// ahead, so the server works while the consumer does; CommandComplete or
// EmptyQuery ends the result with the last batch; ErrorResponse fails it;
// the asynchronous messages (NoticeResponse, ParameterStatus,
// NotificationResponse) are routed and reading goes on; the pipeline's
// acknowledgements (ParseComplete, BindComplete, CloseComplete, NoData,
// ReadyForQuery) move its bookkeeping; a COPY response is refused, since a
// query does not start one.
func (q *query) readChunk(yield func(sluice.Batch[Row]) bool) (done bool, err error) {
	c := q.conn
	for {
		m, err := c.r.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF // the server closed mid-query
			}
			return false, c.breakConn(fmt.Errorf("reading the result: %w", err))
		}

		switch m.Type {
		case pgwire.BackendRowDescription:
			desc, err := parseRowDescription(nil, m.Body)
			if err != nil {
				// Not a broken connection. The reader framed this message
				// whole, so the position is still known and the deferred
				// resync can put the connection back — what failed is making
				// sense of a payload, which is a failed query rather than a
				// lost conversation.
				return false, err
			}
			if err := checkWidth(len(desc), q.columns); err != nil {
				return false, c.breakConn(err)
			}
			q.rows, q.items = c.beginResult(desc, q.batchRows, q.batchBytes)

		case pgwire.BackendDataRow:
			if q.rows == nil {
				if q.stale {
					continue // a row of the portal a re-bind destroyed
				}
				// A row before its description means the stream is being read
				// at the wrong offset, not that the server forgot.
				return false, c.breakConn(fmt.Errorf("%w: DataRow before any RowDescription", ErrProtocol))
			}
			if err := q.rows.appendRow(m.Body); err != nil {
				// A DataRow the reader framed whole but this package could
				// not read — a column wider than its description said, a
				// field count that disagrees — or, in the batched fetch, a
				// row past the BatchRows the Execute asked for: a server that
				// did not listen. The connection is still at a known position
				// — the message was consumed in full — so the query fails and
				// the resync recovers it. Breaking the connection here throws
				// away a working socket over one unreadable row.
				return false, err
			}
			// Full, the batch is handed on and the next row opens the next
			// one. The batched fetch waits for the PortalSuspended when the
			// row limit is what filled it — the server was told how many to
			// send, and a row past them must reach Append to be refused — but
			// the byte bound cuts on either fetch: it is this side's, and the
			// server knows nothing of it. Polling here, on the per-row loop
			// the regression gate watches, costs nothing measurable: a paired
			// A/B of BenchmarkPGReadRows reads it as noise.
			if q.rows.full() && (q.allRows || q.rows.fullOnBytes()) {
				if !q.emit(yield) {
					q.stopped = true
					return true, nil // the consumer stopped; the deferred resync tidies up
				}
			}

		case pgwire.BackendPortalSuspended:
			// Exactly batchRows rows arrived and more remain.
			q.asked--
			if q.stale {
				continue // a batch of the portal a re-bind destroyed
			}
			return q.suspended(yield)

		case pgwire.BackendCommandComplete, pgwire.BackendEmptyQuery:
			if q.stale {
				// The portal a re-bind destroyed reached its end first; the
				// Executes after this one are answered the same way.
				q.asked--
				continue
			}
			// The result is finished; what is held is the last batch. Read to
			// the end, its row count is now the statement's to remember.
			q.complete = true
			if q.tag != nil && m.Type == pgwire.BackendCommandComplete {
				// Copied: the body borrows the reader's buffer.
				*q.tag = resultTag(bytes.TrimSuffix(m.Body, []byte{0}), q.suspendedRows)
			}
			q.emit(yield)
			return true, nil

		case pgwire.BackendErrorResponse:
			serverErr, parseErr := parseError(m.Body)
			if parseErr != nil {
				return false, c.breakConn(parseErr)
			}
			// The connection is not broken by a query error — the server
			// skips to the next Sync and carries on — so the deferred resync
			// puts it back in shape and this connection stays usable.
			q.lastErr = serverErr
			return true, serverErr

		case pgwire.BackendNoticeResponse:
			// Notices are out of band and may arrive at any point. Ignored
			// here rather than surfaced: routing them belongs to a diagnostics
			// sink, not to the reader that happens to see them first.

		case pgwire.BackendParameterStatus:
			// The protocol permits one at any point in a session. This server
			// defers them to just before ReadyForQuery, but a client that
			// only tolerates them where it has seen them is relying on an
			// implementation detail to stay connected.
			if err := c.recordParameter(m.Body); err != nil {
				// A payload this package cannot read is not a lost connection:
				// the reader framed the message whole, so the position is
				// still known. Same class as an unreadable DataRow above — the
				// statement fails, the deferred resync recovers, and the
				// socket stays. drainToReady makes the same call. An
				// encoding nobody asked for is the exception: recordParameter
				// broke the connection, and the deferred resync skips it.
				return false, err
			}

		case pgwire.BackendParseComplete:
			// The acknowledgement, and one fact worth keeping: the server now
			// holds the statement, so the cache's provisional entry for it is
			// confirmed.
			c.parseCompleted()

		case pgwire.BackendCloseComplete:
			// An eviction pipelined in front of this query's Parse.
			c.closeCompleted()

		case pgwire.BackendBindComplete:
			q.bindCompleted()

		case pgwire.BackendNoData:
			// The description of a statement that returns no result.
			if err := checkWidth(0, q.columns); err != nil {
				return false, c.breakConn(err)
			}

		case pgwire.BackendReadyForQuery:
			// Can only appear here if a Sync was already outstanding, and
			// resync consumes it — but its status byte is still the server's
			// word on the transaction state.
			c.noteTxStatus(m.Body)

		case pgwire.BackendNotificationResponse:
			// LISTEN is reachable through Exec, and the docs warn a
			// notification can land just before ReadyForQuery. [Listen] opens
			// a connection of its own, and nothing consumes a notification on
			// this one, so it is discarded — but tolerated, where breaking the
			// connection would punish the caller for a message the protocol
			// allows.

		case pgwire.BackendCopyInResponse:
			// A COPY ... FROM STDIN issued through Query. CopyFail must go
			// out before the deferred resync runs: the backend ignores Sync
			// while it waits for CopyData, so without it the resync blocks
			// until the socket deadline. With it, the statement fails and the
			// connection is recovered like any other failed query. Fetched
			// whole, the query's Sync was among the ignored, and resync will
			// not send another: the refusal reads on to a position of its
			// own, with no ReadyForQuery left owed — see refuseCopyIn.
			if err := c.refuseCopyIn(q.synced); err != nil {
				return false, err
			}
			// Nothing is owed any more, so the resync sends the one Sync it
			// would have read for, and reads its answer.
			q.synced = false
			return false, errCopyFromStdin

		case pgwire.BackendCopyOutResponse:
			// A COPY ... TO STDOUT issued through Query. Failing the
			// statement — rather than breaking the connection on an unknown
			// type — leaves the deferred resync to discard the CopyData
			// stream up to the ReadyForQuery the Sync draws.
			return false, errCopyToStdout

		default:
			return false, c.breakConn(fmt.Errorf("%w: unexpected message type %q during a query", ErrProtocol, m.Type))
		}
	}
}

// suspended asks ahead and hands the batch on after a PortalSuspended of
// the live portal. It returns what readChunk returns: done when the consumer
// stopped.
func (q *query) suspended(yield func(sluice.Batch[Row]) bool) (done bool, err error) {
	c := q.conn
	// Without a demand, the next batches are asked for now, before
	// this one reaches the consumer, and at least two are kept asked
	// for: the server produces batch k+1 while the consumer works
	// through batch k, and finds the Execute for k+2 waiting when it
	// is done, so it never idles for a round trip. When a round trip
	// outlasts a batch, two are not enough for that, and the first
	// PortalSuspended sets how many: see [depth]. Asking after delivery put
	// that round trip on every batch, 3.0 ms of a 3.5 ms gap with pgx
	// on a wide read, measured; one batch ahead took back a fifth of
	// it, because the server still waited for k+1 to be read before
	// it heard of k+2, and two kept asked for but topped up after
	// delivery took back three fifths. The price is a first batch
	// that arrives one write later — 5% on its p50, measured — and
	// an early stop that drains the batches asked for.
	//
	// An Execute that reaches a portal already at its end is answered
	// with no rows and a CommandComplete, which the resync discards:
	// a portal that suspends is one the backend fetches from — a
	// SELECT, or a statement whose RETURNING rows it holds in a store
	// — and stays ready at its end. Only a portal of several queries,
	// which never suspends, is marked done and refuses a second Execute
	// (PortalRun in the backend's pquery.c). So asking ahead is safe from
	// the first PortalSuspended on, and never before it.
	//
	// A demand is timed the same way while it has no limit — a
	// limit sizes the batch below BatchRows, and a depth timed on a
	// short batch would be too deep for every full one after — and
	// tops up here too while its bound holds. Topped up after
	// delivery instead, in run, the same Executes in flight left a
	// wide read on loopback 15% behind the same read without a
	// demand, measured; topped up here, level with it. Right after
	// a move it waits for run: Executes sent now would continue a
	// portal the next move destroys, and AdvanceBy, publishing the
	// last key delivered, moves on every batch.
	if !q.boundAt.IsZero() && q.allowed < 0 {
		batch := time.Since(q.boundAt)
		var e *stmtEntry
		if q.entry >= 0 && c.stmts != nil {
			e = &c.stmts.entries[q.entry]
			if e.batch == 0 || batch < e.batch {
				e.batch = batch
			}
			batch = e.batch
		}
		q.ahead = depth(c.rtt, batch)
		if e != nil {
			e.ahead = q.ahead
		}
	}
	q.boundAt = time.Time{}
	// Executes sent with the query may already cover the depth.
	if q.demand == nil || (!q.moved && q.allowed < 0) {
		if n := q.ahead - q.asked; n > 0 {
			if err := q.askNext(n); err != nil {
				return false, err
			}
		}
	}
	more := q.emit(yield)
	q.suspendedRows = q.rowsRead
	if !more {
		q.stopped = true
		return true, nil // the consumer stopped; the deferred resync tidies up
	}
	return false, nil
}

// bindCompleted handles a BindComplete.
func (q *query) bindCompleted() {
	c := q.conn
	if q.stale {
		// The re-bind's: what follows is the new portal's.
		q.stale, q.rows, q.held = false, q.held, nil
	}
	// Expected, and the end of the round trip a batched read times.
	// The first batch is timed from here too, rather than from its
	// first DataRow, which would put a branch on every row: only the
	// description, which costs the server nothing, comes between.
	if !q.sentAt.IsZero() {
		now := time.Now()
		if d := now.Sub(q.sentAt); c.rtt == 0 || d < c.rtt {
			c.rtt = d
		}
		q.sentAt, q.boundAt = time.Time{}, now
	}
}

// emit hands the accumulated rows to the consumer as one batch and resets the
// accumulator. It reports whether the consumer wants more.
//
// Under a demand's limit, the batch is cut to the rows the limit still allows:
// batches asked ahead before the limit appeared may hold more.
func (q *query) emit(yield func(sluice.Batch[Row]) bool) bool {
	if q.rows != nil {
		if q.allowed >= 0 {
			if int64(q.rows.Len()) > q.allowed {
				q.rows.truncate(int(q.allowed))
			}
			if q.allowed -= int64(q.rows.Len()); q.allowed > 0 {
				q.rowsWanted = int(min(int64(q.batchRows), q.allowed))
			}
		}
		q.rowsRead += q.rows.Len()
	}
	items, ok := q.conn.emitRows(q.ctx, q.rows, q.items, yield)
	q.items = items
	return ok
}

// resync sends a Sync and reads to the ReadyForQuery that answers it, leaving
// the connection at a known position.
//
// Everything in between is discarded, including rows the consumer never asked
// for: they were already on their way when it stopped — the batches asked
// for ahead of delivery, and the empty answer of an Execute that reached the
// portal after its end. That is bounded by the batches asked for ahead —
// about one round trip of the server's work, see [depth] — which is the second
// reason the server is asked for a batch at a time rather than for the whole
// result.
//
// A result asked for whole has no such bound: the server was told to
// produce everything. When the consumer stopped early, the statement only
// reads and no transaction block is open, the rest is cancelled instead of
// read — once two batches' worth have been read past the stop, the floor a
// batched read drains, so a short rest costs no cancellation. The
// cancellation goes out by the recipe [Connect] was given, beside this read:
// a server blocked writing to a socket nobody reads takes no cancel, so the
// read must go on until it does. Its query_canceled is this package's own
// doing and is not reported, and the connection is handed back only once
// the server confirmed the request — a request still travelling would
// cancel the next statement instead.
func (q *query) resync() error {
	c := q.conn
	// Fetched whole, the Sync left with the query, so sending another would
	// draw a second ReadyForQuery that nothing reads — and the next query on
	// this connection would take it for its own. What is left to do is read up
	// to the one already coming.
	if !q.synced {
		c.w.Sync()
		if err := c.w.Flush(); err != nil {
			return c.writeFailedAfter(q.lastErr, "resynchronising", err)
		}
	}
	// A server error met on the way is kept rather than skipped. Discarding
	// it is not neutral: a consumer that stopped early would leave the error
	// that aborted its transaction unread here, the query would report
	// success, and every later statement would fail 25P02 with nothing
	// client-side to explain why.
	var serverErr error
	lastErr := q.lastErr // the latest ErrorResponse, for closedAfter: a FATAL ends the stream and comes last
	var cancel *cancelWatch
	// Ended on every way out, not only the two that read its outcome: left
	// running past a broken connection's return, the watch would close the
	// socket CancelTimeout after the caller has its error. A no-op once end
	// has run.
	defer func() { cancel.disarm() }()
	aheadRows, aheadBytes := q.ahead*q.batchRows, q.ahead*q.batchBytes
	for {
		m, err := c.r.Next()
		if err != nil {
			if cancel != nil {
				if cerr := cancel.end(); cerr != nil {
					// The watch closed the connection under this read: the
					// error to report is why, not the read it cut short, unless
					// the read had refused a message before the close: that
					// reason is its own, and stays beside the cancellation's.
					if refusedMessage(err) {
						_ = c.breakConn(fmt.Errorf("resynchronising: %w", err))
					}
					c.cancelUnconfirmed(q.ctx, cerr, true)
					return withoutOwnCancel(serverErr)
				}
			}
			if closed := c.closedAfter(lastErr, err); closed != nil {
				return closed
			}
			return c.breakConn(fmt.Errorf("resynchronising: %w", err))
		}
		switch m.Type {
		case pgwire.BackendDataRow:
			if q.stopped && q.cancelOnStop {
				aheadRows--
				aheadBytes -= len(m.Body)
				if aheadRows < 0 || aheadBytes < 0 {
					cancel = q.cancelRest()
				}
			}
		case pgwire.BackendReadyForQuery:
			c.noteTxStatus(m.Body)
			if cancel == nil {
				return serverErr
			}
			if cerr := cancel.end(); cerr != nil {
				c.cancelUnconfirmed(q.ctx, cerr, true)
			}
			return withoutOwnCancel(serverErr)
		case pgwire.BackendErrorResponse:
			e, parseErr := parseError(m.Body)
			if parseErr == nil {
				lastErr = e
			}
			if serverErr == nil {
				if parseErr != nil {
					serverErr = parseErr
				} else {
					serverErr = e
				}
			}
		case pgwire.BackendParseComplete:
			// Confirmed even while draining: whether the Parse completed is
			// what decides if the cache entry made for it is real — a query
			// abandoned between sending and reading would otherwise forget a
			// statement the server does hold, or worse, keep one it does not.
			c.parseCompleted()
		case pgwire.BackendCloseComplete:
			// Same reasoning for a pipelined eviction: confirmed means the
			// server released it, unconfirmed means it goes out again.
			c.closeCompleted()
		case pgwire.BackendParameterStatus:
			// Kept rather than discarded with the rest: this is where a SET's
			// announcement lands, and dropping it is what makes
			// [Conn.Parameter] report the connection's opening state forever.
			if err := c.recordParameter(m.Body); err != nil {
				// A payload this package cannot read is not a lost
				// connection: the reader framed the message whole, so the
				// position is still known and this read can carry on to the
				// ReadyForQuery it came for. Giving up here would break a
				// connection *while recovering it*, which is the one place
				// that has to succeed — the same call drainToReady makes.
				// Unless recordParameter broke it: an encoding nobody asked
				// for leaves nothing worth recovering.
				if c.broken != nil {
					return err
				}
				if serverErr == nil {
					serverErr = err
				}
			}
		default:
			// Every other type the backend defines is skipped on the way to
			// ReadyForQuery. One it does not define says the message
			// boundary is probably lost (§54.2.9), and the reader framed by
			// a length that means nothing: broken, as every other read loop
			// breaks on it.
			if !pgwire.KnownBackendType(m.Type) {
				return c.breakConn(fmt.Errorf("%w: unexpected message type %q while recovering", ErrProtocol, m.Type))
			}
		}
	}
}

// oweReady ends a read that reached its CommandComplete: the Sync goes out,
// and the ReadyForQuery that answers it is left for whatever the connection
// does next — see [Conn.settleReady]. Reading it here would cost a round trip
// at the end of every batched read, the one [FetchAll] saves by sending its
// Sync with the query: measured on a wide read through a delay proxy, at 1 and
// 10 ms.
//
// Only a read whose verb only reads, in a transaction of its own, ends this
// way. What can still fail after its CommandComplete is that transaction's
// commit, and it holds nothing a later statement depends on. In a
// transaction block, an error there would abort the block under the next
// statement with nothing on it to say why; a statement that may write would
// report success for writes its commit rolled back. Both read on to the
// ReadyForQuery. A SELECT that calls a function which writes is the case this
// lets through, and its commit failing is logged.
//
// The Sync is flushed now rather than with the next query: until it arrives,
// the server holds the read's transaction open, and with it its snapshot and
// its locks.
func (q *query) oweReady() error {
	c := q.conn
	c.w.Sync()
	if err := c.w.Flush(); err != nil {
		return c.writeFailed("resynchronising", err)
	}
	c.readyOwed = true
	return nil
}

// cancelRest sends the cancellation for the rest of a result the consumer
// stopped reading, and is called once: it returns nil, and the read goes on
// to the end, when the statement may write, when the context has already
// ended — its own watch is cancelling — or when there is no recipe or key to
// cancel with.
func (q *query) cancelRest() *cancelWatch {
	c := q.conn
	q.cancelOnStop = false
	if !readsOnly(q.sql) || q.ctx.Err() != nil || c.cancelDial == nil || !c.backendKey().Known() {
		return nil
	}
	return c.cancelNow(q.ctx)
}

// withoutOwnCancel drops the query_canceled an early stop's cancellation
// drew: the consumer asked for nothing more, and the statement only read.
func withoutOwnCancel(err error) error {
	if e, ok := errors.AsType[*Error](err); ok && e.Code == sqlstateQueryCanceled {
		return nil
	}
	return err
}

// noteTxStatus derives the connection's transaction state from ReadyForQuery's
// status byte: 'I' idle, 'T' in a transaction block, 'E' in a failed one.
//
// The byte is the protocol's own answer to a question client bookkeeping can
// only guess at — a guess that `Exec(ctx, "BEGIN")` or a SQL-level COMMIT
// desynchronises silently, after which the next Begin either nests or is
// refused for a transaction that no longer exists. §54.2.3 names this
// byte as *the* way to detect an open or failed block, so every loop that
// consumes a ReadyForQuery reads it. A body that is not the one status byte
// is tolerated rather than fatal: the callers are drains and recovery paths,
// and the message framed whole, so the position is still known.
//
// A block the byte says has ended — 'T' or 'E' before, 'I' now — ends the Tx
// that was running it, whatever statement ended it: the generation moves
// on, which Tx.check compares. Without that, a block closed through the Conn
// (Conn.Exec("COMMIT"), which its godoc provides for) or by a text passed
// to Tx.Query would leave a Tx that goes on sending — Tx.SetLocal's
// set_config would run outside any transaction and return nil. Commit and
// Rollback have moved it already, and clear inTx before their statement: they
// are not counted twice.
func (c *Conn) noteTxStatus(body []byte) {
	if len(body) == 1 {
		open := body[0] == 'T' || body[0] == 'E'
		if c.inTx && !open {
			c.txGen++
		}
		c.inTx = open
		c.txFailed = body[0] == 'E'
	}
}

// sender is the goroutine that flushes a pipelined write (Tx.Pipeline,
// Tx.Savepoints) while the caller reads the answers.
type sender struct {
	c     *Conn
	what  string // names the write in an error: "sending the pipeline"
	done  chan error
	cut   atomic.Bool // the read's side closed the socket: a failure after it is its consequence
	own   bool        // the write failed before it was cut, so for a reason of its own; set before done is sent
	timer *time.Timer // the deferred close armed by a failed write; set before done is sent
	fired chan struct{}
}

// drainGrace is how long a failed write leaves the reader before it closes
// the socket under it.
//
// A write that fails ends the connection (the Writer's position is unknown
// after a partial one), and the reader, which waits for answers that will
// not come, must be released. Closing at once would lose what the server said
// before it went: a FATAL that explains the close sits in the kernel's
// buffer, unread, and a closed socket drops it. Waiting lets the reader drain
// the buffer and see the end of the stream on its own, which on a socket
// whose peer closed it always comes. A peer that shut only its receiving
// side, or went silent, sends nothing more, and the close after this delay
// is what ends the read. The cost is that such a failure is reported this
// much later than the write's own error would have been; a second is long
// for a local buffer, short against the timeouts a silent peer is otherwise
// given. A write made on the caller's own goroutine leaves its read the same
// time (writeFailed).
const drainGrace = time.Second

// startSender flushes the Writer on its own goroutine. After any failure it
// arms the close that releases the reader, drainGrace from now; joinSender
// disarms it, or closes at once when the read has ended the connection.
func (c *Conn) startSender(what string) *sender {
	s := &sender{c: c, what: what, done: make(chan error, 1), fired: make(chan struct{})}
	go func() { s.settle(c.w.Flush()) }()
	return s
}

// settle records what a flush said: after a failure it arms the deferred
// close, then hands the result to joinSender.
func (s *sender) settle(err error) {
	if err != nil {
		s.own = !s.cut.Load()
		s.timer = time.AfterFunc(drainGrace, func() {
			_ = s.c.closeRW()
			close(s.fired)
		})
	}
	s.done <- err
}

// writeFailed settles a Flush that failed on the caller's own goroutine, the
// one that reads next: the same two ends as a pipelined write, with the read
// run here, up to the reason the server gave. A write that fails after the
// server closed the connection says nothing about why, and the reason (the
// FATAL in the kernel's buffer) is still there to be read, for drainGrace at
// most. A message the Writer itself refused never reached the wire, so there
// is nothing to wait for. Callers hold the busy guard, and no other
// goroutine reads: a Copier, whose reader runs on its own, uses
// [Copier.writeFailed].
func (c *Conn) writeFailed(what string, werr error) error {
	return c.writeFailedAfter(nil, what, werr)
}

// writeFailedAfter is writeFailed for a caller that has already read told, an
// ErrorResponse: a FATAL or PANIC among them is the reason the connection is
// ending, and is kept as one without a read.
func (c *Conn) writeFailedAfter(told error, what string, werr error) error {
	s := &sender{c: c, what: what, done: make(chan error, 1), fired: make(chan struct{})}
	s.settle(werr)
	if told != nil {
		_ = c.closedAfter(told, nil)
	}
	if c.broken == nil && !errors.Is(werr, pgwire.ErrOutgoingTooLarge) {
		c.readServersReason()
	}
	_ = c.joinSender(s)
	return c.broken
}

// readServersReason reads, and drops, what the server sent up to the end of
// the stream, and breaks the connection on a FATAL or PANIC among it: that is
// the reason the server closed. Any other end of the read leaves the
// connection unbroken, for the caller to break with its own failure. It is
// ended by the stream, or by the close a failed write armed (see sender).
func (c *Conn) readServersReason() {
	for {
		m, err := c.r.Next()
		if err != nil {
			return
		}
		if m.Type != pgwire.BackendErrorResponse {
			continue
		}
		if e, perr := parseError(m.Body); perr == nil && c.closedAfter(e, nil) != nil {
			return
		}
	}
}

// stopTimer disarms the deferred close, and when it has already started
// waits for it to finish: it must not run after the call has returned, on a
// connection that is good again.
func (s *sender) stopTimer() {
	if s.timer != nil && !s.timer.Stop() {
		<-s.fired
	}
}

// joinSender waits for the sender to return what Flush said, and settles
// which of the two ends is the cause of a broken connection. A read that broke
// the connection first closes the socket under the sender: a server that
// stopped reading leaves Flush blocked on a full send buffer — on any
// transport, and at once on an unbuffered one — and nothing else would
// release it, whatever ctx says, since a ctx that cannot end or a Conn with no
// recipe arms no watch. Callers hold the busy guard.
//
// The two errors are not equals:
//   - a write that failed on the close the read made stands for nothing: the
//     read's reason (ErrMessageTooLarge, ErrProtocol, a COPY met in a
//     pipeline, the server's FATAL) alone is the cause, and nil is returned;
//   - a server that said why it was closing is the cause, whatever the write
//     met after: a reset or a broken pipe is that close seen from the other
//     side, and nil is returned;
//   - a write that failed of its own accord closed the socket under the
//     read, whose error is then that close, and the write's error replaces it;
//   - a write that met a close made elsewhere (the cancellation watch's) while
//     the read had broken the connection for a reason of its own adds nothing
//     to that reason, and nil is returned;
//   - a write that failed of its own accord while the read had broken the
//     connection for another reason keeps both, and errors.Is finds each.
//
// Whatever is returned is c.broken.
func (c *Conn) joinSender(s *sender) error {
	readerBroke := c.broken != nil
	if readerBroke {
		s.cut.Store(true)
		_ = c.closeRW()
	}
	sendErr := <-s.done
	s.stopTimer()
	var told *serverClosed
	switch {
	case sendErr == nil, !s.own && closedByReader(sendErr):
		return nil
	case errors.As(c.broken, &told):
		return nil
	case !readerBroke || closedByReader(c.broken):
		c.broken = fmt.Errorf("%w: %s: %w", ErrConnBroken, s.what, sendErr)
	case closedByReader(sendErr):
		return nil
	default:
		c.broken = fmt.Errorf("%w; %s had failed too: %w", c.broken, s.what, sendErr)
	}
	return c.broken
}

// breakConn records why the connection can no longer be used and returns that
// reason, so a caller cannot keep going by ignoring one error.
func (c *Conn) breakConn(cause error) error {
	if c.broken == nil {
		if errors.Is(cause, pgwire.ErrMessageTooLarge) {
			// The one break the caller can configure away, so the error
			// names the field rather than leaving a number to look up. Only
			// the read side: ErrOutgoingTooLarge is a bound no setting moves.
			cause = fmt.Errorf("%w; Config.MaxMessageBytes raises the limit", cause)
		}
		c.broken = fmt.Errorf("%w: %w", ErrConnBroken, cause)
	}
	return c.broken
}

// serverClosed is a connection the server ended after saying why: a FATAL or
// PANIC ErrorResponse — an administrator's termination (57P01), an idle
// session timeout (57P05), an idle-in-transaction one (25P03) — then the
// close. The read that met the close is not the cause; the message before it
// is, and errors.As finds it under ErrConnBroken.
type serverClosed struct{ server *Error }

func (e *serverClosed) Error() string { return "connection closed by the server: " + e.server.Error() }
func (e *serverClosed) Unwrap() error { return e.server }

// refusedMessage reports a read that failed on a message the client refused
// (over the bound, malformed, out of place), which is a reason of its own, as
// opposed to the end of the stream or a transport failure.
func refusedMessage(err error) bool {
	return errors.Is(err, ErrMessageTooLarge) || errors.Is(err, ErrProtocol) || errors.Is(err, ErrMalformedMessage)
}

// closedAfter breaks the connection on a read that failed after serverErr was
// received, keeping the server's reason when it announced the close: a FATAL
// or PANIC is never dropped. The read that follows it ended the stream, one
// way or another (EOF, a reset, our own close), and that is no cause of its
// own; only a message the client refused (over the bound, malformed, out of
// place) is one, and is kept beside it. It returns nil when serverErr
// announced no close, and the caller reports the read's failure itself.
func (c *Conn) closedAfter(serverErr, readErr error) error {
	var e *Error
	if !errors.As(serverErr, &e) || (e.Severity != "FATAL" && e.Severity != "PANIC") {
		return nil
	}
	told := &serverClosed{server: e}
	if refusedMessage(readErr) {
		return c.breakConn(fmt.Errorf("%w; the read after it failed too: %w", told, readErr))
	}
	return c.breakConn(told)
}
