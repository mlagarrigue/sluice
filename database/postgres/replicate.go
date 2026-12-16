package postgres

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// ReplicationConfig says which changes [Replicate] streams and how.
type ReplicationConfig struct {
	// Slot is the logical replication slot to stream from, created with the
	// pgoutput plugin: SELECT pg_create_logical_replication_slot('name',
	// 'pgoutput'). Required. The slot is the caller's to create and drop: it
	// holds the server's write-ahead log for as long as it exists, and that
	// deserves to be a visible step rather than a side effect.
	Slot string

	// Publications names the publications whose tables are streamed
	// (CREATE PUBLICATION). At least one is required. A name, like Slot,
	// is at most 63 bytes, where PostgreSQL truncates one.
	Publications []string

	// Start is the position to stream from. Zero means the slot's
	// confirmed_flush_lsn, which is where the server starts anyway when Start
	// is lower: a stream resumes after the last position acknowledged.
	Start LSN

	// BatchChanges is the most changes one batch holds. Zero means
	// [sluice.DefaultBatchSize]; a negative value is refused. A batch also
	// ends as soon as the next message is not already received, so a
	// change is never held back waiting for the one after it. A Truncate,
	// one Change per relation it names, is split across batches when it
	// names more than the batch has room for.
	BatchChanges int

	// BatchBytes bounds what one batch keeps, in bytes: the message
	// payloads, and the [Value] each decoded column takes, a NULL's or an
	// unchanged one's included. Zero means 64 MiB, the default of [QueryConfig.BatchBytes]; a negative
	// value, or one above its ceiling of 1 GiB, is refused.
	//
	// It is the bound that makes a batch end: the values a change carries
	// borrow the payload they were decoded from, so the batch holds every
	// payload it has read. The message that crosses it is kept and the
	// batch closes after it, as with QueryConfig.BatchBytes, so a batch
	// holds at most BatchBytes plus one message. Without it a server could
	// grow that store without ever producing a change — a Relation carries
	// none, and one redescribing a relation already known costs the table
	// nothing new — and the batch, holding nothing, would never close; a
	// batch that reaches the bound without a change closes empty, and the
	// stream goes on.
	BatchBytes int

	// StatusInterval is how often, at most, the position acknowledged
	// through [Replication.Ack] is reported to the server. Zero means ten
	// seconds, the server's own wal_receiver_status_interval; a negative
	// value is refused. The position is also reported whenever the server
	// asks for a reply, and when the stream stops.
	StatusInterval time.Duration

	// MaxRelations is the most distinct relations the stream keeps
	// described: each table the publications hold, each partition of a
	// partitioned one. A server that describes one more is refused with
	// [ErrProtocol] rather than followed into memory. Zero means 16,384;
	// a negative value, or one above 1,048,576, is refused. The relation
	// table's byte budget is 4 KiB per relation allowed — 64 MiB at the
	// default — so that a raised count is not stopped by the bytes first.
	MaxRelations int
}

// defaultStatusInterval is [ReplicationConfig.StatusInterval] when zero.
const defaultStatusInterval = 10 * time.Second

// Replication is a logical replication connection streaming one slot's
// changes. [Replicate] opens it, [Replication.Changes] reads it, and
// [Replication.Ack] tells the server what has been processed.
type Replication struct {
	c          *Conn
	batch      int
	batchBytes int
	interval   time.Duration

	// acked is the highest position the consumer acknowledged; sent is the
	// one last reported to the server, and sentAt when. serverEnd is the end
	// of WAL the server last announced (ServerWALEnd).
	acked     atomic.Uint64
	serverEnd atomic.Uint64
	sent      LSN
	sentAt    time.Time

	started atomic.Bool
	done    bool // the server left copy mode, or the stream stopped
	err     error

	dec replDecoder

	// The batch's storage, reused: arena holds the message payloads the
	// values borrow, in chunks that never move once written.
	arena   [][]byte
	chunk   int
	changes []Change
	spans   []tupleSpans
	vals    []Value
	scratch []byte
	// carry holds the changes past BatchChanges that the last batch's final
	// message brought — only a Truncate brings more than one — for the next
	// batch to open with. They hold no tuple, so nothing of the arena.
	carry []Change
	// kept is the payload bytes this batch has copied into the arena, the
	// figure BatchBytes bounds; arenaKeep decides when an oversized arena goes
	// back.
	kept      int
	arenaKeep retention
}

// Replicate opens a logical replication connection and starts streaming the
// slot's changes with the pgoutput plugin, values in binary.
//
// The connection is opened as [Connect] opens one — dial, cfg and ctx mean
// the same — with replication=database added to the startup packet, which is
// the only way this package opens one: Params may not carry it. The role
// needs the REPLICATION attribute, and the server wal_level = logical.
//
// The stream keeps a table of the relations the server describes, to decode
// the changes that name them, and the table is bounded: past 16,384
// distinct relations, or 64 MiB of names and columns, the server is refused
// with [ErrProtocol]. A publication of ordinary shape stays far under both:
// a thousand tables of a hundred columns cost under 6 MiB, and 16,384 tables
// of thirty columns about 28 MiB.
//
// Changes arrive at least once. The server holds every change the consumer
// has not acknowledged through [Replication.Ack], and a stream that stops
// and starts again resumes after the last acknowledged position; what came
// after it is delivered again.
func Replicate(ctx context.Context, dial DialFunc, cfg Config, rcfg ReplicationConfig) (*Replication, error) {
	sql, err := startReplicationSQL(rcfg)
	if err != nil {
		return nil, err
	}
	batch := rcfg.BatchChanges
	if batch == 0 {
		batch = sluice.DefaultBatchSize
	}
	batchBytes := rcfg.BatchBytes
	if batchBytes == 0 {
		batchBytes = defaultBatchBytes
	}
	interval := rcfg.StatusInterval
	if interval == 0 {
		interval = defaultStatusInterval
	}
	cfg.replication = true
	c, err := Connect(ctx, dial, cfg)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.rw.Close() })
	err = c.startReplication(sql)
	if !stop() {
		err = fmt.Errorf("postgres: starting replication: %w", context.Cause(ctx))
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	r := &Replication{
		c: c, batch: batch, batchBytes: batchBytes, interval: interval, sent: rcfg.Start, sentAt: time.Now(),
		dec: replDecoder{maxRelations: rcfg.MaxRelations},
	}
	r.acked.Store(uint64(rcfg.Start))
	return r, nil
}

// startReplicationSQL builds the START_REPLICATION command, refusing a
// configuration it cannot express before anything is dialled.
func startReplicationSQL(rc ReplicationConfig) (string, error) {
	if rc.Slot == "" {
		return "", errors.New("postgres: ReplicationConfig.Slot is empty — the slot is created by the caller, with pg_create_logical_replication_slot")
	}
	if err := checkNameLength("ReplicationConfig.Slot", rc.Slot); err != nil {
		return "", err
	}
	if len(rc.Publications) == 0 {
		return "", errors.New("postgres: ReplicationConfig.Publications is empty — pgoutput streams the tables of at least one publication")
	}
	if rc.BatchChanges < 0 {
		return "", fmt.Errorf("postgres: ReplicationConfig.BatchChanges %d is negative — zero means %d", rc.BatchChanges, sluice.DefaultBatchSize)
	}
	if rc.BatchBytes < 0 || rc.BatchBytes > maxBatchBytes {
		return "", fmt.Errorf("postgres: ReplicationConfig.BatchBytes %d is outside 1..%d bytes — zero means the default, %d", rc.BatchBytes, maxBatchBytes, defaultBatchBytes)
	}
	if rc.StatusInterval < 0 {
		return "", fmt.Errorf("postgres: ReplicationConfig.StatusInterval %v is negative — zero means %v", rc.StatusInterval, defaultStatusInterval)
	}
	if rc.MaxRelations < 0 || rc.MaxRelations > maxReplicationRelationsCeiling {
		return "", fmt.Errorf("postgres: ReplicationConfig.MaxRelations %d is outside 1..%d — zero means %d", rc.MaxRelations, maxReplicationRelationsCeiling, maxReplicationRelations)
	}
	pubs := make([]string, len(rc.Publications))
	for i, p := range rc.Publications {
		if p == "" {
			return "", errors.New("postgres: ReplicationConfig.Publications holds an empty name")
		}
		if err := checkNameLength("ReplicationConfig.Publications", p); err != nil {
			return "", err
		}
		pubs[i] = quoteIdent(p)
	}
	sql := "START_REPLICATION SLOT " + quoteIdent(rc.Slot) + " LOGICAL " + rc.Start.String() +
		" (proto_version '1', publication_names " + quoteLiteral(strings.Join(pubs, ",")) + ", binary 'true')"
	if err := checkSQLText(sql); err != nil {
		return "", err
	}
	return sql, nil
}

// maxIdentifierBytes is where PostgreSQL truncates an identifier:
// NAMEDATALEN − 1 bytes.
const maxIdentifierBytes = 63

// checkNameLength refuses a name the server would truncate: two names that
// differ only past the 63rd byte would silently become one — two LISTEN
// channels one subscription — which validIdentifier refuses for a savepoint
// for the same reason. field is the configuration field, for the message.
func checkNameLength(field, name string) error {
	if len(name) > maxIdentifierBytes {
		return fmt.Errorf("postgres: %s holds %q, %d bytes; PostgreSQL truncates a name at %d, so two that differ after that would silently become one", field, name, len(name), maxIdentifierBytes)
	}
	return nil
}

// quoteIdent writes name as a quoted identifier, its case and characters kept.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// quoteLiteral writes s as a standard string constant.
func quoteLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// startReplication sends START_REPLICATION and reads until the server enters
// copy mode or refuses.
func (c *Conn) startReplication(sql string) error {
	c.w.Query(sql)
	if err := c.w.Flush(); err != nil {
		return c.writeFailed("starting replication", err)
	}
	for {
		m, err := c.r.Next()
		if err != nil {
			return c.breakConn(err)
		}
		switch m.Type {
		case pgwire.BackendCopyBothResponse:
			return nil
		case pgwire.BackendErrorResponse:
			e, perr := parseError(m.Body)
			if perr != nil {
				return c.breakConn(perr)
			}
			// The server follows its refusal with ReadyForQuery; the
			// connection is closed by the caller either way.
			return e
		case pgwire.BackendParameterStatus:
			// Recorded as every read loop here records it: a client_encoding
			// nobody asked for ends the connection (recordParameter) rather
			// than have text values read as UTF-8.
			if err := c.recordParameter(m.Body); err != nil {
				return c.breakConn(err)
			}
		case pgwire.BackendNoticeResponse:
		default:
			return c.breakConn(fmt.Errorf("%w: message %q while starting replication", ErrProtocol, m.Type))
		}
	}
}

// Ack declares every change before lsn processed, so that the server may
// release the write-ahead log it holds for them and a later stream resumes
// there. Hand it a Commit's EndLSN once the transaction is processed. A
// position lower than one already acknowledged is ignored. Ack is safe to call
// from any goroutine; the position reaches the server with the next status
// report.
func (r *Replication) Ack(lsn LSN) {
	for {
		cur := r.acked.Load()
		if uint64(lsn) <= cur || r.acked.CompareAndSwap(cur, uint64(lsn)) {
			return
		}
	}
}

// Changes streams the slot's changes, one batch at a time, until the consumer
// stops or ctx ends. It may be called once.
//
// The stream is pulled: while the consumer works on a batch, nothing is read
// and the server waits. A batch held longer than the server's
// wal_sender_timeout (a minute by default) leaves its keepalives unanswered,
// and the server closes the connection.
//
// When the consumer stops, the acknowledged position is reported, copy mode
// is left and the connection is ready to close. When ctx ends, the connection
// is closed at once and Err reports why; the slot resumes, either way, after
// the last position the server was told.
func (r *Replication) Changes(ctx context.Context) sluice.Source[Change] {
	if !r.started.CompareAndSwap(false, true) {
		return sluice.NewSource[Change](nil, func() error {
			return errors.New("postgres: Replication.Changes called twice — a slot is streamed once per connection")
		})
	}
	stream := func(yield func(sluice.Batch[Change]) bool) {
		stop := context.AfterFunc(ctx, func() { _ = r.c.rw.Close() })
		defer func() {
			if !stop() && r.err == nil {
				r.err = context.Cause(ctx)
			}
		}()
		for !r.done || len(r.carry) > 0 {
			b, err := r.readBatch()
			if err != nil {
				r.err = err
				if ctx.Err() != nil {
					r.err = fmt.Errorf("postgres: replication stopped: %w", context.Cause(ctx))
				}
				return
			}
			if len(b.Items) > 0 && !yield(b) {
				if !r.done {
					r.err = r.finish()
				}
				return
			}
			if r.done {
				// The server left copy mode: nothing more may be sent in
				// it, and what a Truncate carried past the last batch's
				// bound is all that is left to yield.
				continue
			}
			if err := r.report(false); err != nil {
				r.err = err
				return
			}
		}
	}
	return sluice.NewSource(sluice.Stream[Change](stream), func() error { return r.err })
}

// Close closes the connection. Call it once the stream has ended.
func (r *Replication) Close() error { return r.c.Close() }

// ServerWALEnd is the end of WAL the server last announced, in a WAL data
// message or a keepalive; zero before the first. Its distance to the
// position the consumer acknowledged ([Replication.Ack]) is how far behind
// the consumer is — the figure an operator of logical replication watches.
// It may be read from any goroutine while the stream runs.
func (r *Replication) ServerWALEnd() LSN { return LSN(r.serverEnd.Load()) }

// readBatch reads until a batch is full, or holds something and the next
// message is not already received.
func (r *Replication) readBatch() (sluice.Batch[Change], error) {
	r.changes, r.spans, r.vals = r.changes[:0], r.spans[:0], r.vals[:0]
	r.resetArena()
	r.changes = append(r.changes, r.carry...)
	for range r.carry {
		r.spans = append(r.spans, tupleSpans{})
	}
	r.carry = r.carry[:0]
	for !r.done && len(r.changes) < r.batch && r.kept < r.batchBytes &&
		(len(r.changes) == 0 || r.c.r.Buffered()) {
		m, err := r.c.r.Next()
		if err != nil {
			return sluice.Batch[Change]{}, r.c.breakConn(err)
		}
		switch m.Type {
		case pgwire.BackendCopyData:
			if err := r.copyData(m.Body); err != nil {
				return sluice.Batch[Change]{}, r.c.breakConn(err)
			}
		case pgwire.BackendCopyDone:
			// The server ended the stream on its own (a timeline switch, a
			// shutdown); what follows is its CommandComplete and
			// ReadyForQuery.
			r.done = true
			r.c.w.Message(pgwire.FrontendCopyDone, nil)
			if err := r.c.w.Flush(); err != nil {
				return sluice.Batch[Change]{}, r.c.writeFailed("ending the stream", err)
			}
			if err := r.drain(); err != nil {
				return sluice.Batch[Change]{}, err
			}
			return r.materialize(), nil
		case pgwire.BackendErrorResponse:
			e, perr := parseError(m.Body)
			if perr != nil {
				return sluice.Batch[Change]{}, r.c.breakConn(perr)
			}
			return sluice.Batch[Change]{}, r.c.breakConn(e)
		case pgwire.BackendParameterStatus:
			// See startReplication: the text values of a TupleData ('t') are read as
			// UTF-8, so an encoding change mid-stream ends it.
			if err := r.c.recordParameter(m.Body); err != nil {
				return sluice.Batch[Change]{}, r.c.breakConn(err)
			}
		case pgwire.BackendNoticeResponse:
		default:
			return sluice.Batch[Change]{}, r.c.breakConn(fmt.Errorf("%w: message %q during replication", ErrProtocol, m.Type))
		}
	}
	// A batch that reached BatchBytes without a change closes empty, the
	// message that crossed the bound kept, as QueryConfig.BatchBytes keeps
	// the row that crosses its own. pgoutput sends a table's Relation
	// before its first change, and a Relation wider than a small bound is
	// conformant: refusing the changeless batch broke such a stream. The
	// empty batch is not yielded (Changes), the position is reported, and
	// the next batch starts with a fresh arena, so a server that only ever
	// sends changeless messages costs one batch's bound at a time, as
	// keepalives would.
	return r.materialize(), nil
}

// resetArena empties the batch's payload store, keeping its chunks for the
// next batch — unless [retention] gives them back, in which case the next
// batch starts small.
func (r *Replication) resetArena() {
	held := 0
	for _, c := range r.arena {
		held += cap(c)
	}
	if r.arenaKeep.giveBack(held > rowsRetainBytes, r.kept <= rowsRetainBytes) {
		r.arena = nil
	}
	r.chunk, r.kept = 0, 0
	if len(r.arena) > 0 {
		r.arena[0] = r.arena[0][:0]
	}
}

// copyData handles one CopyData of the replication stream: WAL data, which
// carries one pgoutput message, or a keepalive.
func (r *Replication) copyData(p []byte) error {
	if len(p) == 0 {
		return fmt.Errorf("%w: empty CopyData during replication", ErrProtocol)
	}
	switch p[0] {
	case 'w':
		if len(p) < 25 {
			return fmt.Errorf("%w: XLogData of %d bytes", ErrProtocol, len(p))
		}
		at := LSN(binary.BigEndian.Uint64(p[1:9]))
		r.serverEnd.Store(binary.BigEndian.Uint64(p[9:17]))
		var err error
		decoded := len(r.vals)
		r.changes, r.spans, r.vals, err = r.dec.decode(r.keep(p[25:]), at, r.changes, r.spans, r.vals)
		// The batch also holds a Value per column decoded, NULL or
		// unchanged ones included, which carry no payload: counted on the
		// payloads alone, wide rows of NULLs never reached BatchBytes.
		r.kept += (len(r.vals) - decoded) * valueBytes
		return err
	case 'k':
		if len(p) != 18 {
			return fmt.Errorf("%w: keepalive of %d bytes", ErrProtocol, len(p))
		}
		r.serverEnd.Store(binary.BigEndian.Uint64(p[1:9]))
		if p[17] == 1 {
			return r.report(true)
		}
		return nil
	}
	return fmt.Errorf("%w: CopyData %q during replication", ErrProtocol, p[0])
}

// valueBytes is what one decoded column costs a batch, unsafe.Sizeof(Value{})
// on a 64-bit platform (TestValueBytesIsTheSizeOfAValue): its status and the
// slice header of its data.
const valueBytes = 32

// arenaChunk is the size of one arena chunk; a payload larger than it gets a
// chunk of its own.
const arenaChunk = 64 << 10

// keep copies a payload into the batch's arena, where it stays put until the
// next batch: the values decoded from it borrow it.
func (r *Replication) keep(p []byte) []byte {
	r.kept += len(p)
	for r.chunk < len(r.arena) {
		c := r.arena[r.chunk]
		if cap(c)-len(c) >= len(p) {
			r.arena[r.chunk] = append(c, p...)
			return r.arena[r.chunk][len(c) : len(c)+len(p) : len(c)+len(p)]
		}
		r.chunk++
		if r.chunk < len(r.arena) {
			r.arena[r.chunk] = r.arena[r.chunk][:0]
		}
	}
	r.arena = append(r.arena, make([]byte, 0, max(arenaChunk, len(p))))
	r.arena[r.chunk] = append(r.arena[r.chunk], p...)
	return r.arena[r.chunk][:len(p):len(p)]
}

// materialize points each change at its tuples, now that the value slab no
// longer grows.
func (r *Replication) materialize() sluice.Batch[Change] {
	// The count is compared between messages, and one pgoutput Truncate
	// adds a Change per relation it names: a batch one short of
	// BatchChanges took a Truncate of two hundred tables whole, two
	// hundred past the bound its documentation gives as the maximum. What
	// passes the bound waits for the next batch, which opens with it.
	if len(r.changes) > r.batch {
		r.carry = append(r.carry[:0], r.changes[r.batch:]...)
		r.changes, r.spans = r.changes[:r.batch], r.spans[:r.batch]
	}
	for i, sp := range r.spans {
		if sp.hasOld {
			r.changes[i].Old = Tuple(r.vals[sp.old[0]:sp.old[1]:sp.old[1]])
		}
		if sp.hasNew {
			r.changes[i].New = Tuple(r.vals[sp.new[0]:sp.new[1]:sp.new[1]])
		}
	}
	return sluice.Batch[Change]{Items: r.changes}
}

// report sends a standby status update when the acknowledged position moved
// and the interval passed, or when force is set.
func (r *Replication) report(force bool) error {
	acked := LSN(r.acked.Load())
	if !force && (acked == r.sent || time.Since(r.sentAt) < r.interval) {
		return nil
	}
	now := time.Now()
	b := append(r.scratch[:0], 'r')
	for range 3 { // written, flushed, applied: all the acknowledged position
		b = binary.BigEndian.AppendUint64(b, uint64(acked))
	}
	b = binary.BigEndian.AppendUint64(b, uint64(now.UnixMicro()-pgEpochMicros)) //nolint:gosec // G115: a clock after 2000
	b = append(b, 0)
	r.scratch = b
	r.c.w.Message(pgwire.FrontendCopyData, b)
	if err := r.c.w.Flush(); err != nil {
		return r.c.writeFailed("sending a standby status update", err)
	}
	r.sent, r.sentAt = acked, now
	return nil
}

// finish reports the acknowledged position, leaves copy mode and reads until
// the connection is ready for the next command.
func (r *Replication) finish() error {
	r.done = true
	if err := r.report(true); err != nil {
		return err
	}
	r.c.w.Message(pgwire.FrontendCopyDone, nil)
	if err := r.c.w.Flush(); err != nil {
		return r.c.writeFailed("ending the stream", err)
	}
	return r.drain()
}

// drain reads what the server sends after copy mode ends — WAL it had sent
// before it saw our CopyDone, its own CopyDone, CommandComplete — up to
// ReadyForQuery.
func (r *Replication) drain() error {
	for {
		m, err := r.c.r.Next()
		if err != nil {
			return r.c.breakConn(err)
		}
		switch m.Type {
		case pgwire.BackendReadyForQuery:
			return nil
		case pgwire.BackendErrorResponse:
			e, perr := parseError(m.Body)
			if perr != nil {
				return r.c.breakConn(perr)
			}
			return e
		case pgwire.BackendParameterStatus:
			if err := r.c.recordParameter(m.Body); err != nil {
				return r.c.breakConn(err)
			}
		case pgwire.BackendCopyData, pgwire.BackendCopyDone, pgwire.BackendCommandComplete,
			pgwire.BackendNoticeResponse, pgwire.BackendRowDescription, pgwire.BackendDataRow:
		default:
			return r.c.breakConn(fmt.Errorf("%w: message %q while leaving replication", ErrProtocol, m.Type))
		}
	}
}
