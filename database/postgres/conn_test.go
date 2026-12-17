package postgres

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/internal/pgwire"
	"github.com/mlagarrigue/sluice/pushdown"
)

// fakeServer scripts a backend: it hands out prepared responses and records
// what the client sent, so a whole conversation is deterministic and needs no
// database. Every message the client writes is parsed back with this package's
// own reader, which is what makes "what did we send" an assertion rather than
// a hex dump.
type fakeServer struct {
	responses [][]byte // one chunk per point at which the client asked to be answered
	sent      bytes.Buffer
	pos       int
	readBuf   bytes.Buffer
	writeErr  error
	writes    int // Write calls: one per flush of the client's buffer
	closed    bool

	// scanned and triggers track the one thing a script would otherwise get
	// wrong for free: see errNotAsked.
	scanned  int
	triggers int

	// mu guards everything above, because a client may send and read on two
	// goroutines at once — Tx.Pipeline does — exactly as it may on a socket.
	// asked is closed and replaced by every Write, so a Read that found
	// nothing to deliver can wait for the client to ask instead of
	// complaining at once; see Read.
	mu    sync.Mutex
	asked chan struct{}
}

// askWait bounds how long a Read waits for the client to send something a
// backend answers. A client that sends on another goroutine asks within
// microseconds; a script that reads before asking is a bug, reported as
// errNotAsked once this has elapsed rather than as a hang.
const askWait = time.Second

// errNotAsked reports a script read from before the client asked to be
// answered.
//
// This exists because its absence cost a connector that could not run a single
// query. A real backend buffers everything an extended-query sequence produces
// and delivers it only on Sync or Flush; a script that answers whenever it is
// read from agrees with a client that never asks, and the disagreement only
// shows up against a server — where it is not a wrong answer but a hang until
// whichever deadline expires first.
//
// It is the handover's complaint about scripted servers made false in the one
// place it demonstrably bit: the script now disagrees.
var errNotAsked = errors.New("fakeServer: read before the client sent anything that makes a backend deliver (Sync, Flush, Query, CopyDone or CopyFail)")

func (s *fakeServer) Read(p []byte) (int, error) {
	deadline := time.Now().Add(askWait)
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.readBuf.Len() == 0 {
		if s.pos >= len(s.responses) {
			return 0, io.EOF
		}
		s.scanClient()
		if s.triggers > 0 {
			// Decremented, not cleared: a client may send several
			// deliverable messages before reading any of them — which is
			// what pipelining is — and each one is owed its own answer.
			// Clearing the count made the second read of such a batch look
			// like a read nobody had asked for.
			s.triggers--
			s.readBuf.Write(s.responses[s.pos])
			s.pos++
			break
		}
		// Nothing to deliver yet. A real backend would block here until the
		// client's Sync arrives, which it may be sending on another
		// goroutine right now; wait for the next Write, bounded.
		if s.asked == nil {
			s.asked = make(chan struct{})
		}
		asked := s.asked
		s.mu.Unlock()
		select {
		case <-asked:
		case <-time.After(time.Until(deadline)):
			s.mu.Lock()
			return 0, errNotAsked
		}
		s.mu.Lock()
	}
	return s.readBuf.Read(p)
}

// scanClient walks everything the client has written since the last scan and
// counts the messages after which a real backend delivers what it holds.
func (s *fakeServer) scanClient() {
	buf := s.sent.Bytes()
	for {
		rest := buf[s.scanned:]
		if len(rest) < pgwire.LengthSize {
			return
		}
		// The startup packet is the one message with no type byte. It is
		// recognised by its first byte, which is the high byte of a small
		// length and therefore zero — a value no frontend message type has.
		if rest[0] == 0 {
			n := int(binary.BigEndian.Uint32(rest))
			if n < pgwire.LengthSize || len(rest) < n {
				return
			}
			s.scanned += n
			s.triggers++ // the server answers a startup packet
			continue
		}
		if len(rest) < 1+pgwire.LengthSize {
			return
		}
		n := int(binary.BigEndian.Uint32(rest[1:]))
		if n < pgwire.LengthSize || len(rest) < 1+n {
			return
		}
		switch rest[0] {
		case pgwire.FrontendPassword, pgwire.FrontendQuery, pgwire.FrontendSync, pgwire.FrontendFlush,
			pgwire.FrontendCopyDone, pgwire.FrontendCopyFail:
			s.triggers++
		}
		s.scanned += 1 + n
	}
}

func (s *fakeServer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	s.writes++
	n, err := s.sent.Write(p)
	if s.asked != nil {
		close(s.asked)
		s.asked = nil
	}
	return n, err
}

func (s *fakeServer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// clientMessages parses back everything the client wrote, as type bytes.
func (s *fakeServer) clientMessages(t *testing.T) []byte {
	t.Helper()
	rd := pgwire.NewReader(bytes.NewReader(s.sent.Bytes()))
	var types []byte
	for {
		m, err := rd.Next()
		if err != nil {
			return types
		}
		types = append(types, m.Type)
	}
}

// Backend message builders, so the scripts below read like the protocol.
func beRowDescription(names []string, oids []uint32) []byte {
	return frame(pgwire.BackendRowDescription, string(rowDesc(names, oids)))
}

func beDataRow(values ...[]byte) []byte {
	return frame(pgwire.BackendDataRow, string(dataRow(values...)))
}

func beSimple(typ byte) []byte { return frame(typ, "") }

func beCommandComplete(tag string) []byte {
	return frame(pgwire.BackendCommandComplete, tag+"\x00")
}

func beReadyForQuery() []byte { return frame(pgwire.BackendReadyForQuery, "I") }

func beErrorResponse(code, msg string) []byte {
	return frame(pgwire.BackendErrorResponse, string(errBody("S", "ERROR", "C", code, "M", msg)))
}

func int8Val(v int64) []byte { return pgtype.AppendInt8(nil, v) }

// A whole query, from the messages the client sends to the rows it reads back.
func TestConnQuery(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id", "total"}, []uint32{pgtype.OIDInt8, pgtype.OIDInt8})...)
	first = append(first, beDataRow(int8Val(1), int8Val(100))...)
	first = append(first, beDataRow(int8Val(2), nil)...)
	first = append(first, beCommandComplete("SELECT 2")...)

	srv := &fakeServer{responses: [][]byte{first, beReadyForQuery()}}
	conn := NewConn(srv, Config{})

	keys := pgtype.AppendArray(nil, pgtype.Array[int64]{Elems: []int64{1, 2}}, pgtype.Int8Codec())
	src := conn.Query(t.Context(), "SELECT id, total FROM orders WHERE id = ANY($1)",
		[]Param{{Value: keys}}, QueryConfig{BatchRows: 16})

	type got struct {
		id     int64
		total  int64
		isNull bool
	}
	var rows []got
	src.Stream()(func(b sluice.Batch[Row]) bool {
		for _, r := range b.Items {
			idBytes, _ := r.Value(0)
			id, err := pgtype.DecodeInt8(idBytes)
			if err != nil {
				t.Errorf("decoding id: %v", err)
			}
			totalBytes, isNull := r.Value(1)
			var total int64
			if !isNull {
				total, _ = pgtype.DecodeInt8(totalBytes)
			}
			rows = append(rows, got{id, total, isNull})
		}
		return true
	})

	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	want := []got{{1, 100, false}, {2, 0, true}}
	if !slices.Equal(rows, want) {
		t.Errorf("rows = %v, want %v", rows, want)
	}

	// The client must have pipelined the sequence the architecture's
	// "Pipelining and COPY" describes, asked the backend to deliver, then
	// synced.
	//
	// The Flush is not decoration and removing it must fail here. The backend
	// holds everything an extended-query sequence produces until a Sync or a
	// Flush, and Sync is not usable at that point because it would close the
	// portal the following Executes read from. Without it this client waits
	// for an answer the server has already written down and is holding — a
	// hang against every real PostgreSQL, and invisible to a script that
	// answers whenever it is read from. fakeServer now refuses to.
	sent := srv.clientMessages(t)
	wantSent := []byte{
		pgwire.FrontendParse, pgwire.FrontendBind, pgwire.FrontendDescribe, pgwire.FrontendExecute,
		pgwire.FrontendFlush, pgwire.FrontendSync,
	}
	if !slices.Equal(sent, wantSent) {
		t.Errorf("client sent %q, want %q", sent, wantSent)
	}
}

// The column description travels with the rows, so a caller can discover a
// shape it did not write the query for.
func TestConnQueryExposesFields(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	script = append(script, beDataRow(int8Val(7))...)
	script = append(script, beCommandComplete("SELECT 1")...)

	conn := NewConn(&fakeServer{responses: [][]byte{script, beReadyForQuery()}}, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})

	var fields []Field
	src.Stream()(func(b sluice.Batch[Row]) bool {
		if b.Len() > 0 {
			fields = b.Items[0].Fields()
		}
		return true
	})
	if len(fields) != 1 || fields[0].Name != "id" || fields[0].TypeOID != pgtype.OIDInt8 {
		t.Errorf("fields = %+v", fields)
	}
}

// The pull reaches the server: a suspended portal means the client asks for
// the next batches, and it asks a batch at a time rather than once for the
// result.
func TestConnQueryAsksForEachBatch(t *testing.T) {
	// The clock stands still in a bubble, so the round trip and the first
	// batch time to zero and the client keeps the floor of two batches ahead.
	synctest.Test(t, func(t *testing.T) {
		var head []byte
		head = append(head, beSimple(pgwire.BackendParseComplete)...)
		head = append(head, beSimple(pgwire.BackendBindComplete)...)
		head = append(head, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
		head = append(head, beDataRow(int8Val(1))...)
		head = append(head, beDataRow(int8Val(2))...)
		head = append(head, beSimple(pgwire.BackendPortalSuspended)...)

		// The answer to the two Executes sent ahead: the last row, then nothing,
		// because the second one reaches a portal already at its end.
		var second []byte
		second = append(second, beDataRow(int8Val(3))...)
		second = append(second, beCommandComplete("SELECT 3")...)
		second = append(second, beCommandComplete("SELECT 0")...)

		srv := &fakeServer{responses: [][]byte{head, second, beReadyForQuery()}}
		conn := NewConn(srv, Config{})
		src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 2})

		var sizes []int
		var ids []int64
		src.Stream()(func(b sluice.Batch[Row]) bool {
			sizes = append(sizes, b.Len())
			for _, r := range b.Items {
				v, _ := r.Value(0)
				id, _ := pgtype.DecodeInt8(v)
				ids = append(ids, id)
			}
			return true
		})
		if err := src.Err(); err != nil {
			t.Fatalf("Err = %v", err)
		}
		if want := []int{2, 1}; !slices.Equal(sizes, want) {
			t.Errorf("batch sizes = %v, want %v — the portal was not resumed a batch at a time", sizes, want)
		}
		if want := []int64{1, 2, 3}; !slices.Equal(ids, want) {
			t.Errorf("ids = %v, want %v", ids, want)
		}

		// Three Executes: one in the opening pipeline, two to resume the portal
		// as soon as it suspended.
		sent := srv.clientMessages(t)
		executes := bytes.Count(sent, []byte{pgwire.FrontendExecute})
		if executes != 3 {
			t.Errorf("client sent %d Executes, want 3 — one opening, two ahead", executes)
		}
	})
}

// A consumer that stops mid-result must leave the connection usable: the
// protocol is resynchronised to ReadyForQuery before the stream returns.
func TestConnQueryEarlyStopResynchronises(t *testing.T) {
	var head []byte
	head = append(head, beSimple(pgwire.BackendParseComplete)...)
	head = append(head, beSimple(pgwire.BackendBindComplete)...)
	head = append(head, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	head = append(head, beDataRow(int8Val(1))...)
	head = append(head, beSimple(pgwire.BackendPortalSuspended)...)

	srv := &fakeServer{responses: [][]byte{head, beReadyForQuery()}}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 1})

	n := 0
	src.Stream()(func(sluice.Batch[Row]) bool {
		n++
		return false // stop on the first batch
	})

	if n != 1 {
		t.Fatalf("saw %d batches, want 1", n)
	}
	if err := src.Err(); err != nil {
		t.Errorf("Err = %v, want nil — an early stop is not a failure", err)
	}
	if conn.Err() != nil {
		t.Errorf("the connection was left broken by an early stop: %v", conn.Err())
	}
	// The Sync that resynchronises must have been sent.
	sent := srv.clientMessages(t)
	if !bytes.Contains(sent, []byte{pgwire.FrontendSync}) {
		t.Errorf("client sent %q, with no Sync — the next query would read this one's rows", sent)
	}
}

// The next two batches are asked for before the current one is delivered,
// and a stop on the current one drains the batches already asked for — those
// two, and no more — before the connection is handed back.
//
// The second half is what makes the first safe: an Execute sent ahead draws
// rows the consumer will never take, and if the resync stopped short of them,
// the next query would read them as its own.
func TestEarlyStopDrainsTheBatchesAskedForAhead(t *testing.T) {
	// The clock stands still in a bubble, so the round trip and the first
	// batch time to zero and the client keeps the floor of two batches ahead.
	synctest.Test(t, func(t *testing.T) {
		var head []byte
		head = append(head, beSimple(pgwire.BackendParseComplete)...)
		head = append(head, beSimple(pgwire.BackendBindComplete)...)
		head = append(head, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
		head = append(head, beDataRow(int8Val(1))...)
		head = append(head, beSimple(pgwire.BackendPortalSuspended)...)

		// The answer to the two Executes sent ahead: two whole batches, the
		// portal still suspended after each.
		var ahead []byte
		ahead = append(ahead, beDataRow(int8Val(2))...)
		ahead = append(ahead, beSimple(pgwire.BackendPortalSuspended)...)
		ahead = append(ahead, beDataRow(int8Val(3))...)
		ahead = append(ahead, beSimple(pgwire.BackendPortalSuspended)...)

		var next []byte
		next = append(next, beSimple(pgwire.BackendParseComplete)...)
		next = append(next, beSimple(pgwire.BackendBindComplete)...)
		next = append(next, beRowDescription([]string{"v"}, []uint32{pgtype.OIDInt8})...)
		next = append(next, beDataRow(int8Val(4242))...)
		next = append(next, beCommandComplete("SELECT 1")...)

		srv := &fakeServer{responses: [][]byte{head, ahead, beReadyForQuery(), next, beReadyForQuery()}}
		conn := NewConn(srv, Config{})
		src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 1})

		var askedBeforeDelivery int
		src.Stream()(func(sluice.Batch[Row]) bool {
			askedBeforeDelivery = bytes.Count(srv.clientMessages(t), []byte{pgwire.FrontendExecute})
			return false // stop on the first batch
		})
		if err := src.Err(); err != nil {
			t.Fatalf("Err = %v, want nil — an early stop is not a failure", err)
		}
		if askedBeforeDelivery != 3 {
			t.Errorf("%d Executes sent when the first batch was delivered, want 3 — the next two batches were not asked for ahead", askedBeforeDelivery)
		}
		sent := srv.clientMessages(t)
		if executes := bytes.Count(sent, []byte{pgwire.FrontendExecute}); executes != 3 {
			t.Errorf("client sent %d Executes, want 3 — the drain must not ask for more", executes)
		}
		if conn.Err() != nil {
			t.Fatalf("the connection was left broken by an early stop: %v", conn.Err())
		}

		var got int64
		q := conn.Query(t.Context(), "SELECT 4242::bigint", nil, QueryConfig{BatchRows: 4})
		q.Stream()(func(b sluice.Batch[Row]) bool {
			for _, r := range b.Items {
				v, _ := r.Value(0)
				got, _ = pgtype.DecodeInt8(v)
			}
			return true
		})
		if err := q.Err(); err != nil {
			t.Fatalf("the connection was unusable after the drain: %v", err)
		}
		if got != 4242 {
			t.Errorf("the next query returned %d, want 4242 — it read a batch asked for ahead", got)
		}
	})
}

// A server error is reported through the Source, carries its SQLSTATE, and
// leaves the connection usable: the server skips to the next Sync and carries
// on, so this is a query failure rather than a connection failure.
func TestConnQueryServerError(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beErrorResponse("42P01", `relation "orders" does not exist`)...)

	srv := &fakeServer{responses: [][]byte{script, beReadyForQuery()}}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT * FROM orders", nil, QueryConfig{})

	n := 0
	src.Stream()(func(sluice.Batch[Row]) bool { n++; return true })

	if n != 0 {
		t.Errorf("yielded %d batches for a failing query", n)
	}
	var pgErr *Error
	if err := src.Err(); !errors.As(err, &pgErr) {
		t.Fatalf("Err = %v, want a *postgres.Error", err)
	}
	if pgErr.Code != "42P01" {
		t.Errorf("SQLSTATE = %q, want 42P01", pgErr.Code)
	}
	if conn.Err() != nil {
		t.Errorf("a query error broke the connection: %v — the server recovers at the next Sync", conn.Err())
	}
}

// A truncated response leaves the protocol position unknown, so the connection
// is finished: the alternative is the next query reading this one's leftovers
// and returning them as its own answer.
func TestConnQueryTruncatedResponseBreaksConn(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	// The stream stops here: no CommandComplete, no ReadyForQuery.

	conn := NewConn(&fakeServer{responses: [][]byte{script}}, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })

	if err := src.Err(); !errors.Is(err, ErrConnBroken) {
		t.Fatalf("Err = %v, want ErrConnBroken", err)
	}
	if conn.Err() == nil {
		t.Error("the connection does not report itself broken")
	}

	// A second query must refuse rather than pretend.
	again := conn.Query(t.Context(), "SELECT 1", nil, QueryConfig{})
	again.Stream()(func(sluice.Batch[Row]) bool {
		t.Error("a broken connection yielded rows")
		return false
	})
	if err := again.Err(); !errors.Is(err, ErrConnBroken) {
		t.Errorf("second query Err = %v, want ErrConnBroken", err)
	}
}

// A DataRow arriving before any RowDescription means the stream is being read
// at the wrong offset, which is not something to interpret.
func TestConnQueryRowBeforeDescription(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beDataRow(int8Val(1))...)

	conn := NewConn(&fakeServer{responses: [][]byte{script}}, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })

	if err := src.Err(); !errors.Is(err, ErrProtocol) {
		t.Errorf("Err = %v, want ErrProtocol", err)
	}
}

// A failed write is a broken connection: after a partial write the position is
// unknown, and resending would corrupt rather than repair.
func TestConnQueryWriteFailure(t *testing.T) {
	srv := &fakeServer{writeErr: errors.New("connection reset")}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT 1", nil, QueryConfig{})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })

	if err := src.Err(); !errors.Is(err, ErrConnBroken) {
		t.Errorf("Err = %v, want ErrConnBroken", err)
	}
}

// Notices arrive out of band and must not disturb a result.
func TestConnQueryIgnoresNotices(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, frame(pgwire.BackendNoticeResponse, string(errBody("S", "NOTICE", "M", "hello")))...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	script = append(script, beDataRow(int8Val(9))...)
	script = append(script, beCommandComplete("SELECT 1")...)

	conn := NewConn(&fakeServer{responses: [][]byte{script, beReadyForQuery()}}, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{})

	n := 0
	src.Stream()(func(b sluice.Batch[Row]) bool { n += b.Len(); return true })
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if n != 1 {
		t.Errorf("read %d rows, want 1 — a notice disturbed the result", n)
	}
}

// The example the package exists for, checked end to end: a batch of keys
// leaves as one parameter.
func TestConnQueryBatchOfKeysIsOneParameter(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	script = append(script, beCommandComplete("SELECT 0")...)

	srv := &fakeServer{responses: [][]byte{script, beReadyForQuery()}}
	conn := NewConn(srv, Config{})

	keys := make([]int64, 1000)
	for i := range keys {
		keys[i] = int64(i)
	}
	src := conn.Query(t.Context(), "SELECT id FROM orders WHERE id = ANY($1)",
		[]Param{{Value: pgtype.AppendArray(nil, pgtype.Array[int64]{Elems: keys}, pgtype.Int8Codec())}}, QueryConfig{})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}

	// One Bind, and its parameter count is one however many keys it carries.
	rd := pgwire.NewReader(bytes.NewReader(srv.sent.Bytes()))
	for {
		m, err := rd.Next()
		if err != nil {
			t.Fatal("no Bind was sent")
		}
		if m.Type != pgwire.FrontendBind {
			continue
		}
		// The portal and statement names, NUL-terminated, then
		// formatCount(2) format(2) and the parameter count.
		body := m.Body
		for range 2 {
			body = body[bytes.IndexByte(body, 0)+1:]
		}
		n := binary.BigEndian.Uint16(body[4:6])
		if n != 1 {
			t.Errorf("Bind carries %d parameters for 1000 keys, want 1", n)
		}
		return
	}
}

func TestConnCloseSendsTerminate(t *testing.T) {
	srv := &fakeServer{}
	conn := NewConn(srv, Config{})
	if err := conn.Close(); err != nil {
		t.Fatalf("Close returned %v", err)
	}
	if !srv.closed {
		t.Error("the underlying connection was not closed")
	}
	if sent := srv.clientMessages(t); !slices.Equal(sent, []byte{pgwire.FrontendTerminate}) {
		t.Errorf("client sent %q on close, want a Terminate", sent)
	}
}

// A broken connection is closed without a Terminate: writing to a stream whose
// position is unknown adds bytes nobody can interpret.
func TestConnCloseSkipsTerminateWhenBroken(t *testing.T) {
	srv := &fakeServer{responses: [][]byte{}}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT 1", nil, QueryConfig{})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if conn.Err() == nil {
		t.Fatal("the connection should be broken after an empty response")
	}
	sentBefore := srv.sent.Len()
	if err := conn.Close(); err != nil {
		t.Fatalf("Close returned %v", err)
	}
	if srv.sent.Len() != sentBefore {
		t.Error("Close wrote to a connection whose position is unknown")
	}
}

// A batch is bounded in bytes as in rows: twenty rows of a megabyte under
// BatchBytes of eight megabytes arrive as 8, 8 and 4, nothing fails, and the
// connection serves the next query. Before the bound, the twenty rows were
// one batch of twenty megabytes — and a hostile server could make it two
// gigabytes with rows individually legal.
func TestBatchBytesCutsABatchEarly(t *testing.T) {
	const rows, rowBytes = 20, 1 << 20
	value := bytes.Repeat([]byte("x"), rowBytes)
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"v"}, []uint32{pgtype.OIDText})...)
	for range rows {
		script = append(script, beDataRow(value)...)
	}
	script = append(script, beCommandComplete("SELECT 20")...)
	script = append(script, beReadyForQuery()...)

	var next []byte
	next = append(next, beSimple(pgwire.BackendParseComplete)...)
	next = append(next, beSimple(pgwire.BackendBindComplete)...)
	next = append(next, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	next = append(next, beDataRow(int8Val(1))...)
	next = append(next, beCommandComplete("SELECT 1")...)
	next = append(next, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{script, next}}
	conn := NewConn(srv, Config{})
	logs := &recordHandler{}
	conn.logger = slog.New(logs)

	src := conn.Query(t.Context(), "SELECT v", nil, QueryConfig{BatchBytes: 8 * rowBytes, Fetch: FetchAll})
	var sizes []int
	src.Stream()(func(b sluice.Batch[Row]) bool {
		sizes = append(sizes, b.Len())
		for _, r := range b.Items {
			if v, _ := r.Value(0); len(v) != rowBytes {
				t.Errorf("a row of %d bytes, want %d", len(v), rowBytes)
			}
		}
		return true
	})
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if want := []int{8, 8, 4}; !slices.Equal(sizes, want) {
		t.Errorf("batches of %v rows, want %v", sizes, want)
	}
	// Two batches were cut, one warning says so: the first cut's shape, and
	// nothing of the values themselves.
	attrs := logs.warning(t, string(value[:16]))
	for key, want := range map[string]int64{"rows": 8, "bytes": 8 * rowBytes, "largest_row_bytes": rowBytes, "batch_bytes": 8 * rowBytes} {
		if got := attrs[key]; got.Kind() != slog.KindInt64 || got.Int64() != want {
			t.Errorf("the warning's %s = %v, want %d", key, got, want)
		}
	}

	seen := 0
	src = conn.Query(t.Context(), "SELECT id", nil, QueryConfig{Fetch: FetchAll})
	src.Stream()(func(b sluice.Batch[Row]) bool { seen += b.Len(); return true })
	if err := src.Err(); err != nil {
		t.Fatalf("the next query: %v", err)
	}
	if seen != 1 {
		t.Errorf("the next query returned %d rows, want 1", seen)
	}
}

// The byte bound cuts the batched fetch too, mid-Execute: the server was asked
// for a hundred rows and sends five of a kilobyte, which a bound of two
// kilobytes delivers as 2, 2 and 1.
func TestBatchBytesCutsTheBatchedFetch(t *testing.T) {
	const rowBytes = 1 << 10
	value := bytes.Repeat([]byte("x"), rowBytes)
	var head []byte
	head = append(head, beSimple(pgwire.BackendParseComplete)...)
	head = append(head, beSimple(pgwire.BackendBindComplete)...)
	head = append(head, beRowDescription([]string{"v"}, []uint32{pgtype.OIDText})...)
	for range 5 {
		head = append(head, beDataRow(value)...)
	}
	head = append(head, beCommandComplete("SELECT 5")...)

	srv := &fakeServer{responses: [][]byte{head, beReadyForQuery()}}
	conn := NewConn(srv, Config{})
	conn.logger = slog.New(&recordHandler{})
	src := conn.Query(t.Context(), "SELECT v", nil, QueryConfig{BatchRows: 100, BatchBytes: 2 * rowBytes, Fetch: FetchBatches})
	var sizes []int
	src.Stream()(func(b sluice.Batch[Row]) bool { sizes = append(sizes, b.Len()); return true })
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if want := []int{2, 2, 1}; !slices.Equal(sizes, want) {
		t.Errorf("batches of %v rows, want %v", sizes, want)
	}
}

// In the batched fetch the server is told how many rows to send, so a row past
// them is a server that did not listen: the query fails with ErrTooManyRows
// rather than opening a batch the Execute never asked for.
func TestBatchedFetchRefusesARowPastTheExecute(t *testing.T) {
	var head []byte
	head = append(head, beSimple(pgwire.BackendParseComplete)...)
	head = append(head, beSimple(pgwire.BackendBindComplete)...)
	head = append(head, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	for i := range 3 {
		head = append(head, beDataRow(int8Val(int64(i)))...)
	}
	head = append(head, beSimple(pgwire.BackendPortalSuspended)...)

	srv := &fakeServer{responses: [][]byte{head, beReadyForQuery()}}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 2, Fetch: FetchBatches})
	delivered := 0
	src.Stream()(func(b sluice.Batch[Row]) bool { delivered += b.Len(); return true })
	if err := src.Err(); !errors.Is(err, ErrTooManyRows) {
		t.Fatalf("Err = %v, want ErrTooManyRows", err)
	}
	if delivered != 0 {
		t.Errorf("%d rows delivered from an answer the server got wrong", delivered)
	}
}

// FetchAll sends the Sync with the query instead of a Flush, so the answer and
// the ReadyForQuery arrive together. One round trip instead of two.
func TestFetchAllSendsSyncInsteadOfFlush(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	script = append(script, beDataRow(int8Val(1))...)
	script = append(script, beCommandComplete("SELECT 1")...)
	script = append(script, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{script}}
	conn := NewConn(srv, Config{})

	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 8, Fetch: FetchAll})
	var seen int
	src.Stream()(func(b sluice.Batch[Row]) bool { seen += b.Len(); return true })
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if seen != 1 {
		t.Errorf("read %d rows, want 1", seen)
	}

	sent := srv.clientMessages(t)
	want := []byte{pgwire.FrontendParse, pgwire.FrontendBind, pgwire.FrontendDescribe, pgwire.FrontendExecute, pgwire.FrontendSync}
	if !slices.Equal(sent, want) {
		t.Errorf("client sent %q, want %q — a Flush here is the round trip FetchAll exists to remove", sent, want)
	}
	if bytes.Contains(sent, []byte{pgwire.FrontendFlush}) {
		t.Error("a Flush went out under FetchAll")
	}
}

// The Execute must carry no row limit: a limit makes the backend answer
// PortalSuspended, and the portal is closed by the Sync that follows.
func TestFetchAllAsksForEveryRow(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	script = append(script, beCommandComplete("SELECT 0")...)
	script = append(script, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{script}}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4, Fetch: FetchAll})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}

	rd := pgwire.NewReader(bytes.NewReader(srv.sent.Bytes()))
	for {
		m, err := rd.Next()
		if err != nil {
			t.Fatal("no Execute was sent")
		}
		if m.Type != pgwire.FrontendExecute {
			continue
		}
		_, rest, ok := cstring(m.Body)
		if !ok {
			t.Fatal("malformed Execute")
		}
		if got := binary.BigEndian.Uint32(rest); got != 0 {
			t.Errorf("Execute asked for %d rows, want 0 (every row)", got)
		}
		return
	}
}

// A second Sync would draw a second ReadyForQuery that nothing reads, and the
// next query on the connection would take it for its own answer.
func TestFetchAllDoesNotSyncTwice(t *testing.T) {
	one := func(v int64) []byte {
		var s []byte
		s = append(s, beSimple(pgwire.BackendParseComplete)...)
		s = append(s, beSimple(pgwire.BackendBindComplete)...)
		s = append(s, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
		s = append(s, beDataRow(int8Val(v))...)
		s = append(s, beCommandComplete("SELECT 1")...)
		return append(s, beReadyForQuery()...)
	}
	srv := &fakeServer{responses: [][]byte{one(1), one(2)}}
	conn := NewConn(srv, Config{})

	for _, want := range []int64{1, 2} {
		var got []int64
		src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 8, Fetch: FetchAll})
		src.Stream()(func(b sluice.Batch[Row]) bool {
			for _, r := range b.Items {
				v, _ := r.Value(0)
				n, _ := pgtype.DecodeInt8(v)
				got = append(got, n)
			}
			return true
		})
		if err := src.Err(); err != nil {
			t.Fatalf("Err = %v", err)
		}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("read %v, want [%d] — the connection desynchronised", got, want)
		}
	}

	// Exactly one Sync per query, and no Flush at all.
	sent := srv.clientMessages(t)
	var syncs, flushes int
	for _, typ := range sent {
		switch typ {
		case pgwire.FrontendSync:
			syncs++
		case pgwire.FrontendFlush:
			flushes++
		}
	}
	if syncs != 2 {
		t.Errorf("%d Syncs for two queries, want 2", syncs)
	}
	if flushes != 0 {
		t.Errorf("%d Flushes under FetchAll, want 0", flushes)
	}
}

// Stopping early under FetchAll must still leave the connection usable — the
// rest of the result is drained to the ReadyForQuery already on its way.
func TestFetchAllEarlyStopKeepsTheConnection(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	for i := range 5 {
		first = append(first, beDataRow(int8Val(int64(i)))...)
	}
	first = append(first, beCommandComplete("SELECT 5")...)
	first = append(first, beReadyForQuery()...)

	var second []byte
	second = append(second, beSimple(pgwire.BackendParseComplete)...)
	second = append(second, beSimple(pgwire.BackendBindComplete)...)
	second = append(second, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	second = append(second, beDataRow(int8Val(99))...)
	second = append(second, beCommandComplete("SELECT 1")...)
	second = append(second, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{first, second}}
	conn := NewConn(srv, Config{})

	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 2, Fetch: FetchAll})
	var batches int
	src.Stream()(func(sluice.Batch[Row]) bool { batches++; return false })
	if err := src.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if batches != 1 {
		t.Errorf("consumer saw %d batches after stopping at the first", batches)
	}
	if conn.Err() != nil {
		t.Fatalf("the connection broke on an early stop: %v", conn.Err())
	}

	// And the next query reads its own answer rather than the leftovers.
	var got []int64
	again := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 8, Fetch: FetchAll})
	again.Stream()(func(b sluice.Batch[Row]) bool {
		for _, r := range b.Items {
			v, _ := r.Value(0)
			n, _ := pgtype.DecodeInt8(v)
			got = append(got, n)
		}
		return true
	})
	if err := again.Err(); err != nil {
		t.Fatalf("the query after an early stop returned %v", err)
	}
	if len(got) != 1 || got[0] != 99 {
		t.Errorf("read %v after an early stop, want [99]", got)
	}
}

// The default path must be untouched: a Flush, a row limit, and a Sync of its
// own from the resync.
func TestWithoutFetchAllTheFlushRemains(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	first = append(first, beDataRow(int8Val(1))...)
	first = append(first, beCommandComplete("SELECT 1")...)

	srv := &fakeServer{responses: [][]byte{first, beReadyForQuery()}}
	conn := NewConn(srv, Config{})
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}
	sent := srv.clientMessages(t)
	want := []byte{pgwire.FrontendParse, pgwire.FrontendBind, pgwire.FrontendDescribe, pgwire.FrontendExecute, pgwire.FrontendFlush, pgwire.FrontendSync}
	if !slices.Equal(sent, want) {
		t.Errorf("client sent %q, want %q", sent, want)
	}
}

// countingTransport is a transport that is not a net.Conn — the shape of an
// ssh.Channel or a caller's own wrapper — and counts the reads asked of it.
//
// chunk, when set, is the most one read hands back, as a socket hands back
// what has arrived; smallest is the least room a read was offered.
type countingTransport struct {
	script   []byte
	chunk    int
	reads    int
	smallest int
}

func (c *countingTransport) Read(p []byte) (int, error) {
	if len(c.script) == 0 {
		return 0, io.EOF
	}
	c.reads++
	if c.reads == 1 || len(p) < c.smallest {
		c.smallest = len(p)
	}
	if c.chunk > 0 && len(p) > c.chunk {
		p = p[:c.chunk]
	}
	n := copy(p, c.script)
	c.script = c.script[n:]
	return n, nil
}

func (c *countingTransport) Write(p []byte) (int, error) { return len(p), nil }
func (c *countingTransport) Close() error                { return nil }

// A read from a transport can cost a system call whatever its size, and the
// protocol's messages are small and numerous: unbuffered, each costs two, one
// for the header and one for the body. Profiling a wide scan put 79% of its
// time in those calls. A transport that is not a net.Conn often has a socket
// under it all the same, so it is buffered too: one read per readBufferSize
// of the stream, whatever the messages in it.
func TestConnReadsATransportOncePerBuffer(t *testing.T) {
	row := frame(pgwire.BackendDataRow, "\x00\x01\x00\x00\x00\x08abcdefgh")
	messages := 3*readBufferSize/len(row) + 1
	script := bytes.Repeat(row, messages)
	tr := &countingTransport{script: script}

	conn := NewConn(tr, Config{})
	for i := range messages {
		m, err := conn.r.Next()
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if m.Type != pgwire.BackendDataRow {
			t.Fatalf("message %d: type = %q", i, m.Type)
		}
	}
	if limit := (len(script) + readBufferSize - 1) / readBufferSize; tr.reads > limit {
		t.Errorf("%d messages, %d bytes: %d reads from the transport, want at most %d — "+
			"one per %d bytes", messages, len(script), tr.reads, limit, readBufferSize)
	}

	// A socket hands back what has arrived, which ends anywhere in a message.
	// Each read must still be offered the whole window but the unread tail:
	// a read into the last few bytes of it is a system call for a few bytes,
	// and the wide scan measured +16% when the tail stayed put.
	tr = &countingTransport{script: script, chunk: 1000}
	conn = NewConn(tr, Config{})
	for i := range messages {
		if _, err := conn.r.Next(); err != nil {
			t.Fatalf("short reads, message %d: %v", i, err)
		}
	}
	if least := readBufferSize - len(row); tr.smallest < least {
		t.Errorf("a read was offered %d bytes of room, want at least %d — "+
			"the window minus one message", tr.smallest, least)
	}
}

// The buffer must not change what is read, only how often the kernel is asked.
// A message split across two fills, or one larger than the buffer, has to come
// back whole.
func TestBufferedReadsSpanFills(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()

	// One message comfortably larger than the read buffer, so its body cannot
	// arrive in a single fill.
	big := make([]byte, readBufferSize+4096)
	for i := range big {
		big[i] = byte(i)
	}
	go func() {
		defer func() { _ = server.Close() }()
		_, _ = server.Write(frame(pgwire.BackendDataRow, string(big)))
		_, _ = server.Write(frame(pgwire.BackendCommandComplete, "SELECT 1\x00"))
	}()

	conn := NewConn(client, Config{})
	m, err := conn.r.Next()
	if err != nil {
		t.Fatalf("reading a message larger than the buffer: %v", err)
	}
	if m.Type != pgwire.BackendDataRow {
		t.Fatalf("type = %q", m.Type)
	}
	if len(m.Body) != len(big) {
		t.Fatalf("body is %d bytes, want %d", len(m.Body), len(big))
	}
	if !bytes.Equal(m.Body, big) {
		t.Error("the body came back altered across buffer fills")
	}

	// And the message after it, which begins inside a fill the previous one
	// consumed part of.
	m, err = conn.r.Next()
	if err != nil {
		t.Fatalf("reading the message after a large one: %v", err)
	}
	if m.Type != pgwire.BackendCommandComplete {
		t.Errorf("type = %q, want CommandComplete", m.Type)
	}
}

// A row this package cannot read is a failed query, not a lost connection.
// The reader framed the message whole, so the position is still known and the
// resync recovers it — throwing away a working socket over one unreadable row
// costs a reconnection and, behind a gateway, every caller waiting on it.
func TestAnUnreadableRowDoesNotBreakTheConnection(t *testing.T) {
	// A DataRow claiming three fields where the description declared one.
	var bad []byte
	bad = append(bad, beSimple(pgwire.BackendParseComplete)...)
	bad = append(bad, beSimple(pgwire.BackendBindComplete)...)
	bad = append(bad, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	bad = append(bad, frame(pgwire.BackendDataRow, string(dataRow(int8Val(1), int8Val(2), int8Val(3))))...)

	var good []byte
	good = append(good, beSimple(pgwire.BackendParseComplete)...)
	good = append(good, beSimple(pgwire.BackendBindComplete)...)
	good = append(good, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	good = append(good, beDataRow(int8Val(42))...)
	good = append(good, beCommandComplete("SELECT 1")...)

	srv := &fakeServer{responses: [][]byte{
		bad, beReadyForQuery(), // the resync recovers the position
		good, beReadyForQuery(),
	}}
	conn := NewConn(srv, Config{})

	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if err := src.Err(); err == nil {
		t.Fatal("a malformed DataRow was accepted")
	}
	if !errors.Is(src.Err(), ErrProtocol) {
		t.Errorf("err = %v, want ErrProtocol", src.Err())
	}

	// The point of the test: the connection survived.
	if err := conn.Err(); err != nil {
		t.Fatalf("the connection was broken by an unreadable row: %v", err)
	}

	var got []int64
	again := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})
	again.Stream()(func(b sluice.Batch[Row]) bool {
		for _, r := range b.Items {
			v, _ := r.Value(0)
			n, _ := pgtype.DecodeInt8(v)
			got = append(got, n)
		}
		return true
	})
	if err := again.Err(); err != nil {
		t.Fatalf("the query after an unreadable row returned %v", err)
	}
	if len(got) != 1 || got[0] != 42 {
		t.Errorf("read %v after recovering, want [42]", got)
	}
}

// The same for a description that cannot be parsed: the message was framed, so
// the conversation is intact even though the query is not.
func TestAnUnreadableDescriptionDoesNotBreakTheConnection(t *testing.T) {
	var bad []byte
	bad = append(bad, beSimple(pgwire.BackendParseComplete)...)
	bad = append(bad, beSimple(pgwire.BackendBindComplete)...)
	// A RowDescription whose field count exceeds what its body carries.
	bad = append(bad, frame(pgwire.BackendRowDescription, "\x00\x7f")...)

	srv := &fakeServer{responses: [][]byte{bad, beReadyForQuery(), beReadyForQuery()}}
	conn := NewConn(srv, Config{})

	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if src.Err() == nil {
		t.Fatal("a malformed RowDescription was accepted")
	}
	if err := conn.Err(); err != nil {
		t.Fatalf("the connection was broken by an unreadable description: %v", err)
	}
}

// And the distinction that makes the two above safe: a *framing* failure still
// breaks the connection, because after one the position is genuinely unknown.
func TestAFramingFailureStillBreaksTheConnection(t *testing.T) {
	// A message whose declared length runs past what the server sends.
	truncated := []byte{pgwire.BackendDataRow, 0x7f, 0xff, 0xff, 0xff, 0x01, 0x02}
	srv := &fakeServer{responses: [][]byte{truncated}}
	conn := NewConn(srv, Config{})

	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	if src.Err() == nil {
		t.Fatal("a truncated message was accepted")
	}
	if conn.Err() == nil {
		t.Fatal("a framing failure left the connection usable; after one the position is unknown")
	}

	// And it was the framing that broke it, not the resync afterwards. A
	// connection marked broken skips the deferred resync, so no Sync goes out
	// — which is the observable difference between "the read broke it" and
	// "the recovery attempt did". Without this the test passes even when the
	// framing failure is allowed through, because the resync then fails too.
	if sent := srv.clientMessages(t); bytes.Contains(sent, []byte{pgwire.FrontendSync}) {
		t.Errorf("client sent %q: a Sync means the connection was still considered usable "+
			"after a framing failure, and the resync broke it instead", sent)
	}
}

// The batch contract says a Row is valid for the duration of the call that
// received it. Before the read path reused its buffers, breaking that rule met
// a freshly allocated accumulator and panicked on the index; now it would meet
// the *next* query's rows in the same storage, which under row-level security
// is another tenant's data. The violation has to stay a crash.
//
// The read below happens while the second query's rows are in the buffer —
// the one moment the stale view would return plausible values rather than
// nothing, and so the only moment worth asserting on.
func TestRowRefusesToBeReadAfterItsQuery(t *testing.T) {
	for _, read := range []struct {
		what string
		call func(Row)
	}{
		{"Value", func(r Row) { r.Value(0) }},
		{"Fields", func(r Row) { r.Fields() }},
	} {
		t.Run(read.what, func(t *testing.T) {
			srv := &fakeServer{responses: append(oneRow(), oneRow()...)}
			conn := NewConn(srv, Config{})

			var retained Row
			conn.Query(t.Context(), "SELECT id", nil, QueryConfig{}).Stream()(
				func(b sluice.Batch[Row]) bool {
					retained = b.Items[0] // the mistake this test exists to catch
					return true
				})

			var recovered any
			func() {
				defer func() { recovered = recover() }()
				conn.Query(t.Context(), "SELECT id", nil, QueryConfig{}).Stream()(
					func(sluice.Batch[Row]) bool {
						read.call(retained) // reads the second query's storage
						return true
					})
			}()

			switch r := recovered.(type) {
			case nil:
				t.Errorf("%s read a row belonging to a finished query and returned quietly", read.what)
			case error:
				if !errors.Is(r, ErrRowRetained) {
					t.Errorf("panicked with %v, want ErrRowRetained", r)
				}
			default:
				t.Errorf("panicked with %v (%T), want ErrRowRetained", r, r)
			}
		})
	}
}

// A second query started from inside a consumer's callback would rewrite the
// buffers the batch being iterated points into. The protocol never allowed it;
// what is new is that it is refused rather than left to corrupt.
func TestConnRefusesANestedQuery(t *testing.T) {
	srv := &fakeServer{responses: oneRow()}
	conn := NewConn(srv, Config{})

	var inner error
	conn.Query(t.Context(), "SELECT id", nil, QueryConfig{}).Stream()(
		func(sluice.Batch[Row]) bool {
			inner = drain(t, conn.Query(t.Context(), "SELECT id", nil, QueryConfig{}))
			return true
		})

	if !errors.Is(inner, ErrConnBusy) {
		t.Fatalf("the nested query returned %v, want ErrConnBusy", inner)
	}
	// Refused before anything was written: a nested query that had already put
	// a Parse on the wire would leave the outer conversation unreadable.
	for _, p := range parsed(t, srv) {
		if p[1] != "SELECT id" {
			t.Errorf("the refused query still sent %q", p[1])
		}
	}
	if got := len(parsed(t, srv)); got != 1 {
		t.Errorf("%d Parse messages, want 1: the nested query reached the wire", got)
	}
	// The connection is usable afterwards: a refusal is not a breakage.
	if conn.Err() != nil {
		t.Errorf("the connection broke over a refused nested query: %v", conn.Err())
	}
}

// beNotification builds a NotificationResponse: PID, channel, payload. The
// content is irrelevant — nothing parses it — but the frame must be shaped
// like the real thing so tolerance is not tested against an empty body.
func beNotification(channel, payload string) []byte {
	body := binary.BigEndian.AppendUint32(nil, 4242)
	body = append(body, channel...)
	body = append(body, 0)
	body = append(body, payload...)
	body = append(body, 0)
	return frame(pgwire.BackendNotificationResponse, string(body))
}

// The busy guard has to cover every wire-touching entry point, not just
// Query and Pipeline: a nested Exec from inside a consumer's callback used to
// go straight to the wire, and the outer query's reader took the nested
// statement's answer for its own — swapped result streams with no error
// anywhere.
func TestWireTouchingCallsInsideAConsumerAreRefused(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	first = append(first, beDataRow(int8Val(7))...)
	first = append(first, beCommandComplete("SELECT 1")...)
	first = append(first, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{first}}
	conn := NewConn(srv, Config{})
	ctx := t.Context()

	cp, err := conn.CopyFrom(ctx, "COPY t FROM STDIN WITH (FORMAT BINARY)", CopyConfig{RowsPerTx: 10})
	if err != nil {
		t.Fatal(err)
	}

	nested := map[string]error{}
	var got []int64
	src := conn.Query(ctx, "SELECT id", nil, QueryConfig{BatchRows: 4, Fetch: FetchAll})
	src.Stream()(func(b sluice.Batch[Row]) bool {
		nested["Exec"] = conn.Exec(ctx, "SELECT 1")
		_, nested["Begin"] = conn.Begin(ctx, TxConfig{})
		nested["WriteTuples"] = cp.WriteTuples(tuple(new(int64(1)), nil), 1)
		for _, r := range b.Items {
			v, _ := r.Value(0)
			n, _ := pgtype.DecodeInt8(v)
			got = append(got, n)
		}
		return true
	})
	if err := src.Err(); err != nil {
		t.Fatalf("the outer query failed: %v", err)
	}
	for name, err := range nested {
		if !errors.Is(err, ErrConnBusy) {
			t.Errorf("nested %s returned %v, want ErrConnBusy", name, err)
		}
	}
	// The outer result is intact: nothing else spoke on the wire.
	if len(got) != 1 || got[0] != 7 {
		t.Errorf("the outer query read %v, want [7]", got)
	}
	if conn.Err() != nil {
		t.Errorf("the connection broke over refused nested calls: %v", conn.Err())
	}
	// And the refusals sent nothing: the one conversation on the wire is the
	// outer query's.
	if got := clientSQL(t, srv); len(got) != 1 || got[0] != "SELECT id" {
		t.Errorf("statements on the wire = %q, want only the outer query", got)
	}
}

// A consumer that stops early leaves the drain to read what was already on
// its way — including the error that aborted the statement after the rows the
// consumer took. Discarding it reported success for a statement the server
// rolled back, and the next statement failed 25P02 with nothing client-side
// to explain why.
func TestAnErrorMetDuringTheDrainIsSurfaced(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	first = append(first, beDataRow(int8Val(1))...)
	first = append(first, beSimple(pgwire.BackendPortalSuspended)...)
	var second []byte
	second = append(second, beErrorResponse("57014", "canceling statement due to statement timeout")...)
	second = append(second, frame(pgwire.BackendReadyForQuery, "E")...)

	srv := &fakeServer{responses: [][]byte{first, second}}
	conn := NewConn(srv, Config{})

	src := conn.Query(t.Context(), "SELECT id FROM big", nil, QueryConfig{BatchRows: 1})
	src.Stream()(func(sluice.Batch[Row]) bool { return false }) // an early stop
	err := src.Err()
	var pgErr *Error
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		t.Fatalf("Err = %v, want the 57014 the drain read", err)
	}
	if conn.Err() != nil {
		t.Errorf("a statement error broke the connection: %v", conn.Err())
	}
	// And the 'E' status byte was believed: the block is aborted, not gone.
	if !conn.inTx {
		t.Error("ReadyForQuery said 'E' and inTx is false — the status byte went unread")
	}
}

// A notification can land just before ReadyForQuery on any connection that
// ever ran LISTEN, which Exec makes one statement away. It used to break the
// connection in the query read loop.
func TestQueryToleratesANotification(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	first = append(first, beDataRow(int8Val(7))...)
	first = append(first, beNotification("jobs", "42")...)
	first = append(first, beCommandComplete("SELECT 1")...)
	first = append(first, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{first}}
	conn := NewConn(srv, Config{})

	var got []int64
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4, Fetch: FetchAll})
	src.Stream()(func(b sluice.Batch[Row]) bool {
		for _, r := range b.Items {
			v, _ := r.Value(0)
			n, _ := pgtype.DecodeInt8(v)
			got = append(got, n)
		}
		return true
	})
	if err := src.Err(); err != nil {
		t.Fatalf("a notification mid-result failed the query: %v", err)
	}
	if len(got) != 1 || got[0] != 7 {
		t.Errorf("read %v, want [7]", got)
	}
	if conn.Err() != nil {
		t.Errorf("a notification broke the connection: %v", conn.Err())
	}
}

// COPY ... TO STDOUT through Query has no API to land in. The statement must
// fail — not the connection, and not a silent success with the data gone.
func TestQueryCopyToStdoutFailsTheStatementNotTheConnection(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, frame(pgwire.BackendCopyOutResponse, "\x01\x00\x01\x00\x01")...)
	first = append(first, frame(pgwire.BackendCopyData, "PGCOPY")...)
	first = append(first, frame(pgwire.BackendCopyDone, "")...)
	first = append(first, beCommandComplete("COPY 1")...)

	var next []byte
	next = append(next, beSimple(pgwire.BackendParseComplete)...)
	next = append(next, beSimple(pgwire.BackendBindComplete)...)
	next = append(next, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	next = append(next, beDataRow(int8Val(42))...)
	next = append(next, beCommandComplete("SELECT 1")...)

	srv := &fakeServer{responses: [][]byte{first, beReadyForQuery(), next, beReadyForQuery()}}
	conn := NewConn(srv, Config{})

	err := drain(t, conn.Query(t.Context(), "COPY t TO STDOUT", nil, QueryConfig{BatchRows: 4}))
	if err == nil {
		t.Fatal("COPY TO STDOUT through Query reported success with its data discarded")
	}
	if !strings.Contains(err.Error(), "TO STDOUT") {
		t.Errorf("error = %v, want it to name the copy-out statement", err)
	}
	if conn.Err() != nil {
		t.Fatalf("copy-out broke the connection: %v", conn.Err())
	}
	// The copy-out stream was drained and the next query reads its own rows.
	var got []int64
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 4})
	src.Stream()(func(b sluice.Batch[Row]) bool {
		for _, r := range b.Items {
			v, _ := r.Value(0)
			n, _ := pgtype.DecodeInt8(v)
			got = append(got, n)
		}
		return true
	})
	if err := src.Err(); err != nil {
		t.Fatalf("the query after a refused copy-out failed: %v", err)
	}
	if len(got) != 1 || got[0] != 42 {
		t.Errorf("read %v after the copy-out, want [42]", got)
	}
}

// COPY ... FROM STDIN through Query must answer the server's CopyInResponse
// with CopyFail before resynchronising: the backend ignores Sync while it
// waits for CopyData, so a drain that skips the message hangs the connection
// until its deadline.
func TestQueryCopyFromStdinFailsCleanlyWithCopyFail(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, frame(pgwire.BackendCopyInResponse, "\x01\x00\x01\x00\x01")...)

	srv := &fakeServer{responses: [][]byte{
		first,
		beErrorResponse("57014", "COPY from stdin failed"), // answers the CopyFail
		beReadyForQuery(), // answers the Sync
	}}
	conn := NewConn(srv, Config{})

	err := drain(t, conn.Query(t.Context(), "COPY t FROM STDIN", nil, QueryConfig{BatchRows: 4}))
	if err == nil || !strings.Contains(err.Error(), "CopyFrom") {
		t.Fatalf("error = %v, want a refusal naming Conn.CopyFrom", err)
	}
	if conn.Err() != nil {
		t.Fatalf("the refusal broke the connection: %v", conn.Err())
	}
	// CopyFail actually left: it is what unblocks a real backend.
	types := srv.clientMessages(t)
	if !bytes.ContainsRune(types, rune(pgwire.FrontendCopyFail)) {
		t.Errorf("client messages %q carry no CopyFail — a real backend would wait for CopyData forever", types)
	}
}

// The same refusal on the FetchAll path, which ExecParams always takes. Here
// the Sync left with the query, and a backend still in copy-in ignored it
// (§54.2.6): after the CopyFail it discards everything until a Sync. A
// backend that failed straight after the CopyInResponse had answered that Sync
// already, and ignores the CopyFail. The refusal cannot tell the two apart, so
// it sends CopyFail, Sync and an empty Query, and reads to the ReadyForQuery
// that follows the EmptyQueryResponse.
func TestExecParamsCopyFromStdinFailsCleanlyWithCopyFail(t *testing.T) {
	copyIn := func() []byte {
		var first []byte
		first = append(first, beSimple(pgwire.BackendParseComplete)...)
		first = append(first, beSimple(pgwire.BackendBindComplete)...)
		return append(first, frame(pgwire.BackendCopyInResponse, "\x01\x00\x01\x00\x01")...)
	}
	// What the server answers to the refusal's three messages, in one chunk,
	// and then to the resync's own Sync.
	refusal := func(lead ...[]byte) []byte {
		b := bytes.Join(lead, nil)
		b = append(b, beReadyForQuery()...) // the Sync
		b = append(b, beSimple(pgwire.BackendEmptyQuery)...)
		return append(b, beReadyForQuery()...) // the empty Query
	}
	for name, srv := range map[string]*fakeServer{
		"the backend was waiting for CopyData": {responses: [][]byte{
			copyIn(),
			refusal(beErrorResponse("57014", "COPY from stdin failed")), // the CopyFail drew the error
			beReadyForQuery(),
		}},
		"the backend had failed and answered the query's Sync": {responses: [][]byte{
			append(copyIn(), append(beErrorResponse("42809", "cannot copy to view"), beReadyForQuery()...)...),
			refusal(), // the CopyFail was ignored
			beReadyForQuery(),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			conn := NewConn(srv, Config{})
			_, err := conn.ExecParams(t.Context(), "COPY t FROM STDIN", nil)
			if err == nil || !strings.Contains(err.Error(), "CopyFrom") {
				t.Fatalf("error = %v, want a refusal naming Conn.CopyFrom", err)
			}
			if conn.Err() != nil {
				t.Fatalf("the refusal broke the connection: %v", conn.Err())
			}
			types := srv.clientMessages(t)
			want := []byte{pgwire.FrontendCopyFail, pgwire.FrontendSync, pgwire.FrontendQuery}
			if i := bytes.IndexByte(types, pgwire.FrontendCopyFail); i < 0 || !bytes.HasPrefix(types[i:], want) {
				t.Errorf("client messages %q: want the CopyFail, a Sync and an empty Query", types)
			}
			if srv.pos != len(srv.responses) || srv.readBuf.Len() != 0 {
				t.Errorf("%d of %d answers read, %d bytes pending: a ReadyForQuery is left in the stream", srv.pos, len(srv.responses), srv.readBuf.Len())
			}
		})
	}
}

// A NUL in statement text would end the C string the protocol frames it as,
// and the server would read the rest as the message's other fields. Every
// entry point that sends caller SQL refuses it before a byte is written, and
// the connection stays usable.
func TestSQLWithNULIsRefusedBeforeSending(t *testing.T) {
	const bad = "SELECT 1\x00; DROP TABLE t"
	srv := &fakeServer{responses: [][]byte{cmdCycle("BEGIN")}}
	conn := NewConn(srv, Config{})
	isNUL := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "NUL") {
			t.Errorf("%s: error = %v, want the NUL refused", what, err)
		}
	}

	src := conn.Query(t.Context(), bad, nil, QueryConfig{})
	for range src.Stream() {
	}
	isNUL("Query", src.Err())
	isNUL("Exec", conn.Exec(t.Context(), bad))
	_, err := conn.CopyFrom(t.Context(), bad, CopyConfig{RowsPerTx: 1})
	isNUL("CopyFrom", err)
	if srv.sent.Len() != 0 {
		t.Fatalf("%d bytes reached the wire for refused statements", srv.sent.Len())
	}

	tx, err := conn.Begin(t.Context(), TxConfig{})
	if err != nil {
		t.Fatalf("the connection was not left usable: %v", err)
	}
	before := srv.sent.Len()
	isNUL("Tx.Exec", tx.Exec(t.Context(), bad))
	isNUL("Pipeline", tx.Pipeline(t.Context(), []Part{{SQL: bad}}, QueryConfig{}, func(int, sluice.Batch[Row]) bool { return true }))
	if srv.sent.Len() != before {
		t.Errorf("%d bytes reached the wire inside the transaction", srv.sent.Len()-before)
	}
	if conn.Err() != nil {
		t.Errorf("connection broken by a refused statement: %v", conn.Err())
	}
}

// A SET client_encoding mid-session is announced by a ParameterStatus before
// the statement's ReadyForQuery. Unasked for, it would have every text decoder
// read the new encoding's bytes as UTF-8 without an error, so the connection
// ends at the announcement; a caller who chose the encoding at startup keeps
// theirs.
func TestAnEncodingChangeNobodyAskedForBreaksTheConnection(t *testing.T) {
	setLatin1 := func() []byte {
		var b []byte
		b = append(b, beSimple(pgwire.BackendParseComplete)...)
		b = append(b, beSimple(pgwire.BackendBindComplete)...)
		b = append(b, beSimple(pgwire.BackendNoData)...)
		b = append(b, beCommandComplete("SET")...)
		b = append(b, beParameterStatus("client_encoding", "LATIN1")...)
		return append(b, beReadyForQuery()...)
	}
	start := func(params map[string]string) *Conn {
		t.Helper()
		var b []byte
		b = append(b, beAuth(authOK, "")...)
		b = append(b, beParameterStatus("client_encoding", "UTF8")...)
		b = append(b, beReadyForQuery()...)
		srv := &fakeServer{responses: [][]byte{b, setLatin1(), setLatin1()}}
		conn, err := startup(srv, Config{User: "orders", Params: params})
		if err != nil {
			t.Fatalf("Startup: %v", err)
		}
		return conn
	}
	set := func(conn *Conn) error {
		src := conn.Query(t.Context(), "SET client_encoding = 'LATIN1'", nil, QueryConfig{})
		src.Stream()(func(sluice.Batch[Row]) bool { return true })
		return src.Err()
	}

	conn := start(nil)
	err := set(conn)
	if !errors.Is(err, ErrConnBroken) || !strings.Contains(err.Error(), "LATIN1") {
		t.Errorf("SET client_encoding to LATIN1 = %v, want ErrConnBroken naming the encoding", err)
	}
	if !errors.Is(conn.Err(), ErrConnBroken) {
		t.Errorf("conn.Err() = %v after the encoding changed, want ErrConnBroken", conn.Err())
	}

	conn = start(map[string]string{"client_encoding": "UTF8"})
	if err := set(conn); err != nil {
		t.Errorf("SET client_encoding with the encoding chosen by the caller = %v, want it accepted", err)
	}
	if err := set(conn); err != nil {
		t.Errorf("the next statement = %v, want the connection intact", err)
	}
	if got := conn.Parameter("client_encoding"); got != "LATIN1" {
		t.Errorf("Parameter(client_encoding) = %q, want LATIN1", got)
	}
}

// Execute carries its row limit as an Int32, which the server reads signed and
// takes for "no limit" when it is zero or negative: a BatchRows past it would
// ask for every row, and nothing in the behaviour would point back at the
// configuration (ADR 0018).
func TestBatchRowsOverInt32IsRefused(t *testing.T) {
	big := int64(math.MaxInt32) + 1
	if int64(int(big)) != big {
		t.Skip("int is 32 bits here: the value cannot be configured")
	}
	if _, _, err := batchBounds(QueryConfig{BatchRows: int(big)}); err == nil {
		t.Error("BatchRows 2^31 was accepted; the server would read it as no limit")
	}
	if _, _, err := batchBounds(QueryConfig{BatchRows: int(big - 1)}); err != nil {
		t.Errorf("BatchRows 2^31-1 was refused: %v", err)
	}
}

// PostgreSQL 18 §54.2.9: a message type the backend does not define means
// the message boundary is probably lost, and closing the connection is
// advisable. The two loops that drain to ReadyForQuery — a query stopped
// early, a simple statement — used to skip such a type like any other; they
// break the connection as the other read loops do.
func TestConnUnknownMessageTypeBreaksTheConnectionWhileRecovering(t *testing.T) {
	t.Run("a query stopped early", func(t *testing.T) {
		var head []byte
		head = append(head, beSimple(pgwire.BackendParseComplete)...)
		head = append(head, beSimple(pgwire.BackendBindComplete)...)
		head = append(head, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
		head = append(head, beDataRow(int8Val(1))...)
		head = append(head, beSimple(pgwire.BackendPortalSuspended)...)
		tail := append(frame('z', "invented"), beReadyForQuery()...)

		conn := NewConn(&fakeServer{responses: [][]byte{head, tail}}, Config{})
		src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 1})
		src.Stream()(func(sluice.Batch[Row]) bool { return false })

		if err := conn.Err(); !errors.Is(err, ErrProtocol) {
			t.Errorf("conn.Err() = %v, want ErrProtocol: an unknown type was skipped while resynchronising", err)
		}
	})
	t.Run("a simple statement", func(t *testing.T) {
		var script []byte
		script = append(script, frame('z', "invented")...)
		script = append(script, beCommandComplete("SELECT 1")...)
		script = append(script, beReadyForQuery()...)

		conn := NewConn(&fakeServer{responses: [][]byte{script}}, Config{})
		if err := conn.Exec(t.Context(), "SELECT 1"); !errors.Is(err, ErrProtocol) {
			t.Errorf("Exec = %v, want ErrProtocol", err)
		}
		if conn.Err() == nil {
			t.Error("the connection was left usable after an unknown message type")
		}
	})
}

// The bounds of a connection and a query at their edges: claim holds the
// connection, MaxMessageBytes reaches the reader, BatchBytes may be its ceiling,
// a Bind of exactly the outbound bound goes, and a demand may name no key.
func TestConnBoundsAtTheirEdges(t *testing.T) {
	conn := NewConn(&fakeServer{}, Config{MaxMessageBytes: maxStartupMessage})
	if got := conn.r.MaxMessage(); got != maxStartupMessage {
		t.Errorf("the reader's limit = %d, want Config.MaxMessageBytes's %d", got, maxStartupMessage)
	}
	if err := conn.claim(nil); err != nil || !conn.busy {
		t.Errorf("claim = %v, busy %v; want the connection held", err, conn.busy)
	}

	if _, size, err := batchBounds(QueryConfig{BatchBytes: maxBatchBytes}); err != nil || size != maxBatchBytes {
		t.Errorf("BatchBytes at its ceiling = %d, %v", size, err)
	}

	saved := maxOutgoing
	maxOutgoing = pgwire.BindLen("", maxStmtName, nil) + 4 + 10
	defer func() { maxOutgoing = saved }()
	if err := checkBindLen([]Param{{Value: make([]byte, 10)}}); err != nil {
		t.Errorf("a Bind of exactly the bound: %v", err)
	}
	if err := checkBindLen([]Param{{Value: make([]byte, 11)}}); !errors.Is(err, pgwire.ErrOutgoingTooLarge) {
		t.Errorf("a Bind one byte over: %v", err)
	}

	var d pushdown.Demand
	err := drain(t, NewConn(&fakeServer{}, Config{}).Query(t.Context(), "SELECT 1", nil, QueryConfig{Demand: &d, KeyParam: 0}))
	if err != nil && strings.Contains(err.Error(), "KeyParam") {
		t.Errorf("a demand with no key parameter was refused: %v", err)
	}
}

// FetchAuto asks for a statement whole when its last result fit in one
// batch exactly, and when it was empty.
func TestFetchAutoWholeAtItsEdges(t *testing.T) {
	empty := func(parse bool) [][]byte {
		var b []byte
		if parse {
			b = append(b, beSimple(pgwire.BackendParseComplete)...)
		}
		b = append(b, beSimple(pgwire.BackendBindComplete)...)
		b = append(b, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
		b = append(b, beCommandComplete("SELECT 0")...)
		if parse {
			return [][]byte{b, beReadyForQuery()}
		}
		return [][]byte{append(b, beReadyForQuery()...)}
	}
	for name, script := range map[string][][]byte{
		"exactly one batch": slices.Concat(oneRow(), oneRowWhole()),
		"no row":            slices.Concat(empty(true), empty(false)),
	} {
		srv := &fakeServer{responses: script}
		conn := NewConn(srv, Config{})
		cfg := QueryConfig{BatchRows: 1}
		if err := drain(t, conn.Query(t.Context(), "SELECT id", nil, cfg)); err != nil {
			t.Fatal(err)
		}
		n := len(srv.clientMessages(t))
		if err := drain(t, conn.Query(t.Context(), "SELECT id", nil, cfg)); err != nil {
			t.Fatal(err)
		}
		if got := sentSince(t, srv, n); !slices.Equal(got, wholeRead) {
			t.Errorf("%s: the second execution sent %q, want %q", name, got, wholeRead)
		}
	}
}

// A moved bound is written into the query's own copy of the parameters,
// never into the caller's slice.
func TestReplanLeavesTheCallersParameters(t *testing.T) {
	var d pushdown.Demand
	d.AdvanceTo(int8Val(10))
	caller := []Param{{OID: pgtype.OIDInt8, Value: int8Val(0)}}
	q := &query{demand: pushdown.NewReader(&d), keyParam: 1, params: caller, allowed: -1, batchRows: 2}
	if !q.replan() {
		t.Fatal("replan did not see the bound move")
	}
	if !bytes.Equal(caller[0].Value, int8Val(0)) {
		t.Errorf("the caller's parameter became % x", caller[0].Value)
	}
	if !bytes.Equal(q.params[0].Value, int8Val(10)) {
		t.Errorf("the query's parameter = % x, want the bound", q.params[0].Value)
	}
}

// emit honours a limit down to zero, and sizes the next batch to what the
// limit still allows.
func TestEmitHonoursTheLimit(t *testing.T) {
	rowsOf := func(n int) *RowBlock {
		r := newRows(1, 10, 0)
		for i := range n {
			if err := r.appendRow(dataRow(int8Val(int64(i)))); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	conn := NewConn(&fakeServer{}, Config{})
	q := &query{conn: conn, ctx: t.Context(), batchRows: 10, allowed: 5, rows: rowsOf(3)}
	q.emit(func(sluice.Batch[Row]) bool { return true })
	if q.allowed != 2 || q.rowsWanted != 2 {
		t.Errorf("after 3 of 5 rows: allowed %d, next batch %d; want 2 and 2", q.allowed, q.rowsWanted)
	}
	q = &query{conn: conn, ctx: t.Context(), batchRows: 10, allowed: 0, rows: rowsOf(1)}
	q.emit(func(sluice.Batch[Row]) bool { return true })
	if q.rowsRead != 0 {
		t.Errorf("a limit of zero let %d rows through", q.rowsRead)
	}
}

// A connection that ends during a resync, without the FATAL that explains
// it, is broken; one that sends a ParameterStatus it cannot read is read on
// to its ReadyForQuery and stays good. A PANIC closes like a FATAL; an
// ERROR does not.
func TestResyncAtItsEdges(t *testing.T) {
	var first []byte
	first = append(first, beSimple(pgwire.BackendParseComplete)...)
	first = append(first, beSimple(pgwire.BackendBindComplete)...)
	first = append(first, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	first = append(first, beDataRow(int8Val(1))...)
	first = append(first, beSimple(pgwire.BackendPortalSuspended)...)
	stopEarly := func(conn *Conn) error {
		src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 1})
		src.Stream()(func(sluice.Batch[Row]) bool { return false })
		return src.Err()
	}

	conn := NewConn(&fakeServer{responses: [][]byte{first}}, Config{})
	_ = stopEarly(conn)
	if !errors.Is(conn.Err(), ErrConnBroken) {
		t.Errorf("a connection that ended during the resync: Err = %v, want ErrConnBroken", conn.Err())
	}

	srv := &fakeServer{responses: slices.Concat(
		[][]byte{first, append(frame(pgwire.BackendParameterStatus, "no terminator"), beReadyForQuery()...)},
		oneRowWhole())}
	conn = NewConn(srv, Config{})
	if err := stopEarly(conn); !errors.Is(err, ErrProtocol) {
		t.Errorf("a resync past an unreadable ParameterStatus = %v, want its ErrProtocol", err)
	}
	if err := conn.Err(); err != nil {
		t.Fatalf("an unreadable ParameterStatus broke the connection: %v", err)
	}
	var got []int64
	src := conn.Query(t.Context(), "SELECT id", nil, QueryConfig{Fetch: FetchAll})
	src.Stream()(func(b sluice.Batch[Row]) bool {
		for _, r := range b.Items {
			v, _ := r.Value(0)
			n, _ := pgtype.DecodeInt8(v)
			got = append(got, n)
		}
		return true
	})
	if err := src.Err(); err != nil || !slices.Equal(got, []int64{1}) {
		t.Errorf("the query after the resync = %v, %v; want its own row", got, err)
	}

	conn = NewConn(&fakeServer{}, Config{})
	if err := conn.closedAfter(&Error{Severity: "ERROR"}, io.EOF); err != nil {
		t.Errorf("closedAfter an ERROR = %v, want nil", err)
	}
	if err := conn.closedAfter(&Error{Severity: "PANIC"}, io.EOF); err == nil {
		t.Error("closedAfter a PANIC = nil, want the server's close")
	}
}

// A ParameterStatus the reader cannot read fails the statement it arrived
// in, and the connection stays good.
func TestAnUnreadableParameterStatusFailsTheQuery(t *testing.T) {
	var chunk []byte
	chunk = append(chunk, beSimple(pgwire.BackendParseComplete)...)
	chunk = append(chunk, beSimple(pgwire.BackendBindComplete)...)
	chunk = append(chunk, beRowDescription([]string{"id"}, []uint32{pgtype.OIDInt8})...)
	chunk = append(chunk, frame(pgwire.BackendParameterStatus, "no terminator")...)
	chunk = append(chunk, beDataRow(int8Val(1))...)
	chunk = append(chunk, beCommandComplete("SELECT 1")...)
	conn := NewConn(&fakeServer{responses: [][]byte{chunk, beReadyForQuery()}}, Config{})
	if err := drain(t, conn.Query(t.Context(), "SELECT id", nil, QueryConfig{BatchRows: 8})); !errors.Is(err, ErrProtocol) {
		t.Errorf("Query = %v, want ErrProtocol", err)
	}
	if err := conn.Err(); err != nil {
		t.Errorf("the connection is broken: %v", err)
	}
}

// LookupType reads its one row in one round trip: one Execute, then the
// Sync, never a second Execute to learn that nothing follows the row.
func TestLookupTypeIsOneRoundTrip(t *testing.T) {
	var script []byte
	script = append(script, beSimple(pgwire.BackendParseComplete)...)
	script = append(script, beSimple(pgwire.BackendBindComplete)...)
	script = append(script, beRowDescription([]string{"oid", "typarray"}, []uint32{pgtype.OIDOID, pgtype.OIDOID})...)
	script = append(script, beDataRow(pgtype.AppendOID(nil, 16385), pgtype.AppendOID(nil, 16390))...)
	script = append(script, beCommandComplete("SELECT 1")...)
	script = append(script, beReadyForQuery()...)

	srv := &fakeServer{responses: [][]byte{script}}
	conn := NewConn(srv, Config{})
	oids, err := conn.LookupType(t.Context(), "hstore")
	if err != nil || oids != (pgtype.TypeOIDs{OID: 16385, ArrayOID: 16390}) {
		t.Fatalf("LookupType = %+v, %v; want 16385, 16390", oids, err)
	}
	sent := srv.clientMessages(t)
	want := []byte{pgwire.FrontendParse, pgwire.FrontendBind, pgwire.FrontendDescribe, pgwire.FrontendExecute, pgwire.FrontendSync}
	if !slices.Equal(sent, want) {
		t.Errorf("client sent %q, want %q", sent, want)
	}
}
