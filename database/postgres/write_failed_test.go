package postgres

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// The server said why it was closing (a FATAL ErrorResponse) and closed; the
// next write then fails. Every write the caller's goroutine makes gives the
// read its chance before it breaks the connection, so the call reports the
// server's reason, not the broken pipe the write ran into.

// goneLink is a server that spoke and left: Read serves what it sent, then the
// end of the stream; Write succeeds okWrites times, then fails as on a socket
// the peer closed.
//
// Like a socket, it reads nothing once it has been closed: a read that follows
// a close of the package's own finds the server's reason gone.
type goneLink struct {
	in       *bytes.Reader
	okWrites int
	closed   atomic.Bool
}

func (l *goneLink) Read(p []byte) (int, error) {
	if l.closed.Load() {
		return 0, net.ErrClosed
	}
	if l.in.Len() > 0 {
		return l.in.Read(p)
	}
	return 0, io.EOF
}

func (l *goneLink) Write(p []byte) (int, error) {
	if l.okWrites > 0 {
		l.okWrites--
		return len(p), nil
	}
	return 0, syscall.EPIPE
}
func (l *goneLink) Close() error { l.closed.Store(true); return nil }

func goneAfter(answer []byte, okWrites int) *Conn {
	return NewConn(&goneLink{in: bytes.NewReader(answer), okWrites: okWrites}, Config{})
}

var idleFatal = beFatal("57P05", "terminating connection due to idle-session timeout")

// firstRow starts a copy and writes one row: the transaction and the COPY are
// opened by that first write, not by CopyFrom.
func firstRow(c *Conn, sql string) error {
	cp, err := c.CopyFrom(context.Background(), sql, CopyConfig{RowsPerTx: 100})
	if err != nil {
		return err
	}
	id, name := int64(1), "a"
	return cp.WriteTuples(tuple(&id, &name), 1)
}

var (
	beginAnswer = append(beCommandComplete("BEGIN"), beReadyForQuery()...)
	textCopyIn  = frame(pgwire.BackendCopyInResponse, "\x00\x00\x00")
)

func TestAWriteThatFailsAfterTheServersFatalReportsTheFatal(t *testing.T) {
	for _, op := range []struct {
		name   string
		answer []byte // what the server said before it closed; idleFatal when nil
		ok     int    // writes the link takes before it fails
		run    func(*Conn) error
	}{
		{name: "Conn.Exec", run: func(c *Conn) error { return c.Exec(t.Context(), "UPDATE orders SET status = 'late'") }},
		{name: "Conn.ExecParams", run: func(c *Conn) error {
			_, err := c.ExecParams(t.Context(), "UPDATE orders SET status = $1", []Param{{Value: []byte("late")}})
			return err
		}},
		{name: "Conn.Query", run: func(c *Conn) error {
			src := c.Query(t.Context(), "SELECT id FROM orders", nil, QueryConfig{})
			src.Stream()(func(sluice.Batch[Row]) bool { return true })
			return src.Err()
		}},
		{name: "Conn.Begin", run: func(c *Conn) error { _, err := c.Begin(t.Context(), TxConfig{}); return err }},
		{name: "Listener.subscribe", run: func(c *Conn) error { return (&Listener{c: c}).subscribe("LISTEN a") }},
		{name: "Conn.startReplication", run: func(c *Conn) error { return c.startReplication("START_REPLICATION") }},
		{name: "Replication.report", run: func(c *Conn) error {
			return (&Replication{c: c, interval: time.Hour}).report(true)
		}},
		{name: "Replication.finish, status update", run: func(c *Conn) error {
			return (&Replication{c: c, interval: time.Hour}).finish()
		}},
		{name: "Replication.finish, CopyDone", ok: 1, run: func(c *Conn) error {
			return (&Replication{c: c, interval: time.Hour}).finish()
		}},
		{
			name: "Replication.readBatch, CopyDone answering the server's", answer: append(frame(pgwire.BackendCopyDone, ""), idleFatal...),
			run: func(c *Conn) error {
				_, err := (&Replication{c: c, batch: 1, batchBytes: defaultBatchBytes, interval: time.Hour}).readBatch()
				return err
			},
		},
		{name: "Conn.CopyFrom, the COPY statement", answer: append(append([]byte{}, beginAnswer...), idleFatal...), ok: 1, run: func(c *Conn) error {
			return firstRow(c, "COPY o (id, name) FROM STDIN WITH (FORMAT BINARY)")
		}},
		{
			name: "Conn.CopyFrom, refusing a text-format copy", answer: append(append(append([]byte{}, beginAnswer...), textCopyIn...), idleFatal...), ok: 2,
			run: func(c *Conn) error {
				return firstRow(c, "COPY o (id, name) FROM STDIN")
			},
		},
		{name: "Conn.Exec, refusing a COPY", answer: append(append([]byte{}, beCopyInResponse()...), idleFatal...), ok: 1, run: func(c *Conn) error {
			return c.Exec(t.Context(), "COPY o FROM STDIN")
		}},
		// The FATAL is read by the loop that was waiting for something else, and
		// the end of the stream comes after it.
		{name: "Listener.subscribe, FATAL then the end of the stream", ok: 1, run: func(c *Conn) error {
			return (&Listener{c: c}).subscribe("LISTEN a")
		}},
		{
			name: "Conn.CopyFrom, FATAL answering the COPY statement", answer: append(append([]byte{}, beginAnswer...), idleFatal...), ok: 2,
			run: func(c *Conn) error {
				return firstRow(c, "COPY o (id, name) FROM STDIN WITH (FORMAT BINARY)")
			},
		},
	} {
		t.Run(op.name, func(t *testing.T) {
			answer := op.answer
			if answer == nil {
				answer = idleFatal
			}
			wantClosedBy(t, op.run(goneAfter(answer, op.ok)), "57P05")
		})
	}
}

func TestAWriteThatFailsMidQueryReportsTheServersFatal(t *testing.T) {
	// The first batch arrived whole and the FATAL behind it; the request for
	// the second batch finds the socket gone.
	var script []byte
	for _, m := range [][]byte{
		beSimple(pgwire.BackendParseComplete), beSimple(pgwire.BackendBindComplete),
		beRowDescription([]string{"n"}, []uint32{20}), beDataRow(int8Val(1)),
		beSimple(pgwire.BackendPortalSuspended), idleFatal,
	} {
		script = append(script, m...)
	}
	src := goneAfter(script, 1).Query(t.Context(), "SELECT n FROM t", nil, QueryConfig{BatchRows: 1, Fetch: FetchBatches})
	src.Stream()(func(sluice.Batch[Row]) bool { return true })
	wantClosedBy(t, src.Err(), "57P05")
}

// A FATAL the read had already met when the Sync fails is the connection's
// reason too, not only the call's.
func TestAFatalReadBeforeAFailedSyncIsTheConnectionsError(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   int
	}{{"the Sync fails", 1}, {"the Sync leaves and the stream ends", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			c := goneAfter(append(beSimple(pgwire.BackendParseComplete), idleFatal...), tc.ok)
			src := c.Query(t.Context(), "SELECT n FROM t", nil, QueryConfig{Fetch: FetchBatches})
			src.Stream()(func(sluice.Batch[Row]) bool { return true })
			wantClosedBy(t, c.Err(), "57P05")
		})
	}
}

// The Sync that ends a query is a write too, whether the result completed
// (oweReady) or the consumer left it unfinished (resync).
func TestASyncThatFailsAfterTheServersFatalReportsTheFatal(t *testing.T) {
	t.Run("result complete", func(t *testing.T) {
		script := append(append(append([]byte{}, beSimple(pgwire.BackendParseComplete)...), beSimple(pgwire.BackendBindComplete)...),
			append(beRowDescription([]string{"n"}, []uint32{20}), beDataRow(int8Val(1))...)...)
		script = append(append(script, beCommandComplete("SELECT 1")...), idleFatal...)
		src := goneAfter(script, 1).Query(t.Context(), "SELECT n FROM t", nil, QueryConfig{BatchRows: 10, Fetch: FetchBatches})
		src.Stream()(func(sluice.Batch[Row]) bool { return true })
		wantClosedBy(t, src.Err(), "57P05")
	})
	t.Run("result unfinished", func(t *testing.T) {
		q := &query{conn: goneAfter(append(beDataRow(int8Val(1)), idleFatal...), 0), ctx: t.Context()}
		wantClosedBy(t, q.resync(), "57P05")
	})
}

func TestAStartupWriteThatFailsAfterTheServersFatalReportsTheFatal(t *testing.T) {
	fatal := beFatal("53300", "sorry, too many clients already")
	for _, tc := range []struct {
		name     string
		answer   []byte
		okWrites int
	}{
		{"startup packet", fatal, 0},
		{"password", append(frame(pgwire.BackendAuthentication, "\x00\x00\x00\x03"), fatal...), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial := func(context.Context) (io.ReadWriteCloser, error) {
				return &goneLink{in: bytes.NewReader(tc.answer), okWrites: tc.okWrites}, nil
			}
			_, err := Connect(t.Context(), dial, Config{User: "u", Password: "p", Database: "d", AllowCleartextPassword: true})
			var pgErr *Error
			if !errors.As(err, &pgErr) || pgErr.Code != "53300" {
				t.Errorf("err = %v; want the server's 53300 reachable by errors.As", err)
			}
			// Read as the server's refusal, as authenticate reports one it reads.
			if err != nil && (contains(err, "out of sync") || !errors.Is(err, ErrConnBroken)) {
				t.Errorf("err = %v; want the refusal, still an ErrConnBroken", err)
			}
		})
	}
}

// A plain ERROR is not the announcement of a close: the write's failure is
// what the call reports.
func TestAWriteThatFailsAfterAnOrdinaryErrorReportsTheWrite(t *testing.T) {
	c := goneAfter(beErrorResponse("23505", "duplicate"), 0)
	err := c.Exec(t.Context(), "UPDATE orders SET status = 'late'")
	if !errors.Is(err, ErrConnBroken) || !errors.Is(err, syscall.EPIPE) {
		t.Errorf("err = %v, want a broken connection carrying the write's failure", err)
	}
	if contains(err, "closed by the server") {
		t.Errorf("err = %v: a plain ERROR is taken for the server announcing its close", err)
	}
}

// A peer that refuses the write and never speaks holds the call for the
// grace the sender path gives, not longer.
func TestAWriteThatFailsToAMutePeerReturnsAfterTheGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewConn(&mutePeer{closed: make(chan struct{})}, Config{})
		start := time.Now()
		err := c.Exec(t.Context(), "UPDATE orders SET status = 'late'")
		if !errors.Is(err, ErrConnBroken) || !errors.Is(err, syscall.EPIPE) {
			t.Errorf("err = %v, want a broken connection carrying the write's failure", err)
		}
		if waited := time.Since(start); waited != drainGrace {
			t.Errorf("returned after %v, want the %v the read was left", waited, drainGrace)
		}
	})
}

// A message the writer refused never crossed the wire: there is nothing to
// read for, and the call does not wait.
func TestARefusedMessageDoesNotWaitForTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewConn(&mutePeer{closed: make(chan struct{})}, Config{})
		start := time.Now()
		err := c.writeFailed("sending a test", pgwire.ErrOutgoingTooLarge)
		if !errors.Is(err, ErrConnBroken) || !errors.Is(err, pgwire.ErrOutgoingTooLarge) {
			t.Errorf("err = %v, want a broken connection carrying the refusal", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("returned after %v, want no wait", waited)
		}
	})
}

// copyLink answers BEGIN and the COPY, then is terminated while the third
// write (the CopyData) is under way: the FATAL and the end of the stream are
// handed to the copy's reader first, and only then does the write fail.
type copyLink struct {
	failAt  int // the write that fails, the third (the first CopyData) when zero
	mu      sync.Mutex
	cond    *sync.Cond
	in      bytes.Buffer
	writes  int
	gone    bool
	eof     chan struct{}
	eofOnce sync.Once
}

func newCopyLink(failAt int) *copyLink {
	l := &copyLink{failAt: failAt, eof: make(chan struct{})}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *copyLink) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.in.Len() == 0 {
		if l.gone {
			l.eofOnce.Do(func() { close(l.eof) })
			return 0, io.EOF
		}
		l.cond.Wait()
	}
	return l.in.Read(p)
}

func (l *copyLink) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.writes++
	if l.failAt == 0 {
		l.failAt = 3
	}
	switch {
	case l.writes == 1:
		l.in.Write(append(beCommandComplete("BEGIN"), beReadyForQuery()...))
	case l.writes == 2:
		l.in.Write(beCopyInResponse())
	case l.writes < l.failAt:
	default:
		l.in.Write(beFatal("57P01", "terminating connection due to administrator command"))
		l.gone = true
		l.cond.Broadcast()
		l.mu.Unlock()
		select {
		case <-l.eof: // the reader has had the FATAL and the end of the stream
		case <-time.After(10 * time.Second):
		}
		return 0, syscall.EPIPE
	}
	l.cond.Broadcast()
	l.mu.Unlock()
	return len(p), nil
}

func (l *copyLink) Close() error {
	l.mu.Lock()
	l.gone = true
	l.cond.Broadcast()
	l.mu.Unlock()
	return nil
}

func TestACopyWhoseWriteFailsAfterTheServersFatalReportsTheFatal(t *testing.T) {
	conn := NewConn(newCopyLink(0), Config{})
	defer conn.Close()
	cp, err := conn.CopyFrom(t.Context(), "COPY orders (id, name) FROM STDIN WITH (FORMAT BINARY)",
		CopyConfig{RowsPerTx: 100, ChunkBytes: 1})
	if err != nil {
		t.Fatalf("CopyFrom: %v", err)
	}
	id, name := int64(1), "a"
	werr := cp.WriteTuples(tuple(&id, &name), 1)
	if werr == nil {
		werr = cp.Close(context.Background())
	}
	wantClosedBy(t, werr, "57P01")
}

// The copy's own writes, each after the one before it: the CopyData of a row,
// the CopyFail of an Abort, the CopyDone of a Close.
func TestACopyWriteThatFailsAfterTheServersFatalReportsTheFatalAtEachStep(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failAt int
		chunk  int // 1 sends each row at once; the default buffers it until the end
		run    func(*Copier) error
	}{
		{"CopyData", 3, 1, func(cp *Copier) error {
			id, name := int64(1), "a"
			return cp.WriteTuples(tuple(&id, &name), 1)
		}},
		{"CopyFail", 3, 0, func(cp *Copier) error { return cp.Abort("test") }},
		{"CopyDone", 4, 0, func(cp *Copier) error { return cp.Close(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := NewConn(newCopyLink(tc.failAt), Config{})
			defer conn.Close()
			cp, err := conn.CopyFrom(t.Context(), "COPY orders (id, name) FROM STDIN WITH (FORMAT BINARY)", CopyConfig{RowsPerTx: 100, ChunkBytes: tc.chunk})
			if err != nil {
				t.Fatalf("CopyFrom: %v", err)
			}
			if tc.name != "CopyData" { // the row is written before the step under test
				id, name := int64(1), "a"
				if err := cp.WriteTuples(tuple(&id, &name), 1); err != nil {
					t.Fatalf("WriteTuples: %v", err)
				}
			}
			wantClosedBy(t, tc.run(cp), "57P01")
		})
	}
}

// refusedLink answers BEGIN and the COPY; the first CopyData draws an ERROR
// and a ReadyForQuery, which is where the copy's reader stops, then a FATAL
// and the end of the stream while the caller is away; the write after fails.
type refusedLink struct {
	mu     sync.Mutex
	cond   *sync.Cond
	in     bytes.Buffer
	writes int
	gone   bool
}

func newRefusedLink() *refusedLink {
	l := &refusedLink{}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *refusedLink) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.in.Len() == 0 {
		if l.gone {
			return 0, io.EOF
		}
		l.cond.Wait()
	}
	return l.in.Read(p)
}

func (l *refusedLink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer l.cond.Broadcast()
	l.writes++
	switch l.writes {
	case 1:
		l.in.Write(beginAnswer)
	case 2:
		l.in.Write(beCopyInResponse())
	case 3:
		l.in.Write(beErrorResponse("23505", "duplicate"))
		l.in.Write(frame(pgwire.BackendReadyForQuery, "E"))
		l.in.Write(beFatal("25P03", "terminating connection due to idle-in-transaction timeout"))
		l.gone = true
	default:
		return 0, syscall.EPIPE
	}
	return len(p), nil
}

func (l *refusedLink) Close() error {
	l.mu.Lock()
	l.gone = true
	l.cond.Broadcast()
	l.mu.Unlock()
	return nil
}

// A row the server refused ended the COPY, and its idle-in-transaction timeout
// then closed the session while the caller was away: the next write fails, and
// both what the server said are reported, the refusal first.
func TestACopyRefusedThenClosedByTheServerReportsBoth(t *testing.T) {
	for _, end := range []string{"Close", "Abort"} {
		t.Run(end, func(t *testing.T) {
			conn := NewConn(newRefusedLink(), Config{})
			defer conn.Close()
			cp, err := conn.CopyFrom(t.Context(), "COPY o (id, name) FROM STDIN WITH (FORMAT BINARY)", CopyConfig{RowsPerTx: 100, ChunkBytes: 1})
			if err != nil {
				t.Fatal(err)
			}
			id, name := int64(1), "a"
			if err := cp.WriteTuples(tuple(&id, &name), 1); err != nil {
				t.Fatalf("WriteTuples: %v", err)
			}
			if end == "Close" {
				err = cp.Close(context.Background())
			} else {
				err = cp.Abort("test")
			}
			// The refusal first, as WriteTuples reports it; the close after it, and
			// in the connection's own error.
			var pgErr *Error
			if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
				t.Errorf("err = %v; want the refusal (23505) first", err)
			}
			if !errors.Is(err, ErrConnBroken) || !contains(err, "25P03") {
				t.Errorf("err = %v; want the server's close (25P03) after it", err)
			}
			wantClosedBy(t, conn.Err(), "25P03")
		})
	}
}

// strictLink is a transport whose second Close fails, as a socket's does.
type strictLink struct {
	mutePeer
	closes atomic.Int32
	err    error // what the first Close returns
}

func (l *strictLink) Close() error {
	if l.closes.Add(1) > 1 {
		return net.ErrClosed
	}
	_ = l.mutePeer.Close()
	return l.err
}

// A transport the package closed itself, because a write failed, is not
// closed twice: Close reports nothing for it, and still reports a transport
// that fails to close when the package had not.
func TestCloseAfterThePackageClosedTheTransportReportsNothing(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(*Conn) error
	}{
		{"Conn.Exec", func(c *Conn) error { return c.Exec(t.Context(), "UPDATE orders SET status = 'late'") }},
		{"Tx.Pipeline", func(c *Conn) error { return runPipeline(t.Context(), c) }},
		{"Tx.Savepoints", func(c *Conn) error { return runSavepoints(t.Context(), c) }},
	} {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &strictLink{mutePeer: mutePeer{closed: make(chan struct{})}}
				c := NewConn(l, Config{})
				if err := op.run(c); !errors.Is(err, ErrConnBroken) {
					t.Fatalf("err = %v, want a broken connection", err)
				}
				if l.closes.Load() == 0 {
					t.Fatal("the transport was not closed by the failed write: the case is not the one under test")
				}
				if err := c.Close(); err != nil {
					t.Errorf("Close = %v, want nil for a transport the package had closed", err)
				}
			})
		})
	}
	// A transport the ctx, or a cancellation that could not be confirmed, closed.
	for _, op := range []struct {
		name string
		run  func(context.Context, *quietLink) error
	}{
		{"Conn.Exec, cancellation not confirmed", func(ctx context.Context, l *quietLink) error {
			c := NewConn(l, Config{})
			c.cancelKey = &CancelKey{PID: 9, Secret: testSecret}
			c.cancelDial = func(context.Context) (io.ReadWriteCloser, error) { return nil, errors.New("no route") }
			err := c.Exec(ctx, "SELECT pg_sleep(60)")
			return errors.Join(err, c.Close())
		}},
		{"Conn.Exec, cancellation confirmed and ineffective", func(ctx context.Context, l *quietLink) error {
			c := NewConn(l, Config{})
			c.cancelKey = &CancelKey{PID: 9, Secret: testSecret}
			c.cancelDial = cancelHolding(0, make(chan []byte, 1))
			c.cancelTimeout = 2 * time.Second
			err := c.Exec(ctx, "SELECT pg_sleep(60)")
			return errors.Join(err, c.Close())
		}},
		{"Listener.Notifications, ctx ended", func(ctx context.Context, l *quietLink) error {
			li := &Listener{c: NewConn(l, Config{}), batch: 10}
			src := li.Notifications(ctx)
			src.Stream()(func(sluice.Batch[Notification]) bool { return true })
			return errors.Join(src.Err(), li.Close())
		}},
		{"Replication.Changes, ctx ended", func(ctx context.Context, l *quietLink) error {
			r := &Replication{c: NewConn(l, Config{}), batch: 10, batchBytes: defaultBatchBytes, interval: time.Hour}
			src := r.Changes(ctx)
			src.Stream()(func(sluice.Batch[Change]) bool { return true })
			return errors.Join(src.Err(), r.Close())
		}},
	} {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				l := &quietLink{closed: make(chan struct{})}
				err := op.run(ctx, l)
				if l.closes.Load() != 1 {
					t.Fatalf("the transport was closed %d times, want once: the package's own close, and none after", l.closes.Load())
				}
				if errors.Is(err, net.ErrClosed) {
					t.Errorf("err = %v: Close reported a close the package had already made", err)
				}
			})
		})
	}
	t.Run("a real close error is reported", func(t *testing.T) {
		failing := errors.New("close failed")
		c := NewConn(&strictLink{mutePeer: mutePeer{closed: make(chan struct{})}, err: failing}, Config{})
		if err := c.Close(); !errors.Is(err, failing) {
			t.Errorf("Close = %v, want %v", err, failing)
		}
	})
}

// quietLink takes every write and says nothing: Read returns only once the
// transport is closed. Its second Close fails, as a socket's does.
type quietLink struct {
	closed chan struct{}
	closes atomic.Int32
}

func (l *quietLink) Write(p []byte) (int, error) { return len(p), nil }
func (l *quietLink) Read([]byte) (int, error)    { <-l.closed; return 0, net.ErrClosed }
func (l *quietLink) Close() error {
	if l.closes.Add(1) > 1 {
		return net.ErrClosed
	}
	close(l.closed)
	return nil
}
