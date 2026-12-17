package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/internal/pgwire"
)

// owedServer is a loopback server that answers a batched one-row read the way
// a backend does, one connection per script: the result at the Execute, the
// ReadyForQuery at the Sync. rfqWithResult sends the ReadyForQuery with the
// result instead, which leaves it in the client's read buffer when the client
// stops at the CommandComplete; afterRFQ is written behind the ReadyForQuery
// (a terminated backend's FATAL) before the connection closes.
type owedServer struct {
	ln            net.Listener
	rfqWithResult bool
	bound         time.Duration         // Config.CancelTimeout of the connections dialled
	afterRFQ      func(conn int) []byte // nil or empty: nothing
	stall         func(conn int) bool   // the ReadyForQuery stops after three bytes, the connection stays open
	beforeRFQ     []byte                // written ahead of the ReadyForQuery: a ParameterStatus, a notice

	mu    sync.Mutex
	conns int
	open  []net.Conn
}

func newOwedServer(t *testing.T) *owedServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &owedServer{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			n := s.conns
			s.open = append(s.open, nc)
			s.mu.Unlock()
			go s.serve(nc, n)
		}
	}()
	return s
}

func (s *owedServer) serve(nc net.Conn, n int) {
	defer nc.Close()
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(nc, hdr[:]); err != nil {
			return
		}
		body := int(binary.BigEndian.Uint32(hdr[1:])) - 4
		if _, err := io.CopyN(io.Discard, nc, int64(body)); err != nil {
			return
		}
		var out []byte
		switch hdr[0] {
		case 'E':
			out = append(out, beSimple(pgwire.BackendParseComplete)...)
			out = append(out, beSimple(pgwire.BackendBindComplete)...)
			out = append(out, beRowDescription([]string{"n"}, []uint32{pgtype.OIDInt8})...)
			out = append(out, beDataRow(int8Val(1))...)
			out = append(out, beCommandComplete("SELECT 1")...)
			if s.rfqWithResult {
				out = append(out, beReadyForQuery()...)
			}
		case 'S':
			out = append(out, s.beforeRFQ...)
			switch {
			case s.stall != nil && s.stall(n):
				out = append(out, beReadyForQuery()[:3]...)
			case !s.rfqWithResult:
				out = append(out, beReadyForQuery()...)
			}
			if s.afterRFQ != nil {
				out = append(out, s.afterRFQ(n)...)
			}
		case 'X':
			return
		}
		if len(out) > 0 {
			if _, err := nc.Write(out); err != nil {
				return
			}
		}
		if hdr[0] == 'S' && s.afterRFQ != nil && len(s.afterRFQ(n)) > 0 {
			return
		}
	}
}

func (s *owedServer) dial(ctx context.Context) (*Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "tcp", s.ln.Addr().String())
	if err != nil {
		return nil, err
	}
	return NewConn(nc, Config{CancelTimeout: s.bound}), nil
}

func (s *owedServer) pool(t *testing.T) (*Pool, *int) {
	t.Helper()
	made := new(int)
	p := NewPool(1, func(ctx context.Context) (*Conn, error) {
		*made++
		return s.dial(ctx)
	})
	t.Cleanup(func() { _ = p.Close() })
	return p, made
}

// closeAll ends every connection the server holds, which frees a client a
// failing test left waiting on one.
func (s *owedServer) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, nc := range s.open {
		_ = nc.Close()
	}
}

// needsPeek skips a test on a build whose idle look cannot reach a socket:
// there the pool lends an idle connection as it is, and these cases say
// nothing.
func needsPeek(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if _, looked := peekIdle(nc); !looked {
		t.Skip("the idle look cannot reach a socket on this build")
	}
}

// waitSocket waits until the socket shows bytes or an end to the idle look.
func waitSocket(t *testing.T, c *Conn) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if c.socketHeard() {
			return
		}
	}
	t.Fatal("the server's end never reached the idle connection")
}

// waitHeard waits until the connection has bytes or an end to show its idle
// look, under a generous deadline.
func waitHeard(t *testing.T, c *Conn) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if c.r.Pending() || c.socketHeard() {
			return
		}
	}
	t.Fatal("the server's bytes never reached the idle connection")
}

func readBatched(t *testing.T, p *Pool, i int) {
	t.Helper()
	src := p.Query(t.Context(), fmt.Sprintf("SELECT %d", i), nil, QueryConfig{BatchRows: 2})
	rows := 0
	_ = src.Consume(func(b sluice.Batch[Row]) bool { rows += b.Len(); return true })
	if err := src.Err(); err != nil || rows != 1 {
		t.Fatalf("read %d: %d rows, %v; want 1 row and no error", i, rows, err)
	}
}

// A batched read leaves its ReadyForQuery to be read later. The pool reads it
// before looking at the connection, where it took the answer to its own
// Sync for the server having spoken, closed a sound connection and opened
// another at nearly every read.
func TestPoolLendsAgainAConnectionWhoseReadyForQueryIsOwed(t *testing.T) {
	needsPeek(t)
	for _, tc := range []struct {
		name          string
		rfqWithResult bool
	}{{"the answer is on the socket", false}, {"the answer is in the read buffer", true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newOwedServer(t)
			s.rfqWithResult = tc.rfqWithResult
			p, made := s.pool(t)
			for i := range 5 {
				readBatched(t, p, i)
				waitHeard(t, p.idle[0]) // the ReadyForQuery arrives while the connection sits idle
			}
			if *made != 1 {
				t.Errorf("%d connections for 5 reads in turn on a pool of 1, want 1", *made)
			}
		})
	}
}

// What the server said behind the owed ReadyForQuery still counts: a FATAL
// that follows it replaces the connection.
func TestPoolReplacesAConnectionTerminatedBehindItsOwedReadyForQuery(t *testing.T) {
	needsPeek(t)
	for _, withResult := range []bool{false, true} {
		t.Run(fmt.Sprint("rfq with the result: ", withResult), func(t *testing.T) {
			s := newOwedServer(t)
			s.rfqWithResult = withResult
			s.afterRFQ = func(conn int) []byte {
				if conn == 1 {
					return beFatal("57P01", "terminating connection due to administrator command")
				}
				return nil
			}
			p, made := s.pool(t)
			readBatched(t, p, 1)
			waitSocket(t, p.idle[0]) // the FATAL, behind the ReadyForQuery
			readBatched(t, p, 2)
			if *made != 2 {
				t.Errorf("%d connections, want the terminated one replaced by a second", *made)
			}
		})
	}
}

// A server that began its answer to the Sync and went silent must not hold
// the next call, its token or Pool.Close for good, and no cancellation
// exists to send: nothing of the call has been written. The read is cut at
// Config.CancelTimeout, and the connection is closed.
func TestPoolDoesNotWaitOnAHalfAnsweredReadyForQuery(t *testing.T) {
	needsPeek(t)
	s := newOwedServer(t)
	s.bound = 300 * time.Millisecond
	s.stall = func(conn int) bool { return conn == 1 }
	p, made := s.pool(t)
	readBatched(t, p, 1)
	waitHeard(t, p.idle[0])

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		readBatched(t, p, 2)
		_ = p.Close()
	}()
	select {
	case <-finished:
	case <-time.After(s.bound + 5*time.Second):
		s.closeAll()
		<-finished
		t.Fatal("the call, or Pool.Close, still waits on a ReadyForQuery that stopped after three bytes")
	}
	if *made != 2 {
		t.Errorf("%d connections, want the half-answered one replaced by a second", *made)
	}
}

// Conn.Parameter reads the owed ReadyForQuery under the same bound, and the
// connection it cut is broken, not merely closed.
func TestParameterDoesNotWaitOnAHalfAnsweredReadyForQuery(t *testing.T) {
	s := newOwedServer(t)
	s.bound = 300 * time.Millisecond
	s.stall = func(int) bool { return true }
	c, err := s.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	src := c.Query(t.Context(), "SELECT 1", nil, QueryConfig{BatchRows: 2})
	if err := src.Consume(func(sluice.Batch[Row]) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if !c.readyOwed {
		t.Fatal("setup: the read did not leave its ReadyForQuery owed")
	}
	time.Sleep(50 * time.Millisecond) // the three bytes arrive

	finished := make(chan struct{})
	go func() { defer close(finished); _ = c.Parameter("server_version") }()
	select {
	case <-finished:
	case <-time.After(s.bound + 5*time.Second):
		s.closeAll()
		<-finished
		t.Fatal("Parameter still waits on a ReadyForQuery that stopped after three bytes")
	}
	if c.Err() == nil {
		t.Error("the connection cut at the bound is not reported broken")
	}
}

// lookHook is a transport whose socket look runs a function: peekIdle asks
// for the net.Conn under it once per look.
type lookHook struct {
	io.ReadWriteCloser
	nc     net.Conn
	looks  int
	onLook func(n int)
}

func (h *lookHook) NetConn() net.Conn {
	h.looks++
	h.onLook(h.looks)
	return h.nc
}

// With a ReadyForQuery owed and nothing waiting, the idle look is one: the
// answer that arrives a moment after it is the answer to the read's Sync,
// found by the next statement, and does not end a sound connection.
func TestIdleSoundLooksOnceWhenNothingIsWaiting(t *testing.T) {
	needsPeek(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c := NewConn(client, Config{})
	defer c.Close()
	c.readyOwed = true
	c.rw = &lookHook{ReadWriteCloser: client, nc: client, onLook: func(n int) {
		if n < 2 {
			return
		}
		// Between the first look and a second one.
		_, _ = server.Write(beReadyForQuery())
		time.Sleep(50 * time.Millisecond)
	}}
	if !c.idleSound() || c.Err() != nil {
		t.Errorf("idleSound = false, error %v: the answer written after the look ended a sound connection", c.Err())
	}
}

// A ParameterStatus or a NoticeResponse ahead of the owed ReadyForQuery is
// read with it: the server spoke, but only to say what it says at the end of
// any statement, and the connection is kept.
func TestPoolKeepsAConnectionWhoseOwedReadyForQueryComesAfterAnAnnouncement(t *testing.T) {
	needsPeek(t)
	s := newOwedServer(t)
	s.beforeRFQ = append(beParameterStatus("application_name", "x"),
		frame(pgwire.BackendNoticeResponse, string(errBody("S", "NOTICE", "C", "00000", "M", "hello")))...)
	p, made := s.pool(t)
	for i := range 3 {
		readBatched(t, p, i)
		waitHeard(t, p.idle[0])
	}
	if *made != 1 {
		t.Errorf("%d connections, want 1: an announcement ahead of the ReadyForQuery is not the server's end", *made)
	}
}

// A Conn built by NewConn bounds its own reads as Config.CancelTimeout says,
// and a zero or negative value there is the default: NewConn cannot refuse it.
func TestNewConnReadsCancelTimeout(t *testing.T) {
	for _, tc := range []struct {
		set, want time.Duration
	}{{300 * time.Millisecond, 300 * time.Millisecond}, {0, defaultCancelTimeout}, {-time.Second, defaultCancelTimeout}} {
		c := NewConn(nopRW{}, Config{CancelTimeout: tc.set})
		if got := c.cancelBound(); got != tc.want {
			t.Errorf("NewConn with CancelTimeout %v bounds a read at %v, want %v", tc.set, got, tc.want)
		}
	}
}

type nopRW struct{}

func (nopRW) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopRW) Write(p []byte) (int, error) { return len(p), nil }
func (nopRW) Close() error                { return nil }

// A read the bound cuts says so: the connection's error names the bound, not
// the closed socket the read met, and a warning goes to the log.
func TestTheBoundOnAnOwedReadyForQuerySaysSo(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() { _, _ = server.Write(beReadyForQuery()[:3]) }()
	var logged bytes.Buffer
	c := NewConn(client, Config{CancelTimeout: 50 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(&logged, nil))})
	c.readyOwed = true
	start := time.Now()
	c.settleWithinBound()
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the read took %v with a bound of 50ms", took)
	}
	if err := c.Err(); !errors.Is(err, ErrConnBroken) || !strings.Contains(err.Error(), "did not come within 50ms ") {
		t.Errorf("Err() = %v, want a broken connection naming the 50ms bound", err)
	}
	if !strings.Contains(logged.String(), "did not come within 50ms ") {
		t.Errorf("log = %q, want a warning naming the bound", logged.String())
	}
}

// closeGated gives its last bytes only once it has been closed: the read
// that the bound's close frees then succeeds.
type closeGated struct {
	gate chan struct{}
	once sync.Once
	rd   *bytes.Reader
}

func (g *closeGated) Read(p []byte) (int, error) { <-g.gate; return g.rd.Read(p) }
func (*closeGated) Write(p []byte) (int, error)  { return len(p), nil }
func (g *closeGated) Close() error               { g.once.Do(func() { close(g.gate) }); return nil }

// A read that finished as the bound's timer fired still found a closed
// connection: it is reported broken, with the reason that holds.
func TestAReadThatSucceedsAsTheBoundFiresLeavesABrokenConnection(t *testing.T) {
	g := &closeGated{gate: make(chan struct{}), rd: bytes.NewReader(beReadyForQuery())}
	c := NewConn(g, Config{CancelTimeout: 20 * time.Millisecond})
	c.readyOwed = true
	c.settleWithinBound()
	if err := c.Err(); !errors.Is(err, ErrConnBroken) || !strings.Contains(err.Error(), "did not come within 20ms ") {
		t.Errorf("Err() = %v, want a broken connection naming the 20ms bound", err)
	}
}
