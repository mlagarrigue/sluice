package httpstream

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// stuckPeerConn is a socket whose peer has stopped reading: the bytes it sent
// are read, every Write is taken until one carries a GOAWAY, which waits for
// the close and fails with it, as a TCP write does once the peer's window is
// full. So does every Read after the bytes. told is closed when that GOAWAY
// is reached.
type stuckPeerConn struct {
	first  []byte
	mu     sync.Mutex
	closed chan struct{}
	told   chan struct{}
	once   sync.Once
	toldMu sync.Once
}

func (c *stuckPeerConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.first) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	<-c.closed
	return 0, net.ErrClosed
}

func (c *stuckPeerConn) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		f, n, err := parseFrame(rest, 1<<24-1)
		if err != nil {
			return len(p), nil //nolint:nilerr // not a whole frame: what the writer sends is, and this is only a look
		}
		if f.Type == frameGoAway {
			c.toldMu.Do(func() { close(c.told) })
			<-c.closed
			return 0, net.ErrClosed
		}
		rest = rest[n:]
	}
	return len(p), nil
}

func (c *stuckPeerConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *stuckPeerConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stuckPeerConn) SetWriteDeadline(time.Time) error { return nil }
func (c *stuckPeerConn) SetDeadline(time.Time) error      { return nil }
func (c *stuckPeerConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *stuckPeerConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }

// The peer breaks the protocol and does not read: the GOAWAY that tells it
// waits behind a write the socket does not take. The grace then closes the
// socket with no request in flight, and the write fails with the close's own
// error. What ServeH2Conn returns is still the peer's error, joined to it,
// not nil: an error the peer caused is still the connection's.
func TestServeH2ConnReturnsAProtocolErrorWhenTheGraceClosesTheSocketUnderTheWriter(t *testing.T) {
	preface, err := appendH2Frame([]byte(Preface), h2Frame{Type: frameSettings})
	if err != nil {
		t.Fatal(err)
	}
	// DATA on a stream that was never opened: a connection error.
	bad, err := appendH2Frame(preface, h2Frame{Type: frameData, StreamID: 5, Payload: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	c := &stuckPeerConn{first: bad, closed: make(chan struct{}), told: make(chan struct{})}
	cfg, _ := graceCfg(200 * time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- ServeH2Conn(ctx, c, cfg, h3OKHandler) }()
	// The reader has failed the connection once its GOAWAY waits behind the
	// write the peer does not take; the grace starts from there.
	select {
	case <-c.told:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection was never failed")
	}
	cancel()
	select {
	case err := <-served:
		if !errors.Is(err, ErrH2Protocol) {
			t.Errorf("ServeH2Conn returned %v, want the peer's protocol error", err)
		}
		if errors.Is(err, ErrShutdownForced) {
			t.Errorf("ServeH2Conn returned %v: no request was in flight", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ServeH2Conn did not return after the grace")
	}
}

// lateReadConn is a socket whose reader has taken bytes from the kernel when
// Close runs: the Read returns them after the close, as net.Conn allows.
// parked is closed once the reader waits for the close.
type lateReadConn struct {
	mu          sync.Mutex
	first, late []byte
	parked      chan struct{}
	closed      chan struct{}
	once        sync.Once
}

func (c *lateReadConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.first) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	select {
	case <-c.parked:
	default:
		close(c.parked)
	}
	<-c.closed
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.late) > 0 {
		n := copy(p, c.late)
		c.late = c.late[n:]
		return n, nil
	}
	return 0, net.ErrClosed
}

func (c *lateReadConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (c *lateReadConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *lateReadConn) SetReadDeadline(time.Time) error  { return nil }
func (c *lateReadConn) SetWriteDeadline(time.Time) error { return nil }
func (c *lateReadConn) SetDeadline(time.Time) error      { return nil }
func (c *lateReadConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *lateReadConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }

// oneConnListener hands out one connection, then waits for its close.
type oneConnListener struct {
	conn   chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return &net.TCPAddr{} }

// Under Serve, the forced stop counts what is in flight and, in the same
// step, ends the hand-over of requests on every HTTP/2 connection: a request
// whose bytes the reader took just before the close is never handed to its
// handler once the count has read the connection as idle and Serve has
// returned nil.
func TestServeStartsNoH2HandlerAfterTheForcedStopCountedTheConnectionIdle(t *testing.T) {
	hello, err := appendH2Frame([]byte(Preface), h2Frame{Type: frameSettings})
	if err != nil {
		t.Fatal(err)
	}
	late, err := appendH2Frame(nil, h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: headBlock("GET", "/")})
	if err != nil {
		t.Fatal(err)
	}
	c := &lateReadConn{first: hello, late: late, parked: make(chan struct{}), closed: make(chan struct{})}
	ln := &oneConnListener{conn: make(chan net.Conn, 1), closed: make(chan struct{})}
	ln.conn <- c
	var started atomic.Bool
	cfg, _ := graceCfg(100 * time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, ln, cfg, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			started.Store(true)
			return sluice.Batch[Response]{Items: make([]Response, b.Len())}
		})
	}()
	select {
	case <-c.parked:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection never went quiet")
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil: the count read the connection as idle", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the grace")
	}
	// What the reader took before the close is handed over, if at all, within
	// moments of it: room for that, then the verdict.
	time.Sleep(300 * time.Millisecond)
	if started.Load() {
		t.Error("a handler started after the forced stop had counted its connection as idle and Serve had returned nil")
	}
}
