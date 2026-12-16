package httpstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// A client that reads a response while the server drains sends WINDOW_UPDATEs
// as it goes. The server's close, if it came with those unread, would be
// answered with a reset, and the reset erases the end of the response the
// client has not read yet. The close is in two stages instead: the write side
// first, then what the peer still sends read and dropped.

// drainWhileAnswering serves one request whose answer is n bytes and is
// produced after the drain has begun, to a net/http client that speaks h2c
// with the smallest receive buffer. It returns what the client read and what
// Serve returned, and leaves the client's connection to the caller through
// the returned transport.
func drainWhileAnswering(t *testing.T, cfg Config, n int) (got int, serve <-chan error, tr *http.Transport) {
	t.Helper()
	started := make(chan struct{})
	h := func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		close(started)
		time.Sleep(200 * time.Millisecond) // room for the drain's PING to be answered
		res := make([]Response, b.Len())
		for i := range res {
			res[i] = Response{Status: 200, Body: make([]byte, n)}
		}
		return sluice.Batch[Response]{Items: res}
	}
	addr, cancel, served := serveForError(t, cfg, h)
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	tr = &http.Transport{Protocols: &p, DialContext: smallWindowDial}
	t.Cleanup(tr.CloseIdleConnections)
	go func() {
		<-started
		cancel()
	}()
	res, err := (&http.Client{Transport: tr, Timeout: 20 * time.Second}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("the request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("reading the answer, %d bytes of %d read: %v", len(body), n, err)
	}
	return len(body), served, tr
}

// smallWindowDial dials with the smallest receive buffer, so that the server
// cannot park its answer in the kernel and the client's WINDOW_UPDATEs go on
// arriving while it reads.
func smallWindowDial(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Control: smallReceiveBuffer}).DialContext(ctx, network, addr)
}

func TestServeDrainDeliversTheWholeAnswerToAClientThatReopensItsWindow(t *testing.T) {
	t.Parallel()
	const n = 3 << 20
	for range 3 {
		cfg, _ := graceCfg(20 * time.Second)
		got, served, tr := drainWhileAnswering(t, cfg, n)
		tr.CloseIdleConnections()
		if got != n {
			t.Fatalf("the client read %d bytes of %d", got, n)
		}
		if err := <-served; err != nil {
			t.Errorf("Serve returned %v, want nil", err)
		}
	}
}

// answeredDuringDrain dials addr, sends one request that the handler holds
// until the drain has been told (started is closed on its arrival), answers
// the drain's PING, and returns once the whole answer is read: a client that
// has what it came for and keeps its socket. With half, it leaves half a
// frame header behind first, so that the server's reader waits for the rest.
func answeredDuringDrain(t *testing.T, addr string, started <-chan struct{}, cancel context.CancelFunc, half bool) *h2Raw {
	t.Helper()
	c := dialH2Raw(t, addr)
	c.send([]byte(Preface), h2Frame{Type: frameSettings},
		h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: headBlock("GET", "/")})
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached the handler")
	}
	cancel()
	// The drain's PING and the answer arrive in either order, a loaded
	// machine deciding which: the PING is acknowledged when it comes, and the
	// answer is read to its end.
	pinged, answered := false, false
	c.until(func(f h2Frame) bool {
		switch {
		case f.Type == framePing && f.Flags&flagAck == 0 && !pinged:
			pinged = true
			c.send(nil, h2Frame{Type: framePing, Flags: flagAck, Payload: f.Payload})
			if half {
				if _, err := c.conn.Write([]byte{0, 0, 8, 6}); err != nil {
					t.Fatal(err)
				}
			}
		case f.StreamID == 1 && f.Flags&flagEndStream != 0:
			answered = true
		}
		return pinged && answered
	})
	return c
}

// holdingHandler signals the request's arrival and answers it once the
// drain has had time to be told.
func holdingHandler() (Handler, <-chan struct{}) {
	started := make(chan struct{})
	var once sync.Once
	return func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		once.Do(func() { close(started) })
		time.Sleep(300 * time.Millisecond)
		return h3OKHandler(ctx, b)
	}, started
}

// A client that read its answer long before the stop has nothing more to
// read, so the wait for it is not renewed by what it sends: it ends at
// LingerTimeout, not at the grace, however much it sends.
func TestServeDrainedConnectionAnsweredBeforeTheDrainEndsAtLingerTimeoutWhateverItSends(t *testing.T) {
	t.Parallel()
	cfg, log := graceCfg(8 * time.Second)
	cfg.Advanced.LingerTimeout = 300 * time.Millisecond
	addr, cancel, served := serveForError(t, cfg, h3OKHandler)
	c := dialH2Raw(t, addr)
	c.send([]byte(Preface), h2Frame{Type: frameSettings},
		h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: headBlock("GET", "/")})
	c.until(func(f h2Frame) bool { return f.StreamID == 1 && f.Flags&flagEndStream != 0 })
	// The writer counts the answer once its write has returned, which the
	// client can overtake: a frame it writes after that one says it is
	// counted, so the drain begins with the answer behind it.
	c.send(nil, h2Frame{Type: framePing, Payload: []byte("counted?")})
	c.until(func(f h2Frame) bool { return f.Type == framePing && f.Flags&flagAck != 0 })
	cancel()
	var ping []byte
	c.until(func(f h2Frame) bool {
		if f.Type == framePing && f.Flags&flagAck == 0 {
			ping = f.Payload
			return true
		}
		return false
	})
	c.send(nil, h2Frame{Type: framePing, Flags: flagAck, Payload: ping})
	sender := pingForever(c.conn)
	waitServed(t, served, 5*time.Second, "the grace is 8s; the wait is LingerTimeout")
	_ = c.conn.Close()
	<-sender
	if s := log.String(); strings.Contains(s, "in flight") {
		t.Errorf("a warning was logged: %s", s)
	}
}

// serveVia serves with one of the two ways a connection enters: Serve on a
// listener, or ServeH2Conn on the one connection it accepts.
func serveVia(t *testing.T, entry string, cfg Config, h Handler) (addr string, cancel context.CancelFunc, served <-chan error) {
	t.Helper()
	if entry == "Serve" {
		return serveForError(t, cfg, h)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	out := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			out <- err
			return
		}
		out <- ServeH2Conn(ctx, conn, cfg, h)
	}()
	return ln.Addr().String(), cancel, out
}

func waitServed(t *testing.T, served <-chan error, within time.Duration, why string) {
	t.Helper()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve returned %v, want nil", err)
		}
	case <-time.After(within):
		t.Fatalf("Serve had not returned %v after the last answer: %s", within, why)
	}
}

// A client that has its answer and keeps its socket, silent or with half a
// frame behind it, does not hold Serve past LingerTimeout: the reader is
// woken, and the wait is the close's second stage.
func TestServeDrainedConnectionOfAClientThatKeepsItsSocketEndsAtLingerTimeout(t *testing.T) {
	for _, tc := range []struct {
		entry string
		half  bool
	}{{"Serve", false}, {"Serve", true}, {"ServeH2Conn", false}, {"ServeH2Conn", true}} {
		t.Run(fmt.Sprintf("%s half=%v", tc.entry, tc.half), func(t *testing.T) {
			t.Parallel()
			cfg, log := graceCfg(20 * time.Second)
			cfg.Advanced.LingerTimeout = 300 * time.Millisecond
			h, started := holdingHandler()
			addr, cancel, served := serveVia(t, tc.entry, cfg, h)
			c := answeredDuringDrain(t, addr, started, cancel, tc.half)
			waitServed(t, served, 5*time.Second, "the grace is 20s; the wait is LingerTimeout")
			if s := log.String(); strings.Contains(s, "in flight") {
				t.Errorf("%+v: a warning was logged: %s", tc, s)
			}
			_ = c.conn.Close()
		})
	}
}

// The grace passing during that wait cuts no request: the last answer is
// written, and the wait ends with the grace.
func TestServeDrainedConnectionWaitingForTheClientIsNotCutByTheGrace(t *testing.T) {
	for _, tc := range []struct {
		entry string
		half  bool
	}{{"Serve", false}, {"Serve", true}, {"ServeH2Conn", false}, {"ServeH2Conn", true}} {
		t.Run(fmt.Sprintf("%s half=%v", tc.entry, tc.half), func(t *testing.T) {
			t.Parallel()
			cfg, log := graceCfg(500 * time.Millisecond)
			cfg.Advanced.LingerTimeout = time.Minute
			h, started := holdingHandler()
			addr, cancel, served := serveVia(t, tc.entry, cfg, h)
			c := answeredDuringDrain(t, addr, started, cancel, tc.half)
			waitServed(t, served, 10*time.Second, "the grace is 500ms, LingerTimeout a minute")
			if s := log.String(); strings.Contains(s, "in flight") {
				t.Errorf("%+v: a warning was logged: %s", tc, s)
			}
			_ = c.conn.Close()
		})
	}
}

// h2Raw is a client that speaks frames by hand.
type h2Raw struct {
	t    *testing.T
	conn net.Conn
	buf  []byte
}

func dialH2Raw(t *testing.T, addr string) *h2Raw {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &h2Raw{t: t, conn: conn}
}

func (c *h2Raw) send(out []byte, frames ...h2Frame) {
	c.t.Helper()
	for _, f := range frames {
		var err error
		if out, err = appendH2Frame(out, f); err != nil {
			c.t.Fatal(err)
		}
	}
	if _, err := c.conn.Write(out); err != nil {
		c.t.Fatalf("writing: %v", err)
	}
}

// until reads frames until one satisfies stop.
func (c *h2Raw) until(stop func(h2Frame) bool) {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		for len(c.buf) > 0 {
			f, n, err := parseFrame(c.buf, 1<<24-1)
			if errors.Is(err, errIncomplete) {
				break
			}
			if err != nil {
				c.t.Fatal(err)
			}
			f.Payload = append([]byte(nil), f.Payload...)
			c.buf = c.buf[n:]
			if stop(f) {
				return
			}
		}
		var tmp [4096]byte
		n, err := c.conn.Read(tmp[:])
		c.buf = append(c.buf, tmp[:n]...)
		if err != nil {
			c.t.Fatalf("reading frames: %v", err)
		}
	}
}

// ends reads what is left of the connection and reports how it ended: nil for
// the server's FIN, the error for a reset.
func (c *h2Raw) ends() error {
	_ = c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := io.Copy(io.Discard, c.conn)
	return err
}

func isType(typ byte) func(h2Frame) bool { return func(f h2Frame) bool { return f.Type == typ } }

// A drained connection with nothing in flight, ended by the reader at the
// second GOAWAY, is closed like the others: a frame the peer sends after that
// GOAWAY is read and dropped, not answered with a reset.
func TestServeDrainedIdleConnectionReadsWhatThePeerSendsAfterTheLastGoAway(t *testing.T) {
	// A reset needs the frame to land unread; whether it does is the
	// network's to decide, so the scene is played until it would have.
	for range 20 {
		cfg, _ := graceCfg(20 * time.Second)
		addr, cancel, served := serveForError(t, cfg, h3OKHandler)
		c := dialH2Raw(t, addr)
		c.send([]byte(Preface), h2Frame{Type: frameSettings})
		c.until(isType(frameSettings))
		cancel()
		var ping []byte
		c.until(func(f h2Frame) bool {
			if f.Type == framePing && f.Flags&flagAck == 0 {
				ping = f.Payload
				return true
			}
			return false
		})
		// The acknowledgement and then, in a segment of its own, a frame the
		// server has not read when it ends the drain at the second GOAWAY.
		c.send(nil, h2Frame{Type: framePing, Flags: flagAck, Payload: ping})
		c.send(nil, h2Frame{Type: framePing, Payload: []byte("afterward")})
		c.until(func(f h2Frame) bool { return f.Type == frameGoAway }) // the second, naming the last stream taken
		if err := c.ends(); err != nil {
			t.Fatalf("the connection ended with %v, want the server's clean close", err)
		}
		_ = c.conn.Close() // the server waits for that, up to LingerTimeout
		if err := <-served; err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	}
}

// A peer that sent its preface and nothing else is refused by the drain after
// LingerTimeout (refuseSilent), and the close reads what it sends then.
func TestServeDrainedSilentPeerIsRefusedAndReadsWhatItSendsAfterwards(t *testing.T) {
	t.Parallel()
	cfg, _ := graceCfg(20 * time.Second)
	cfg.Advanced.LingerTimeout = 500 * time.Millisecond
	addr, cancel, served := serveForError(t, cfg, h3OKHandler)
	c := dialH2Raw(t, addr)
	c.send([]byte(Preface))
	time.Sleep(100 * time.Millisecond) // the preface is read, and nothing follows it
	cancel()
	var last uint32 = 1
	c.until(func(f h2Frame) bool {
		if f.Type == frameGoAway {
			last = goAwayLast(f.Payload)
		}
		return f.Type == frameGoAway && last == 0
	})
	c.send(nil, h2Frame{Type: frameSettings})
	if err := c.ends(); err != nil {
		t.Errorf("the connection ended with %v, want the server's clean close", err)
	}
	_ = c.conn.Close()
	if err := <-served; err != nil {
		t.Errorf("Serve returned %v, want nil", err)
	}
}

// onlyReadWrite hides a connection's CloseWrite: what cannot half-close is
// closed in one stage, as before.
type onlyReadWrite struct{ net.Conn }

func TestServeH2ConnWithoutCloseWriteClosesAfterTheLastAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	cfg, _ := graceCfg(20 * time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		served <- ServeH2Conn(ctx, onlyReadWrite{conn}, cfg, h3OKHandler)
	}()
	c := dialH2Raw(t, ln.Addr().String())
	c.send([]byte(Preface), h2Frame{Type: frameSettings})
	c.until(isType(frameSettings))
	cancel()
	var ping []byte
	c.until(func(f h2Frame) bool {
		if f.Type == framePing && f.Flags&flagAck == 0 {
			ping = f.Payload
			return true
		}
		return false
	})
	c.send(nil, h2Frame{Type: framePing, Flags: flagAck, Payload: ping})
	if err := c.ends(); err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the connection ended with %v", err)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("ServeH2Conn returned %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ServeH2Conn did not return")
	}
}

// armedConn is a connection whose reader is stopped by a wake that came just
// before it armed its own read deadline, which then stands over the wake's:
// the order in which a wake can be overwritten. Read never returns by itself.
type armedConn struct {
	net.Conn
	onArm func()
	stuck chan struct{}
}

func (c *armedConn) SetReadDeadline(time.Time) error { c.onArm(); return nil }
func (c *armedConn) Read([]byte) (int, error)        { <-c.stuck; return 0, net.ErrClosed }

// The wake is a flag looked at after the reader's deadline is armed, so that a
// deadline armed over the wake's cannot make the read wait.
func TestH2FrameReaderEndsWhenWokenBeforeItReads(t *testing.T) {
	var woken atomic.Bool
	c := &armedConn{onArm: func() { woken.Store(true) }, stuck: make(chan struct{})}
	defer close(c.stuck)
	cfg := Config{}.mustResolve()
	src := framesWith(c, cfg, nil, nil, nil, &woken)
	done := make(chan struct{})
	go func() {
		defer close(done)
		src.Stream()(func(sluice.Batch[h2Frame]) bool { return true })
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the reader waited for the peer after it was woken")
	}
	if !errors.Is(src.Err(), errReadWoken) {
		t.Errorf("the reader ended with %v, want the wake", src.Err())
	}
}
