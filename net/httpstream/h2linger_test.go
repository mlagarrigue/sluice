package httpstream

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// slowReadConn reads at most rate bytes a second: a client on a poor link,
// still sending its flow-control updates as it goes.
type slowReadConn struct {
	net.Conn
	rate int
}

func (c slowReadConn) Read(p []byte) (int, error) {
	p = p[:min(len(p), 16<<10)]
	n, err := c.Conn.Read(p)
	time.Sleep(time.Duration(n) * time.Second / time.Duration(c.rate))
	return n, err
}

// A drained connection's last answer is written long before a slow client has
// read it, and the client's WINDOW_UPDATEs go on arriving. The wait that
// follows the answer starts again from each of them, so it is not over while
// the client reads, and the answer arrives whole.
func TestServeDrainDeliversTheWholeAnswerToASlowClient(t *testing.T) {
	t.Parallel()
	const n = 2 << 20
	// early: the drain begins while the writer still holds the end of the
	// answer back, so the PING's acknowledgement can come after the answer is
	// counted. Which goroutine ends it is the machine's to decide; the
	// reader's way has its own test.
	for _, tc := range []struct {
		name          string
		secure, early bool
	}{
		{"h2c", false, false},
		{"tls", true, false},
		{"h2c early", false, true},
		{"tls early", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// A gap between two WINDOW_UPDATEs under load must stay under it.
			cfg, _ := graceCfg(20 * time.Second)
			cfg.Advanced.LingerTimeout = 600 * time.Millisecond
			started := make(chan struct{})
			h := func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
				close(started)
				if !tc.early {
					time.Sleep(200 * time.Millisecond)
				}
				res := make([]Response, b.Len())
				for i := range res {
					res[i] = Response{Status: 200, Body: make([]byte, n)}
				}
				return sluice.Batch[Response]{Items: res}
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var p http.Protocols
			scheme := "http://"
			if tc.secure {
				scheme = "https://"
				p.SetHTTP2(true)
				ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"h2"}})
			} else {
				p.SetUnencryptedHTTP2(true)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			served := make(chan error, 1)
			go func() { served <- Serve(ctx, ln, cfg, h) }()
			tr := &http.Transport{
				Protocols:       &p,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: the test's own certificate
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, err := smallWindowDial(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return slowReadConn{c, 1 << 20}, nil
				},
			}
			if !tc.early {
				go func() {
					<-started
					cancel()
				}()
			}
			res, err := (&http.Client{Transport: tr, Timeout: 30 * time.Second}).Get(scheme + ln.Addr().String() + "/")
			if err != nil {
				t.Fatalf("the request: %v", err)
			}
			// The stop comes, when early, once the client holds the answer's
			// head and its body is still on its way.
			cancel()
			got, rerr := io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			tr.CloseIdleConnections()
			if rerr != nil || got != n {
				t.Errorf("the client read %d bytes of %d, %v", got, n, rerr)
			}
			if err := <-served; err != nil {
				t.Errorf("Serve returned %v, want nil", err)
			}
		})
	}
}

// scriptedConn is a connection on a virtual clock: its reads deliver bytes at
// the offsets given, and wait for the deadline they were given otherwise.
type scriptedConn struct {
	net.Conn
	events   []time.Duration // offsets at which a byte arrives, then EOF
	now      time.Duration
	deadline time.Duration // where the last deadline falls
	reads    int
}

func (c *scriptedConn) CloseWrite() error { return nil }
func (c *scriptedConn) SetReadDeadline(t time.Time) error {
	c.deadline = c.now + time.Until(t)
	return nil
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	c.reads++
	if len(c.events) == 0 {
		return 0, io.EOF
	}
	if c.events[0] > c.deadline {
		c.now = c.deadline
		return 0, os.ErrDeadlineExceeded
	}
	c.now = c.events[0]
	c.events = c.events[1:]
	p[0] = 0
	return 1, nil
}

// The wait for a peer that is still sending starts again from each read that
// brings bytes, when asked to, and is fixed otherwise.
func TestLingerRenewsItsDeadlineOnlyWhenAsked(t *testing.T) {
	cfg := Config{Advanced: AdvancedConfig{LingerTimeout: 2 * time.Second}}
	// Bytes at these offsets, each gap under the deadline and the second
	// offset past the first deadline.
	gaps := []time.Duration{time.Second, 2500 * time.Millisecond, 4 * time.Second, 5500 * time.Millisecond}
	for _, tc := range []struct {
		renew     bool
		wantReads int // what arrived, then the end
	}{{true, 5}, {false, 2}} {
		c := &scriptedConn{events: slices.Clone(gaps)}
		linger(c, cfg, tc.renew)
		if c.reads != tc.wantReads {
			t.Errorf("renew=%v: %d reads, want %d", tc.renew, c.reads, tc.wantReads)
		}
	}
}

// pingForever sends frames to c until it fails, and returns once it has.
func pingForever(c net.Conn) <-chan struct{} {
	done := make(chan struct{})
	frame, _ := appendH2Frame(nil, h2Frame{Type: framePing, Payload: []byte("endless!")})
	go func() {
		defer close(done)
		for {
			if _, err := c.Write(frame); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return done
}

// The wait for a client that still reads is bounded by the grace, on each way
// in, and a grace that passes during it cuts no request: a peer that sends
// without end holds the connection to the grace and no longer.
func TestServeDrainedConnectionOfAClientThatSendsWithoutEndEndsAtTheGrace(t *testing.T) {
	t.Parallel()
	const grace = 2500 * time.Millisecond
	newCfg := func() (Config, *lockedWriter) {
		cfg, log := graceCfg(grace)
		cfg.Advanced.LingerTimeout = 600 * time.Millisecond
		return cfg, log
	}
	noWarning := func(t *testing.T, log *lockedWriter) {
		t.Helper()
		if s := log.String(); strings.Contains(s, "in flight") {
			t.Errorf("a warning was logged: %s", s)
		}
	}

	t.Run("Serve", func(t *testing.T) {
		t.Parallel()
		cfg, log := newCfg()
		h, started := holdingHandler()
		addr, cancel, served := serveForError(t, cfg, h)
		c := answeredDuringDrain(t, addr, started, cancel, false)
		sender := pingForever(c.conn)
		waitServed(t, served, 10*time.Second, "the grace bounds a wait that the peer renews")
		_ = c.conn.Close()
		<-sender
		noWarning(t, log)
	})

	t.Run("ServeH2Conn", func(t *testing.T) {
		t.Parallel()
		cfg, log := newCfg()
		h, started := holdingHandler()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		served := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				served <- err
				return
			}
			served <- ServeH2Conn(ctx, conn, cfg, h)
		}()
		c := answeredDuringDrain(t, ln.Addr().String(), started, cancel, false)
		sender := pingForever(c.conn)
		waitServed(t, served, 10*time.Second, "the grace bounds a wait that the peer renews")
		_ = c.conn.Close()
		<-sender
		noWarning(t, log)
	})

	t.Run("Server.Shutdown", func(t *testing.T) {
		t.Parallel()
		cfg, _ := newCfg()
		h, started := holdingHandler()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &Server{Config: cfg, Handler: h}
		go func() { _ = srv.Serve(ln) }()
		// The context given to Shutdown is the bound here; it is read after
		// the drain has begun, and cancel is what begins it.
		shutdown := make(chan error, 1)
		ctx, stop := context.WithTimeout(t.Context(), time.Hour)
		defer stop()
		begin := func() {
			go func() {
				sctx, scancel := context.WithTimeout(ctx, grace)
				defer scancel()
				shutdown <- srv.Shutdown(sctx)
			}()
		}
		c := answeredDuringDrain(t, ln.Addr().String(), started, begin, false)
		sender := pingForever(c.conn)
		select {
		case err := <-shutdown:
			if err == nil {
				t.Error("Shutdown returned nil: the client was still sending")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Shutdown outlived its context")
		}
		_ = srv.Close()
		_ = c.conn.Close()
		<-sender
	})
}

// gateConn lets a test choose when the connection's writes go through, and
// delays the wake's deadline (one in the past) until the connection has been
// half-closed, the order in which a late wake does harm.
type gateConn struct {
	*net.TCPConn
	hold   chan struct{} // writes wait for it once armed
	armed  sync.Once
	mu     sync.Mutex
	events []string
	closed chan struct{} // CloseWrite has been called
}

func (c *gateConn) arm() {
	c.armed.Do(func() { c.mu.Lock(); c.hold = make(chan struct{}); c.mu.Unlock() })
}

func (c *gateConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	hold := c.hold
	c.mu.Unlock()
	if hold != nil {
		<-hold
	}
	return c.TCPConn.Write(p)
}

func (c *gateConn) CloseWrite() error {
	c.mu.Lock()
	c.events = append(c.events, "closeWrite")
	c.mu.Unlock()
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return c.TCPConn.CloseWrite()
}

func (c *gateConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && t.Before(time.Now().Add(-time.Minute)) {
		select {
		case <-c.closed:
		case <-time.After(500 * time.Millisecond):
		}
		c.mu.Lock()
		c.events = append(c.events, "wake")
		c.mu.Unlock()
	}
	return c.TCPConn.SetReadDeadline(t)
}

// A SETTINGS that crosses the refusal of a silent peer ends the reader while
// refuseSilent has yet to wake it. The wake is before the second stage of the
// close, never in it: a deadline in the past after the write side is closed
// would end the wait for the peer at once.
func TestServeH2ConnWakesTheReaderBeforeItLingersWhenASettingsCrossesTheRefusal(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	cfg, _ := graceCfg(20 * time.Second)
	cfg.Advanced.LingerTimeout = 300 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	gc := make(chan *gateConn, 1)
	served := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		g := &gateConn{TCPConn: conn.(*net.TCPConn), closed: make(chan struct{})}
		gc <- g
		served <- ServeH2Conn(ctx, g, cfg, h3OKHandler)
	}()
	c := dialH2Raw(t, ln.Addr().String())
	c.send([]byte(Preface))
	g := <-gc
	time.Sleep(100 * time.Millisecond) // the preface is read, and nothing follows it
	g.arm()                            // the drain's GOAWAY waits behind a write that does not go through
	cancel()
	time.Sleep(cfg.Advanced.LingerTimeout + 100*time.Millisecond) // refuseSilent has decided
	c.send(nil, h2Frame{Type: frameSettings})                     // and the SETTINGS crosses it
	time.Sleep(100 * time.Millisecond)
	close(g.hold)
	_ = c.ends()
	_ = c.conn.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("ServeH2Conn returned %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ServeH2Conn did not return")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	late := false
	for _, e := range g.events {
		if e == "closeWrite" {
			late = true
		} else if e == "wake" && late {
			t.Errorf("the wake came after the write side was closed: %v", g.events)
		}
	}
}

// An answer written after the drain began, behind the drain's PING, is not
// proved read by that PING's acknowledgement, which is here what ends the
// connection: nothing is left in flight when the reader takes it. The wait is
// then renewed by what the client sends, as when the responder ends it, and
// lasts to the grace.
func TestServeDrainedConnectionEndedByTheReaderRenewsItsWaitForAnAnswerWrittenSinceTheDrain(t *testing.T) {
	t.Parallel()
	const grace = 2500 * time.Millisecond
	cfg, _ := graceCfg(grace)
	cfg.Advanced.LingerTimeout = 600 * time.Millisecond
	started, release := make(chan struct{}), make(chan struct{})
	addr, cancel, served := serveForError(t, cfg, func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		close(started)
		<-release
		return h3OKHandler(ctx, b)
	})
	c := dialH2Raw(t, addr)
	c.send([]byte(Preface), h2Frame{Type: frameSettings},
		h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: headBlock("GET", "/")})
	<-started
	at := time.Now()
	cancel()
	var ping []byte
	c.until(func(f h2Frame) bool {
		if f.Type == framePing && f.Flags&flagAck == 0 {
			ping = f.Payload
			return true
		}
		return false
	})
	close(release) // the answer comes after the PING
	c.until(func(f h2Frame) bool { return f.StreamID == 1 && f.Flags&flagEndStream != 0 })
	time.Sleep(100 * time.Millisecond) // the writer has counted it: nothing is in flight
	c.send(nil, h2Frame{Type: framePing, Flags: flagAck, Payload: ping})
	sender := pingForever(c.conn)
	waitServed(t, served, 10*time.Second, "the grace bounds a wait that the peer renews")
	if took := time.Since(at); took < grace {
		t.Errorf("Serve returned %v after the stop, before the %v grace: the wait was not renewed", took, grace)
	}
	_ = c.conn.Close()
	<-sender
}
