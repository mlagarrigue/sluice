package httpstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// lateConn is a socket whose reader has taken bytes from the kernel when
// Close runs: the Read returns them after the close, as net.Conn allows.
type lateConn struct {
	net.Conn
	first, late []byte
	closed      chan struct{}
	once        sync.Once
}

func (c *lateConn) Read(p []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	<-c.closed
	if len(c.late) > 0 {
		n := copy(p, c.late)
		c.late = c.late[n:]
		return n, nil
	}
	return 0, net.ErrClosed
}

func (c *lateConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (c *lateConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *lateConn) SetReadDeadline(time.Time) error  { return nil }
func (c *lateConn) SetWriteDeadline(time.Time) error { return nil }
func (c *lateConn) SetDeadline(time.Time) error      { return nil }
func (c *lateConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *lateConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }

// h2Hello is the client's preface and an empty SETTINGS.
func h2Hello(t *testing.T) []byte {
	t.Helper()
	b, err := appendH2Frame([]byte(Preface), h2Frame{Type: frameSettings})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A request whose bytes the reader took before the grace closed the socket
// is handed to its handler after the grace read the connection as idle: the
// grace must have ended launching by then, or ServeH2Conn waits as long as
// that handler, which ignores its context. The request is in flight when the
// grace passes, since the reader had it; either answer, forced or not, must
// come at the grace.
func TestServeH2ConnDoesNotWaitForARequestHandedOverAfterTheGrace(t *testing.T) {
	late, _ := appendH2Frame(nil, h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: headBlock("GET", "/")})
	c := &lateConn{first: h2Hello(t), late: late, closed: make(chan struct{})}
	release := make(chan struct{})
	defer close(release)
	cfg, _ := graceCfg(100 * time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- ServeH2Conn(ctx, c, cfg, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			<-release // a handler that ignores its context
			return sluice.Batch[Response]{Items: make([]Response, b.Len())}
		})
	}()
	time.Sleep(30 * time.Millisecond) // the connection is up and silent
	cancel()
	select {
	case <-served:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeH2Conn was held past its grace by a handler started after it")
	}
}

// A connection the grace closes with nothing in flight returns nil, on every
// kind of transport: the read error the close causes is told by the errors of
// a socket, of a pipe, and of TLS over either.
func TestServeH2ConnReturnsNilWhenTheGraceClosesAnIdleConnectionOnAnyTransport(t *testing.T) {
	const grace = 200 * time.Millisecond
	for _, kind := range []string{"tcp", "pipe", "tls", "tls over pipe"} {
		t.Run(kind, func(t *testing.T) {
			var srv, cli net.Conn
			if kind == "pipe" || kind == "tls over pipe" {
				srv, cli = net.Pipe()
			} else {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = ln.Close() }()
				if cli, err = net.Dial("tcp", ln.Addr().String()); err != nil {
					t.Fatal(err)
				}
				if srv, err = ln.Accept(); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "tcp" && kind != "pipe" {
				srv, cli = tls.Server(srv, h3ServerTLS(t)), tls.Client(cli, h3ClientTLS())
			}
			defer func() { _ = cli.Close() }()
			cfg, log := graceCfg(grace)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			served := make(chan error, 1)
			go func() { served <- ServeH2Conn(ctx, srv, cfg, h3OKHandler) }()
			go func() { _, _ = cli.Write(h2Hello(t)) }()
			if _, err := io.ReadFull(cli, make([]byte, 9)); err != nil { // the server's SETTINGS
				t.Fatal(err)
			}
			go func() { _, _ = io.Copy(io.Discard, cli) }()
			at := time.Now()
			cancel()
			select {
			case err := <-served:
				if err != nil {
					t.Errorf("returned %v, want nil: the grace cut no request", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("did not return")
			}
			if took := time.Since(at); took < grace {
				t.Errorf("returned after %v, before the %v grace: not exercised", took, grace)
			}
			if strings.Contains(log.String(), "in flight") {
				t.Errorf("the Logger read %q, want no warning", log.String())
			}
		})
	}
}

// The peer's own error, found while the connection lingers, is what
// ServeH2Conn returns when the grace passes there, even with another request
// on its way: it is neither nil nor a forced stop.
func TestServeH2ConnReturnsTheErrorTheSocketPeerCausedWhenTheGracePasses(t *testing.T) {
	part := headBlock("POST", "/up", [2]string{"content-length", "10"})
	for _, tc := range []struct {
		name string
		want error
		act  func(c *h2client)
	}{
		{"protocol", ErrH2Protocol, func(c *h2client) { c.frame(h2Frame{Type: frameData, StreamID: 5, Payload: []byte("x")}) }},
		{"unreadable header block", ErrHPACK, func(c *h2client) {
			c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: []byte{0x80}})
		}},
		{"protocol with another request on its way", ErrH2Protocol, func(c *h2client) {
			c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders, StreamID: 1, Payload: part})
			c.frame(h2Frame{Type: frameData, StreamID: 5, Payload: []byte("x")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, log := graceCfg(200 * time.Millisecond)
			cfg.BodyDelivery = BodyWhole
			addr, cancel, served := serveH2Direct(t, cfg, h3OKHandler)
			c := dialH2(t, addr)
			tc.act(c)
			c.flush()
			c.waitGoAway() // the server has failed the connection and lingers
			cancel()
			select {
			case err := <-served:
				if !errors.Is(err, tc.want) {
					t.Errorf("returned %v, want %v", err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("did not return")
			}
			if strings.Contains(log.String(), "in flight") {
				t.Errorf("the Logger read %q, want no warning", log.String())
			}
		})
	}
}
