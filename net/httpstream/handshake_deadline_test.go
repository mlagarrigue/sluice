package httpstream

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// helloOnly is a client's end of a connection that keeps what is written to
// it and never has an answer to read.
type helloOnly struct {
	net.Conn
	sent []byte
}

func (c *helloOnly) Write(p []byte) (int, error) {
	c.sent = append(c.sent, p...)
	return len(p), nil
}

func (c *helloOnly) Read([]byte) (int, error) { return 0, io.EOF }
func (c *helloOnly) Close() error             { return nil }

// clientHello is the first flight of a TLS client, as bytes.
func clientHello(t *testing.T) []byte {
	t.Helper()
	var c helloOnly
	if err := tls.Client(&c, h3ClientTLS()).Handshake(); err == nil || len(c.sent) == 0 {
		t.Fatalf("handshake against nobody: %v, %d bytes sent", err, len(c.sent))
	}
	return c.sent
}

// Over TLS the first read of a connection drives the handshake, which writes
// too. A client that sends its ClientHello and then reads nothing leaves the
// server's flight waiting on a write: ReadTimeout ends that connection as it
// does one that says nothing. net.Pipe, where a write waits for its reader,
// stands for a socket whose send buffer is full.
func TestHandshakeWithAPeerThatReadsNothingEndsAtReadTimeout(t *testing.T) {
	hello := clientHello(t)
	synctest.Test(t, func(t *testing.T) {
		const timeout = 2 * time.Second
		ln := &pipeListener{ch: make(chan net.Conn, 1), cfg: h3ServerTLS(t)}
		srv := &Server{Config: Config{ReadTimeout: timeout}, Handler: echoTarget}
		go func() { _ = srv.Serve(ln) }()
		defer func() { _ = srv.Close() }()
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		start := time.Now()
		ln.ch <- server
		if _, err := client.Write(hello); err != nil {
			t.Fatal(err)
		}
		// This write reads nothing for the server, and returns once the
		// server has closed its end.
		_ = client.SetWriteDeadline(start.Add(10 * timeout))
		_, err := client.Write([]byte{0})
		if !errors.Is(err, io.ErrClosedPipe) || time.Since(start) != timeout {
			t.Fatalf("after %v the client's write gave %q; want the connection closed at ReadTimeout, %v", time.Since(start), err, timeout)
		}
	})
}

// readStartConn tells when a read of it has started.
type readStartConn struct {
	net.Conn
	once    sync.Once
	started chan struct{}
}

func (c *readStartConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Read(p)
}

// handshakeFirstConn is a TLS connection that answers for its state only once
// its handshake is under way, as it does when the goroutine that writes the
// server's SETTINGS runs before the one that asks.
type handshakeFirstConn struct {
	*tls.Conn
	started chan struct{}
}

func (c *handshakeFirstConn) ConnectionState() tls.ConnectionState {
	<-c.started
	return c.Conn.ConnectionState()
}

// ServeH2Conn given a TLS connection whose handshake is still to come holds
// it no longer for a silent peer than Serve does: its first write drives the
// handshake, whose reads are under ReadTimeout. On the real clock: part of
// the wait is on a mutex of crypto/tls, which stops a synctest bubble's.
func TestServeH2ConnBoundsAHandshakeStillToCome(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	raw := &readStartConn{Conn: server, started: make(chan struct{})}
	conn := &handshakeFirstConn{Conn: tls.Server(raw, h3ServerTLS(t)), started: raw.started}
	served := make(chan error, 1)
	go func() {
		served <- ServeH2Conn(t.Context(), conn, Config{ReadTimeout: 100 * time.Millisecond}, echoTarget)
	}()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeH2Conn still holds a connection whose peer never began its handshake, fifty ReadTimeouts on")
	}
}

// A peer that begins the handshake and reads nothing of it is under
// WriteTimeout in ServeH2Conn, whose first write drives the handshake.
func TestServeH2ConnBoundsAHandshakeThePeerDoesNotRead(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := tls.Server(server, h3ServerTLS(t))
	served := make(chan error, 1)
	go func() {
		served <- ServeH2Conn(t.Context(), conn, Config{ReadTimeout: 100 * time.Millisecond, WriteTimeout: 200 * time.Millisecond}, echoTarget)
	}()
	_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = client.Write(clientHello(t))
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("ServeH2Conn still holds a connection whose peer reads nothing of the handshake, fifty WriteTimeouts on")
	}
}

// A client slow to read its first response has WriteTimeout to do so, counted
// from the write: the handshake's ReadTimeout, long past, does not cut it.
func TestSlowReaderOfTheFirstResponseOutlivesReadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 2 * time.Second
		ln := &pipeListener{ch: make(chan net.Conn, 1), cfg: h3ServerTLS(t)}
		srv := &Server{Config: Config{ReadTimeout: timeout, WriteTimeout: 10 * timeout}, Handler: echoTarget}
		go func() { _ = srv.Serve(ln) }()
		defer func() { _ = srv.Close() }()
		raw, server := net.Pipe()
		defer func() { _ = raw.Close() }()
		ln.ch <- server
		cfg := h3ClientTLS()
		cfg.NextProtos = nil
		client := tls.Client(raw, cfg)
		if _, err := client.Write([]byte("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * timeout)
		res, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatalf("the first response, read three ReadTimeouts on: %v", err)
		}
		_ = res.Body.Close()
	})
}
