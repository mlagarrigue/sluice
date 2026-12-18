package httpstream

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/dgram"
	"github.com/mlagarrigue/sluice/net/quic"
)

// cutHandler answers /forever with a streamed body that never ends of
// itself, /up by reading its streamed body to the end or to its failure, and
// anything else with its own target: the three things a connection cut in
// the middle can leave behind — a producer, a body reader, a writer.
func cutHandler(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
	out := make([]Response, 0, b.Len())
	for i := range b.Items {
		r := &b.Items[i]
		switch string(r.Target) {
		case "/forever":
			out = append(out, Response{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
				chunk := bytes.Repeat([]byte{'x'}, 4<<10)
				for yield(sluice.Batch[[]byte]{Items: [][]byte{chunk}}) {
				}
			}})
		case "/up":
			body := r.Stream()
			for range body.Stream() {
			}
			out = append(out, Response{Status: 200})
		default:
			out = append(out, Response{Status: 200, Body: append([]byte(nil), r.Target...)})
		}
	}
	return sluice.Batch[Response]{Items: out}
}

// serveAnyTest serves every connection of a loopback listener through
// serveAny, on a goroutine of the test's own, as serveH2 does for HTTP/2:
// once a connection's serveAny has returned, nothing of this package should
// run for it, and packageGoroutines can tell.
func serveAnyTest(t *testing.T, cfg Config, h Handler) (addr string, served func() int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.mustResolve()
	var wg sync.WaitGroup
	var ended atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				serveAny(t.Context(), c, nil, cfg, h)
				ended.Add(1)
			})
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		// Bounded, so that a leak fails the test instead of hanging it.
		joined := make(chan struct{})
		go func() { wg.Wait(); close(joined) }()
		select {
		case <-joined:
		case <-time.After(10 * time.Second):
			t.Error("a connection's serveAny had not returned 10 s after the test")
		}
	})
	return ln.Addr().String(), ended.Load
}

// abort closes a TCP connection with a reset rather than a FIN, as a client
// that crashed or a middlebox that gave up does.
func abort(t *testing.T, c net.Conn) {
	t.Helper()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// awaitNoPackageGoroutines waits, under a bound, for over to hold — every
// connection served — then for every goroutine of this module's production
// code that was not running when the test began (before) to end; see
// TestH2ConnectionsLeaveNoGoroutines.
func awaitNoPackageGoroutines(t *testing.T, before map[string]bool, over func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !over() {
		if time.Now().After(deadline) {
			t.Fatal("the server had not let go of every connection 10 s after the client's cut")
		}
		time.Sleep(time.Millisecond)
	}
	var left []string
	for deadline = time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if left = newPackageGoroutines(before); len(left) == 0 {
			return
		}
	}
	t.Errorf("%d goroutines of this module outlived their connections:\n%s", len(left), strings.Join(left, "\n\n"))
}

// The pendant of TestH2ConnectionsLeaveNoGoroutines for connections that do
// not end well: a stream reset under its streamed response, a GOAWAY from the
// client, a connection cut while a response is stalled on flow control or
// while a body is still arriving — on HTTP/2 and on HTTP/1.1. Each leaves a
// producer, a writer or a body reader in the middle of its work, and each
// must still end with its connection.
func TestCutConnectionsLeaveNoGoroutines(t *testing.T) {
	h2Rounds := map[string]func(t *testing.T, c *h2client){
		"RST_STREAM under a streamed response": func(t *testing.T, c *h2client) {
			t.Helper()
			c.request(1, "GET", "/forever")
			c.flush()
			c.pump(func() bool { return len(c.got[1]) > 0 || c.sawGoAway })
			c.frame(h2Frame{Type: frameRSTStream, StreamID: 1, Payload: binary.BigEndian.AppendUint32(nil, errCancel)})
			// Stream 1 may have spent the connection's window: room for the next answer.
			c.frame(h2Frame{Type: frameWindowUpdate, Payload: windowUpdatePayload(1 << 20)})
			c.request(3, "GET", "/after")
			c.flush()
			c.pump(func() bool { return c.ended[3] || c.sawGoAway })
			if c.got[3] != "/after" {
				t.Fatalf("stream 3 answered %q after stream 1 was reset", c.got[3])
			}
			_ = c.conn.Close()
		},
		"GOAWAY under a streamed response": func(t *testing.T, c *h2client) {
			t.Helper()
			c.request(1, "GET", "/forever")
			c.flush()
			c.pump(func() bool { return len(c.got[1]) > 0 || c.sawGoAway })
			c.frame(h2Frame{Type: frameGoAway, Payload: make([]byte, 8)})
			c.flush()
			_ = c.conn.Close()
		},
		"a reset while a response waits for the window": func(t *testing.T, c *h2client) {
			t.Helper()
			c.request(1, "GET", "/forever")
			c.flush()
			c.pump(func() bool { return len(c.got[1]) >= initialWindow || c.sawGoAway })
			abort(t, c.conn)
		},
		"a reset in the middle of a streamed body": func(t *testing.T, c *h2client) {
			t.Helper()
			// The 100 Continue goes out when the handler first reads the body:
			// waited for, it puts the cut under a reader at work.
			c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders, StreamID: 1, Payload: headBlock("POST", "/up", [2]string{"expect", "100-continue"})})
			c.flush()
			c.pump(func() bool { return c.heads[1] != nil || c.sawGoAway })
			if h2Status(c.heads[1]) != 100 {
				t.Fatalf("the body's reader sent no 100 Continue: %q", c.heads[1])
			}
			c.data(1, make([]byte, 8<<10), false)
			c.flush()
			abort(t, c.conn)
		},
	}
	for name, round := range h2Rounds {
		t.Run("HTTP/2, "+name, func(t *testing.T) {
			before := packageGoroutineIDs()
			addr, served := serveAnyTest(t, Config{}, cutHandler)
			for range 3 {
				round(t, dialH2(t, addr))
			}
			awaitNoPackageGoroutines(t, before, func() bool { return served() == 3 })
		})
	}

	h1Rounds := map[string]func(t *testing.T, c net.Conn){
		"a reset under a streamed response the client stopped reading": func(t *testing.T, c net.Conn) {
			t.Helper()
			fmt.Fprint(c, "GET /forever HTTP/1.1\r\nHost: h\r\n\r\n")
			if _, err := io.ReadFull(c, make([]byte, 64<<10)); err != nil {
				t.Fatalf("the streamed response: %v", err)
			}
			abort(t, c)
		},
		"a reset in the middle of a streamed body": func(t *testing.T, c net.Conn) {
			t.Helper()
			fmt.Fprintf(c, "POST /up HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n", 1<<20)
			// As on HTTP/2: the 100 Continue says the handler is reading.
			const cont = "HTTP/1.1 100 Continue\r\n\r\n"
			got := make([]byte, len(cont))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != cont {
				t.Fatalf("the body's reader sent no 100 Continue: %q, %v", got, err)
			}
			_, _ = c.Write(make([]byte, 8<<10))
			abort(t, c)
		},
		"a close in the middle of a head": func(t *testing.T, c net.Conn) {
			t.Helper()
			fmt.Fprint(c, "GET /r HTTP/1.1\r\nHost: h\r\n")
			_ = c.Close()
		},
	}
	for name, round := range h1Rounds {
		t.Run("HTTP/1.1, "+name, func(t *testing.T) {
			before := packageGoroutineIDs()
			addr, served := serveAnyTest(t, Config{}, cutHandler)
			for range 3 {
				round(t, dial(t, addr))
			}
			awaitNoPackageGoroutines(t, before, func() bool { return served() == 3 })
		})
	}
}

// The same on HTTP/3, where a connection runs a handler call and a writer
// goroutine per stream over a transport with goroutines of its own: a stream
// the client stops under its streamed response, and a connection the client
// closes under a streamed response held to a small window. Once ServeH3Conn
// has returned and both ends and the listener are closed, nothing of this
// module runs.
func TestCutH3ConnectionsLeaveNoGoroutines(t *testing.T) {
	cfg := Config{BodyDelivery: BodyWhole}
	for name, round := range map[string]func(t *testing.T, conn *quic.Conn){
		"STOP_SENDING under a streamed response": func(t *testing.T, conn *quic.Conn) {
			t.Helper()
			s := askH3(t, conn, h3Request("GET", "/forever"))
			if _, err := io.ReadFull(s, make([]byte, 16<<10)); err != nil {
				t.Fatalf("the streamed response: %v", err)
			}
			if err := s.StopSending(h3RequestCancelled); err != nil {
				t.Fatal(err)
			}
			if body, _ := readH3Body(t, askH3(t, conn, h3Request("GET", "/after"))); body != "/after" {
				t.Fatalf("the next request answered %q after the stop", body)
			}
			_ = conn.CloseWithError(h3NoError)
		},
		"a close under a streamed response, on a small window": func(t *testing.T, conn *quic.Conn) {
			t.Helper()
			s := askH3(t, conn, h3Request("GET", "/forever"))
			if _, err := io.ReadFull(s, make([]byte, 16<<10)); err != nil {
				t.Fatalf("the streamed response: %v", err)
			}
			_ = conn.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := packageGoroutineIDs()
			for range 3 {
				serveCutH3(t, cfg, round)
			}
			awaitNoPackageGoroutines(t, before, func() bool { return true }) // serveCutH3 waited for ServeH3Conn
		})
	}
}

// serveCutH3 serves one HTTP/3 connection over an in-memory datagram pair,
// runs round on the client end, and returns once ServeH3Conn has returned
// and the listener, both ends and the pair are closed.
func serveCutH3(t *testing.T, cfg Config, round func(t *testing.T, conn *quic.Conn)) {
	t.Helper()
	serverPC, clientPC := dgram.Pair()
	defer func() { _ = serverPC.Close(); _ = clientPC.Close() }()
	params := mustQUICConfig(cfg)
	l, err := quic.NewListener(serverPC, h3ServerTLS(t), params, quic.ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	served := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			served <- err
			return
		}
		served <- ServeH3Conn(t.Context(), conn, cfg, cutHandler)
	}()
	// A stream window of 16 KiB, which the rounds read whole: what the
	// server sends next soon waits on it.
	clientParams := quic.DefaultConfig()
	clientParams.InitialMaxStreamDataBidiLocal = 16 << 10
	conn, err := quic.Dial(t.Context(), clientPC, serverPC.LocalAddr(), h3ClientTLS(), clientParams)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	round(t, conn)
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("ServeH3Conn did not return after the client's close")
	}
}
