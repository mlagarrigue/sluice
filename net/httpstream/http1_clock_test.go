package httpstream

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The rest between two requests has one deadline. The empty line a client
// may leave after a body (RFC 9112 §2.2) is no request and does not put it
// off: sent a byte at a time, it would hold the connection for three
// IdleTimeouts.
func TestAnEmptyLineDoesNotExtendTheRest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const idle = 10 * time.Second
		client, server := net.Pipe()
		defer client.Close()
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			for _, b := range []string{"GET / HTTP/1.1\r\nHost: h\r\n\r\n", "\r", "\n"} {
				if _, err := client.Write([]byte(b)); err != nil {
					return
				}
				time.Sleep(idle - time.Second)
			}
		}()
		src := Requests(server, Config{IdleTimeout: idle, ReadTimeout: idle})
		var served time.Time
		for range src.Stream() {
			served = time.Now()
		}
		rested := time.Since(served)
		_ = server.Close()
		<-sent
		if served.IsZero() || !errors.Is(src.Err(), errIdleTimeout) {
			t.Fatalf("witness: served %v, then %v; want the idle timeout", !served.IsZero(), src.Err())
		}
		if rested != idle {
			t.Errorf("the connection rested %v, want IdleTimeout, %v", rested, idle)
		}
	})
}

// ReadProgressBytes counts the body, as it does over HTTP/2 and HTTP/3, not
// the chunked framing around it: a client that sends a byte of body behind a
// kilobyte of chunk extension does not move its body.
func TestChunkFramingIsNotBodyProgress(t *testing.T) {
	const progress = 1000
	body := func(t *testing.T, chunk string) (n int, err error) {
		t.Helper()
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				if _, err := client.Write([]byte("POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n")); err != nil {
					return
				}
				for range 10 {
					time.Sleep(400 * time.Millisecond)
					if _, err := client.Write([]byte(chunk)); err != nil {
						return
					}
				}
				_, _ = client.Write([]byte("0\r\n\r\n"))
			}()
			src := Requests(server, Config{ReadTimeout: time.Second, Advanced: AdvancedConfig{ReadProgressBytes: progress}})
			for b := range src.Stream() {
				stream := b.Items[0].Stream()
				for p := range stream.Stream() {
					for _, piece := range p.Items {
						n += len(piece)
					}
				}
				err = stream.Err()
				break
			}
			_ = server.Close()
			<-sent
		})
		return n, err
	}
	// Both put about the same bytes on the wire, at the same pace.
	if n, err := body(t, "3e8\r\n"+strings.Repeat("a", 1000)+"\r\n"); n != 10_000 || err != nil {
		t.Fatalf("witness: a body that moves was read to %d bytes, %v", n, err)
	}
	if n, err := body(t, "1;x="+strings.Repeat("x", 996)+"\r\na\r\n"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a byte of body per kilobyte of framing was read to %d bytes, %v; want it cut at ReadTimeout", n, err)
	}
}

// RFC 9112 §9.5: a server that times out closes gracefully. A client that
// connects and says nothing for ReadTimeout reads the end of the stream, and
// what it sends then is read and dropped rather than answered by a reset.
func TestASilentConnectionIsClosedInTwoStages(t *testing.T) {
	addr, _ := serveTest(t, Config{
		ReadTimeout: 100 * time.Millisecond,
		Advanced:    AdvancedConfig{LingerTimeout: 5 * time.Second},
	}, echoTarget)
	c := dial(t, addr)
	if n, err := c.Read(make([]byte, 64)); n != 0 || err == nil {
		t.Fatalf("read %d bytes, %v; want the close with no byte", n, err)
	}
	// A close in one stage meets the first write with a reset, which a later
	// write reports; a close in two stages reads and drops every write until
	// LingerTimeout. Writing until the first error for a second, well under
	// LingerTimeout, tells the two apart without a pause between writes.
	late := []byte("GET /late HTTP/1.1\r\nHost: h\r\n\r\n")
	for start := time.Now(); time.Since(start) < time.Second; {
		if _, err := c.Write(late); err != nil {
			t.Fatalf("a write %v after the server's end: %v; the socket was closed in one stage", time.Since(start).Round(time.Millisecond), err)
		}
	}
}

// A connection served once and then silent is closed when IdleTimeout has
// passed since its last response, not at ReadTimeout and not never: the rest
// between requests has a clock of its own, distinct from the request's.
func TestASilentServedConnectionClosesAtIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const idle, read = 10 * time.Second, time.Second
		client, server := net.Pipe()
		defer client.Close()
		go func() {
			_, _ = client.Write([]byte("GET / HTTP/1.1\r\nHost: h\r\n\r\n"))
		}()
		src := Requests(server, Config{IdleTimeout: idle, ReadTimeout: read})
		var served time.Time
		var rested time.Duration
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			for range src.Stream() {
				served = time.Now()
			}
			rested = time.Since(served)
		}()
		// A connection with no clock on its rest would wait for ever; twice
		// IdleTimeout of the bubble's time tells it apart without hanging.
		select {
		case <-ended:
		case <-time.After(2 * idle):
			_ = server.Close()
			<-ended
			t.Fatalf("the silent connection was still open %v after its request, want it closed at IdleTimeout, %v", 2*idle, idle)
		}
		_ = server.Close()
		if served.IsZero() || !errors.Is(src.Err(), errIdleTimeout) {
			t.Fatalf("witness: served %v, then %v; want the idle timeout", !served.IsZero(), src.Err())
		}
		if rested != idle {
			t.Errorf("the silent connection rested %v, want IdleTimeout, %v", rested, idle)
		}
	})
}
