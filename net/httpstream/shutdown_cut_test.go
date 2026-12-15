package httpstream

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic"
)

// waitNothingInFlight waits for every connection of srv to have no request
// in flight, as the counts say: the writer of a response retires its stream
// after the client has read it.
func waitNothingInFlight(t *testing.T, srv *Server) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		idle := srv.live.busy() == 0
		srv.mu.Lock()
		for _, cut := range srv.h3Conns {
			if s := cut.s.Load(); s == nil || s.a.inFlight.Load() != 0 {
				idle = false
			}
		}
		srv.mu.Unlock()
		if idle {
			return
		}
	}
	t.Fatal("the connections never went idle")
}

// finishedWithNil waits for served and checks that it returned nil, after at
// least the grace, with no warning: the grace ran and cut no request.
func finishedWithNil(t *testing.T, served <-chan error, log *lockedWriter, cancelled time.Time, grace time.Duration) {
	t.Helper()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("returned %v, want nil: the grace cut no request", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not return after the grace")
	}
	if took := time.Since(cancelled); took < grace {
		t.Errorf("returned %v after the stop, before the %v grace: the test did not exercise it", took, grace)
	}
	if strings.Contains(log.String(), "in flight") {
		t.Errorf("the Logger read %q, want no warning", log.String())
	}
}

// greeted reads the first frame header the server sends an HTTP/2 client,
// its SETTINGS: the connection is being served, and silent from there on.
func greeted(t *testing.T, c *h2client) {
	t.Helper()
	c.flush()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c.conn, make([]byte, 9)); err != nil {
		t.Fatalf("the server sent no SETTINGS: %v", err)
	}
}

// A grace that passes over a connection with no request in flight cut
// nothing: an HTTP/2 client that opened no stream and never acknowledges the
// drain's PING is closed by the grace, and Serve and ServeH2Conn return nil
// with no warning, as ServeH3Conn does (ADR 0017 §3).
func TestServeDoesNotReportAGraceThatCutNoRequest(t *testing.T) {
	const grace = 200 * time.Millisecond
	t.Run("Serve, HTTP/2 silent", func(t *testing.T) {
		cfg, log := graceCfg(grace)
		addr, cancel, served := serveForError(t, cfg, h3OKHandler)
		greeted(t, dialH2(t, addr))
		at := time.Now()
		cancel()
		finishedWithNil(t, served, log, at, grace)
	})
	t.Run("ServeH2Conn silent", func(t *testing.T) {
		cfg, log := graceCfg(grace)
		addr, cancel, served := serveH2Direct(t, cfg, h3OKHandler)
		greeted(t, dialH2(t, addr))
		at := time.Now()
		cancel()
		finishedWithNil(t, served, log, at, grace)
	})
	// HTTP/1.1 closes an idle connection at the stop: the witness.
	t.Run("Serve, HTTP/1.1 idle", func(t *testing.T) {
		cfg, log := graceCfg(grace)
		addr, cancel, served := serveForError(t, cfg, h3OKHandler)
		c := dial(t, addr)
		cancel()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, c) // to the server's close
		select {
		case err := <-served:
			if err != nil || strings.Contains(log.String(), "in flight") {
				t.Errorf("returned %v with %q, want nil and no warning", err, log.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("did not return")
		}
	})
}

// Once the last response is written, an HTTP/1.1 connection lingers, up to
// LingerTimeout, for the peer to close first (RFC 9112 §9.6). A grace that
// passes then cuts no request: the answer is out. The connection is neither
// idle, which a stop closes at once under the tail of the answer, nor busy.
func TestServeDoesNotReportAGraceThatPassesWhileAnH1ConnectionLingers(t *testing.T) {
	const grace = 300 * time.Millisecond
	for _, tc := range []struct{ name, request string }{
		{"Connection: close", "GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1.0", "GET /x HTTP/1.0\r\n\r\n"},
		{"refused with 400", "GET /x HTTP/1.1\r\nBad Header\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, log := graceCfg(grace)
			addr, cancel, served := serveForError(t, cfg, echoTarget)
			c := dial(t, addr)
			_, _ = io.WriteString(c, tc.request)
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if got, _ := io.ReadAll(c); len(got) == 0 { // to the server's half-close
				t.Fatal("the connection ended with no response")
			}
			at := time.Now()
			cancel()
			finishedWithNil(t, served, log, at, grace)
		})
	}
}

// The grace closes the connection before it cancels the handlers: a handler
// that obeys its context returns at once, and what it answers then fails
// instead of reaching the client after the grace.
func TestServeH3GraceClosesTheConnectionBeforeItCancelsTheHandlers(t *testing.T) {
	server, _ := connPair(t, quic.DefaultConfig())
	var cut h3Cut
	closedFirst := false
	cut.stop(server, func() {
		select {
		case <-server.Done():
			closedFirst = true
		default:
		}
	})
	if !closedFirst {
		t.Error("the handlers were cancelled while the connection was still open")
	}
}

// A connection whose HTTP/2 stream is open or in flight is busy even in the
// instant between the stream being opened and its phase being updated.
func TestConnStateIsBusyWhenItsHTTP2StreamsAreLiveBeforeThePhaseSaysSo(t *testing.T) {
	st := &connState{}
	if st.busy() {
		t.Fatal("a new connection is busy")
	}
	var live atomic.Bool
	isLive := func() bool { return live.Load() }
	st.live.Store(&isLive)
	if st.busy() {
		t.Error("busy with no live stream")
	}
	live.Store(true)
	if !st.busy() {
		t.Error("not busy with a live stream whose phase has not caught up")
	}
}
