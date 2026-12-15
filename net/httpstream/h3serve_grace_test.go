package httpstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/net/quic"
)

// graceCfg is a Config with the given grace and a Logger the test can read.
func graceCfg(grace time.Duration) (Config, *lockedWriter) {
	log := &lockedWriter{}
	return Config{ShutdownGrace: grace, Logger: slog.New(slog.NewTextHandler(log, nil))}, log
}

// graceServed waits for ServeH3Conn to return.
func graceServed(t *testing.T, served <-chan error) error {
	t.Helper()
	select {
	case err := <-served:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("ServeH3Conn did not return after the grace")
		return nil
	}
}

// wantForcedStop checks what ServeH3Conn returned and logged against whether
// the grace cut a request (ADR 0017 §2, §3).
func wantForcedStop(t *testing.T, err error, log *lockedWriter, want bool) {
	t.Helper()
	if errors.Is(err, ErrShutdownForced) != want {
		t.Errorf("ServeH3Conn returned %v, want ErrShutdownForced: %v", err, want)
	}
	if got := strings.Contains(log.String(), "connections=1"); got != want {
		t.Errorf("the Logger read %q, want the warning of one connection cut: %v", log.String(), want)
	}
}

// A grace that cuts a request whose handler obeys its context is a forced
// stop all the same: the handler returns the moment the stop cancels it, and
// that must not make the stop look like a drain that ended in time. This is
// the handler TestServeReportsAForcedShutdown and
// TestServeH2ReportsAForcedShutdown use. The connection is closed before the
// handler is cancelled, so the client reads no answer after the grace.
func TestServeH3ReportsAForcedShutdownUnderAHandlerThatObeysItsContext(t *testing.T) {
	h := newStopHandler()
	defer close(h.release)
	cfg, log := graceCfg(100 * time.Millisecond)
	conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), h.handle)
	s := askH3(t, conn, h3Request("GET", "/slow"))
	<-h.entered
	cancel() // the normal stop; the held request outlasts the grace
	err := graceServed(t, served)
	if herr := <-h.handlerErr; herr == nil {
		t.Fatal("the handler was released, not cancelled: the grace did not pass")
	}
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, rerr := io.Copy(io.Discard, s); rerr == nil {
		t.Errorf("the client read an answer of %d bytes after the grace cut its request", n)
	}
	wantForcedStop(t, err, log, true)
}

// A request answered and read before the stop leaves nothing for the grace
// to cut.
func TestServeH3DoesNotReportARequestAnsweredBeforeTheStop(t *testing.T) {
	cfg, log := graceCfg(150 * time.Millisecond)
	conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), h3OKHandler)
	readH3Body(t, askH3(t, conn, h3Request("GET", "/x")))
	cancel()
	wantForcedStop(t, graceServed(t, served), log, false)
}

// A request still in flight at the stop that finishes within the grace is
// answered whole and the stop is not forced.
func TestServeH3DoesNotReportARequestThatFinishesWithinTheGrace(t *testing.T) {
	cfg, log := graceCfg(5 * time.Second)
	h := newStopHandler()
	conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), h.handle)
	s := askH3(t, conn, h3Request("GET", "/x"))
	<-h.entered
	cancel()
	close(h.release)
	if body, _ := readH3Body(t, s); body != "/x" {
		t.Errorf("the answer was %q, want the whole response", body)
	}
	wantForcedStop(t, graceServed(t, served), log, false)
}

// Of two requests, the one answered before the stop is not counted and the
// one cut by the grace is: the connection is reported once.
func TestServeH3ReportsAGraceThatCutOneOfTwoRequests(t *testing.T) {
	cfg, log := graceCfg(150 * time.Millisecond)
	entered := make(chan struct{})
	conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		if string(b.Items[0].Target) == "/slow" {
			close(entered)
			<-ctx.Done()
		}
		return h3OKHandler(ctx, b)
	})
	readH3Body(t, askH3(t, conn, h3Request("GET", "/fast")))
	askH3(t, conn, h3Request("GET", "/slow"))
	<-entered
	cancel()
	wantForcedStop(t, graceServed(t, served), log, true)
}

// A response still being written when the grace passes is a request in
// flight, whether its handler returned a whole body the client's credit
// holds back or a stream that never ends.
func TestServeH3ReportsAGraceThatCutAResponseBeingWritten(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer Response
	}{
		{"whole body", Response{Status: 200, Body: make([]byte, 64<<20)}},
		{"streamed body", Response{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
			for yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("tick")}}) {
				time.Sleep(10 * time.Millisecond)
			}
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, log := graceCfg(200 * time.Millisecond)
			returned := make(chan struct{})
			conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), func(context.Context, sluice.Batch[Request]) sluice.Batch[Response] {
				defer close(returned)
				return sluice.Batch[Response]{Items: []Response{tc.answer}}
			})
			askH3(t, conn, h3Request("GET", "/big"))
			<-returned // the handler is done: only the writing is left
			cancel()
			wantForcedStop(t, graceServed(t, served), log, true)
		})
	}
}

// A request whose body is still arriving when the grace passes is a request
// in flight, from the admission of its stream on HTTP/3 (ADR 0017 §5). The
// interim 100 the server sends tells the stream was admitted.
func TestServeH3ReportsAGraceThatCutARequestStillArriving(t *testing.T) {
	cfg, log := graceCfg(200 * time.Millisecond)
	cfg.BodyDelivery = BodyWhole
	conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), h3OKHandler)
	s := askH3Open(t, conn, h3Request("POST", "/up", [2]string{"content-length", "10"}, [2]string{"expect", "100-continue"}))
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(h3Interim100))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, h3Interim100) {
		t.Fatalf("read %q, %v, want the interim 100 that says the request was admitted", got, err)
	}
	cancel()
	wantForcedStop(t, graceServed(t, served), log, true)
}

// A grace that passes before ServeH3Conn has published the connection's
// state finds nothing in flight, and must leave nothing able to start: a
// request handed over afterwards would hold the return for as long as its
// handler lasts, the connection being closed already. The grace is played
// by hand, before the state exists, so the order does not depend on timing.
func TestServeH3GraceBeforeTheStateIsPublishedLeavesNothingToStart(t *testing.T) {
	server, _ := connPair(t, quic.DefaultConfig())
	control, err := server.OpenStreamsTo(3)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{BodyDelivery: BodyWhole}.mustResolve()
	forced, force := context.WithCancel(context.Background())
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	started := make(chan struct{}, 1)
	s := &h3Serving{
		c: server, cfg: cfg, forced: forced, control: control, a: newH3Assembler(cfg),
		cut: &h3Cut{},
		handle: func(context.Context, sluice.Batch[Request]) sluice.Batch[Response] {
			started <- struct{}{}
			<-release // a handler that ignores its context
			return sluice.Batch[Response]{Items: make([]Response, 1)}
		},
	}
	s.cut.mark() // the grace fires; no state is published yet
	force()
	_ = server.Close()
	s.cut.publish(s)
	s.amu.Lock()
	err = s.onFrames([]quic.Frame{streamFrame(0, h3Request("GET", "/"), true)})
	s.amu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	endDone := make(chan error, 1)
	go func() { endDone <- s.end() }()
	select {
	case err := <-endDone:
		if err != nil {
			t.Errorf("end returned %v: nothing was in flight when the grace fired", err)
		}
	case <-time.After(5 * time.Second):
		once.Do(func() { close(release) })
		t.Fatal("end is held by a handler that started after the grace had fired")
	}
	select {
	case <-started:
		t.Error("a handler started after the grace had fired")
	default:
	}
}

// An HTTP/3 connection with no request in flight is not counted among the
// connections a Close cut, on any protocol: a client that answered and went
// quiet is idle, and what is cut is only what had a request begun
// (ADR 0017 §3, §5).
func TestServerCloseCountsOnlyConnectionsWithARequestInFlight(t *testing.T) {
	for _, p := range stopProtocols {
		for _, idle := range []bool{false, true} {
			name := p.name + " busy"
			if idle {
				name = p.name + " idle"
			}
			t.Run(name, func(t *testing.T) {
				log := &lockedWriter{}
				h := newStopHandler()
				srv := &Server{Config: Config{Logger: slog.New(slog.NewTextHandler(log, nil))}, Handler: h.handle}
				c, _ := p.start(t, srv)
				if idle {
					close(h.release)
					c.ask(t)
					c.answer(t)
					waitNothingInFlight(t, srv) // the writer has retired its stream
				} else {
					defer close(h.release)
					c.ask(t)
					<-h.entered
				}
				if err := srv.Close(); err != nil {
					t.Fatal(err)
				}
				if warned := strings.Contains(log.String(), "connections=1"); warned == idle {
					t.Errorf("a close with the connection idle=%v logged %q", idle, log.String())
				}
			})
		}
	}
}
