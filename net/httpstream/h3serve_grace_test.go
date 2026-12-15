package httpstream

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic"
)

// A grace that cuts a request whose handler obeys its context is a forced
// stop all the same: the handler returns the moment the stop cancels it, and
// that must not make the stop look like a drain that ended in time. This is
// the handler TestServeReportsAForcedShutdown and
// TestServeH2ReportsAForcedShutdown use; ServeH3Conn must report it too
// (ADR 0017 §2). A round whose answer reached the client before the close
// was not cut, and is not counted.
func TestServeH3ReportsAForcedShutdownUnderAHandlerThatObeysItsContext(t *testing.T) {
	const rounds = 12
	cut := 0
	for i := range rounds {
		t.Run(fmt.Sprintf("round %d", i), func(t *testing.T) {
			h := newStopHandler()
			defer close(h.release)
			log := &lockedWriter{}
			cfg := Config{ShutdownGrace: 100 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(log, nil))}
			conn, cancel, served := startH3With(t, cfg, quic.DefaultConfig(), quic.DefaultConfig(), h.handle)
			s := askH3(t, conn, h3Request("GET", "/slow"))
			<-h.entered
			cancel() // the normal stop; the held request outlasts the grace
			var err error
			select {
			case err = <-served:
			case <-time.After(10 * time.Second):
				t.Fatal("ServeH3Conn did not return after the grace")
			}
			if herr := <-h.handlerErr; herr == nil {
				t.Fatal("the handler was released, not cancelled: the grace did not pass")
			}
			_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, rerr := io.ReadAll(s); rerr == nil {
				return // the answer got through before the close: not a cut
			}
			cut++
			if !errors.Is(err, ErrShutdownForced) {
				t.Errorf("the grace cut a request in flight and ServeH3Conn returned %v, want ErrShutdownForced", err)
			}
			if !strings.Contains(log.String(), "connections=1") {
				t.Errorf("the Logger read %q, want the warning of one connection cut", log.String())
			}
		})
	}
	if cut == 0 {
		t.Fatal("no round had its request cut: the test proved nothing")
	}
}
