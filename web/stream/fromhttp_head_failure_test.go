package stream_test

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/httpstream"
	"github.com/mlagarrigue/sluice/web/stream"
)

// serveFromHTTP serves h through FromHTTP and returns the base URL.
func serveFromHTTP(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &httpstream.Server{Handler: stream.FromHTTP(h)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

// lockedBuffer is a log sink the server's goroutines and the test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureDefaultLog routes slog.Default to a buffer for the test.
func captureDefaultLog(t *testing.T) *lockedBuffer {
	t.Helper()
	var buf lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func status(t *testing.T, method, url string) (code int, length int64) {
	t.Helper()
	res, err := do(t, method, url)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	_ = res.Body.Close()
	return res.StatusCode, res.ContentLength
}

// A HEAD answer carries no body, so the stream a panic rides on is never
// pulled: the panic of a HEAD handler is answered 500 and logged at once.
func TestFromHTTPHeadPanicIsAnswered500AndLogged(t *testing.T) {
	logs := captureDefaultLog(t)
	base := serveFromHTTP(t, func(http.ResponseWriter, *http.Request) { panic("head handler broke") })
	if code, _ := status(t, http.MethodHead, base); code != http.StatusInternalServerError {
		t.Errorf("a panicking HEAD handler was answered %d, want 500", code)
	}
	if got := logs.String(); !strings.Contains(got, "head handler broke") {
		t.Errorf("the HEAD panic was not logged; the default logger saw %q", got)
	}
}

// The transport has no way to cut a connection for a bodiless answer, so a
// HEAD that aborts is answered 500, without a log line, as FromHTTP says.
func TestFromHTTPHeadAbortIsAnswered500Unlogged(t *testing.T) {
	logs := captureDefaultLog(t)
	base := serveFromHTTP(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if code, _ := status(t, http.MethodHead, base); code != http.StatusInternalServerError {
		t.Errorf("an aborting HEAD handler was answered %d, want 500", code)
	}
	if got := logs.String(); got != "" {
		t.Errorf("an abort was logged: %q", got)
	}
}

// The write deadline cuts a HEAD answer the same way: a 500.
func TestFromHTTPHeadPastItsWriteDeadlineIsAnswered500(t *testing.T) {
	base := serveFromHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
		_, _ = w.Write([]byte("late"))
	})
	if code, _ := status(t, http.MethodHead, base); code != http.StatusInternalServerError {
		t.Errorf("a HEAD past its write deadline was answered %d, want 500", code)
	}
}

// A GET and its HEAD twin answer the same for a handler that declares a
// Trailer and flushes.
func TestFromHTTPHeadWithADeclaredTrailerAndAFlushAnswersLikeItsGet(t *testing.T) {
	base := serveFromHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
	})
	get, _ := status(t, http.MethodGet, base)
	head, _ := status(t, http.MethodHead, base)
	if get != http.StatusOK || head != get {
		t.Errorf("GET answered %d, HEAD %d, want 200 for both", get, head)
	}
}

// A status with no body states no length, and a length set on an answer
// with no body to carry it is not a stream to give a GET.
func TestFromHTTPHeadLengthIsStatedOnlyWhereABodyCouldFollow(t *testing.T) {
	base := serveFromHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5")
		if r.URL.Path == "/reset" {
			w.WriteHeader(http.StatusResetContent)
		}
	})
	if code, _ := status(t, http.MethodHead, base+"/reset"); code != http.StatusResetContent {
		t.Errorf("a HEAD 205 with a length was answered %d, want 205", code)
	}
	if code, length := status(t, http.MethodGet, base); code != http.StatusOK || length != 0 {
		t.Errorf("a GET with a length set and no body answered %d with Content-Length %d, want 200 and 0", code, length)
	}
}
