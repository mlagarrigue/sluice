package stream_test

import (
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// quietLog routes the default logger to a buffer and puts the log package
// back as it was, as slog.SetDefault also redirects it.
func quietLog(t *testing.T) *lockedBuffer {
	t.Helper()
	var buf lockedBuffer
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev); log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	return &buf
}

func abortHandler(declared bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			_, _ = io.WriteString(w, "head")
			_ = http.NewResponseController(w).Flush()
			panic("a real failure after the flush")
		}
		if declared {
			w.Header().Set("Content-Length", "100")
		}
		_, _ = io.WriteString(w, "partial")
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
}

// waitFor polls until the log holds want, or fails.
func waitFor(t *testing.T, logs *lockedBuffer, want string) {
	t.Helper()
	for range 400 {
		if strings.Contains(logs.String(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the log never held %q: %q", want, logs.String())
}

// An abort after a Flush cuts the response, as net/http does, and says
// nothing: it is not a failure. A real panic at the same point is still
// logged with its stack, which proves the log is being read.
func TestFromHTTPAbortAfterAFlushCutsTheResponseWithoutALogLine(t *testing.T) {
	for _, declared := range []bool{false, true} {
		logs := quietLog(t)
		base := serveFromHTTP(t, abortHandler(declared))

		// HTTP/1.1.
		res, err := do(t, http.MethodGet, base+"/abort")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(res.Body); err == nil {
			t.Errorf("declared=%v, HTTP/1.1: a body cut by an abort was read as whole", declared)
		}
		_ = res.Body.Close()

		// HTTP/2 over cleartext, prior knowledge.
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		h2 := &http.Client{Transport: &http.Transport{Protocols: &protocols}}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/abort", http.NoBody)
		res, err = h2.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.ProtoMajor != 2 {
			t.Fatalf("asked for HTTP/2, spoke HTTP/%d", res.ProtoMajor)
		}
		if _, err := io.ReadAll(res.Body); err == nil {
			t.Errorf("declared=%v, HTTP/2: a body cut by an abort was read as whole", declared)
		}
		_ = res.Body.Close()

		// HTTP/1.0: only a declared length can tell a cut body from a whole
		// one, and it must.
		if declared {
			c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(c, "GET /abort HTTP/1.0\r\n\r\n")
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			raw, _ := io.ReadAll(c)
			_ = c.Close()
			head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
			if !strings.Contains(head, "Content-Length: 100") || len(body) >= 100 {
				t.Errorf("HTTP/1.0: head %q, body of %d bytes; want a declared 100 and fewer bytes", head, len(body))
			}
		}

		// The witness: a real panic is logged, so the silence above is real.
		if res, err := do(t, http.MethodGet, base+"/boom"); err == nil {
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
		}
		waitFor(t, logs, "a real failure after the flush")
		if got := logs.String(); strings.Contains(got, "abort Handler") {
			t.Errorf("declared=%v: an abort was logged: %q", declared, got)
		}
		if got := logs.String(); !strings.Contains(got, "stack=") {
			t.Errorf("the real panic lost its stack: %q", got)
		}
	}
}
