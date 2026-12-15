package stream_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The transport reads a bodiless answer's trailers while the handler may
// still be writing its header map; a race detector or the runtime's map check
// catches the unsynchronised read. A 205 carries no body, so whatever the
// handler sets after the Flush is not sent.
func TestFromHTTPFlushedBodilessAnswerWithATrailerSurvivesLaterHeaderWrites(t *testing.T) {
	base := serveFromHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		w.WriteHeader(http.StatusResetContent)
		_ = http.NewResponseController(w).Flush()
		for i := range 20000 {
			w.Header().Set(fmt.Sprintf("X-Later-%d", i%64), "v")
			w.Header().Set("X-Sum", "late")
		}
	})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if code, _ := status(t, method, base); code != http.StatusResetContent {
			t.Errorf("%s answered %d, want 205", method, code)
		}
	}
}

// A HEAD answer decided by a Flush keeps the Content-Type sniffed from what
// was written, whether the Flush came first or the 64 KiB bound was crossed.
func TestFromHTTPHeadKeepsTheSniffedContentTypeWhenDecidedEarly(t *testing.T) {
	for name, write := range map[string]func(http.ResponseWriter){
		"flush": func(w http.ResponseWriter) {
			_, _ = w.Write([]byte("plain words"))
			_ = http.NewResponseController(w).Flush()
		},
		"past the buffer": func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(strings.Repeat("plain words ", 8<<10)))
		},
	} {
		base := serveFromHTTP(t, func(w http.ResponseWriter, _ *http.Request) { write(w) })
		res, err := do(t, http.MethodHead, base)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if got := res.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
			t.Errorf("%s: a HEAD stated Content-Type %q, want the sniffed text/plain", name, got)
		}
	}
}
