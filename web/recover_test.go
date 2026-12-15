package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An interim response (RFC 9110 §15.2) is not the response: a 1xx ends with
// its header section and a final status follows it. Recover must pass the
// final status a handler sets after a 103 through to net/http.
func TestRecoverKeepsTheFinalStatusSetAfterAnInterimResponse(t *testing.T) {
	for _, final := range []int{http.StatusNotFound, http.StatusNotModified} {
		hinted := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", "</style.css>; rel=preload; as=style")
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(final)
		})
		status := func(h http.Handler) int {
			t.Helper()
			srv := httptest.NewServer(h)
			defer srv.Close()
			res, err := http.Get(srv.URL)
			if err != nil {
				t.Fatalf("the request failed: %v", err)
			}
			defer func() { _ = res.Body.Close() }()
			_, _ = io.Copy(io.Discard, res.Body)
			return res.StatusCode
		}
		if got := status(hinted); got != final {
			t.Fatalf("control: net/http alone answered %d, want %d", got, final)
		}
		if got := status(Recover(func(any) {}, hinted)); got != final {
			t.Errorf("under Recover a %d set after a 103 went out as %d", final, got)
		}
	}
}

// Nothing final has been written after a 103, so the 500 Recover promises is
// still owed to a handler that panics then.
func TestRecoverAnswers500ForAPanicAfterAnInterimResponse(t *testing.T) {
	srv := httptest.NewServer(Recover(func(any) {}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		panic("after the hint")
	})))
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("a panic after a 103 aborted the connection instead of answering 500: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("a panic after a 103 was answered %d, want 500", res.StatusCode)
	}
}
