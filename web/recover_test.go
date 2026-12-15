package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mlagarrigue/sluice"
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

// A code net/http refuses (below 100, above 999) is a handler bug that
// panics, before any response: it is answered 500, not taken for a response
// that began.
func TestRecoverAnswers500ForAnInvalidStatusCode(t *testing.T) {
	for _, code := range []int{0, 99, 1000} {
		srv := httptest.NewServer(Recover(func(any) {}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
		})))
		res, err := http.Get(srv.URL)
		if err != nil {
			srv.Close()
			t.Fatalf("WriteHeader(%d) aborted the connection instead of answering 500: %v", code, err)
		}
		_ = res.Body.Close()
		srv.Close()
		if res.StatusCode != http.StatusInternalServerError {
			t.Errorf("WriteHeader(%d) was answered %d, want 500", code, res.StatusCode)
		}
	}
}

// net/http's HTTP/1.1 server takes a 101 for the final status, which a
// protocol switch is; under HTTP/2 it stays an interim response.
func TestStatusWriterTakesA101ForFinalOnlyOverHTTP1(t *testing.T) {
	for _, final101 := range []bool{true, false} {
		w := &statusWriter{ResponseWriter: httptest.NewRecorder(), final101: final101}
		w.WriteHeader(http.StatusSwitchingProtocols)
		if w.wrote != final101 {
			t.Errorf("after a 101 with final101=%v, wrote = %v", final101, w.wrote)
		}
	}
}

// TryHandler reads a sentinel raised after a 103 as raised before the
// response: the answer function is still owed.
func TestTryHandlerAnswersASentinelRaisedAfterAnInterimResponse(t *testing.T) {
	h := TryHandler(func(error) {}, func(w http.ResponseWriter, _ *http.Request, _ error) {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		panic(sluice.ErrOverflow)
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("a sentinel after a 103 aborted the connection instead of reaching answer: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a sentinel after a 103 was answered %d, want the 422 answer set", res.StatusCode)
	}
}
