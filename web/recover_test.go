package web

import (
	"crypto/tls"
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

// A status line the handler wrote and nothing else is already a response that
// began: a panic after WriteHeader(200) with no body written cuts the
// connection rather than sending a 500 behind it.
func TestRecoverCutsAPanicAfterAFinalStatusWithoutABody(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusMultipleChoices, http.StatusNotFound} {
		srv := httptest.NewServer(Recover(func(any) {}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			panic("after the status")
		})))
		res, err := http.Get(srv.URL)
		if err == nil {
			_ = res.Body.Close()
			t.Errorf("a panic after WriteHeader(%d) was answered %d, want the connection cut", code, res.StatusCode)
		}
		srv.Close()
	}
}

// forwardsThenPanics is an outer middleware's writer that passes the first
// WriteHeader down to the real one and then fails.
type forwardsThenPanics struct {
	http.ResponseWriter
	done bool
}

func (w *forwardsThenPanics) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
	if !w.done {
		w.done = true
		panic("the outer middleware failed after forwarding the status")
	}
}

// The status reached the wire before the panic: nothing is left to answer,
// and Recover's 500 body must not ride a 200 that already left.
func TestRecoverCutsWhenAnOuterWriterForwardedTheStatusThenPanicked(t *testing.T) {
	inner := Recover(func(any) {}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(&forwardsThenPanics{ResponseWriter: w}, r)
	}))
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err == nil {
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		t.Errorf("answered %d with %q, want the connection cut", res.StatusCode, body)
	}
}

// protocolClient reaches a TLS test server over one protocol each.
func protocolClient(srv *httptest.Server, h2 bool) *http.Client {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = h2
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	return &http.Client{Transport: tr}
}

// A 101 is the final status over HTTP/1.1 and an interim one over HTTP/2: a
// panic after it cuts the first and is answered 500 on the second. This holds
// the ProtoMajor wiring of both Recover and TryHandler.
func TestA101IsFinalOverHTTP1AndInterimOverHTTP2ForBothBoundaries(t *testing.T) {
	boundaries := map[string]func(http.Handler) http.Handler{
		"Recover": func(next http.Handler) http.Handler { return Recover(func(any) {}, next) },
		"TryHandler": func(next http.Handler) http.Handler {
			return TryHandler(func(error) {}, func(w http.ResponseWriter, _ *http.Request, _ error) {
				w.WriteHeader(http.StatusInternalServerError)
			}, next)
		},
	}
	for name, wrap := range boundaries {
		panicValue := any("after the 101")
		if name == "TryHandler" {
			panicValue = sluice.ErrOverflow
		}
		srv := httptest.NewUnstartedServer(wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusSwitchingProtocols)
			panic(panicValue)
		})))
		srv.EnableHTTP2 = true
		srv.StartTLS()
		for _, h2 := range []bool{false, true} {
			res, err := protocolClient(srv, h2).Get(srv.URL)
			if err == nil && (res.ProtoMajor == 2) != h2 {
				t.Fatalf("%s: asked for h2=%v, spoke HTTP/%d", name, h2, res.ProtoMajor)
			}
			switch {
			case h2 && (err != nil || res.StatusCode != http.StatusInternalServerError):
				t.Errorf("%s over HTTP/2: got %v, %v; want a 500 answer", name, res, err)
			case !h2 && err == nil && res.StatusCode == http.StatusInternalServerError:
				t.Errorf("%s over HTTP/1.1: a 500 followed the 101, want it left as the final status", name)
			}
			if err == nil {
				_ = res.Body.Close()
			}
		}
		srv.Close()
	}
}
