package stream_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/httpstream"
	"github.com/mlagarrigue/sluice/web/stream"
)

// RFC 9110 §9.3.2: a server SHOULD send the same header fields to a HEAD as
// to its GET twin. http.ServeContent answers a HEAD with the Content-Length
// of the content it would have sent and writes no byte; FromHTTP must carry
// that length to the transport, which states it only for a Body or a Stream.
func TestFromHTTPHeadKeepsTheContentLengthItsHandlerSet(t *testing.T) {
	const content = "0123456789abcdef"
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "file.txt", time.Time{}, strings.NewReader(content))
	})
	head := func(url string) int64 {
		t.Helper()
		res, err := do(t, http.MethodHead, url)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("HEAD %s answered %d", url, res.StatusCode)
		}
		return res.ContentLength
	}

	// The control: net/http's own server sends the length on HEAD.
	std := httptest.NewServer(h)
	defer std.Close()
	if got := head(std.URL); got != int64(len(content)) {
		t.Fatalf("control: net/http answered HEAD with Content-Length %d, want %d: the probe proves nothing", got, len(content))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &httpstream.Server{Handler: stream.FromHTTP(h)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	base := "http://" + ln.Addr().String()

	// The GET twin states its length through FromHTTP.
	res, err := do(t, http.MethodGet, base)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.ContentLength != int64(len(content)) {
		t.Fatalf("control: GET through FromHTTP stated Content-Length %d, want %d", res.ContentLength, len(content))
	}
	if got := head(base); got != int64(len(content)) {
		t.Errorf("HEAD through FromHTTP stated Content-Length %d, want the %d its handler set and its GET twin sends", got, len(content))
	}
}

// A handler that flushes before it returns decides the HEAD answer on the
// flush, a different path from the one at its return, and the length must
// survive there too; a 304 states none.
func TestFromHTTPHeadFlushedKeepsTheContentLengthAndANotModifiedStatesNone(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   int64
	}{{http.StatusOK, 42}, {http.StatusNotModified, -1}} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "42")
			w.WriteHeader(tc.status)
			_ = http.NewResponseController(w).Flush()
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &httpstream.Server{Handler: stream.FromHTTP(h)}
		go func() { _ = srv.Serve(ln) }()
		res, err := do(t, http.MethodHead, "http://"+ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.ContentLength != tc.want {
			t.Errorf("flushed HEAD %d stated Content-Length %d, want %d", tc.status, res.ContentLength, tc.want)
		}
		_ = srv.Close()
	}
}

func do(t *testing.T, method, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return http.DefaultClient.Do(req)
}
