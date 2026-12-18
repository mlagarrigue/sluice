package stream_test

import (
	"fmt"
	"io"
	"net/http"
	"testing"
)

// What a handler writes under a status that carries no content is dropped
// and the status sent, whether the answer is still buffered when it returns
// or a Flush decided it.
func TestFromHTTPDropsTheContentOfAStatusWithoutAny(t *testing.T) {
	for _, code := range []int{http.StatusNoContent, http.StatusResetContent, http.StatusNotModified} {
		for _, flushed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d, flushed %v", code, flushed), func(t *testing.T) {
				base := serveFromHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(code)
					if flushed {
						_ = http.NewResponseController(w).Flush()
					}
					_, _ = io.WriteString(w, "xx")
				})
				res, err := http.Get(base + "/")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = res.Body.Close() }()
				body, err := io.ReadAll(res.Body)
				if res.StatusCode != code || len(body) != 0 || err != nil {
					t.Errorf("answered %d with %q, %v; want %d and no content", res.StatusCode, body, err, code)
				}
			})
		}
	}
}
