package httpstream

import (
	"context"
	"fmt"
	"testing"

	"github.com/mlagarrigue/sluice"
)

// What an HTTP/2 handler reads of a request is capped at its length: a
// handler appending to the body, or to a cookie joined from crumbs, must
// reallocate rather than write into spare capacity.
func TestH2RequestBodyAndJoinedCookieAreCapped(t *testing.T) {
	addr, _ := serveTest(t, Config{}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		out := make([]Response, b.Len())
		for i := range b.Items {
			r := b.Items[i]
			cookie := r.Get("cookie")
			out[i] = Response{Status: 200, Body: fmt.Appendf(nil, "body %d/%d cookie %q %d/%d",
				len(r.Body), cap(r.Body), cookie, len(cookie), cap(cookie))}
		}
		return sluice.Batch[Response]{Items: out}
	})
	c := dialH2(t, addr)
	c.frame(h2Frame{
		Type:     frameHeaders,
		Flags:    flagEndHeaders,
		StreamID: 1,
		Payload:  headBlock("POST", "/x", [2]string{"cookie", "a=1"}, [2]string{"cookie", "b=2"}),
	})
	c.data(1, []byte("hello"), true)
	c.flush()
	want := `body 5/5 cookie "a=1; b=2" 8/8`
	if got := c.bodies(1)[1]; got != want {
		t.Errorf("the handler saw %q, want %q", got, want)
	}
}
