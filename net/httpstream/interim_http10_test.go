package httpstream

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice"
)

// RFC 9110 §15.2: a server sends no 1xx to an HTTP/1.0 client. Interim
// refuses, and the final answer is the first the client reads.
func TestInterimIsNotSentToAnHTTP10Client(t *testing.T) {
	for _, tc := range []struct {
		version string
		first   string
		refused bool
	}{
		{"HTTP/1.1", "HTTP/1.1 103", false},
		{"HTTP/1.0", "HTTP/1.1 200", true},
	} {
		errs := make(chan error, 1)
		addr, _ := serveTest(t, Config{}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			errs <- b.Items[0].Interim(103, []Header{{Name: []byte("Link"), Value: []byte(earlyLink)}})
			return sluice.Batch[Response]{Items: []Response{{Status: 200, Body: []byte("ok")}}}
		})
		c := dial(t, addr)
		fmt.Fprintf(c, "GET /x %s\r\nHost: h\r\nConnection: close\r\n\r\n", tc.version)
		if status := readStatusLine(t, bufio.NewReader(c)); !strings.HasPrefix(status, tc.first) {
			t.Errorf("%s: the first status line is %q, want %q", tc.version, status, tc.first)
		}
		if err := <-errs; errors.Is(err, ErrNoInterim) != tc.refused {
			t.Errorf("%s: Interim = %v, want ErrNoInterim: %v", tc.version, err, tc.refused)
		}
	}
}
