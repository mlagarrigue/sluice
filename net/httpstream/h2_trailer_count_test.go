package httpstream

import (
	"testing"
)

// A trailer section is held to MaxHeaders by its own field count: its cookie
// fields are not joined into one (RFC 9113 §8.2.3 joins the crumbs of a
// header section, which is what fieldCount counts), so each counts. A section
// of 300 cookie fields used to count as one and pass a bound of five.
func TestH2TrailersCountEveryField(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cookies int
		others  int
		status  int
	}{
		{"MaxHeaders fields, two of them cookies", 2, 3, 200},
		{"one more, two of them cookies", 2, 4, 431},
		{"300 cookie fields", 300, 0, 431},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := serveTest(t, Config{MaxHeaders: 5, BodyDelivery: BodyWhole}, echoTarget)
			c := dialH2(t, addr)
			var trailers []byte
			for range tc.cookies {
				trailers = literal(trailers, "cookie", "a")
			}
			for i := range tc.others {
				trailers = literal(trailers, "x-t", string(rune('a'+i)))
			}
			c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders, StreamID: 1, Payload: headBlock("POST", "/t")})
			c.frame(h2Frame{Type: frameData, StreamID: 1, Payload: []byte("ab")})
			c.frame(h2Frame{Type: frameHeaders, Flags: flagEndHeaders | flagEndStream, StreamID: 1, Payload: trailers})
			c.flush()
			c.pump(func() bool { return c.heads[1] != nil || c.sawGoAway })
			if got := h2Status(c.heads[1]); got != tc.status {
				t.Errorf("a trailer section of %d cookie and %d other fields, MaxHeaders 5: status %d, want %d", tc.cookies, tc.others, got, tc.status)
			}
		})
	}
}
