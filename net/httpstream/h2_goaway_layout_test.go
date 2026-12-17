package httpstream

import (
	"context"
	"testing"

	"github.com/mlagarrigue/sluice"
)

// RFC 9113 §5.4.1: a connection error is told with a GOAWAY first. One the
// frame reader finds, a frame whose layout is wrong, is told while the
// handlers still run, as one found in a frame's meaning is.
func TestH2FrameLayoutErrorIsToldBeforeHandlersReturn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"a PING of one byte", []byte{0, 0, 1, framePing, 0, 0, 0, 0, 0, 'x'}},
		{"a frame declared over the maximum size", []byte{0xff, 0xff, 0xff, frameData, 0, 0, 0, 0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			addr, _ := serveTest(t, Config{}, func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
				close(entered)
				<-release
				return echoTarget(ctx, b)
			})
			t.Cleanup(func() { close(release) })
			c := dialH2(t, addr)
			c.request(1, "GET", "/slow")
			c.flush()
			<-entered

			c.buf = append(c.buf, tc.frame...)
			c.flush()
			c.pump(func() bool { return c.sawGoAway })
			if !c.sawGoAway {
				t.Fatal("no GOAWAY while the handler was still running")
			}
			if code := goAwayCode(c.goAway); code != errFrameSizeError {
				t.Errorf("GOAWAY code %#x, want FRAME_SIZE_ERROR", code)
			}
		})
	}
}
