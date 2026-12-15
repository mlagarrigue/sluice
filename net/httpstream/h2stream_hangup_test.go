package httpstream

import (
	"context"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// A client that hangs up during a streamed HTTP/2 answer: the connection
// failing settles the stream's job while the producer's goroutine is between
// two yields. What the producer learns about the job it reads under the
// writer's lock, or the race detector says so. The hang-up lands at a
// different point of the producer's loop each round.
func TestH2StreamedAnswerEndsWithoutARaceWhenTheClientHangsUp(t *testing.T) {
	for i := range 40 {
		ended, started := make(chan struct{}), make(chan struct{})
		addr, _ := serveH2(t, Config{Logger: discardLogger()}, func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
			return sluice.Batch[Response]{Items: []Response{{Status: 200, Stream: func(yield func(sluice.Batch[[]byte]) bool) {
				close(started)
				defer close(ended)
				for yield(sluice.Batch[[]byte]{Items: [][]byte{[]byte("tick")}}) {
					time.Sleep(20 * time.Microsecond)
				}
			}}}}
		})
		c := dialH2(t, addr)
		c.request(1, "GET", "/")
		c.flush()
		time.Sleep(time.Duration(i%10) * 100 * time.Microsecond)
		_ = c.conn.Close()
		select {
		case <-started:
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the producer was never told the stream was gone")
			}
		case <-time.After(50 * time.Millisecond): // the request never reached a handler
		}
	}
}
