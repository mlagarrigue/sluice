package httpstream

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice"
)

// A request that ended with END_STREAM leaves the reader's table before its
// answer is written. When the writer gives that answer up, with RST_STREAM,
// the stream is closed (RFC 9113 §5.1), and a faulty frame on it afterwards
// draws nothing: an endpoint sends one RST_STREAM per stream (§5.4.2).
func TestH2NoSecondResetOnAnEndedRequestTheWriterExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := serveH2OnPipe(t, Config{WriteTimeout: 200 * time.Millisecond}, stalledThousandBytes)
		// SETTINGS_INITIAL_WINDOW_SIZE = 0: the response's DATA has no credit.
		c.frame(h2Frame{Type: frameSettings, Payload: []byte{0, 4, 0, 0, 0, 0}})
		c.request(1, "GET", "/")
		c.flush()
		c.pump(func() bool { return c.resetCount[1] >= 1 || c.sawGoAway })
		if c.resetCount[1] != 1 || c.resets[1] != errCancel {
			t.Fatalf("precondition: the stalled answer was not reset with CANCEL (%d resets, code %#x)", c.resetCount[1], c.resets[1])
		}
		// An increment of zero is a stream error (§6.9). The PING behind it is
		// answered once the reader has judged it.
		acks := c.pings
		c.frame(h2Frame{Type: frameWindowUpdate, StreamID: 1, Payload: []byte{0, 0, 0, 0}})
		c.frame(h2Frame{Type: framePing, Payload: make([]byte, 8)})
		c.flush()
		c.pump(func() bool { return c.pings > acks || c.sawGoAway })
		if c.pings == acks {
			t.Fatal("the connection ended before it answered the PING")
		}
		if n := c.resetCount[1]; n != 1 {
			t.Errorf("stream 1 received %d RST_STREAM frames, want the expiry's alone", n)
		}
	})
}

// stalledThousandBytes answers every request with a thousand bytes, which a
// peer that grants no credit leaves stalled until WriteTimeout.
func stalledThousandBytes(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
	out := make([]Response, b.Len())
	for i := range out {
		out[i] = Response{Status: 200, Body: make([]byte, 1000)}
	}
	return sluice.Batch[Response]{Items: out}
}

// serveH2OnPipe serves HTTP/2 over net.Pipe and returns its client, for a
// test that runs under synctest: the timeouts are the protocol's alone, not a
// shared runner's. The connection ends with the test.
func serveH2OnPipe(t *testing.T, cfg Config, handler Handler) *h2client {
	t.Helper()
	client, server := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = ServeH2Conn(ctx, server, cfg, handler)
	}()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		_ = server.Close()
		<-served
	})
	return h2clientOn(t, client)
}
