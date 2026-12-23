package quic

import (
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// AppLimitedMarks is how many writes on c found the sender
// application-limited: what the external tests over an emulated path read.
func AppLimitedMarks(c *Conn) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.appLimitedMarks
}

// NewDelayedPC is newDelayedPC for the external tests: pc with every
// datagram it writes held delay on the way, a round trip to measure.
func NewDelayedPC(pc net.PacketConn, delay time.Duration) net.PacketConn {
	return newDelayedPC(pc, delay)
}

// WaitReadParked returns once a goroutine is blocked inside Stream.Read, its
// select waiting for data: what a test means by "a Read already parked",
// observed rather than assumed from a sleep, which on a slow machine lets
// the test pass without exercising the case. Any parked Read counts, a
// parallel test's included, so a stray one can only let a test pass early,
// never fail it.
func WaitReadParked(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		n := runtime.Stack(buf, true)
		for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
			head, _, _ := strings.Cut(g, "\n")
			if strings.Contains(head, "[select") && strings.Contains(g, "quic.(*Stream).Read(") {
				return
			}
		}
	}
	t.Fatal("no goroutine parked in Stream.Read within 5s")
}
