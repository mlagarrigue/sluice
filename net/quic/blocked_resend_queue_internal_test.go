package quic

import (
	"testing"
	"time"
)

// The tick queues one keepalive per limit (RFC 9000 §4.1): a *_BLOCKED frame
// whose packet was lost, and which still waits to go again when the tick
// comes, is that keepalive. The tick used to read the control queue alone and
// queued a second copy beside it.
func TestTheTickQueuesNoFrameThatAlreadyWaitsToGoAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// shut spends the credit of the limit the writer then parks at.
		shut func(c *Conn, s *Stream)
	}{
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream) {
			c.connSend.max, s.sendQ.max, s.sendQ.sent = 1000, 10, 10
		}},
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream) {
			s.sendQ.max, c.connSend.max, c.connSend.sent = 1000, 10, 10
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newResetReplayConn(t)
			s, err := c.OpenStreamsTo(0)
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			tc.shut(c, s)
			c.mu.Unlock()
			parkWriter(t, c, s)

			c.mu.Lock()
			defer c.mu.Unlock()
			// The packet that carried the writer's frame is lost with the
			// window shut: the frame waits, and nothing is in flight.
			sp := &c.spaces[spaceApplication]
			lost := sp.sent.oldestResendable()
			if n := len(framesOfType(t, lost, tc.typ)); n != 1 || len(c.control) != 0 {
				t.Fatalf("setup: %d frames in flight and %d bytes queued, want the one frame in flight", n, len(c.control))
			}
			sp.sent = sentTracker{}
			sp.retrans.pushLast(new(lineage), lost)
			c.reno().inFlight = c.reno().cwnd

			c.resendBlockedFramesLocked(time.Now())
			if n := len(framesOfType(t, c.control, tc.typ)); n != 0 || sp.retrans.len() != 1 {
				t.Errorf("the tick queued %d frames beside the %d waiting to go again, want none beside the one", n, sp.retrans.len())
			}
		})
	}
}
