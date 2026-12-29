package quic

import (
	"testing"
	"time"
)

// Two ways a limit can be spent with a writer parked at it and the keepalive
// of RFC 9000 §4.1 not running, which leaves the connection to the peer's
// idle timer while the writer waits.

// A writer that parks at a spent limit nobody waits at, when the limit's
// announcement was made for an earlier writer that has since left and the tick
// disarmed itself, makes the tick due at once: the announcement already made
// is no news to the peer, and the next tick one interval later could fall
// after the idle timeout.
func TestReparkingAtAnAnnouncedLimitMakesTheTickDue(t *testing.T) {
	for _, tc := range []struct {
		name string
		// set spends the limit under test and leaves the other one ample.
		set func(c *Conn, s *Stream)
		// first and second are the two writers' streams, among s1 and s2.
		sameStream bool
	}{
		{"connection", func(c *Conn, s *Stream) {
			c.connSend = sendQuota{}
			s.sendQ.max = 1 << 20
		}, false},
		{"stream", func(c *Conn, s *Stream) {
			c.connSend = sendQuota{max: 1 << 20}
			s.sendQ = sendQuota{}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s1, s2 := parkedConn(t)
			c.mu.Lock()
			tc.set(c, s1)
			s2.sendQ.max = 1 << 20
			c.mu.Unlock()

			done := parkWriter(t, c, s1)
			leaveOnDeadline(t, s1, done)
			if frames, rearmed := tickBlocked(t, c); len(frames) != 0 || rearmed {
				t.Fatalf("the tick with no writer left queued %d frame(s), re-armed %v", len(frames), rearmed)
			}

			second := s2
			if tc.sameStream {
				second = s1
				if err := s1.SetWriteDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			c.control = c.control[:0]
			// What Write does as it finds no credit, with the second writer not
			// yet counted, as parkOnCreditLocked counts it after.
			c.sendBlockedFramesLocked(second)
			now := time.Now()
			if len(c.control) == 0 && (c.blockedResend.IsZero() || c.blockedResend.After(now)) {
				t.Errorf("a writer parked at the spent limit, announced for a writer gone: control=%d bytes, next tick in %v (zero = disarmed)",
					len(c.control), time.Until(c.blockedResend))
			}
		})
	}
}

// Two writers parked at one limit, a grant of exactly what the first one
// consumes: it writes, the limit is spent again with the second still
// parked, and the grant took the once-per-limit flag back. The writer that is
// left is blocked in §4.1's sense, so the tick, which does not read that flag,
// announces the limit.
func TestTickAnnouncesALimitSpentAgainUnderAParkedWriter(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// spend sets the limit under test to zero credit, and the other one
		// well above what a write needs.
		spend func(c *Conn, s *Stream)
		// regrant is the peer's grant of one byte and the first writer's
		// spending of it, under mu.
		regrant func(c *Conn, s *Stream)
		limit   func(c *Conn, s *Stream) *sendQuota
	}{
		{
			"connection", frameDataBlocked,
			func(c *Conn, s *Stream) { c.connSend = sendQuota{}; s.sendQ.max = 1 << 20 },
			func(c *Conn, s *Stream) { c.connSend.grant(1); c.connSend.sent = 1 },
			func(c *Conn, _ *Stream) *sendQuota { return &c.connSend },
		},
		{
			"stream", frameStreamDataBlocked,
			func(c *Conn, s *Stream) { c.connSend = sendQuota{max: 1 << 20}; s.sendQ = sendQuota{} },
			func(c *Conn, s *Stream) { s.sendQ.grant(1); s.sendQ.sent = 1 },
			func(_ *Conn, s *Stream) *sendQuota { return &s.sendQ },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s, _ := parkedConn(t)
			c.mu.Lock()
			tc.spend(c, s)
			c.mu.Unlock()
			d1 := parkWriter(t, c, s)
			d2 := parkWriter(t, c, s)

			c.mu.Lock()
			tc.regrant(c, s)
			q := tc.limit(c, s)
			if q.avail() != 0 || q.blockedSent {
				t.Fatalf("setup: limit %+v, want spent with its flag taken back", *q)
			}
			c.mu.Unlock()

			frames, rearmed := tickBlocked(t, c)
			if len(frames) != 1 || frames[0].Type != tc.typ || !rearmed {
				t.Errorf("with a writer parked at the spent limit the tick queued %v and re-armed itself (%v), want one frame of type %#x and a re-arm",
					frames, rearmed, tc.typ)
			}
			leaveOnDeadline(t, s, d1)
			<-d2
		})
	}
}
