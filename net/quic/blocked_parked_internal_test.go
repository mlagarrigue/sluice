package quic

import (
	"errors"
	"os"
	"testing"
	"time"
)

// parkedConn is a confirmed server connection with two unidirectional
// streams (identifiers 3 and 7) whose writes the test parks at a limit.
func parkedConn(t *testing.T) (c *Conn, s1, s2 *Stream) {
	t.Helper()
	c, _ = newMigratableServer(t, "parked")
	c.mu.Lock()
	c.peerMaxStreamsUni = 2
	c.mu.Unlock()
	var err error
	if s1, err = c.OpenStreamsTo(3); err != nil {
		t.Fatal(err)
	}
	if s2, err = c.OpenStreamsTo(7); err != nil {
		t.Fatal(err)
	}
	return c, s1, s2
}

// parkWriter starts a one-byte write on s and returns once it is parked at a
// flow-control limit; its result arrives on the channel.
func parkWriter(t *testing.T, c *Conn, s *Stream) <-chan error {
	t.Helper()
	c.mu.Lock()
	before := c.connParked + s.sendParked
	c.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := s.Write([]byte("x"))
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		parked := c.connParked+s.sendParked > before
		c.mu.Unlock()
		if parked {
			return done
		}
		select {
		case err := <-done:
			t.Fatalf("the write returned (%v) instead of parking", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the write did not park at the limit")
		}
		time.Sleep(time.Millisecond)
	}
}

// leaveOnDeadline ends a parked writer by its write deadline.
func leaveOnDeadline(t *testing.T, s *Stream, done <-chan error) {
	t.Helper()
	if err := s.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the parked write returned %v, want a deadline error", err)
	}
}

// tickBlocked plays one tick of the blocked-frame timer the way it finds a
// connection whose peer acknowledged everything and whose congestion window
// is shut, so that what it queues stays in the control queue to be read. It
// returns the frames queued and whether the tick re-armed itself.
func tickBlocked(t *testing.T, c *Conn) (frames []Frame, rearmed bool) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.spaces {
		c.spaces[i].sent = sentTracker{}
	}
	c.control = c.control[:0]
	c.reno().inFlight = c.reno().cwnd
	c.resendBlockedFramesLocked(time.Now())
	frames, err := parseFrames(nil, c.control)
	if err != nil {
		t.Fatalf("control queue: %v", err)
	}
	return frames, !c.blockedResend.IsZero()
}

// RFC 9000 §4.1 asks the periodic DATA_BLOCKED or STREAM_DATA_BLOCKED of "a
// sender that is flow control limited": one with data to write. A limit at
// which no writer is parked any more — the last one left on its deadline —
// has nobody to keep the connection alive for, and each frame the tick sent
// would be acknowledged, which restarts the idle timer of an end with
// nothing left to say.
func TestTickFallsSilentOnceTheLastWriterLeavesTheLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// set puts the limit under test at zero and the other one well
		// above what a one-byte write needs.
		set func(c *Conn, s *Stream)
	}{
		{"connection", frameDataBlocked, func(c *Conn, s *Stream) {
			c.connSend = sendQuota{}
			s.sendQ.max = 1 << 20
		}},
		{"stream", frameStreamDataBlocked, func(c *Conn, s *Stream) {
			c.connSend = sendQuota{max: 1 << 20}
			s.sendQ = sendQuota{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s, _ := parkedConn(t)
			c.mu.Lock()
			tc.set(c, s)
			c.mu.Unlock()
			done := parkWriter(t, c, s)

			frames, rearmed := tickBlocked(t, c)
			if len(frames) != 1 || frames[0].Type != tc.typ || !rearmed {
				t.Fatalf("with a writer parked the tick queued %v and re-armed itself (%v), want one frame of type %#x and a re-arm",
					frames, rearmed, tc.typ)
			}

			leaveOnDeadline(t, s, done)
			if frames, rearmed = tickBlocked(t, c); len(frames) != 0 || rearmed {
				t.Errorf("with no writer parked, the tick queued %d frame(s) and re-armed itself (%v): the connection is kept alive for nobody",
					len(frames), rearmed)
			}
		})
	}
}

// Two writers parked at the connection's limit: one leaving leaves the
// other, and the tick goes on until the last has gone.
func TestTickGoesOnWhileOneOfTwoWritersStaysParked(t *testing.T) {
	c, s1, s2 := parkedConn(t)
	c.mu.Lock()
	c.connSend = sendQuota{}
	s1.sendQ.max, s2.sendQ.max = 1<<20, 1<<20
	c.mu.Unlock()
	done1 := parkWriter(t, c, s1)
	done2 := parkWriter(t, c, s2)

	leaveOnDeadline(t, s1, done1)
	if frames, rearmed := tickBlocked(t, c); len(frames) != 1 || frames[0].Type != frameDataBlocked || !rearmed {
		t.Fatalf("with one writer of two still parked the tick queued %v and re-armed itself (%v), want one DATA_BLOCKED and a re-arm",
			frames, rearmed)
	}

	leaveOnDeadline(t, s2, done2)
	if frames, rearmed := tickBlocked(t, c); len(frames) != 0 || rearmed {
		t.Errorf("with both writers gone the tick queued %d frame(s) and re-armed itself (%v)", len(frames), rearmed)
	}
}

// A writer parked at the connection's limit does not make the tick announce
// the limit of a stream it does not wait at, where another writer left.
func TestTickAnnouncesOnlyTheLimitsSomeoneWaitsAt(t *testing.T) {
	c, s1, s2 := parkedConn(t)
	c.mu.Lock()
	c.connSend = sendQuota{}
	s1.sendQ.max = 1 << 20
	s2.sendQ = sendQuota{} // both limits spent for the second stream
	c.mu.Unlock()

	leaveOnDeadline(t, s2, parkWriter(t, c, s2))
	done1 := parkWriter(t, c, s1)

	frames, _ := tickBlocked(t, c)
	if len(frames) != 1 || frames[0].Type != frameDataBlocked {
		t.Errorf("the tick queued %v, want the one DATA_BLOCKED of the limit a writer waits at", frames)
	}
	leaveOnDeadline(t, s1, done1)
}

// A MAX_DATA wakes one writer. When a tick passes between that grant and the
// spend of the writer it woke, and the writer then ends exactly at the
// credit, the limit is spent again with the other writer still counted at it:
// nothing sends again to arm the tick, and the writer behind would stay
// silent until the idle timeout. The tick therefore stays armed for as long as
// a writer is counted at a limit, credit or not.
func TestATickStaysArmedWhileAWriterIsCountedAtTheConnectionLimit(t *testing.T) {
	c, s1, s2 := parkedConn(t)
	c.mu.Lock()
	c.connSend = sendQuota{}
	s1.sendQ.max, s2.sendQ.max = 1<<20, 1<<20
	c.mu.Unlock()
	done1 := parkWriter(t, c, s1)
	done2 := parkWriter(t, c, s2)

	// The credit arrives and the tick finds it, before the writer it woke
	// has spent it.
	c.mu.Lock()
	c.connSend.grant(1)
	c.mu.Unlock()
	if frames, _ := tickBlocked(t, c); len(frames) != 0 {
		t.Fatalf("a tick that finds credit queued %v, want nothing", frames)
	}
	// That writer ends exactly at the credit.
	c.mu.Lock()
	c.connSend.sent = 1
	spent, parked, armed, announced := c.connSend.avail() == 0, c.connParked, !c.blockedResend.IsZero(), c.connSend.blockedSent
	c.mu.Unlock()
	if spent && parked > 0 && !armed && !announced {
		t.Errorf("limit spent, %d writer(s) parked at it, no tick armed and blockedSent=false: nothing will speak for them", parked)
	}
	leaveOnDeadline(t, s1, done1)
	leaveOnDeadline(t, s2, done2)
}

// "Blocked on a limit" is §4.1's word: the limit in force stopped this end
// and nothing has lifted it — credit spent, limit unchanged. A lost
// DATA_BLOCKED or STREAM_DATA_BLOCKED frame goes again while that holds
// (§13.3), whether or not a writer still
// waits at the limit; the periodic tick asks for one more thing, a writer
// parked there, and TestTickFallsSilentOnceTheLastWriterLeavesTheLimit holds
// that half. Here the writer left on its deadline, the credit is still spent
// at the same limit, and the packet that carried the frame is declared lost.
func TestALostBlockedFrameGoesAgainAtASpentLimitNoWriterWaitsAt(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// set spends the limit under test and leaves the other one ample.
		set func(c *Conn, s *Stream)
		// limit reads the limit under test.
		limit func(c *Conn, s *Stream) *sendQuota
	}{
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream) {
			c.connSend = sendQuota{}
			s.sendQ.max = 1 << 20
		}, func(c *Conn, _ *Stream) *sendQuota { return &c.connSend }},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream) {
			c.connSend = sendQuota{max: 1 << 20}
			s.sendQ = sendQuota{}
		}, func(_ *Conn, s *Stream) *sendQuota { return &s.sendQ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s, _ := parkedConn(t)
			c.mu.Lock()
			tc.set(c, s)
			c.mu.Unlock()
			done := parkWriter(t, c, s)
			leaveOnDeadline(t, s, done)

			c.mu.Lock()
			defer c.mu.Unlock()
			q := tc.limit(c, s)
			if q.avail() != 0 || c.connParked+s.sendParked != 0 || !q.blockedSent {
				t.Fatalf("setup: avail %d, %d writer(s) parked, announced %v; want a spent, announced limit with no writer",
					q.avail(), c.connParked+s.sendParked, q.blockedSent)
			}

			var frame []byte
			if tc.typ == frameDataBlocked {
				frame = appendFrame(nil, frameDataBlocked, q.max)
			} else {
				frame = appendStreamFrame(nil, frameStreamDataBlocked, s.id, q.max)
			}
			sp := &c.spaces[spaceApplication]
			sp.retrans.pushLast(nil, frame)
			from := len(sp.sent.packets)
			c.retransmitLocked()
			sent := 0
			for _, p := range sp.sent.packets[from:] {
				fs, err := parseFrames(nil, p.payload)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range fs {
					if f.Type == tc.typ && f.value == q.max {
						sent++
					}
				}
			}
			if sent != 1 {
				t.Errorf("the lost frame went again %d times at the spent limit %d, want once: the limit is blocked whether or not a writer waits",
					sent, q.max)
			}
		})
	}
}
