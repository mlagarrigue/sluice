package quic

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// A DATA_BLOCKED or STREAM_DATA_BLOCKED frame's announcement flag says the
// peer was told of a limit. The frame can disappear before it reaches the
// peer: pruned as stale from the control queue or from a lost packet
// (pruneStaleLocked). When that happens at the limit still in force, because
// credit came back through a refund, the flag follows the frame, and the
// next exhaustion at that limit announces it again (RFC 9000 §4.1). A
// STREAMS_BLOCKED frame is stale as soon as its announcement no longer
// stands, by a raise of the limit or a refused 0-RTT, which both clear the
// flag (streams_blocked_internal_test.go).

// A writer out of credit announces the limit, and the packet carrying the
// frame is lost. A packet that did not go gives its credit back (Stream.write),
// so the frame is stale when its turn to go again comes and is dropped. The
// credit spent again at the same limit is announced again: nothing else
// would tell the peer, for without an idle timeout no tick runs.
func TestABlockedFrameDroppedFromALostPacketIsAnnouncedAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// spend leaves the limit under test spent (sent at max) or, with
		// refund, ten bytes short of it; the other limit stays ample.
		spend func(c *Conn, s *Stream, refund bool)
	}{
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream, refund bool) {
			c.connSend.max, c.connSend.sent = 1000, 1000-10*boolBit(refund, 1)
			s.sendQ.max = 1 << 20
		}},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream, refund bool) {
			c.connSend.max = 1 << 20
			s.sendQ.max, s.sendQ.sent = 1000, 1000-10*boolBit(refund, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newResetReplayConn(t)
			s, err := c.OpenStreamsTo(0)
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			c.idleTimeout = 0                 // no idle timeout on either end: no tick
			c.reno().inFlight = c.reno().cwnd // the window is shut: what is queued stays to be read
			tc.spend(c, s, false)
			c.sendBlockedFramesLocked(s)
			if got := queuedFrames(t, c, tc.typ); len(got) != 1 || got[0].value != 1000 {
				t.Fatalf("setup: %v queued, want one at limit 1000", got)
			}
			// The packet that carried it is lost and queued to go again.
			sp := &c.spaces[spaceApplication]
			sp.retrans.pushLast(nil, c.control)
			c.control = nil

			tc.spend(c, s, true)
			c.retransmitLocked()
			if sp.retrans.len() != 0 {
				t.Fatalf("setup: the stale frame is still queued to go again")
			}

			tc.spend(c, s, false)
			c.sendBlockedFramesLocked(s)
			if got := queuedFrames(t, c, tc.typ); len(got) != 1 || got[0].value != 1000 {
				t.Errorf("credit spent again at limit 1000 after the lost frame was dropped: %v queued, want one at 1000", got)
			}
		})
	}
}

// A lost packet's payload, a STREAM frame and the *_BLOCKED frame of a limit
// credit came back to, waits to go again while the congestion window is
// shut. The replay pass prunes the stale frame from it and stops at the
// window: the frame is gone from the queue for good, so the announcement it
// made is given back, and the credit spent again at that limit queues one
// frame, not a second beside one still waiting at the queue's head.
func TestABlockedFramePrunedFromAPayloadTheWindowHoldsIsAnnouncedOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// spend leaves the limit under test spent (sent at max) or, with
		// refund, ten bytes short of it; the other limit stays ample.
		spend func(c *Conn, s *Stream, refund bool)
	}{
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream, refund bool) {
			c.connSend.max, c.connSend.sent = 1000, 1000-10*boolBit(refund, 1)
			s.sendQ.max = 1 << 20
		}},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream, refund bool) {
			c.connSend.max = 1 << 20
			s.sendQ.max, s.sendQ.sent = 1000, 1000-10*boolBit(refund, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newResetReplayConn(t)
			s, err := c.OpenStreamsTo(0)
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			c.idleTimeout = 0                 // no idle timeout on either end: no tick
			c.reno().inFlight = c.reno().cwnd // the window is shut: the replay pass stops at it
			tc.spend(c, s, false)
			c.sendBlockedFramesLocked(s)
			// The packet that carried the frame, beside stream data, is lost
			// and queued to go again.
			sp := &c.spaces[spaceApplication]
			sp.retrans.pushLast(nil, append(streamFrame(nil, s.id, 0, "data", false), c.control...))
			c.control = nil

			tc.spend(c, s, true)
			c.retransmitLocked()
			if sp.retrans.len() != 1 {
				t.Fatalf("setup: %d payloads queued to go again, want the one the window held", sp.retrans.len())
			}

			tc.spend(c, s, false)
			c.sendBlockedFramesLocked(s)
			got := queuedFrames(t, c, tc.typ)
			for _, p := range sp.retrans.all() {
				got = append(got, framesOfType(t, p.payload, tc.typ)...)
			}
			if len(got) != 1 || got[0].value != 1000 {
				t.Errorf("credit spent again at limit 1000 after the replay pass stopped at the window: %v queued or to go again, want one at 1000", got)
			}
		})
	}
}

// A DATA_BLOCKED or STREAM_DATA_BLOCKED frame stale at the limit in force
// travels in a packet in flight when the probe timeout expires. The probe
// lifts that packet's payload and drops the frame from it: the packet stays
// in flight with nothing left to go again when it is lost, so the probe's
// copy was the frame's last, and the announcement it made is given back. The
// next exhaustion at that limit announces it again (RFC 9000 §4.1, §13.3). A
// probe that gives up, the payload left whole in the packet in flight, gives
// nothing back.
func TestABlockedFrameAProbeDropsIsAnnouncedAgain(t *testing.T) {
	for _, tc := range []struct {
		name  string
		typ   byte
		limit uint64
		// announce queues the frame at limit and leaves it stale, the limit
		// still in force, as credit comes back through a refund
		// (Stream.write). exhaust spends the limit for real and runs the
		// path that announces it. Both run without mu.
		announce func(c *Conn, s *Stream) error
		exhaust  func(c *Conn, s *Stream) error
	}{
		{"DATA_BLOCKED", frameDataBlocked, 1000, func(c *Conn, s *Stream) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend, s.sendQ.max = sendQuota{max: 1000, sent: 1000}, 1<<20
			c.sendBlockedFramesLocked(s)
			c.connSend.sent = 990 // a packet that did not go gives its credit back
			return nil
		}, func(c *Conn, s *Stream) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend.sent = 1000
			c.sendBlockedFramesLocked(s)
			return nil
		}},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, 1000, func(c *Conn, s *Stream) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend.max, s.sendQ = 1<<20, sendQuota{max: 1000, sent: 1000}
			c.sendBlockedFramesLocked(s)
			s.sendQ.sent = 990 // a packet that did not go gives its credit back
			return nil
		}, func(c *Conn, s *Stream) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			s.sendQ.sent = 1000
			c.sendBlockedFramesLocked(s)
			return nil
		}},
	} {
		for _, giveUp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/giveUp=%v", tc.name, giveUp), func(t *testing.T) {
				c, _ := newMigratableServer(t, "probedropsblocked")
				c.mu.Lock()
				c.idleTimeout = 0 // no tick
				c.amplActive = false
				c.peerMaxStreamsBidi = 2
				c.mu.Unlock()
				s, err := c.OpenStreamsTo(1) // the server's first bidirectional stream: 1 opened of 2
				if err != nil {
					t.Fatalf("OpenStreamsTo(1) = %v", err)
				}
				room := 1200
				if giveUp {
					// A frame the prune keeps, beside the stale one, which
					// a probe of one byte cannot carry.
					c.mu.Lock()
					c.control = appendFrame(c.control, frameMaxData, c.connRecv.max)
					c.mu.Unlock()
					room = 1
				}
				if err := tc.announce(c, s); err != nil {
					t.Fatal(err)
				}
				func() { // mu is released on every path, a failed check included
					c.mu.Lock()
					defer c.mu.Unlock()
					c.flushDatagramLocked()
					sp := &c.spaces[spaceApplication]
					if got := framesOfType(t, sp.sent.oldestResendable(), tc.typ); len(got) != 1 || len(c.control) != 0 {
						t.Fatalf("setup: %v in flight, %d bytes still queued, want one frame in flight", got, len(c.control))
					}
					p, ok := c.takeProbeLocked(spaceApplication, room)
					if ok == giveUp || len(framesOfType(t, p.payload, tc.typ)) != 0 {
						t.Fatalf("setup: the probe took %v (%v), want the stale frame dropped or the probe given up", p, ok)
					}
					var inFlight int
					for i := range sp.sent.packets {
						inFlight += len(framesOfType(t, sp.sent.packets[i].payload, tc.typ))
					}
					if want := boolBit(giveUp, 1); uint64(inFlight) != want || sp.retrans.len() != 0 {
						t.Fatalf("setup: %d frames in flight and %d payloads to go again, want %d and none", inFlight, sp.retrans.len(), want)
					}
					c.reno().inFlight = c.reno().cwnd // the window is shut: what is queued stays to be read
				}()

				if err := tc.exhaust(c, s); err != nil {
					t.Fatal(err)
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				got := queuedFrames(t, c, tc.typ)
				switch {
				case giveUp && len(got) != 0:
					t.Errorf("limit %d exhausted for real while its frame still travels whole: %v queued, want none", tc.limit, got)
				case !giveUp && (len(got) != 1 || got[0].value != tc.limit):
					t.Errorf("limit %d exhausted for real after the probe dropped the only copy: %v queued, want one at %d", tc.limit, got, tc.limit)
				}
			})
		}
	}
}

// A *_BLOCKED frame at a limit the peer has raised since is dropped from a
// lost packet, and gives back nothing: the flag it would clear belongs to
// the limit in force, announced since by a frame of its own. Losing the old
// frame and exhausting the new limit again queues nothing.
func TestALostBlockedFrameAtAnOlderLimitLeavesTheNewAnnouncement(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// announce leaves the limit under test spent at limit and runs the
		// path that announces it, as a writer out of credit or a refused
		// open does; grant raises it to limit, which the peer's streams
		// leave spent. Both run without mu.
		announce func(c *Conn, s *Stream, limit uint64) error
		grant    func(c *Conn, s *Stream, limit uint64) error
	}{
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream, limit uint64) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend.sent, s.sendQ.max = limit, 1<<20
			c.sendBlockedFramesLocked(s)
			return nil
		}, func(c *Conn, _ *Stream, limit uint64) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.raiseSendLimitLocked(&c.connSend, limit)
			return nil
		}},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream, limit uint64) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend.max, s.sendQ.sent = 1<<20, limit
			c.sendBlockedFramesLocked(s)
			return nil
		}, func(c *Conn, s *Stream, limit uint64) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.raiseSendLimitLocked(&s.sendQ, limit)
			return nil
		}},
		{"STREAMS_BLOCKED", frameStreamsBlocked, func(c *Conn, _ *Stream, limit uint64) error {
			// The server's bidirectional streams: count n is identifier 4n-3.
			if _, err := c.OpenStreamsTo(StreamID(4*limit + 1)); !errors.Is(err, ErrStreamLimit) {
				return fmt.Errorf("OpenStreamsTo(%d) past the limit = %w, want ErrStreamLimit", 4*limit+1, err)
			}
			return nil
		}, func(c *Conn, _ *Stream, limit uint64) error {
			c.mu.Lock()
			c.raisePeerMaxStreamsLocked(false, limit)
			c.mu.Unlock()
			if _, err := c.OpenStreamsTo(StreamID(4*limit - 3)); err != nil {
				return fmt.Errorf("OpenStreamsTo(%d) within the limit = %w", 4*limit-3, err)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "olderlimitlost")
			c.mu.Lock()
			c.idleTimeout = 0 // no tick
			c.peerMaxStreamsBidi = 1
			c.connSend = sendQuota{max: 1}
			c.reno().inFlight = c.reno().cwnd // the window is shut: the frames are lifted by hand
			c.mu.Unlock()
			s, err := c.OpenStreamsTo(1) // the server's first bidirectional stream: 1 opened of 1
			if err != nil {
				t.Fatalf("OpenStreamsTo(1) = %v", err)
			}
			c.mu.Lock()
			s.sendQ = sendQuota{max: 1}
			c.mu.Unlock()
			// sent lifts what the control queue holds, as the packet that
			// carries it would, and returns it.
			sent := func() []byte {
				c.mu.Lock()
				defer c.mu.Unlock()
				p := c.control
				c.control = nil
				if got := framesOfType(t, p, tc.typ); len(got) != 1 {
					t.Fatalf("setup: %v announced, want one frame", got)
				}
				return p
			}

			if err := tc.announce(c, s, 1); err != nil {
				t.Fatal(err)
			}
			old := sent()
			if err := tc.grant(c, s, 2); err != nil {
				t.Fatal(err)
			}
			if err := tc.announce(c, s, 2); err != nil {
				t.Fatal(err)
			}
			sent()

			c.mu.Lock()
			c.queueLostLocked(&c.spaces[spaceApplication], ackOutcome{lost: []queuedPayload{{payload: old}}, lostCount: 1})
			if n := c.spaces[spaceApplication].retrans.len(); n != 0 {
				c.mu.Unlock()
				t.Fatalf("setup: the frame at the older limit is queued to go again (%d payloads)", n)
			}
			c.mu.Unlock()
			if err := tc.announce(c, s, 2); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if got := queuedFrames(t, c, tc.typ); len(got) != 0 {
				t.Errorf("an exhaustion at limit 2, announced already, after the frame at limit 1 was lost: %v queued, want none", got)
			}
		})
	}
}

// A *_BLOCKED frame the congestion window holds in the control queue waits
// there while the peer raises the limit it names. Left queued, it would
// leave after the grant with the old limit, which no longer blocks: these
// frames "always include the limit that is causing blocking at the time
// that they are transmitted" (RFC 9000 §13.3). It does not leave with the
// packet that carries the queue once the window opens.
func TestABlockedFrameQueuedAtARaisedLimitDoesNotLeave(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// block leaves the limit under test spent and its frame queued, as a
		// writer out of credit or a refused open does; it runs without mu.
		block func(c *Conn, s *Stream) error
		grant []byte
	}{
		{"MAX_DATA", frameDataBlocked, func(c *Conn, s *Stream) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend, s.sendQ = sendQuota{}, sendQuota{max: 1 << 20}
			c.sendBlockedFramesLocked(s)
			return nil
		}, appendFrame(nil, frameMaxData, 1<<20)},
		{"MAX_STREAM_DATA", frameStreamDataBlocked, func(c *Conn, s *Stream) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.connSend, s.sendQ = sendQuota{max: 1 << 20}, sendQuota{}
			c.sendBlockedFramesLocked(s)
			return nil
		}, appendFrame(nil, frameMaxStreamData, 1, 1<<20)},
		{"MAX_STREAMS", frameStreamsBlocked, func(c *Conn, _ *Stream) error {
			if _, err := c.OpenStreamsTo(5); !errors.Is(err, ErrStreamLimit) {
				return fmt.Errorf("OpenStreamsTo(5) = %w, want ErrStreamLimit", err)
			}
			return nil
		}, appendFrame(nil, frameMaxStreams, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "grantdropsblocked")
			c.mu.Lock()
			c.peerMaxStreamsBidi = 1
			c.mu.Unlock()
			s, err := c.OpenStreamsTo(1) // the server's one bidirectional stream: the limit is spent
			if err != nil {
				t.Fatalf("OpenStreamsTo(1) = %v", err)
			}
			c.mu.Lock()
			c.reno().inFlight = c.reno().cwnd // the window is shut: what is queued stays to be read
			c.mu.Unlock()
			if err := tc.block(c, s); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			if got := queuedFrames(t, c, tc.typ); len(got) != 1 {
				c.mu.Unlock()
				t.Fatalf("setup: %v queued, want one frame at the spent limit", got)
			}
			c.mu.Unlock()

			if err := c.frames(spaceApplication, tc.grant, time.Now()); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if got := leavingFrames(t, c, tc.typ); len(got) != 0 {
				t.Errorf("after the %s that raised the limit, %v left at the old one", tc.name, got)
			}
		})
	}
}

// The tick queues a *_BLOCKED frame at the limit in force for a writer still
// counted there, while no writer has announced that limit since the grant
// that set it: the writer the grant woke spent the credit and left, the one
// behind it never ran. The frame the tick queued is an announcement like
// any other. A shut congestion window holds it in the control queue, and
// after the next grant it does not leave (RFC 9000 §13.3); a writer that
// runs out of credit at the same limit does not queue a second one.
func TestABlockedFrameTheTickQueuedCountsAsTheAnnouncement(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// count leaves the limit under test spent at 1000, unannounced, with
		// one writer counted at it; the other limit stays ample. It returns
		// what takes the count back.
		count func(c *Conn, s *Stream) (uncount func())
		grant []byte
	}{
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream) func() {
			c.connSend, s.sendQ = sendQuota{max: 1000, sent: 1000}, sendQuota{max: 1 << 20}
			c.connParked++
			return func() { c.connParked-- }
		}, appendFrame(nil, frameMaxData, 2000)},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream) func() {
			c.connSend, s.sendQ = sendQuota{max: 1 << 20}, sendQuota{max: 1000, sent: 1000}
			s.sendParked++
			return func() { s.sendParked-- }
		}, appendFrame(nil, frameMaxStreamData, 3, 2000)},
	} {
		// tick counts one writer at the limit and plays the tick, which
		// queues one frame at 1000 behind the shut window.
		tick := func(t *testing.T) (*Conn, *Stream) {
			t.Helper()
			c, s, _ := parkedConn(t)
			c.mu.Lock()
			defer c.mu.Unlock()
			uncount := tc.count(c, s)
			t.Cleanup(func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				uncount()
			})
			for i := range c.spaces {
				c.spaces[i].sent = sentTracker{}
			}
			c.reno().inFlight = c.reno().cwnd // the window is shut: what is queued stays to be read
			c.resendBlockedFramesLocked(time.Now())
			if got := queuedFrames(t, c, tc.typ); len(got) != 1 || got[0].value != 1000 {
				t.Fatalf("setup: the tick queued %v, want one frame at limit 1000", got)
			}
			return c, s
		}
		t.Run(tc.name+"/grant", func(t *testing.T) {
			c, _ := tick(t)
			if err := c.frames(spaceApplication, tc.grant, time.Now()); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if got := leavingFrames(t, c, tc.typ); len(got) != 0 {
				t.Errorf("after the grant that raised the limit to 2000, %v left at 1000", got)
			}
		})
		t.Run(tc.name+"/writer", func(t *testing.T) {
			c, s := tick(t)
			c.mu.Lock()
			defer c.mu.Unlock()
			c.sendBlockedFramesLocked(s)
			if got := queuedFrames(t, c, tc.typ); len(got) != 1 {
				t.Errorf("a writer out of credit at the limit the tick announced queued another: %v queued, want one", got)
			}
		})
	}
}

// A writer spends the last credit of a limit and waits for the congestion
// window; another, out of credit, announces the limit, and the window holds
// the *_BLOCKED frame in the control queue. The first leaves on its write
// deadline and its packet, which did not go, gives the credit back
// (Stream.write). refundedLimit returns that state, the first writer gone:
// the limit under test at 10 with its credit back and announced, the other
// limit ample. The limit read is the connection's for DATA_BLOCKED and the
// stream's for STREAM_DATA_BLOCKED.
func refundedLimit(t *testing.T, typ byte) (c *Conn, q *sendQuota) {
	t.Helper()
	c, s1, s2 := parkedConn(t)
	c.mu.Lock()
	c.idleTimeout = 0 // no tick
	c.reno().inFlight = c.reno().cwnd
	q, announcer := &s1.sendQ, s1
	if typ == frameDataBlocked {
		q, announcer = &c.connSend, s2
		s1.sendQ.max, s2.sendQ.max = 1<<20, 1<<20
		c.connSend.max = 10
	} else {
		c.connSend.max = 1 << 20
		s1.sendQ.max = 10
	}
	c.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		_, err := s1.Write(make([]byte, 10))
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		charged := q.sent == 10
		c.mu.Unlock()
		if charged {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the writer did not take the last credit")
		}
	}
	c.mu.Lock()
	c.sendBlockedFramesLocked(announcer)
	c.mu.Unlock()
	leaveOnDeadline(t, s1, done)

	c.mu.Lock()
	defer c.mu.Unlock()
	if q.sent != 0 || q.max != 10 {
		t.Fatalf("setup: credit spent %d of %d after the packet did not go, want 0 of 10", q.sent, q.max)
	}
	if got := queuedFrames(t, c, typ); len(got) != 1 {
		t.Fatalf("setup: %d %#x frames queued, want one", len(got), typ)
	}
	return c, q
}

// The credit a packet that did not go gives back leaves the announced limit
// with credit to spare: its *_BLOCKED frame, still held by the window, no
// longer says what blocks this end, and does not leave when the window
// opens (RFC 9000 §13.3). The announcement is given back with it, so the
// next exhaustion says so again.
func TestABlockedFrameDoesNotLeaveOnceARefundGaveTheCreditBack(t *testing.T) {
	for _, typ := range []byte{frameDataBlocked, frameStreamDataBlocked} {
		t.Run(fmt.Sprintf("%#x", typ), func(t *testing.T) {
			c, q := refundedLimit(t, typ)
			c.mu.Lock()
			defer c.mu.Unlock()
			if got := leavingFrames(t, c, typ); len(got) != 0 {
				t.Errorf("credit came back to limit 10, and %v left with the next packet", got)
			}
			if q.blockedSent {
				t.Error("the frame was dropped and the announcement stayed made: the next exhaustion says nothing")
			}
		})
	}
}

// Another writer takes the refunded credit before the window opens: the
// limit is spent again at the limit the frame names, which blocks this end,
// and the frame leaves.
func TestABlockedFrameLeavesWhenTheRefundedCreditIsSpentAgain(t *testing.T) {
	for _, typ := range []byte{frameDataBlocked, frameStreamDataBlocked} {
		t.Run(fmt.Sprintf("%#x", typ), func(t *testing.T) {
			c, q := refundedLimit(t, typ)
			c.mu.Lock()
			defer c.mu.Unlock()
			q.sent = q.max
			if got := leavingFrames(t, c, typ); len(got) != 1 || got[0].value != 10 {
				t.Errorf("credit spent again at limit 10 before the window opened: %v left, want one at 10", got)
			}
			if !q.blockedSent {
				t.Error("the frame left and the announcement was given back: the limit would be announced twice")
			}
		})
	}
}

// What marks the control queue for a prune is what the queue holds, not
// whether the limit's announcement stands: a *_BLOCKED frame can wait there
// at the limit in force while the flag is clear, because a second copy of
// the frame was pruned from elsewhere and gave the announcement back. A
// refund or a grant marks a queue that holds anything, and marks an empty
// one not at all, for it has nothing to prune.
func TestAnyRefundOrGrantMarksAQueueThatHoldsAFrameAndNoOther(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(c *Conn, q *sendQuota)
	}{
		{"refund", func(c *Conn, q *sendQuota) { c.refundSendLocked(q, 10) }},
		{"grant", func(c *Conn, q *sendQuota) { c.raiseSendLimitLocked(q, q.max+10) }},
	} {
		for _, queued := range []bool{false, true} {
			for _, announced := range []bool{false, true} {
				name := fmt.Sprintf("%s/queued=%v/announced=%v", tc.name, queued, announced)
				t.Run(name, func(t *testing.T) {
					c, _ := newMigratableServer(t, "marksbyqueue")
					c.mu.Lock()
					defer c.mu.Unlock()
					c.control, c.controlStale = nil, false
					if queued {
						c.control = appendFrame(nil, frameMaxData, c.connRecv.max)
					}
					c.connSend = sendQuota{max: 1000, sent: 1000, blockedSent: announced}
					tc.do(c, &c.connSend)
					if c.controlStale != queued {
						t.Errorf("controlStale = %v after a %s with a queue held=%v, announced=%v, want %v",
							c.controlStale, tc.name, queued, announced, queued)
					}
				})
			}
		}
	}
}

// twoBlockedCopies is a connection whose DATA_BLOCKED frame at limit 1000
// waits in the control queue (the tick's) and, with twin, also in the
// retransmission queue (a lost packet's). It is left after a refund that
// marked the queue, a probe that took the lost copy away and gave the
// announcement back, the credit spent again at the same limit, and the first
// cut the window let go, which pruned and kept the copy the credit still
// blocked. The window is open; the connection comes back unlocked, so that a
// failed setup check ends the test with its message and no lock held.
func twoBlockedCopies(t *testing.T, twin bool) *Conn {
	t.Helper()
	c, _ := newMigratableServer(t, "twocopies")
	func() { // the deferred unlock runs when a setup check fails the test
		c.mu.Lock()
		defer c.mu.Unlock()
		c.idleTimeout = 0
		c.amplActive = false
		sp := &c.spaces[spaceApplication]
		c.connSend = sendQuota{max: 1000, sent: 1000, blockedSent: true}
		db := appendFrame(nil, frameDataBlocked, 1000)
		// A frame the prune keeps ahead of the copy, larger than the room of
		// the first cut, so that cut takes nothing after the prune.
		c.control = appendFrame(nil, frameMaxData, c.connRecv.max)
		c.control = append(c.control, db...)
		if twin {
			sp.retrans.pushLast(nil, append([]byte(nil), db...))
		}
		c.reno().inFlight = c.reno().cwnd // window shut

		c.refundSendLocked(&c.connSend, 10)
		if !c.controlStale {
			t.Fatal("setup: the refund did not mark the queue")
		}
		if twin {
			p, ok := c.takeProbeLocked(spaceApplication, 1200)
			if !ok || len(framesOfType(t, p.payload, frameDataBlocked)) != 0 {
				t.Fatalf("setup: the probe took %x (%v), want the stale copy dropped", p.payload, ok)
			}
			if c.connSend.blockedSent {
				t.Fatal("setup: the probe's prune did not give the announcement back")
			}
		}
		c.connSend.sent = 1000 // credit spent again before the window opens
		c.reno().inFlight = 0
		if out := c.takeQueuedLocked(1, 0); len(out) != 0 {
			t.Fatalf("setup: the first cut took %x, want nothing", out)
		}
		if c.controlStale || len(queuedFrames(t, c, frameDataBlocked)) != 1 {
			t.Fatalf("setup: after the prune controlStale=%v, %d DATA_BLOCKED queued", c.controlStale, len(queuedFrames(t, c, frameDataBlocked)))
		}
	}()
	return c
}

// Two copies of a DATA_BLOCKED frame at the limit in force wait in two
// queues. The prune of one gives the announcement back, and the other stays
// in the control queue with the flag clear. A refund after that still marks
// the queue, and the frame, which no longer says what blocks this end, does
// not leave (RFC 9000 §13.3). The sub-test without the second copy is the
// same sequence with the flag still set.
func TestABlockedFrameDoesNotLeaveOnARefundAfterItsTwinWasPruned(t *testing.T) {
	for _, twin := range []bool{false, true} {
		name := "single"
		if twin {
			name = "twin"
		}
		t.Run(name, func(t *testing.T) {
			c := twoBlockedCopies(t, twin)
			c.mu.Lock()
			defer c.mu.Unlock()
			c.refundSendLocked(&c.connSend, 10) // second packet that did not go
			got := framesOfType(t, c.takeQueuedLocked(1<<16, 0), frameDataBlocked)
			if len(got) != 0 {
				t.Errorf("DATA_BLOCKED %v left with %d bytes of credit available (blockedSent=%v, controlStale=%v)",
					got, c.connSend.avail(), c.connSend.blockedSent, c.controlStale)
			}
		})
	}
}

// The same two copies, then the peer raises the limit instead of the credit
// coming back: the copy in the control queue names the old limit, and does
// not leave when the window opens, whether or not the flag still stood.
func TestABlockedFrameDoesNotLeaveOnAGrantAfterItsTwinWasPruned(t *testing.T) {
	for _, twin := range []bool{false, true} {
		name := "single"
		if twin {
			name = "twin"
		}
		t.Run(name, func(t *testing.T) {
			c := twoBlockedCopies(t, twin)
			c.mu.Lock()
			defer c.mu.Unlock()
			c.reno().inFlight = c.reno().cwnd // window shut again
			if !c.raiseSendLimitLocked(&c.connSend, 2000) {
				t.Fatal("setup: the grant did not raise the limit")
			}
			got := leavingFrames(t, c, frameDataBlocked)
			if len(got) != 0 {
				t.Errorf("DATA_BLOCKED %v left at limit 1000 after the peer raised it to 2000 (blockedSent=%v, controlStale=%v)",
					got, c.connSend.blockedSent, c.controlStale)
			}
		})
	}
}

// A packet in flight carries the *_BLOCKED frame of a limit; credit comes
// back through a refund while it travels, and the peer acknowledges the
// packets sent after it, which declares it lost (RFC 9002 §6.1.1). The
// payload is pruned as the detection queues it: the stale frame does not go
// again, and its announcement is given back, so the limit spent again is
// announced.
func TestABlockedFrameStaleInAPacketDeclaredLostDoesNotGoAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		// set leaves the limit under test at limit 1000, spent or, with
		// refund, ten bytes short of it; limit reads it.
		set   func(c *Conn, s *Stream, refund bool)
		limit func(c *Conn, s *Stream) *sendQuota
		// frame is the *_BLOCKED frame of that limit.
		frame func(s *Stream) []byte
	}{
		{"DATA_BLOCKED", frameDataBlocked, func(c *Conn, s *Stream, refund bool) {
			c.connSend.max, c.connSend.sent = 1000, 1000-10*boolBit(refund, 1)
			s.sendQ.max = 1 << 20
		}, func(c *Conn, _ *Stream) *sendQuota { return &c.connSend }, func(*Stream) []byte { return appendFrame(nil, frameDataBlocked, 1000) }},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked, func(c *Conn, s *Stream, refund bool) {
			c.connSend.max = 1 << 20
			s.sendQ.max, s.sendQ.sent = 1000, 1000-10*boolBit(refund, 1)
		}, func(_ *Conn, s *Stream) *sendQuota { return &s.sendQ }, func(s *Stream) []byte { return appendStreamFrame(nil, frameStreamDataBlocked, s.id, 1000) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "lostblocked")
			c.mu.Lock()
			c.idleTimeout = 0 // no tick
			c.amplActive = false
			c.peerMaxStreamsUni = 2
			c.mu.Unlock()
			s, err := c.OpenStreamsTo(3)
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			sp := &c.spaces[spaceApplication]
			sp.sent.skipArmed, sp.sent.nextSkip = true, 1<<60 // the ACK below holds only numbers that were sent
			tc.set(c, s, false)
			tc.limit(c, s).blockedSent = true
			first := sp.nextPN
			if err := c.sendPacketLocked(spaceApplication, tc.frame(s), sendOpts{}); err != nil {
				c.mu.Unlock()
				t.Fatal(err)
			}
			for range packetThreshold {
				if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
					c.mu.Unlock()
					t.Fatal(err)
				}
			}
			tc.set(c, s, true) // credit came back while the packet travels
			c.mu.Unlock()

			ack := appendAckFrame(nil, []pnRange{{first + 1, first + packetThreshold}}, 0, [3]uint64{})
			if err := c.frames(spaceApplication, ack, time.Now()); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.lostPackets != 1 {
				t.Fatalf("setup: %d packets declared lost, want the one", c.lostPackets)
			}
			for _, p := range sp.retrans.all() {
				if got := framesOfType(t, p.payload, tc.typ); len(got) != 0 {
					t.Errorf("the lost packet's stale frame is queued to go again: %v", got)
				}
			}
			if tc.limit(c, s).blockedSent {
				t.Error("the frame was dropped from the lost packet and the announcement stayed made")
			}
			c.reno().inFlight = c.reno().cwnd
			tc.set(c, s, false)
			c.sendBlockedFramesLocked(s)
			if got := queuedFrames(t, c, tc.typ); len(got) != 1 || got[0].value != 1000 {
				t.Errorf("limit 1000 spent again after the lost frame was dropped: %v queued, want one at 1000", got)
			}
		})
	}
}
