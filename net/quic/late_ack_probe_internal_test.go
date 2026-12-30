package quic

import (
	"testing"
	"time"
)

// RFC 9000 §13.3's "avoid retransmitting information from packets once they
// are acknowledged" holds whichever packet carried the information first, and
// whether its acknowledgement came late or in time. A probe (RFC 9002 §6.2.4)
// puts one payload in several packets at once: the packet it lifts it from,
// which stays in flight, and the copies it sends. These used to fail: the
// lifted payload had no lineage, only a late acknowledgement marked one, and
// a probe lifted a payload without asking whether it was still owed.

// probe runs one expiry of the probe timeout's sends and returns the numbers
// of the packets it sent.
func (l *lateAckScene) probe() (pns []uint64) {
	l.t.Helper()
	l.locked(func() {
		before := len(l.sp.sent.packets)
		l.c.sendProbeLocked(spaceApplication)
		for _, p := range l.sp.sent.packets[before:] {
			pns = append(pns, p.pn)
		}
	})
	if len(pns) != 2 {
		l.t.Fatalf("setup: the probe sent %d packets, want 2", len(pns))
	}
	return pns
}

// nothingOwed checks that nothing waits to go again, and that a pass with the
// window open sends nothing.
func (l *lateAckScene) nothingOwed(when string) {
	l.t.Helper()
	if queued, resent := l.queued(), l.retransmit(); queued != 0 || resent != 0 {
		l.t.Errorf("%s: %d payloads queued, %d packets resent, want none of either (§13.3)", when, queued, resent)
	}
}

// writeOne sends packet 0 alone, carrying n bytes of stream data.
func (l *lateAckScene) writeOne(n int) {
	l.t.Helper()
	if _, err := l.s.Write(make([]byte, n)); err != nil {
		l.t.Fatal(err)
	}
	if n := l.tracked(); n != 1 {
		l.t.Fatalf("setup: %d packets tracked after one write, want 1", n)
	}
}

// Given packet 0 in flight, its payload lifted by a probe; when one of the
// three packets that carried it is acknowledged and the others are then
// declared lost; then nothing is resent.
func TestAnAcknowledgedCopyOfAProbedPayloadHoldsTheOthersBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		pick func(copies []uint64) uint64
	}{
		{"the original", func([]uint64) uint64 { return 0 }},
		{"the first copy", func(c []uint64) uint64 { return c[0] }},
		{"the second copy", func(c []uint64) uint64 { return c[1] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLateAckScene(t)
			l.writeOne(1)
			l.ack(tc.pick(l.probe()))
			l.outrun()
			l.nothingOwed("after the other copies were outrun")
		})
	}
}

// Given packet 0's payload lifted by a probe and every packet that carried it
// declared lost; then it is owed, and queued; when one of them is acknowledged
// after all, packet 0 included, which holds no payload any more; then nothing
// is.
func TestALateAcknowledgementOfAnyCopyOfAProbedPayloadTakesItOffTheQueue(t *testing.T) {
	for _, tc := range []struct {
		name string
		pick func(copies []uint64) uint64
	}{
		{"the original", func([]uint64) uint64 { return 0 }},
		{"a copy", func(c []uint64) uint64 { return c[0] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLateAckScene(t)
			l.writeOne(1)
			copies := l.probe()
			l.outrun()
			if l.queued() == 0 {
				t.Fatal("setup: every copy lost and nothing queued, want the payload")
			}
			l.ack(tc.pick(copies))
			l.nothingOwed("after the late acknowledgement")
		})
	}
}

// Given packet 0's payload lifted by a probe that carries only part of it,
// the rest queued; when packet 0 is acknowledged, in time; then the rest is
// not sent.
func TestTheRestOfAProbeCutLeavesTheQueueWithTheOriginalsAcknowledgement(t *testing.T) {
	l := newLateAckScene(t)
	l.writeOne(1000)
	l.locked(func() {
		if p, ok := l.c.takeProbeLocked(spaceApplication, 100); !ok || len(p.payload) == 0 {
			t.Fatalf("setup: the probe took %d bytes (%v), want part of the payload", len(p.payload), ok)
		}
	})
	if n := l.queued(); n != 1 {
		t.Fatalf("setup: %d payloads queued after the cut, want the rest", n)
	}
	l.ack(0)
	l.nothingOwed("after the original was acknowledged")
}

// Given packet 0 lost and resent, then acknowledged after all with the resend
// still in flight; when the probe timeout fires; then the probe is a PING:
// RFC 9002 §6.2.4, "When there is no data to send, the sender SHOULD send a
// PING", the resend's data having reached the peer.
func TestAProbeLiftsNoPayloadAlreadyDelivered(t *testing.T) {
	l := newLateAckScene(t)
	l.write(1)
	l.loseZeroAlone()
	if sent := l.retransmit(); sent != 1 {
		t.Fatalf("setup: the pass resent %d packets, want 1", sent)
	}
	l.ack(0)
	l.locked(func() {
		before := len(l.sp.sent.packets)
		l.c.sendProbeLocked(spaceApplication)
		sent := l.sp.sent.packets[before:]
		if len(sent) != 1 || len(sent[0].payload) != 1 || sent[0].payload[0] != framePing {
			t.Errorf("the probe sent %d packets %+v, want one PING", len(sent), sent)
		}
	})
}

// Given packet 0 lost and resent with a MAX_DATA waiting, the resend then lost
// in turn; when packet 0 is acknowledged after all; then its stream data is not
// sent again, and the MAX_DATA, which packet 0 never carried, still is if it
// was lost: the two never share a packet.
func TestALateAcknowledgementHoldsBackAResendControlFramesWaitedBeside(t *testing.T) {
	l := newLateAckScene(t)
	l.write(1)
	l.loseZeroAlone()
	l.locked(func() {
		l.c.connRecv.max = 100
		l.c.grants = appendFrame(nil, frameMaxData, 100)
	})
	l.retransmit()
	l.locked(func() { l.c.flushControlLocked() })
	l.outrun()
	l.ack(0)
	var data, grants int
	l.locked(func() {
		for _, q := range l.sp.retrans.all() {
			if carriesStream(q.payload, l.s.id) {
				data++
			}
			grants += len(framesOfType(t, q.payload, frameMaxData))
		}
	})
	if data != 0 || grants != 1 {
		t.Errorf("after the late acknowledgement of packet 0: %d payloads with its data and %d MAX_DATA queued, want none and one", data, grants)
	}
}

// Given a payload to go again and a control frame waiting, which does not ride
// it; when a timer runs the retransmission pass, the pace deadline or the loss
// timer; then the control frame leaves too: no packet received follows, whose
// processing would flush it.
func TestATimersRetransmissionPassSendsTheWaitingControlFrames(t *testing.T) {
	for _, tc := range []struct {
		name string
		arm  func(l *lateAckScene) (at time.Time)
	}{
		{"pace deadline", func(l *lateAckScene) time.Time {
			l.loseZeroAlone()
			at := time.Now()
			l.locked(func() { l.c.paceDeadline = at })
			return at
		}},
		{"loss timer", func(l *lateAckScene) (at time.Time) {
			l.ack(1) // 0 is one packet behind: only its age can declare it lost
			l.locked(func() { at = l.sp.sent.lossTime })
			if at.IsZero() {
				l.t.Fatal("setup: the loss timer is not armed")
			}
			return at
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLateAckScene(t)
			l.write(1)
			at := tc.arm(l)
			var before uint64
			l.locked(func() {
				before = l.c.bytesRetransmitted
				l.c.control = appendFrame(l.c.control, frameRetireConnectionID, 0)
				l.c.controlRetires = append(l.c.controlRetires, 0)
			})
			l.c.actOnDeadlines(at.Add(time.Millisecond))
			l.locked(func() {
				if tc.name == "loss timer" && l.c.bytesRetransmitted == before {
					t.Error("setup: the loss timer declared nothing lost")
				}
				if l.sp.retrans.len() != 0 || len(l.c.control) != 0 {
					t.Errorf("%d payloads and %d control bytes still waiting, want none", l.sp.retrans.len(), len(l.c.control))
				}
			})
		})
	}
}
