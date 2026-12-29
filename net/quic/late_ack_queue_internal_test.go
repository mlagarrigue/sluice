package quic

import (
	"bytes"
	"slices"
	"testing"
	"time"
)

// RFC 9000 §13.3: "A sender SHOULD avoid retransmitting information from
// packets once they are acknowledged. This includes packets that are
// acknowledged after being declared lost, which can happen in the presence
// of network reordering."
//
// Each test below declares packet 0 lost by the packet threshold (§6.1.1),
// changes what the retransmission queue holds for it in one of the ways the
// sender does — a prune as it is queued, a prune at the head of a pass the
// window stops, a cut to a smaller datagram, the rest of a probe's cut, a
// send refused after a cut — then acknowledges packet 0 after all. Whatever
// form the payload took, the late acknowledgement empties the queue and the
// next pass resends nothing. The control case of each runs the same steps
// with the payload left as it was queued. These used to fail: the late
// acknowledgement recognised the payload by the slice declareLost had
// handed the queue, and any of those changes put another slice there.

// lateAckScene is a connection with one stream the peer gave credit to, a
// round trip of a second already measured — the ACKs' own few-microsecond
// samples then leave the time threshold (§6.1.2) far above the gaps between
// the sends — the skipped packet number out of reach, and a congestion
// window that opens when open says so.
type lateAckScene struct {
	t    *testing.T
	c    *Conn
	s    *Stream
	sp   *space
	peer ackTracker
	open func() bool
}

// gatedWindow is a congestion controller whose window has room only when
// allow says so; the rest is the wrapped controller's. Called under mu.
type gatedWindow struct {
	congestionController
	allow func() bool
}

func (g *gatedWindow) canSend(int) bool { return g.allow() }

func newLateAckScene(t *testing.T) *lateAckScene {
	t.Helper()
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	l := &lateAckScene{t: t, c: c, s: s, sp: &c.spaces[spaceApplication], open: func() bool { return true }}
	l.locked(func() {
		l.sp.sent.skipArmed, l.sp.sent.nextSkip = true, 1<<60
		s.sendQ.max, c.connSend.max = 1<<20, 1<<20
		c.rtt.sample(time.Second, 0)
		c.cc = &gatedWindow{congestionController: c.cc, allow: func() bool { return l.open() }}
	})
	return l
}

// locked runs f under mu, released however f leaves.
func (l *lateAckScene) locked(f func()) {
	l.c.mu.Lock()
	defer l.c.mu.Unlock()
	f()
}

// write sends packets 0 to 3, the first carrying first bytes of stream
// data, the three others one byte each.
func (l *lateAckScene) write(first int) {
	l.t.Helper()
	if _, err := l.s.Write(make([]byte, first)); err != nil {
		l.t.Fatal(err)
	}
	for i := range 3 {
		if _, err := l.s.Write([]byte{byte('a' + i)}); err != nil {
			l.t.Fatal(err)
		}
	}
	if n := l.tracked(); n != 4 {
		l.t.Fatalf("setup: %d packets tracked after four writes, want 4", n)
	}
}

// ack has the peer acknowledge pns, on top of what it acknowledged before.
func (l *lateAckScene) ack(pns ...uint64) {
	l.t.Helper()
	now := time.Now()
	for _, pn := range pns {
		l.peer.record(pn, now)
	}
	if err := l.c.handleAck(spaceApplication, ackFrameFor(l.t, &l.peer), now); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lateAckScene) queued() (n int) {
	l.locked(func() { n = l.sp.retrans.len() })
	return n
}

func (l *lateAckScene) tracked() (n int) {
	l.locked(func() { n = len(l.sp.sent.packets) })
	return n
}

// retransmit runs a retransmission pass and returns how many packets it
// sent.
func (l *lateAckScene) retransmit() (sent int) {
	l.locked(func() {
		before := len(l.sp.sent.packets)
		l.c.retransmitLocked()
		sent = len(l.sp.sent.packets) - before
	})
	return sent
}

// loseZero declares packet 0 lost by acknowledging packet 3 alone, and
// checks its payload is the one queued.
func (l *lateAckScene) loseZero() {
	l.t.Helper()
	l.ack(3)
	if n := l.queued(); n != 1 {
		l.t.Fatalf("setup: %d payloads queued after packet 3 was acknowledged alone, want packet 0's", n)
	}
}

// lateAckZero acknowledges packet 0 after all, with the window open, and
// checks nothing is left to resend.
func (l *lateAckScene) lateAckZero() {
	l.t.Helper()
	l.ack(0)
	l.open = func() bool { return true }
	if queued, resent := l.queued(), l.retransmit(); queued != 0 || resent != 0 {
		l.t.Errorf("after the late acknowledgement of packet 0: %d payloads queued, %d packets resent, want none of either (§13.3)", queued, resent)
	}
}

// Given packet 0 carrying a MAX_DATA a later grant superseded before the
// loss, its payload pruned of that frame as it is queued; when packet 0 is
// acknowledged after all; then nothing of it is queued or resent.
func TestALateAcknowledgementTakesAPayloadPrunedWhenQueued(t *testing.T) {
	for _, pruned := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "pruned"}[pruned], func(t *testing.T) {
			l := newLateAckScene(t)
			l.locked(func() {
				l.c.connRecv.max = 100
				l.c.grants = appendFrame(nil, frameMaxData, 100) // rides packet 0
			})
			l.write(1)
			if pruned {
				l.locked(func() { l.c.connRecv.max = 200 })
			}
			l.loseZero()
			l.lateAckZero()
		})
	}
}

// Given packet 0's payload queued whole, then made stale in part by a grant,
// and pruned at the head of a retransmission pass the window stops; when
// packet 0 is acknowledged after all; then nothing of it is queued or
// resent.
func TestALateAcknowledgementTakesAPayloadPrunedAtTheHead(t *testing.T) {
	for _, pruned := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "pruned"}[pruned], func(t *testing.T) {
			l := newLateAckScene(t)
			l.locked(func() {
				l.c.connRecv.max = 100
				l.c.grants = appendFrame(nil, frameMaxData, 100)
			})
			l.write(1)
			l.open = func() bool { return false }
			l.loseZero()
			if pruned {
				l.locked(func() { l.c.connRecv.max = 200 })
			}
			if sent, queued := l.retransmit(), l.queued(); sent != 0 || queued != 1 {
				t.Fatalf("setup: the pass the window stops sent %d packets and left %d payloads, want 0 and 1", sent, queued)
			}
			l.lateAckZero()
		})
	}
}

// Given packet 0 filled for a datagram size the path no longer carries, its
// payload cut by a retransmission pass that sends the first part and leaves
// the rest at the head; when packet 0 is acknowledged after all; then the
// rest is not queued or resent.
func TestALateAcknowledgementTakesTheRestOfACut(t *testing.T) {
	for _, cut := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "cut"}[cut], func(t *testing.T) {
			l := newLateAckScene(t)
			var chunk int
			l.locked(func() {
				l.c.setMaxDatagramLocked(1452)
				chunk = l.c.maxStreamChunk()
			})
			l.write(chunk)
			if cut {
				l.locked(func() { l.c.setMaxDatagramLocked(1200) }) // what resetPMTULocked does
			}
			limit := 0
			l.open = func() bool { return len(l.sp.sent.packets) < limit }
			l.loseZero()
			want := 0
			if cut {
				want = 1 // the first part leaves, the rest stays
			}
			limit = l.tracked() + want
			if sent, queued := l.retransmit(), l.queued(); sent != want || queued != 1 {
				t.Fatalf("setup: the pass sent %d packets and left %d payloads, want %d and 1", sent, queued, want)
			}
			l.lateAckZero()
		})
	}
}

// Given packet 0's payload cut by a probe with less room than it, the rest
// put back at the head; when packet 0 is acknowledged after all; then the
// rest is not queued or resent.
func TestALateAcknowledgementTakesTheRestOfAProbeCut(t *testing.T) {
	for _, cut := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "cut"}[cut], func(t *testing.T) {
			l := newLateAckScene(t)
			l.write(600)
			l.loseZero()
			room, want := 1000, 0
			if cut {
				room, want = 200, 1
			}
			var ok bool
			l.locked(func() { _, ok = l.c.takeProbeLocked(spaceApplication, room) })
			if queued := l.queued(); !ok || queued != want {
				t.Fatalf("setup: the probe took a payload %v and left %d queued, want true and %d", ok, queued, want)
			}
			l.lateAckZero()
		})
	}
}

// Given packet 0's payload cut by a retransmission pass, the first part
// withheld by the anti-amplification limit and put back ahead of the rest
// — two payloads queued for one lost packet; when packet 0 is acknowledged
// after all; then neither is queued or resent.
func TestALateAcknowledgementTakesAPayloadAWithheldSendGaveBack(t *testing.T) {
	for _, cut := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "cut"}[cut], func(t *testing.T) {
			l := newLateAckScene(t)
			var chunk int
			l.locked(func() {
				l.c.setMaxDatagramLocked(1452)
				chunk = l.c.maxStreamChunk()
			})
			l.write(chunk)
			if cut {
				l.locked(func() { l.c.setMaxDatagramLocked(1200) })
			}
			l.loseZero()
			want := 1
			if cut {
				want = 2
			}
			l.locked(func() { l.c.amplActive, l.c.amplRecv, l.c.amplSent = true, 0, 0 })
			if sent, queued := l.retransmit(), l.queued(); sent != 0 || queued != want {
				t.Fatalf("setup: the withheld pass sent %d packets and left %d payloads, want 0 and %d", sent, queued, want)
			}
			l.locked(func() { l.c.amplActive = false })
			l.lateAckZero()
		})
	}
}

// Given packet 0's payload taken by a probe — whole, or cut and then its
// rest taken too — and both packets refused by the sent record at its
// bound, what they carried put back at the head; when packet 0 is
// acknowledged after all; then nothing of it is queued or resent.
func TestALateAcknowledgementTakesAPayloadARefusedProbeGaveBack(t *testing.T) {
	for _, cut := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "cut"}[cut], func(t *testing.T) {
			l := newLateAckScene(t)
			var chunk int
			l.locked(func() {
				l.c.setMaxDatagramLocked(1452)
				chunk = l.c.maxStreamChunk()
			})
			l.write(chunk)
			if cut {
				l.locked(func() { l.c.setMaxDatagramLocked(1200) })
			}
			l.ack(1, 2, 3) // packet 0 lost, nothing else in flight to lift
			if n := l.queued(); n != 1 {
				t.Fatalf("setup: %d payloads queued after packets 1 to 3 were acknowledged, want packet 0's", n)
			}
			want := 1
			if cut {
				want = 2
			}
			l.locked(func() {
				// The record at its bound: one packet in it, with nothing a
				// probe could lift.
				l.sp.sent.record(sentPacket{pn: l.sp.nextPN, ackEliciting: true})
				l.sp.nextPN++
				l.sp.sent.limit = 1
				l.c.sendProbeLocked(spaceApplication)
				l.sp.sent.limit, l.c.recordFull = 0, false
			})
			if queued := l.queued(); queued != want {
				t.Fatalf("setup: the refused probe left %d payloads queued, want %d", queued, want)
			}
			l.lateAckZero()
		})
	}
}

// The tests below follow a payload past its first loss: resent, then lost
// again, or still in flight when the late acknowledgement comes, or cut in
// two parts that travel apart. A late acknowledgement takes off the queue
// what the acknowledged packet carried, in whatever packet it went again,
// and nothing it did not carry.

// loseZeroAlone declares packet 0 lost by acknowledging packets 1 to 3, and
// checks its payload is the only one queued.
func (l *lateAckScene) loseZeroAlone() {
	l.t.Helper()
	l.ack(1, 2, 3)
	if n := l.queued(); n != 1 {
		l.t.Fatalf("setup: %d payloads queued after packets 1 to 3 were acknowledged, want packet 0's", n)
	}
}

// outrun sends three one-byte packets and has the peer acknowledge them:
// what was sent before them and is not acknowledged is declared lost by the
// packet threshold. It returns how many packets that declared lost.
func (l *lateAckScene) outrun() (lost uint64) {
	l.t.Helper()
	var before, next uint64
	l.locked(func() { before, next = l.c.lostPackets, l.sp.nextPN })
	for i := range 3 {
		if _, err := l.s.Write([]byte{byte('x' + i)}); err != nil {
			l.t.Fatal(err)
		}
	}
	l.ack(next, next+1, next+2)
	l.locked(func() { lost = l.c.lostPackets - before })
	return lost
}

// resendAndLose resends the one payload queued, then declares that packet
// lost, its payload queued again.
func (l *lateAckScene) resendAndLose() {
	l.t.Helper()
	if sent := l.retransmit(); sent != 1 {
		l.t.Fatalf("setup: the pass resent %d packets, want the payload queued", sent)
	}
	if lost, queued := l.outrun(), l.queued(); lost != 1 || queued != 1 {
		l.t.Fatalf("setup: %d packets lost and %d payloads queued after the resend was outrun, want 1 and 1", lost, queued)
	}
}

// Given packet 0 declared lost, its payload resent whole and that packet
// declared lost in turn — once (packet 4), or twice (packets 4 and 8) — the
// payload queued again each time; when packet 0 is acknowledged after all;
// then nothing of it is queued or resent: every packet of the chain carried
// packet 0's frames, which the peer now has.
func TestALateAcknowledgementTakesAPayloadLostAgain(t *testing.T) {
	for _, again := range []int{0, 1, 2} {
		t.Run(map[int]string{0: "control", 1: "once", 2: "twice"}[again], func(t *testing.T) {
			l := newLateAckScene(t)
			l.write(1)
			l.loseZeroAlone()
			for range again {
				l.resendAndLose()
			}
			l.lateAckZero()
		})
	}
}

// Given packet 0 declared lost and its payload resent whole as packet 4;
// when packet 0 is acknowledged after all while packet 4 is in flight, and
// packet 4 is declared lost afterwards; then packet 4's payload is not
// queued: what it carried arrived with packet 0.
func TestALateAcknowledgementKeepsALaterLossOfTheResendOffTheQueue(t *testing.T) {
	l := newLateAckScene(t)
	l.write(1)
	l.loseZeroAlone()
	if sent := l.retransmit(); sent != 1 {
		t.Fatalf("setup: the pass resent %d packets, want packet 0's payload", sent)
	}
	l.ack(0)
	if lost := l.outrun(); lost != 1 {
		t.Fatalf("setup: %d packets declared lost after the resend was outrun, want the resend", lost)
	}
	if queued, resent := l.queued(), l.retransmit(); queued != 0 || resent != 0 {
		t.Errorf("after the resend of packet 0, acknowledged late, was lost: %d payloads queued, %d packets resent, want none of either (§13.3)", queued, resent)
	}
}

// Given packet 0 filled for a datagram size the path no longer carries, its
// payload cut by a retransmission pass into a first part, sent as packet 4,
// and the rest, sent as packet 5, both declared lost and queued again: when
// packet 4 is acknowledged after all, the first part leaves the queue and
// the rest stays — packet 4 never carried it, and dropping it would lose
// data; when packet 0 is, both leave.
func TestALateAcknowledgementOfACutTakesOnlyWhatThePacketCarried(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(map[bool]string{false: "the original", true: "the first part"}[first], func(t *testing.T) {
			l := newLateAckScene(t)
			var chunk int
			l.locked(func() {
				l.c.setMaxDatagramLocked(1452)
				chunk = l.c.maxStreamChunk()
			})
			l.write(chunk)
			l.locked(func() { l.c.setMaxDatagramLocked(1200) }) // what resetPMTULocked does
			l.loseZeroAlone()
			limit := l.tracked() + 2
			l.open = func() bool { return len(l.sp.sent.packets) < limit }
			if sent, queued := l.retransmit(), l.queued(); sent != 2 || queued != 0 {
				t.Fatalf("setup: the pass sent %d packets and left %d payloads, want both parts sent", sent, queued)
			}
			var rest []byte
			var pns [2]uint64
			l.locked(func() {
				sent := l.sp.sent.packets[len(l.sp.sent.packets)-2:]
				pns = [2]uint64{sent[0].pn, sent[1].pn}
				rest = slices.Clone(sent[1].payload)
			})
			if pns != [2]uint64{4, 5} {
				t.Fatalf("setup: the parts went as packets %v, want 4 and 5", pns)
			}
			l.open = func() bool { return true }
			if lost, queued := l.outrun(), l.queued(); lost != 2 || queued != 2 {
				t.Fatalf("setup: %d packets lost and %d payloads queued after the parts were outrun, want 2 and 2", lost, queued)
			}
			if first {
				l.ack(4)
				var left []queuedPayload
				l.locked(func() { left = slices.Clone(l.sp.retrans.all()) })
				if len(left) != 1 || !bytes.Equal(left[0].payload, rest) {
					t.Fatalf("after the late acknowledgement of packet 4: %d payloads queued, want the rest alone, which packet 4 did not carry", len(left))
				}
			}
			l.lateAckZero()
		})
	}
}

// Given packet 0's payload cut to a smaller datagram by a probe of several
// spaces (sendProbesLocked), both parts taken, both packets refused by the
// sent record at its bound and the parts put back at the head; when packet 0
// is acknowledged after all; then neither is queued or resent.
func TestALateAcknowledgementTakesWhatARefusedProbeOfSeveralSpacesGaveBack(t *testing.T) {
	l := newLateAckScene(t)
	var chunk int
	l.locked(func() {
		l.c.setMaxDatagramLocked(1452)
		chunk = l.c.maxStreamChunk()
	})
	l.write(chunk)
	l.locked(func() { l.c.setMaxDatagramLocked(1200) })
	l.loseZeroAlone()
	var tracked int
	l.locked(func() {
		// The record at its bound: one packet in it, with nothing a probe
		// could lift.
		l.sp.sent.record(sentPacket{pn: l.sp.nextPN, ackEliciting: true})
		l.sp.nextPN++
		l.sp.sent.limit = 1
		tracked = len(l.sp.sent.packets)
		// The Handshake space has no keys: the application space probes
		// alone, through the path of several spaces.
		l.c.sendProbesLocked([]int{spaceHandshake, spaceApplication})
		l.sp.sent.limit, l.c.recordFull = 0, false
	})
	if queued, now := l.queued(), l.tracked(); queued != 2 || now != tracked {
		t.Fatalf("setup: the refused probe left %d payloads queued and %d packets tracked, want 2 and %d", queued, now, tracked)
	}
	l.lateAckZero()
}

// The tests below hold the table of resends (sentTracker.resends) to its
// bound: an entry lives as long as its packet stays recorded, no longer.

// resendScene is a tracker alone and the peer that acknowledges its
// packets.
type resendScene struct {
	t    *testing.T
	s    sentTracker
	peer ackTracker
	rtt  rttEstimator
	next uint64
}

// send records the next packet, a resend of lineage l when l is not nil,
// and returns its number.
func (r *resendScene) send(l *lineage) uint64 {
	pn := r.next
	r.next++
	r.s.record(sentPacket{pn: pn, ackEliciting: true, payload: []byte{frameMaxData, 1}})
	if l != nil {
		r.s.recordResend(pn, l)
	}
	return pn
}

// ack has the peer acknowledge pn, on top of what it acknowledged before.
func (r *resendScene) ack(pn uint64) {
	r.t.Helper()
	now := time.Now()
	r.peer.record(pn, now)
	f := ackFrameFor(r.t, &r.peer)
	if _, err := r.s.processAck(now, f.largest, f.Data, &r.rtt, nil, nil); err != nil {
		r.t.Fatal(err)
	}
}

// Given a thousand resends, each acknowledged before the next leaves, and
// an ordinary packet between each two; then the table never holds more
// than the one resend in flight and the one before it, which left the
// record: a dead entry is swept before the table grows, and an ordinary
// packet adds none.
func TestTheResendTableDropsAnEntryOnceItsPacketLeaves(t *testing.T) {
	r := &resendScene{t: t}
	for range 1000 {
		r.ack(r.send(new(lineage)))
		r.ack(r.send(nil))
		if n := cap(r.s.resends); n > 2 {
			t.Fatalf("after %d packets, each acknowledged: the table has room for %d entries, want 2 at most", r.next, n)
		}
	}
}

// Given a hundred resends in flight, then all but the last acknowledged;
// then every lineage is found while its packet is recorded, and the next
// resend leaves the table with the two live entries alone.
func TestTheResendTableKeepsEveryEntryWhosePacketIsRecorded(t *testing.T) {
	r := &resendScene{t: t}
	lineages := make(map[uint64]*lineage)
	for range 100 {
		l := new(lineage)
		lineages[r.send(l)] = l
	}
	for pn, l := range lineages {
		if got := r.s.resendLineage(pn); got != l {
			t.Fatalf("packet %d recorded: the table answers %p, want its lineage %p", pn, got, l)
		}
	}
	for pn := range uint64(99) {
		r.ack(pn)
	}
	for len(r.s.resends) < cap(r.s.resends) {
		r.s.resends = append(r.s.resends, resendEntry{pn: r.next, lineage: new(lineage)}) // dead: never recorded
		r.next++
	}
	l := new(lineage)
	last := r.send(l)
	if len(r.s.resends) != 2 || r.s.resendLineage(99) != lineages[99] || r.s.resendLineage(last) != l {
		t.Errorf("after the sweep: %d entries, want packets 99 and %d with their lineages", len(r.s.resends), last)
	}
}

// Given resends in flight, when the record is emptied — a Retry, a refused
// 0-RTT and a discarded space all go through takeAll — then the table is
// empty too.
func TestTheResendTableEmptiesWithTheRecord(t *testing.T) {
	r := &resendScene{t: t}
	pn := r.send(new(lineage))
	r.send(new(lineage))
	r.s.takeAll()
	if n := len(r.s.resends); n != 0 || r.s.resendLineage(pn) != nil {
		t.Errorf("after takeAll: %d entries left, want none", n)
	}
}

// Given packet 0 declared lost and resent with a MAX_DATA that rode along, the
// resend then declared lost in turn: when packet 0 is acknowledged after all,
// the MAX_DATA stays queued. The resend carries control frames packet 0 never
// carried, so packet 0's acknowledgement does not cover them, and a lost
// control frame must be sent again (RFC 9000 §13.3).
func TestALateAcknowledgementKeepsControlFramesARideAlongAdded(t *testing.T) {
	l := newLateAckScene(t)
	l.write(1)
	l.loseZeroAlone()
	l.locked(func() {
		l.c.connRecv.max = 100
		l.c.grants = appendFrame(nil, frameMaxData, 100) // rides the resend
	})
	if sent := l.retransmit(); sent != 1 {
		t.Fatalf("setup: the pass resent %d packets, want 1", sent)
	}
	var rode bool
	l.locked(func() {
		p := l.sp.sent.packets[len(l.sp.sent.packets)-1]
		rode = len(l.c.grants) == 0 && p.payload[0] == frameMaxData
	})
	if !rode {
		t.Fatal("setup: the MAX_DATA did not ride the resend")
	}
	if lost, queued := l.outrun(), l.queued(); lost != 1 || queued != 1 {
		t.Fatalf("setup: %d lost, %d queued after the resend was outrun, want 1 and 1", lost, queued)
	}
	l.ack(0)
	var left []queuedPayload
	l.locked(func() { left = append(left, l.sp.retrans.all()...) })
	if len(left) != 1 || left[0].payload[0] != frameMaxData {
		t.Fatalf("after the late acknowledgement of packet 0: %d payloads queued, want the resend's, which carries a MAX_DATA packet 0 never carried", len(left))
	}
}
