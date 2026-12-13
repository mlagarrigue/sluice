package quic

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

// probeBudget is a server whose client's address is not validated, its
// Initial and Handshake flights in flight for a minute and left bytes of the
// §8.1 budget unspent. received adds a packet from the client in each space,
// so that an ACK rides every probe.
type probeBudget struct {
	c       *Conn
	pc      *recordingPC
	now     time.Time
	flights [3]int      // CRYPTO bytes in flight, per space
	starts  [3][]uint64 // where each packet's bytes start
}

func newProbeBudget(t *testing.T, left int64, initial, handshake []int, received bool) *probeBudget {
	t.Helper()
	pc := &recordingPC{addr: fakeFuzzAddr("budget:self")}
	c := assembleConn(pc, fakeFuzzAddr("budget:peer"), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	b := &probeBudget{c: c, pc: pc, now: time.Now()}
	sent := b.now.Add(-time.Minute)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.amplActive, c.amplRecv, c.amplSent = true, 1364, 3*1364-left
	c.spaces[spaceHandshake].sealer = c.spaces[spaceInitial].sealer // stand-in handshake keys
	for space, flight := range map[int][]int{spaceInitial: initial, spaceHandshake: handshake} {
		sp := &c.spaces[space]
		for _, n := range flight {
			start := uint64(b.flights[space]) //nolint:gosec // G115: a test's small positive count
			b.starts[space] = append(b.starts[space], start)
			sp.lastElicit = sent
			sp.sent.record(sentPacket{
				pn: sp.nextPN, sentAt: sent, size: n, ackEliciting: true,
				payload: cryptoPayload(start, n, 'x'),
			})
			sp.nextPN++
			b.flights[space] += n
		}
		if received {
			sp.ack.record(0, sent)
		}
	}
	return b
}

// written is what left since the connection was made, and its total size.
func (b *probeBudget) written() (writes []recordedWrite, total int) {
	writes = b.pc.recorded()
	for _, w := range writes {
		total += len(w.data)
	}
	return writes, total
}

// checkTracked fails when a byte of a flight is neither in flight nor
// queued: no packet would ever carry it again.
func (b *probeBudget) checkTracked(t *testing.T) {
	t.Helper()
	b.c.mu.Lock()
	defer b.c.mu.Unlock()
	for space, n := range b.flights {
		held := make([]bool, n)
		sp := &b.c.spaces[space]
		payloads := append([][]byte(nil), sp.retrans...)
		for _, p := range sp.sent.packets {
			payloads = append(payloads, p.payload)
		}
		for _, p := range payloads {
			for len(p) > 0 {
				f, rest, err := parseFrame(p)
				if err != nil {
					t.Fatalf("space %d tracks a payload that does not parse: %v", space, err)
				}
				if f.Type == frameCrypto {
					for i := range f.Data {
						held[int(f.offset)+i] = true //nolint:gosec // G115: under n
					}
				}
				p = rest
			}
		}
		for i, ok := range held {
			if !ok {
				t.Fatalf("space %d: CRYPTO byte %d is tracked nowhere", space, i)
			}
		}
	}
}

// checkQueued fails when a queue holds anything but the rest of one payload
// a probe cut: a payload queued whole is one the amplification limit
// withheld, taken for a probe that could not leave.
func (b *probeBudget) checkQueued(t *testing.T, left int64) {
	t.Helper()
	for space := range b.flights {
		sp := &b.c.spaces[space]
		if len(sp.retrans) > 1 {
			t.Fatalf("budget %d: space %d queues %d payloads, want the rest of a cut one at most", left, space, len(sp.retrans))
		}
		for _, p := range sp.retrans {
			f, _, err := parseFrame(p)
			if err != nil {
				t.Fatalf("budget %d: space %d queues a payload that does not parse: %v", left, space, err)
			}
			cut := f.offset
			for _, start := range b.starts[space] {
				if f.offset >= start {
					cut = f.offset - start
				}
			}
			if cut < minProbe/2 {
				t.Fatalf("budget %d: space %d queues the bytes from %d, %d past a packet's start: withheld, or cut too short to be worth a packet", left, space, f.offset, cut)
			}
		}
	}
}

// RFC 9000 §8.1 lets an unvalidated client's server send three times what it
// received, and §14.1 asks 1200 bytes only of a datagram that carries an
// ack-eliciting Initial. With 492 bytes left — 1364 received, 3600 sent, as
// against a quinn client whose Finished was corrupted — no Initial may
// leave, but a Handshake packet cut to the budget may, and a client that
// waits in silence answers it. Every probe was withheld whole instead, and
// the server kept silent until its handshake deadline.
func TestAProbeIsCutToTheAmplificationBudget(t *testing.T) {
	for _, tc := range []struct {
		name    string
		initial []int
	}{
		{"initial and handshake in flight", []int{1000}},
		{"handshake alone in flight", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newProbeBudget(t, 492, tc.initial, []int{1100}, true)
			b.c.actOnDeadlines(b.now)

			writes, total := b.written()
			if len(writes) == 0 {
				t.Fatal("no probe left with 492 bytes of the budget unspent")
			}
			if total > 492 {
				t.Errorf("%d bytes left, over the 492 the budget holds", total)
			}
			if total < 400 {
				t.Errorf("%d bytes left, want the Handshake payload to fill the 492", total)
			}
			for i, w := range writes {
				for _, ty := range packetTypes(t, w.data) {
					if ty != packetHandshake {
						t.Errorf("datagram %d of %d bytes carries packet type %d, want Handshake alone", i, len(w.data), ty)
					}
				}
			}
			b.checkTracked(t)
		})
	}
}

// With one full datagram and 492 bytes left, the Initial takes the datagram
// §14.1 asks for and the Handshake flight the rest of the budget.
func TestAProbeOfTwoSpacesSpendsTheRestOfTheBudget(t *testing.T) {
	b := newProbeBudget(t, 1200+492, []int{1100}, []int{1100}, true)
	b.c.actOnDeadlines(b.now)

	writes, total := b.written()
	if len(writes) != 2 {
		t.Fatalf("%d datagrams left, want the Initial's and a Handshake one", len(writes))
	}
	if types := packetTypes(t, writes[0].data); types[0] != packetInitial || len(writes[0].data) != 1200 {
		t.Errorf("the first datagram is %d bytes of packet types %v, want 1200 opening with the Initial", len(writes[0].data), types)
	}
	if types := packetTypes(t, writes[1].data); hasTypes(types, packetInitial) || !hasTypes(types, packetHandshake) {
		t.Errorf("the second datagram carries packet types %v, want Handshake alone", types)
	}
	if total > 1200+492 {
		t.Errorf("%d bytes left, over the %d the budget holds", total, 1200+492)
	}
	b.checkTracked(t)
}

// RFC 9002 §6.2.2.1: "If no additional data can be sent, the server's PTO
// timer MUST NOT be armed until datagrams have been received from the
// client". An Initial flight alone can send nothing under 1200 bytes of
// budget (RFC 9000 §14.1): the timer stays off and the count where it is,
// and the client's next datagram finds a deadline long past.
func TestNoInitialProbeTimeoutUnderAFullDatagramOfBudget(t *testing.T) {
	b := newProbeBudget(t, 1199, []int{1000}, nil, true)
	for i := range 3 {
		b.c.actOnDeadlines(b.now.Add(time.Duration(i) * time.Second))
	}
	if writes, _ := b.written(); len(writes) != 0 || b.c.ptoCount != 0 {
		t.Fatalf("%d datagrams and ptoCount %d with no room for an Initial, want none and 0", len(writes), b.c.ptoCount)
	}
	b.c.mu.Lock()
	b.c.amplRecv += 1200
	b.c.mu.Unlock()
	b.c.actOnDeadlines(b.now.Add(3 * time.Second))
	if writes, _ := b.written(); len(writes) == 0 || b.c.ptoCount != 1 {
		t.Fatalf("%d datagrams and ptoCount %d once the client's datagram reopened the budget, want a probe and 1", len(writes), b.c.ptoCount)
	}
}

// Whatever the budget left and the flights waiting, one expiry keeps within
// the budget and within two datagrams, pads every datagram that carries an
// Initial, sends at least one packet when it counts as an expiry (RFC 9002
// §6.2.4), queues no second copy of a payload it could not send, and loses
// no byte of either flight.
func TestProbesUnderEveryAmplificationBudget(t *testing.T) {
	flights := []struct{ initial, handshake []int }{
		{[]int{1000, 200}, []int{1100, 1100}},
		{[]int{100}, []int{100}},
		{[]int{100}, []int{1100}},
		{[]int{100}, []int{300, 300, 300}},
		{[]int{1100}, nil},
		{[]int{60, 60}, nil},
		{nil, []int{36}},
		{nil, []int{300, 300}},
		{nil, []int{1100, 1100}},
	}
	for _, f := range flights {
		for _, received := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v %v ack=%t", f.initial, f.handshake, received), func(t *testing.T) {
				for left := int64(0); left <= 2500; left += 7 {
					b := newProbeBudget(t, left, f.initial, f.handshake, received)
					b.c.actOnDeadlines(b.now)

					writes, total := b.written()
					if int64(total) > left {
						t.Fatalf("budget %d: %d bytes left", left, total)
					}
					if len(writes) > probeDatagrams {
						t.Fatalf("budget %d: %d datagrams left, want %d at most", left, len(writes), probeDatagrams)
					}
					if fired := b.c.ptoCount > 0; fired != (len(writes) > 0) {
						t.Fatalf("budget %d: ptoCount %d with %d datagrams sent", left, b.c.ptoCount, len(writes))
					}
					if f.handshake != nil && left >= 100 && len(writes) == 0 {
						t.Fatalf("budget %d: no probe left, and a Handshake PING fits", left)
					}
					if left >= 1200 && len(writes) == 0 {
						t.Fatalf("budget %d: no probe left, and a full datagram fits", left)
					}
					for _, w := range writes {
						if hasTypes(packetTypes(t, w.data), packetInitial) && len(w.data) < 1200 {
							t.Fatalf("budget %d: an Initial left in a %d-byte datagram", left, len(w.data))
						}
					}
					b.checkQueued(t, left)
					b.checkTracked(t)
				}
			})
		}
	}
}

// RFC 9002 §6.2.2.1 resets the probe timer on any datagram from the client,
// and RFC 9000 §8.1 counts those "that contain packets that are all
// discarded". On a path that corrupts what the client sends, the datagram
// that reopens the budget is the one that cannot be read: the timer has to
// hear of it, or the server stays silent with thousands of bytes to send.
func TestAnUnreadableDatagramRestartsTheProbeTimer(t *testing.T) {
	b := newProbeBudget(t, 492, []int{1000}, nil, true)
	if next := b.c.actOnDeadlines(b.now); b.c.ptoCount != 0 {
		t.Fatalf("a probe timeout fired with no room for an Initial; next deadline %v", next)
	}
	select {
	case <-b.c.timerKick:
	default:
	}
	garbage := make([]byte, 1200)
	for i := range garbage {
		garbage[i] = byte(i*7) | 0x80
	}
	if err := b.c.receiveGathered(rawDatagram{data: garbage, from: b.c.peer}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-b.c.timerKick:
	default:
		t.Fatal("the datagram reopened the budget and left the timer asleep")
	}
	b.c.actOnDeadlines(b.now)
	b.c.mu.Lock()
	b.c.gatherLocked(false)
	b.c.mu.Unlock()
	if writes, _ := b.written(); len(writes) == 0 {
		t.Error("no probe left once the budget reopened")
	}
}

// A probe sent while a datagram is gathered counts what that datagram still
// owes, §14.1's padding included, and sends what fits behind it: nothing is
// taken that the limit would then withhold.
func TestAProbeCountsTheGatheredDatagram(t *testing.T) {
	for left := int64(1200); left <= 3700; left += 10 {
		b := newProbeBudget(t, left, nil, []int{1100}, false)
		b.flights[spaceInitial], b.starts[spaceInitial] = 300, []uint64{0}
		b.c.mu.Lock()
		b.c.gatherLocked(true)
		if err := b.c.sendPacketLocked(spaceInitial, cryptoPayload(0, 300, 'x'), sendOpts{}); err != nil {
			t.Fatal(err)
		}
		b.c.sendProbeLocked(spaceHandshake)
		b.c.gatherLocked(false)
		b.c.mu.Unlock()
		if _, total := b.written(); int64(total) > left {
			t.Fatalf("budget %d: %d bytes left", left, total)
		}
		b.checkQueued(t, left)
		b.checkTracked(t)
	}
}

// The early resend of RFC 9002 §6.2.3 keeps to the budget as a probe does:
// an Initial flight that has no 1200 bytes to leave in stays in flight, and
// no copy of it is queued.
func TestAnEarlyResendWithoutRoomQueuesNothing(t *testing.T) {
	b := newProbeBudget(t, 700, []int{1000}, nil, true)
	b.c.mu.Lock()
	b.c.resendEarlyLocked()
	queued := len(b.c.spaces[spaceInitial].retrans)
	b.c.mu.Unlock()
	if writes, _ := b.written(); len(writes) != 0 || queued != 0 {
		t.Fatalf("%d datagrams left and %d payloads queued, want none of either", len(writes), queued)
	}
	b.checkTracked(t)
}

// After a migration the 1-RTT probes answer to the new path's budget: each
// expiry that counts sends something, whether an acknowledgement waits to
// ride the probe, a grant is queued beside it, or the peer's identifier is
// empty and the packet padded past its own length (RFC 9000 §10.3).
func TestApplicationProbesUnderEveryAmplificationBudget(t *testing.T) {
	for _, dcid := range []string{"", "dcid0000"} {
		for _, acked := range []bool{false, true} {
			for _, granted := range []bool{false, true} {
				for _, n := range []int{10, 1100} {
					t.Run(fmt.Sprintf("dcid=%q ack=%t grant=%t n=%d", dcid, acked, granted, n), func(t *testing.T) {
						for left := range int64(2501) {
							checkApplicationProbe(t, dcid, acked, granted, n, left)
						}
					})
				}
			}
		}
	}
}

func checkApplicationProbe(t *testing.T, dcid string, acked, granted bool, n int, left int64) {
	t.Helper()
	pc := &recordingPC{addr: fakeFuzzAddr("budget:self")}
	c := assembleConn(pc, fakeFuzzAddr("budget:peer"), []byte(dcid), []byte("scid0000"), false, DefaultConfig())
	installAppSealer(t, c)
	now := time.Now()
	sp := &c.spaces[spaceApplication]
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.spaces[spaceInitial].discarded, c.spaces[spaceHandshake].discarded = true, true
	c.amplActive, c.amplRecv, c.amplSent = true, 2000, 6000-left
	sp.lastElicit = now.Add(-time.Minute)
	sp.sent.record(sentPacket{
		pn: sp.nextPN, sentAt: sp.lastElicit, size: n, ackEliciting: true, payload: cryptoPayload(0, n, 'x'),
	})
	sp.nextPN++
	if acked {
		sp.ack.record(0, now)
		sp.ack.onAckEliciting(spaceApplication, now, false)
	}
	if granted {
		c.grants = appendFrame(c.grants, frameMaxData, 1<<40)
	}
	c.mu.Unlock()
	c.actOnDeadlines(now)

	writes, total := pc.recorded(), 0
	for _, w := range writes {
		total += len(w.data)
	}
	if int64(total) > left {
		t.Fatalf("budget %d: %d bytes left", left, total)
	}
	if fired := c.ptoCount > 0; fired != (len(writes) > 0) {
		t.Fatalf("budget %d: ptoCount %d with %d datagrams sent", left, c.ptoCount, len(writes))
	}
	if left >= 60 && len(writes) == 0 {
		t.Fatalf("budget %d: no probe left, and a PING fits", left)
	}
	_ = c.Close()
}

// A probe is measured when its timeout is decided and again when it is sent
// (probeFitsLocked, sendProbeLocked), and the ACK that rides it encodes a
// delay that grows meanwhile: 512 µs is the first value of two bytes at the
// scale this end announces, 2^17 µs the first of four, 2^33 µs the first of
// eight. A probe that fits the amplification budget before one of these
// fits it after, and leaves.
func TestAProbeFitsTheSameBudgetWhateverTheAckDelay(t *testing.T) {
	for _, space := range []int{spaceHandshake, spaceApplication} {
		for _, longer := range []time.Duration{512 * time.Microsecond, 1 << 17 * time.Microsecond, 1 << 33 * time.Microsecond} {
			t.Run(fmt.Sprintf("space %d, %v", space, longer), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					pc := &recordingPC{addr: "ack-delay:self"}
					c := assembleConn(pc, fakeFuzzAddr("ack-delay:peer"), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
					defer func() { _ = c.Close() }()
					installAppSealer(t, c)
					c.mu.Lock()
					defer c.mu.Unlock()
					sp := &c.spaces[space]
					sp.sealer = c.spaces[spaceApplication].sealer
					sp.ack.record(0, time.Now())
					sp.ack.onAckEliciting(space, time.Now(), false)
					c.amplActive, c.amplRecv = true, 1000
					least := func() int64 {
						for left := range int64(1200) {
							if c.amplSent = 3000 - left; c.probeFitsLocked(space) {
								return left
							}
						}
						t.Fatal("no budget under 1200 bytes holds a PING")
						return 0
					}

					time.Sleep(longer - time.Microsecond)
					before := least()
					time.Sleep(time.Microsecond)
					if after := least(); after != before {
						t.Errorf("a PING needs a budget of %d bytes just before the delay grows and %d just after", before, after)
					}
					if space == spaceApplication && before > 60 {
						t.Errorf("a 1-RTT PING needs a budget of %d bytes, want 60 at most", before)
					}
					c.amplSent = 3000 - before
					c.sendProbeLocked(space)
					if w := pc.recorded(); len(w) != 1 || int64(len(w[0].data)) > before {
						t.Errorf("%d datagrams left after the delay grew, want one within the %d bytes decided on", len(w), before)
					}
				})
			})
		}
	}
}
