package quic

import (
	"testing"
	"time"
)

// An ACK-only packet takes a number and joins no record (sealLocked), and the
// peer acknowledges it with the rest: the three rules below read that
// acknowledgement as they read a tracked packet's, which each test has as its
// control.

// RFC 9002 §7.6.2: persistent congestion is established by two ack-eliciting
// packets declared lost when "none of the packets sent between the send
// times of these two packets are acknowledged" — any packet, ack-eliciting
// or not. Packets 0, 1, 3 and 4 are ack-eliciting and lost, 100 ms apart
// from one another over 400 ms; packet 2, sent between 1 and 3, is
// acknowledged by the frame that acknowledges packet 5. The duration is
// three probe timeouts of 126 ms, 378 ms: the runs 0-1 and 3-4 span 100 ms
// each, and nothing collapses.
//
// The control records packet 2 as a tracked packet and the window is left
// alone. The case under test sends packet 2 as the connection sends an
// ACK-only packet: its number is used and nothing is recorded (sealLocked
// returns before the record for a packet with no ack-eliciting frame).
func TestAnAcknowledgedAckOnlyPacketEndsThePersistentCongestionRun(t *testing.T) {
	collapses := func(t *testing.T, trackTwo bool) int {
		t.Helper()
		pcA, pcB := newLoopbackPair(t)
		c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
		defer c.Close()
		if err := c.installInitial([]byte("dcid0000")); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		c.mu.Lock()
		spy := &spyController{congestionController: c.cc}
		c.cc = spy
		c.rtt = rttEstimator{latest: 100 * time.Millisecond, min: 80 * time.Millisecond, smoothed: 100 * time.Millisecond, sampled: true, firstAt: now.Add(-2 * time.Second)}
		sp := &c.spaces[spaceInitial]
		for pn := range uint64(5) {
			if pn == 2 && !trackTwo {
				continue // an ACK-only packet: sent, never recorded
			}
			sp.sent.record(sentPacket{pn: pn, sentAt: now.Add(-time.Second + time.Duration(pn)*100*time.Millisecond), size: 1200, ackEliciting: true, payload: []byte{framePing, byte(pn)}})
		}
		sp.sent.record(sentPacket{pn: 5, sentAt: now.Add(-100 * time.Millisecond), size: 100, ackEliciting: true})
		sp.nextPN = 6
		c.mu.Unlock()

		var peer ackTracker
		peer.record(2, now)
		peer.record(5, now)
		if err := c.handleAck(spaceInitial, ackFrameFor(t, &peer), now); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if spy.lost != 1 {
			t.Fatalf("onLost called %d times, want one batch of four losses", spy.lost)
		}
		return spy.collapsed
	}

	if n := collapses(t, true); n != 0 {
		t.Fatalf("control: onPersistentCongestion called %d times with a tracked packet 2 acknowledged between the losses, want 0", n)
	}
	if n := collapses(t, false); n != 0 {
		t.Errorf("onPersistentCongestion called %d times: packet 2, an ACK-only packet sent between the lost packets 1 and 3, was acknowledged by the same frame, and the losses on either side of it span 100 ms each, under the 378 ms duration", n)
	}
}

// RFC 9002 §6.2.1: "The PTO backoff factor is reset when an acknowledgment
// is received", a client's Initial acknowledgements before the server has
// validated its address apart. A.7 writes it: once the frame newly
// acknowledges any packet — sent_packets holds every packet sent, ACK-only
// ones included (A.5) — pto_count goes to zero.
//
// The connection has backed off three times on packet 0, ack-eliciting and
// still unacknowledged. Packet 1 left after it and the peer acknowledges
// packet 1 alone, for the first time. The control records packet 1 as an
// ack-eliciting packet: the backoff is reset. The case under test sends it
// as the connection sends an ACK-only packet: its number is used and
// nothing is recorded (sealLocked).
func TestAnAcknowledgedAckOnlyPacketResetsThePTOBackoff(t *testing.T) {
	backoffAfter := func(t *testing.T, trackOne bool) int {
		t.Helper()
		pcA, pcB := newLoopbackPair(t)
		c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
		defer c.Close()
		if err := c.installInitial([]byte("dcid0000")); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		c.mu.Lock()
		c.peerAddrValidated = true // the exception of §6.2.1 is out of the way
		c.ptoCount = 3
		sp := &c.spaces[spaceInitial]
		sp.sent.record(sentPacket{pn: 0, sentAt: now.Add(-10 * time.Millisecond), size: 1200, ackEliciting: true, payload: []byte{framePing}})
		if trackOne {
			sp.sent.record(sentPacket{pn: 1, sentAt: now.Add(-5 * time.Millisecond), size: 100, ackEliciting: true})
		}
		sp.nextPN = 2
		c.mu.Unlock()

		var peer ackTracker
		peer.record(1, now)
		if err := c.handleAck(spaceInitial, ackFrameFor(t, &peer), now); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.ptoCount
	}

	if n := backoffAfter(t, true); n != 0 {
		t.Fatalf("control: backoff %d after a tracked packet 1 was acknowledged, want 0", n)
	}
	if n := backoffAfter(t, false); n != 0 {
		t.Errorf("backoff still %d after the peer newly acknowledged packet 1, an ACK-only packet: the frame is an acknowledgement received, and A.7 resets pto_count on it", n)
	}
}

// RFC 9002 §6.2.2.1: "the client MUST set the PTO timer if the client has
// not received an acknowledgment for any of its Handshake packets and the
// handshake is not confirmed". A.8 writes the test as "has received
// Handshake ACK || handshake confirmed": an acknowledgement of any
// Handshake packet the client sent is the proof, because the server
// processed a packet only the owner of the address could have protected.
//
// The client has sent Handshake packet 0 and the server acknowledges it.
// The control records packet 0 as an ack-eliciting packet: the proof is
// taken. The case under test sends it as the connection sends an ACK-only
// packet — its number is used and nothing is recorded (sealLocked) — which
// is what a client acknowledging the first half of the server's flight
// sends before it can answer with Finished.
func TestAnAcknowledgedAckOnlyHandshakePacketProvesTheAddress(t *testing.T) {
	validatedAfter := func(t *testing.T, track bool) bool {
		t.Helper()
		pcA, pcB := newLoopbackPair(t)
		c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
		defer c.Close()
		if err := c.installInitial([]byte("dcid0000")); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		c.mu.Lock()
		if c.peerAddrValidated {
			c.mu.Unlock()
			t.Fatal("a fresh client already holds the proof")
		}
		sp := &c.spaces[spaceHandshake]
		if track {
			sp.sent.record(sentPacket{pn: 0, sentAt: now.Add(-5 * time.Millisecond), size: 100, ackEliciting: true})
		}
		sp.nextPN = 1
		c.mu.Unlock()

		var peer ackTracker
		peer.record(0, now)
		if err := c.handleAck(spaceHandshake, ackFrameFor(t, &peer), now); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.peerAddrValidated
	}

	if !validatedAfter(t, true) {
		t.Fatal("control: a tracked Handshake packet acknowledged did not prove the address")
	}
	if !validatedAfter(t, false) {
		t.Error("the server acknowledged Handshake packet 0, an ACK-only packet, and the client still holds the server for amplification-blocked: A.8 reads any Handshake ACK as the proof")
	}
}
