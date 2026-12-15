package quic

import (
	"testing"
	"testing/synctest"
	"time"
)

// A path change leaves the delivery estimator measuring the new path alone.
// The mark the old path left, application-limited until a delivered count
// that includes its own flight, must not discount the new path's first
// samples.
func TestPathChangeClearsTheApplicationLimitedMark(t *testing.T) {
	c := newIdleServerConn(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delivery.markAppLimited(6000)
	if c.delivery.appLimited == 0 {
		t.Fatal("control lost: the mark was not set")
	}
	c.resetPathStateLocked()
	p := sentPacket{sentAt: time.Now().Add(time.Millisecond), size: 1200}
	c.delivery.onSent(&p, 0)
	if p.appLimited {
		t.Errorf("first packet of the new path is marked application-limited (mark %d, delivered %d)", c.delivery.appLimited, c.delivery.delivered)
	}
}

// A packet sealed on the old path after the datagram that moves the
// connection arrived, and before the move, is the old path's traffic (RFC
// 9000 §9.4). The clock is frozen, so no instant tells the packet from the
// path that follows it: only its number does.
func TestAPacketSealedAfterArrivalButBeforeTheMigrationIsTheOldPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		main := &recordingPC{addr: fakeFuzzAddr("start:self")}
		peerA := fakeFuzzAddr("start:peerA")
		peerB := fakeFuzzAddr("start:peerB")
		c := newConn(main, peerA, nil, []byte("selfcid0"), false, DefaultConfig())
		installAppSealer(t, c)
		t.Cleanup(func() { _ = c.Close() })

		arrival := time.Now()
		c.mu.Lock()
		c.handshakeConfirmed = true
		c.peerCIDs = []peerCID{{seq: 0, cid: []byte("peercid0"), used: true}, {seq: 1, cid: []byte("peercid1")}}
		c.currentPeerSeq = 0
		c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = peerB, main, 1200, true
		sp := &c.spaces[spaceApplication]
		pn := sp.nextPN
		if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
			c.mu.Unlock()
			t.Fatal(err)
		}
		c.mu.Unlock()

		c.maybeMigrate([]Frame{{Type: framePing}}, arrival)

		c.mu.Lock()
		defer c.mu.Unlock()
		if sameAddr(c.peer, peerA) {
			t.Fatal("setup: no migration happened")
		}
		found := false
		for i := range sp.sent.packets {
			p := &sp.sent.packets[i]
			if p.pn != pn {
				continue
			}
			found = true
			if sp.sent.onPath(p) {
				t.Errorf("packet %d left for the old address before the migration and counts as the new path's (§9.4)", p.pn)
			}
		}
		if !found {
			t.Fatal("setup: the packet is not on the books")
		}
	})
}

// An ACK-alone PING sent in the pass that falls back to the validated path
// is the new path's packet, whatever instant the pass was entered at: it
// joins the new flight, and its acknowledgement takes it back out.
func TestAPingAfterTheFallBackLeavesTheFlight(t *testing.T) {
	pc := &recordingPC{addr: fakeFuzzAddr("fallback:self")}
	c := assembleConn(pc, fakeFuzzAddr("fallback:peerA"), []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.mu.Unlock()
	issueCIDs(t, c, 0, time.Now(), 1)
	issueCIDs(t, c, 0, time.Now(), 2)
	if !moveFrom(t, c, "fallback:peerB", 1) {
		t.Fatal("setup: no move")
	}
	c.mu.Lock()
	sp := &c.spaces[spaceApplication]
	c.pathProbe.retransmits = pathProbeMaxRetransmits
	c.pathProbe.sentAt = time.Now().Add(-time.Hour)
	c.pathProbe.oldPending = false
	c.idleTimeout = 0
	sp.nextPN += ackAlonePingEvery + 1
	sp.sent.nextSkip = 1 << 60
	c.spaces[spaceInitial].discarded, c.spaces[spaceHandshake].discarded = true, true
	sp.ack.record(1000, time.Now())
	sp.ack.due = time.Now().Add(-time.Second)
	c.mu.Unlock()
	c.actOnDeadlines(time.Now())
	c.mu.Lock()
	if !sameAddr(c.peer, fakeFuzzAddr("fallback:peerA")) {
		t.Fatal("setup: no fall back")
	}
	last := sp.sent.packets[len(sp.sent.packets)-1]
	if !sp.sent.onPath(&last) || c.cc.bytesInFlight() == 0 {
		defer c.mu.Unlock()
		t.Fatalf("setup: the PING (pn %d) is not in the new path's flight (on path %v, flight %d)", last.pn, sp.sent.onPath(&last), c.cc.bytesInFlight())
	}
	c.mu.Unlock()
	var peer ackTracker
	peer.record(last.pn, time.Now())
	if err := c.handleAck(spaceApplication, ackFrameFor(t, &peer), time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := c.cc.bytesInFlight(); n != 0 {
		t.Errorf("%d bytes still in flight with the new path's one packet acknowledged", n)
	}
}
