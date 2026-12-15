package quic

import (
	"testing"
	"time"
)

// Stats.CongestionWindow documents the window that persistent congestion
// leaves: two datagrams under NewReno and CUBIC, and under BBR its floor of
// four (RFC 9002 §7.2; the BBR draft's §5.6.4.3), even with nothing in
// flight. Five packets are sent a second ago and one more is acknowledged:
// the ACK declares the five lost over a period longer than the persistent
// congestion threshold.
func TestStatsCongestionWindowAfterPersistentCongestion(t *testing.T) {
	for _, tc := range []struct {
		alg  CongestionAlgorithm
		want int
	}{
		{CongestionNewReno, 2 * 1200},
		{CongestionCubic, 2 * 1200},
		{CongestionBBR, 4 * 1200},
	} {
		t.Run(tc.alg.String(), func(t *testing.T) {
			pcA, pcB := newLoopbackPair(t)
			p := DefaultConfig()
			p.Congestion.Algorithm = tc.alg
			c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, p)
			t.Cleanup(func() { _ = c.Close() })
			c.cc = newController(p.Congestion, c.maxDatagram, &c.delivery)
			if err := c.installInitial([]byte("dcid0000")); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			c.mu.Lock()
			c.rtt = rttEstimator{latest: 100 * time.Millisecond, min: 50 * time.Millisecond, smoothed: 100 * time.Millisecond, sampled: true, firstAt: now.Add(-2 * time.Second)}
			sp := &c.spaces[spaceInitial]
			for pn := range uint64(5) {
				sp.sent.record(sentPacket{pn: pn, sentAt: now.Add(-time.Second + time.Duration(pn)*100*time.Millisecond), size: 1200, ackEliciting: true, payload: []byte{byte(pn)}})
				c.cc.onSent(now, 1200)
			}
			sp.sent.record(sentPacket{pn: 5, sentAt: now.Add(-100 * time.Millisecond), ackEliciting: true})
			c.cc.onSent(now, 0)
			sp.nextPN = 6
			c.mu.Unlock()
			var peer ackTracker
			peer.record(5, now)
			if err := c.handleAck(spaceInitial, ackFrameFor(t, &peer), now); err != nil {
				t.Fatal(err)
			}
			st := c.Stats()
			if st.PersistentCongestions == 0 {
				t.Fatalf("setup: no persistent congestion declared")
			}
			if st.CongestionWindow != tc.want {
				t.Errorf("window %d after persistent congestion, documented as %d (in flight %d)", st.CongestionWindow, tc.want, st.BytesInFlight)
			}
		})
	}
}
