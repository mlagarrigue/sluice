package quic

import (
	"testing"
	"time"
)

// persistentCongestionStats is a connection's Stats after an ACK has proved
// five packets sent a second ago lost over a period longer than the
// persistent congestion threshold. The ACK newly acknowledges one more
// packet, sent on the path, or off it when offPath is set (a path probe or
// its answer), which never entered the flight.
func persistentCongestionStats(t *testing.T, alg CongestionAlgorithm, offPath bool) Stats {
	t.Helper()
	pcA, pcB := newLoopbackPair(t)
	p := DefaultConfig()
	p.Congestion.Algorithm = alg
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
	sp.sent.record(sentPacket{pn: 5, sentAt: now.Add(-100 * time.Millisecond), ackEliciting: true, offPath: offPath})
	if !offPath {
		c.cc.onSent(now, 0)
	}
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
	return st
}

// Stats.CongestionWindow documents the window that persistent congestion
// leaves: two datagrams under NewReno and CUBIC, and under BBR its floor of
// four (RFC 9002 §7.2; the BBR draft's §5.6.4.3), even with nothing in
// flight, once a packet of the path is acknowledged. Stats.MinRTT documents
// that the newest sample then replaces it (RFC 9002 §5.2).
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
			st := persistentCongestionStats(t, tc.alg, false)
			if st.CongestionWindow != tc.want {
				t.Errorf("window %d after persistent congestion, documented as %d (in flight %d)", st.CongestionWindow, tc.want, st.BytesInFlight)
			}
			if st.MinRTT != st.LatestRTT {
				t.Errorf("MinRTT %v after persistent congestion, documented as the newest sample, %v", st.MinRTT, st.LatestRTT)
			}
		})
	}
}

// Under BBR, an ACK that establishes persistent congestion by acknowledging
// only a packet sent off the path leaves the window at what is in flight
// plus one datagram, below the floor of four, until a packet of the path is
// acknowledged: the documented reading of Stats.CongestionWindow.
func TestStatsBBRWindowAfterPersistentCongestionProvedOffPath(t *testing.T) {
	st := persistentCongestionStats(t, CongestionBBR, true)
	if want := st.BytesInFlight + 1200; st.CongestionWindow != want {
		t.Errorf("window %d, documented as the flight %d plus one datagram, %d", st.CongestionWindow, st.BytesInFlight, want)
	}
}

// Stats.CongestionWindow documents that BBR's window can sit at its floor
// with no loss at all: in ProbeRTT, and in the other states on a path whose
// bandwidth-delay product is two datagrams or less (its cwnd gain is two).
func TestStatsBBRWindowSitsAtItsFloorWithoutLoss(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     bbr3State
		gain      float64
		datagrams float64 // the path's bandwidth-delay product
		atFloor   bool
	}{
		{"ProbeRTT narrow path", bbr3ProbeRTT, bbr3ProbeRTTCwndGain, 1, true},
		{"ProbeRTT wide path", bbr3ProbeRTT, bbr3ProbeRTTCwndGain, 7.9, true},
		{"ProbeBW down, two datagrams", bbr3ProbeBWDown, bbr3DefaultCwndGain, 2, true},
		{"ProbeBW cruise, two datagrams", bbr3ProbeBWCruise, bbr3DefaultCwndGain, 2, true},
		{"ProbeBW cruise, three datagrams", bbr3ProbeBWCruise, bbr3DefaultCwndGain, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBBR3(1200, &deliveryEstimator{})
			b.fullBwReached = true
			b.minRTT = 100 * time.Millisecond
			b.bw = tc.datagrams * 1200 * 10 // bytes per second over 100 ms
			b.maxBw = b.bw
			b.state = tc.state
			b.cwndGain = tc.gain
			b.cwnd = 100000
			b.setCwnd(0)
			if got := b.window() == b.minPipeCwnd(); got != tc.atFloor {
				t.Errorf("window %d with its floor at %d and no loss: at the floor %v, want %v", b.window(), b.minPipeCwnd(), got, tc.atFloor)
			}
		})
	}
}

// Stats.CongestionWindow documents that under NewReno and CUBIC the
// minimum window means a path losing packets or marking them: marks alone,
// with nothing lost, bring the window down to it.
func TestStatsWindowReachesItsMinimumOnMarksAlone(t *testing.T) {
	for _, alg := range []CongestionAlgorithm{CongestionNewReno, CongestionCubic} {
		t.Run(alg.String(), func(t *testing.T) {
			p := DefaultConfig()
			p.Congestion.Algorithm = alg
			cc := newController(p.Congestion, 1200, &deliveryEstimator{})
			now := time.Now()
			for range 50 {
				cc.onSent(now, 1200)
				sent := now
				now = now.Add(20 * time.Millisecond)
				cc.onMarked(markEvent{now: now, latestSent: sent, packets: 1})
				cc.onAcked(ackEvent{now: now, sentAt: sent, size: 1200, srtt: 20 * time.Millisecond})
				now = now.Add(time.Millisecond)
			}
			if w := cc.window(); w != 2*1200 {
				t.Errorf("window %d after 50 marked rounds with no loss, documented as reaching its minimum, %d", w, 2*1200)
			}
		})
	}
}
