package quic

import (
	"testing"
	"time"
)

// Stats.DeliveryRate is zero until the first reliable sample of a path
// (RFC 9000 §9.4: what the old path delivered says nothing of the new one).
// The round-trip estimate, the window and the datagram size restart when the
// path changes; the delivery rate must too, or Stats reads the old path's
// figure until the new one delivers a sample.
func TestStatsDeliveryRateRestartsWhenThePathChanges(t *testing.T) {
	c := newIdleServerConn(t)
	const old = 12_500_000.0
	c.mu.Lock()
	c.delivery.rate = old
	c.rtt.min = 20 * time.Millisecond
	c.mu.Unlock()
	if st := c.Stats(); st.DeliveryRate != old || st.MinRTT != 20*time.Millisecond {
		t.Fatalf("control lost: Stats reads rate %v, min RTT %v", st.DeliveryRate, st.MinRTT)
	}
	c.mu.Lock()
	c.resetPathStateLocked(time.Now()) // what every migration runs
	c.mu.Unlock()
	st := c.Stats()
	if st.MinRTT != 0 {
		t.Fatalf("control lost: the round-trip estimate did not restart (%v)", st.MinRTT)
	}
	if st.DeliveryRate != 0 {
		t.Errorf("Stats.DeliveryRate is %v after the path changed, want 0 until the new path's first sample", st.DeliveryRate)
	}
}
