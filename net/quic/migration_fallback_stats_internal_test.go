package quic

import (
	"testing"
	"time"
)

// Stats.MinRTT documents that it starts over on the fall back to the last
// validated path (RFC 9000 §9.3.2), and Stats.Migrations that the fall back
// is not counted: a server whose client's new path never validates returns
// to the old one, and the round-trip estimate restarts without a counter
// saying so.
func TestTheFallBackToTheValidatedPathRestartsMinRTTAndIsNotAMigration(t *testing.T) {
	c, _ := limited(t, "fallback-stats", 3)
	a := fakeFuzzAddr("fallback-stats:peerA")
	if !moveFrom(t, c, "fallback-stats:B", 1) {
		t.Fatal("setup: the server did not follow its client to B")
	}
	c.mu.Lock()
	c.rtt.min = 20 * time.Millisecond // a sample taken on B
	c.mu.Unlock()
	before := c.Stats()
	if before.Migrations != 1 || before.MinRTT != 20*time.Millisecond {
		t.Fatalf("setup: Migrations %d, MinRTT %v; want 1 and 20ms", before.Migrations, before.MinRTT)
	}
	runProbeTimers(c, time.Now()) // B never answers its challenge
	c.mu.Lock()
	back, ended := sameAddr(c.peer, a), c.closeErr
	c.mu.Unlock()
	if !back || ended != nil {
		t.Fatalf("setup: the server did not fall back to A (ended with %v)", ended)
	}
	after := c.Stats()
	if after.MinRTT != 0 {
		t.Errorf("MinRTT %v after the fall back, documented as starting over", after.MinRTT)
	}
	if after.Migrations != before.Migrations {
		t.Errorf("Migrations %d after the fall back, documented as not counting it (%d before)", after.Migrations, before.Migrations)
	}
}
