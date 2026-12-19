package quic

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// earlyTicketFromADial runs a listener that admits 0-RTT and a first Dial
// under curves, so that the client's cache holds a 0-RTT ticket naming the
// group that connection negotiated, which it returns.
func earlyTicketFromADial(t *testing.T, curves []tls.CurveID) (net.Addr, *tls.Config, *ticketLanded, func() net.PacketConn, tls.CurveID) {
	t.Helper()
	serverPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(serverPC, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{EarlyData: true})
	if err != nil {
		_ = serverPC.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go echoEachStream(l)
	cache := &ticketLanded{ClientSessionCache: tls.NewLRUClientSessionCache(2), stored: make(chan struct{}, 1)}
	cfg := ClientTLSForTest()
	cfg.ClientSessionCache = cache
	cfg.CurvePreferences = curves
	listen := func() net.PacketConn {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, err := Dial(ctx, listen(), l.Addr(), cfg, DefaultConfig())
	if err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	group := first.ConnectionState().CurveID
	select {
	case <-cache.stored:
	case <-ctx.Done():
		t.Fatal("no session ticket reached the client")
	}
	_ = first.Close()
	return l.Addr(), cfg, cache, listen, group
}

// dialEarlyToTheEnd runs DialEarly and waits for its handshake to complete.
func dialEarlyToTheEnd(t *testing.T, pc net.PacketConn, addr net.Addr, cfg *tls.Config) *Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := DialEarly(ctx, pc, addr, cfg, DefaultConfig())
	if err != nil {
		t.Fatalf("DialEarly: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	select {
	case <-c.HandshakeComplete():
	case <-c.Done():
		t.Fatalf("the DialEarly connection ended: %v", c.Err())
	case <-ctx.Done():
		t.Fatal("the handshake did not complete")
	}
	return c
}

// awaitTicketNaming waits until cache holds, under key, a ticket naming
// group. A landing is not enough: DialEarly puts back the ticket it looked
// at (earlyTLSConfig), and that Put signals too.
func awaitTicketNaming(t *testing.T, cache *ticketLanded, key string, group tls.CurveID) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		if cs, ok := cache.Get(key); ok && cs != nil {
			if _, state, err := cs.ResumptionState(); err == nil && state != nil {
				if got, ok := rememberedGroup(state.Extra); ok && got == group {
					return
				}
			}
		}
		select {
		case <-cache.stored:
		case <-timeout:
			t.Fatalf("no ticket naming %v reached the client", group)
		}
	}
}

func (c *Conn) offeredEarly() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.earlyOffered
}

// checkDialEarlyResumesAsDial dials early twice on a cache whose ticket names
// a group crypto/tls no longer offers. The first DialEarly resumes the ticket
// as Dial would, without 0-RTT; the ticket that connection leaves names a
// group still offered, and the next DialEarly sends 0-RTT under it.
func checkDialEarlyResumesAsDial(t *testing.T, addr net.Addr, cfg *tls.Config, cache *ticketLanded, listen func() net.PacketConn) {
	t.Helper()
	c := dialEarlyToTheEnd(t, listen(), addr, cfg)
	state := c.ConnectionState()
	if !state.DidResume {
		t.Error("the ticket was not resumed")
	}
	if c.offeredEarly() {
		t.Error("0-RTT was offered without the group the ticket names")
	}
	awaitTicketNaming(t, cache, cfg.ServerName, state.CurveID)
	_ = c.Close()

	next := dialEarlyToTheEnd(t, listen(), addr, cfg)
	if !next.offeredEarly() {
		t.Error("the next DialEarly offered no 0-RTT")
	}
	if got := next.ConnectionState().CurveID; got != state.CurveID {
		t.Errorf("the next DialEarly negotiated %v, want %v, the group its ticket names", got, state.CurveID)
	}
}

// DialEarly narrows a copy of the client's groups to the one its ticket
// names, and crypto/tls keeps only the groups its own defaults hold, which
// GODEBUG=tlsmlkem=0 takes ML-KEM out of: a ticket naming X25519MLKEM768,
// as two Go ends choose by default, left a ClientHello with no group at
// all, and every DialEarly failed ("no supported elliptic curves") until the
// ticket expired, where Dial succeeded. Covered whether the client names no
// groups or names that one among others.
func TestDialEarlyResumesAsDialWhenTheTicketsGroupIsNoLongerOffered(t *testing.T) {
	for name, curves := range map[string][]tls.CurveID{
		"default groups":           nil,
		"groups naming the ticket": {tls.X25519MLKEM768, tls.X25519},
	} {
		t.Run(name, func(t *testing.T) {
			addr, cfg, cache, listen, group := earlyTicketFromADial(t, curves)
			if group != tls.X25519MLKEM768 {
				t.Fatalf("the first handshake negotiated %v, want X25519MLKEM768", group)
			}
			godebug := "tlsmlkem=0"
			if prev := os.Getenv("GODEBUG"); prev != "" {
				godebug = prev + "," + godebug
			}
			t.Setenv("GODEBUG", godebug)
			checkDialEarlyResumesAsDial(t, addr, cfg, cache, listen)
		})
	}
}

// The same under FIPS 140-3 mode, which keeps X25519 out of crypto/tls's
// groups: a ticket stored before the process ran with fips140=on names it.
// GODEBUG's fips140 is read at start-up, so the test runs itself again in a
// child process with the mode on; there the first handshake cannot choose
// X25519, so the ticket's group entry is rewritten to it, as a cache kept
// from before the switch holds it.
func TestDialEarlyResumesAsDialWhenFIPSModeLeavesTheTicketsGroupOut(t *testing.T) {
	if os.Getenv("SLUICE_EARLY_FIPS_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDialEarlyResumesAsDialWhenFIPSModeLeavesTheTicketsGroupOut$", "-test.v") //nolint:gosec // G204: the test binary itself
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=on", "SLUICE_EARLY_FIPS_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the child under fips140=on failed: %v\n%s", err, out)
		}
		return
	}
	if !fips140.Enabled() {
		t.Fatal("the child runs without fips140=on")
	}
	addr, cfg, cache, listen, _ := earlyTicketFromADial(t, nil)
	inner := cache.ClientSessionCache
	cs, ok := inner.Get(cfg.ServerName)
	if !ok || cs == nil {
		t.Fatal("no ticket in the cache")
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil || !state.EarlyData {
		t.Fatalf("the ticket allows no 0-RTT: %v", err)
	}
	state.Extra = slices.DeleteFunc(state.Extra, func(e []byte) bool { return bytes.HasPrefix(e, groupMagic) })
	state.Extra = append(state.Extra, groupEntry(tls.X25519))
	if cs, err = tls.NewResumptionState(ticket, state); err != nil {
		t.Fatal(err)
	}
	inner.Put(cfg.ServerName, cs)
	checkDialEarlyResumesAsDial(t, addr, cfg, cache, listen)
}
