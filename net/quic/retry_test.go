package quic

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestRetryTokenRoundTrips(t *testing.T) {
	key := [32]byte{1}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}
	odcid := []byte("original-dcid00")
	newSCID := []byte("server-scid")

	token := appendRetryToken(nil, key, peer, odcid, newSCID)
	got, err := verifyRetryToken(token, key, defaultRetryTokenTTL, peer, time.Now())
	if err != nil {
		t.Fatalf("verifyRetryToken: %v", err)
	}
	if string(got.odcid) != string(odcid) {
		t.Errorf("odcid = %q, want %q", got.odcid, odcid)
	}
	if string(got.newSCID) != string(newSCID) {
		t.Errorf("newSCID = %q, want %q", got.newSCID, newSCID)
	}
}

// An address's text has no length bound — an IPv6 zone name is as long as
// the system lets it be — and the token binds it whatever its length: a
// length byte would have wrapped past 255 and left the token unreadable.
func TestRetryTokenBindsALongZonedAddress(t *testing.T) {
	key := [32]byte{1}
	peer := &net.UDPAddr{IP: net.IPv6loopback, Port: 4242, Zone: string(bytes.Repeat([]byte("z"), 300))}
	token := appendRetryToken(nil, key, peer, []byte("original-dcid00"), []byte("server-scid"))
	if _, err := verifyRetryToken(token, key, defaultRetryTokenTTL, peer, time.Now()); err != nil {
		t.Fatalf("verifyRetryToken for a %d-byte address: %v", len(peer.String()), err)
	}
	other := &net.UDPAddr{IP: net.IPv6loopback, Port: 4242, Zone: string(bytes.Repeat([]byte("y"), 300))}
	if _, err := verifyRetryToken(token, key, defaultRetryTokenTTL, other, time.Now()); err == nil {
		t.Error("a token for one long zone verified for another")
	}
}

// ActiveConnIDLimit is bounded: every identifier is a routing entry.
func TestActiveConnIDLimitIsBounded(t *testing.T) {
	p := DefaultConfig()
	p.ActiveConnIDLimit = maxActiveConnIDLimit
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate at the bound: %v", err)
	}
	p.ActiveConnIDLimit++
	if err := p.Validate(); err == nil {
		t.Errorf("Validate accepted ActiveConnIDLimit %d", p.ActiveConnIDLimit)
	}
}

func TestRetryTokenRejectsAWrongKey(t *testing.T) {
	key := [32]byte{1}
	other := [32]byte{2}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}

	token := appendRetryToken(nil, key, peer, []byte("odcid"), []byte("scid"))
	if _, err := verifyRetryToken(token, other, defaultRetryTokenTTL, peer, time.Now()); !errors.Is(err, ErrQUIC) {
		t.Fatalf("a token signed with a different key verified: %v", err)
	}
}

func TestRetryTokenRejectsAWrongAddress(t *testing.T) {
	key := [32]byte{1}
	issued := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}
	other := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}

	token := appendRetryToken(nil, key, issued, []byte("odcid"), []byte("scid"))
	if _, err := verifyRetryToken(token, key, defaultRetryTokenTTL, other, time.Now()); !errors.Is(err, ErrQUIC) {
		t.Fatalf("a token replayed from a different address verified: %v", err)
	}
}

func TestRetryTokenExpires(t *testing.T) {
	key := [32]byte{1}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}

	// The real encoder, handed an issue time already past the TTL, rather
	// than sleeping past the real TTL in a test.
	stale := appendRetryTokenAt(nil, key, time.Now().Add(-2*defaultRetryTokenTTL), peer, []byte("odcid"), []byte("scid"))
	if _, err := verifyRetryToken(stale, key, defaultRetryTokenTTL, peer, time.Now()); !errors.Is(err, ErrQUIC) {
		t.Fatalf("an expired token verified: %v", err)
	}

	// The same token freshly issued verifies, so the rejection above is the
	// timestamp's doing and not an encoding drift.
	fresh := appendRetryTokenAt(nil, key, time.Now(), peer, []byte("odcid"), []byte("scid"))
	if _, err := verifyRetryToken(fresh, key, defaultRetryTokenTTL, peer, time.Now()); err != nil {
		t.Fatalf("a fresh token built the same way did not verify: %v", err)
	}
}

// A token dated ahead of this clock comes from an instance sharing the key
// on a clock a little ahead: admitted up to one TTL ahead, refused beyond,
// where it would otherwise outlive its TTL by the whole skew.
func TestRetryTokenFromTheFutureIsAdmittedUpToOneTTL(t *testing.T) {
	const ttl = 10 * time.Second
	key := [32]byte{1}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}
	now := time.UnixMilli(1_800_000_000_000)

	for _, c := range []struct {
		ahead time.Duration
		ok    bool
	}{
		{time.Second, true},
		{ttl, true},
		{ttl + time.Millisecond, false},
		{time.Hour, false},
	} {
		tok := appendRetryTokenAt(nil, key, now.Add(c.ahead), peer, []byte("odcid"), []byte("scid"))
		_, err := verifyRetryToken(tok, key, ttl, peer, now)
		if c.ok && err != nil {
			t.Errorf("a token issued %v ahead was refused: %v", c.ahead, err)
		}
		if !c.ok && (!errors.Is(err, ErrQUIC) || errors.Is(err, errForeignToken)) {
			t.Errorf("a token issued %v ahead: err = %v, want a refusal of a token this listener issued", c.ahead, err)
		}
	}
}

// A spent token stays spent for its TTL, then forgets itself; past the cap
// the oldest admission is dropped first, so memory stays bounded and a
// replay is only limited, never a leak.
func TestSpentTokensExpireAndStayBounded(t *testing.T) {
	s := spentTokens{max: defaultMaxSpentRetryTokens}
	const ttl = defaultRetryTokenTTL
	now := time.Now()
	expiry := now.Add(ttl)
	first := []byte("first-id")
	if !s.consume(first, now, expiry) {
		t.Fatal("a fresh token counted as spent")
	}
	if s.consume(first, now.Add(ttl/2), expiry) {
		t.Error("a token consumed half a TTL ago was accepted again")
	}
	if !s.consume(first, expiry, expiry.Add(ttl)) {
		t.Error("a token past its TTL is still remembered; the entry should have been swept")
	}
	if len(s.byID) != 1 || len(s.order) != 1 {
		t.Errorf("the sweep left %d entries and %d keys, want 1 and 1", len(s.byID), len(s.order))
	}

	s = spentTokens{max: 3}
	for i := range s.max {
		s.consume([]byte(fmt.Sprintf("id-%d", i)), now, expiry)
	}
	if s.consume([]byte("id-0"), now, expiry) {
		t.Fatal("the oldest entry was dropped before the cap was reached")
	}
	s.consume([]byte("one-more"), now, expiry)
	if len(s.byID) != s.max || len(s.order) != s.max {
		t.Errorf("past the cap the set holds %d entries and %d keys, want %d", len(s.byID), len(s.order), s.max)
	}
	if s.consume([]byte("id-1"), now, expiry) {
		t.Error("an entry younger than the oldest was dropped with it")
	}
	if !s.consume([]byte("id-0"), now, expiry) {
		t.Error("the oldest entry survived the cap; the replay window is unbounded in memory")
	}
}

// RFC 9000 §8.1.4: a Retry token admits one connection, whatever steps the
// wall clock takes. The token's validity and the register's sweep read the
// same clock, so a sweep that passed a token's expiry and a clock set back
// afterwards leave the token verifying again with no entry left for it: it
// is refused all the same. The witnesses replay on a steady clock and after
// a step back with no sweep in between, and a token issued after the step,
// whose expiry lies past what the sweep reached, is still admitted.
func TestASpentRetryTokenStaysSpentWhenTheClockIsSetBackAfterTheSweep(t *testing.T) {
	const ttl = 10 * time.Second
	key := [32]byte{7}
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4433}
	issued := time.UnixMilli(1_800_000_000_000)
	tokT := appendRetryTokenAt(nil, key, issued, from, []byte("odcid-T0"), []byte("scid-T00"))
	tokU := appendRetryTokenAt(nil, key, issued.Add(ttl), from, []byte("odcid-U0"), []byte("scid-U00"))
	s := &spentTokens{max: defaultMaxSpentRetryTokens}
	// admit is handleRetryFlow's two steps on one reading of the clock.
	admit := func(tok []byte, now time.Time) (verified, admitted bool) {
		rt, err := verifyRetryToken(tok, key, ttl, from, now)
		if err != nil {
			return false, false
		}
		return true, s.consume(rt.newSCID, now, rt.expires)
	}

	if v, a := admit(tokT, issued.Add(time.Second)); !v || !a {
		t.Fatalf("first admission of T: verified=%v admitted=%v", v, a)
	}
	if v, a := admit(tokT, issued.Add(2*time.Second)); !v || a {
		t.Fatalf("replay of T on a steady clock: verified=%v admitted=%v, want refused", v, a)
	}
	if v, a := admit(tokT, issued.Add(time.Second+time.Millisecond)); !v || a {
		t.Fatalf("replay of T after a step back with no sweep: verified=%v admitted=%v, want refused", v, a)
	}

	// The wall clock passes T's expiry; U's admission sweeps T's entry.
	late := issued.Add(ttl + 500*time.Millisecond)
	if v, a := admit(tokU, late); !v || !a {
		t.Fatalf("admission of U: verified=%v admitted=%v", v, a)
	}
	back := late.Add(-2 * time.Second) // an NTP step
	if v, a := admit(tokT, back); !v || a {
		t.Errorf("replay of T after the sweep and a step back: verified=%v admitted=%v, want refused", v, a)
	}

	// A token issued after the step expires past what the sweep reached.
	tokV := appendRetryTokenAt(nil, key, back, from, []byte("odcid-V0"), []byte("scid-V00"))
	if v, a := admit(tokV, back.Add(time.Millisecond)); !v || !a {
		t.Errorf("a token issued after the step: verified=%v admitted=%v, want admitted", v, a)
	}

	// Two entries swept in one pass, the one expiring later admitted
	// first: B expires at 10 s, A at 5 s, and C's admission at 11 s sweeps
	// both. The register keeps the latest expiry swept, B's, not the last
	// one removed, A's; kept at A's, B would be admitted again once the
	// clock steps back to 8 s, where B's token still verifies.
	s = &spentTokens{max: defaultMaxSpentRetryTokens}
	tokB := appendRetryTokenAt(nil, key, issued, from, []byte("odcid-B0"), []byte("scid-B00"))
	tokA := appendRetryTokenAt(nil, key, issued.Add(-5*time.Second), from, []byte("odcid-A0"), []byte("scid-A00"))
	tokC := appendRetryTokenAt(nil, key, issued.Add(11*time.Second), from, []byte("odcid-C0"), []byte("scid-C00"))
	for _, step := range []struct {
		tok []byte
		at  time.Duration
	}{{tokB, time.Second}, {tokA, 2 * time.Second}, {tokC, 11 * time.Second}} {
		if v, a := admit(step.tok, issued.Add(step.at)); !v || !a {
			t.Fatalf("admission at %v: verified=%v admitted=%v", step.at, v, a)
		}
	}
	if v, a := admit(tokB, issued.Add(8*time.Second)); !v || a {
		t.Errorf("replay of B after a sweep that removed A last and a step back: verified=%v admitted=%v, want refused", v, a)
	}
}

// RFC 9001 Appendix A.4's Retry packet, pinned byte for byte: the sample
// Retry answering an Initial with destination identifier 0x8394c8f03e515708
// under version 1, whose last sixteen bytes are the integrity tag §5.8
// computes with the published key and nonce. The self-consistency test below
// proves sealing and verifying agree with each other; this one proves they
// agree with every other implementation.
func TestRetryIntegrityTagMatchesRFC9001A4(t *testing.T) {
	odcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	packet := []byte{
		0xff,                   // long header, Retry, unused bits as the RFC sampled them
		0x00, 0x00, 0x00, 0x01, // version 1
		0x00,                                           // empty DCID
		0x08,                                           // SCID length
		0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, // SCID
		0x74, 0x6f, 0x6b, 0x65, 0x6e, // the token, literally "token"
		0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, // the integrity tag
		0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
	}
	tag := retryTag(odcid, packet[:len(packet)-16])
	if !bytes.Equal(tag[:], packet[len(packet)-16:]) {
		t.Errorf("retryTag = %x, want %x — the RFC 9001 A.4 tag", tag, packet[len(packet)-16:])
	}
	if !verifyRetryTag(odcid, packet) {
		t.Error("the RFC 9001 A.4 Retry packet did not verify against its original DCID")
	}
	wrong := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x09}
	if verifyRetryTag(wrong, packet) {
		t.Error("the A.4 packet verified against a different original DCID")
	}
}

func TestRetryPacketIntegrityTagVerifies(t *testing.T) {
	dcid := []byte("client-scid-abc")
	newSCID := []byte("server-scid-xyz")
	odcid := []byte("client-first-dcid")

	pkt := appendRetryPacket(nil, dcid, newSCID, odcid, []byte("a-token"))
	h, rest, err := parseLongHeader(pkt)
	if err != nil {
		t.Fatalf("parseLongHeader: %v", err)
	}
	if len(rest) != 0 {
		t.Errorf("%d bytes left over, want none — a Retry cannot be coalesced", len(rest))
	}
	if h.Type != packetRetry {
		t.Fatalf("type = %d, want PacketRetry", h.Type)
	}
	if string(h.DCID) != string(dcid) || string(h.SCID) != string(newSCID) {
		t.Fatalf("DCID/SCID = %q/%q, want %q/%q", h.DCID, h.SCID, dcid, newSCID)
	}
	if string(h.Token) != "a-token" {
		t.Errorf("token = %q, want %q", h.Token, "a-token")
	}
	if !verifyRetryTag(odcid, h.Raw) {
		t.Error("the Retry's own integrity tag did not verify against the odcid it was built for")
	}
	if verifyRetryTag([]byte("wrong-odcid"), h.Raw) {
		t.Error("the Retry's tag verified against the wrong odcid")
	}
}

// A Retry token admits one connection for as long as it verifies: at the
// instant verifyRetryToken judged the token by, consumeRetryToken refuses a
// replay of it until the token's own expiry. The instants are passed in, so
// no case waits on the real clock. Two ways to lose that: an entry swept
// before its token expires, where a replay verified a millisecond before
// expiry is admitted a second time; and an entry kept a TTL from its
// admission rather than until the token's own expiry, which a token
// outlives once the wall clock is set back after its issue — read younger
// than it is, the same as a token stamped ahead, which is how the test
// builds it. The test calls both functions itself, with the same instant;
// it does not check that handleRetryFlow takes one reading of its clock
// for the two: a second reading there would leave it green.
func TestARetryTokenAdmitsOneConnection(t *testing.T) {
	key := [32]byte{1}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}
	const ttl = defaultRetryTokenTTL
	admits := func(issued time.Time) func(now time.Time) bool {
		l := &Listener{
			lcfg:  &ListenerConfig{Advanced: AdvancedListenerConfig{RetryTokenTTL: ttl}},
			spent: spentTokens{max: 16},
		}
		token := appendRetryTokenAt(nil, key, issued, peer, []byte("odcid"), []byte("scid"))
		return func(now time.Time) bool {
			rt, err := verifyRetryToken(token, key, ttl, peer, now)
			return err == nil && l.consumeRetryToken(&rt, now)
		}
	}

	t.Run("replayed a millisecond before it expires", func(t *testing.T) {
		issued := time.Now().Add(-ttl) // expired already on the real clock
		admitted := admits(issued)
		if !admitted(issued) {
			t.Fatal("setup: a fresh token was not admitted")
		}
		expires := time.UnixMilli(issued.UnixMilli()).Add(ttl)
		if admitted(expires.Add(-time.Millisecond)) {
			t.Error("a replay verified a millisecond before the token expires was admitted a second time")
		}
	})

	t.Run("replayed after the clock was set back", func(t *testing.T) {
		// Stamped one TTL ahead, the most a token from the future is
		// accepted at: it expires two TTLs from now, and the replay comes
		// past one TTL after the admission, before that expiry.
		now := time.Now()
		admitted := admits(now.Add(ttl))
		if !admitted(now) {
			t.Fatal("setup: a fresh token was not admitted")
		}
		later := ttl + ttl/2
		if admitted(now.Add(later)) {
			t.Errorf("a token still valid was admitted a second time, %v after the first", later)
		}
	})
}
