package quic

import (
	"crypto/tls"
	"testing"
)

// RFC 9001 §6.6: the packets that fail authentication are counted "during
// the lifetime of a connection", "across all keys" — not per level. A
// forgery at the Initial level and one under 1-RTT keys add up, and the
// one that crosses the integrity limit of the AEAD it was tried under
// closes the connection with AEAD_LIMIT_REACHED, whichever level it came
// at. Both levels here use AES-128-GCM, whose limit is 2^52.
func TestFailedOpensAddUpAcrossLevels(t *testing.T) {
	c, _ := newKeyedConn(t)
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	limit := c.spaces[spaceInitial].opener.k.intLimit
	c.failedOpens = limit - 2
	c.mu.Unlock()

	// One forgery at the Initial level: the count is one short of the limit.
	if err := c.receive(syntheticInitial(t, []byte("scid0000"), []byte("attacker")), c.peer); err != nil {
		t.Fatalf("the Initial forgery one short of the limit ended the connection: %v", err)
	}
	// One under 1-RTT keys the peer does not hold: the limit is reached.
	forger, err := newSealerSuite([]byte("not the peer's secret, thirty-two"), aes128Suite)
	if err != nil {
		t.Fatal(err)
	}
	err = c.receive(shortPacket(t, forger, 0, []byte("scid0000"), 7, []byte{framePing}), c.peer)
	if err == nil {
		t.Fatal("the 1-RTT forgery that crossed the connection-wide limit was tolerated: the count is per level")
	}
	if code := closeCodeFor(c.Err()); code != transportAEADLimitReached {
		t.Errorf("the close carries code %#x, want AEAD_LIMIT_REACHED (0x0f)", code)
	}
}

// RFC 9001 §6.6: the integrity limit is the selected AEAD's, whichever key
// the refused packet was tried under. Once the handshake has settled on
// ChaCha20-Poly1305 (2^36), a forged Initial — always AES-128-GCM, whose own
// limit is 2^52 — counts against the ChaCha20-Poly1305 one.
func TestIntegrityLimitIsTheSelectedSuitesForAnInitial(t *testing.T) {
	c := newConn(&fuzzSink{addr: "intlimit:self"}, fakeFuzzAddr("intlimit:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	sec, err := initialSecrets([]byte("hs-secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_CHACHA20_POLY1305_SHA256, sec.Server, false); err != nil {
		t.Fatal(err)
	}
	chacha, err := suiteFor(tls.TLS_CHACHA20_POLY1305_SHA256)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.failedOpens = chacha.intLimit - 1
	c.mu.Unlock()

	if err := c.receive(syntheticInitial(t, []byte("scid0000"), []byte("attacker")), c.peer); err == nil {
		t.Fatal("a forged Initial past the selected suite's integrity limit was tolerated")
	}
	if code := closeCodeFor(c.Err()); code != transportAEADLimitReached {
		t.Errorf("the close carries code %#x, want AEAD_LIMIT_REACHED (0x0f)", code)
	}
}
