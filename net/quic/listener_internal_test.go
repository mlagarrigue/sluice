package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// syntheticInitial builds a datagram that parses as an Initial long-header
// packet but does not decrypt — its payload is noise under no key. Padded
// to 1200 bytes so it clears the §14.1 size check and fails exactly at the
// decrypt check the listener now runs before spending anything on it.
func syntheticInitial(t *testing.T, dcid, scid []byte) []byte {
	t.Helper()
	var b []byte
	b = append(b, 0xc0)       // long header, fixed bit, type Initial, pnLen 1
	b = append(b, 0, 0, 0, 1) // version 1
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	b = varint.Append(b, 0)       // token length
	payload := make([]byte, 1180) // pn (1) + noise; enough to pass 1200 as a datagram
	b = varint.Append(b, uint64(len(payload)))
	return append(b, payload...)
}

// sealedClientInitial builds what a real client's first datagram looks like
// to a listener: an Initial sealed under the keys its own destination
// identifier derives, carrying a PING, padded to the full 1200 bytes. The
// connection it spawns never finishes a handshake — the tests below don't
// need it to — but it decrypts, which is now the price of spawning one.
func sealedClientInitial(tb testing.TB, dcid, scid []byte) []byte {
	tb.Helper()
	return sealedClientInitialWithToken(tb, dcid, scid, nil)
}

// sealedClientInitialWithToken is sealedClientInitial carrying a token, the
// shape of a client's second Initial after a Retry.
func sealedClientInitialWithToken(tb testing.TB, dcid, scid, token []byte) []byte {
	tb.Helper()
	return sealedClientInitialFirstByte(tb, 0xc0, dcid, scid, token)
}

// sealedClientInitialFirstByte is sealedClientInitialWithToken with the
// high nibble of the first byte chosen by the caller — 0xc0 for a client's
// real Initial, 0xcc for one with the reserved bits set.
func sealedClientInitialFirstByte(tb testing.TB, first byte, dcid, scid, token []byte) []byte {
	tb.Helper()
	secrets, err := initialSecrets(dcid)
	if err != nil {
		tb.Fatal(err)
	}
	sealer, err := newPacketSealer(secrets.Client)
	if err != nil {
		tb.Fatal(err)
	}
	const pnLen = 4
	var header []byte
	header = append(header, first|byte(packetInitial)<<4|byte(pnLen-1))
	header = append(header, 0, 0, 0, 1) // version 1
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = varint.Append(header, uint64(len(token)))
	header = append(header, token...)
	payload := []byte{framePing}
	if pad := initialPadding(len(header), pnLen, len(payload)); pad > 0 {
		payload = append(payload, make([]byte, pad)...)
	}
	header = varint.Append(header, uint64(pnLen+len(payload)+16))
	pnOffset := len(header)
	header = append(header, 0, 0, 0, 0) // packet number 0
	pkt, err := sealer.Seal(nil, header, payload, 0, pnOffset, pnLen)
	if err != nil {
		tb.Fatal(err)
	}
	return pkt
}

// A client whose first Initial got no answer in time retransmits it — same
// bytes, same original destination identifier. The listener must route the
// duplicate to the connection attempt it already has, not mint a second one
// for the same client.
func TestListenerRetransmittedInitialDoesNotDuplicateTheConnection(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	dg := sealedClientInitial(t, []byte("odcid-aa"), []byte("cscid-bb"))

	l.dispatch(append([]byte(nil), dg...), from, l.pc, 0)
	l.dispatch(append([]byte(nil), dg...), from, l.pc, 0)

	l.mu.Lock()
	pending := len(l.pendingConns)
	entries := len(l.byDCID)
	l.mu.Unlock()
	if pending != 1 {
		t.Errorf("%d connection attempts for one retransmitted Initial, want 1", pending)
	}
	// One attempt holds two routing keys: its own scid and the client's
	// original identifier.
	if entries != 2 {
		t.Errorf("%d demux entries, want 2 (scid + odcid) for a single attempt", entries)
	}
}

// An Initial that does not decrypt under its own identifier's keys earns
// nothing: no connection, no table entry, no goroutines held for the 10 s
// handshake deadline. Before this check, ~50 KB/s of spoofed-source noise
// kept all MaxPendingConns slots permanently full.
func TestListenerDiscardsAnInitialThatDoesNotDecrypt(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	l.dispatch(syntheticInitial(t, []byte("odcid-aa"), []byte("cscid-bb")), from, l.pc, 0)

	l.mu.Lock()
	pending, entries := len(l.pendingConns), len(l.byDCID)
	l.mu.Unlock()
	if pending != 0 || entries != 0 {
		t.Errorf("an undecryptable Initial created state: %d pending, %d demux entries", pending, entries)
	}
	if l.DiscardedPackets() == 0 {
		t.Error("the refusal was not counted")
	}
}

// RFC 9000 §14.1: an Initial in a datagram under 1200 bytes is discarded —
// even one that decrypts. A real client always pads; answering a small one
// (with a Retry, above all) is a stateless amplifier aimed at the spoofed
// source.
func TestListenerDiscardsSmallInitialDatagrams(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{AlwaysRetry: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()

	// A sealed Initial, genuinely decryptable, just not padded: the sealed
	// packet without its PADDING would be well under 200 bytes, so build
	// one by trimming the construction — a 1-byte-payload seal.
	dg := sealedSmallInitial(t, []byte("odcid-aa"), []byte("cscid-bb"))
	if len(dg) >= 1200 {
		t.Fatalf("the test datagram is %d bytes; it must be under 1200 to prove anything", len(dg))
	}
	l.dispatch(dg, clientPC.LocalAddr(), l.pc, 0)

	l.mu.Lock()
	pending := len(l.pendingConns)
	l.mu.Unlock()
	if pending != 0 {
		t.Errorf("a sub-1200 Initial created %d connection attempts", pending)
	}
	// No Retry comes back either: with AlwaysRetry on, this used to be a
	// ~3x reflection toward the spoofed source.
	if err := clientPC.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	if n, _, err := clientPC.ReadFrom(buf); err == nil {
		t.Errorf("a %d-byte answer came back for a sub-1200 Initial", n)
	}
}

// statelessCloseCodes opens every Initial among writes under the server
// keys dcid derives (what a stateless close is sealed with) and returns the
// transport code of each CONNECTION_CLOSE found — empty when the listener
// answered with anything else, or nothing.
func statelessCloseCodes(tb testing.TB, writes [][]byte, dcid []byte) []uint64 {
	tb.Helper()
	secrets, err := initialSecrets(dcid)
	if err != nil {
		tb.Fatal(err)
	}
	opener, err := newPacketOpener(secrets.Server)
	if err != nil {
		tb.Fatal(err)
	}
	var codes []uint64
	for _, w := range writes {
		h, _, err := parseLongHeader(w)
		if err != nil || h.Type != packetInitial {
			continue
		}
		opened, _, err := opener.Open(h.Raw, h.PNOffset, 0)
		if err != nil {
			continue
		}
		frames, err := parseFrames(nil, opened)
		if err != nil {
			tb.Fatal(err)
		}
		for _, f := range frames {
			if f.Type == frameConnectionClose {
				codes = append(codes, f.value)
			}
		}
	}
	return codes
}

// RFC 9000 §8.1.3: a token this listener's key never signed — a NEW_TOKEN
// from another server of the same name, or a Retry token from a listener
// since restarted — proves nothing and is not an error either: the client
// is unvalidated, which with the Retry flow on means a Retry, not the
// INVALID_TOKEN close §8.1.2 reserves for a Retry token this listener
// issued and cannot accept.
func TestForeignTokenIsAnsweredWithARetry(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{AlwaysRetry: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	from := fakeFuzzAddr("client:foreign")
	dcid, scid := []byte("dst-cid1"), []byte("src-cid1")

	// Genuinely encoded, same shape, same address — under another key.
	other, err := newRetryTokenKey()
	if err != nil {
		t.Fatal(err)
	}
	foreign := appendRetryToken(nil, other, from, []byte("orig-dst"), dcid)
	l.dispatch(sealedClientInitialWithToken(t, dcid, scid, foreign), from, l.pc, 0)

	writes := pc.taken()
	if len(writes) != 1 {
		t.Fatalf("the listener wrote %d datagrams for a foreign token, want one Retry", len(writes))
	}
	if h, _, err := parseLongHeader(writes[0]); err != nil || h.Type != packetRetry {
		t.Errorf("the answer is %v (type %d), want a Retry", err, h.Type)
	}
	if codes := statelessCloseCodes(t, writes, dcid); len(codes) != 0 {
		t.Errorf("a foreign token was closed with %v; §8.1.3 wants the client treated as unvalidated", codes)
	}

	// The witness: the same token under this listener's key but for another
	// address is a Retry token this listener issued and cannot accept —
	// INVALID_TOKEN (§8.1.2), as before.
	elsewhere := appendRetryToken(nil, l.lcfg.Advanced.RetryTokenKey.value(), fakeFuzzAddr("client:other"), []byte("orig-dst"), dcid)
	l.dispatch(sealedClientInitialWithToken(t, dcid, scid, elsewhere), from, l.pc, 0)
	if codes := statelessCloseCodes(t, pc.taken(), dcid); len(codes) != 1 || codes[0] != transportInvalidToken {
		t.Errorf("this listener's token for another address got %v, want one INVALID_TOKEN close", codes)
	}
}

// Without the Retry flow, the same foreign token leaves the client exactly
// where a tokenless one stands: admitted on the direct path, under the
// amplification limit, and never closed for it.
func TestForeignTokenStartsAConnectionWithoutRetry(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	from := fakeFuzzAddr("client:foreign")
	dcid, scid := []byte("dst-cid2"), []byte("src-cid2")

	other, err := newRetryTokenKey()
	if err != nil {
		t.Fatal(err)
	}
	foreign := appendRetryToken(nil, other, from, []byte("orig-dst"), dcid)
	l.dispatch(sealedClientInitialWithToken(t, dcid, scid, foreign), from, l.pc, 0)

	l.mu.Lock()
	pending := len(l.pendingConns)
	c := l.byDCID[string(dcid)]
	l.mu.Unlock()
	if pending != 1 || c == nil {
		t.Fatalf("a foreign token started %d connection attempts (routed: %v), want one on the direct path", pending, c != nil)
	}
	if !c.amplActive {
		t.Error("the connection a foreign token started is exempt from the amplification limit; it proved nothing")
	}
	if codes := statelessCloseCodes(t, pc.taken(), dcid); len(codes) != 0 {
		t.Errorf("a foreign token was closed with %v on the direct path", codes)
	}
}

// RFC 9000 §8.1.4: a Retry token admits one connection. Once that
// connection is forgotten — its identifiers free again, most of the token's
// TTL still ahead — the same token from the same address is answered with
// INVALID_TOKEN (§8.1.2: the client holds a Retry token and accepts no
// other), not with a second connection that skipped the round trip.
func TestRetryTokenIsConsumedWithItsConnection(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{AlwaysRetry: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	from := fakeFuzzAddr("client:replay")
	scid := []byte("src-cid3")

	// The Retry flow, as a client would walk it: a tokenless Initial, the
	// Retry it earns, and the second Initial echoing the token under the
	// identifier the Retry chose.
	l.dispatch(sealedClientInitial(t, []byte("dst-cid3"), scid), from, l.pc, 0)
	writes := pc.taken()
	if len(writes) != 1 {
		t.Fatalf("the listener wrote %d datagrams for a first Initial, want one Retry", len(writes))
	}
	retry, _, err := parseLongHeader(writes[0])
	if err != nil || retry.Type != packetRetry {
		t.Fatalf("the answer is %v (type %d), want a Retry", err, retry.Type)
	}
	newSCID, token := retry.SCID, retry.Token
	second := sealedClientInitialWithToken(t, newSCID, scid, token)
	l.dispatch(second, from, l.pc, 0)

	l.mu.Lock()
	c := l.byDCID[string(newSCID)]
	l.mu.Unlock()
	if c == nil {
		t.Fatal("the Initial echoing the token started no connection")
	}
	if c.amplActive {
		t.Error("the connection the token admitted still pays the amplification limit")
	}

	// The connection ends and is forgotten, as a failed handshake or a
	// finished closing period would leave it; the token has most of its
	// TTL left.
	_ = c.Close()
	l.forget(c)
	pc.taken()

	l.dispatch(second, from, l.pc, 0)
	l.mu.Lock()
	again := l.byDCID[string(newSCID)]
	l.mu.Unlock()
	if again != nil {
		t.Error("the same token opened a second connection from the same address")
	}
	if codes := statelessCloseCodes(t, pc.taken(), newSCID); len(codes) != 1 || codes[0] != transportInvalidToken {
		t.Errorf("the replayed token got %v, want one INVALID_TOKEN close", codes)
	}
}

// Past half of MaxPendingConns, a tokenless Initial gets a stateless Retry
// instead of a connection: the remaining slots are kept for addresses that
// prove themselves across the extra round trip.
func TestListenerRetriesPastThePendingHighWaterMark(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{MaxPendingConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Fill the table to the mark (2/2 = 1) with one genuine attempt.
	first := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	l.dispatch(sealedClientInitial(t, []byte("odcid-aa"), []byte("cscid-bb")), first, l.pc, 0)
	l.mu.Lock()
	pending := len(l.pendingConns)
	l.mu.Unlock()
	if pending != 1 {
		t.Fatalf("the priming attempt left %d pending connections, want 1", pending)
	}

	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()
	l.dispatch(sealedClientInitial(t, []byte("odcid-cc"), []byte("cscid-dd")), clientPC.LocalAddr(), l.pc, 0)

	l.mu.Lock()
	pending = len(l.pendingConns)
	l.mu.Unlock()
	if pending != 1 {
		t.Errorf("past the high-water mark, a tokenless Initial still created a connection (%d pending)", pending)
	}
	if err := clientPC.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := clientPC.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no Retry came back: %v", err)
	}
	if buf[0]&0xf0 != 0xf0 {
		t.Errorf("the answer's first byte is %#x, want a Retry long header", buf[0])
	}
	_ = n
}

// sealedSmallInitial is sealedClientInitial without the §14.1 padding — the
// shape a forged minimal Initial takes.
func sealedSmallInitial(t *testing.T, dcid, scid []byte) []byte {
	t.Helper()
	secrets, err := initialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(secrets.Client)
	if err != nil {
		t.Fatal(err)
	}
	const pnLen = 4
	var header []byte
	header = append(header, 0xc0|byte(packetInitial)<<4|byte(pnLen-1))
	header = append(header, 0, 0, 0, 1)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = varint.Append(header, 0)
	payload := make([]byte, 16) // PING plus a little padding; nowhere near 1200
	payload[0] = framePing
	header = varint.Append(header, uint64(pnLen+len(payload)+16))
	pnOffset := len(header)
	header = append(header, 0, 0, 0, 0)
	pkt, err := sealer.Seal(nil, header, payload, 0, pnOffset, pnLen)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// The RFC 9000 §8.1 arithmetic at its enforcement point: an unvalidated
// connection's sends stop silently at three times what was received, and
// flow again once the address validates.
func TestAmplificationLimitBlocksUnvalidatedSends(t *testing.T) {
	serverPC, clientPC := newLoopbackPair(t)

	c := newConn(serverPC, clientPC.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.amplActive = true
	c.amplRecv = 1200 // one client Initial's worth
	payload := make([]byte, 900)
	for range 8 {
		if err := c.sendPacketLocked(spaceInitial, payload, sendOpts{noRetrans: true}); err != nil {
			c.mu.Unlock()
			t.Fatal(err)
		}
	}
	blockedAt := c.amplSent
	if blockedAt > 3*c.amplRecv {
		c.mu.Unlock()
		t.Fatalf("amplSent = %d, over the 3x limit of %d", blockedAt, 3*c.amplRecv)
	}
	if blockedAt == 0 {
		c.mu.Unlock()
		t.Fatal("nothing was sent at all — the limit should allow up to 3x, not 0")
	}
	// Address validated: the limit stops applying and sends flow again.
	c.amplActive = false
	if err := c.sendPacketLocked(spaceInitial, payload, sendOpts{noRetrans: true}); err != nil {
		c.mu.Unlock()
		t.Fatal(err)
	}
	after := c.amplSent
	c.mu.Unlock()

	if after != blockedAt {
		t.Errorf("amplSent moved from %d to %d after validation — accounting should have stopped", blockedAt, after)
	}
}

// End to end over one shared socket, watched from inside: by the time a
// connection reaches Accept, its address is validated and the bytes it sent
// while unvalidated never exceeded three times what it had received.
func TestListenerValidatesTheAddressDuringTheHandshake(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	done := make(chan *Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(done)
			return
		}
		done <- c
	}()

	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	client, err := Dial(context.Background(), clientPC, pc.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	select {
	case c, ok := <-done:
		if !ok {
			t.Fatal("Accept failed")
		}
		c.mu.Lock()
		active, recvd, sentB := c.amplActive, c.amplRecv, c.amplSent
		c.mu.Unlock()
		if active {
			t.Error("the connection reached Accept with its address still unvalidated")
		}
		if sentB > 3*recvd {
			t.Errorf("while unvalidated, %d bytes went out against %d received — over the 3x limit", sentB, recvd)
		}
		if recvd == 0 || sentB == 0 {
			t.Errorf("amplRecv=%d amplSent=%d — the accounting never ran at all", recvd, sentB)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handshake never completed")
	}
}

// newLoopbackPair gives two real UDP sockets addressed at each other, for
// internal tests that need a Conn without a full handshake.
func newLoopbackPair(tb testing.TB) (a, b net.PacketConn) {
	tb.Helper()
	pa, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		tb.Fatal(err)
	}
	pb, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = pa.Close(); _ = pb.Close() })
	return pa, pb
}

// ServerTLSForTest and ClientTLSForTest are the package's one copy of the
// test TLS setup: a freshly minted self-signed certificate and the one suite
// this package protects packets with, which keeps a mismatch a refusal
// rather than a wrong key. Exported only in test builds, so the external
// quic_test package shares them instead of restating them.
func ServerTLSForTest(tb testing.TB) *tls.Config {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256},
		NextProtos:   []string{"h3"},
	}
}

func ClientTLSForTest() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // G402: a certificate this test minted
		MinVersion:         tls.VersionTLS13,
		CipherSuites:       []uint16{tls.TLS_AES_128_GCM_SHA256},
		NextProtos:         []string{"h3"},
		ServerName:         "127.0.0.1",
	}
}

// capturePC records what the listener writes, for tests that assert on the
// datagrams it answers with.
type capturePC struct {
	fuzzSink
	mu      sync.Mutex
	writes  [][]byte
	stopped chan struct{}
}

// ReadFrom blocks until Close so the listener's read loop can exit —
// fuzzSink's own ReadFrom parks forever and would hang Listener.Close.
func (c *capturePC) ReadFrom(p []byte) (int, net.Addr, error) {
	<-c.stopped
	return 0, nil, net.ErrClosed
}

func (c *capturePC) Close() error {
	select {
	case <-c.stopped:
	default:
		close(c.stopped)
	}
	return nil
}

func (c *capturePC) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}

func (c *capturePC) taken() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.writes
	c.writes = nil
	return w
}

// RFC 9000 §10.3: a short-header datagram naming an identifier nothing
// routes to is answered with a stateless reset — random-looking, smaller
// than its trigger, ending in the token the identifier derives — so a
// client holding state for a connection this listener lost learns now
// rather than at its idle timeout. Rate-limited, and never for triggers
// too small to answer without a loop.
func TestListenerSendsStatelessResetForUnknownShortHeader(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	from := fakeFuzzAddr("client:lost")

	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	trigger := make([]byte, 60)
	trigger[0] = 0x40
	copy(trigger[1:], dcid)
	l.dispatch(append([]byte(nil), trigger...), from, l.pc, 0)

	writes := pc.taken()
	if len(writes) != 1 {
		t.Fatalf("the listener wrote %d datagrams, want 1 reset", len(writes))
	}
	reset := writes[0]
	if len(reset) < 21 || len(reset) >= len(trigger) {
		t.Errorf("a %d-byte reset for a %d-byte trigger violates §10.3's size rules", len(reset), len(trigger))
	}
	if reset[0]&0xc0 != 0x40 {
		t.Errorf("reset first byte %#x does not have the short-header shape", reset[0])
	}
	want := l.resetTokenFor(dcid)
	if !bytes.Equal(reset[len(reset)-16:], want[:]) {
		t.Error("the reset does not end in the trigger identifier's token")
	}

	// Too small to answer without a possible loop: silence.
	l.dispatch(append([]byte(nil), trigger[:21]...), from, l.pc, 0)
	if got := pc.taken(); len(got) != 0 {
		t.Errorf("a 21-byte trigger was answered with %d datagrams, want none", len(got))
	}

	// The budget: within one window, emission stops at the cap.
	for range 3 * defaultResetsPerSecond {
		l.dispatch(append([]byte(nil), trigger...), from, l.pc, 0)
	}
	if got := len(pc.taken()); got > defaultResetsPerSecond {
		t.Errorf("%d resets in one window, over the %d budget", got, defaultResetsPerSecond)
	}
}

// One source address gets a share of the stateless reset budget, not all
// of it: a sender spraying unknown identifiers must not leave every other
// client whose connection was lost to wait out its idle timeout. The share
// is per IP — varying the port buys nothing.
func TestStatelessResetBudgetIsPerSource(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	trigger := make([]byte, 60)
	trigger[0] = 0x40
	copy(trigger[1:], []byte{1, 2, 3, 4, 5, 6, 7, 8})

	for port := range 3 * defaultResetsPerSecond {
		from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1000 + port}
		l.dispatch(append([]byte(nil), trigger...), from, l.pc, 0)
	}
	if got := len(pc.taken()); got != defaultResetsPerAddress {
		t.Errorf("one address drew %d resets in one window, want its share of %d", got, defaultResetsPerAddress)
	}

	other := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 443}
	l.dispatch(append([]byte(nil), trigger...), other, l.pc, 0)
	if got := len(pc.taken()); got != 1 {
		t.Errorf("another address drew %d resets after the first one's flood, want 1", got)
	}
}

// The budget is the operator's to set: a server restarting in front of
// many clients raises it to tell them sooner, one behind a NAT raises the
// per-address share. Here 3 in all and 2 per address — the third datagram
// from one address goes unanswered, and a second address spends the last.
func TestStatelessResetBudgetIsConfigured(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(),
		ListenerConfig{Advanced: AdvancedListenerConfig{StatelessResetsPerSecond: 3, StatelessResetsPerAddress: 2}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	trigger := make([]byte, 60)
	trigger[0] = 0x40
	copy(trigger[1:], []byte{1, 2, 3, 4, 5, 6, 7, 8})

	for port := range 5 {
		from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1000 + port}
		l.dispatch(append([]byte(nil), trigger...), from, l.pc, 0)
	}
	if got := len(pc.taken()); got != 2 {
		t.Errorf("one address drew %d resets, want the configured share of 2", got)
	}
	for i := range 3 {
		from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, byte(2+i)), Port: 443}
		l.dispatch(append([]byte(nil), trigger...), from, l.pc, 0)
	}
	if got := len(pc.taken()); got != 1 {
		t.Errorf("three more addresses drew %d resets, want the 1 left of a budget of 3", got)
	}

	if _, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13}, DefaultConfig(),
		ListenerConfig{Advanced: AdvancedListenerConfig{StatelessResetsPerSecond: -1}}); err == nil {
		t.Error("a negative reset budget was accepted")
	}
}

// erroringPC fails every read the way a broken socket does, counting the
// attempts, until closed.
type erroringPC struct {
	fuzzSink
	reads   atomic.Int64
	stopped chan struct{}
	once    sync.Once
}

func (p *erroringPC) ReadFrom([]byte) (int, net.Addr, error) {
	p.reads.Add(1)
	select {
	case <-p.stopped:
		return 0, nil, net.ErrClosed
	default:
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: syscall.ENOBUFS}
	}
}

func (p *erroringPC) Close() error {
	p.once.Do(func() { close(p.stopped) })
	return nil
}

// A socket whose every read fails used to spin the listener's read loop
// at full CPU. It now backs off like a connection's own read loop does,
// and Close still ends it promptly.
func TestListenerReadLoopBacksOffAPersistentError(t *testing.T) {
	pc := &erroringPC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a few failed reads", func() bool { return pc.reads.Load() >= 5 })
	start := time.Now()
	window := 100 * time.Millisecond
	before := pc.reads.Load()
	for time.Since(start) < window {
		runtime.Gosched()
	}
	// 1 ms doubling: a handful of reads in 100 ms, where a spinning loop
	// makes hundreds of thousands.
	if n := pc.reads.Load() - before; n > 50 {
		t.Errorf("%d reads in %v of a persistently failing socket; the loop is spinning", n, window)
	}
	if got := l.ReadErrors(); got < 5 {
		t.Errorf("ReadErrors = %d; the failed reads were not counted", got)
	}
	// A failed read is not a datagram: counted among the discarded, a
	// socket failing every read hid in the count of malformed packets.
	if got := l.DiscardedPackets(); got != 0 {
		t.Errorf("DiscardedPackets = %d; the failed reads were counted as datagrams", got)
	}
	closed := make(chan struct{})
	go func() { _ = l.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited out the read loop's backoff")
	}
}

// forget deletes a connection's own demux keys through the per-connection
// index — every key it registered, whatever path registered it — and
// leaves alone a key the connection registered that now routes elsewhere.
func TestForgetUsesThePerConnectionIndex(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	a, b := &Conn{}, &Conn{}
	// Bare values with no state to end: Close ends every routed connection,
	// so b leaves the table before it, and a already did.
	defer func() { l.forget(b); _ = l.Close() }()
	l.mu.Lock()
	l.routeLocked("a-scid", a)
	l.routeLocked("shared", a) // a client-chosen first identifier...
	l.routeLocked("shared", b) // ...that another connection since took over
	l.routeLocked("b-scid", b)
	l.mu.Unlock()
	issued, err := l.addLocalCID(a)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := l.addLocalCID(a)
	if err != nil {
		t.Fatal(err)
	}
	l.removeLocalCID(retired)

	l.mu.Lock()
	keysA := len(l.keysOf[a])
	l.mu.Unlock()
	if keysA != 3 {
		t.Errorf("a's index holds %d keys after a retirement, want 3", keysA)
	}

	l.forget(a)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range []string{"a-scid", string(issued), string(retired)} {
		if _, ok := l.byDCID[k]; ok {
			t.Errorf("key %q survived forget", k)
		}
	}
	if l.byDCID["shared"] != b || l.byDCID["b-scid"] != b {
		t.Error("forget removed a key that routes to another connection")
	}
	if _, ok := l.keysOf[a]; ok {
		t.Error("the forgotten connection's index entry was kept")
	}
}

// BenchmarkListenerForget measures forgetting one connection out of a
// table holding many: proportional to the connection's own keys, not to
// the table, since every dispatch waits on the same lock.
func BenchmarkListenerForget(b *testing.B) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	l.mu.Lock()
	for i := range 10000 {
		other := &Conn{}
		l.routeLocked(strconv.Itoa(i)+"-0", other)
		l.routeLocked(strconv.Itoa(i)+"-1", other)
	}
	l.mu.Unlock()
	c := &Conn{}
	b.ReportAllocs()
	for b.Loop() {
		l.mu.Lock()
		l.routeLocked("mine-0", c)
		l.routeLocked("mine-1", c)
		l.mu.Unlock()
		l.forget(c)
	}
}

// One connection whose consumer stops draining — a stream callback applying
// back-pressure, as a slow ServeH3Conn handler does — must not freeze the
// listener's single dispatch loop, and with it every other connection and
// handshake on the socket.
func TestListenerSlowConnectionDoesNotFreezeOthers(t *testing.T) {
	spc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(spc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	addr := spc.LocalAddr()

	accepted := make(chan *Conn, 2)
	go func() {
		for range 2 {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() <-chan *Conn {
		out := make(chan *Conn, 1)
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := Dial(context.Background(), pc, addr, ClientTLSForTest(), DefaultConfig())
			if err != nil {
				t.Errorf("Dial: %v", err)
				close(out)
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			out <- c
		}()
		return out
	}
	recv := func(ch <-chan *Conn, what string) *Conn {
		t.Helper()
		select {
		case c, ok := <-ch:
			if !ok {
				t.Fatalf("%s: no connection", what)
			}
			return c
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: nothing after 10s — the listener appears frozen", what)
		}
		return nil
	}

	slowClient := recv(dial(), "slow client Dial")
	slowServer := recv(accepted, "slow server Accept")
	defer func() { _ = slowServer.Close() }()
	release := make(chan struct{})
	defer close(release) // runs before the Close above
	entered := make(chan struct{})
	var once sync.Once
	slowServer.OnStreamFrames(CreditOnDelivery, func([]Frame) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	})
	s, err := slowClient.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("stall")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow server's callback never ran")
	}

	// Its read goroutine is parked in the callback: datagrams naming its
	// identifier now fill its channel. Send well past the channel's
	// capacity — the content need not authenticate, routing is by
	// identifier alone.
	noise, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer noise.Close()
	before := l.DiscardedPackets()
	junk := append([]byte{0x40}, slowServer.scid...)
	junk = append(junk, make([]byte, 40)...)
	for range 4 * cap(slowServer.incoming) {
		if _, err := noise.WriteTo(junk, addr); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "the listener to shed datagrams the slow connection cannot take", func() bool {
		return l.DiscardedPackets() > before
	})

	// A second connection still handshakes and exchanges data.
	fastClient := recv(dial(), "second client Dial")
	fastServer := recv(accepted, "second server Accept")
	defer func() { _ = fastServer.Close() }()
	go func() {
		ss, err := fastServer.AcceptStream(t.Context())
		if err != nil {
			return
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(ss, buf); err != nil {
			return
		}
		_, _ = ss.Write(buf)
		_ = ss.CloseWrite()
	}()
	fs, err := fastClient.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(fs)
		got <- string(b)
	}()
	select {
	case g := <-got:
		if g != "hello" {
			t.Fatalf("echo = %q, want %q", g, "hello")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second connection's echo never came back")
	}
}

// BenchmarkListenerRefusedInitial measures the front door's cost for a
// decryptable Initial it refuses with a stateless CONNECTION_REFUSED: the
// decrypt check and the answer both need the Initial keys, which are
// derived once per Initial, not once per use.
func BenchmarkListenerRefusedInitial(b *testing.B) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	l.lcfg.MaxPendingConns = 0 // every Initial meets a full table
	dgram := sealedClientInitial(b, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 9, 9, 9})
	from := fakeFuzzAddr("client:refused")
	b.ReportAllocs()
	for b.Loop() {
		l.dispatch(dgram, from, l.pc, 0)
		pc.taken()
	}
}

// BenchmarkListenerRetriedInitial measures the front door's cost for a
// first Initial answered with a Retry: the decrypt check, then a token and
// a packet sealed under Retry's fixed key — the server's own Initial secret
// is never needed, and never derived.
func BenchmarkListenerRetriedInitial(b *testing.B) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{AlwaysRetry: true})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	dgram := sealedClientInitial(b, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 9, 9, 9})
	from := fakeFuzzAddr("client:retried")
	b.ReportAllocs()
	for b.Loop() {
		l.dispatch(dgram, from, l.pc, 0)
		pc.taken()
	}
}

// BenchmarkListenerUndecryptableInitial measures what a flood of noise
// shaped like Initials costs: a full key schedule for the client's
// direction and one failed decrypt per datagram, nothing more.
func BenchmarkListenerUndecryptableInitial(b *testing.B) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	dgram := sealedClientInitial(b, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 9, 9, 9})
	dgram[len(dgram)-1] ^= 0xff // the tag no longer matches
	from := fakeFuzzAddr("client:noise")
	before := l.DiscardedPackets()
	l.dispatch(dgram, from, l.pc, 0)
	if l.DiscardedPackets() != before+1 || len(pc.taken()) != 0 {
		b.Fatal("the corrupted Initial was not refused silently")
	}
	b.ReportAllocs()
	for b.Loop() {
		l.dispatch(dgram, from, l.pc, 0)
	}
}

// The listener expands the server's direction of the Initial keys only on
// the one refusal that seals under it: never for noise shaped like an
// Initial, whatever room the table has, never for a Retry, and once — not
// twice — for the CONNECTION_REFUSED a full table answers. The three
// benchmarks above measure what that saves; this counts it, so moving the
// expansion back to the head of the path turns it red.
func TestListenerExpandsTheServerKeyOnlyToSeal(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	initial, err := extractInitial(dcid)
	if err != nil {
		t.Fatal(err)
	}
	sealed := sealedClientInitial(t, dcid, []byte{9, 9, 9, 9})
	noise := append([]byte(nil), sealed...)
	noise[len(noise)-1] ^= 0xff // the tag no longer matches
	for _, tc := range []struct {
		name      string
		lcfg      ListenerConfig
		full      bool
		dgram     []byte
		expanded  int64
		answers   int
		discarded uint64
	}{
		{"noise", ListenerConfig{}, false, noise, 0, 0, 1},
		{"noise on a full table", ListenerConfig{}, true, noise, 0, 0, 1},
		{"retried", ListenerConfig{AlwaysRetry: true}, false, sealed, 0, 1, 0},
		{"refused on a full table", ListenerConfig{}, true, sealed, 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
			l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), tc.lcfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			if tc.full {
				l.lcfg.MaxPendingConns = 0
			}
			var n atomic.Int64
			seen := func(secret []byte, label string) {
				if label == "server in" && bytes.Equal(secret, initial) {
					n.Add(1)
				}
			}
			expansionSeen.Store(&seen)
			l.dispatch(tc.dgram, fakeFuzzAddr("client:"+tc.name), l.pc, 0)
			expansionSeen.Store(nil)
			if got := n.Load(); got != tc.expanded {
				t.Errorf("the server's Initial secret was expanded %d times, want %d", got, tc.expanded)
			}
			if got := len(pc.taken()); got != tc.answers {
				t.Errorf("%d answers sent, want %d", got, tc.answers)
			}
			if got := l.DiscardedPackets(); got != tc.discarded {
				t.Errorf("DiscardedPackets = %d, want %d", got, tc.discarded)
			}
		})
	}
}

// A connection whose read loop is busy for a moment must not lose the burst
// a large response draws back: the listener queues up to connQueueLen
// datagrams before it drops. A queue of 8 dropped this burst and stalled
// each affected request for a client PTO.
func TestListenerQueuesABurstForABusyConnection(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// A connection nothing reads: every datagram routed to it stays queued.
	c := &Conn{scid: bytes.Repeat([]byte{0xab}, listenerCIDLen)}
	if err := l.prepareConn(c); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.routeLocked(string(c.scid), c)
	l.mu.Unlock()
	defer l.forget(c)

	const burst = 32 // what a 64 KiB HTTP/3 response drew back, measured
	dg := append([]byte{0x40}, c.scid...)
	dg = append(dg, make([]byte, 40)...)
	before := l.DiscardedPackets()
	for range burst {
		l.dispatch(append([]byte(nil), dg...), pc.LocalAddr(), l.pc, 0)
	}
	if n := l.DiscardedPackets() - before; n != 0 {
		t.Errorf("the listener dropped %d of a %d-datagram burst", n, burst)
	}
	if n := len(c.incoming); n != burst {
		t.Errorf("%d datagrams queued, want %d", n, burst)
	}
}

// A handshake that never completes is closed at HandshakeTimeout and holds
// its pending slot until its closing period ends, no longer. The control,
// with the timeout unset, is still mid-handshake then: the client's default
// is what bounds it.
func TestHandshakeTimeoutFreesThePendingSlot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		closed  bool
	}{
		{"a timeout of 200 ms", 200 * time.Millisecond, true},
		{"control: the default", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
				l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{HandshakeTimeout: tc.timeout})
				if err != nil {
					t.Fatal(err)
				}
				defer time.Sleep(maxClosingPeriod) // Close's own closing period
				defer l.Close()

				from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5556}
				l.dispatch(sealedClientInitial(t, []byte("odcid-ht"), []byte("cscid-ht")), from, l.pc, 0)
				var c *Conn
				l.mu.Lock()
				for c = range l.pendingConns {
				}
				l.mu.Unlock()
				if c == nil {
					t.Fatal("no pending connection right after the Initial")
				}
				time.Sleep(201 * time.Millisecond)
				synctest.Wait()
				if got := isClosed(c); got != tc.closed || pendingCount(l) != 1 {
					t.Errorf("200 ms in: closed %v with %d pending slots held, want %v and 1", got, pendingCount(l), tc.closed)
				}
				c.mu.Lock()
				period := c.closingPeriodLocked()
				c.mu.Unlock()
				time.Sleep(period)
				synctest.Wait()
				want := 1
				if tc.closed {
					want = 0
				}
				if got := pendingCount(l); got != want {
					t.Errorf("%v later: %d pending slots held, want %d", period, got, want)
				}
			})
		})
	}
	if _, err := NewListener(nil, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{HandshakeTimeout: -time.Second}); err == nil {
		t.Error("NewListener accepted a negative HandshakeTimeout")
	}
}

// capRefusesTheSecondDial checks one admission bound end to end: a listener
// under lcfg admits one connection, refuses the next from the same loopback
// address with CONNECTION_REFUSED, and admits again once the first is gone
// and the listener has forgotten it.
func capRefusesTheSecondDial(t *testing.T, lcfg ListenerConfig) {
	t.Helper()
	spc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(spc, ServerTLSForTest(t), DefaultConfig(), lcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	dial := func() (*Conn, error) {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		return Dial(context.Background(), pc, spc.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	}

	first, err := dial()
	if err != nil {
		t.Fatalf("the first Dial under the cap: %v", err)
	}
	// The client's Dial returns on its own handshake; the server proves the
	// address when the client's Finished reaches it, a moment later. Until
	// then the first connection does not count against MaxConnsPerIP — an
	// Initial past the bound is sent a Retry and admitted with its token
	// (ListenerConfig.MaxConnsPerIP) — so the second Dial waits for it.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		l.mu.Lock()
		unproven := len(l.unvalidated)
		l.mu.Unlock()
		if unproven == 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("the first connection's handshake never completed on the server")
		}
	}
	start := time.Now()
	second, err := dial()
	if err == nil {
		_ = second.Close()
		t.Fatal("the second Dial got a connection; the cap is 1")
	}
	if ce, ok := errors.AsType[*ConnectionError](err); !ok || ce.Application || ce.Code != transportConnectionRefused {
		t.Fatalf("the second Dial failed with %v; want CONNECTION_REFUSED (0x2) during the handshake", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the refusal took %v to reach the client", elapsed)
	}

	// Closing the first lets the listener forget it, which gives the
	// slot back — to the total and to the address alike — once the server's
	// closing period of three PTOs has run. On Windows no loopback round
	// trip is sampled, the clock being coarser than it, so that period runs
	// on the initial RTT's PTO: about three seconds.
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		carried, perIP := len(l.keysOf), len(l.connsByIP)
		l.mu.Unlock()
		if carried == 0 && perIP == 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("5 s after the close the listener still carries %d connections, %d addresses", carried, perIP)
		}
		time.Sleep(10 * time.Millisecond)
	}
	third, err := dial()
	if err != nil {
		t.Fatalf("the Dial after the first closed: %v", err)
	}
	_ = third.Close()
}

// MaxConns bounds what the listener carries in total, accepted connections
// included — the pending table alone would have let the second one in.
func TestMaxConnsRefusesBeyondTheCap(t *testing.T) {
	capRefusesTheSecondDial(t, ListenerConfig{MaxConns: 1})
	if _, err := NewListener(nil, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{MaxConns: -1}); err == nil {
		t.Error("NewListener accepted a negative MaxConns")
	}
}

// MaxConnsPerIP applies the same bound per source prefix: ports differ
// between the two dials, and an IPv4-mapped IPv6 address counts with its
// IPv4 form. Two IPv4 addresses stay apart, two IPv6 addresses of one /64
// share a key, and the next /64 has its own. (Proving the second address is
// admitted end to end is TestMaxConnsPerIPCountsEachFamilyApart's.)
func TestMaxConnsPerIPCountsBySourcePrefix(t *testing.T) {
	capRefusesTheSecondDial(t, ListenerConfig{MaxConnsPerIP: 1})
	if _, err := NewListener(nil, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{MaxConnsPerIP: -1}); err == nil {
		t.Error("NewListener accepted a negative MaxConnsPerIP")
	}

	lcfg, err := ListenerConfig{}.resolve()
	if err != nil {
		t.Fatal(err)
	}
	l := &Listener{lcfg: &lcfg}
	key := func(ip string, port int) string { return l.connKey(&net.UDPAddr{IP: net.ParseIP(ip), Port: port}) }
	v4a, v4b := key("127.0.0.1", 1000), key("127.0.0.1", 2000)
	mapped, other := key("::ffff:127.0.0.1", 3000), key("127.0.0.2", 1000)
	if v4a != v4b {
		t.Errorf("two ports of one address key apart: %q vs %q", v4a, v4b)
	}
	if v4a != mapped {
		t.Errorf("an IPv4-mapped address keys apart from its IPv4 form: %q vs %q", mapped, v4a)
	}
	if v4a == other {
		t.Errorf("two addresses share the key %q", v4a)
	}
	if a, b := key("2001:db8:0:1::1", 1000), key("2001:db8:0:1:ffff::1", 1000); a != b {
		t.Errorf("two addresses of one /64 key apart: %q vs %q", a, b)
	}
	if a, b := key("2001:db8:0:1::1", 1000), key("2001:db8:0:2::1", 1000); a == b {
		t.Errorf("two neighbouring /64 share the key %q", a)
	}
}

// textAddr is the address a PacketConn of the caller's own may read from: any
// net.Addr, not only a *net.UDPAddr.
type textAddr string

func (textAddr) Network() string  { return "custom" }
func (a textAddr) String() string { return string(a) }

// An IP address counts the same whatever net.Addr carries it, for
// MaxConnsPerIP and for the stateless reset budget: an address that was not a
// *net.UDPAddr was counted by its whole text, port included, so a peer had
// a fresh count at each port. What is not an IP address keeps its text.
func TestAnAddressCountsTheSameInAnyNetAddr(t *testing.T) {
	lcfg, err := ListenerConfig{}.resolve()
	if err != nil {
		t.Fatal(err)
	}
	l := &Listener{lcfg: &lcfg}
	for _, tc := range []struct {
		text string
		udp  *net.UDPAddr
	}{
		{"192.0.2.1:1000", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}},
		{"192.0.2.1:2000", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}},
		{"[::ffff:192.0.2.1]:1000", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}},
		{"[2001:db8:0:1::1]:1000", &net.UDPAddr{IP: net.ParseIP("2001:db8:0:1::1"), Port: 1}},
		{"[fe80::1%eth0]:1000", &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 1}},
		{"192.0.2.1", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}},
	} {
		if got, want := l.connKey(textAddr(tc.text)), l.connKey(tc.udp); got != want {
			t.Errorf("connKey(%s) = %q, want the *net.UDPAddr's %q", tc.text, got, want)
		}
		if got, want := sourceIP(textAddr(tc.text)), sourceIP(tc.udp); got != want {
			t.Errorf("sourceIP(%s) = %q, want the *net.UDPAddr's %q", tc.text, got, want)
		}
	}
	if a, b := l.connKey(textAddr("[2001:db8:0:1::1]:1000")), l.connKey(textAddr("[2001:db8:0:1:ffff::1]:1000")); a != b {
		t.Errorf("two addresses of one /64 key apart: %q vs %q", a, b)
	}
	for _, text := range []string{"pipe:7", "host.example:1000", ""} {
		if got, src := l.connKey(textAddr(text)), sourceIP(textAddr(text)); got != text || src != text {
			t.Errorf("%q, no IP address, keys as %q and %q, want its text", text, got, src)
		}
	}
}

// On a dual-stack socket 127.0.0.1 arrives IPv4-mapped and ::1 as IPv6: the
// two are different peers and each gets its own MaxConnsPerIP, while a
// second connection from 127.0.0.1 is still refused.
func TestMaxConnsPerIPCountsEachFamilyApart(t *testing.T) {
	if pc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	} else {
		_ = pc.Close()
	}
	spc, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(spc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{MaxConnsPerIP: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	port := spc.LocalAddr().(*net.UDPAddr).Port
	dial := func(ip net.IP) (*Conn, error) {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		return Dial(context.Background(), pc, &net.UDPAddr{IP: ip, Port: port}, ClientTLSForTest(), DefaultConfig())
	}
	v4, err := dial(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatalf("the first Dial from 127.0.0.1: %v", err)
	}
	defer v4.Close()
	v6, err := dial(net.IPv6loopback)
	if err != nil {
		t.Fatalf("the Dial from ::1 while 127.0.0.1 is at the cap: %v", err)
	}
	defer v6.Close()
	if again, err := dial(net.IPv4(127, 0, 0, 1)); err == nil {
		_ = again.Close()
		t.Fatal("a second Dial from 127.0.0.1 was admitted over MaxConnsPerIP 1")
	}
}

// A negative bound, or a prefix longer than its address, is refused rather
// than turned into the default, and every faulty field is named in the one
// error, with its value and what zero means (docs/design/adr/0018).
func TestListenerConfigRefusesOutOfRangeValues(t *testing.T) {
	_, err := NewListener(nil, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{
		MaxPendingConns:  -1,
		HandshakeTimeout: -time.Second,
		MaxConns:         -2,
		MaxConnsPerIP:    -3,
		Advanced:         AdvancedListenerConfig{IPv4PrefixBits: 33, IPv6PrefixBits: -1},
	})
	if err == nil {
		t.Fatal("NewListener accepted negative ListenerConfig values")
	}
	for _, want := range []string{
		"ListenerConfig.MaxPendingConns -1 is negative — zero means 1024",
		"ListenerConfig.HandshakeTimeout -1s is negative — zero means " + DefaultHandshakeTimeout.String(),
		"ListenerConfig.MaxConns -2 is negative — zero means no bound",
		"ListenerConfig.MaxConnsPerIP -3 is negative — zero means no bound",
		"ListenerConfig.Advanced.IPv4PrefixBits 33 is outside 1..32 — zero means 32",
		"ListenerConfig.Advanced.IPv6PrefixBits -1 is outside 1..128 — zero means 64",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
}

// Every bound added to ListenerConfig on 2026-10-18 refuses a negative value
// with an error naming its field, and the two keys refuse to be one; zero
// resolves to the documented defaults, and a zero key to a random one per
// listener.
func TestListenerConfigTuningAndKeys(t *testing.T) {
	refused := []struct {
		field string
		lcfg  ListenerConfig
	}{
		{"Advanced.ConnQueueLen", ListenerConfig{Advanced: AdvancedListenerConfig{ConnQueueLen: -1}}},
		{"Advanced.RetryTokenTTL", ListenerConfig{Advanced: AdvancedListenerConfig{RetryTokenTTL: -time.Second}}},
		{"Advanced.MaxSpentRetryTokens", ListenerConfig{Advanced: AdvancedListenerConfig{MaxSpentRetryTokens: -1}}},
		{"Advanced.RetryTokenKey", ListenerConfig{Advanced: AdvancedListenerConfig{RetryTokenKey: NewSecretKey([32]byte{1}), StatelessResetKey: NewSecretKey([32]byte{1})}}},
	}
	for _, r := range refused {
		_, err := NewListener(nil, ServerTLSForTest(t), DefaultConfig(), r.lcfg)
		if err == nil || !strings.Contains(err.Error(), "ListenerConfig."+r.field) {
			t.Errorf("%s: NewListener returned %v, want an error naming the field", r.field, err)
		}
	}

	given := ListenerConfig{Advanced: AdvancedListenerConfig{StatelessResetKey: NewSecretKey([32]byte{1}), RetryTokenKey: NewSecretKey([32]byte{2})}}
	got, err := given.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if got.Advanced.ConnQueueLen != 64 || got.Advanced.RetryTokenTTL != 10*time.Second || got.Advanced.MaxSpentRetryTokens != 16384 {
		t.Errorf("zero resolved to ConnQueueLen %d, RetryTokenTTL %v, MaxSpentRetryTokens %d; want 64, 10s, 16384",
			got.Advanced.ConnQueueLen, got.Advanced.RetryTokenTTL, got.Advanced.MaxSpentRetryTokens)
	}
	if got.Advanced.StatelessResetKey.value() != ([32]byte{1}) || got.Advanced.RetryTokenKey.value() != ([32]byte{2}) {
		t.Error("a given key was replaced")
	}
	r1, _ := ListenerConfig{}.resolve()
	r2, _ := ListenerConfig{}.resolve()
	if !r1.Advanced.StatelessResetKey.isSet() || !r1.Advanced.RetryTokenKey.isSet() ||
		r1.Advanced.StatelessResetKey.value() == r2.Advanced.StatelessResetKey.value() ||
		r1.Advanced.RetryTokenKey.value() == r2.Advanced.RetryTokenKey.value() {
		t.Error("a zero key did not resolve to a fresh random one per listener")
	}

	pc := &capturePC{fuzzSink: fuzzSink{addr: "cfg:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{Advanced: AdvancedListenerConfig{ConnQueueLen: 3}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := newConn(l.pc, fakeFuzzAddr("cfg:peer"), []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	if err := l.prepareConn(c); err != nil {
		t.Fatal(err)
	}
	if cap(c.incoming) != 3 {
		t.Errorf("a connection's queue holds %d datagrams, want ConnQueueLen's 3", cap(c.incoming))
	}
}

// crashablePC is a server socket that can fall silent at once, as a process
// that dies does: after crash, nothing it is asked to write leaves.
type crashablePC struct {
	net.PacketConn
	crashed atomic.Bool
}

func (p *crashablePC) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.crashed.Load() {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, addr)
}

// A listener restarted on the same address with the same StatelessResetKey
// answers a client of its previous life with a reset that client recognises
// (RFC 9000 §10.3.2), so the client ends at once with ErrStatelessReset
// instead of waiting out its idle timeout; restarted with a fresh key, the
// reset it sends is one the client cannot tell from noise.
func TestRestartedListenerResetsWithTheSameKey(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sameKey   bool
		wantReset bool
	}{
		{"same key", true, true},
		{"fresh key", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := ListenerConfig{Advanced: AdvancedListenerConfig{StatelessResetKey: NewSecretKey([32]byte{7})}}
			raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			addr := raw.LocalAddr().(*net.UDPAddr)
			pc := &crashablePC{PacketConn: raw}
			l1, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), first)
			if err != nil {
				t.Fatal(err)
			}
			accepted := make(chan struct{})
			go func() {
				if _, err := l1.Accept(); err == nil {
					close(accepted)
				}
			}()
			clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			client, err := Dial(context.Background(), clientPC, addr, ClientTLSForTest(), DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			select {
			case <-accepted:
			case <-time.After(10 * time.Second):
				t.Fatal("the handshake never completed")
			}

			// The crash: the first listener's goodbyes never leave, then a
			// second one takes the same address.
			pc.crashed.Store(true)
			_ = l1.Close()
			raw2, err := net.ListenUDP("udp", addr)
			if err != nil {
				t.Fatal(err)
			}
			second := ListenerConfig{}
			if tc.sameKey {
				second.Advanced.StatelessResetKey = first.Advanced.StatelessResetKey
			}
			l2, err := NewListener(raw2, ServerTLSForTest(t), DefaultConfig(), second)
			if err != nil {
				t.Fatal(err)
			}
			defer l2.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_ = client.Ping(ctx)
			select {
			case <-client.Done():
			case <-time.After(500 * time.Millisecond):
			}
			if gotReset := errors.Is(client.Err(), ErrStatelessReset); gotReset != tc.wantReset {
				t.Errorf("the client ended with %v; a recognised reset: %v, want %v", client.Err(), gotReset, tc.wantReset)
			}
		})
	}
}

// RFC 9000 §10.3.1: a datagram the listener cannot route may be a stateless
// reset from the peer of one of its connections — a client that lost its
// state and answers the server's packets with a reset ending in the token
// it was given. The listener compares before it answers with a reset of its
// own, and the connection ends now rather than at its idle timeout.
func TestListenerRecognisesAPeersStatelessReset(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	c := newConn(pc, fakeFuzzAddr("client:peer"), []byte("cli-cid0"), []byte("srv-cid0"), false, DefaultConfig())
	defer c.Close()
	token := [16]byte{3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3}
	c.mu.Lock()
	c.peerCIDs = []peerCID{{seq: 0, cid: []byte("cli-cid0"), used: true, token: token}}
	c.mu.Unlock()
	l.mu.Lock()
	l.routeLocked("srv-cid0", c)
	l.mu.Unlock()
	l.peerTokenAdded(c, token)

	// A short-header datagram naming an identifier nobody issued, ending in
	// the token: §10.3's reset, as the client sends it.
	reset := make([]byte, 60)
	reset[0] = 0x40
	copy(reset[1:], "made-up0")
	copy(reset[len(reset)-16:], token[:])
	l.dispatch(append([]byte(nil), reset...), fakeFuzzAddr("client:peer"), l.pc, 0)

	if err := c.Err(); !errors.Is(err, ErrStatelessReset) {
		t.Fatalf("the connection's Err = %v after its peer's stateless reset, want ErrStatelessReset", err)
	}
	if got := pc.taken(); len(got) != 0 {
		t.Errorf("the listener answered the peer's reset with %d datagrams of its own, want none", len(got))
	}
}

// RFC 9000 §10.3.1: an endpoint "identifies a received datagram as a
// Stateless Reset by comparing the last 16 bytes of the datagram with all
// stateless reset tokens associated with the remote address on which the
// datagram was received."
//
// Until 2026-10-26 an unroutable short-header datagram was compared against
// every live connection whatever address it came from. Two costs: a token
// matched a connection the datagram had nothing to do with, and a flood from
// one source paid a lock and a comparison per connection on the single
// socket-reading goroutine — with ListenerConfig.MaxConns zero, so unbounded
// by default, and with the per-second reset budget that resetFor's comment
// claimed as its bound never closing, since one source spends four of the
// sixteen at most.
func TestAStatelessResetIsOnlyLookedForOnItsOwnAddress(t *testing.T) {
	pc := &capturePC{fuzzSink: fuzzSink{addr: "reset10:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}},
		DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	var token [16]byte
	for i := range token {
		token[i] = byte(0xa0 + i)
	}
	// One live connection, holding that token for an identifier it has
	// used, with a peer at its own address.
	peer := fakeFuzzAddr("reset10:peer")
	c := newConn(pc, peer, []byte("cli-cid0"), []byte("srv-cid0"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.mu.Lock()
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("cli-cid1"), token: token, used: true})
	c.mu.Unlock()
	l.mu.Lock()
	l.routeLocked("srv-cid0", c)
	l.mu.Unlock()
	l.peerTokenAdded(c, token)

	// A datagram carrying that very token, from an address the connection
	// knows nothing about. §10.3.1 does not have it compared there.
	reset := make([]byte, 40)
	reset[0] = 0x40
	copy(reset[1:], "made-up0")
	copy(reset[len(reset)-16:], token[:])

	if got := l.resetFor(reset, fakeFuzzAddr("reset10:elsewhere")); got != nil {
		t.Errorf("a datagram from another address was taken as this connection's stateless reset: its tokens are not associated with that address (§10.3.1)")
	}
	// From the connection's own address it is one, which is what keeps the
	// check above from passing for the wrong reason.
	if got := l.resetFor(reset, peer); got != c {
		t.Errorf("resetFor returned %v for a datagram from the connection's own address carrying its token, want the connection", got)
	}
}

// resetConns is a listener with n live connections, connection i at its own
// address reset11:peer-<i> (or all at reset11:peer when shared) and holding
// a token of its own for an identifier it has used, filed the way the
// accept path files them; and, for each, a datagram ending in its token.
func resetConns(t *testing.T, n int, shared bool) (*Listener, []*Conn, [][]byte) {
	t.Helper()
	pc := &capturePC{fuzzSink: fuzzSink{addr: "reset11:self"}, stopped: make(chan struct{})}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}},
		DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conns := make([]*Conn, n)
	resets := make([][]byte, n)
	for i := range conns {
		peer := fakeFuzzAddr(fmt.Sprintf("reset11:peer-%d", i))
		if shared {
			peer = fakeFuzzAddr("reset11:peer")
		}
		var token [16]byte
		token[0], token[1], token[15] = byte(i), byte(i>>8), 0xb0
		c := newConn(pc, peer, []byte(fmt.Sprintf("cli-c%04d", i)), []byte(fmt.Sprintf("srv-c%04d", i)), false, DefaultConfig())
		t.Cleanup(func() { _ = c.Close() })
		c.mu.Lock()
		c.registrar = l
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("cli-cid1"), token: token, used: true})
		c.mu.Unlock()
		l.mu.Lock()
		l.routeLocked(string(c.scid), c)
		l.mu.Unlock()
		l.peerTokenAdded(c, token)
		conns[i] = c
		reset := make([]byte, 40)
		reset[0] = 0x40
		copy(reset[1:], "made-up0")
		copy(reset[len(reset)-16:], token[:])
		resets[i] = reset
	}
	return l, conns, resets
}

// resetForWithin is l.resetFor, failed if it has not returned in time: a
// call that waits on a connection's lock held by the test never returns.
func resetForWithin(t *testing.T, l *Listener, reset []byte, from net.Addr) *Conn {
	t.Helper()
	got := make(chan *Conn, 1)
	go func() { got <- l.resetFor(reset, from) }()
	select {
	case c := <-got:
		return c
	case <-time.After(2 * time.Second):
		t.Fatalf("resetFor from %v waited on the lock of a connection its tail is not a token of", from)
		return nil
	}
}

// An unroutable datagram takes at most one connection's lock: the one whose
// token its tail is, found by a lookup. Until 2026-10-28 resetFor walked
// every live connection and took each one's lock; until 2026-11-03 it
// walked the connections of the datagram's address, so a peer that opened a
// thousand from one socket made every unroutable datagram cost a thousand
// locks on the socket-reading goroutine. Every lock but the owner's is held
// here, so a walk would wait forever.
func TestAnUnroutableDatagramTakesOneLockAtMost(t *testing.T) {
	const n = 1024
	l, conns, resets := resetConns(t, n, true)
	for _, c := range conns {
		c.mu.Lock()
	}
	owner := conns[n-1]
	owner.mu.Unlock()
	defer func() {
		for _, c := range conns[:n-1] {
			c.mu.Unlock()
		}
	}()
	noise := make([]byte, 40)
	noise[0] = 0x40
	if got := resetForWithin(t, l, noise, fakeFuzzAddr("reset11:peer")); got != nil {
		t.Errorf("a datagram ending in no token was taken as %v's reset", got)
	}
	if got := resetForWithin(t, l, resets[n-1], fakeFuzzAddr("reset11:peer")); got != owner {
		t.Errorf("a reset carrying the last connection's token returned %v, want that connection", got)
	}
}

// The address is still checked, under the owner's lock: after a move, a
// reset from the new address is the connection's and one from the old
// address is not. A forgotten connection is not found, a token it adds
// after forget is not filed, and a retired token is no longer looked for.
func TestAStatelessResetFollowsTheMovedPeer(t *testing.T) {
	l, conns, resets := resetConns(t, 2, false)
	c, moved := conns[0], fakeFuzzAddr("reset11:moved")
	c.mu.Lock()
	c.setPeerLocked(moved)
	c.mu.Unlock()
	if got := resetForWithin(t, l, resets[0], moved); got != c {
		t.Errorf("a reset from the address the connection moved to returned %v, want the connection", got)
	}
	if got := resetForWithin(t, l, resets[0], fakeFuzzAddr("reset11:peer-0")); got != nil {
		t.Errorf("a reset from the address the connection left returned %v, want none", got)
	}
	l.forget(c)
	if got := resetForWithin(t, l, resets[0], moved); got != nil {
		t.Errorf("a forgotten connection's reset returned %v, want none", got)
	}
	l.peerTokenAdded(c, [16]byte{1})
	l.mu.Lock()
	_, filed := l.tokensOf[c]
	l.mu.Unlock()
	if filed {
		t.Error("a token added after forget filed the connection again")
	}
	other := conns[1]
	if got := resetForWithin(t, l, resets[1], fakeFuzzAddr("reset11:peer-1")); got != other {
		t.Errorf("the other connection's reset returned %v, want it", got)
	}
	l.peerTokenRetired(other, [16]byte(resets[1][len(resets[1])-16:]))
	if got := resetForWithin(t, l, resets[1], fakeFuzzAddr("reset11:peer-1")); got != nil {
		t.Errorf("a retired token's reset returned %v, want none", got)
	}
}

// tokenRecorder is a registrar that keeps the peer tokens it is told about.
type tokenRecorder struct {
	*testRegistrar
	added, retired [][16]byte
}

func (r *tokenRecorder) peerTokenAdded(_ *Conn, t [16]byte)   { r.added = append(r.added, t) }
func (r *tokenRecorder) peerTokenRetired(_ *Conn, t [16]byte) { r.retired = append(r.retired, t) }

// The listener's index is only as good as what the connection tells it: a
// NEW_CONNECTION_ID's token enters it, and leaves it when Retire Prior To
// retires the identifier; a zero token, which no reset can carry, is never
// passed.
func TestTheConnectionReportsItsPeersTokens(t *testing.T) {
	c := newConn(&fuzzSink{addr: "tok:self"}, fakeFuzzAddr("tok:peer"),
		[]byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	defer c.Close()
	reg := &tokenRecorder{testRegistrar: newTestRegistrar()}
	c.mu.Lock()
	c.registrar = reg
	c.mu.Unlock()
	newCID := func(seq, retire uint64, cid string, token [16]byte) Frame {
		return Frame{Type: frameNewConnectionID, value: seq, offset: retire, Data: append([]byte(cid), token[:]...)}
	}
	one, two := [16]byte{1, 15: 1}, [16]byte{2, 15: 2}
	if err := c.handleNewConnectionID(newCID(1, 0, "peercid1", one)); err != nil {
		t.Fatal(err)
	}
	if err := c.handleNewConnectionID(newCID(2, 0, "peercid2", [16]byte{})); err != nil {
		t.Fatal(err)
	}
	if err := c.handleNewConnectionID(newCID(3, 2, "peercid3", two)); err != nil {
		t.Fatal(err)
	}
	if want := [][16]byte{one, two}; !slices.Equal(reg.added, want) {
		t.Errorf("tokens added = %x, want %x", reg.added, want)
	}
	if want := [][16]byte{one}; !slices.Equal(reg.retired, want) {
		t.Errorf("tokens retired = %x, want %x (sequence 1, retired by Retire Prior To 2)", reg.retired, want)
	}
}
