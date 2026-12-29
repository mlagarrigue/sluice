package quic

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Conformance regression tests: each one
// pins a specific RFC requirement the implementation used to miss, and each
// fails against the pre-fix behaviour it documents.

// A duplicate ACK — one that newly acknowledges nothing — used to disarm a
// pending time-threshold loss deadline for good (RFC 9002 §6.1.2/A.10): the
// timer was cleared unconditionally and re-armed only when the ACK carried
// news, so the loss was then found only by a later new ACK or the PTO.
func TestDuplicateAckKeepsTheLossTimerArmed(t *testing.T) {
	var s sentTracker
	var rtt rttEstimator
	rtt.sample(100*time.Millisecond, 0)
	now := time.Now()
	s.record(sentPacket{pn: 0, sentAt: now.Add(-10 * time.Millisecond), size: 50, ackEliciting: true, payload: []byte{0}})
	s.record(sentPacket{pn: 1, sentAt: now, size: 50, ackEliciting: true, payload: []byte{1}})

	var peer ackTracker
	peer.record(1, now)
	f := ackFrameFor(t, &peer)
	if _, err := s.processAck(now, f.largest, f.Data, &rtt, nil, nil); err != nil {
		t.Fatal(err)
	}
	if s.lossTime.IsZero() {
		t.Fatal("precondition: the first ACK should have armed the loss timer for packet 0")
	}

	// The same ACK again: no news, and the deadline must survive it.
	out, err := s.processAck(now.Add(time.Millisecond), f.largest, f.Data, &rtt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.newlyAckedCount != 0 {
		t.Fatalf("the duplicate newly acked %d packets; the test needs it to ack none", out.newlyAckedCount)
	}
	if s.lossTime.IsZero() {
		t.Error("a duplicate ACK disarmed the loss timer; packet 0's loss now waits for the PTO")
	}
}

// RFC 9000 §14.1: a client expands *every* datagram carrying an Initial
// packet, ACK-only ones included — a conformant server discards the smaller
// ones, and a discarded Initial ACK is a whole flight spuriously
// retransmitted.
func TestClientAckOnlyInitialIsPadded(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	sp := &c.spaces[spaceInitial]
	err := c.writePacketLocked(sp, spaceInitial, []byte{framePing}, nil, sendOpts{ackOnly: true}, time.Now())
	c.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	if err := pcB.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := pcB.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1200 {
		t.Errorf("a client's ack-only Initial left in a %d-byte datagram; §14.1 requires 1200", n)
	}
}

// RFC 9001 §6.6: a key that has sealed its 2^23 packets is spent. A 1-RTT
// key is updated first when §6.1 permits (writePacketLocked); a key no
// update can replace — the Initial one here, since key update is for 1-RTT
// keys only — ends the connection with AEAD_LIMIT_REACHED rather than keep
// degrading the cipher.
func TestAEADConfidentialityLimitClosesTheConnection(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.spaces[spaceInitial].sealer.sealed = c.spaces[spaceInitial].sealer.k.confLimit - 1
	err := c.sendPacketLocked(spaceInitial, []byte{framePing}, sendOpts{})
	closeSent := c.closeSent
	c.mu.Unlock()

	if err == nil {
		t.Fatal("a send past the confidentiality limit succeeded")
	}
	if code := closeCodeFor(err); code != transportAEADLimitReached {
		t.Errorf("the refusal carries code %#x, want AEAD_LIMIT_REACHED (0x0f)", code)
	}
	if !closeSent {
		t.Error("no CONNECTION_CLOSE went out")
	}
	select {
	case <-c.closed:
	case <-time.After(2 * time.Second):
		t.Error("the connection did not close")
	}
}

// RFC 9001 §6.6's other half: past 2^52 packets that fail authentication
// under one key, the key's integrity bound is spent, and forgeries that are
// counted and nothing more end the connection.
func TestAEADIntegrityLimitClosesTheConnection(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.failedOpens = c.spaces[spaceInitial].opener.k.intLimit - 1
	c.mu.Unlock()

	// A forged Initial addressed to this connection: parses, never
	// authenticates.
	garbage := syntheticInitial(t, []byte("scid0000"), []byte("attacker"))
	if err := c.receive(garbage, c.peer); err == nil {
		t.Fatal("the forgery that crossed the integrity limit was tolerated")
	}
	if code := closeCodeFor(c.Err()); code != transportAEADLimitReached {
		t.Errorf("the close carries code %#x, want AEAD_LIMIT_REACHED (0x0f)", code)
	}
}

// RFC 9001 §4.8: a TLS alert ends the connection with 0x0100 plus the
// alert's own code — ALPN failure must arrive as 0x0178, not as the
// INTERNAL_ERROR every TLS-derived close used to collapse into.
func TestCloseCodeForTLSAlerts(t *testing.T) {
	if got := closeCodeFor(&transportError{code: transportFlowControl}); got != transportFlowControl {
		t.Errorf("transportError code = %#x, want %#x", got, transportFlowControl)
	}
	// Alert 120 is no_application_protocol (RFC 9001 §8.1's example).
	if got := closeCodeFor(fmt.Errorf("quic: the handshake refused data: %w", tls.AlertError(120))); got != 0x0178 {
		t.Errorf("an ALPN alert maps to %#x, want 0x0178", got)
	}
	// Alert 109 is missing_extension (§8.2: missing transport parameters).
	if got := closeCodeFor(fmt.Errorf("wrapped: %w", tls.AlertError(109))); got != 0x016d {
		t.Errorf("a missing-extension alert maps to %#x, want 0x016d", got)
	}
	if got := closeCodeFor(errors.New("an io error")); got != transportInternalError {
		t.Errorf("an unclassified error maps to %#x, want INTERNAL_ERROR", got)
	}
}

// RFC 9001 §6 wants a TLS KeyUpdate message closed as 0x010a
// (unexpected_message); after the handshake crypto/tls sends that alert on
// a record layer QUIC does not have and returns an error without it, and
// the close is 0x0150 (internal_error) — the deviation "TLS, in detail" in
// docs/reference/protocol-positions.md records. Here the server sends the
// client one, in a 1-RTT CRYPTO frame, and reads the code of the client's
// CONNECTION_CLOSE. This test turns red the day crypto/tls surfaces the
// alert: that document is then to be corrected the other way.
func TestAPostHandshakeKeyUpdateClosesAsInternalError(t *testing.T) {
	client, server := plainPair(t)
	// A TLS KeyUpdate handshake message: type 24, length 1, update_not_requested.
	if err := server.sendCrypto(tls.QUICEncryptionLevelApplication, []byte{24, 0, 0, 1, 0}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the server to read the client's close", func() bool { return server.Err() != nil })
	ce, ok := errors.AsType[*ConnectionError](server.Err())
	if !ok {
		t.Fatalf("the server ended with %v, want the client's CONNECTION_CLOSE", server.Err())
	}
	if want := uint64(transportCryptoErrorBase + 0x50); ce.Application || ce.Code != want {
		t.Errorf("a KeyUpdate after the handshake closed with %#x (application %v), want %#x (internal_error), as the godoc says", ce.Code, ce.Application, want)
	}
	if client.Err() == nil {
		t.Error("the client is still open")
	}
}

// RFC 9000 §7.5: CRYPTO reassembly is bounded in bytes, not only in chunk
// count — 256 chunks of ~1380 bytes each used to park ~350 KB per
// never-completing handshake.
func TestCryptoBufferIsBounded(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()

	var err error
	for i := range uint64(100) {
		// Disjoint fragments, never contiguous with offset zero: nothing
		// is ever delivered, everything parks.
		err = c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: 1 + i*2000, Data: make([]byte, 1000)})
		if err != nil {
			break
		}
	}
	if err == nil {
		t.Fatal("100 KB of disjoint CRYPTO fragments were parked without complaint")
	}
	te := &transportError{}
	if !errors.As(err, &te) || te.code != transportCryptoBufferExceeded {
		t.Errorf("the refusal is %v, want CRYPTO_BUFFER_EXCEEDED (0x0d)", err)
	}
}

// RFC 9000 §7.5: the bound is on how far ahead of the delivered prefix the
// data reaches, not only on the bytes parked. One byte a hundred megabytes
// ahead parks one byte, and can only be delivered after a hundred megabytes
// no handshake sends; h3spec's "CRYPTO data is buffered beyond the limit"
// sends exactly that, and the connection used to wait for its handshake
// timeout instead of closing.
func TestCryptoFarAheadIsRefused(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()

	err := c.handleCrypto(spaceHandshake, Frame{Type: frameCrypto, offset: 100_000_000, Data: []byte("x")})
	te := &transportError{}
	if !errors.As(err, &te) || te.code != transportCryptoBufferExceeded {
		t.Errorf("one byte of CRYPTO 100 MB ahead: got %v, want CRYPTO_BUFFER_EXCEEDED (0x0d)", err)
	}
	// The last byte the bound admits is still taken.
	if err := c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: maxCryptoBuffer - 1, Data: []byte("x")}); err != nil {
		t.Errorf("one byte ending at the bound: %v, want it parked", err)
	}
}

// RFC 9001 §4.1.3: data of a previous level that TLS has not consumed when
// it provides the keys of a higher one is PROTOCOL_VIOLATION. The bytes
// net/quic parks itself, past a gap that never fills, are such data
// whether they came before the keys or after them: the handshake moved on
// without them. A retransmission of what TLS consumed is not, nor is a
// level that left nothing behind. Before, the parked bytes were dropped
// with the space and the handshake went on as if nothing had been sent.
func TestCryptoLeftPastAGapIsAViolation(t *testing.T) {
	const suite = tls.TLS_AES_128_GCM_SHA256
	keys := func(c *Conn, l tls.QUICEncryptionLevel) error {
		return c.install(l, suite, make([]byte, 32), false)
	}
	pastAGap := func(c *Conn, space int) error {
		return c.handleCrypto(space, Frame{Type: frameCrypto, offset: 100, Data: make([]byte, 10)})
	}
	for _, tt := range []struct {
		name      string
		run       func(*Conn) error
		violation bool
	}{
		{"Initial bytes parked, then the Handshake keys", func(c *Conn) error {
			if err := pastAGap(c, spaceInitial); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			return keys(c, tls.QUICEncryptionLevelHandshake)
		}, true},
		{"the Handshake keys, then Initial bytes parked", func(c *Conn) error {
			if err := keys(c, tls.QUICEncryptionLevelHandshake); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			return pastAGap(c, spaceInitial)
		}, true},
		{"Initial bytes parked, then Initial discarded between the Handshake keys", func(c *Conn) error {
			// A client's Handshake write key comes before its read key, and a
			// probe sent between the two discards Initial (sealLocked).
			if err := pastAGap(c, spaceInitial); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			if err := c.install(tls.QUICEncryptionLevelHandshake, suite, make([]byte, 32), true); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			c.mu.Lock()
			c.discardSpaceLocked(spaceInitial)
			c.mu.Unlock()
			return keys(c, tls.QUICEncryptionLevelHandshake)
		}, true},
		{"Handshake bytes parked, then the 1-RTT keys", func(c *Conn) error {
			if err := keys(c, tls.QUICEncryptionLevelHandshake); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			if err := pastAGap(c, spaceHandshake); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			return keys(c, tls.QUICEncryptionLevelApplication)
		}, true},
		{"a retransmission of consumed Initial bytes after the Handshake keys", func(c *Conn) error {
			c.mu.Lock()
			c.spaces[spaceInitial].crypto.consumed = 200 // what TLS took of the peer's flight
			c.mu.Unlock()
			if err := keys(c, tls.QUICEncryptionLevelHandshake); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			return c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: 0, Data: make([]byte, 200)})
		}, false},
		{"Handshake bytes parked at the level in use", func(c *Conn) error {
			if err := keys(c, tls.QUICEncryptionLevelHandshake); err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			return pastAGap(c, spaceHandshake)
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pcA, pcB := newLoopbackPair(t)
			c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
			defer c.Close()
			err := tt.run(c)
			if !tt.violation {
				if err != nil {
					t.Fatalf("got %v, want nil", err)
				}
				return
			}
			te := &transportError{}
			if !errors.As(err, &te) || te.code != transportProtocolViolation {
				t.Fatalf("got %v, want PROTOCOL_VIOLATION (0x0a)", err)
			}
		})
	}
}

// RFC 9000 §12.4: Initial and Handshake packets admit only PING, ACK,
// CRYPTO, PADDING and the transport CONNECTION_CLOSE. Initial keys are
// public, so a HANDSHAKE_DONE admitted there is a HANDSHAKE_DONE anyone can
// forge — and it used to make a mid-handshake client discard its Handshake
// keys for good.
func TestHandshakeDoneInAnInitialIsRefused(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	payload := varint.Append(nil, frameHandshakeDone)
	err := c.frames(spaceInitial, payload, time.Now())
	te := &transportError{}
	if !errors.As(err, &te) || te.code != transportProtocolViolation {
		t.Fatalf("HANDSHAKE_DONE at the Initial level returned %v, want PROTOCOL_VIOLATION", err)
	}
	c.mu.Lock()
	confirmed := c.handshakeConfirmed
	discarded := c.spaces[spaceHandshake].discarded
	c.mu.Unlock()
	if confirmed || discarded {
		t.Error("the forged HANDSHAKE_DONE still confirmed the handshake")
	}
}

// RFC 9000 §19.20: "A server MUST treat receipt of a HANDSHAKE_DONE frame as
// a connection error of type PROTOCOL_VIOLATION." In a 1-RTT packet, where
// every frame type is admitted, only handleHandshakeDone's own role check
// refuses it; the control is a client, which takes the same frame and
// confirms its handshake.
func TestAServerRefusesAHandshakeDoneIn1RTT(t *testing.T) {
	for _, isClient := range []bool{false, true} {
		c := boundsConn(t, isClient)
		err := c.framesIn(spaceApplication, false, []byte{frameHandshakeDone}, time.Now())
		c.mu.Lock()
		confirmed := c.handshakeConfirmed
		c.mu.Unlock()
		if isClient {
			if err != nil || !confirmed {
				t.Errorf("control: a client read HANDSHAKE_DONE in 1-RTT with %v, confirmed %v; want nil and confirmed", err, confirmed)
			}
			continue
		}
		te := &transportError{}
		if !errors.As(err, &te) || te.code != transportProtocolViolation {
			t.Errorf("a server read HANDSHAKE_DONE in 1-RTT and returned %v, want PROTOCOL_VIOLATION", err)
		}
		if confirmed {
			t.Error("the server confirmed its handshake on a client's HANDSHAKE_DONE")
		}
	}
}

// RFC 9000 §3.2/§3.5: frames addressing the direction a unidirectional
// stream does not have are STREAM_STATE_ERROR. A STOP_SENDING on the peer's
// own uni stream used to make this end answer with a RESET_STREAM on a
// stream it never sends on — which a conformant peer must kill the
// connection over.
func TestStreamDirectionIsEnforced(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	// Application keys so the pre-fix behaviour (sending the RESET_STREAM)
	// had somewhere to go; the fix refuses before any send.
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(sec.Client)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.spaces[spaceApplication].sealer = sealer
	c.peerMaxStreamsUni = 1 // the grant the handshake would have brought
	c.mu.Unlock()

	// Stream 3 is, from this client's side, the peer's unidirectional
	// stream: this end never sends on it, so STOP_SENDING cannot name it.
	payload := appendFrame(nil, FrameStopSending, 3, 0)
	err = c.frames(spaceApplication, payload, time.Now())
	te := &transportError{}
	if !errors.As(err, &te) || te.code != transportStreamState {
		t.Errorf("STOP_SENDING on the peer's uni stream returned %v, want STREAM_STATE_ERROR", err)
	}

	// Stream 2 is this client's own unidirectional stream: the peer never
	// sends on it, so STREAM frames cannot name it either — even once the
	// bookkeeping for it exists.
	if _, err := c.OpenStreamsTo(2); err != nil {
		t.Fatal(err)
	}
	frame := varint.Append(nil, frameStream|streamOFF|streamLEN)
	frame = varint.Append(frame, 2)
	frame = varint.Append(frame, 0)
	frame = varint.Append(frame, 3)
	frame = append(frame, "abc"...)
	err = c.frames(spaceApplication, frame, time.Now())
	if !errors.As(err, &te) || te.code != transportStreamState {
		t.Errorf("STREAM on this end's own uni stream returned %v, want STREAM_STATE_ERROR", err)
	}
}

// RFC 9000 §10.1: the effective idle timeout is floored at three probe
// timeouts — on a lossy, high-RTT path the recovery probes legitimately
// outstanding are the opposite of idleness.
func TestIdleTimeoutIsFlooredAtThreePTOs(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	params := DefaultConfig()
	params.MaxIdleTimeout = 100 * time.Millisecond
	c := assembleConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, params)
	defer c.Close()

	c.mu.Lock()
	c.rtt.sample(2*time.Second, 0) // 3×PTO lands far past the 100 ms announcement
	c.idleDeadline = time.Now().Add(-time.Second)
	c.mu.Unlock()

	c.actOnDeadlines(time.Now())
	select {
	case <-c.closed:
		t.Error("the idle timeout fired inside the 3×PTO floor, with recovery probes still legitimate")
	default:
	}
}

// RFC 9000 §14.1-14.2: the peer's max_udp_payload_size says what it reads,
// not what the path carries — datagrams stay at 1200 until a DPLPMTUD probe
// of that size is acknowledged (pmtu_internal_test.go), never on the
// announcement alone.
func TestMaxDatagramIgnoresPeerAnnouncementAlone(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("server00"), []byte("client00"), true, DefaultConfig())
	defer c.Close()
	c.initialDCID = []byte("origdcid")

	raw := appendParameters(nil, TransportParameters{
		initialSourceCID:  []byte("server00"),
		originalDCID:      []byte("origdcid"),
		MaxUDPPayloadSize: 1452,
	})
	if err := c.handlePeerParameters(raw); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	got := c.maxDatagram
	c.mu.Unlock()
	if got != 1200 {
		t.Errorf("maxDatagram = %d on the peer's announcement alone; §14.2 wants a probe acknowledged first", got)
	}
}

// RFC 9000 §8.2.2: a PATH_RESPONSE leaves in a 1200-byte datagram — the
// challenge doubles as an MTU probe — and exactly once, never replayed by
// loss recovery.
func TestPathResponseIsExpandedAndSentOnce(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(sec.Client)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.spaces[spaceApplication].sealer = sealer
	c.mu.Unlock()

	payload := varint.Append(nil, framePathChallenge)
	payload = append(payload, 1, 2, 3, 4, 5, 6, 7, 8)
	if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := pcB.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := pcB.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1200 {
		t.Errorf("the PATH_RESPONSE left in a %d-byte datagram; §8.2.2 requires 1200", n)
	}
	c.mu.Lock()
	sent := c.spaces[spaceApplication].sent.packets
	var replayable bool
	for _, p := range sent {
		if len(p.payload) > 0 {
			replayable = true
		}
	}
	c.mu.Unlock()
	if len(sent) == 0 {
		t.Fatal("the response was not tracked at all")
	}
	if replayable {
		t.Error("the PATH_RESPONSE is queued for retransmission; §8.2.2 says it goes once")
	}
}

// RFC 9002 B.8: a congestion event is gated on the *latest* lost packet's
// send time — one pre-recovery straggler in a loss batch must not shield a
// genuinely new loss epoch from its window reduction.
func TestCongestionEventGatesOnTheLatestLoss(t *testing.T) {
	cc := newNewReno(1200)
	now := time.Now()
	cc.onSent(now, 4800)
	cc.onLost(lossEvent{now: now.Add(-500 * time.Millisecond), latestSent: now.Add(-time.Second), bytes: 1200})
	before := cc.cwnd

	// A batch mixing a straggler from before recovery with a loss from
	// after it: the latest is what decides, and it says new epoch.
	cc.onLost(lossEvent{now: now, latestSent: now, bytes: 1200})
	if cc.cwnd >= before {
		t.Errorf("cwnd = %d after a post-recovery loss, want below %d — the straggler shielded the batch", cc.cwnd, before)
	}
}

// The aggregation feeding that gate: processAck reports the newest lost
// send time, not the oldest.
func TestProcessAckReportsTheLatestLossSendTime(t *testing.T) {
	var s sentTracker
	var rtt rttEstimator
	now := time.Now()
	oldSent := now.Add(-2 * time.Second)
	newSent := now.Add(-10 * time.Millisecond)
	s.record(sentPacket{pn: 0, sentAt: oldSent, size: 50, ackEliciting: true, payload: []byte{0}})
	s.record(sentPacket{pn: 1, sentAt: newSent, size: 50, ackEliciting: true, payload: []byte{1}})
	s.record(sentPacket{pn: 4, sentAt: now, size: 50, ackEliciting: true, payload: []byte{4}})

	var peer ackTracker
	peer.record(4, now)
	f := ackFrameFor(t, &peer)
	out, err := s.processAck(now, f.largest, f.Data, &rtt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.lost) != 2 {
		t.Fatalf("%d losses, want 2 (packets 0 and 1 by count threshold)", len(out.lost))
	}
	if !out.latestLossSent.Equal(newSent) {
		t.Errorf("latestLossSent = %v, want the newer packet's %v", out.latestLossSent, newSent)
	}
}

// RFC 9002 §6.2.1: no application-space probe timeout before the handshake
// confirms — the server may not be able to read 1-RTT packets yet, and the
// Handshake space's own PTO covers the interval.
func TestApplicationPTOWaitsForHandshakeConfirmation(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()

	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceApplication]
	sp.lastElicit = time.Now()
	sp.sent.record(sentPacket{pn: 0, sentAt: time.Now(), size: 100, ackEliciting: true})
	if d := c.ptoDeadlineLocked(sp, spaceApplication); !d.IsZero() {
		t.Error("the application-space PTO armed before the handshake confirmed")
	}
	c.handshakeConfirmed = true
	if d := c.ptoDeadlineLocked(sp, spaceApplication); d.IsZero() {
		t.Error("the application-space PTO did not arm after confirmation")
	}
}

// RFC 9002 §6.2.2.1: a client whose flight is fully acknowledged keeps the
// PTO armed until the server provably validated its address — the server
// may be amplification-blocked, unable to send until this end does, and two
// endpoints each waiting on the other was a 10-second deadlock.
func TestClientAntiDeadlockPTOStaysArmed(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceInitial]
	sp.lastElicit = time.Now()
	// Nothing in flight, nothing queued: exactly the fully-acked flight.
	if d := c.ptoDeadlineLocked(sp, spaceInitial); d.IsZero() {
		t.Error("the anti-deadlock PTO is not armed while the server may still be amplification-blocked")
	}
	c.peerAddrValidated = true
	if d := c.ptoDeadlineLocked(sp, spaceInitial); !d.IsZero() {
		t.Error("the PTO stayed armed on an empty flight after the address question was settled")
	}
}

// RFC 9002 §6.2.1: the PTO timer is not set while a time-threshold loss
// timer is — the question a probe would ask is one loss detection is
// already about to answer, sooner.
func TestPTOIsSuppressedWhileALossTimerIsArmed(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := assembleConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	c.mu.Lock()
	sp := &c.spaces[spaceInitial]
	sp.lastElicit = now.Add(-time.Minute) // the PTO deadline is long past
	sp.sent.record(sentPacket{pn: 0, sentAt: now.Add(-time.Minute), size: 100, ackEliciting: true, payload: []byte{0}})
	sp.sent.lossTime = now.Add(time.Minute) // but loss detection already owns the question
	c.mu.Unlock()

	c.actOnDeadlines(now)

	c.mu.Lock()
	ptoCount, nextPN := c.ptoCount, c.spaces[spaceInitial].nextPN
	c.mu.Unlock()
	if ptoCount != 0 || nextPN != 0 {
		t.Errorf("a probe fired (ptoCount %d, nextPN %d) while the loss timer was armed", ptoCount, nextPN)
	}
}

// RFC 9002 §7: CRYPTO obeys the congestion window like everything else —
// what the window cannot take queues for retransmitLocked instead of
// leaving as an unpaced, window-ignoring burst.
func TestCryptoObeysTheCongestionWindow(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.reno().cwnd = 2000
	c.mu.Unlock()

	if err := c.sendCrypto(tls.QUICEncryptionLevelInitial, make([]byte, 8192)); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	inFlight, cwnd := c.reno().inFlight, c.reno().cwnd
	queued := c.spaces[spaceInitial].retrans.len()
	c.mu.Unlock()
	if inFlight > cwnd+c.maxDatagram {
		t.Errorf("CRYPTO put %d bytes in flight against a %d-byte window", inFlight, cwnd)
	}
	if queued == 0 {
		t.Error("the remainder was not queued for when the window reopens")
	}
}

// RFC 9002 §6.2.1's exception: a client does not reset its PTO backoff on
// Initial ACKs — the server may still be amplification-blocked, and that is
// exactly the stall the backoff is pacing.
func TestClientKeepsBackoffOnInitialAcks(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	c.mu.Lock()
	c.ptoCount = 2
	in := &c.spaces[spaceInitial]
	in.sent.record(sentPacket{pn: 0, sentAt: now, size: 100, ackEliciting: true})
	in.nextPN = 1
	hs := &c.spaces[spaceHandshake]
	hs.sent.record(sentPacket{pn: 0, sentAt: now, size: 100, ackEliciting: true})
	hs.nextPN = 1
	c.mu.Unlock()

	var peer ackTracker
	peer.record(0, now)
	f := ackFrameFor(t, &peer)
	if err := c.handleAck(spaceInitial, f, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	got := c.ptoCount
	c.mu.Unlock()
	if got != 2 {
		t.Errorf("an Initial ACK reset the client's backoff (ptoCount %d, want 2)", got)
	}

	// A Handshake ACK is the proof that ends the exception.
	if err := c.handleAck(spaceHandshake, f, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	got, validated := c.ptoCount, c.peerAddrValidated
	c.mu.Unlock()
	if got != 0 || !validated {
		t.Errorf("a Handshake ACK left ptoCount %d, validated %v; want 0, true", got, validated)
	}
}

// RFC 9002 §7: control frames other than flow-control grants obey the
// congestion window. Grants alone may exceed it — they are how a blocked
// peer resumes sending, and a peer that cannot send cannot produce the ACKs
// that would reopen this end's window.
func TestControlFramesObeyTheCongestionWindowExceptGrants(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()
	sec, err := initialSecrets([]byte("appkeys0"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(sec.Client)
	if err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.spaces[spaceApplication].sealer = sealer
	c.reno().cwnd = 1200
	c.reno().inFlight = 1200 // the window is spent
	c.control = appendFrame(c.control, frameRetireConnectionID, 0)
	c.flushControlLocked()
	deferred := len(c.control)
	c.mu.Unlock()
	if deferred == 0 {
		t.Error("a non-grant control frame was flushed against a spent congestion window")
	}

	c.mu.Lock()
	c.grants = appendFrame(c.grants, frameMaxData, uint64(1<<20))
	c.flushControlLocked()
	grantsLeft, controlLeft := len(c.grants), len(c.control)
	c.mu.Unlock()
	if grantsLeft != 0 {
		t.Error("a window grant waited for the congestion window — the deadlock the bypass exists to break")
	}
	if controlLeft == 0 {
		t.Error("the deferred control frame rode a grant flush past the spent window")
	}

	// The window reopens: the deferred frame goes on the next flush.
	c.mu.Lock()
	c.reno().inFlight = 0
	c.flushControlLocked()
	controlLeft = len(c.control)
	c.mu.Unlock()
	if controlLeft != 0 {
		t.Error("the deferred control frame did not flush once the window reopened")
	}
}

// RFC 9000 §4.1, second half: a sender parked at a flow-control limit
// re-announces *_BLOCKED periodically, so the wait cannot be mistaken for
// idleness by either end's idle timer. The announcement's once-per-limit
// flag governs the first send, not the keepalive.
func TestBlockedFramesResendPeriodicallyWhileParked(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()

	// A writer parks at the connection's spent credit, as Write does, and
	// announces the limit; its stream has room.
	c.mu.Lock()
	c.peerMaxStreamsBidi = 1
	c.mu.Unlock()
	s, err := c.OpenStreamsTo(1)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.connSend.max = 1000
	c.connSend.sent = 1000
	s.sendQ.max = 1 << 20
	c.mu.Unlock()
	done := parkWriter(t, c, s)

	now := time.Now()
	c.mu.Lock()
	c.control = nil       // the announcement the writer made has been dealt with
	c.blockedResend = now // matured
	c.resendBlockedFramesLocked(now)
	queued := len(c.control) // no app sealer: the frame stays queued
	rearmed := !c.blockedResend.IsZero() && c.blockedResend.After(now)
	c.mu.Unlock()
	if queued == 0 {
		t.Error("a matured blocked-resend deadline queued no DATA_BLOCKED while still parked")
	}
	if !rearmed {
		t.Error("the blocked-resend deadline did not re-arm while still parked")
	}

	// Credit arrives while the writer is still counted: the next firing
	// queues nothing, and stays armed for the writer it has not yet seen leave.
	c.mu.Lock()
	c.control = nil
	c.connSend.grant(2000)
	c.resendBlockedFramesLocked(now)
	queued = len(c.control)
	rearmed = !c.blockedResend.IsZero()
	c.mu.Unlock()
	if queued != 0 {
		t.Error("DATA_BLOCKED queued after credit arrived")
	}
	if !rearmed {
		t.Error("the blocked-resend deadline disarmed with a writer still counted at the limit")
	}

	// The credit wakes the writer, which leaves the count (and finds no key
	// to seal with): the next firing finds nothing parked and disarms.
	c.mu.Lock()
	c.passCreditLocked()
	c.mu.Unlock()
	<-done
	c.mu.Lock()
	c.resendBlockedFramesLocked(now)
	disarmed := c.blockedResend.IsZero()
	c.mu.Unlock()
	if !disarmed {
		t.Error("the blocked-resend deadline stayed armed with nothing parked")
	}
}

// The periodic re-announcement of §4.1 is one frame per limit, and only
// "when it has no ack-eliciting packets in flight". Until 2026-10-29 every
// tick appended a fresh copy of each *_BLOCKED frame to the control queue:
// with the congestion window shut nothing left, and under a peer's
// one-millisecond max_idle_timeout (a tick every 10 ms) the queue grew by
// six bytes per limit per tick — 6006 bytes after a thousand ticks, without
// bound. A copy still waiting in the queue is now enough, and with an
// ack-eliciting packet in flight the tick queues nothing and stays armed.
func TestBlockedResendQueuesOneFramePerLimit(t *testing.T) {
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	// One writer parked with both limits spent: it announces both.
	c.mu.Lock()
	c.connSend.max, c.connSend.sent = 1000, 1000
	s.sendQ.max, s.sendQ.sent = 10, 10
	c.mu.Unlock()
	parkWriter(t, c, s)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.control = nil
	c.spaces[spaceApplication].sent = sentTracker{} // what it announced was acknowledged
	c.reno().inFlight = c.reno().cwnd               // the window is shut: nothing but grants leaves
	now := time.Now()
	c.resendBlockedFramesLocked(now)
	one := len(c.control)
	if one == 0 {
		t.Fatal("the first tick queued no *_BLOCKED frame; the case under test is not reached")
	}
	for range 1000 {
		c.resendBlockedFramesLocked(now)
	}
	if got := len(c.control); got != one {
		t.Errorf("control queue holds %d bytes after 1001 ticks, %d after the first: a tick owes one copy per limit", got, one)
	}

	// An ack-eliciting packet in flight keeps the idle timers alive by
	// itself: the tick adds nothing, and re-arms for when it is gone.
	c.control = nil
	c.spaces[spaceApplication].sent.record(sentPacket{pn: 1, sentAt: now, ackEliciting: true})
	c.blockedResend = now
	c.resendBlockedFramesLocked(now)
	if len(c.control) != 0 {
		t.Errorf("a tick with an ack-eliciting packet in flight queued %d bytes of *_BLOCKED", len(c.control))
	}
	if !c.blockedResend.After(now) {
		t.Error("the blocked-resend deadline did not re-arm while still parked")
	}
}

// RFC 9000 §10.3.1: a datagram that routes nowhere but ends in a reset
// token the peer announced is the peer's stateless reset — the connection
// ends silently, now, instead of grinding to the idle timeout against a
// peer that provably has no state left.
func TestStatelessResetIsDetectedByItsToken(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()

	token := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	c.mu.Lock()
	c.peerCIDs = []peerCID{{seq: 0, cid: []byte("dcid0000"), used: true, token: token}}
	c.mu.Unlock()

	// Looks like a short-header packet addressed to nobody, ends in the
	// token — exactly what §10.3 says a reset must look like.
	reset := make([]byte, 40)
	reset[0] = 0x40
	for i := 1; i < len(reset)-16; i++ {
		reset[i] = byte(i * 7)
	}
	copy(reset[len(reset)-16:], token[:])

	err := c.receive(reset, pcB.LocalAddr())
	if !errors.Is(err, ErrStatelessReset) {
		t.Fatalf("receive returned %v, want ErrStatelessReset", err)
	}
	if err := c.Err(); !errors.Is(err, ErrStatelessReset) {
		t.Fatalf("Err = %v, want ErrStatelessReset", err)
	}
	select {
	case <-c.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection did not close on a stateless reset")
	}

	// The same bytes with a wrong token are noise, not a reset.
	c2 := newConn(pcA, pcB.LocalAddr(), []byte("dcid0001"), []byte("scid0001"), true, DefaultConfig())
	defer c2.Close()
	c2.mu.Lock()
	c2.peerCIDs = []peerCID{{seq: 0, cid: []byte("dcid0001"), used: true, token: token}}
	c2.mu.Unlock()
	reset[len(reset)-1] ^= 0xff
	if err := c2.receive(reset, pcB.LocalAddr()); err != nil {
		t.Fatalf("a near-miss token ended the connection: %v", err)
	}
}

// RFC 9002 §7.6: persistent congestion is two ack-eliciting losses further
// apart than three probe intervals with nothing acknowledged between them,
// after a round-trip sample — established by an ACK, never by a count of
// probe timeouts. The window then collapses to its minimum below the
// slow-start threshold the loss event just halved.
func TestPersistentCongestionIsASpanOfLosses(t *testing.T) {
	run := func(t *testing.T, spacing time.Duration, sampled bool) (cwnd, ssthresh, initial int, collapses uint64) {
		t.Helper()
		pcA, pcB := newLoopbackPair(t)
		c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
		defer c.Close()
		if err := c.installInitial([]byte("dcid0000")); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		c.mu.Lock()
		initial = c.reno().cwnd
		if sampled {
			// pto = 100ms + 1ms + 25ms (the peer's default max_ack_delay,
			// counted whatever the space, §7.6.1): the duration is 378ms.
			// Sampled before every send (B.8).
			c.rtt = rttEstimator{latest: 100 * time.Millisecond, min: 100 * time.Millisecond, smoothed: 100 * time.Millisecond, sampled: true, firstAt: now.Add(-2 * time.Second)}
		}
		sp := &c.spaces[spaceInitial]
		for pn := range uint64(5) {
			sp.sent.record(sentPacket{pn: pn, sentAt: now.Add(-time.Second + time.Duration(pn)*spacing), size: 1200, ackEliciting: true, payload: []byte{byte(pn)}})
			c.cc.onSent(now, 1200)
		}
		// Sent 100 ms before its ACK: a round trip of the RTT already held,
		// which leaves the estimate where the case set it.
		sp.sent.record(sentPacket{pn: 5, sentAt: now.Add(-100 * time.Millisecond), ackEliciting: true}) // sized 0: its ACK grows nothing
		sp.nextPN = 6
		c.mu.Unlock()

		var peer ackTracker
		peer.record(5, now)
		if err := c.handleAck(spaceInitial, ackFrameFor(t, &peer), now); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.reno().cwnd, c.reno().ssthresh, initial, c.persistentCongestions
	}

	cwnd, ssthresh, initial, collapses := run(t, 100*time.Millisecond, true) // losses 0–4 span 400ms > 378ms
	if cwnd != 2400 || ssthresh != initial/2 {
		t.Errorf("cwnd %d, ssthresh %d after persistent congestion; want the minimum 2400 under %d", cwnd, ssthresh, initial/2)
	}
	if collapses != 1 {
		t.Errorf("Stats counted %d persistent-congestion collapses, want 1", collapses)
	}
	if cwnd, _, initial, collapses := run(t, 50*time.Millisecond, true); cwnd != initial/2 || collapses != 0 { // 200ms: one loss event
		t.Errorf("cwnd %d, %d collapses after losses spanning 200ms, want one halving to %d and none", cwnd, collapses, initial/2)
	}
	if cwnd, _, initial, collapses := run(t, 100*time.Millisecond, false); cwnd != initial/2 || collapses != 0 { // no sample yet
		t.Errorf("cwnd %d, %d collapses after losses before any round-trip sample, want one halving to %d and none", cwnd, collapses, initial/2)
	}
}

// RFC 9002 B.8: only losses sent after the first round-trip sample count
// toward persistent congestion. The ACK that brings the first sample also
// declares Initial packets lost that left before it, spread wider than the
// persistent-congestion duration: one loss event, no collapse.
func TestPersistentCongestionIgnoresLossesBeforeTheFirstSample(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.mu.Lock()
	initial := c.reno().cwnd
	sp := &c.spaces[spaceInitial]
	// Five packets 300ms apart, 1.2s from first to last, and a sixth the
	// peer acknowledges 100ms after it left.
	for pn := range uint64(5) {
		sp.sent.record(sentPacket{pn: pn, sentAt: now.Add(-2*time.Second + time.Duration(pn)*300*time.Millisecond), size: 1200, ackEliciting: true, payload: []byte{byte(pn)}})
		c.cc.onSent(now, 1200)
	}
	sp.sent.record(sentPacket{pn: 5, sentAt: now.Add(-100 * time.Millisecond), ackEliciting: true}) // sized 0: its ACK grows nothing
	sp.nextPN = 6
	c.mu.Unlock()

	var peer ackTracker
	peer.record(5, now)
	if err := c.handleAck(spaceInitial, ackFrameFor(t, &peer), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// The sample is 100ms: pto = 100ms + 4×50ms + 25ms, and the duration,
	// three of those, 975ms — shorter than the 1.2s the losses span.
	if !c.rtt.sampled {
		t.Fatal("the acknowledgement gave no round-trip sample")
	}
	if cwnd := c.reno().cwnd; cwnd != initial/2 || c.persistentCongestions != 0 {
		t.Errorf("cwnd %d, %d collapses after losses sent before the first sample, want one halving to %d and none", cwnd, c.persistentCongestions, initial/2)
	}
}

// RFC 9002 A.7: an ACK that acknowledges a slow-start flight and declares
// a loss is processed losses first — the window takes its decrease, and
// the acknowledged packets, sent before the recovery period the loss
// opened, grow nothing (B.5). Acknowledgements first grew the window by
// the flight and then cut the result: 16200 instead of 6000 under Reno.
func TestAckDeclaresLossesBeforeItGrowsTheWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		cc   func() congestionController
		want int // the window after one event, from 12000
	}{
		{"reno", func() congestionController { return newNewReno(1200) }, 6000},
		{"cubic", func() congestionController { return newCubic(1200) }, 8400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcA, pcB := newLoopbackPair(t)
			c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
			defer c.Close()
			if err := c.installInitial([]byte("dcid0000")); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			sentAt := now.Add(-50 * time.Millisecond)
			c.mu.Lock()
			c.cc = tc.cc()
			sp := &c.spaces[spaceInitial]
			// Eighteen packets: the peer acknowledges 1 to 17, and 0, three
			// below the largest, is lost.
			for pn := range uint64(18) {
				sp.sent.record(sentPacket{pn: pn, sentAt: sentAt, size: 1200, ackEliciting: true, payload: []byte{framePing}})
				c.cc.onSent(sentAt, 1200)
			}
			sp.nextPN = 18
			c.mu.Unlock()

			var peer ackTracker
			for pn := uint64(1); pn < 18; pn++ {
				peer.record(pn, now)
			}
			if err := c.handleAck(spaceInitial, ackFrameFor(t, &peer), now); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if got := c.cc.window(); got != tc.want {
				t.Errorf("window %d after 17 acknowledged and one lost in one frame, want %d", got, tc.want)
			}
		})
	}
}

// RFC 9002 §7.6.1: probe timeouts do not establish persistent congestion —
// three unanswered probes used to collapse the window on their own.
func TestProbeTimeoutsAloneLeaveTheWindow(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := assembleConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.mu.Lock()
	initial := c.reno().cwnd
	sp := &c.spaces[spaceInitial]
	sp.lastElicit = now
	sp.sent.record(sentPacket{pn: 0, sentAt: now, size: 100, ackEliciting: true, payload: []byte{framePing}})
	sp.nextPN = 1
	c.mu.Unlock()

	// Steps of 5 s: past each backoff of the initial PTO (1, 2, then 4 s),
	// and the third ends well short of the 30 s idle timeout. Each probe
	// pushes the idle deadline to the real clock plus 30 s; at steps of
	// 10 s, the third landed on it exactly whenever the clock had not moved
	// between the test's first read and the probe's — on Windows, which
	// reads it at the system timer's resolution — and the connection closed
	// as idle instead of probing.
	for i := 1; i <= 3; i++ {
		now = now.Add(5 * time.Second)
		c.actOnDeadlines(now)
	}
	c.mu.Lock()
	ptoCount, cwnd := c.ptoCount, c.reno().cwnd
	c.mu.Unlock()
	if ptoCount != 3 {
		t.Fatalf("ptoCount %d after three expiries, want 3", ptoCount)
	}
	if cwnd != initial {
		t.Errorf("cwnd %d after three probe timeouts, want %d untouched", cwnd, initial)
	}
}

// RFC 9002 §6.2.2.1: a server whose anti-amplification budget is spent does
// not arm the PTO — the count stays where it is and no probe leaves — until
// a datagram from the client reopens the budget, when a deadline already
// past fires at once.
func TestNoProbeTimeoutUnderTheAmplificationLimit(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := assembleConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.mu.Lock()
	c.amplActive, c.amplRecv, c.amplSent = true, 1200, 3600 // the budget is spent
	sp := &c.spaces[spaceInitial]
	sp.lastElicit = now.Add(-time.Minute) // the PTO deadline is long past
	sp.sent.record(sentPacket{pn: 0, sentAt: sp.lastElicit, size: 1200, ackEliciting: true, payload: []byte{framePing}})
	sp.nextPN = 1
	c.mu.Unlock()

	for _, d := range []time.Duration{0, 5 * time.Second, 10 * time.Second} {
		c.actOnDeadlines(now.Add(d))
	}
	c.mu.Lock()
	ptoCount, nextPN := c.ptoCount, c.spaces[spaceInitial].nextPN
	c.mu.Unlock()
	if ptoCount != 0 || nextPN != 1 {
		t.Fatalf("under the amplification limit, ptoCount %d and nextPN %d; want 0 and 1 (nothing probed)", ptoCount, nextPN)
	}

	c.mu.Lock()
	c.amplRecv += 1200 // the client's next datagram
	c.mu.Unlock()
	c.actOnDeadlines(now.Add(10 * time.Second))
	c.mu.Lock()
	ptoCount, nextPN = c.ptoCount, c.spaces[spaceInitial].nextPN
	c.mu.Unlock()
	if ptoCount != 1 || nextPN == 1 {
		t.Errorf("with the budget reopened, ptoCount %d and nextPN %d; want 1 and a probe sent", ptoCount, nextPN)
	}
}

// RFC 9002 A.11: discarding a packet number space resets the probe count —
// the backoff was about that space's unanswered probes.
func TestDiscardingASpaceResetsTheProbeCount(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	if err := c.installInitial([]byte("dcid0000")); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ptoCount = 2
	c.discardSpaceLocked(spaceInitial)
	if c.ptoCount != 0 {
		t.Errorf("ptoCount %d after discarding the Initial space, want 0", c.ptoCount)
	}
}

// RFC 9000 §10.3.1: a reset token is compared only for the connection IDs
// this end has used — a reset answers a packet, which named one of those.
// The preferred_address identifier and NEW_CONNECTION_IDs still in reserve
// carry tokens too; a datagram ending in one of them is noise, and the
// connection goes on.
func TestStatelessResetTokenOfAnUnusedIDIsNotCompared(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	used := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	reserve := [16]byte{1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 121, 98, 219}
	c.mu.Lock()
	c.peerCIDs = []peerCID{
		{seq: 0, cid: []byte("dcid0000"), used: true, token: used},
		{seq: 1, cid: []byte("dcid0001"), token: reserve}, // issued, never sent under
	}
	c.mu.Unlock()

	reset := func(token [16]byte) []byte {
		d := make([]byte, 40)
		d[0] = 0x40
		for i := 1; i < len(d)-16; i++ {
			d[i] = byte(i * 7)
		}
		copy(d[len(d)-16:], token[:])
		return d
	}
	if err := c.receive(reset(reserve), pcB.LocalAddr()); errors.Is(err, ErrStatelessReset) {
		t.Fatal("a datagram ending in the token of an identifier never used was taken for a stateless reset")
	}
	if err := c.Err(); err != nil {
		t.Fatalf("the connection ended on it: %v", err)
	}
	// The token of the identifier in use is the reset it looks like.
	if err := c.receive(reset(used), pcB.LocalAddr()); !errors.Is(err, ErrStatelessReset) {
		t.Fatalf("receive returned %v for the used identifier's token, want ErrStatelessReset", err)
	}
}

// RFC 9000 §7.5 again, for the other way of filling the buffer: CRYPTO data
// in many disjoint fragments, each a byte. The reassembly used to bound the
// fragments it parked, and closed the connection past 4096 of them; the
// CRYPTO buffer has no fragment count, so every other byte of the whole
// window parks — 32768 fragments — and only a byte past the window is
// refused, with CRYPTO_BUFFER_EXCEEDED as for any other.
func TestCryptoFragmentsAreBoundedByTheWindowAlone(t *testing.T) {
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	defer c.Close()
	for off := uint64(1); off < maxCryptoBuffer; off += 2 {
		if err := c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: off, Data: []byte("x")}); err != nil {
			t.Fatalf("one-byte CRYPTO fragment at %d refused: %v", off, err)
		}
	}
	if held := c.spaces[spaceInitial].crypto.held; held != maxCryptoBuffer/2 {
		t.Fatalf("%d bytes parked, want %d", held, maxCryptoBuffer/2)
	}
	err := c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: maxCryptoBuffer, Data: []byte("x")})
	te := &transportError{}
	if !errors.As(err, &te) || te.code != transportCryptoBufferExceeded {
		t.Errorf("a byte past the window: got %v, want CRYPTO_BUFFER_EXCEEDED (0x0d)", err)
	}
}

// RFC 9000 §7.3: after a Retry, the server's retry_source_connection_id
// must be present and equal to the Retry's Source Connection ID — which may
// be zero-length. Absent and empty both read as a nil slice; the presence
// is what tells them apart, as for initial_source_connection_id.
func TestARetryWithAnEmptySourceIDStillNeedsItsEcho(t *testing.T) {
	dcid, scid := []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}
	c := assembleConn(&fuzzSink{addr: "rsc:self"}, fakeFuzzAddr("rsc:peer"), dcid, scid, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.initialDCID = dcid
	c.mu.Lock()
	c.retried, c.retrySCID = true, nil // the Retry carried an empty Source Connection ID
	c.mu.Unlock()
	srv := DefaultConfig()
	srv.initialSourceCID = dcid // what the client checks it against here
	srv.originalDCID = dcid
	err := c.handlePeerParameters(appendParameters(nil, srv.TransportParameters))
	te := &transportError{}
	if !errors.As(err, &te) || te.code != transportParameterError {
		t.Fatalf("parameters without retry_source_connection_id after a Retry: %v, want TRANSPORT_PARAMETER_ERROR", err)
	}
	if !strings.Contains(err.Error(), "Retry") {
		t.Fatalf("refused for another reason: %v", err)
	}
}
