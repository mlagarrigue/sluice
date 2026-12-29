package quic

import (
	"bytes"
	"crypto/tls"
	"errors"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// The bounds and presence checks RFC 9000 names: each case closes with the
// code the RFC gives it, and a parameter announced at zero is not mistaken
// for its absence.

func wantCode(t *testing.T, err error, code uint64, what string) {
	t.Helper()
	te := &transportError{}
	if !errors.As(err, &te) || te.code != code {
		t.Errorf("%s returned %v, want transport error %#x", what, err, code)
	}
}

func appendParam(dst []byte, id uint64, val []byte) []byte {
	dst = varint.Append(dst, id)
	dst = varint.Append(dst, uint64(len(val)))
	return append(dst, val...)
}

// clientParamsFor is a client's parameter block as the server conn below
// expects it, with extra appended.
func clientParamsFor(extra ...byte) []byte {
	p := DefaultConfig()
	p.initialSourceCID = []byte{1, 2, 3, 4}
	return append(appendParameters(nil, p.TransportParameters), extra...)
}

func boundsConn(t *testing.T, isClient bool) *Conn {
	t.Helper()
	c := newConn(&fuzzSink{addr: "bounds:self"}, fakeFuzzAddr("bounds:peer"),
		[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, isClient, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// RFC 9000 §4.6, §19.11, §19.14: a MAX_STREAMS or STREAMS_BLOCKED over 2^60
// is FRAME_ENCODING_ERROR; 2^60 itself is the ceiling and legal.
func TestAStreamCountOverTheVarintCeilingIsAFrameEncodingError(t *testing.T) {
	for _, f := range []struct {
		typ  byte
		name string
	}{
		{frameMaxStreams, "MAX_STREAMS"},
		{frameMaxStreams | 1, "MAX_STREAMS (uni)"},
		{frameStreamsBlocked, "STREAMS_BLOCKED"},
		{frameStreamsBlocked | 1, "STREAMS_BLOCKED (uni)"},
	} {
		c := boundsConn(t, false)
		err := c.frames(spaceApplication, varint.Append([]byte{f.typ}, maxStreamsLimit+1), time.Now())
		wantCode(t, err, transportFrameEncoding, f.name+" 2^60+1")
		if err := c.frames(spaceApplication, varint.Append([]byte{f.typ}, maxStreamsLimit), time.Now()); err != nil {
			t.Errorf("%s 2^60 was refused: %v", f.name, err)
		}
	}
}

// RFC 9000 §4.6: the same bound on initial_max_streams_* is
// TRANSPORT_PARAMETER_ERROR.
func TestInitialMaxStreamsOverTheVarintCeilingIsAParameterError(t *testing.T) {
	for _, id := range []uint64{paramInitialMaxStreamsBidi, paramInitialMaxStreamsUni} {
		_, err := parseParameters(appendParam(nil, id, varint.Append(nil, maxStreamsLimit+1)))
		wantCode(t, err, transportParameterError, "initial_max_streams 2^60+1")
		p, err := parseParameters(appendParam(nil, id, varint.Append(nil, maxStreamsLimit)))
		if err != nil || p.InitialMaxStreamsBidi+p.InitialMaxStreamsUni != maxStreamsLimit {
			t.Errorf("initial_max_streams 2^60 parsed as %+v, %v", p, err)
		}
	}
}

// RFC 9000 §19.7: a server that receives NEW_TOKEN closes with
// PROTOCOL_VIOLATION — "receipt of a NEW_TOKEN frame", whatever its token,
// so an empty one too: the FRAME_ENCODING_ERROR of an empty token is the
// client's rule. A client reads a well-formed frame without complaint.
func TestNewTokenReceivedByAServerIsAProtocolViolation(t *testing.T) {
	newToken := []byte{frameNewToken, 0x01, 0xaa}
	err := boundsConn(t, false).frames(spaceApplication, newToken, time.Now())
	wantCode(t, err, transportProtocolViolation, "NEW_TOKEN at a server")
	err = boundsConn(t, false).frames(spaceApplication, []byte{frameNewToken, 0x00}, time.Now())
	wantCode(t, err, transportProtocolViolation, "an empty NEW_TOKEN at a server")
	if err := boundsConn(t, true).frames(spaceApplication, newToken, time.Now()); err != nil {
		t.Errorf("a client refused NEW_TOKEN: %v", err)
	}
}

// RFC 9000 §7.4: an identifier twice is TRANSPORT_PARAMETER_ERROR, whether
// this package decodes it or not.
func TestDuplicateParameterIsAParameterError(t *testing.T) {
	twice := appendParam(appendParam(nil, paramInitialMaxData, varint.Append(nil, 1)), paramInitialMaxData, varint.Append(nil, 2))
	_, err := parseParameters(twice)
	wantCode(t, err, transportParameterError, "initial_max_data twice")

	const unknown = 0x1b // a §18.1 reserved identifier, skipped when seen once
	once := appendParam(nil, unknown, []byte{1})
	if _, err := parseParameters(once); err != nil {
		t.Errorf("an unknown identifier was refused: %v", err)
	}
	_, err = parseParameters(appendParam(once, unknown, []byte{1}))
	wantCode(t, err, transportParameterError, "an unknown identifier twice")

	const high = 0x4000 // above the 64 identifiers the bitmask tracks
	_, err = parseParameters(appendParam(appendParam(nil, high, nil), high, nil))
	wantCode(t, err, transportParameterError, "a high identifier twice")
}

// RFC 9000 §7.4: an integer parameter is exactly one varint. Bytes after
// it, or a length that cuts it short, are an invalid value; so is a block
// that stops mid-parameter.
func TestIntegerParameterMustBeExactlyOneVarint(t *testing.T) {
	trailing := appendParam(nil, paramInitialMaxData, append(varint.Append(nil, 1), 0))
	_, err := parseParameters(trailing)
	wantCode(t, err, transportParameterError, "a varint followed by a byte")

	short := appendParam(nil, paramInitialMaxData, []byte{0x80}) // a 4-byte varint, 1 byte given
	_, err = parseParameters(short)
	wantCode(t, err, transportParameterError, "a varint cut short")

	_, err = parseParameters([]byte{byte(paramInitialMaxData), 0x04, 0x00})
	wantCode(t, err, transportParameterError, "a value cut short by the block")

	_, err = parseParameters([]byte{0x80})
	wantCode(t, err, transportParameterError, "an identifier cut short")

	_, err = parseParameters([]byte{byte(paramInitialMaxData), 0x40}) // a 2-byte length, 1 byte given
	wantCode(t, err, transportParameterError, "a length cut short")

	if _, err := parseParameters(appendParam(nil, paramInitialMaxData, varint.Append(nil, 1))); err != nil {
		t.Errorf("one exact varint was refused: %v", err)
	}
}

// RFC 9000 §18.2: the defaults of 3 and 25 ms are for an absent parameter;
// an announced 0 is 0.
func TestAckDelayParametersAnnouncedAtZeroAreNotTheDefaults(t *testing.T) {
	c := boundsConn(t, false)
	if err := c.handlePeerParameters(clientParamsFor()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	exp, delay := c.peerAckDelayExponentLocked(), c.peerMaxAckDelayLocked()
	c.mu.Unlock()
	if exp != 3 || delay != 25*time.Millisecond {
		t.Errorf("absent parameters read as exponent %d, max_ack_delay %v; want the defaults 3 and 25ms", exp, delay)
	}

	c = boundsConn(t, false)
	zeros := appendParam(appendParam(clientParamsFor(), paramAckDelayExponent, varint.Append(nil, 0)), paramMaxAckDelay, varint.Append(nil, 0))
	if err := c.handlePeerParameters(zeros); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	exp, delay = c.peerAckDelayExponentLocked(), c.peerMaxAckDelayLocked()
	c.mu.Unlock()
	if exp != 0 || delay != 0 {
		t.Errorf("parameters announced at 0 read as exponent %d, max_ack_delay %v; want 0 and 0", exp, delay)
	}
}

// RFC 9000 §17.2.1: the unused bits of a Version Negotiation packet are
// arbitrary, with the header form and (SHOULD) the fixed bit set. Drawn, so
// a run of packets is not all one value.
func TestVersionNegotiationDrawsItsUnusedBits(t *testing.T) {
	seen := map[byte]bool{}
	for range 32 {
		first := appendVersionNegotiation(nil, []byte{1}, []byte{2}, version1)[0]
		if first&0xc0 != 0xc0 {
			t.Fatalf("first byte %#x: header form or fixed bit clear", first)
		}
		seen[first&0x3f] = true
	}
	if len(seen) < 2 {
		t.Errorf("32 Version Negotiation packets all share one first byte: %v", seen)
	}
}

// RFC 9000 §17.2.5 gives a Retry's four unused bits the same status as the
// Version Negotiation's: arbitrary, ignored by the client. Drawn the same
// way, under a header that still reads as a long-header Retry whose tag
// verifies, since the tag covers the first byte too.
func TestRetryDrawsItsUnusedBits(t *testing.T) {
	odcid := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	seen := map[byte]bool{}
	for range 32 {
		pkt := appendRetryPacket(nil, []byte{1}, []byte{2}, odcid, []byte("token"))
		if pkt[0]&0xf0 != 0xf0 {
			t.Fatalf("first byte %#x: not a long-header Retry with the fixed bit", pkt[0])
		}
		if !verifyRetryTag(odcid, pkt) {
			t.Fatalf("first byte %#x: the integrity tag does not verify", pkt[0])
		}
		seen[pkt[0]&0x0f] = true
	}
	if len(seen) < 2 {
		t.Errorf("32 Retry packets all share one first byte: %v", seen)
	}
}

// RFC 9000 §7.3: initial_source_connection_id is mandatory for both
// endpoints, and its absence is TRANSPORT_PARAMETER_ERROR — also against a
// peer whose own identifier is zero-length, where the absent parameter used
// to compare equal to the empty identifier. Present and empty is the legal
// announcement of such a peer, and stays accepted.
func TestMissingInitialSourceCIDIsRefusedEvenForAnEmptyPeerCID(t *testing.T) {
	// A client block with every identifier parameter left out.
	absent := appendParam(nil, paramInitialMaxData, varint.Append(nil, 1<<20))
	absent = appendParam(absent, paramInitialMaxStreamsBidi, varint.Append(nil, 100))

	c := boundsConn(t, false)
	c.mu.Lock()
	c.dcid = nil // the peer's source identifier is zero-length
	c.mu.Unlock()
	wantCode(t, c.handlePeerParameters(absent), transportParameterError, "an absent initial_source_connection_id against an empty peer identifier")

	c = boundsConn(t, false)
	c.mu.Lock()
	c.dcid = nil
	c.mu.Unlock()
	present := appendParam(absent, paramInitialSourceCID, nil)
	if err := c.handlePeerParameters(present); err != nil {
		t.Errorf("a present, empty initial_source_connection_id from a peer with an empty identifier was refused: %v", err)
	}

	// This end announces its own identifier even when it is empty.
	var p TransportParameters
	if got := appendParameters(nil, p); !bytes.Contains(got, []byte{byte(paramInitialSourceCID), 0}) {
		t.Errorf("an empty initial_source_connection_id was not announced: %x", got)
	}
}

// RFC 9000 §8.1: prior to validating the client address, a server MUST NOT
// send more than three times the bytes it has received. A 0-RTT packet held
// for its keys and replayed by releaseEarly must not raise that budget a
// second time: its bytes arrived once. Until 2026-10-26 the replay went back
// through admitSource, which counted them again — 36 bytes received counted
// as 72, so the allowance grew by three times the replayed bytes while the
// client's address was still unvalidated. A client that coalesces its 0-RTT
// with its Initial, the ordinary way to send it, reached it on every
// connection.
func TestDeferredEarlyReplayIsNotCountedTwice(t *testing.T) {
	zeroRTT := func(dcid []byte) []byte {
		b := []byte{0xc0 | packetZeroRTT<<4, 0, 0, 0, 1, byte(len(dcid))}
		b = append(b, dcid...)
		b = append(b, 0)
		b = varint.Append(b, 24)
		return append(b, make([]byte, 24)...)
	}

	server := boundsConn(t, false)
	server.mu.Lock()
	server.early = newEarlyGate(0, 0) // a server that admits 0-RTT holds the packet
	server.amplActive, server.amplRecv, server.amplSent = true, 0, 0
	server.mu.Unlock()

	datagram := zeroRTT(server.scid)
	if err := server.receiveAt(datagram, fakeFuzzAddr("bounds:peer"), time.Now()); err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	held, afterArrival := len(server.deferredEarly), server.amplRecv
	server.mu.Unlock()
	if held != 1 {
		t.Fatalf("the 0-RTT packet was not held: %d deferred", held)
	}
	if afterArrival != int64(len(datagram)) {
		t.Fatalf("amplRecv = %d after arrival, want %d (the datagram, counted once)", afterArrival, len(datagram))
	}

	// The early secret arrives; the held packet is replayed.
	s, err := suiteFor(tls.TLS_AES_128_GCM_SHA256)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newOpenerSuite(make([]byte, 32), s)
	if err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	server.earlyOpener = opener
	server.mu.Unlock()
	if err := server.releaseEarly(); err != nil {
		t.Fatal(err)
	}

	server.mu.Lock()
	afterReplay, active := server.amplRecv, server.amplActive
	server.mu.Unlock()
	if !active {
		t.Fatal("the amplification limit was lifted; the client address is not validated yet")
	}
	if afterReplay != int64(len(datagram)) {
		t.Errorf("amplRecv = %d after the replay, want %d: the replayed bytes were counted a second time, raising the 3x budget by %d",
			afterReplay, len(datagram), 3*(afterReplay-int64(len(datagram))))
	}
}

// RFC 9000 §10.1 floors the idle timeout at three probe timeouts, as a MUST
// with no bound on the result. A peer that announces max_idle_timeout 1 s
// and max_ack_delay 5 s, both legal (§18.2), gets three PTOs of more than
// fifteen seconds before the connection is given up. Until 2026-11-03 the
// floor stopped at ten seconds, for the Listener slot such a peer holds;
// but a peer that wants to keep a slot sends a PING now and then, and the
// bound on that is MaxConns and MaxConnsPerIP, not the floor.
func TestTheIdleFloorIsNotCapped(t *testing.T) {
	c := boundsConn(t, false)
	c.mu.Lock()
	c.idleTimeout = time.Second
	c.peerParams.maxAckDelay = 5 * time.Second
	c.peerParams.sawMaxAckDelay = true
	c.hasPeerParams = true
	// Last activity eleven seconds ago: past the old ten-second cap, short
	// of the three PTOs.
	last := time.Now().Add(-11 * time.Second)
	c.idleDeadline = last.Add(c.idleTimeout)
	floor := 3 * c.rtt.pto(c.peerMaxAckDelayLocked())
	deadline := c.idleDeadlineLocked()
	c.mu.Unlock()
	if floor <= 15*time.Second {
		t.Fatalf("three PTOs come to %v, not over fifteen seconds; the case under test is not reached", floor)
	}
	if want := last.Add(floor); !deadline.Equal(want) {
		t.Errorf("idle deadline %v after the last activity, want three PTOs, %v", deadline.Sub(last), floor)
	}

	c.actOnDeadlines(time.Now())
	select {
	case <-c.closed:
		t.Errorf("the connection was given up 11s after its last activity, before three PTOs (%v): §10.1's floor was cut short", floor)
	default:
	}
}

// The floor itself stays: a connection whose peer is slow enough that three
// PTOs exceed the idle timeout is not torn down at the timeout, which is
// what §10.1's MUST is for — room for several probes to be sent and lost.
func TestTheIdleFloorStillDefersTheTimeout(t *testing.T) {
	c := boundsConn(t, false)
	c.mu.Lock()
	// An idle timeout far under three PTOs, and a deadline already past it.
	c.idleTimeout = 10 * time.Millisecond
	c.peerParams.maxAckDelay = 500 * time.Millisecond
	c.peerParams.sawMaxAckDelay = true
	c.hasPeerParams = true
	c.idleDeadline = time.Now().Add(-5 * time.Millisecond)
	floor := 3 * c.rtt.pto(c.peerMaxAckDelayLocked())
	c.mu.Unlock()
	if floor <= c.idleTimeout {
		t.Fatalf("three PTOs come to %v, not over the idle timeout %v; the case under test is not reached",
			floor, c.idleTimeout)
	}
	c.actOnDeadlines(time.Now())
	select {
	case <-c.closed:
		t.Error("the connection was given up at its idle timeout although three PTOs had not passed: §10.1's floor is gone")
	default:
	}
}

// Once the floor holds the connection and the peer has fallen silent, with
// no path change to reset the probe backoff, at most two probe timeouts
// fire before the idle close, and when it closes depends
// on where the idle clock started. With no receive since the first
// ack-eliciting packet, the clock runs from that one and the floored deadline
// is three PTOs after it: the first probe, a PTO after the last packet,
// leaves; the second, three PTOs after it, does not, and the connection
// closes at the deadline. A receive that acknowledges nothing, after the
// packet and before the probe, moves the clock to the receive and rearms it:
// the floored deadline is three PTOs after the receive, the first probe is
// then the first ack-eliciting send since the receive and restarts the clock
// at itself, so the deadline becomes three PTOs after the probe, the second
// probe, two PTOs after the first, still falls before it, and the connection
// closes four PTOs after the packet.
func TestTheIdleFloorLetsAtMostTwoProbeTimeoutsOutOnASilentPath(t *testing.T) {
	for _, tc := range []struct {
		name         string
		silentRecv   bool // a packet that acknowledges nothing arrives after the send
		wantTimeouts uint64
		closeAfter   int // PTOs between the send and the idle close
	}{
		{"no receive since the send", false, 1, 3},
		{"a receive that acknowledges nothing", true, 2, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := assembleConn(&fuzzSink{addr: "floor:self"}, fakeFuzzAddr("floor:peer"),
					[]byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
				defer func() { _ = c.Close() }()
				installAppSealer(t, c)
				c.mu.Lock()
				c.handshakeConfirmed = true
				c.rtt.sampled = true
				c.rtt.latest, c.rtt.min, c.rtt.smoothed = 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
				c.rtt.variance = 0
				c.hasPeerParams = true
				c.peerParams.sawMaxAckDelay = true
				c.peerParams.maxAckDelay = 0
				pto := c.rtt.pto(c.peerMaxAckDelayLocked())
				c.idleTimeout = 10 * time.Millisecond // far under three PTOs: the floor holds
				c.mu.Unlock()
				if 3*pto <= c.idleTimeout {
					t.Fatalf("three PTOs come to %v, not over the idle timeout %v; the case under test is not reached", 3*pto, c.idleTimeout)
				}

				sent := time.Now()
				sendPing(t, c)
				if tc.silentRecv {
					time.Sleep(pto / 2)
					recvAt := time.Now()
					if err := c.processPacket(spaceApplication, false, 0, []byte{framePadding}, recvAt); err != nil {
						t.Fatal(err)
					}
					c.mu.Lock()
					deadline := c.idleDeadlineLocked()
					c.mu.Unlock()
					if want := recvAt.Add(3 * pto); !deadline.Equal(want) {
						t.Errorf("idle deadline %v after the receive, want three PTOs, %v: the receive did not move the idle clock",
							deadline.Sub(recvAt), 3*pto)
					}
				}

				closed := func() bool {
					synctest.Wait() // an idle close runs on its own goroutine
					select {
					case <-c.closed:
						return true
					default:
						return false
					}
				}
				for passes := 0; passes < 100 && !closed(); passes++ {
					now := time.Now()
					next := c.actOnDeadlines(now) // timerLoop's pass
					if next.IsZero() {
						break
					}
					time.Sleep(next.Sub(now))
				}
				closedAt := time.Now()
				c.mu.Lock()
				fired := c.ptoFired
				c.mu.Unlock()
				if !closed() {
					t.Fatalf("the connection was not closed for inactivity after %v probe timeouts", fired)
				}
				if fired != tc.wantTimeouts {
					t.Errorf("%d probe timeouts before the idle close, want %d", fired, tc.wantTimeouts)
				}
				if got, want := closedAt.Sub(sent), time.Duration(tc.closeAfter)*pto; got != want {
					t.Errorf("idle close %v after the send, want %d PTOs, %v", got, tc.closeAfter, want)
				}
			})
		})
	}
}

// The floored deadline is also what the loops wait for. While the floor
// holds a connection past its raw idle deadline, actOnDeadlines returns the
// floored deadline as the next one pending — never the raw one, which is in
// the past: timerLoop would then compute wait = 0, re-arm at once and spin,
// taking c.mu at each turn, until the floor let go. readLoop and readLoopFed
// read the same deadline (idleDeadlineLocked) for the same reason.
func TestIdleFloorDoesNotSpinTheLoops(t *testing.T) {
	c := boundsConn(t, false)
	c.mu.Lock()
	c.idleTimeout = 10 * time.Millisecond
	c.peerParams.maxAckDelay = 500 * time.Millisecond
	c.peerParams.sawMaxAckDelay = true
	c.hasPeerParams = true
	c.idleDeadline = time.Now().Add(-5 * time.Millisecond)
	floor := 3 * c.rtt.pto(c.peerMaxAckDelayLocked())
	floored := c.idleDeadline.Add(floor - c.idleTimeout)
	c.mu.Unlock()
	if floor <= c.idleTimeout {
		t.Fatalf("three PTOs come to %v, not over the idle timeout %v; the case under test is not reached",
			floor, c.idleTimeout)
	}

	now := time.Now()
	next := c.actOnDeadlines(now)
	select {
	case <-c.closed:
		t.Fatal("the connection was given up at its idle timeout although three PTOs had not passed: §10.1's floor is gone")
	default:
	}
	if next.IsZero() {
		t.Fatal("actOnDeadlines returned no deadline while the idle floor still runs")
	}
	if !next.After(now) {
		t.Fatalf("actOnDeadlines returned a deadline %v before now: timerLoop waits 0 and spins until the floor lets go, %v later",
			now.Sub(next), floored.Sub(now))
	}
	if !next.Equal(floored) {
		t.Errorf("actOnDeadlines returned %v as the next deadline, want the floored idle deadline %v", next, floored)
	}
}

// Every number this package puts on the wire travels as a variable-length
// integer, bounded at 2^62-1 (RFC 9000 §16), and internal/varint.Append
// panics past it. A value the caller passes — a transport parameter, an
// error code — is refused at the API with an error naming it, before
// anything changes: TransportParameters.check used to let 2^62 through and
// appendParameters panicked on the first handshake, on a Listener's read
// goroutine; CloseWithError used to panic inside closeOnce with c.mu held
// and the sync.Once consumed, leaving a connection nothing could lock or
// close; Reset and StopSending used to panic after marking the stream.
func TestCallerValuesPastTheVarintCeilingAreRefused(t *testing.T) {
	t.Run("transport parameters", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			set  func(p *TransportParameters, v uint64)
		}{
			{"InitialMaxData", func(p *TransportParameters, v uint64) { p.InitialMaxData = v }},
			{"InitialMaxStreamDataUni", func(p *TransportParameters, v uint64) { p.InitialMaxStreamDataUni = v }},
			{"InitialMaxStreamDataBidiLocal", func(p *TransportParameters, v uint64) { p.InitialMaxStreamDataBidiLocal = v }},
			{"InitialMaxStreamDataBidiRemote", func(p *TransportParameters, v uint64) { p.InitialMaxStreamDataBidiRemote = v }},
			// ActiveConnIDLimit has a lower bound of its own, maxActiveConnIDLimit
			// (TestActiveConnIDLimitIsBounded): 2^62-1 is refused there.
		} {
			for _, v := range []uint64{1 << 62, ^uint64(0)} {
				p := DefaultConfig()
				tc.set(&p.TransportParameters, v)
				err := p.check()
				if err == nil || !strings.Contains(err.Error(), tc.name) {
					t.Errorf("%s = %d: check returned %v, want an error naming the field", tc.name, v, err)
				}
			}
			p := DefaultConfig()
			tc.set(&p.TransportParameters, varint.Max)
			if err := p.check(); err != nil {
				t.Errorf("%s = 2^62-1: check returned %v, want nil — the ceiling itself is encodable", tc.name, err)
			}
		}
		for _, tc := range []struct {
			name string
			set  func(p *TransportParameters, v uint64)
		}{
			{"InitialMaxStreamsBidi", func(p *TransportParameters, v uint64) { p.InitialMaxStreamsBidi = v }},
			{"InitialMaxStreamsUni", func(p *TransportParameters, v uint64) { p.InitialMaxStreamsUni = v }},
		} {
			// Every count past maxStreamsAnnounced is refused, §4.6's 2^60
			// among them: one STREAM frame opens every stream below it.
			for _, v := range []uint64{maxStreamsAnnounced + 1, maxStreamsLimit, maxStreamsLimit + 1} {
				p := DefaultConfig()
				tc.set(&p.TransportParameters, v)
				if err := p.check(); err == nil || !strings.Contains(err.Error(), tc.name) {
					t.Errorf("%s = %d: check returned %v, want an error naming the field", tc.name, v, err)
				}
			}
			p := DefaultConfig()
			tc.set(&p.TransportParameters, maxStreamsAnnounced)
			if err := p.check(); err != nil {
				t.Errorf("%s = %d: check returned %v, want nil", tc.name, maxStreamsAnnounced, err)
			}
		}
		// What check accepts, appendParameters encodes without a panic.
		p := DefaultConfig()
		p.InitialMaxData, p.InitialMaxStreamsBidi = varint.Max, maxStreamsAnnounced
		if err := p.check(); err != nil {
			t.Fatal(err)
		}
		_ = appendParameters(nil, p.TransportParameters)
	})

	t.Run("close codes", func(t *testing.T) {
		c := boundsConn(t, false)
		installAppSealer(t, c)
		if err := c.CloseWithError(1 << 62); err == nil {
			t.Fatal("CloseWithError(1<<62) returned nil, want a refusal")
		}
		if err := c.ShutdownWithError(t.Context(), 1<<62); err == nil {
			t.Fatal("ShutdownWithError(ctx, 1<<62) returned nil, want a refusal")
		}
		// The timer loop takes c.mu on its own schedule, so a TryLock
		// would fail by chance: a Lock that returns within a second is
		// the proof the refusal left the mutex free.
		locked := make(chan struct{})
		go func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			close(locked)
		}()
		select {
		case <-locked:
		case <-time.After(time.Second):
			t.Fatal("c.mu is held after the refusals: the connection can no longer be locked")
		}
		select {
		case <-c.closed:
			t.Fatal("the connection closed on a refused code")
		default:
		}
		// The sync.Once was not consumed: a close with a legal code still
		// closes.
		if err := c.CloseWithError(1); err != nil {
			t.Fatal(err)
		}
		select {
		case <-c.closed:
		default:
			t.Fatal("CloseWithError(1) after a refused code did not close the connection: closeOnce was consumed by the refusal")
		}
	})

	t.Run("stream codes", func(t *testing.T) {
		c := boundsConn(t, false)
		installAppSealer(t, c)
		c.mu.Lock()
		c.peerMaxStreamsBidi = 1
		c.hasPeerParams = true
		c.mu.Unlock()
		s, err := c.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Reset(1 << 62); err == nil {
			t.Error("Reset(1<<62) returned nil, want a refusal")
		}
		if err := s.StopSending(1 << 62); err == nil {
			t.Error("StopSending(1<<62) returned nil, want a refusal")
		}
		c.mu.Lock()
		reset, sendClosed := s.writeReset, s.sendClosed
		c.mu.Unlock()
		s.mu.Lock()
		taken := s.endTaken
		s.mu.Unlock()
		if reset || sendClosed || taken {
			t.Errorf("after the refusals writeReset=%v sendClosed=%v endTaken=%v, want all false: a refused code changes nothing", reset, sendClosed, taken)
		}
	})
}

// peerRetiredSelf is a ring that never grows with the connection's age:
// every NEW_CONNECTION_ID scans it (retiredSelfLocked), so a list that kept
// one sequence per migration would make that scan grow for the connection's
// life. The newest retirement is remembered, the oldest past the ring is not.
func TestRetiredSelfRingIsBounded(t *testing.T) {
	c := boundsConn(t, false)
	c.mu.Lock()
	defer c.mu.Unlock()
	const retired = 10 * maxRetiredSelf
	for seq := uint64(1); seq <= retired; seq++ {
		c.noteRetiredSelfLocked(seq)
	}
	if got := len(c.peerRetiredSelf); got > maxRetiredSelf {
		t.Fatalf("%d sequences remembered after %d retirements, want at most %d", got, retired, maxRetiredSelf)
	}
	if !c.retiredSelfLocked(retired) {
		t.Error("the newest retirement is not remembered")
	}
	if c.retiredSelfLocked(1) {
		t.Error("the oldest retirement is still remembered past the ring")
	}
}

// One packet of 1 451 PINGs parses to as many frames. The scratch that
// held them is kept while such packets keep coming — dropped at once, the
// next one grew it again (TestDensePacketsAllocateAtMostFourBytesPerByte)
// — and let go keepDenseFor ordinary packets later, so that one packet does
// not make the connection hold it for its whole life. An ordinary packet's
// scratch is always kept, which is what the scratch is for.
func TestParseScratchDoesNotKeepAPacketOfPings(t *testing.T) {
	c := assembleConn(&fuzzSink{addr: "scratch:self"}, fakeFuzzAddr("scratch:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	pings := bytes.Repeat([]byte{framePing}, 1451)
	if err := c.frames(spaceApplication, pings, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := cap(c.parseScratch); got < 1451 {
		t.Errorf("after 1451 PINGs the connection keeps a scratch of %d frames, want the one that held them", got)
	}
	for i := range keepDenseFor {
		if err := c.frames(spaceApplication, pings[:3], time.Now()); err != nil {
			t.Fatal(err)
		}
		if i == keepDenseFor-2 && cap(c.parseScratch) <= maxKeptFrames {
			t.Fatalf("the dense scratch was let go after %d ordinary packets, want %d", i+1, keepDenseFor)
		}
	}
	if got := cap(c.parseScratch); got > maxKeptFrames {
		t.Errorf("after %d ordinary packets the connection keeps a scratch of %d frames, want at most %d", keepDenseFor, got, maxKeptFrames)
	}
	if err := c.frames(spaceApplication, pings[:3], time.Now()); err != nil {
		t.Fatal(err)
	}
	if c.parseScratch == nil {
		t.Error("an ordinary packet's scratch was not kept")
	}
}

// RFC 9000 §21.9: a packet of one-byte frames costs what its bytes cost. A
// 1 400-byte packet of PINGs, or of two-byte MAX_DATA frames, allocated on
// every packet a frame slice of 80 bytes per frame, grown by doubling —
// some 300 KB, two hundred times the packet — because the scratch that held
// the previous one was let go. The bound is 4 bytes allocated per byte
// received; the same bytes as PADDING and one PING are the control.
func TestDensePacketsAllocateAtMostFourBytesPerByte(t *testing.T) {
	c := assembleConn(&fuzzSink{addr: "dense:self"}, fakeFuzzAddr("dense:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	perPacket := func(payload []byte) uint64 {
		t.Helper()
		for range 3 {
			if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		const n = 200
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for range n {
			if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / n
	}

	const size = 1400
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"PADDING and one PING", append(make([]byte, size-1), framePing)}, // PADDING is 0x00
		{"PINGs", bytes.Repeat([]byte{framePing}, size)},
		{"MAX_DATA frames", bytes.Repeat([]byte{frameMaxData, 0x00}, size/2)},
	} {
		if got := perPacket(tc.payload); got > 4*size {
			t.Errorf("a %d-byte packet of %s allocates %d bytes (%d per byte received), want at most %d", size, tc.name, got, got/size, 4*size)
		}
	}
}

// RFC 9000 §4.1: a receiver closes with FLOW_CONTROL_ERROR when the sender
// goes past the connection limit. Two RESET_STREAMs in one packet, each of
// final size 1000, under a connection limit of 1000: the first used to
// credit its unread bytes back at once and raise the limit the second was
// checked against, so both passed. The packet's growth is checked against
// the limit it arrived under now; one alone still passes.
func TestResetsInOnePacketAreCheckedAgainstTheLimitTheyArrivedUnder(t *testing.T) {
	params := DefaultConfig()
	params.InitialMaxData = 1000
	params.InitialMaxStreamDataBidiRemote = 1000
	reset := func(id uint64) []byte {
		return appendFrame(nil, FrameResetStream, id, 0, 1000)
	}
	for _, tc := range []struct {
		name    string
		payload []byte
		want    bool
	}{
		{"one reset at the limit", reset(0), false},
		{"two resets past it", append(reset(0), reset(4)...), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := assembleConn(&fuzzSink{addr: "resets:self"}, fakeFuzzAddr("resets:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, params)
			t.Cleanup(func() { _ = c.Close() })
			err := c.frames(spaceApplication, tc.payload, time.Now())
			var te *transportError
			flow := errors.As(err, &te) && te.code == transportFlowControl
			if flow != tc.want {
				t.Fatalf("frames = %v; want FLOW_CONTROL_ERROR %v", err, tc.want)
			}
		})
	}
}

// RFC 9000 §7.5: "Implementations MUST support buffering at least 4096
// bytes of data received in out-of-order CRYPTO frames." The reassembly
// bounded the fragments it parks at max(held/1024, 256), so 4096 bytes in
// more than 256 disjoint fragments closed the connection with
// CRYPTO_BUFFER_EXCEEDED. CRYPTO parks in a ring now, which counts no
// fragments.
func TestCryptoAcceptsFourKilobytesOutOfOrderHoweverCut(t *testing.T) {
	c := assembleConn(&fuzzSink{addr: "crypto:self"}, fakeFuzzAddr("crypto:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	// 300 fragments of 13 or 14 bytes, 4096 bytes in all, each one byte
	// apart from the next and none at offset 0: nothing is delivered.
	const fragments, total = 300, 4096
	off := uint64(1)
	for i := range fragments {
		n := total / fragments
		if i < total%fragments {
			n++
		}
		f := Frame{Type: frameCrypto, offset: off, Data: make([]byte, n)}
		if err := c.handleCrypto(spaceHandshake, f); err != nil {
			t.Fatalf("fragment %d of %d (%d bytes parked): %v", i+1, fragments, c.spaces[spaceHandshake].crypto.held, err)
		}
		off += uint64(n) + 1
	}
	if held := c.spaces[spaceHandshake].crypto.held; held != total {
		t.Fatalf("%d bytes parked, want %d", held, total)
	}
}

// The sent record at its bound and a peer that says nothing: every PTO probe
// is refused (errRecordFull), and the probe timer's clock did not move. Once
// the backoff is capped at 2^10, the deadline actOnDeadlines returned stayed
// in the past, and timerLoop ran again at once, under mu, until the idle
// timeout. The loop is played by hand on a synctest bubble's clock, which
// the send path reads, and the passes that return no future deadline are
// counted; no duration is measured. The control is the same connection with
// its record far from the bound: every probe leaves, and the connection ends
// at its idle timeout without a pass that returns no future deadline.
func TestAFullRecordAndASilentPeerDoNotSpinTheTimerLoop(t *testing.T) {
	const filled, maxPasses = 8, 400
	run := func(t *testing.T, full bool) (stuck, passes int, fired uint64, closed bool) {
		t.Helper()
		synctest.Test(t, func(t *testing.T) {
			c := assembleConn(&fuzzSink{addr: "spin:self"}, fakeFuzzAddr("spin:peer"),
				[]byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
			defer func() { _ = c.Close() }()
			installAppSealer(t, c)
			c.mu.Lock()
			c.handshakeConfirmed = true
			// A near peer that announced max_ack_delay 0: PTO of a few
			// milliseconds, so 1024 PTOs fit under the idle timeout.
			c.rtt.sampled = true
			c.rtt.latest, c.rtt.min, c.rtt.smoothed = time.Millisecond, time.Millisecond, time.Millisecond
			c.rtt.variance = time.Millisecond / 2
			c.hasPeerParams = true
			c.peerParams.sawMaxAckDelay = true
			c.peerParams.maxAckDelay = 0
			c.idleTimeout = 30 * time.Second
			c.idleDeadline = time.Now().Add(c.idleTimeout)
			if full {
				c.spaces[spaceApplication].sent.limit = filled
			}
			for range filled {
				if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
					c.mu.Unlock()
					t.Fatalf("setup: %v", err)
				}
			}
			tracked := c.trackedLocked()
			c.mu.Unlock()
			if tracked != filled {
				t.Fatalf("setup: %d packets tracked, want %d", tracked, filled)
			}

			for passes < maxPasses {
				select {
				case <-c.closed:
					closed = true
				default:
				}
				if closed {
					break
				}
				now := time.Now()
				next := c.actOnDeadlines(now) // timerLoop's pass
				passes++
				if next.IsZero() {
					break
				}
				if next.After(now) {
					time.Sleep(next.Sub(now)) // timerLoop's wait, on the bubble's clock
					continue
				}
				stuck++ // wait = 0: the loop runs again at once
			}
			synctest.Wait() // an idle close runs on its own goroutine
			select {
			case <-c.closed:
				closed = true
			default:
			}
			c.mu.Lock()
			fired = c.ptoFired
			c.mu.Unlock()
		})
		return stuck, passes, fired, closed
	}

	t.Run("control", func(t *testing.T) {
		stuck, passes, fired, closed := run(t, false)
		if stuck != 0 || !closed {
			t.Fatalf("control: %d of %d passes returned no future deadline (%d PTOs fired), closed=%v; want 0 and an idle close",
				stuck, passes, fired, closed)
		}
	})
	t.Run("record at its bound", func(t *testing.T) {
		stuck, passes, fired, closed := run(t, true)
		if stuck != 0 {
			t.Fatalf("%d of %d timer passes returned a deadline not after now (%d PTOs counted, closed=%v): timerLoop waits 0 and spins under c.mu until the idle timeout",
				stuck, passes, fired, closed)
		}
	})
}
