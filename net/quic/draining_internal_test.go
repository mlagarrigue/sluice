package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// closeFrameBytes is a transport CONNECTION_CLOSE with NO_ERROR, no
// offending frame type and no reason phrase.
func closeFrameBytes() []byte {
	f := varint.Append(nil, frameConnectionClose)
	f = varint.Append(f, 0)
	f = varint.Append(f, 0)
	return varint.Append(f, 0)
}

// drainingConn is a keyed connection whose datagrams a recordingPC keeps,
// with the peer's sealer and its own identifier as the peer names it.
func drainingConn(t *testing.T, name string) (c *Conn, peer *packetSealer, pc *recordingPC, dcid []byte) {
	t.Helper()
	pc = &recordingPC{addr: fakeFuzzAddr(name + ":self")}
	peerPC := &recordingPC{addr: fakeFuzzAddr(name + ":peer")}
	c, peer = newKeyedConnOn(t, pc, peerPC)
	return c, peer, pc, []byte("scid0000")
}

func assertDraining(t *testing.T, c *Conn) {
	t.Helper()
	c.mu.Lock()
	dr := c.draining
	c.mu.Unlock()
	if !dr {
		t.Fatal("the peer's CONNECTION_CLOSE did not put the connection in the draining state")
	}
}

// RFC 9000 §10.2.2: a peer's CONNECTION_CLOSE puts this end in the
// draining state, where it "MUST NOT send any packets". A PING first makes
// an acknowledgement owed; the close that follows must not be what flushes
// it.
func TestDrainingSendsNothingAfterPeerClose(t *testing.T) {
	c, peer, pc, dcid := drainingConn(t, "drain-ping")
	if err := c.receive(shortPacket(t, peer, 0, dcid, 0, []byte{framePing}), c.peer); err != nil {
		t.Fatal(err)
	}
	before := len(pc.recorded())
	_ = c.receive(shortPacket(t, peer, 0, dcid, 1, closeFrameBytes()), c.peer)
	assertDraining(t, c)
	if n := len(pc.recorded()) - before; n > 0 {
		t.Errorf("%d datagram(s) sent while draining", n)
	}
}

// RFC 9000 §13.2 (Table 3): CONNECTION_CLOSE is not ack-eliciting, so a
// packet carrying nothing else owes no acknowledgement — and the draining
// state would forbid sending it anyway.
func TestDrainingLoneCloseElicitsNothing(t *testing.T) {
	c, peer, pc, dcid := drainingConn(t, "drain-lone")
	before := len(pc.recorded())
	_ = c.receive(shortPacket(t, peer, 0, dcid, 0, closeFrameBytes()), c.peer)
	assertDraining(t, c)
	c.mu.Lock()
	owed := c.spaces[spaceApplication].ack.owes(time.Now().Add(time.Second))
	c.mu.Unlock()
	if owed {
		t.Error("a packet carrying only CONNECTION_CLOSE was counted ack-eliciting")
	}
	if n := len(pc.recorded()) - before; n > 0 {
		t.Errorf("%d datagram(s) sent after a lone CONNECTION_CLOSE", n)
	}
}

// The same at the Handshake level: the draining state and the frame's
// classification do not depend on the packet number space.
func TestDrainingLoneHandshakeCloseElicitsNothing(t *testing.T) {
	c, _, pc, _ := drainingConn(t, "drain-hs")
	sec, err := initialSecrets([]byte("handshake-secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, sec.Server, true); err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, sec.Client, false); err != nil {
		t.Fatal(err)
	}
	peer, err := newSealerSuite(sec.Client, aes128Suite)
	if err != nil {
		t.Fatal(err)
	}
	before := len(pc.recorded())
	_ = c.receive(handshakePacket(t, peer, []byte("scid0000"), []byte("dcid0000"), 0, closeFrameBytes()), c.peer)
	assertDraining(t, c)
	if n := len(pc.recorded()) - before; n > 0 {
		t.Errorf("%d datagram(s) sent after a lone Handshake CONNECTION_CLOSE", n)
	}
}

// handshakePacket seals one Handshake packet the way writePacketLocked
// does: long header, version 1, a four-byte packet number.
func handshakePacket(t *testing.T, s *packetSealer, dcid, scid []byte, pn uint64, payload []byte) []byte {
	t.Helper()
	const pnLen = 4
	header := []byte{0xc0 | packetHandshake<<4 | (pnLen - 1), 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = varint.Append(header, uint64(pnLen+len(payload)+16))
	pnOffset := len(header)
	header = append(header, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn))
	pkt, err := s.Seal(nil, header, payload, pn, pnOffset, pnLen)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// A packet that carries STREAM bytes and a CONNECTION_CLOSE: the bytes the
// peer sent before closing reach Read, exactly as they do when the same two
// frames arrive in two packets.
//
// Until 2026-10-26 the CONNECTION_CLOSE case returned from framesIn, which
// skipped the packet's fourth pass — the one that moves its STREAM bytes to
// the read buffers or the batch callback (dispatchDeltas). The reassembly had
// already advanced and the packet was acknowledged, so the peer counted the
// bytes received while the application never saw them; the same two frames
// in two packets were delivered normally, so readability depended on how the
// peer had filled its packets. The control case below is what makes that
// comparison the test rather than a claim.
func TestStreamBytesSurviveACloseInTheSamePacket(t *testing.T) {
	read := func(t *testing.T, c *Conn) (string, error) {
		t.Helper()
		s := c.streamIfOpen(0)
		if s == nil {
			t.Fatal("stream 0 was never opened by the peer's STREAM frame")
		}
		p := make([]byte, 32)
		n, err := s.Read(p)
		return string(p[:n]), err
	}

	// The control: the same two frames in two packets, which always worked.
	t.Run("two packets", func(t *testing.T) {
		c := boundsConn(t, false)
		now := time.Now()
		if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "hello", true), now); err != nil {
			t.Fatal(err)
		}
		if err := c.frames(spaceApplication, closeFrameBytes(), now); err != nil {
			t.Fatal(err)
		}
		if got, err := read(t, c); got != "hello" {
			t.Fatalf("Read returned %q, %v; want %q", got, err, "hello")
		}
	})

	t.Run("one packet", func(t *testing.T) {
		c := boundsConn(t, false)
		payload := streamFrame(nil, 0, 0, "hello", true)
		payload = append(payload, closeFrameBytes()...)
		if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got, err := read(t, c); got != "hello" {
			t.Fatalf("Read returned %q, %v; want %q then the close", got, err, "hello")
		}
		// The end follows, on the next Read: the bytes first, then the
		// close, which is the order Read's contract promises.
		if s := c.streamIfOpen(0); s != nil {
			if _, err := s.Read(make([]byte, 1)); err != nil &&
				!errors.Is(err, io.EOF) && !errors.Is(err, errClosed) {
				t.Errorf("the read after the bytes returned %v", err)
			}
		}
	})
}

// A Read already parked when the packet with the stream's last bytes and a
// CONNECTION_CLOSE arrives gets those bytes, then the end of the stream, as a
// Read that starts after the packet does: what Read returns does not depend
// on when the reader parked.
//
// The close used to be made while the packet's frames were still being
// read, before its STREAM bytes reached the read buffer: the parked Read
// woke on the closed channel, found the buffer empty and reported the close.
// Many rounds, since each one is a fresh ordering of the two goroutines.
func TestAParkedReadGetsTheBytesOfThePacketThatCloses(t *testing.T) {
	for round := range 50 {
		c, s, wait := parkedRead(t)
		payload := streamFrame(nil, 0, 2, "llo", true)
		payload = append(payload, closeFrameBytes()...)
		if err := c.frames(spaceApplication, payload, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got, err := wait(); got != "llo" || err != nil {
			t.Fatalf("round %d: the parked Read returned %q, %v; want %q then the end", round, got, err, "llo")
		}
		if _, err := s.Read(make([]byte, 32)); !errors.Is(err, io.EOF) {
			t.Fatalf("round %d: the Read after the bytes returned %v; want io.EOF, the stream's FIN coming before the close", round, err)
		}
	}
}

// parkedRead is a connection whose peer opened stream 0 with two bytes, read
// since, and a second Read parked on that stream in its own goroutine. wait
// returns what the parked Read did, and fails the test if it never returns.
func parkedRead(t *testing.T) (c *Conn, s *Stream, wait func() (string, error)) {
	t.Helper()
	c = boundsConn(t, false)
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "he", false), time.Now()); err != nil {
		t.Fatal(err)
	}
	s = c.streamIfOpen(0)
	if s == nil {
		t.Fatal("stream 0 was never opened by the peer's STREAM frame")
	}
	if n, err := s.Read(make([]byte, 32)); n != 2 || err != nil {
		t.Fatalf("setup: the first Read returned %d, %v; want the 2 bytes", n, err)
	}
	type result struct {
		got string
		err error
	}
	done := make(chan result, 1)
	go func() {
		q := make([]byte, 32)
		n, err := s.Read(q)
		done <- result{string(q[:n]), err}
	}()
	WaitReadParked(t)
	return c, s, func() (string, error) {
		t.Helper()
		select {
		case r := <-done:
			return r.got, r.err
		case <-time.After(10 * time.Second):
			t.Fatal("the parked Read never returned")
			return "", nil
		}
	}
}

// A Read parked in its select that the connection's close wakes takes the
// bytes already in the buffer before it reports the close. The packet that
// closes a connection files its stream bytes first, so the buffer holds them
// by the time the close channel is shut; with the stream's own wake-up also
// pending, select picks at random, and a Read that answered the close at once
// would drop bytes the peer did send. The buffer is filled here without
// signalling s.ready, which is the state "the bytes arrived and the select
// did not take their signal": the close is then the only wake-up, so the
// select takes the close branch every time, with no sleep and no draw.
func TestAReadWokenByTheCloseTakesTheBufferedBytesFirst(t *testing.T) {
	c, s, wait := parkedRead(t)
	s.mu.Lock()
	s.buf = append(s.buf, "llo"...)
	s.mu.Unlock()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := wait(); got != "llo" || err != nil {
		t.Fatalf("the Read woken by the close returned %q, %v; want %q and no error", got, err, "llo")
	}
	if _, err := s.Read(make([]byte, 32)); !errors.Is(err, errClosed) {
		t.Fatalf("the Read after the bytes returned %v; want errClosed", err)
	}
}

// RFC 9000 §10.2.2: "While otherwise identical to the closing state, an
// endpoint in the draining state MUST NOT send any packets." A peer may
// coalesce its handshake-time close behind an ack-eliciting packet: the
// first packet's immediate acknowledgement is gathered into the datagram
// this end is building, the second packet's CONNECTION_CLOSE puts the
// connection in draining, and what was gathered is dropped, not written
// when the gathering ends.
func TestDrainingDropsWhatTheSameDatagramGathered(t *testing.T) {
	c, _, pc, _ := drainingConn(t, "drain-gathered")
	sec, err := initialSecrets([]byte("handshake-secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, sec.Server, true); err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, sec.Client, false); err != nil {
		t.Fatal(err)
	}
	peer, err := newSealerSuite(sec.Client, aes128Suite)
	if err != nil {
		t.Fatal(err)
	}
	// One datagram: a Handshake PING, then a Handshake CONNECTION_CLOSE.
	d := append(handshakePacket(t, peer, []byte("scid0000"), []byte("dcid0000"), 0, []byte{framePing}),
		handshakePacket(t, peer, []byte("scid0000"), []byte("dcid0000"), 1, closeFrameBytes())...)
	before := len(pc.recorded())
	// processDatagram's gather window around receive, without its pump:
	// the test connection has no TLS state to drive.
	c.mu.Lock()
	c.gatherLocked(true)
	c.mu.Unlock()
	_ = c.receive(d, c.peer)
	c.mu.Lock()
	c.gatherLocked(false)
	c.mu.Unlock()
	assertDraining(t, c)
	if n := len(pc.recorded()) - before; n > 0 {
		t.Errorf("%d datagram(s) written after the datagram that put the connection in draining: the acknowledgement gathered before the close left anyway", n)
	}
}

// RFC 9000 §10.2.2: an endpoint may enter the draining state, in which it
// "MUST NOT send any packets", from the closing state when the peer's
// CONNECTION_CLOSE arrives: the peer, closed too, needs no repeat of this end's.
func TestAClosingConnectionToldOfThePeersCloseFallsSilent(t *testing.T) {
	c, _, pc, _ := drainingConn(t, "bothclose")
	c.mu.Lock()
	c.closing.hold = true
	c.mu.Unlock()
	_ = c.Close()
	closed := len(pc.recorded())
	datagram := make([]byte, 100)
	if !c.answerClosing(datagram, c.peer) || len(pc.recorded()) != closed+1 {
		t.Fatalf("control: %d datagrams answer the first that reaches the closing state, want one", len(pc.recorded())-closed)
	}
	c.handlePeerClose(Frame{Type: frameConnectionClose})
	c.answerClosing(datagram, c.peer) // the second, due for an answer
	if n := len(pc.recorded()) - closed - 1; n != 0 {
		t.Errorf("%d datagrams answered once the peer's close was read, want none", n)
	}
}

// RFC 9000 §10.3.1: a datagram that ends in a stateless reset token of the
// peer's puts the connection in the draining state, from the closing state as
// from the open one: a peer that lost its state answers this end's
// CONNECTION_CLOSE that way, and reads no repeat of it. From another address
// the token says nothing, and the closing state goes on.
func TestAClosingConnectionToldOfAStatelessResetFallsSilent(t *testing.T) {
	c, _, pc, _ := drainingConn(t, "closereset")
	token := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	c.mu.Lock()
	c.closing.hold = true
	c.peerCIDs = []peerCID{{cid: c.dcid, token: token, used: true}}
	c.mu.Unlock()
	draining := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.draining
	}
	_ = c.Close()
	closed := len(pc.recorded())
	if !c.answerClosing(make([]byte, 100), c.peer) || len(pc.recorded()) != closed+1 {
		t.Fatalf("control: %d datagrams answer the first that reaches the closing state, want one", len(pc.recorded())-closed)
	}
	reset := append(bytes.Repeat([]byte{0x41}, 84), token[:]...)
	c.answerClosing(reset, fakeFuzzAddr("closereset:elsewhere"))
	if draining() {
		t.Error("a token received from an address that is not the peer's put the connection in the draining state")
	}
	// The second from the peer, due for an answer.
	if !c.answerClosing(reset, c.peer) {
		t.Error("the closing state left a stateless reset to the read loop")
	}
	if n := len(pc.recorded()) - closed - 1; n != 0 || !draining() {
		t.Errorf("a stateless reset read while closing: %d datagrams answered, draining %v; want none and true", n, draining())
	}
	if err := c.Err(); err != nil {
		t.Errorf("Err() = %v after this end's own close, want nil", err)
	}
}

// The peer's CONNECTION_CLOSE is what Err reports even when a Shutdown comes
// between the parse of the packet that carries it and the frame's turn. The
// parse puts the connection in the draining state, and the frames ahead of
// the close are still acted on: an ACK among them wakes a Shutdown parked in
// drain, which reads the draining state, returns and closes this end. The
// error recorded only at the frame's turn came after that local close, so
// Err stayed nil for a connection the peer had closed first.
//
// The interleaving is set, not waited for: the three calls are framesIn's
// parse, another goroutine's Shutdown and what the close's turn leaves of
// framesIn's packet — the Close it defers — in the order mu allows between
// two frames.
func TestShutdownBetweenParseAndFrameKeepsThePeersClose(t *testing.T) {
	c, _ := newMigratableServer(t, "parse-shutdown")
	// An application CONNECTION_CLOSE, code 0x100, no reason phrase.
	frames, err := parseFrames(nil, []byte{frameConnectionClose | 1, 0x41, 0x00, 0})
	if err != nil || len(frames) != 1 {
		t.Fatalf("parseFrames = %v, %d frames", err, len(frames))
	}
	if err := c.Err(); err != nil {
		t.Fatalf("control: Err() = %v before the close was read, want nil", err)
	}
	c.drainOnPeerClose(spaceApplication, false, frames)
	if err := c.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	_ = c.Close()
	ce, ok := errors.AsType[*ConnectionError](c.Err())
	if !ok || !ce.Application || ce.Code != 0x100 {
		t.Errorf("Err() = %v after the peer's CONNECTION_CLOSE, want its *ConnectionError (application, 0x100)", c.Err())
	}
}

// An application CONNECTION_CLOSE in a Handshake packet is a frame the level
// may not carry (RFC 9000 §12.4): the packet is a protocol violation, and Err
// reports the violation, not a close of the peer's.
func TestAnApplicationCloseAtTheHandshakeLevelIsAViolation(t *testing.T) {
	c, _ := newMigratableServer(t, "hs-app-close")
	err := c.framesIn(spaceHandshake, false, []byte{frameConnectionClose | 1, 0x41, 0x00, 0}, time.Now())
	if err == nil {
		t.Fatal("framesIn accepted an application CONNECTION_CLOSE in a Handshake packet")
	}
	c.abort(err)
	te, ok := errors.AsType[*transportError](c.Err())
	if !ok || te.code != transportProtocolViolation {
		t.Errorf("Err() = %v, want the PROTOCOL_VIOLATION of a frame the level may not carry", c.Err())
	}
}

// A CONNECTION_CLOSE the packet's level may not carry puts the connection in
// the draining state at the parse like any other, and the violation it is
// is what Err reports even when a Shutdown comes before the frame's turn:
// the Shutdown reads the draining state and closes this end, and a violation
// recorded only by the abort that follows would be dropped. Without the
// Shutdown, the abort records it all the same.
func TestShutdownBetweenParseAndFrameKeepsTheRefusedClosesViolation(t *testing.T) {
	for _, shutdown := range []bool{true, false} {
		t.Run(fmt.Sprintf("shutdown=%v", shutdown), func(t *testing.T) {
			c, _ := newMigratableServer(t, "parse-refused-close")
			// An application CONNECTION_CLOSE, which a Handshake packet may not
			// carry (RFC 9000 §12.4).
			frames, err := parseFrames(nil, []byte{frameConnectionClose | 1, 0x41, 0x00, 0})
			if err != nil || len(frames) != 1 {
				t.Fatalf("parseFrames = %v, %d frames", err, len(frames))
			}
			violation := admitFrame(spaceHandshake, false, frames[0].Type)
			if violation == nil {
				t.Fatal("setup: a Handshake packet may carry an application CONNECTION_CLOSE")
			}
			c.drainOnPeerClose(spaceHandshake, false, frames)
			if shutdown {
				if err := c.Shutdown(context.Background()); err != nil {
					t.Fatalf("Shutdown = %v", err)
				}
			}
			// The close's turn: framesIn refuses the frame, and its caller
			// aborts with the violation.
			c.abort(violation)
			te, ok := errors.AsType[*transportError](c.Err())
			if !ok || te.code != transportProtocolViolation {
				t.Errorf("Err() = %v, want the PROTOCOL_VIOLATION of a frame the level may not carry", c.Err())
			}
		})
	}
}

// A close the anti-amplification limit withholds is kept for the closing
// state, whose replies wait for the budget the peer's datagrams bring (RFC 9000
// §8.1): dropped, the peer would learn nothing until its own timeout.
func TestACloseWithheldByTheAmplificationLimitIsKept(t *testing.T) {
	for _, sent := range []int64{0, 3600} {
		c, _, pc, _ := drainingConn(t, "withheld")
		c.mu.Lock()
		c.amplActive, c.amplRecv, c.amplSent = true, 1200, sent
		c.closing.hold = true
		c.mu.Unlock()
		_ = c.Close()
		if wrote := len(pc.recorded()); (wrote == 1) != (sent == 0) {
			t.Fatalf("setup: %d datagrams left with %d of 3600 bytes spent", wrote, sent)
		}
		c.mu.Lock()
		kept, spent := len(c.closing.datagrams), c.amplSent
		c.mu.Unlock()
		if kept == 0 {
			t.Errorf("with %d of 3600 bytes spent, nothing is kept for the closing state", sent)
			continue
		}
		if sent == 0 {
			continue
		}
		if spent != sent {
			t.Errorf("a close not written counts %d bytes as sent", spent-sent)
		}
		c.answerClosing(make([]byte, 1200), c.peer)
		if n := len(pc.recorded()); n != 1 {
			t.Errorf("%d datagrams left once one received raised the budget, want the close", n)
		}
	}
}

// A connection ended in silence — its idle timeout, a migration no path
// survived — sends nothing more, what was gathered for one datagram included.
func TestASilentEndDropsTheDatagramBeingGathered(t *testing.T) {
	for _, silent := range []bool{false, true} {
		c, _, pc, _ := drainingConn(t, "silentgather")
		sec, err := initialSecrets([]byte("handshake-secrets"))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, sec.Server, true); err != nil {
			t.Fatal(err)
		}
		if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, sec.Client, false); err != nil {
			t.Fatal(err)
		}
		peer, err := newSealerSuite(sec.Client, aes128Suite)
		if err != nil {
			t.Fatal(err)
		}
		before := len(pc.recorded())
		c.mu.Lock()
		c.gatherLocked(true)
		c.mu.Unlock()
		_ = c.receive(handshakePacket(t, peer, []byte("scid0000"), []byte("dcid0000"), 0, []byte{framePing}), c.peer)
		c.mu.Lock()
		if silent {
			c.suppressCloseLocked()
		}
		c.gatherLocked(false)
		c.mu.Unlock()
		if n := len(pc.recorded()) - before; (n == 0) != silent {
			t.Errorf("ended in silence %v: %d datagrams left", silent, n)
		}
	}
}

// A close with no key to seal it stops the sends all the same: what waited in
// the queue does not leave after it.
func TestACloseWithoutKeysStopsTheQueue(t *testing.T) {
	pc := &recordingPC{addr: fakeFuzzAddr("nokeys:self")}
	peer := fakeFuzzAddr("nokeys:peer")
	c := assembleConn(pc, peer, []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	c.mu.Lock()
	c.sendQ = append(c.sendQ, queuedWrite{b: []byte("queued before the close"), seg: 23, n: 1, pc: pc, to: peer})
	c.mu.Unlock()
	_ = c.Close()
	c.mu.Lock()
	c.sendOutLocked()
	c.mu.Unlock()
	if n := len(pc.recorded()); n != 0 {
		t.Errorf("%d datagrams left after a close that had no key, want none", n)
	}
}

// The amplification budget is counted in 64 bits and read in the platform's
// int: past 2 GiB on a 32-bit one it is the largest int, not a truncation that
// would stop the sends.
func TestAmplificationBudgetPastTheLargestInt(t *testing.T) {
	c := &Conn{amplActive: true, amplRecv: 1 << 30}
	if got, want := int64(c.amplLeftLocked()), min(int64(3)<<30, math.MaxInt); got != want {
		t.Errorf("%d bytes left to send for 1 GiB received, want %d", got, want)
	}
}
