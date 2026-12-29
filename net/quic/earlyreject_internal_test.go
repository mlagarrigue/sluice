package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// dialRefusedEarly returns a DialEarly connection whose 0-RTT the server is
// bound to refuse, and release, which lets the client read the server's
// answer: until it is called, everything the caller does on the connection
// happens in 0-RTT. End to end against this package's own listener — a
// conformant server that refuses the 0-RTT of a ticket whose 0-RTT it
// already admitted once (earlyGate, RFC 9846 §8) — which echoes every
// stream.
func dialRefusedEarly(ctx context.Context, t *testing.T) (c *Conn, release func()) {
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

	lru := tls.NewLRUClientSessionCache(4)
	cache := &ticketLanded{ClientSessionCache: lru, stored: make(chan struct{}, 1)}
	clientCfg := ClientTLSForTest()
	clientCfg.ClientSessionCache = cache
	listen := func() net.PacketConn {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}

	first, err := Dial(ctx, listen(), l.Addr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	select {
	case <-cache.stored:
	case <-ctx.Done():
		t.Fatal("no session ticket reached the client")
	}
	_ = first.Close()
	ticket, ok := lru.Get(clientCfg.ServerName)
	if !ok || ticket == nil {
		t.Fatal("no ticket in the cache")
	}

	// From here every dial reads this one ticket from a cache nothing
	// writes to. A shared cache could take the NewSessionTicket the
	// spending connection receives after its handshake — late enough, on a
	// slow runner, to land after the ticket was put back — and the replay
	// would then offer a fresh ticket, whose 0-RTT the server rightly
	// accepts: the parked write ended with nil, twice in CI.
	clientCfg = clientCfg.Clone()
	clientCfg.ClientSessionCache = frozenTicket{key: clientCfg.ServerName, cs: ticket}

	// Spend the ticket's 0-RTT once: accepted.
	spend, err := DialEarly(ctx, listen(), l.Addr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatalf("spending DialEarly: %v", err)
	}
	select {
	case <-spend.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("spending handshake did not complete")
	}
	spend.mu.Lock()
	spentRejected := spend.earlyRejected
	spend.mu.Unlock()
	_ = spend.Close()
	if spentRejected {
		t.Fatal("precondition lost: the first 0-RTT was refused already")
	}

	// The same ticket again: the server refuses its 0-RTT.
	held := &heldReads{PacketConn: listen(), release: make(chan struct{})}
	c, err = DialEarly(ctx, held, l.Addr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatalf("DialEarly: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	select {
	case <-c.HandshakeComplete():
		t.Fatal("precondition lost: no 0-RTT attempted")
	default:
	}
	return c, func() { close(held.release) }
}

// echoesOnANewStream opens a stream on c, sends a request in 1-RTT and
// checks that the echo comes back whole and the connection stays open.
func echoesOnANewStream(ctx context.Context, t *testing.T, c *Conn) {
	t.Helper()
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatalf("opening a 1-RTT stream: %v", err)
	}
	echoesOn(t, c, s)
}

// echoesOn sends a request in 1-RTT on s, a stream of c, and checks that the
// echo comes back whole and the connection stays open.
func echoesOn(t *testing.T, c *Conn, s *Stream) {
	t.Helper()
	_ = s.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.WriteFinal([]byte("after")); err != nil {
		t.Fatalf("a 1-RTT write on stream %d after the refused 0-RTT failed: %v (connection: %v)", s.ID(), err, c.Err())
	}
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(s)
	if err != nil || string(got) != "after" {
		t.Fatalf("echo on stream %d = %q, %v (connection: %v)", s.ID(), got, err, c.Err())
	}
	if err := c.Err(); err != nil {
		t.Fatalf("the connection closed: %v", err)
	}
}

// A writer parked on the congestion window when the server refuses 0-RTT
// has charged its frame to the connection's flow-control account, which the
// refusal starts over (RFC 9001 §4.6.2). Its refund, once the write fails
// with ErrEarlyDataRejected, must not come out of the new account: the
// counter is unsigned, so it wrapped, and no write on the connection ever
// found credit again.
func TestRefusedZeroRTTLeavesCreditForNewStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c, release := dialRefusedEarly(ctx, t)
	early, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatalf("opening a 0-RTT stream: %v", err)
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := early.Write(make([]byte, 64<<10))
		wrote <- err
	}()
	parked := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		c.mu.Lock()
		full := !c.cc.canSend(1300)
		charged := c.connSend.sent > 0
		c.mu.Unlock()
		if full && charged {
			parked = true
			break
		}
	}
	if !parked {
		t.Fatal("precondition lost: the 0-RTT writer never filled the window")
	}
	select {
	case err := <-wrote:
		t.Fatalf("precondition lost: the 0-RTT write returned before the refusal: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	release()
	select {
	case <-c.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("the handshake did not complete")
	}
	select {
	case err := <-wrote:
		if !errors.Is(err, ErrEarlyDataRejected) {
			t.Fatalf("precondition lost: the parked write ended with %v, want ErrEarlyDataRejected", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("precondition lost: the parked 0-RTT write never returned")
	}
	c.mu.Lock()
	rejected := c.earlyRejected
	sent, maxData := c.connSend.sent, c.connSend.max
	c.mu.Unlock()
	if !rejected {
		t.Fatal("precondition lost: the server accepted the replayed 0-RTT")
	}
	t.Logf("after the refusal: connSend.sent=%d max=%d", sent, maxData)
	echoesOnANewStream(ctx, t, c)
}

// refusedEarlyStream returns a connection whose 0-RTT the server refused and
// the stream it had opened and written in 0-RTT, once the refusal is seen:
// the stream the application opens next on the connection takes the same
// identifier (rejectEarlyLocked, RFC 9001 §4.6.2).
func refusedEarlyStream(ctx context.Context, t *testing.T) (*Conn, *Stream) {
	t.Helper()
	c, release := dialRefusedEarly(ctx, t)
	early, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatalf("opening a 0-RTT stream: %v", err)
	}
	if _, err := early.Write(make([]byte, 300)); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	release()
	select {
	case <-c.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("the handshake did not complete")
	}
	c.mu.Lock()
	rejected := c.earlyRejected
	c.mu.Unlock()
	if !rejected {
		t.Fatal("precondition lost: the server accepted the replayed 0-RTT")
	}
	if _, err := early.Write([]byte("x")); !errors.Is(err, ErrEarlyDataRejected) {
		t.Fatalf("precondition lost: a write on the refused stream = %v, want ErrEarlyDataRejected", err)
	}
	return c, early
}

// The refused stream outlives its identifier: an application that cleans it
// up with Reset after ErrEarlyDataRejected, then sends its request again on
// a new stream as the error asks, must not reset that new stream, which
// took the same identifier. The RESET_STREAM carried the refused stream's
// final size, and the server closed the connection with FINAL_SIZE_ERROR.
// DialEarly's contract is that every call on a refused stream fails with
// ErrEarlyDataRejected; Reset included, with nothing sent.
func TestResetOfARefusedEarlyStreamLeavesItsSuccessorAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c, early := refusedEarlyStream(ctx, t)
	resetErr := early.Reset(7)
	echoesOnANewStream(ctx, t, c)
	if !errors.Is(resetErr, ErrEarlyDataRejected) {
		t.Fatalf("Reset on the refused stream = %v, want ErrEarlyDataRejected", resetErr)
	}
}

// StopSending on the refused stream likewise: sent under the identifier, it
// asked the server to stop the new stream, which the server reset (0x7)
// before its echo left.
func TestStopSendingOfARefusedEarlyStreamLeavesItsSuccessorAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c, early := refusedEarlyStream(ctx, t)
	stopErr := early.StopSending(7)
	echoesOnANewStream(ctx, t, c)
	if !errors.Is(stopErr, ErrEarlyDataRejected) {
		t.Fatalf("StopSending on the refused stream = %v, want ErrEarlyDataRejected", stopErr)
	}
}

// A Reset on the refused stream once the new stream holds the identifier in
// the connection's table does not reach the new stream either.
func TestResetOfARefusedEarlyStreamAfterItsSuccessorOpensLeavesItAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c, early := refusedEarlyStream(ctx, t)
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatalf("opening a 1-RTT stream: %v", err)
	}
	if s.ID() != early.ID() {
		t.Fatalf("precondition lost: the new stream is %d, the refused one %d: the identifier was not taken again", s.ID(), early.ID())
	}
	resetErr := early.Reset(7)
	echoesOn(t, c, s)
	if !errors.Is(resetErr, ErrEarlyDataRejected) {
		t.Fatalf("Reset on the refused stream = %v, want ErrEarlyDataRejected", resetErr)
	}
}

// A unidirectional stream finished in 0-RTT has left the table before the
// verdict — it was born with no receiving side, and its FIN ended the other
// — so the refusal, which once marked only the streams of the table, missed
// it. It is refused all the same: a Reset on it then reached the stream
// that took its identifier, with the refused one's final size, retired that
// stream from the table and held its identifier as reset; the server closed
// with FINAL_SIZE_ERROR.
func TestResetOfAFinishedRefusedEarlyStreamLeavesItsSuccessorAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c, release := dialRefusedEarly(ctx, t)
	early, err := c.OpenUniStream(ctx)
	if err != nil {
		t.Fatalf("opening a 0-RTT stream: %v", err)
	}
	if _, err := early.WriteFinal(make([]byte, 300)); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	c.mu.Lock()
	_, inTable := c.streams[early.ID()]
	c.mu.Unlock()
	if inTable {
		t.Fatal("precondition lost: the finished 0-RTT stream is still in the table")
	}
	release()
	select {
	case <-c.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("the handshake did not complete")
	}
	c.mu.Lock()
	rejected := c.earlyRejected
	c.mu.Unlock()
	if !rejected {
		t.Fatal("precondition lost: the server accepted the replayed 0-RTT")
	}

	s, err := c.OpenUniStream(ctx)
	if err != nil {
		t.Fatalf("opening a 1-RTT stream: %v", err)
	}
	if s.ID() != early.ID() {
		t.Fatalf("precondition lost: the new stream is %d, the refused one %d: the identifier was not taken again", s.ID(), early.ID())
	}
	if _, err := s.Write(make([]byte, 1000)); err != nil {
		t.Fatalf("1-RTT write on the new stream: %v", err)
	}
	resetErr := early.Reset(7)
	writeErr := func() error { _, err := early.Write([]byte("x")); return err }()
	pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
	defer pingCancel()
	pingErr := c.Ping(pingCtx) // a round trip after the Reset: the server has read it
	c.mu.Lock()
	current := c.streams[s.ID()]
	_, held := c.resetIDs[s.ID()]
	c.mu.Unlock()
	if err := c.Err(); err != nil || pingErr != nil {
		t.Fatalf("the connection closed: %v (Ping: %v)", err, pingErr)
	}
	if current != s {
		t.Errorf("the table holds %p under stream %d, want the new stream %p", current, s.ID(), s)
	}
	if held {
		t.Errorf("stream %d is held as reset: the new stream's lost frames would be dropped as stale", s.ID())
	}
	if !errors.Is(resetErr, ErrEarlyDataRejected) {
		t.Errorf("Reset on the refused stream = %v, want ErrEarlyDataRejected", resetErr)
	}
	if !errors.Is(writeErr, ErrEarlyDataRejected) {
		t.Errorf("Write on the refused stream = %v, want ErrEarlyDataRejected", writeErr)
	}
}

// A stream reset in 0-RTT is held as reset so that its lost STREAM frames
// are not sent again (RFC 9000 §13.3); the refusal forgets every packet in
// flight, and the next stream opened takes the reset one's identifier. The
// record must go with them: kept, a lost 1-RTT packet of the new stream
// had its STREAM frame dropped as stale and its bytes were never resent.
func TestARefusedZeroRTTForgetsTheResetsNotedBeforeIt(t *testing.T) {
	c := earlyConnAtItsLimits(t)
	early, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatalf("opening a 0-RTT stream: %v", err)
	}
	if err := early.Reset(7); err != nil {
		t.Fatalf("Reset in 0-RTT: %v", err)
	}
	c.mu.Lock()
	serverParametersArriveLocked(c)
	c.rejectEarlyLocked()
	c.mu.Unlock()

	s, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatalf("opening a stream after the refusal: %v", err)
	}
	if s.ID() != early.ID() {
		t.Fatalf("precondition lost: the new stream is %d, the refused one %d", s.ID(), early.ID())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceApplication]
	c.queueLostLocked(sp, ackOutcome{lostCount: 1, lost: []queuedPayload{{payload: streamFrame(nil, s.ID(), 0, "request", false)}}})
	if got := sp.retrans.len(); got != 1 {
		t.Errorf("a lost packet of stream %d opened after the refusal: %d payloads queued for resend, want 1", s.ID(), got)
	}
}

// Retiring a stream is retiring that stream, not whatever holds its
// identifier in the table: a stream a refused 0-RTT reset outlives its
// identifier, which the next stream opened takes, and its retirement must
// leave that stream in place, as setStreamDeadlineLocked leaves its
// deadlines. No public call reaches it any longer — each fails on the
// refused stream first — so the table is driven by hand.
func TestRetiringAStreamOutOfTheTableLeavesTheStreamInItsPlace(t *testing.T) {
	c := assembleConn(&fuzzSink{addr: "retire:self"}, fakeFuzzAddr("retire:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.mu.Lock()
	defer c.mu.Unlock()
	const id = StreamID(2) // the client's first unidirectional stream
	old, successor := newStream(c, id), newStream(c, id)
	old.sendClosed = true // its FIN sent; a send-only stream is born with its reading side ended
	c.streams[id] = successor
	c.maybeRemoveLocked(old)
	if c.streams[id] != successor {
		t.Fatalf("retiring a stream the table no longer holds took stream %d's entry: %p, want %p", id, c.streams[id], successor)
	}
}

// earlyConnAtItsLimits is a DialEarly client in 0-RTT under remembered
// parameters that leave it one unidirectional stream and no credit, with
// the server's own parameters arrived and held for the first 1-RTT packet,
// as handlePeerParameters holds them while 0-RTT packets still leave: one
// unidirectional stream again, credit this time.
func earlyConnAtItsLimits(t *testing.T) *Conn {
	t.Helper()
	c := assembleConn(&fuzzSink{addr: "refblk:self"}, fakeFuzzAddr("refblk:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.wantsEarly = true
	c.remembered = TransportParameters{InitialMaxStreamsUni: 1, ActiveConnIDLimit: 4}
	if err := c.installEarlySealer(tls.TLS_AES_128_GCM_SHA256, make([]byte, 32)); err != nil {
		t.Fatalf("early sealer: %v", err)
	}
	return c
}

// serverParametersArriveLocked does what handlePeerParameters does with the
// server's parameters while this end still writes 0-RTT packets. Callers
// hold mu.
func serverParametersArriveLocked(c *Conn) {
	c.peerParams = TransportParameters{
		InitialMaxData:          1 << 20,
		InitialMaxStreamDataUni: 1 << 16,
		InitialMaxStreamsUni:    1,
		ActiveConnIDLimit:       4,
	}
	c.hasPeerParams, c.paramsRemembered, c.limitsHeld = true, false, true
}

// queuedFrames returns the frames of type typ waiting in c's control queue.
// Callers hold mu.
func queuedFrames(t *testing.T, c *Conn, typ byte) []Frame {
	t.Helper()
	return framesOfType(t, c.control, typ)
}

// leavingFrames is what of the control queue leaves in the next packet,
// the congestion window opened for it: the frames of type typ that
// takeQueuedLocked cuts. Callers hold mu.
func leavingFrames(t *testing.T, c *Conn, typ byte) []Frame {
	t.Helper()
	c.reno().inFlight = 0
	return framesOfType(t, c.takeQueuedLocked(1<<16, 0), typ)
}

// framesOfType parses q, frames this end encoded, and returns those of type
// typ.
func framesOfType(t *testing.T, q []byte, typ byte) []Frame {
	t.Helper()
	var out []Frame
	for p := q; len(p) > 0; {
		f, tail, err := parseFrame(p)
		if err != nil {
			t.Fatalf("control queue: %v", err)
		}
		if f.Type == typ {
			out = append(out, f)
		}
		p = tail
	}
	return out
}

// A 0-RTT client at its limits queues DATA_BLOCKED, STREAM_DATA_BLOCKED and
// STREAMS_BLOCKED, which wait in the control queue for the 1-RTT keys
// (flushControlOnLocked). The refusal resets the streams and starts the
// limits over: left queued, the frames would leave in 1-RTT at the refused
// offer's limits, a STREAM_DATA_BLOCKED naming the stream that takes the
// refused one's identifier. And the announcement is owed afresh: an opener
// blocked at the server's own limit says so with STREAMS_BLOCKED, which
// the refusal's STREAMS_BLOCKED, gone with it, no longer stands for.
func TestARefusedZeroRTTDropsItsBlockedFramesAndAnnouncesAgain(t *testing.T) {
	c := earlyConnAtItsLimits(t)
	s, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.OpenUniStream(done); err == nil {
		t.Fatal("precondition lost: a second stream opened past the limit of one")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendBlockedFramesLocked(s) // what Write does with no credit
	kinds := []struct {
		name string
		typ  byte
	}{
		{"DATA_BLOCKED", frameDataBlocked},
		{"STREAM_DATA_BLOCKED", frameStreamDataBlocked},
		{"STREAMS_BLOCKED", frameStreamsBlocked | 1},
	}
	for _, k := range kinds {
		if len(queuedFrames(t, c, k.typ)) == 0 {
			t.Fatalf("precondition lost: no %s queued in 0-RTT", k.name)
		}
	}
	serverParametersArriveLocked(c)
	c.rejectEarlyLocked()
	for _, k := range kinds {
		if q := queuedFrames(t, c, k.typ); len(q) > 0 {
			t.Errorf("after the refusal, %d %s still wait for the 1-RTT keys", len(q), k.name)
		}
	}

	c.mu.Unlock()
	_, err = c.OpenUniStream(context.Background())
	if err == nil {
		_, err = c.OpenUniStream(done)
	}
	c.mu.Lock()
	if err == nil {
		t.Fatal("precondition lost: a second stream opened past the server's limit of one")
	}
	q := queuedFrames(t, c, frameStreamsBlocked|1)
	if len(q) != 1 || q[0].value != 1 {
		t.Errorf("an opener blocked at the server's limit queued %v; want one STREAMS_BLOCKED at 1 (uniBlockedTold=%v)", q, c.uniBlockedTold)
	}
}

// The streams opened once the server refused 0-RTT are the 1-RTT
// connection's: the refusal reached the streams of the offer only. One
// opened between the refusal and the 1-RTT keys, the window in which
// crypto/tls reports the one before the other, is not refused.
func TestAStreamOpenedAfterTheRefusalIsNotRefused(t *testing.T) {
	c := earlyConnAtItsLimits(t)
	early, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	serverParametersArriveLocked(c)
	c.rejectEarlyLocked()
	c.mu.Unlock()
	s, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatalf("opening a stream after the refusal: %v", err)
	}
	if !early.refused() {
		t.Fatal("precondition lost: the stream of the offer is not refused")
	}
	if s.refused() {
		t.Errorf("stream %d, opened after the refusal, is refused: every call on it fails with ErrEarlyDataRejected", s.ID())
	}
}

// A Write on a stream the server's refusal of 0-RTT reached returns
// ErrEarlyDataRejected whatever its write deadline says, as Read does: the
// refusal is the stream's fate, which a deadline already passed would hide
// for as long as the caller left the deadline in place. Before, the
// deadline was read first, and the write returned os.ErrDeadlineExceeded.
func TestAWriteOnARefusedEarlyStreamPastItsDeadlineSaysTheRefusal(t *testing.T) {
	c := earlyConnAtItsLimits(t)
	early, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	serverParametersArriveLocked(c)
	c.rejectEarlyLocked()
	c.mu.Unlock()
	if err := early.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("setup: SetWriteDeadline: %v", err)
	}
	if _, err := early.Write([]byte("x")); !errors.Is(err, ErrEarlyDataRejected) {
		t.Errorf("Write on the refused stream past its deadline = %v, want ErrEarlyDataRejected", err)
	}
}

// A 0-RTT packet still gathered (writersIn > 1) when the server's refusal
// arrives must not leave again under 1-RTT: RFC 9001 §4.6.2 has the client
// reset every stream, and the stream the application opens next takes the
// same identifier, so the refused bytes would reach the server at the new
// stream's offsets.
func TestRefusedZeroRTTGatheredPacketDoesNotLeaveInOneRTT(t *testing.T) {
	tap := newTap(&fuzzSink{addr: "refused:self"})
	dcid, scid := []byte("dcid0000"), []byte("scid0000")
	c := assembleConn(tap, fakeFuzzAddr("refused:peer"), dcid, scid, true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	c.initialDCID = dcid
	c.wantsEarly = true
	if err := c.installInitial(dcid); err != nil {
		t.Fatal(err)
	}
	params := TransportParameters{
		InitialMaxData:          1 << 20,
		InitialMaxStreamDataUni: 1 << 16,
		InitialMaxStreamsUni:    8,
		ActiveConnIDLimit:       4,
	}
	c.remembered = params
	if err := c.installEarlySealer(tls.TLS_AES_128_GCM_SHA256, make([]byte, 32)); err != nil {
		t.Fatalf("early sealer: %v", err)
	}
	a, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oldID := a.ID()

	marker := bytes.Repeat([]byte{0xA5}, 300)
	c.writersIn.Add(1) // a second writer counted on its way to mu
	if _, err := a.Write(marker); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	c.mu.Lock()
	pending := c.dgramPend != nil && c.dgramPend.early
	c.mu.Unlock()
	if !pending {
		t.Fatal("precondition lost: the 0-RTT packet is not pending")
	}

	// The server refuses 0-RTT; crypto/tls reports it before the 1-RTT keys.
	if _, err := c.handleTLSEvent(tls.QUICEvent{Kind: tls.QUICRejectedEarlyData}); err != nil {
		t.Fatalf("rejection: %v", err)
	}
	c.mu.Lock()
	c.peerParams, c.hasPeerParams = params, true
	c.connSend.grant(params.InitialMaxData)
	c.peerMaxStreamsUni = params.InitialMaxStreamsUni
	c.mu.Unlock()
	if _, err := c.handleTLSEvent(tls.QUICEvent{
		Kind: tls.QUICSetWriteSecret, Level: tls.QUICEncryptionLevelApplication,
		Suite: tls.TLS_AES_128_GCM_SHA256, Data: make([]byte, 32),
	}); err != nil {
		t.Fatalf("1-RTT write secret: %v", err)
	}
	c.writersIn.Add(-1)

	// The application opens its stream again, as ErrEarlyDataRejected asks.
	b, err := c.OpenUniStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("fresh")); err != nil {
		t.Fatalf("1-RTT write: %v", err)
	}
	c.mu.Lock()
	c.retransmitLocked()
	sp := &c.spaces[spaceApplication]
	var sent, queued int
	for _, r := range sp.sent.packets {
		if bytes.Contains(r.payload, marker[:64]) {
			sent++
		}
	}
	for _, r := range sp.retrans.all() {
		if bytes.Contains(r.payload, marker[:64]) {
			queued++
		}
	}
	c.mu.Unlock()
	if sent > 0 || queued > 0 {
		t.Fatalf("after the refusal, the refused stream's bytes are recorded as sent in %d 1-RTT packets and queued in %d payloads; reopened stream id %d, refused stream id %d",
			sent, queued, b.ID(), oldID)
	}
}
