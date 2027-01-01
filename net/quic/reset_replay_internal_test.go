package quic

import (
	"errors"
	"io"
	"testing"
	"time"
)

// A client connection with 1-RTT keys to seal with, no peer reading: what
// the tests inspect is the record of what was sent.
func newResetReplayConn(t *testing.T) *Conn {
	t.Helper()
	pcA, pcB := newLoopbackPair(t)
	c := newConn(pcA, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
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
	c.peerMaxStreamsBidi = 1
	c.mu.Unlock()
	return c
}

// framesOfStream counts, in the packets recorded from index from on, the
// STREAM and STREAM_DATA_BLOCKED frames of stream id, and the RESET_STREAM
// frames of it. Callers hold mu.
func framesOfStream(t *testing.T, sp *space, from int, id StreamID) (streams, blocked, resets int) {
	t.Helper()
	for _, p := range sp.sent.packets[from:] {
		fs, err := parseFrames(nil, p.payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.StreamID != id {
				continue
			}
			switch {
			case f.IsStream():
				streams++
			case f.Type == frameStreamDataBlocked:
				blocked++
			case f.Type == FrameResetStream:
				resets++
			}
		}
	}
	return
}

// lostPayload is what a lost packet of stream 0 leaves to replay: a STREAM
// frame (offset 0, three bytes), a STREAM_DATA_BLOCKED for it, and a PING
// that owes nothing to the stream.
var lostPayload = []byte{
	0x0a, 0x00, 0x03, 'a', 'b', 'c', // STREAM, stream 0, LEN
	frameStreamDataBlocked, 0x00, 0x0a, // STREAM_DATA_BLOCKED, stream 0, limit 10
	framePing,
}

// RFC 9000 §3.3: after RESET_STREAM, the sender MUST NOT send STREAM or
// STREAM_DATA_BLOCKED frames for the stream; §19.4: it ceases transmission
// and retransmission of STREAM frames. A lost payload replayed after the
// reset — by the retransmission pass, or lifted by the probe — goes without
// the stream's frames and with the rest, and so does a payload whose stream
// has already been retired from the connection's table.
func TestResetStreamReplaysNoStreamFrames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		replay func(c *Conn, sp *space)
	}{
		{"retransmit", func(c *Conn, _ *space) { c.retransmitLocked() }},
		{"probe", func(c *Conn, _ *space) { c.sendProbeLocked(spaceApplication) }},
		{"retired", func(c *Conn, _ *space) { delete(c.streams, 0); c.retransmitLocked() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newResetReplayConn(t)
			s, err := c.OpenStreamsTo(0)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Reset(7); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			sp := &c.spaces[spaceApplication]
			sp.retrans.pushLast(nil, append([]byte(nil), lostPayload...))
			// The record starts empty: the probe would otherwise lift the
			// RESET_STREAM packet too, and shift what is inspected.
			sp.sent.packets = nil
			tc.replay(c, sp)
			if len(sp.sent.packets) == 0 {
				t.Fatal("nothing replayed at all")
			}
			streams, blocked, _ := framesOfStream(t, sp, 0, 0)
			if streams != 0 || blocked != 0 {
				t.Fatalf("replayed %d STREAM and %d STREAM_DATA_BLOCKED frames of a reset stream", streams, blocked)
			}
			rest := false
			for _, p := range sp.sent.packets {
				rest = rest || string(p.payload) == string([]byte{framePing})
			}
			if !rest {
				t.Fatal("the rest of the payload, a PING, did not go as it was")
			}
			if sp.retrans.len() != 0 {
				t.Fatalf("%d payloads still queued after the replay", sp.retrans.len())
			}
		})
	}
}

// The RESET_STREAM itself, when it is what was lost, goes again: the filter
// drops the stream's data, not the frame that ends it.
func TestResetStreamReplaysItsOwnReset(t *testing.T) {
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(7); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceApplication]
	reset := sp.sent.packets[len(sp.sent.packets)-1].payload
	sp.retrans.pushLast(nil, append([]byte(nil), reset...))
	from := len(sp.sent.packets)
	c.retransmitLocked()
	if _, _, resets := framesOfStream(t, sp, from, 0); resets != 1 {
		t.Fatalf("the lost RESET_STREAM was replayed %d times", resets)
	}
}

// The reset is forgotten once nothing sent before it is in flight and the
// queue is empty: the record does not grow with the resets of a connection.
func TestResetStreamRecordIsPrunedOnceNothingPredatesIt(t *testing.T) {
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	// A packet in flight from before the reset: packet 0, the reset at 1.
	c.mu.Lock()
	err = c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{})
	c.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(7); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if mark, ok := c.resetIDs[0]; !ok || mark != 1 {
		t.Fatalf("the reset was recorded at mark %d, %v", mark, ok)
	}
	sp := &c.spaces[spaceApplication]
	c.retransmitLocked()
	if _, ok := c.resetIDs[0]; !ok {
		t.Fatal("the reset was forgotten with a packet older than it in flight")
	}
	sp.sent.packets = sp.sent.packets[1:] // packet 0 acknowledged
	c.retransmitLocked()
	if _, ok := c.resetIDs[0]; ok {
		t.Fatal("the reset was kept with nothing older than it in flight")
	}
}

// §3.3 for the timer half of §4.1: a stream parked at its flow-control
// limit and then reset re-announces no STREAM_DATA_BLOCKED.
func TestResetStreamResendsNoBlockedFrame(t *testing.T) {
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	s.sendQ.max, s.sendQ.sent, s.sendQ.blockedSent = 10, 10, true
	s.sendParked = 1 // a writer still counted at the limit: only the reset or the close silences the tick
	c.mu.Unlock()
	if err := s.Reset(7); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.streams[0]; !ok {
		t.Fatal("the stream left the table before its receiving side ended")
	}
	// The RESET_STREAM still in flight is ack-eliciting, which alone keeps the
	// tick from queueing anything: the peer acknowledged everything, and the
	// window is shut so that what the tick queues stays to be read, as
	// tickBlocked finds a connection.
	for i := range c.spaces {
		c.spaces[i].sent = sentTracker{}
	}
	c.control = c.control[:0]
	c.reno().inFlight = c.reno().cwnd
	c.resendBlockedFramesLocked(time.Now())
	if got := queuedFrames(t, c, frameStreamDataBlocked); len(got) != 0 {
		t.Fatalf("queued %d STREAM_DATA_BLOCKED for a reset stream", len(got))
	}
}

// RFC 9000 §3.3: "A sender MUST NOT send a STREAM or STREAM_DATA_BLOCKED
// frame for a stream in the 'Reset Sent' state". A writer parked on the
// stream's credit queues STREAM_DATA_BLOCKED, which waits for the
// congestion window; the RESET_STREAM leaves outside it. Once the window
// reopens, the queued frame of the reset stream does not follow.
func TestNoStreamDataBlockedLeavesAfterTheReset(t *testing.T) {
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	s.sendQ.max, s.sendQ.sent = 10, 10
	c.reno().inFlight = c.reno().cwnd // the window shut
	c.sendBlockedFramesLocked(s)
	queued := len(c.control)
	c.mu.Unlock()
	if queued == 0 {
		t.Fatal("no STREAM_DATA_BLOCKED queued behind the shut window; the case under test is not reached")
	}
	if err := s.Reset(7); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceApplication]
	from := len(sp.sent.packets)
	c.reno().inFlight = 0 // an acknowledgement reopens the window
	c.flushControlLocked()
	if _, blocked, _ := framesOfStream(t, sp, from, 0); blocked != 0 {
		t.Fatalf("%d STREAM_DATA_BLOCKED left after the stream's RESET_STREAM", blocked)
	}
}

// §3.3 again, for the periodic re-announcement of §4.1: a stream whose
// sending part is closed — its FIN sent after a blocked write gave up, so in
// "Data Sent" and then "Data Recvd" — is not announced as blocked any more,
// however long it stays in the table.
func TestNoStreamDataBlockedIsResentForAClosedSendingPart(t *testing.T) {
	c := newResetReplayConn(t)
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.sendQ.max, s.sendQ.sent, s.sendQ.blockedSent = 10, 10, true
	s.sendParked = 1 // a writer still counted at the limit: only the reset or the close silences the tick
	s.sendClosed = true
	if _, ok := c.streams[0]; !ok {
		t.Fatal("the stream is not in the table; the case under test is not reached")
	}
	c.control = nil
	c.resendBlockedFramesLocked(time.Now())
	sp := &c.spaces[spaceApplication]
	if _, blocked, _ := framesOfStream(t, sp, 0, 0); blocked != 0 || len(c.control) != 0 {
		t.Fatalf("STREAM_DATA_BLOCKED announced again for a stream whose sending part is closed (%d sent, %d bytes queued)", blocked, len(c.control))
	}
}

// A lost control frame goes again only while what it says still holds (RFC
// 9000 §3.3, §13.3). Until 2026-10-29 a lost payload went again byte for
// byte, filtered only for the streams this end had reset: a
// STREAM_DATA_BLOCKED left from "Data Recvd", which §3.3 forbids, a
// DATA_BLOCKED or STREAMS_BLOCKED with a limit no longer blocking, a
// MAX_STREAM_DATA after "Size Known" and a STOP_SENDING after the peer's
// RESET_STREAM. The same frame whose state still holds goes again.
func TestALostControlFrameGoesAgainOnlyWhileItHolds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
		set   func(c *Conn, s *Stream)
		stale bool
	}{
		{
			"STREAM_DATA_BLOCKED from Data Recvd", appendFrame(nil, frameStreamDataBlocked, 0, 10),
			func(c *Conn, s *Stream) { s.sendQ.max, s.sendQ.sent, s.sendClosed, s.dataRecvd = 10, 10, true, true }, true,
		},
		{
			"STREAM_DATA_BLOCKED with credit", appendFrame(nil, frameStreamDataBlocked, 0, 10),
			func(c *Conn, s *Stream) { s.sendQ.max, s.sendQ.sent = 50, 10 }, true,
		},
		{
			// Credit given back by a refund: the limit is the frame's, and
			// only the credit makes it stale.
			"STREAM_DATA_BLOCKED with credit at its limit", appendFrame(nil, frameStreamDataBlocked, 0, 10),
			func(c *Conn, s *Stream) { s.sendQ.max, s.sendQ.sent = 10, 5 }, true,
		},
		{
			"STREAM_DATA_BLOCKED at a newer limit", appendFrame(nil, frameStreamDataBlocked, 0, 10),
			func(c *Conn, s *Stream) { s.sendQ.max, s.sendQ.sent = 50, 50 }, true,
		},
		{
			"STREAM_DATA_BLOCKED still blocked", appendFrame(nil, frameStreamDataBlocked, 0, 10),
			func(c *Conn, s *Stream) { s.sendQ.max, s.sendQ.sent = 10, 10 }, false,
		},
		{
			"DATA_BLOCKED with credit", appendFrame(nil, frameDataBlocked, 1000),
			func(c *Conn, s *Stream) { c.connSend.max, c.connSend.sent = 5000, 1000 }, true,
		},
		{
			"DATA_BLOCKED with credit at its limit", appendFrame(nil, frameDataBlocked, 1000),
			func(c *Conn, s *Stream) { c.connSend.max, c.connSend.sent = 1000, 900 }, true,
		},
		{
			"DATA_BLOCKED at a newer limit", appendFrame(nil, frameDataBlocked, 1000),
			func(c *Conn, s *Stream) { c.connSend.max, c.connSend.sent = 5000, 5000 }, true,
		},
		{
			"DATA_BLOCKED still blocked", appendFrame(nil, frameDataBlocked, 1000),
			func(c *Conn, s *Stream) { c.connSend.max, c.connSend.sent = 1000, 1000 }, false,
		},
		{
			"STREAMS_BLOCKED at a newer limit", appendFrame(nil, frameStreamsBlocked, 10),
			func(c *Conn, s *Stream) { c.openedBidi, c.peerMaxStreamsBidi, c.bidiBlockedTold = 10, 20, true }, true,
		},
		{
			// An open refused out of order: lower identifiers are free, and
			// the announcement stands at the frame's limit.
			"STREAMS_BLOCKED with lower identifiers free", appendFrame(nil, frameStreamsBlocked, 10),
			func(c *Conn, s *Stream) { c.openedBidi, c.peerMaxStreamsBidi, c.bidiBlockedTold = 4, 10, true }, false,
		},
		{
			// A refused 0-RTT gave the announcement back at the same limit.
			"STREAMS_BLOCKED announcement taken back", appendFrame(nil, frameStreamsBlocked, 10),
			func(c *Conn, s *Stream) { c.openedBidi, c.peerMaxStreamsBidi, c.bidiBlockedTold = 0, 10, false }, true,
		},
		{
			"STREAMS_BLOCKED still blocked", appendFrame(nil, frameStreamsBlocked, 10),
			func(c *Conn, s *Stream) { c.openedBidi, c.peerMaxStreamsBidi, c.bidiBlockedTold = 10, 10, true }, false,
		},
		{
			"MAX_STREAM_DATA in Size Known", appendFrame(nil, frameMaxStreamData, 0, 1<<20),
			func(c *Conn, s *Stream) { s.mu.Lock(); s.fin, s.finAt = true, 3; s.mu.Unlock() }, true,
		},
		{
			"MAX_STREAM_DATA in Recv", appendFrame(nil, frameMaxStreamData, 0, 1<<20),
			func(c *Conn, s *Stream) {}, false,
		},
		{
			"STOP_SENDING after the peer's reset", appendFrame(nil, FrameStopSending, 0, 7),
			func(c *Conn, s *Stream) { s.mu.Lock(); s.readReset, s.recvDone = true, true; s.mu.Unlock() }, true,
		},
		{
			"STOP_SENDING in Recv", appendFrame(nil, FrameStopSending, 0, 7),
			func(c *Conn, s *Stream) {}, false,
		},
	} {
		c := newResetReplayConn(t)
		s, err := c.OpenStreamsTo(0)
		if err != nil {
			t.Fatal(err)
		}
		want, _, err := parseFrame(tc.frame)
		if err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		tc.set(c, s)
		sp := &c.spaces[spaceApplication]
		sp.retrans.pushLast(nil, tc.frame)
		from := len(sp.sent.packets)
		c.retransmitLocked()
		sent := 0
		for _, p := range sp.sent.packets[from:] {
			fs, err := parseFrames(nil, p.payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if f.Type == want.Type {
					sent++
				}
			}
		}
		c.mu.Unlock()
		if tc.stale && sent != 0 {
			t.Errorf("%s: the lost frame went again (%d)", tc.name, sent)
		}
		if !tc.stale && sent != 1 {
			t.Errorf("%s: the lost frame went again %d times, want once", tc.name, sent)
		}
	}
}

// RFC 9000 §21.9: a packet that moves nothing is non-productive. A second
// RESET_STREAM on a stream already reset changes nothing — abandon checks
// its final size and returns — but it used to be reported each time: a
// FrameResetStream in the batch and the stream in ended per copy, three
// hundred entries for the layer above from one packet, and the packet
// counted as progress. One report now, and a packet of copies alone is
// non-productive.
func TestARepeatedResetStreamIsReportedOnce(t *testing.T) {
	c := assembleConn(&fuzzSink{addr: "resets:self"}, fakeFuzzAddr("resets:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	resets := 0
	c.OnStreamFrames(CreditOnDelivery, func(frames []Frame) error {
		for _, f := range frames {
			if f.Type == FrameResetStream {
				resets++
			}
		}
		return nil
	})
	reset := appendFrame(nil, FrameResetStream, 0, 7, 10)
	var copies []byte
	for range 300 {
		copies = append(copies, reset...)
	}
	if err := c.frames(spaceApplication, copies, time.Now()); err != nil {
		t.Fatal(err)
	}
	if resets != 1 {
		t.Fatalf("300 copies of one RESET_STREAM reached the batch %d times, want once", resets)
	}
	before := c.nonProductive
	if err := c.frames(spaceApplication, copies, time.Now()); err != nil {
		t.Fatal(err)
	}
	if resets != 1 || c.nonProductive != before+1 {
		t.Fatalf("a packet of copies alone: %d reports, non-productive count %d → %d; want no report and one more non-productive packet", resets-1, before, c.nonProductive)
	}
}

// Conn.OpenStreamsTo of an identifier opened and since retired returns a stream
// that already closed: a Read on it ends with io.EOF at once, where it
// waited for an end nothing would signal, until the connection closed.
func TestReadOnARetiredStreamsTombstoneReturns(t *testing.T) {
	c := newResetReplayConn(t)
	c.mu.Lock()
	c.openedBidi = 1 // stream 0 was opened and has retired: absent from the table
	c.mu.Unlock()
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Read(make([]byte, 8)); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Errorf("Read on a tombstone = %v, want io.EOF", err)
		}
	case <-time.After(500 * time.Millisecond):
		_ = c.Close()
		<-done
		t.Error("Read on the tombstone of a retired stream is still parked after 500 ms")
	}
}

// Stream.WasReset reports a reset, and the stream Conn.OpenStreamsTo returns for an
// identifier that has retired was not reset by being retired: read to its
// FIN, stream 2 comes back refusing writes, and nothing more.
func TestARetiredStreamsTombstoneWasNotReset(t *testing.T) {
	c, peer, pc, dcid := drainingConn(t, "tombstone")
	for _, id := range []StreamID{0, 2} {
		if err := c.receive(shortPacket(t, peer, 0, dcid, uint64(id), streamFrame(nil, id, 0, "hello", true)), c.peer); err != nil {
			t.Fatal(err)
		}
		s, err := c.AcceptStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(s); err != nil || string(b) != "hello" {
			t.Fatalf("stream %d read %q, %v", id, b, err)
		}
		if id&0x02 == 0 {
			if err := s.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		again, err := c.OpenStreamsTo(id)
		if err != nil || again == s {
			t.Fatalf("setup: OpenStreamsTo(%d) = %p, %v after stream %p retired, want another", id, again, err, s)
		}
		if code, reset := again.WasReset(); reset {
			t.Errorf("stream %d ended with a FIN and was never reset; WasReset() = %#x, true on what OpenStreamsTo returns for it", id, code)
		}
		before := len(pc.recorded())
		if _, err := again.Write([]byte("late")); !errors.Is(err, ErrQUIC) {
			t.Errorf("Write on the tombstone of stream %d = %v, want a refusal", id, err)
		}
		if err := errors.Join(again.Reset(1), again.StopSending(1)); err != nil {
			t.Errorf("Reset and StopSending on the tombstone of stream %d = %v, want nil", id, err)
		}
		if n := len(pc.recorded()) - before; n != 0 {
			t.Errorf("%d datagrams left for stream %d once it had retired, want none", n, id)
		}
	}
}

// RFC 9000 §3.3: a sender "MUST NOT send" a STREAM_DATA_BLOCKED frame from
// "Data Recvd", and §13.3 sends one only "while the endpoint is blocked on
// the corresponding limit". A STREAM_DATA_BLOCKED waits in the control queue
// behind a congestion window that has room for the FIN alone: the FIN leaves,
// the sending part is closed, and the frame stays queued. It does not leave
// when the window reopens, nor once the peer has acknowledged the FIN.
func TestNoStreamDataBlockedLeavesAfterTheFin(t *testing.T) {
	for _, tc := range []struct {
		name  string
		acked bool
	}{
		{"FIN in flight when the window reopens", false},
		{"FIN acknowledged before the window reopens", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newResetReplayConn(t)
			s, err := c.OpenStreamsTo(0)
			if err != nil {
				t.Fatal(err)
			}
			sp := &c.spaces[spaceApplication]
			queue := func() int {
				c.mu.Lock()
				defer c.mu.Unlock()
				s.sendQ.max, s.sendQ.sent = 10, 10
				c.reno().inFlight = c.reno().cwnd // the window shut
				c.sendBlockedFramesLocked(s)
				return len(queuedFrames(t, c, frameStreamDataBlocked))
			}
			if queue() != 1 {
				t.Fatal("no STREAM_DATA_BLOCKED queued behind the shut window; the case under test is not reached")
			}
			// Room for the FIN's packet, not for it and the 64 bytes of room a
			// control frame asks of the window besides (takeQueuedLocked).
			c.mu.Lock()
			c.reno().inFlight = c.reno().cwnd - 70
			c.mu.Unlock()
			if err := s.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if got := queuedFrames(t, c, frameStreamDataBlocked); len(got) != 1 {
				t.Fatalf("%d STREAM_DATA_BLOCKED queued after the FIN, want the one the window held; the case under test is not reached", len(got))
			}
			from := len(sp.sent.packets)
			if tc.acked {
				sp.sent = sentTracker{} // the FIN's packet acknowledged
				from = 0
			}
			c.reno().inFlight = 0 // an acknowledgement reopens the window
			c.flushControlLocked()
			if _, blocked, _ := framesOfStream(t, sp, from, 0); blocked != 0 {
				t.Fatalf("%d STREAM_DATA_BLOCKED left after the stream's FIN", blocked)
			}
		})
	}
}
