package quic

import (
	"testing"
	"time"
)

// A caller that reads first and registers OnStreamFrames after is handed what
// no Read took as a STREAM frame, which names its stream as the frames that
// arrive later do (Frame.Stream).
func TestWhatNoReadTookIsHandedWithItsStream(t *testing.T) {
	c, _ := appConn(t)
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "hello", false), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 2)); err != nil || n != 2 {
		t.Fatalf("setup: Read = %d, %v; want the first two bytes", n, err)
	}
	var got []Frame
	c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		got = append(got, fs...)
		return nil
	})
	if len(got) != 1 || !got[0].IsStream() || string(got[0].Data) != "llo" {
		t.Fatalf("setup: handed %+v, want one STREAM frame with what no Read took", got)
	}
	if got[0].Stream() != s {
		t.Errorf("the frame names the stream %p, want %p, the one it was read from", got[0].Stream(), s)
	}
}

// A stream the peer reset while its read buffer still held bytes is handed,
// when the callback registers after a Read took bytes, as those bytes and
// then the reset — never as a FIN: handed as one, a truncated body would
// pass for a complete one. abandon sets recvDone, and the frame built from
// the buffer took its FIN from recvDone, so the reset was handed as an end
// of stream and the reset itself not at all.
func TestAResetStreamIsHandedAtRegistrationAsAResetNotAFIN(t *testing.T) {
	c, _ := appConn(t)
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "abcd", false), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 1)); err != nil || n != 1 {
		t.Fatalf("setup: Read = %d, %v; want the first byte", n, err)
	}
	if err := c.frames(spaceApplication, appendStreamFrame(nil, FrameResetStream, 0, 7, 10), time.Now()); err != nil {
		t.Fatalf("RESET_STREAM: %v", err)
	}
	var got []Frame
	c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		got = append(got, fs...)
		return nil
	})
	if len(got) != 2 ||
		!got[0].IsStream() || got[0].Fin || string(got[0].Data) != "bcd" ||
		got[1].Type != FrameResetStream || got[1].StreamID != 0 || got[1].value != 7 {
		t.Fatalf("handed %+v, want the STREAM frame with %q and no FIN, then the RESET_STREAM with code 7", got, "bcd")
	}
}

// A stream whose bytes a Read took, and whose FIN came after them in a
// frame of its own, has its end handed to the read side with no byte to go
// with it; no Read has taken it yet, so no io.EOF was seen. When the
// callback registers, it is handed that end: an empty STREAM frame with the
// FIN. The frames built from read buffers used to skip a stream whose
// buffer was empty, and the end was lost: a batch consumer would wait for an
// end that never comes. A stream whose FIN came with its
// last bytes is different: the Read that took the last byte took the end
// (Stream.Read), and nothing is left to hand; so is a unidirectional stream
// this end opened, whose receive side is born ended.
func TestAFINNoReadTookIsHandedAtRegistration(t *testing.T) {
	c, _ := appConn(t)
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "abc", false), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 3)); err != nil || n != 3 {
		t.Fatalf("setup: Read = %d, %v; want the three bytes", n, err)
	}
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 3, "", true), time.Now()); err != nil {
		t.Fatalf("the FIN: %v", err)
	}
	// A unidirectional stream this end opened has no receive side, born
	// ended: it has no end to hand.
	c.mu.Lock()
	c.peerMaxStreamsUni = 1 // the grant the handshake would have brought
	c.mu.Unlock()
	if _, err := c.OpenStreamsTo(3); err != nil {
		t.Fatalf("setup: opening this end's unidirectional stream 3: %v", err)
	}
	// A stream whose FIN came with its last bytes, which a Read took: that
	// Read took the end too. Stream 4 is the peer's and bidirectional, its
	// sending side still open, so it stays in the table to be looked at.
	if err := c.frames(spaceApplication, streamFrame(nil, 4, 0, "xyz", true), time.Now()); err != nil {
		t.Fatal(err)
	}
	s4, err := c.OpenStreamsTo(4)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s4.Read(make([]byte, 3)); err != nil || n != 3 {
		t.Fatalf("setup: Read on stream 4 = %d, %v; want the three bytes", n, err)
	}
	c.mu.Lock()
	_, present := c.streams[4]
	c.mu.Unlock()
	if !present {
		t.Fatal("setup: stream 4 left the table, and the check below would see nothing")
	}
	var got []Frame
	c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		got = append(got, fs...)
		return nil
	})
	if len(got) != 1 || !got[0].IsStream() || !got[0].Fin || len(got[0].Data) != 0 || got[0].StreamID != 0 {
		t.Fatalf("handed %+v, want one empty STREAM frame on stream 0 with the FIN, and nothing for stream 4, whose end a Read took", got)
	}
}

// The callback registers while the read loop has delivered a stream's last
// bytes and its FIN (deliver ran: recvDone is set) but not yet dispatched
// them: the registration holds deliverMu, and the dispatch waits for it. The
// frame built from the read buffer then carries no FIN — the read side has
// not been handed the end (readEnded) — and the delta dispatched after it
// carries the one FIN. Taken from recvDone, the end was handed twice, the
// first time short of the last bytes.
func TestARegistrationBetweenDeliverAndDispatchHandsTheFINOnce(t *testing.T) {
	c, _ := appConn(t)
	if err := c.frames(spaceApplication, streamFrame(nil, 0, 0, "abcd", false), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenStreamsTo(0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 1)); err != nil || n != 1 {
		t.Fatalf("setup: Read = %d, %v; want the first byte", n, err)
	}
	// The read loop's first half: deliver the last bytes and the FIN.
	frs, err := parseFrames(nil, streamFrame(nil, 0, 4, "ef", true))
	if err != nil {
		t.Fatal(err)
	}
	start := s.deliveredSoFar()
	delta, finished, _, err := s.deliver(frs[0], nil)
	if err != nil || !finished {
		t.Fatalf("setup: deliver = %q, finished %v, %v; want the stream finished", delta, finished, err)
	}
	var got []Frame
	c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
		for _, f := range fs {
			f.Data = append([]byte(nil), f.Data...)
			got = append(got, f)
		}
		return nil
	})
	// The read loop's other half: dispatch the delta.
	if err := c.dispatchDeltas([]Frame{{Type: frameStream, StreamID: 0, offset: start, Data: delta, Fin: finished, stream: s}}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0].Data) != "bcd" || got[0].Fin || string(got[1].Data) != "ef" || !got[1].Fin {
		t.Fatalf("handed %+v; want %q without the FIN, then %q with it", got, "bcd", "ef")
	}
}

// A stream the peer opened whose end is handed when the callback registers
// — from what a Read left, or replayed from what was held for a callback —
// leaves the stream table, and its MAX_STREAMS slot goes back, as it would
// had the callback been there when the end arrived. Read mode had kept it
// (a peer stream waits there for its end to be taken), and batch mode
// retires a stream only as its end is dispatched, so nothing retired it:
// the peer lost the slot for the life of the connection.
func TestAStreamWhoseEndIsHandedAtRegistrationRetires(t *testing.T) {
	for _, tc := range []struct {
		name  string
		read  int // bytes a Read takes first; none, and the frames are held instead
		frame func() []byte
	}{
		{"FIN alone after the bytes", 3, func() []byte { return streamFrame(nil, 2, 3, "", true) }},
		{"bytes and FIN, one byte read", 1, func() []byte { return streamFrame(nil, 2, 3, "d", true) }},
		{"reset after the bytes", 3, func() []byte { return appendStreamFrame(nil, FrameResetStream, 2, 7, 3) }},
		{"bytes and FIN, nothing read", 0, func() []byte { return streamFrame(nil, 2, 3, "d", true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := appConn(t)
			c.mu.Lock()
			before := c.localMaxStreamsUni
			c.mu.Unlock()
			if err := c.frames(spaceApplication, streamFrame(nil, 2, 0, "abc", false), time.Now()); err != nil {
				t.Fatal(err)
			}
			if tc.read > 0 {
				s, err := c.OpenStreamsTo(2)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := s.Read(make([]byte, tc.read)); err != nil || n != tc.read {
					t.Fatalf("setup: Read = %d, %v; want %d bytes", n, err, tc.read)
				}
			}
			if err := c.frames(spaceApplication, tc.frame(), time.Now()); err != nil {
				t.Fatal(err)
			}
			var got []Frame
			c.OnStreamFrames(CreditOnDelivery, func(fs []Frame) error {
				got = append(got, fs...)
				return nil
			})
			ended := false
			for _, f := range got {
				ended = ended || f.Fin || f.Type == FrameResetStream
			}
			if !ended {
				t.Fatalf("setup: handed %+v, want the stream's end among them", got)
			}
			c.mu.Lock()
			_, present := c.streams[2]
			limit, queued := c.localMaxStreamsUni, len(c.grants)
			c.mu.Unlock()
			if present {
				t.Errorf("stream 2 is still in the table after its end was handed")
			}
			// The slot goes back as a MAX_STREAMS, and the frame leaves now:
			// queued, it would wait for whatever next flushes the control
			// frames.
			if limit <= before || queued != 0 {
				t.Errorf("after the retirement: MAX_STREAMS limit %d, %d bytes of control frames still queued; want past %d, and none queued", limit, queued, before)
			}
		})
	}
}
