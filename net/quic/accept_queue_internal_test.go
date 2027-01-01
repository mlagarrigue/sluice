package quic

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// A frame on the last stream the limit allows opens every stream of its kind
// at once (RFC 9000 §2.1), a hundred under the defaults. Queuing them for
// AcceptStream must not block the read loop: the 64-deep channel that used
// to stand there stopped it on the 65th, with nobody accepting.
func TestTheLastStreamOfTheLimitDoesNotBlockReception(t *testing.T) {
	params := DefaultConfig()
	c := newConn(&fuzzSink{addr: "accept:self"}, fakeFuzzAddr("accept:peer"),
		[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, params)
	defer c.Close()

	last := StreamID(4 * (params.InitialMaxStreamsBidi - 1))
	done := make(chan error, 1)
	go func() { done <- c.frames(spaceApplication, streamFrame(nil, last, 0, "x", true), time.Now()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("the frame on stream %d still not processed after 2 s", last)
	}
	for want := StreamID(0); want <= last; want += 4 {
		s, err := c.AcceptStream(t.Context())
		if err != nil || s.id != want {
			t.Fatalf("AcceptStream = %v, %v; want stream %d", s, err, want)
		}
	}
}

// A stream the application picked by identifier before the peer opened it
// is the one the peer's frames reach and AcceptStream hands out: the loop
// that opens the peer's streams used to replace it with a fresh one.
func TestAStreamPickedBeforeThePeerOpensItIsKept(t *testing.T) {
	c := newConn(&fuzzSink{addr: "accept:self"}, fakeFuzzAddr("accept:peer"),
		[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, DefaultConfig())
	defer c.Close()

	picked, err := c.OpenStreamsTo(4)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.frames(spaceApplication, streamFrame(nil, 4, 0, "req", true), time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, want := range []StreamID{0, 4} {
		s, err := c.AcceptStream(ctx)
		if err != nil || s.id != want {
			t.Fatalf("AcceptStream = %v, %v; want stream %d", s, err, want)
		}
		if want == 4 && s != picked {
			t.Fatal("AcceptStream handed out a stream other than the one Conn.OpenStreamsTo returned")
		}
	}
	buf := make([]byte, 8)
	if n, _ := picked.Read(buf); string(buf[:n]) != "req" {
		t.Fatalf("the picked stream read %q, want \"req\"", buf[:n])
	}
}

// A stream queued while the connection closes is still handed out, ahead of
// the error: the acceptor parked in its select wakes on the closed signal
// alone — the queue's own signal went to nobody — and used to return the
// error with the stream still in the queue.
func TestAcceptStreamHandsOutWhatTheCloseLeftQueued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newConn(&fuzzSink{addr: "accept:self"}, fakeFuzzAddr("accept:peer"),
			[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, false, DefaultConfig())
		type accepted struct {
			s   *Stream
			err error
		}
		got := make(chan accepted, 1)
		go func() {
			s, err := c.AcceptStream(context.Background())
			got <- accepted{s, err}
		}()
		synctest.Wait() // parked in its select, the queue empty

		c.mu.Lock()
		s := newStream(c, 0)
		c.streams[0] = s
		s.queued = true
		c.acceptQ = append(c.acceptQ, s)
		c.mu.Unlock()
		c.Close()

		if a := <-got; a.err != nil || a.s != s {
			t.Fatalf("AcceptStream = %v, %v; want the queued stream 0", a.s, a.err)
		}
		if s, err := c.AcceptStream(context.Background()); !errors.Is(err, errClosed) {
			t.Fatalf("AcceptStream on the emptied queue = %v, %v; want errClosed", s, err)
		}
	})
}

// A context already done that finds no credit still tells the peer it is
// blocked (RFC 9000 §4.6, §19.14): STREAMS_BLOCKED of the kind asked for,
// carrying the limit, before the context's error comes back.
func TestATryOpenWithoutCreditSendsStreamsBlocked(t *testing.T) {
	for _, uni := range []bool{false, true} {
		c := newConn(&fuzzSink{addr: "open:self"}, fakeFuzzAddr("open:peer"),
			[]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, true, DefaultConfig())
		// Under the lock: the timer loop already runs and reads it.
		c.mu.Lock()
		c.hasPeerParams = true // limits of zero: no credit of either kind
		c.mu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := c.open(ctx, uni); !errors.Is(err, context.Canceled) {
			t.Fatalf("uni=%v: open = %v; want context.Canceled", uni, err)
		}
		want := appendFrame(nil, frameStreamsBlocked, 0)
		if uni {
			want = appendFrame(nil, frameStreamsBlocked|1, 0)
		}
		c.mu.Lock()
		control := slices.Clone(c.control)
		c.mu.Unlock()
		if !bytes.Equal(control, want) {
			t.Errorf("uni=%v: control queue %x; want STREAMS_BLOCKED %x", uni, control, want)
		}
		c.Close()
	}
}

// streamSends are the calls that send a frame of the stream's own.
var streamSends = []struct {
	name string
	call func(*Stream) error
}{
	{"Write", func(s *Stream) error { _, err := s.Write([]byte("early")); return err }},
	{"CloseWrite", (*Stream).CloseWrite},
	{"Reset", func(s *Stream) error { return s.Reset(7) }},
	{"StopSending", func(s *Stream) error { return s.StopSending(7) }},
}

// RFC 9000 §19.8: a peer "MUST terminate the connection" on a STREAM frame
// for a stream it has not created, and §19.5 says the same of STOP_SENDING.
// A stream picked by identifier before the peer opens it therefore sends
// nothing of its own: each call that would is refused and leaves the stream
// as it was, and the stream works once the peer's first frame has come.
func TestAStreamPickedAheadSendsNothingBeforeThePeerOpensIt(t *testing.T) {
	for _, tc := range streamSends {
		t.Run(tc.name, func(t *testing.T) {
			c, peer, pc, dcid := drainingConn(t, "ahead")
			c.mu.Lock()
			c.peerParams.InitialMaxStreamDataBidiLocal, c.connSend.max = 100, 100
			c.hasPeerParams = true
			c.mu.Unlock()
			s, err := c.OpenStreamsTo(4)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(s); !errors.Is(err, ErrQUIC) {
				t.Errorf("on a stream the peer has not opened: %v, want a refusal", err)
			}
			if n := len(pc.recorded()); n != 0 {
				t.Fatalf("%d datagrams left for a stream the peer has not opened, want none", n)
			}
			// Stream 8 opens stream 4 with it (§2.1).
			if err := c.receive(shortPacket(t, peer, 0, dcid, 0, streamFrame(nil, 8, 0, "hello", false)), c.peer); err != nil {
				t.Fatal(err)
			}
			before := len(pc.recorded())
			if err := tc.call(s); err != nil {
				t.Errorf("once the peer has opened the stream: %v", err)
			}
			if n := len(pc.recorded()) - before; n != 1 {
				t.Errorf("%d datagrams left once the peer has opened the stream, want one", n)
			}
		})
	}
}

// On a closed connection the same calls say so, as on any other stream:
// "the error of a call on a closed connection matches net.ErrClosed"
// (ErrQUIC), and waiting for the peer to open the stream is no remedy.
func TestAStreamPickedAheadSaysTheConnectionClosed(t *testing.T) {
	for _, end := range []struct {
		name string
		end  func(*Conn)
	}{
		{"by this end", func(c *Conn) { _ = c.Close() }},
		{"by the peer", func(c *Conn) { c.handlePeerClose(Frame{Type: frameConnectionClose}) }},
	} {
		for _, tc := range streamSends {
			t.Run(tc.name+", closed "+end.name, func(t *testing.T) {
				c, _, _, _ := drainingConn(t, "ahead-closed")
				s, err := c.OpenStreamsTo(4)
				if err != nil {
					t.Fatal(err)
				}
				end.end(c)
				if err := tc.call(s); !errors.Is(err, net.ErrClosed) || !errors.Is(err, ErrQUIC) {
					t.Errorf("on a closed connection: %v, want an error that matches net.ErrClosed and ErrQUIC", err)
				}
			})
		}
	}
}
