package quic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// writtenTo counts the datagrams the sinks have recorded so far.
func writtenTo(sinks ...*recordingPC) int {
	n := 0
	for _, pc := range sinks {
		n += len(pc.recorded())
	}
	return n
}

var peerClose = []byte{frameConnectionClose, 0, 0, 0}

// withPeerClose puts the peer's CONNECTION_CLOSE after the frames ahead.
func withPeerClose(ahead []byte) []byte {
	return append(append([]byte(nil), ahead...), peerClose...)
}

// serverRetiringAProbe is a server whose unproven migration to B had its
// challenge replaced by a probe from its preferred socket, and a pool in
// which one NEW_CONNECTION_ID with Retire Prior To 3 takes the probe's
// identifier and leaves none fresh: the probe is given up and B challenged
// anew (giveUpPathProbeLocked), a datagram. It returns the frame that does it.
func serverRetiringAProbe(t *testing.T) (*Conn, []*recordingPC, []byte) {
	t.Helper()
	c, pc := newMigratableServer(t, "close-rpt")
	pref := &recordingPC{addr: fakeFuzzAddr("close-rpt:preferred")}
	tok := make([]byte, 16)
	for _, f := range []struct {
		seq uint64
		cid string
	}{{5, "cli-cid5"}, {1, "cli-cid1"}, {2, "cli-cid2"}} {
		if err := c.frames(spaceApplication, ncidFrame(f.seq, 1, []byte(f.cid), tok), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	b := fakeFuzzAddr("close-rpt:peerB")
	now := time.Now()
	rxFromNewAddress(c, b, 1200, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = b, pref, 1200, true
	c.mu.Unlock()
	challenge := append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8)
	if err := c.frames(spaceApplication, challenge, now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	probing := c.pathProbe.via != nil
	c.mu.Unlock()
	if !probing {
		t.Fatal("no probe from the preferred socket: the state under test cannot be reached")
	}
	return c, []*recordingPC{pc, pref}, ncidFrame(6, 3, []byte("cli-cid6"), tok)
}

// A packet that carries the peer's CONNECTION_CLOSE puts this end in the
// draining state before any of its frames is acted on, and what the frames
// ahead of the close provoke does not leave (RFC 9000 §10.2.2: the draining
// state "MUST NOT send further packets"). Each case is played twice: without
// the close, where the frames do send — so the case is a real trigger — and
// with it, where nothing does.
func TestFramesAheadOfAPeerCloseProvokeNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(t *testing.T) (c *Conn, sinks []*recordingPC, ahead []byte)
	}{
		{"STOP_SENDING answered with RESET_STREAM", func(t *testing.T) (*Conn, []*recordingPC, []byte) {
			t.Helper()
			c, pc := newMigratableServer(t, "close-stop")
			rxFromNewAddress(c, c.peer, 1200, true)
			return c, []*recordingPC{pc}, appendStreamFrame(nil, FrameStopSending, 0, 7)
		}},
		{"PATH_CHALLENGE answered with PATH_RESPONSE", func(t *testing.T) (*Conn, []*recordingPC, []byte) {
			t.Helper()
			c, pc := newMigratableServer(t, "close-challenge")
			rxFromNewAddress(c, c.peer, 1200, true)
			ahead := append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8)
			return c, []*recordingPC{pc}, ahead
		}},
		{"PATH_RESPONSE that starts the second validation", func(t *testing.T) (*Conn, []*recordingPC, []byte) {
			t.Helper()
			c, pc := newMigratableServer(t, "close-response")
			rxFromNewAddress(c, c.peer, 1200, true)
			data := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
			c.mu.Lock()
			c.pathProbe = pathProbe{pending: true, data: data, sentAt: time.Now()}
			c.mu.Unlock()
			return c, []*recordingPC{pc}, append(varint.Append(nil, framePathResponse), data[:]...)
		}},
		{"NEW_CONNECTION_ID whose Retire Prior To gives a probe up", func(t *testing.T) (*Conn, []*recordingPC, []byte) {
			t.Helper()
			return serverRetiringAProbe(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, sinks, ahead := tc.build(t)
			before := writtenTo(sinks...)
			if err := c.frames(spaceApplication, ahead, time.Now()); err != nil {
				t.Fatal(err)
			}
			if writtenTo(sinks...) == before {
				t.Fatal("control: the frames alone send nothing, so the case proves nothing")
			}

			c, sinks, ahead = tc.build(t)
			before = writtenTo(sinks...)
			_ = c.frames(spaceApplication, withPeerClose(ahead), time.Now())
			c.mu.Lock()
			draining := c.draining
			c.mu.Unlock()
			if !draining {
				t.Fatal("the packet's close left this end out of the draining state")
			}
			if got := writtenTo(sinks...) - before; got != 0 {
				t.Errorf("%d datagrams left for a packet that carried the peer's CONNECTION_CLOSE, want none", got)
			}
		})
	}
}

// A MAX_DATA ahead of the peer's CONNECTION_CLOSE in one packet wakes the
// writer parked on the connection's credit while the read loop is still on
// the packet. The writer must find the draining state when it runs, whichever
// of the two goroutines gets the lock first, and write nothing.
//
// This is a statistical witness, not the proof. The 4000 PING frames between
// the two only widen the window in which the woken writer can run before the
// close is read; nothing orders the two goroutines. Against a build that sets
// the draining state at the close frame instead of at the parse, it fails
// most of the time under -race on several processors and in a minority of
// runs without -race, and may not fail on one processor. Against the code
// as it is, the draining state is set before the wake-up and the test never
// fails. The deterministic proof is
// TestFramesAheadOfAPeerCloseProvokeNothing.
func TestWriterWokenAheadOfAPeerCloseWritesNothing(t *testing.T) {
	play := func(t *testing.T, closing bool) int {
		t.Helper()
		c, pc := newMigratableServer(t, "close-writer")
		s := newStream(c, 1) // server-initiated, bidirectional
		c.mu.Lock()
		c.streams[1] = s
		s.sendQ = sendQuota{max: 1 << 20}
		c.connSend = sendQuota{max: 0}
		c.mu.Unlock()
		done := make(chan struct{})
		go func() { defer close(done); _, _ = s.Write([]byte{1}) }()
		waitConnCreditWaiter(t, c)
		parked := writtenTo(pc) // the DATA_BLOCKED the writer sent on parking

		payload := appendFrame(nil, frameMaxData, 1<<20)
		payload = append(payload, bytes.Repeat([]byte{framePing}, 4000)...)
		if closing {
			payload = withPeerClose(payload)
		}
		_ = c.frames(spaceApplication, payload, time.Now())
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the woken writer never returned")
		}
		return writtenTo(pc) - parked
	}
	if play(t, false) == 0 {
		t.Fatal("control: the woken writer wrote nothing, so the case proves nothing")
	}
	if got := play(t, true); got != 0 {
		t.Errorf("a writer woken by a frame ahead of the peer's CONNECTION_CLOSE wrote %d datagrams, want none", got)
	}
}

// waitConnCreditWaiter returns once a writer is parked on c's credit: a
// goroutine waiting on a cond inside waitForConnCreditLocked.
func waitConnCreditWaiter(t *testing.T, c *Conn) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		for g := range strings.SplitSeq(string(buf), "\n\n") {
			if strings.Contains(g, "sync.(*Cond).Wait") && strings.Contains(g, "waitForConnCreditLocked") {
				c.mu.Lock()
				c.mu.Unlock() //nolint:staticcheck,gocritic // SA2001, badLock: the lock is the barrier — the writer is in Wait
				return
			}
		}
	}
	t.Fatal("no writer parked on the connection's credit")
}

// The bytes a packet carries ahead of the peer's CONNECTION_CLOSE are still
// read before the close is reported: entering the draining state early moves
// nothing about delivery.
func TestStreamBytesAheadOfAPeerCloseAreReadBeforeTheClose(t *testing.T) {
	c, pc := newMigratableServer(t, "close-read")
	before := writtenTo(pc)
	data := []byte{0x0a, 0, 5, 'h', 'e', 'l', 'l', 'o'} // STREAM, LEN, stream 0
	_ = c.frames(spaceApplication, withPeerClose(data), time.Now())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := c.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("AcceptStream: %v, want the stream the packet opened", err)
	}
	got := make([]byte, 16)
	n, err := s.Read(got)
	if string(got[:n]) != "hello" || (err != nil && !errors.Is(err, io.EOF)) {
		t.Fatalf("Read = %q, %v; want the bytes sent ahead of the close, with no error", got[:n], err)
	}
	var ce *ConnectionError
	if _, err := s.Read(got); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("second Read error = %v, want the close reported after the bytes", err)
	}
	if !errors.As(c.Err(), &ce) {
		t.Errorf("Err = %v, want the peer's *ConnectionError", c.Err())
	}
	if got := writtenTo(pc) - before; got != 0 {
		t.Errorf("%d datagrams left, want none", got)
	}
}

// A frame the packet carries ahead of its CONNECTION_CLOSE that is a
// violation ends the connection with that violation, and the abort that
// follows sends no CONNECTION_CLOSE of its own: the packet's close has this
// end draining already. Err reports the peer's close, read at the parse
// before the frame ahead was acted on (drainOnPeerClose): the peer closed
// first.
func TestViolationAheadOfAPeerCloseEndsSilently(t *testing.T) {
	handshakeDone := []byte{frameHandshakeDone} // a server may not receive it

	c, pc := newMigratableServer(t, "close-violation-control")
	err := c.frames(spaceApplication, handshakeDone, time.Now())
	wantViolation(t, err, transportProtocolViolation, "HANDSHAKE_DONE at a server")
	c.abort(err)
	if writtenTo(pc) == 0 {
		t.Fatal("control: the abort sent no CONNECTION_CLOSE, so the case proves nothing")
	}

	c, pc = newMigratableServer(t, "close-violation")
	err = c.frames(spaceApplication, withPeerClose(handshakeDone), time.Now())
	wantViolation(t, err, transportProtocolViolation, "HANDSHAKE_DONE ahead of a close")
	c.abort(err)
	if got := writtenTo(pc); got != 0 {
		t.Errorf("%d datagrams left for a packet that carried the peer's CONNECTION_CLOSE, want none", got)
	}
	if _, ok := errors.AsType[*ConnectionError](c.Err()); !ok {
		t.Errorf("Err = %v, want the peer's close, read before the violation ahead of it", c.Err())
	}
}
