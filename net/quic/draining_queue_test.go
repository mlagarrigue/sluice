package quic

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// gatedPC holds its first WriteTo until released, as a socket call that is
// slow while another goroutine acts.
type gatedPC struct {
	*recordingPC
	entered chan struct{}
	release chan struct{}
	first   atomic.Bool
}

func (g *gatedPC) WriteTo(p []byte, a net.Addr) (int, error) {
	if g.first.CompareAndSwap(false, true) {
		close(g.entered)
		<-g.release
	}
	return g.recordingPC.WriteTo(p, a)
}

// A datagram sealed while another goroutine holds the send queue joins the
// queue and leaves when that writer comes back. If the peer's
// CONNECTION_CLOSE put the connection in the draining state meanwhile, it
// must not leave (RFC 9000 §10.2.2): the writer drops what the queue holds.
func TestDrainingDropsWhatTheSendQueueHolds(t *testing.T) {
	run := func(t *testing.T, closeIt bool) (writes int) {
		t.Helper()
		base := &recordingPC{addr: fakeFuzzAddr("queue:self")}
		g := &gatedPC{recordingPC: base, entered: make(chan struct{}), release: make(chan struct{})}
		peerPC := &recordingPC{addr: fakeFuzzAddr("queue:peer")}
		c, peer := newKeyedConnOn(t, g, peerPC)
		dcid := []byte("scid0000")

		c.mu.Lock()
		c.sendQ = append(c.sendQ, queuedWrite{b: []byte("first"), seg: 5, n: 1, pc: g, to: c.peer})
		c.mu.Unlock()
		done := make(chan struct{})
		go func() {
			c.mu.Lock()
			c.sendOutLocked()
			c.mu.Unlock()
			close(done)
		}()
		select {
		case <-g.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("setup: the writer never reached its system call")
		}
		c.mu.Lock()
		err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{})
		queued := len(c.sendQ)
		c.mu.Unlock()
		if err != nil || queued != 1 {
			t.Fatalf("setup: sendPacketLocked = %v, %d queued", err, queued)
		}
		if closeIt {
			_ = c.receive(shortPacket(t, peer, 0, dcid, 0, closeFrameBytes()), c.peer)
			assertDraining(t, c)
		}
		close(g.release)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("the writer never came back")
		}
		return len(base.recorded())
	}
	if n := run(t, false); n != 2 {
		t.Fatalf("control: %d datagrams written without a close, want 2 (the one in the call and the queued one)", n)
	}
	if n := run(t, true); n > 1 {
		t.Errorf("%d datagrams written, %d of them after the peer's CONNECTION_CLOSE put the connection in draining", n, n-1)
	}
}

// gatedWriter is a connection whose first system call blocks, and a writer
// goroutine inside it with entries queued: the other goroutines act while
// the call is in progress, then release lets the writer carry on. wait
// returns once it has come back.
type gatedWriter struct {
	c       *Conn
	peer    *packetSealer
	base    *recordingPC
	release chan struct{}
	done    chan struct{}
}

func newGatedWriter(t *testing.T, entries ...queuedWrite) *gatedWriter {
	t.Helper()
	base := &recordingPC{addr: fakeFuzzAddr("writer:self")}
	g := &gatedPC{recordingPC: base, entered: make(chan struct{}), release: make(chan struct{})}
	peerPC := &recordingPC{addr: fakeFuzzAddr("writer:peer")}
	c, peer := newKeyedConnOn(t, g, peerPC)
	c.mu.Lock()
	for _, e := range entries {
		e.pc, e.to = g, c.peer
		c.sendQ = append(c.sendQ, e)
	}
	c.mu.Unlock()
	w := &gatedWriter{c: c, peer: peer, base: base, release: g.release, done: make(chan struct{})}
	go func() {
		c.mu.Lock()
		c.sendOutLocked()
		c.mu.Unlock()
		close(w.done)
	}()
	select {
	case <-g.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("setup: the writer never reached its system call")
	}
	return w
}

func (w *gatedWriter) wait(t *testing.T) [][]byte {
	t.Helper()
	close(w.release)
	select {
	case <-w.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the writer never came back")
	}
	var out [][]byte
	for _, r := range w.base.recorded() {
		out = append(out, r.data)
	}
	return out
}

func (w *gatedWriter) peerCloses(t *testing.T) {
	t.Helper()
	_ = w.c.receive(shortPacket(t, w.peer, 0, []byte("scid0000"), 0, closeFrameBytes()), w.c.peer)
	assertDraining(t, w.c)
}

// The writer takes the whole queue and writes each entry outside mu, so the
// peer's CONNECTION_CLOSE can arrive between two of them: the entries it has
// not written yet must stay unwritten (RFC 9000 §10.2.2), not only the ones
// that join the queue afterwards.
func TestDrainingStopsTheWriterBetweenQueuedEntries(t *testing.T) {
	var entries []queuedWrite
	for _, s := range []string{"one", "two", "three", "four"} {
		entries = append(entries, queuedWrite{b: []byte(s), seg: len(s), n: 1})
	}
	w := newGatedWriter(t, entries...)
	w.peerCloses(t)
	if got := w.wait(t); len(got) != 1 {
		t.Errorf("%d datagrams written, want only the one already in the system call", len(got))
	}
}

// Without segmentation offload an entry that holds several datagrams is
// written one by one, and the close may arrive between two of them.
func TestDrainingStopsTheWriterBetweenDatagramsOfOneEntry(t *testing.T) {
	w := newGatedWriter(t, queuedWrite{b: []byte("aaaabbbbccccdddd"), seg: 4, n: 4})
	w.peerCloses(t)
	if got := w.wait(t); len(got) != 1 {
		t.Errorf("%d datagrams written, want only the one already in the system call", len(got))
	}
}

// The same when this end is the one that closes: its CONNECTION_CLOSE leaves
// beside the writer, and what the writer still holds queued must not follow
// it (RFC 9000 §10.2.1: the closing state keeps only enough to generate a
// CONNECTION_CLOSE).
func TestNothingQueuedLeavesAfterTheLocalConnectionClose(t *testing.T) {
	var entries []queuedWrite
	for _, s := range []string{"one", "two", "three"} {
		entries = append(entries, queuedWrite{b: []byte(s), seg: len(s), n: 1})
	}
	w := newGatedWriter(t, entries...)
	if err := w.c.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	got := w.wait(t)
	for _, d := range got {
		if s := string(d); s == "two" || s == "three" {
			t.Errorf("queued datagram %q left after the CONNECTION_CLOSE", s)
		}
	}
	if len(got) != 2 { // the call in progress, and the close beside it
		t.Errorf("%d datagrams written, want 2", len(got))
	}
}
