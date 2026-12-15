package quic

import (
	"net"
	"sync"
	"testing"
	"time"
)

// gatedPC holds its first WriteTo until released, as a socket call that is
// slow while another goroutine acts.
type gatedPC struct {
	*recordingPC
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gatedPC) WriteTo(p []byte, a net.Addr) (int, error) {
	g.once.Do(func() {
		close(g.entered)
		<-g.release
	})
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
