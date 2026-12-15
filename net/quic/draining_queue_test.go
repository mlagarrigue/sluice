package quic

import (
	"crypto/tls"
	"errors"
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
		if e.pc == nil {
			e.pc, e.to = g, c.peer
		}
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

// loopbackPair is a connected-less UDP socket pair on the loopback: what a
// queued entry written in one segmented call goes through.
func loopbackPair(t *testing.T) (send, recv *net.UDPConn) {
	t.Helper()
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback UDP socket: %v", err)
	}
	t.Cleanup(func() { _ = recv.Close() })
	send, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback UDP socket: %v", err)
	}
	t.Cleanup(func() { _ = send.Close() })
	return send, recv
}

// received counts the datagrams the socket gets within a short wait.
func received(recv *net.UDPConn) int {
	n := 0
	buf := make([]byte, 64)
	for {
		_ = recv.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if _, _, err := recv.ReadFrom(buf); err != nil {
			return n
		}
		n++
	}
}

// An entry that goes out in one segmented system call has no gap for a
// per-datagram check: only the check before the entry keeps it from leaving
// once the close has arrived. Where the platform offers no segmentation the
// entry goes datagram by datagram and the per-datagram check holds it back
// as well, so the test stays true there for the same reason; it then no
// longer tells the two checks apart.
func TestDrainingStopsTheWriterBeforeASegmentedEntry(t *testing.T) {
	for _, closeIt := range []bool{false, true} {
		send, recv := loopbackPair(t)
		w := newGatedWriter(t,
			queuedWrite{b: []byte("first"), seg: 5, n: 1},
			queuedWrite{b: []byte("aaaabbbbcccc"), seg: 4, n: 3, pc: send, to: recv.LocalAddr()},
		)
		if closeIt {
			w.peerCloses(t)
		}
		_ = w.wait(t)
		got, want := received(recv), 3
		if closeIt {
			want = 0
		}
		if got != want {
			t.Errorf("close %v: %d datagrams of the segmented entry arrived, want %d", closeIt, got, want)
		}
	}
}

// An entry left in the queue while nobody is writing is sealed before the
// close and leaves before it: the queue is flushed, then the close goes.
func TestLocalCloseSendsWhatAnIdleQueueHoldsFirst(t *testing.T) {
	base := &recordingPC{addr: fakeFuzzAddr("idleq:self")}
	c, _ := newKeyedConnOn(t, base, &recordingPC{addr: fakeFuzzAddr("idleq:peer")})
	c.mu.Lock()
	c.sendQ = append(c.sendQ, queuedWrite{b: []byte("queued"), seg: 6, n: 1, pc: base, to: c.peer})
	c.mu.Unlock()
	_ = c.Close()
	got := base.recorded()
	if len(got) < 2 || string(got[0].data) != "queued" {
		t.Fatalf("%d datagrams written, the first %q: want the queued one, then the CONNECTION_CLOSE", len(got), firstData(got))
	}
}

func firstData(w []recordedWrite) []byte {
	if len(w) == 0 {
		return nil
	}
	return w[0].data
}

func queuedThree(t *testing.T) *gatedWriter {
	t.Helper()
	var entries []queuedWrite
	for _, s := range []string{"one", "two", "three"} {
		entries = append(entries, queuedWrite{b: []byte(s), seg: len(s), n: 1})
	}
	return newGatedWriter(t, entries...)
}

// An idle timeout and a failed migration end the connection without a
// CONNECTION_CLOSE; what a writer still holds queued must not leave after
// them either.
func TestNothingQueuedLeavesAfterAnIdleTimeout(t *testing.T) {
	w := queuedThree(t)
	w.c.idleExpired()
	if got := w.wait(t); len(got) != 1 {
		t.Errorf("%d datagrams written after the idle timeout, want only the one in the system call", len(got))
	}
}

func TestNothingQueuedLeavesAfterASilentEnd(t *testing.T) {
	w := queuedThree(t)
	w.c.mu.Lock()
	w.c.endSilentlyLocked(errors.New("migration failed"))
	w.c.mu.Unlock()
	if got := w.wait(t); len(got) != 1 {
		t.Errorf("%d datagrams written after the silent end, want only the one in the system call", len(got))
	}
}

// A stateless reset puts the connection in the draining state (§10.3.1):
// the queue stops there too, and the flag is the one both reads.
func TestNothingQueuedLeavesAfterAStatelessReset(t *testing.T) {
	w := queuedThree(t)
	_ = w.c.handleStatelessReset()
	if got := w.wait(t); len(got) != 1 {
		t.Errorf("%d datagrams written after the stateless reset, want only the one in the system call", len(got))
	}
}

// nthWritePC holds the first and the second system call until released, and
// records every datagram when its call returns.
type nthWritePC struct {
	*recordingPC
	calls   atomic.Int32
	entered [3]chan struct{}
	release [3]chan struct{}
}

func newNthWritePC(addr string) *nthWritePC {
	p := &nthWritePC{recordingPC: &recordingPC{addr: fakeFuzzAddr(addr)}}
	for i := 1; i <= 2; i++ {
		p.entered[i], p.release[i] = make(chan struct{}), make(chan struct{})
	}
	return p
}

func (p *nthWritePC) WriteTo(b []byte, a net.Addr) (int, error) {
	if n := int(p.calls.Add(1)); n <= 2 {
		close(p.entered[n])
		<-p.release[n]
	}
	return p.recordingPC.WriteTo(b, a)
}

// With the handshake unconfirmed, a close goes out at every level that can
// seal, one datagram each. What a writer still holds queued must leave
// neither before, nor between, nor after them: the halt is set before the
// first level's close, not once the last one has gone. The writer comes
// back from its call while the first close is still in its own.
func TestNothingQueuedLeavesBetweenTheLevelsOfALocalClose(t *testing.T) {
	pc := newNthWritePC("levels:self")
	c, _ := newKeyedConnOn(t, pc, &recordingPC{addr: fakeFuzzAddr("levels:peer")})
	sec, err := initialSecrets([]byte("handshake-secrets"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []bool{true, false} {
		key := sec.Client
		if w {
			key = sec.Server
		}
		if err := c.install(tls.QUICEncryptionLevelHandshake, tls.TLS_AES_128_GCM_SHA256, key, w); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	c.handshakeConfirmed = false
	for _, s := range []string{"one", "two", "three"} {
		c.sendQ = append(c.sendQ, queuedWrite{b: []byte(s), seg: len(s), n: 1, pc: pc, to: c.peer})
	}
	c.mu.Unlock()
	writerDone := make(chan struct{})
	go func() {
		c.mu.Lock()
		c.sendOutLocked()
		c.mu.Unlock()
		close(writerDone)
	}()
	wait := func(ch chan struct{}, what string) {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("setup: %s never happened", what)
		}
	}
	wait(pc.entered[1], "the writer's system call")
	closed := make(chan struct{})
	go func() { _ = c.Close(); close(closed) }()
	wait(pc.entered[2], "the first close's system call")
	close(pc.release[1]) // the writer comes back while the first close is out
	time.Sleep(200 * time.Millisecond)
	close(pc.release[2])
	wait(closed, "Close returning")
	wait(writerDone, "the writer returning")
	datagrams := pc.recorded()
	closes := 0
	for _, d := range datagrams {
		switch string(d.data) {
		case "one":
		case "two", "three":
			t.Errorf("queued datagram %q left around the CONNECTION_CLOSEs", d.data)
		default:
			closes++
		}
	}
	if closes < 2 {
		t.Fatalf("setup: %d close datagrams, want one per level", closes)
	}
}
