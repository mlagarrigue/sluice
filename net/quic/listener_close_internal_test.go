package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func newInternalUDPListener(t *testing.T, network, addr string, lcfg ListenerConfig) (*Listener, *net.UDPConn) {
	t.Helper()
	ua, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP(network, ua)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), lcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, pc
}

func dialInternal(t *testing.T, pc net.PacketConn, to net.Addr) *Conn {
	t.Helper()
	c, err := Dial(context.Background(), pc, to, ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func loopbackSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func queued(l *Listener) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.accepted)
}

func pendingCount(l *Listener) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.pendingConns)
}

func isClosed(c *Conn) bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// A connection whose handshake completed but which nobody Accepted yet is
// ended by Listener.Close. Nothing can Accept it any more; before, it kept
// its goroutines and its peer kept waiting until the idle timeout. The
// peer learning at once is the proof the CONNECTION_CLOSE left before the
// socket closed.
func TestListenerCloseEndsQueuedConnections(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
	client := dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	waitFor(t, "the connection to be queued for Accept", func() bool {
		return queued(l) == 1 && pendingCount(l) == 0
	})
	var server *Conn
	l.mu.Lock()
	for _, c := range l.byDCID {
		server = c
	}
	l.mu.Unlock()

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !isClosed(server) {
		t.Error("the queued server connection survived Listener.Close")
	}
	select {
	case <-client.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the client never learned its unaccepted connection was closed")
	}
	if _, err := l.Accept(); err == nil {
		t.Error("Accept handed out a connection after Close")
	}
}

// A connection Accept already handed out is ended by Listener.Close too,
// and its peer hears a CONNECTION_CLOSE before the shared socket goes:
// unlike a TCP connection, it has no socket of its own to outlive the
// listener on. Before, Close only closed the socket under it — alive on
// the server until its idle timeout, dead for the peer without a word.
func TestListenerCloseEndsAcceptedConnections(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
	client := dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !isClosed(server) {
		t.Error("the accepted server connection survived Listener.Close")
	}
	select {
	case <-client.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the client never learned its accepted connection was closed")
	}
	// A transport NO_ERROR close, reported as the ConnectionError with code
	// 0, Application unset — not an application close. That error is what
	// proves the client heard the frame: an idle timeout or a local close
	// ends the connection with another.
	if ce, ok := errors.AsType[*ConnectionError](client.Err()); !ok || ce.Application || ce.Code != transportNoError {
		t.Errorf("Err = %v, want the ConnectionError for a transport NO_ERROR close", client.Err())
	}
}

// A handshake that completes while the accept queue is full parks on it;
// Close must end that connection too, along with the one in the queue.
func TestListenerCloseEndsConnectionsBlockedOnAFullQueue(t *testing.T) {
	// MaxPendingConns sizes the accept queue: one slot.
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{MaxPendingConns: 1})
	first := dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	waitFor(t, "the first connection to be queued", func() bool {
		return queued(l) == 1 && pendingCount(l) == 0
	})
	second := dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	var parked *Conn
	waitFor(t, "the second handshake to finish and park", func() bool {
		l.mu.Lock()
		for c := range l.pendingConns {
			parked = c
		}
		l.mu.Unlock()
		if parked == nil {
			return false
		}
		parked.mu.Lock()
		defer parked.mu.Unlock()
		return parked.handshakeConfirmed
	})

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i, c := range []*Conn{first, second} {
		select {
		case <-c.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("client %d never learned its connection was closed", i)
		}
	}
	if !isClosed(parked) {
		t.Error("the parked server connection survived Listener.Close")
	}
}

// RFC 9000 §5.2.2: with the pending table full, a new decryptable Initial
// is answered with a stateless CONNECTION_REFUSED close under the keys the
// client's own identifier derives, and creates nothing.
func TestListenerRefusesWhenThePendingTableIsFull(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(pc, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, DefaultConfig(), ListenerConfig{MaxPendingConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Two slots: the first attempt goes direct (below the half-way mark),
	// the second has to come back with a Retry token.
	nowhere := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	l.dispatch(sealedClientInitial(t, []byte("odcid-aa"), []byte("cscid-bb")), nowhere, l.pc, 0)
	newSCID := []byte("rscid-01")
	token := appendRetryToken(nil, l.lcfg.Advanced.RetryTokenKey.value(), nowhere, []byte("odcid-cc"), newSCID)
	l.dispatch(sealedClientInitialWithToken(t, newSCID, []byte("cscid-dd"), token), nowhere, l.pc, 0)
	if n := pendingCount(l); n != 2 {
		t.Fatalf("priming left %d pending connections, want 2", n)
	}
	before := l.DiscardedPackets()

	clientPC := loopbackSocket(t)
	dcid := []byte("odcid-ee")
	l.dispatch(sealedClientInitial(t, dcid, []byte("cscid-ff")), clientPC.LocalAddr(), l.pc, 0)

	if n := pendingCount(l); n != 2 {
		t.Errorf("a full table still took a connection: %d pending", n)
	}
	if got := l.DiscardedPackets(); got != before+1 {
		t.Errorf("DiscardedPackets = %d, want %d: the refused Initial is still counted", got, before+1)
	}
	_ = clientPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := clientPC.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no answer to the refused Initial: %v", err)
	}
	h, _, err := parseLongHeader(buf[:n])
	if err != nil || h.Type != packetInitial {
		t.Fatalf("answer is not an Initial (%v)", err)
	}
	if string(h.DCID) != "cscid-ff" || string(h.SCID) != string(dcid) {
		t.Errorf("identifiers not echoed swapped: dcid %q scid %q", h.DCID, h.SCID)
	}
	secrets, err := initialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(secrets.Server)
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := opener.Open(h.Raw, h.PNOffset, 0)
	if err != nil {
		t.Fatalf("the close does not open under the client's Initial keys: %v", err)
	}
	frames, err := parseFrames(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 || frames[0].Type != frameConnectionClose || frames[0].value != transportConnectionRefused {
		t.Fatalf("frames %+v, want one transport CONNECTION_CLOSE with CONNECTION_REFUSED", frames)
	}
}

// RETIRE_CONNECTION_ID from the peer drops the retired identifier from the
// listener's demux table and registers its replacement: without the
// removal every rotation would leave a dead entry behind for the
// connection's whole life.
func TestListenerRetiredIdentifierLeavesTheTable(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
	dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var victim localCID
	waitFor(t, "the server to issue identifiers", func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		for _, e := range server.localCIDs {
			if e.seq != 0 && e.seq != server.rxLocalCIDSeq {
				victim = e
				return true
			}
		}
		return false
	})
	routes := func(cid []byte) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.byDCID[string(cid)] == server
	}
	if !routes(victim.cid) {
		t.Fatal("an issued identifier is not in the demux table")
	}
	server.mu.Lock()
	issued := len(server.localCIDs)
	server.mu.Unlock()

	if _, err := server.handleRetireConnectionID(victim.seq); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if routes(victim.cid) {
		t.Error("the retired identifier still routes to the connection")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.localCIDs) != issued {
		t.Errorf("%d identifiers after retiring one, want %d (a replacement)", len(server.localCIDs), issued)
	}
	for _, e := range server.localCIDs {
		if !routes(e.cid) {
			t.Errorf("identifier %d does not route", e.seq)
		}
	}
}

// srcRecorder notes the source address of every datagram a client reads.
type srcRecorder struct {
	net.PacketConn
	mu   sync.Mutex
	from []netip.Addr
}

func (r *srcRecorder) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := r.PacketConn.ReadFrom(p)
	if ua, ok := a.(*net.UDPAddr); ok && err == nil {
		r.mu.Lock()
		r.from = append(r.from, ua.AddrPort().Addr().Unmap())
		r.mu.Unlock()
	}
	return n, a, err
}

// A listener bound to the unspecified address answers from the address a
// datagram reached, not whichever the kernel's route prefers: a client
// that dialled 127.0.0.2 from 127.0.0.1 hears only from 127.0.0.2. Without
// packet information every answer came from 127.0.0.1 — a different path
// to QUIC, and no answer at all through a NAT that tracks the pair. Linux
// puts all of 127/8 on lo, which is what makes this testable on one host.
func TestListenerAnswersFromTheAddressDialled(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp4", "0.0.0.0:0", ListenerConfig{})
	if runtime.GOOS != "linux" {
		t.Skip("packet information is wired on Linux only")
	}
	want := netip.MustParseAddr("127.0.0.2")
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(want, uint16(pc.LocalAddr().(*net.UDPAddr).Port)))
	rec := &srcRecorder{PacketConn: loopbackSocket(t)}
	client := dialInternal(t, rec, to)
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got := server.pc.LocalAddr().(*net.UDPAddr).AddrPort().Addr(); got != want {
		t.Errorf("server connection sends from %v, want %v", got, want)
	}

	go func() {
		s, err := server.AcceptStream(t.Context())
		if err != nil {
			return
		}
		buf := make([]byte, 64)
		n, _ := s.Read(buf)
		_, _ = s.Write(buf[:n])
		_ = s.CloseWrite()
	}()
	s, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := s.Read(buf); err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("echo: %q, %v", buf[:n], err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.from) == 0 {
		t.Fatal("the client recorded no datagrams")
	}
	for i, a := range rec.from {
		if a != want {
			t.Fatalf("datagram %d came from %v, want %v", i, a, want)
		}
	}
	if server.Stats().Migrations != 0 {
		t.Errorf("the server saw %d path changes for a client that never moved", server.Stats().Migrations)
	}
}

// A completed connection parked on a full accept queue that ends there —
// its peer closed, or its idle timer fired — never reaches Accept. It used
// to stay parked until Listener.Close. Its pending slot and its demux
// entries are freed when its closing or draining state ends (gone), as an
// accepted connection's entries are: §10.2 asks a server that keeps its
// socket open not to end that state early.
func TestParkedConnectionThatEndsLeavesThePendingTable(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{MaxPendingConns: 1})
	dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	waitFor(t, "the first connection to be queued", func() bool {
		return queued(l) == 1 && pendingCount(l) == 0
	})
	second := dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	var parked *Conn
	waitFor(t, "the second handshake to finish and park", func() bool {
		l.mu.Lock()
		for c := range l.pendingConns {
			parked = c
		}
		l.mu.Unlock()
		if parked == nil {
			return false
		}
		parked.mu.Lock()
		defer parked.mu.Unlock()
		return parked.handshakeConfirmed
	})

	_ = second.Close() // its CONNECTION_CLOSE ends the parked server side
	waitFor(t, "the parked connection to leave the pending table", func() bool {
		return isClosed(parked) && pendingCount(l) == 0
	})
	waitFor(t, "the ended connection to stop routing once its draining state is over", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, c := range l.byDCID {
			if c == parked {
				return false
			}
		}
		return true
	})
	if queued(l) != 1 {
		t.Errorf("%d connections queued, want only the first", queued(l))
	}
}

// RFC 9000 §10.2: "Servers that retain an open socket for accepting new
// connections SHOULD NOT end the closing or draining state early", and
// §10.2.1 has a closing endpoint send its close again to a peer that is
// still sending. A handshake the server refuses — an ALPN it does not speak
// — ends in a CONNECTION_CLOSE; if that close is lost, the client sends its
// Initial again. The connection stays routable through its closing state,
// so the Initial lands on it and the same close goes again. Forgotten at
// once, the Initial found no route and opened a fresh attempt under a new
// identifier, which a client pinned to the first one discards.
func TestAFailedHandshakeRepeatsItsCloseToARetransmittedInitial(t *testing.T) {
	spc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	tap := newTap(spc)
	l, err := NewListener(tap, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	cpc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer cpc.Close()
	initial := &firstInitialPC{PacketConn: cpc}
	cfg := ClientTLSForTest()
	cfg.NextProtos = []string{"not-spoken-here"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Dial(ctx, initial, l.Addr(), cfg, DefaultConfig()); err == nil {
		t.Fatal("a dial with an ALPN the server refuses succeeded")
	}
	first := initial.get()
	if first == nil {
		t.Fatal("the client's first Initial was not captured")
	}
	// The refusal is over on the server's side: the connection is in its
	// closing state, and the close it sent is the last datagram it wrote.
	var refused *Conn
	l.mu.Lock()
	for c := range l.keysOf {
		refused = c
	}
	l.mu.Unlock()
	if refused == nil {
		t.Fatal("the listener carries no connection for the refused handshake")
	}
	waitFor(t, "the refused connection to be closing", refused.closing.active.Load)
	sent := tap.recorded()
	if len(sent) == 0 {
		t.Fatal("the server sent nothing for a refused handshake")
	}
	closeDatagram := sent[len(sent)-1].data

	// The close lost, as far as the client knows: its Initial again, as
	// often as the closing state needs to answer. It answers the 1st, 2nd,
	// 4th, 8th datagram it receives (answerClosing), and the client's own
	// close may have been one of them already, so the count the injected
	// Initial lands on is not known; eight retransmissions reach a reply
	// whatever it was. None of them may open a handshake.
	var after []tapWrite
	for range 8 {
		l.dispatch(first, cpc.LocalAddr(), l.pc, 0)
		l.mu.Lock()
		carried := len(l.keysOf)
		_, routed := l.keysOf[refused]
		l.mu.Unlock()
		if carried != 1 || !routed {
			t.Fatalf("the retransmitted Initial opened a new handshake (%d connections carried, the refused one among them: %v): its closing state was cut short", carried, routed)
		}
		if after = tap.recorded(); len(after) > len(sent) {
			break
		}
	}
	if len(after) == len(sent) {
		t.Fatal("nothing answered eight retransmitted Initials: the close was not sent again")
	}
	if got := after[len(sent)].data; !bytes.Equal(got, closeDatagram) {
		t.Fatalf("the retransmitted Initial was answered with a %d-byte datagram that is not the %d-byte close sent before", len(got), len(closeDatagram))
	}
}

// firstInitialPC keeps the first full-size long-header datagram written
// through it: a client's first Initial.
type firstInitialPC struct {
	net.PacketConn
	mu    sync.Mutex
	first []byte
}

func (p *firstInitialPC) WriteTo(b []byte, a net.Addr) (int, error) {
	p.mu.Lock()
	if p.first == nil && len(b) >= 1200 && b[0]&0x80 != 0 {
		p.first = append([]byte(nil), b...)
	}
	p.mu.Unlock()
	return p.PacketConn.WriteTo(b, a)
}

func (p *firstInitialPC) get() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.first
}

// A connection leaves the listener's table once, when it is forgotten. A
// datagram it had already taken off its queue at that moment — here a
// RETIRE_CONNECTION_ID, which makes it issue a replacement identifier —
// must not put it back: nothing would forget it a second time, and the
// table entry, the connection and its MaxConns slot would stay for the
// listener's lifetime. A real datagram goes through the connection's own
// processDatagram, as the fed read loop does with one it picked over
// c.closed. Control against a false result: the retired sequence must have
// left the server's localCIDs, or the datagram never carried the frame.

// heldWritesPC holds what is written to it while hold is set.
type heldWritesPC struct {
	net.PacketConn
	mu   sync.Mutex
	hold bool
	held [][]byte
}

func (p *heldWritesPC) WriteTo(b []byte, to net.Addr) (int, error) {
	p.mu.Lock()
	if p.hold {
		p.held = append(p.held, append([]byte(nil), b...))
		p.mu.Unlock()
		return len(b), nil
	}
	p.mu.Unlock()
	return p.PacketConn.WriteTo(b, to)
}

func TestAForgottenConnectionIsNotRoutedAgain(t *testing.T) {
	l, _ := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
	raw := loopbackSocket(t)
	pc := &heldWritesPC{PacketConn: raw}
	client := dialInternal(t, pc, l.Addr())
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	// A server identifier, other than the one the client sends under, that
	// the client has pooled.
	var seq uint64
	waitFor(t, "a spare server identifier pooled by the client", func() bool {
		server.mu.Lock()
		var spares []uint64
		for _, e := range server.localCIDs {
			if e.seq != server.rxLocalCIDSeq {
				spares = append(spares, e.seq)
			}
		}
		server.mu.Unlock()
		client.mu.Lock()
		defer client.mu.Unlock()
		for _, s := range spares {
			if s == client.currentPeerSeq {
				continue
			}
			for _, e := range client.peerCIDs {
				if e.seq == s {
					seq = s
					return true
				}
			}
		}
		return false
	})

	// The client queues the retirement and sends it; the datagram is held.
	pc.mu.Lock()
	pc.hold = true
	pc.mu.Unlock()
	client.mu.Lock()
	client.retirePeerCIDLocked(seq)
	client.flushControlLocked()
	client.flushDatagramLocked()
	client.flushBatchLocked()
	client.mu.Unlock()
	// The client stays held to the end: a datagram it sent after this,
	// fed to the server's read loop, could be taken by the loop after the
	// end — its select picks at random between the close and a waiting
	// datagram — while this test drives processDatagram itself, two
	// goroutines in one TLS state (a race the detector caught on arm64).
	pc.mu.Lock()
	held := pc.held
	pc.held = nil
	pc.mu.Unlock()
	if len(held) == 0 {
		t.Fatal("inconclusive: the client sent nothing for the retirement")
	}
	waitFor(t, "the server's read loop to take what was fed to it", func() bool { return len(server.incoming) == 0 })

	// The silent end, and the listener forgetting the connection.
	server.idleExpired()
	select {
	case <-server.gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection never released its socket")
	}
	waitFor(t, "the listener to forget the connection", func() bool { return routed(l) == 0 })
	// The read loop may still be inside a datagram it took before the end:
	// an empty queue says it took them, not that it is done with them.
	select {
	case <-server.fedDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the fed read loop never returned")
	}

	// What the fed read loop does with a datagram it already took.
	for _, d := range held {
		_ = server.processDatagram(rawDatagram{data: d, from: raw.LocalAddr()})
	}

	server.mu.Lock()
	handled := true
	for _, e := range server.localCIDs {
		if e.seq == seq {
			handled = false
		}
	}
	server.mu.Unlock()
	if !handled {
		t.Fatalf("inconclusive: the held datagram did not retire sequence %d", seq)
	}
	l.mu.Lock()
	slots, entries := len(l.keysOf), len(l.byDCID)
	l.mu.Unlock()
	t.Logf("retired seq %d after the end; keysOf %d, byDCID %d", seq, slots, entries)
	if slots != 0 || entries != 0 {
		t.Errorf("a forgotten connection is routed again by a real datagram: keysOf %d, byDCID %d (want 0, 0)", slots, entries)
	}
}

// acceptBounded is Accept bounded by d: it reports what Accept returned, or
// returned false when Accept still waits after d. The goroutine it leaves
// waiting then ends with the listener's Close.
func acceptBounded(l *Listener, d time.Duration) (c *Conn, err error, returned bool) {
	type result struct {
		c   *Conn
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := l.Accept()
		done <- result{c, err}
	}()
	select {
	case r := <-done:
		return r.c, r.err, true
	case <-time.After(d):
		return nil, nil, false
	}
}

// A Listener's socket the caller closes under it, without Listener.Close,
// ends every connection it serves — accepted, queued for Accept, or still
// in its handshake — with the error a Dial connection ends with when its
// own socket is closed under it, and every one leaves the tables once its
// closing state is over. Accept then returns the socket's error, as it
// returns net.ErrClosed after Listener.Close, without handing out the
// connection still queued. Before, the connections lived on with nothing
// to read or send through, until their idle timeout, which Err then
// reported, and Accept waited for good.
func TestAListenerSocketClosedUnderItEndsItsConnections(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
	dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	waitFor(t, "the second connection to be queued for Accept", func() bool {
		return queued(l) == 1 && pendingCount(l) == 0
	})
	// A handshake that has begun: an Initial that brings no ClientHello.
	l.dispatch(sealedClientInitial(t, []byte("odcid-hs"), []byte("cscid-hs")), loopbackSocket(t).LocalAddr(), l.pc, 0)
	conns := map[string]*Conn{"accepted": accepted}
	l.mu.Lock()
	for c := range l.keysOf {
		switch _, pending := l.pendingConns[c]; {
		case pending:
			conns["in its handshake"] = c
		case c != accepted:
			conns["queued"] = c
		}
	}
	l.mu.Unlock()
	if len(conns) != 3 {
		t.Fatalf("setup: the table holds %d of the three connections", len(conns))
	}

	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	for name, c := range conns {
		select {
		case <-c.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("the %s connection lived on after its listener's socket closed", name)
		}
		if err := c.Err(); !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "the socket was closed under the connection") {
			t.Errorf("the %s connection's Err = %v, want the socket closed under the connection", name, err)
		}
	}
	// Twenty calls: a queued connection and the loss are both ready to an
	// Accept that waits on the two, and one call alone would catch a
	// handed-out connection one time in two.
	for i := range 20 {
		switch c, err, returned := acceptBounded(l, 5*time.Second); {
		case !returned:
			t.Fatalf("Accept %d still waits after its listener's socket closed", i)
		case c != nil:
			t.Fatalf("Accept %d handed out the queued connection after its listener's socket closed, want the socket's error", i)
		case !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "socket was closed"):
			t.Fatalf("Accept %d = %v, want the socket's error, matching net.ErrClosed", i, err)
		}
	}
	waitFor(t, "every connection to leave the tables", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(l.keysOf) == 0 && len(l.connsByIP) == 0 && len(l.unvalidatedByIP) == 0
	})
}

// A Listener whose main socket was closed under it admits nothing more, on
// the preferred-address socket either: Accept no longer hands anything
// out, so a connection admitted there would hold its slot and its
// handshake for nobody. Before, the preferred-address loop kept opening
// connections the listener then served alone.
func TestAListenerThatLostItsSocketAdmitsNothing(t *testing.T) {
	pref := loopbackSocket(t)
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: pref}})
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	// Accept's error says the listener has taken the loss in.
	if _, err, returned := acceptBounded(l, 5*time.Second); !returned || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("setup: Accept = %v (returned %v), want the socket's error", err, returned)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if c, err := Dial(ctx, loopbackSocket(t), pref.LocalAddr(), ClientTLSForTest(), DefaultConfig()); err == nil {
		_ = c.Close()
		t.Error("a Dial to the preferred address was served after the main socket closed")
	}
	l.mu.Lock()
	n := len(l.keysOf)
	l.mu.Unlock()
	if n != 0 {
		t.Errorf("the listener serves %d connection(s) after its main socket closed, want none", n)
	}
}

// The main socket handed again as PreferredSocket is refused: it announces
// the address clients already reach, and two read loops would share it.
// Before, both loops met its close as the main socket's, and when the
// caller closed it without Listener.Close the second recorded the loss
// again and closed lost twice, a panic that took the process down.
func TestAPreferredSocketThatIsTheMainSocketIsRefused(t *testing.T) {
	pc := loopbackSocket(t)
	l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(),
		ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: pc}})
	if err == nil {
		_ = l.Close()
		t.Fatal("NewListener accepted the main socket as PreferredSocket")
	}
	if !errors.Is(err, ErrQUIC) {
		t.Errorf("NewListener = %v, want an error matching ErrQUIC", err)
	}
}

// taggedConn is a net.PacketConn == cannot compare: a struct holding a
// slice and passed by value, as a caller's own wrapper may be.
type taggedConn struct {
	net.PacketConn
	tags []string
}

// tagged wraps pc in a taggedConn.
func tagged(pc net.PacketConn) taggedConn {
	return taggedConn{PacketConn: pc, tags: []string{"wrapped"}}
}

// Every entry point that takes a socket refuses one == cannot compare, with
// an error that wraps ErrQUIC: the package tells its sockets apart with ==,
// which panics on two values of one uncomparable type. Before, NewListener
// panicked on such a socket passed twice, a Listener's read loop on its
// close, and Dial, DialEarly and Rebind took it. A pointer to the same
// struct is comparable, and taken.
func TestAnUncomparableSocketIsRefused(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel() // no handshake is attempted: the refusal comes first
	listen := func(pc, preferred net.PacketConn) error {
		l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(),
			ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: preferred}})
		if err == nil {
			_ = l.Close()
		}
		return err
	}
	for _, tt := range []struct {
		name string
		call func() error
	}{
		{"NewListener, the main socket", func() error {
			return listen(tagged(loopbackSocket(t)), nil)
		}},
		{"NewListener, the preferred-address socket", func() error {
			return listen(loopbackSocket(t), tagged(loopbackSocket(t)))
		}},
		{"NewListener, both", func() error {
			return listen(tagged(loopbackSocket(t)), tagged(loopbackSocket(t)))
		}},
		{"Dial", func() error {
			_, err := Dial(cancelled, tagged(loopbackSocket(t)), loopbackSocket(t).LocalAddr(), ClientTLSForTest(), DefaultConfig())
			return err
		}},
		{"DialEarly", func() error {
			_, err := DialEarly(cancelled, tagged(loopbackSocket(t)), loopbackSocket(t).LocalAddr(), ClientTLSForTest(), DefaultConfig())
			return err
		}},
		{"Rebind", func() error {
			c := assembleConn(loopbackSocket(t), fakeFuzzAddr("rebind:peer"), []byte("dcid0000"), []byte("scid0000"), true, DefaultConfig())
			defer c.Close()
			return c.Rebind(tagged(loopbackSocket(t)))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			err := tt.call()
			if !errors.Is(err, ErrQUIC) || errors.Is(err, context.Canceled) {
				t.Errorf("got %v, want the refusal of a socket == cannot compare", err)
			}
		})
	}
	if err := listen(&taggedConn{PacketConn: loopbackSocket(t), tags: []string{"pointer"}}, nil); err != nil {
		t.Errorf("NewListener on a pointer to the same struct: %v, want it taken", err)
	}
}

// The preferred-address socket closing alone ends nothing: the main socket
// still reaches every peer. The connection accepted on the main address
// stays open with Err nil, and Accept still waits for the next one.
func TestClosingThePreferredSocketAloneEndsNothing(t *testing.T) {
	pref := loopbackSocket(t)
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: pref}})
	dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := pref.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err, returned := acceptBounded(l, 300*time.Millisecond); returned {
		t.Errorf("Accept returned %v when the preferred socket alone closed", err)
	}
	if isClosed(server) || server.Err() != nil {
		t.Errorf("the connection ended (Err %v) when the preferred socket alone closed", server.Err())
	}
}

// Listener.Close closes the socket it was given, which its read loop then
// meets as a closed socket: the connections Close ended first keep Err nil,
// this end's close and nothing else.
func TestErrStaysNilWhenListenerCloseClosesItsSocket(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
	dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if !isClosed(server) {
		t.Fatal("setup: Listener.Close left the connection open")
	}
	limit := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(limit) {
		if err := server.Err(); err != nil {
			t.Fatalf("Err after Listener.Close = %v, want nil", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// After Listener.Close, Accept returns net.ErrClosed itself, with no word
// of a socket closed under the listener. Close closes that socket; a read
// loop already blocked in its read then meets the close and calls
// endOnSocket, which leaves a closed listener as it is. The call is made
// here directly, since the loop may as well see stop before it reads
// again. When the socket was lost first and Close came after, the error
// of Close goes first, and Accept returns net.ErrClosed all the same.
func TestAcceptAfterListenerCloseIsErrClosedAlone(t *testing.T) {
	for _, lostFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("socket lost first=%v", lostFirst), func(t *testing.T) {
			l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{})
			if lostFirst {
				if err := pc.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err, returned := acceptBounded(l, 5*time.Second); !returned || !strings.Contains(fmt.Sprint(err), "without Listener.Close") {
					t.Fatalf("setup: Accept = %v (returned %v), want the socket's error", err, returned)
				}
			}
			if err := l.Close(); err != nil && !lostFirst {
				t.Fatal(err)
			}
			if !lostFirst {
				l.endOnSocket(&net.OpError{Op: "read", Net: "udp", Err: net.ErrClosed})
				l.mu.Lock()
				lost := l.lostErr
				l.mu.Unlock()
				if lost != nil {
					t.Errorf("the listener recorded a lost socket after its own Close: %v", lost)
				}
			}
			if _, err := l.Accept(); err != net.ErrClosed { //nolint:errorlint // the sentinel itself, not an error that wraps it
				t.Errorf("Accept after Close = %v, want net.ErrClosed itself", err)
			}
		})
	}
}
