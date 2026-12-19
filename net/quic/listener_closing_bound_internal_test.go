package quic

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// listenerCounts is what a Listener's admission reads, taken at once.
type listenerCounts struct {
	routed, pending, byIP, unvalidated, unvalidatedByIP int
}

func countsOf(l *Listener) listenerCounts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return listenerCounts{len(l.keysOf), len(l.pendingConns), len(l.connsByIP), len(l.unvalidated), len(l.unvalidatedByIP)}
}

// initialFrom hands the listener a sealed first Initial carrying frames,
// from an address and under identifiers of its own for each i.
func initialFrom(t *testing.T, l *Listener, i int, frames []byte) {
	t.Helper()
	dcid := []byte{'d', 'c', 'i', 'd', 0, 0, byte(i >> 8), byte(i)}
	scid := []byte{'s', 'c', 'i', 'd', 0, 0, byte(i >> 8), byte(i)}
	from := &net.UDPAddr{IP: net.IPv4(10, 0, byte(i>>8), byte(i)), Port: 4000 + i}
	l.dispatch(sealedInitialCarrying(t, false, dcid, dcid, scid, 0, frames, true), from, l.pc, 0)
}

// A handshake that fails keeps its pending slot for as long as the listener
// routes its connection, the closing period of RFC 9000 §10.2: Initials
// that each fail at once, from as many addresses, are met with a Retry past
// half of MaxPendingConns like those that stay pending, and the listener
// carries no more of them. When the closing periods end, every count is
// back to zero and the next Initial is admitted.
func TestAFailedHandshakeHoldsItsPendingSlotWhileItCloses(t *testing.T) {
	const bound, initials = 4, 32
	for _, tc := range []struct {
		name   string
		frames []byte
		closes bool
	}{
		{name: "control: a handshake left pending", frames: []byte{framePing}},
		{name: "a CRYPTO frame that is no ClientHello", frames: []byte{frameCrypto, 0, 4, 0xff, 0xff, 0xff, 0xff}, closes: true},
		{name: "a CONNECTION_CLOSE", frames: []byte{frameConnectionClose, 0, 0, 0}, closes: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
				l, err := NewListener(pc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{MaxPendingConns: bound})
				if err != nil {
					t.Fatal(err)
				}
				defer time.Sleep(maxClosingPeriod) // Close's own closing periods
				defer l.Close()
				for i := range initials {
					initialFrom(t, l, i, tc.frames)
					synctest.Wait() // the handshake failed, or waits
				}
				if got, want := countsOf(l), (listenerCounts{bound / 2, bound / 2, bound / 2, bound / 2, bound / 2}); got != want {
					t.Errorf("after %d Initials under MaxPendingConns %d: %+v, want %+v", initials, bound, got, want)
				}
				retries := 0
				for _, w := range pc.taken() {
					if h, _, err := parseLongHeader(w); err == nil && h.Type == packetRetry {
						retries++
					}
				}
				if want := initials - bound/2; retries != want {
					t.Errorf("%d Retry packets for %d Initials, want %d", retries, initials, want)
				}
				if !tc.closes {
					return
				}
				time.Sleep(maxClosingPeriod)
				synctest.Wait()
				if got := countsOf(l); got != (listenerCounts{}) {
					t.Errorf("after the closing periods: %+v, want every count given back", got)
				}
				initialFrom(t, l, initials, []byte{framePing})
				if got := countsOf(l); got.pending != 1 {
					t.Errorf("after the closing periods, an Initial leaves %+v, want it admitted", got)
				}
			})
		})
	}
}

// acceptWithin is Accept bounded by ctx.
func acceptWithin(ctx context.Context, t *testing.T, l *Listener) *Conn {
	t.Helper()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v (%v)", err, ctx.Err())
	}
	return c
}

// A connection Accept returned in 0-RTT whose handshake then fails keeps its
// pending slot too, under its new owner, until the listener forgets it.
func TestAnEarlyConnectionWhoseHandshakeFailsHoldsItsPendingSlotWhileItCloses(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{EarlyData: true})
	cache := &ticketLanded{ClientSessionCache: tls.NewLRUClientSessionCache(2), stored: make(chan struct{}, 1)}
	clientCfg := ClientTLSForTest()
	clientCfg.ClientSessionCache = cache
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, err := Dial(ctx, loopbackSocket(t), pc.LocalAddr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-cache.stored:
	case <-ctx.Done():
		t.Fatal("no session ticket reached the client")
	}
	// Accepted before the client closes: a connection whose close arrives
	// before it is queued is never handed to Accept.
	acceptWithin(ctx, t, l)
	_ = first.Close()
	waitFor(t, "the first connection to be forgotten", func() bool { return countsOf(l) == listenerCounts{} })

	// The client reads nothing, so the server's handshake cannot complete.
	held := &heldReads{PacketConn: loopbackSocket(t), release: make(chan struct{})}
	client, err := DialEarly(ctx, held, pc.LocalAddr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer close(held.release)
	server := acceptWithin(ctx, t, l)
	select {
	case <-server.HandshakeComplete():
		t.Fatal("precondition lost: the connection was not handed out in 0-RTT")
	default:
	}
	want := listenerCounts{1, 1, 1, 1, 1}
	if got := countsOf(l); got != want {
		t.Fatalf("handed out in 0-RTT: %+v, want %+v", got, want)
	}
	_ = server.Close()
	for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if got := countsOf(l); got != want {
			t.Fatalf("its handshake failed, its connection closing: %+v, want %+v", got, want)
		}
	}
	server.leaveClosing() // the closing period over
	waitFor(t, "every count to be given back", func() bool { return countsOf(l) == listenerCounts{} })
}

// holdsItsSlotWhileClosing fails when c's pending slot is given back before
// its closing state is over, watched for a while: the state lasts longer.
func holdsItsSlotWhileClosing(t *testing.T, l *Listener, c *Conn) {
	t.Helper()
	for end := time.Now().Add(80 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
		l.mu.Lock()
		_, held := l.pendingConns[c]
		l.mu.Unlock()
		select {
		case <-c.gone:
			return // the closing state is over: the slot is free to go
		default:
		}
		if !held {
			t.Fatal("the pending slot was given back while the closing state still ran")
		}
	}
}

// parkedOnAFullQueue is a listener whose accept queue is full, with a second
// handshake complete behind it: the server's end of it, and the client's.
func parkedOnAFullQueue(t *testing.T) (l *Listener, parked, client *Conn) {
	t.Helper()
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{MaxPendingConns: 1})
	_ = dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	waitFor(t, "the first connection to be queued", func() bool { return queued(l) == 1 && pendingCount(l) == 0 })
	client = dialInternal(t, loopbackSocket(t), pc.LocalAddr())
	waitFor(t, "the second handshake to finish", func() bool {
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
	return l, parked, client
}

// A handshake complete behind a full accept queue holds its slot through its
// closing state too, whichever end closes.
func TestAConnectionClosedBehindAFullQueueHoldsItsPendingSlot(t *testing.T) {
	t.Run("the listener closes", func(t *testing.T) {
		l, parked, _ := parkedOnAFullQueue(t)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		holdsItsSlotWhileClosing(t, l, parked)
	})
	t.Run("the peer closes", func(t *testing.T) {
		l, parked, client := parkedOnAFullQueue(t)
		_ = client.Close()
		waitFor(t, "the connection to learn of the close", func() bool { return isClosed(parked) })
		holdsItsSlotWhileClosing(t, l, parked)
	})
}

// So does a handshake refused once it has proved its address, past
// MaxConnsPerIP. The address's place is taken here while the handshake's first
// flight is held, as another connection proved meanwhile takes it.
func TestAHandshakeRefusedAfterItsProofHoldsItsPendingSlot(t *testing.T) {
	l, pc := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{MaxConnsPerIP: 1})
	client := &heldPC{UDPConn: loopbackSocket(t), release: make(chan struct{})}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c, err := Dial(ctx, client, pc.LocalAddr(), ClientTLSForTest(), DefaultConfig()); err == nil {
			_ = c.Close()
		}
	}()
	var c *Conn
	waitFor(t, "the handshake to be admitted, its address unproven", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		for c = range l.unvalidated {
		}
		return c != nil
	})
	l.mu.Lock()
	l.connsByIP[l.ipOf[c]]++
	l.mu.Unlock()
	close(client.release)
	waitFor(t, "the handshake to be refused", func() bool { return isClosed(c) })
	holdsItsSlotWhileClosing(t, l, c)
}

// heldPC is a client's socket that reads nothing until release.
type heldPC struct {
	*net.UDPConn
	release chan struct{}
}

func (p *heldPC) ReadFrom(b []byte) (int, net.Addr, error) {
	<-p.release
	return p.UDPConn.ReadFrom(b)
}

// A connection that ends in silence, its idle timeout passed, has no closing
// state to wait for: every count is given back at once.
func TestAHandshakeEndedByItsIdleTimeoutFreesItsSlotAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &capturePC{fuzzSink: fuzzSink{addr: "listener:self"}, stopped: make(chan struct{})}
		cfg := DefaultConfig()
		cfg.MaxIdleTimeout = time.Second
		l, err := NewListener(pc, ServerTLSForTest(t), cfg, ListenerConfig{MaxPendingConns: 4})
		if err != nil {
			t.Fatal(err)
		}
		defer time.Sleep(maxClosingPeriod)
		defer l.Close()
		initialFrom(t, l, 0, []byte{framePing})
		var c *Conn
		l.mu.Lock()
		for c = range l.pendingConns {
		}
		l.mu.Unlock()
		if c == nil {
			t.Fatal("setup: no pending connection")
		}
		for i := 0; i < 80 && !isClosed(c); i++ {
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
		}
		c.mu.Lock()
		kept := len(c.closing.datagrams)
		c.mu.Unlock()
		if !isClosed(c) || kept != 0 {
			t.Fatalf("setup: closed %v with %d datagrams kept, want a silent end", isClosed(c), kept)
		}
		if got := countsOf(l); got != (listenerCounts{}) {
			t.Errorf("the instant after a silent end: %+v, want every count given back", got)
		}
	})
}
