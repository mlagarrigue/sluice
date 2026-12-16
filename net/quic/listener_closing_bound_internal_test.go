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
	_ = first.Close()
	acceptWithin(ctx, t, l)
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
