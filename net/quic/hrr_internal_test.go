package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/dgram"
)

// RFC 9846 §4.2.4: a server that takes none of the client's key shares
// answers with a HelloRetryRequest, and the client sends a second
// ClientHello — one more round trip at the Initial level, with CRYPTO
// offsets that run on past the first hello. crypto/tls does the TLS; what
// this test exercises is the transport carrying it: the second hello
// framed, acknowledged, coalesced and delivered like the first. The wire
// is the judge: the client's Initial-only datagrams before its first
// Handshake packet count the hellos it sent.
func TestHandshakeSurvivesAHelloRetryRequest(t *testing.T) {
	hellos := func(t *testing.T, clientCurves []tls.CurveID) (int, tls.CurveID) {
		t.Helper()
		serverPC, clientPC := dgram.Pair()
		defer serverPC.Close()
		defer clientPC.Close()
		clientTap := newTap(clientPC)
		serverCfg := ServerTLSForTest(t)
		serverCfg.CurvePreferences = []tls.CurveID{tls.CurveP256}

		done := make(chan error, 1)
		go func() {
			buf := make([]byte, 2048)
			_ = serverPC.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, peer, err := serverPC.ReadFrom(buf)
			if err != nil {
				done <- err
				return
			}
			conn, err := Accept(serverPC, datagram{Peer: peer, Payload: buf[:n]}, serverCfg, DefaultConfig())
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			done <- nil
		}()
		clientCfg := ClientTLSForTest()
		clientCfg.CurvePreferences = clientCurves
		client, err := Dial(context.Background(), clientTap, serverPC.LocalAddr(), clientCfg, DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the client to confirm", func() bool {
			client.mu.Lock()
			defer client.mu.Unlock()
			return client.handshakeConfirmed
		})
		initialOnly := 0
		for _, w := range clientTap.recorded() {
			types := packetTypes(t, w.data)
			if hasTypes(types, packetHandshake) {
				break
			}
			if hasTypes(types, packetInitial) {
				initialOnly++
			}
		}
		return initialOnly, client.ConnectionState().CurveID
	}

	// Only the first group gets a key share; the server takes P-256 alone.
	n, curve := hellos(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	if curve != tls.CurveP256 {
		t.Errorf("negotiated %v, want P-256: the server's choice was not forced", curve)
	}
	if n < 2 {
		t.Errorf("%d Initial-only client datagrams before the Handshake flight, want at least 2 (ClientHello, then ACK + second ClientHello): no HelloRetryRequest happened", n)
	}
	// The control: a key share the server accepts at once, one hello.
	n, curve = hellos(t, []tls.CurveID{tls.CurveP256})
	if curve != tls.CurveP256 {
		t.Errorf("control negotiated %v, want P-256", curve)
	}
	if n != 1 {
		t.Errorf("control: %d Initial-only client datagrams before the Handshake flight, want exactly 1 without a HelloRetryRequest", n)
	}
}

// The advice errEarlyHelloRetry and DialEarly give — dial again with Dial,
// which "resumes through a HelloRetryRequest unharmed" — played: a 0-RTT
// ticket from a server that takes P-256 alone, then Dial resuming it with
// X25519 first, so that the first key share is refused. Dial offers no
// 0-RTT, so the PSK binders crypto/tls recomputes for the second ClientHello
// (RFC 9846 §4.2.2) are ones the server verifies: the handshake completes,
// resumed, on P-256, after two hellos, and a stream crosses it.
func TestDialResumesThroughAHelloRetryRequest(t *testing.T) {
	serverPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := ServerTLSForTest(t)
	serverCfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	l, err := NewListener(serverPC, serverCfg, DefaultConfig(), ListenerConfig{EarlyData: true})
	if err != nil {
		_ = serverPC.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go echoEachStream(l)

	cache := &ticketLanded{ClientSessionCache: tls.NewLRUClientSessionCache(2), stored: make(chan struct{}, 1)}
	clientCfg := ClientTLSForTest()
	clientCfg.ClientSessionCache = cache
	clientCfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	listen := func() net.PacketConn {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	first, err := Dial(ctx, listen(), l.Addr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	select {
	case <-cache.stored:
	case <-ctx.Done():
		t.Fatal("setup: no session ticket reached the client")
	}
	_ = first.Close()

	clientCfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	tap := newTap(listen())
	c, err := Dial(ctx, tap, l.Addr(), clientCfg, DefaultConfig())
	if err != nil {
		t.Fatalf("Dial resuming through a HelloRetryRequest: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	initialOnly := 0
	for _, w := range tap.recorded() {
		types := packetTypes(t, w.data)
		if hasTypes(types, packetHandshake) {
			break
		}
		if hasTypes(types, packetInitial) {
			initialOnly++
		}
	}
	if initialOnly < 2 {
		t.Fatalf("setup: %d Initial-only client datagrams before the Handshake flight; no HelloRetryRequest happened, the test proves nothing", initialOnly)
	}
	if st := c.ConnectionState(); !st.DidResume || st.CurveID != tls.CurveP256 {
		t.Errorf("after the HelloRetryRequest: resumed %v on %v, want resumed on P-256", st.DidResume, st.CurveID)
	}
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteFinal([]byte("after HRR")); err != nil {
		t.Fatalf("writing after the resumed handshake: %v", err)
	}
	if got, err := io.ReadAll(s); err != nil || string(got) != "after HRR" {
		t.Errorf("the stream echoed %q, %v; want %q", got, err, "after HRR")
	}
}

// RFC 9001 §4.6.2: a server that sends a HelloRetryRequest refuses 0-RTT.
// A DialEarly connection loses more than its 0-RTT only when the server
// knows the ticket and checks the binders crypto/tls gets wrong
// (errEarlyHelloRetry). A server with ticket keys of its own — one
// restarted — checks none: the handshake completes in full, and the
// server's later close of that connection is its ConnectionError alone,
// nothing the refused 0-RTT caused. The ticket names no group, as one
// stored before the group was recorded, so DialEarly offers its default
// key shares with 0-RTT, and the server takes P-256 alone.
func TestADialEarlyThatSurvivesAHelloRetryRequestKeepsTheServersClose(t *testing.T) {
	first, err := NewListener(listenLoopback(t), ServerTLSForTest(t), DefaultConfig(), ListenerConfig{EarlyData: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	go echoEachStream(first)
	cache := &ticketLanded{ClientSessionCache: tls.NewLRUClientSessionCache(2), stored: make(chan struct{}, 1), forgetGroup: true}
	cfg := ClientTLSForTest()
	cfg.ClientSessionCache = cache
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d, err := Dial(ctx, listenLoopback(t), first.Addr(), cfg, DefaultConfig())
	if err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	select {
	case <-cache.stored:
	case <-ctx.Done():
		t.Fatal("setup: no session ticket reached the client")
	}
	_ = d.Close()

	otherCfg := ServerTLSForTest(t)
	otherCfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	other, err := NewListener(listenLoopback(t), otherCfg, DefaultConfig(), ListenerConfig{EarlyData: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	accepted := acceptEach(other)
	c, err := DialEarly(ctx, listenLoopback(t), other.Addr(), cfg, DefaultConfig())
	if err != nil {
		t.Fatalf("DialEarly: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	state, err := closedByTheServer(t, c, accepted)
	if !c.offeredEarly() || !state.HelloRetryRequest || state.DidResume {
		t.Fatalf("setup: 0-RTT offered %v, HelloRetryRequest %v, resumed %v; want a 0-RTT offer a server that does not know the ticket retried, the test proves nothing",
			c.offeredEarly(), state.HelloRetryRequest, state.DidResume)
	}
	if errors.Is(err, ErrEarlyDataRejected) || errors.Is(err, errEarlyHelloRetry) {
		t.Errorf("the server's close of a connection that completed its handshake reads %v: a refused 0-RTT it survived is not the cause", err)
	}
	if _, ok := errors.AsType[*ConnectionError](err); !ok {
		t.Errorf("the connection ended with %v; want the server's ConnectionError", err)
	}
}

// crypto/tls puts early_data in a ClientHello only when the ticket's ALPN
// is one the Config offers (and its suite one offered too): a DialEarly
// whose NextProtos leave the ticket's ALPN out resumes without 0-RTT, as
// Dial does. A HelloRetryRequest is then harmless — the binders of the
// second ClientHello are right, and the handshake completes, resumed — and
// the server's later close is its ConnectionError alone, under DialEarly as
// under Dial. The ticket is for ALPN h3 over X25519; the server then takes
// P-521 alone, and the client offers hq over P-384 and P-521, its key share
// P-384's: crypto/tls ranks P-384 before P-521 in Go 1.26 and 1.27 alike
// (Go 1.27 moves the two ahead of X25519 and P-256, in the same order).
func TestADialEarlyThatOfferedNoZeroRTTKeepsTheServersCloseAfterAHelloRetryRequest(t *testing.T) {
	for _, tt := range []struct {
		name string
		dial func(context.Context, net.PacketConn, net.Addr, *tls.Config, Config) (*Conn, error)
	}{{"Dial", Dial}, {"DialEarly", DialEarly}} {
		t.Run(tt.name, func(t *testing.T) {
			serverCfg := ServerTLSForTest(t)
			serverCfg.NextProtos = []string{"h3", "hq"}
			var moved atomic.Bool
			serverCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
				own := serverCfg.Clone()
				own.GetConfigForClient = nil
				own.CurvePreferences = []tls.CurveID{tls.X25519}
				if moved.Load() {
					own.CurvePreferences = []tls.CurveID{tls.CurveP521}
				}
				return own, nil
			}
			l, err := NewListener(listenLoopback(t), serverCfg, DefaultConfig(), ListenerConfig{EarlyData: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			accepted := acceptEach(l)
			cache := &ticketLanded{ClientSessionCache: tls.NewLRUClientSessionCache(2), stored: make(chan struct{}, 1)}
			cfg := ClientTLSForTest()
			cfg.ClientSessionCache = cache
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			first, err := Dial(ctx, listenLoopback(t), l.Addr(), cfg, DefaultConfig())
			if err != nil {
				t.Fatalf("first handshake: %v", err)
			}
			select {
			case <-cache.stored:
			case <-ctx.Done():
				t.Fatal("setup: no session ticket reached the client")
			}
			_ = first.Close()
			moved.Store(true)

			cfg.NextProtos = []string{"hq"}
			cfg.CurvePreferences = []tls.CurveID{tls.CurveP384, tls.CurveP521}
			c, err := tt.dial(ctx, listenLoopback(t), l.Addr(), cfg, DefaultConfig())
			if err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}
			t.Cleanup(func() { _ = c.Close() })
			state, err := closedByTheServer(t, c, accepted)
			if !state.HelloRetryRequest || !state.DidResume || state.CurveID != tls.CurveP521 {
				t.Fatalf("setup: HelloRetryRequest %v, resumed %v on %v; want a resumption a HelloRetryRequest moved to P-521, the test proves nothing",
					state.HelloRetryRequest, state.DidResume, state.CurveID)
			}
			if c.offeredEarly() {
				t.Error("the connection counts a 0-RTT offer crypto/tls did not make (the ticket's ALPN is not offered)")
			}
			if errors.Is(err, ErrEarlyDataRejected) || errors.Is(err, errEarlyHelloRetry) {
				t.Errorf("the server's close reads %v, with no 0-RTT offered", err)
			}
			if _, ok := errors.AsType[*ConnectionError](err); !ok {
				t.Errorf("the connection ended with %v; want the server's ConnectionError", err)
			}
		})
	}
}

// acceptEach hands over every connection l accepts, until l closes.
func acceptEach(l *Listener) chan *Conn {
	accepted := make(chan *Conn, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	return accepted
}

// closedByTheServer waits for c's handshake, has the server's end of it —
// the accepted connection whose peer is c's socket, whatever others the
// listener hands over first or never — close with NO_ERROR, and returns
// c's TLS state and the error the close left on c.
func closedByTheServer(t *testing.T, c *Conn, accepted chan *Conn) (tls.ConnectionState, error) {
	t.Helper()
	select {
	case <-c.HandshakeComplete():
	case <-c.Done():
		t.Fatalf("setup: the connection ended during the handshake: %v", c.Err())
	case <-time.After(20 * time.Second):
		t.Fatal("setup: the handshake did not complete")
	}
	state := c.ConnectionState()
	timeout := time.After(10 * time.Second)
	for found := false; !found; {
		select {
		case srv := <-accepted:
			if found = srv.RemoteAddr().String() == c.LocalAddr().String(); found {
				_ = srv.Close()
			}
		case <-timeout:
			t.Fatal("setup: the server accepted no connection from the client")
		}
	}
	select {
	case <-c.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the client did not see the server's close")
	}
	return state, c.Err()
}

// A HelloRetryRequest is the cause of the server's close only when it met a
// 0-RTT offer crypto/tls made, the handshake had not completed, and the
// close is decrypt_error, the alert a server sends for the second
// ClientHello's binders crypto/tls got wrong. A retry of a ClientHello
// without 0-RTT, whose binders are right, a close after a completed
// handshake, and any other close (another alert, a transport code, an
// application's close) keep the server's ConnectionError alone. Before,
// every close before the handshake completed was named the
// HelloRetryRequest once one had met a 0-RTT offer.
func TestAHelloRetryRequestIsNamedOnlyWhenItMetAZeroRTTOffer(t *testing.T) {
	const (
		decryptError          = transportCryptoErrorBase + 51
		noApplicationProtocol = transportCryptoErrorBase + 120
	)
	for _, tt := range []struct {
		name               string
		offered, completed bool
		frame              byte
		code               uint64
		named              bool
	}{
		{"a 0-RTT offer, before the handshake completed", true, false, frameConnectionClose, decryptError, true},
		{"no 0-RTT offered", false, false, frameConnectionClose, decryptError, false},
		{"a 0-RTT offer, after the handshake completed", true, true, frameConnectionClose, decryptError, false},
		{"a 0-RTT offer, closed with another alert", true, false, frameConnectionClose, noApplicationProtocol, false},
		{"a 0-RTT offer, closed with a transport code", true, false, frameConnectionClose, transportConnectionRefused, false},
		{"a 0-RTT offer, closed by the application", true, false, frameConnectionClose | 1, decryptError, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := assembleConn(newTap(&fuzzSink{addr: "retried:self"}), fakeFuzzAddr("retried:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, true, DefaultConfig())
			t.Cleanup(func() { _ = c.Close() })
			c.mu.Lock()
			c.earlyOffered, c.earlyHRR = tt.offered, true
			if tt.completed {
				close(c.hsComplete)
			}
			c.mu.Unlock()
			c.handlePeerClose(Frame{Type: tt.frame, value: tt.code})
			err := c.Err()
			if ce, ok := errors.AsType[*ConnectionError](err); !ok || ce.Code != tt.code {
				t.Fatalf("the connection ended with %v; want the server's ConnectionError %#x", err, tt.code)
			}
			named := errors.Is(err, ErrEarlyDataRejected) && errors.Is(err, errEarlyHelloRetry)
			if named != tt.named {
				t.Errorf("the connection ended with %v; the HelloRetryRequest said the cause: %v, want %v", err, named, tt.named)
			}
			if msg := err.Error(); tt.named && !strings.HasPrefix(msg, ErrEarlyDataRejected.Error()+": ") {
				t.Errorf("the connection ended with %q; want a text that opens with %q, 0-RTT having left", msg, ErrEarlyDataRejected.Error())
			}
		})
	}
}
