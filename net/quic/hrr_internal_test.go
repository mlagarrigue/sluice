package quic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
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
