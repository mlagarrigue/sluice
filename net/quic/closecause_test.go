package quic_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic"
)

// A handshake the server's TLS refused — no ALPN in common — reaches the
// dialer as the peer's CONNECTION_CLOSE carrying the alert in RFC 9001
// §4.8's crypto range: 0x0100 + no_application_protocol (120), a
// ConnectionError a caller reads by its code instead of its text.
func TestDialReportsTheRefusedHandshakeByItsCode(t *testing.T) {
	serverPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverPC.Close()
	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()
	l, err := quic.NewListener(serverPC, serverTLS(t), quic.DefaultConfig(), quic.ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	cfg := clientTLS()
	cfg.NextProtos = []string{"not-what-the-server-speaks"}
	_, err = quic.Dial(context.Background(), clientPC, serverPC.LocalAddr(), cfg, quic.DefaultConfig())
	ce, ok := errors.AsType[*quic.ConnectionError](err)
	if !ok || ce.Application || ce.Code != 0x0178 {
		t.Fatalf("Dial with no ALPN in common = %v, want a ConnectionError with transport code 0x0178 (no_application_protocol)", err)
	}
}

// The peer's plain Close — CONNECTION_CLOSE with NO_ERROR, transport
// flavour — is reported too, as a ConnectionError with code 0 and
// Application unset: the transport does not decide that an end was clean,
// the caller does.
func TestErrReportsThePeersTransportClose(t *testing.T) {
	client, server, _, _ := handshakePair(t, serverTLS(t), clientTLS())
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the client never saw the peer's close")
	}
	ce, ok := errors.AsType[*quic.ConnectionError](client.Err())
	if !ok || ce.Application || ce.Code != 0 || ce.Reason != "" {
		t.Fatalf("client Err = %v, want a ConnectionError with transport code 0", client.Err())
	}
	if err := server.Err(); err != nil {
		t.Errorf("server Err = %v after its own Close, want nil", err)
	}
}

// Every close of this end's leaves Err nil, the four methods of the
// connection and the Listener's Close for the connections it serves: Err
// reports a cause, and a close the caller asked for has none.
func TestErrIsNilAfterEveryCloseOfThisEnd(t *testing.T) {
	closes := []struct {
		name  string
		close func(server *quic.Conn, l *quic.Listener) error
	}{
		{"Close", func(c *quic.Conn, _ *quic.Listener) error { return c.Close() }},
		{"CloseWithError", func(c *quic.Conn, _ *quic.Listener) error { return c.CloseWithError(0x0100) }},
		{"Shutdown", func(c *quic.Conn, _ *quic.Listener) error { return c.Shutdown(t.Context()) }},
		{"ShutdownWithError", func(c *quic.Conn, _ *quic.Listener) error { return c.ShutdownWithError(t.Context(), 0x0100) }},
		{"Listener.Close", func(_ *quic.Conn, l *quic.Listener) error { return l.Close() }},
	}
	for _, cl := range closes {
		t.Run(cl.name, func(t *testing.T) {
			_, server, l, _ := handshakePair(t, serverTLS(t), clientTLS())
			if err := cl.close(server, l); err != nil {
				t.Fatal(err)
			}
			select {
			case <-server.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("the connection never closed")
			}
			if err := server.Err(); err != nil {
				t.Errorf("Err = %v after %s, want nil", err, cl.name)
			}
		})
	}
}
