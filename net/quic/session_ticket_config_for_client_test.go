package quic_test

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic"
)

// A Config GetConfigForClient returns with SessionTicketsDisabled is
// respected for the connections it serves: crypto/tls reads the flag from the
// Config the connection runs on, QUICConn.SendSessionTicket does nothing under
// it, and no ticket reaches the client, to resume with or to send 0-RTT in.
// The control, a returned Config that allows tickets, shows one arriving.
func TestAConfigForClientDisablingTicketsSendsNone(t *testing.T) {
	for _, tc := range []struct {
		name     string
		disabled bool
	}{
		{"the returned Config allows tickets", false},
		{"the returned Config disables tickets", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			base := serverTLS(t)
			inner := base.Clone()
			inner.SessionTicketsDisabled = tc.disabled
			base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return inner, nil }
			l, err := quic.NewListener(pc, base, quic.DefaultConfig(), quic.ListenerConfig{SessionTickets: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			echoListener(t, l)

			cache := newTicketCache()
			dialCached(t, pc.LocalAddr(), cache)
			select {
			case <-cache.stored:
				if tc.disabled {
					t.Error("a session ticket reached the client of a Config that disables them")
				}
			case <-time.After(time.Second):
				if !tc.disabled {
					t.Error("no session ticket reached the client")
				}
			}
		})
	}
}
