package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// QUIC uses TLS 1.3 only (RFC 9001 §4.2): a Config whose MaxVersion lies
// below it ends every handshake, as a MinVersion below it is refused at
// construction. A MaxVersion of zero is the library's own default and passes.
func TestATLSConfigCappedBelowTLS13IsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		max  uint16
		ok   bool
	}{
		{"unset", 0, true},
		{"TLS 1.3", tls.VersionTLS13, true},
		{"TLS 1.2", tls.VersionTLS12, false},
		{"TLS 1.0", tls.VersionTLS10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ServerTLSForTest(t)
			cfg.MaxVersion = tc.max
			err := checkTLSConfig(cfg)
			if tc.ok {
				if err != nil {
					t.Fatalf("checkTLSConfig = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrQUIC) || !strings.Contains(err.Error(), "MaxVersion") {
				t.Fatalf("checkTLSConfig = %v, want an ErrQUIC naming MaxVersion", err)
			}

			pc, perr := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if perr != nil {
				t.Fatal(perr)
			}
			defer pc.Close()
			if l, lerr := NewListener(pc, cfg, DefaultConfig(), ListenerConfig{}); lerr == nil {
				_ = l.Close()
				t.Error("NewListener took a Config capped below TLS 1.3")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			client := ClientTLSForTest()
			client.MaxVersion = tc.max
			// A dead address: a Config refused at construction answers at once.
			conn, derr := Dial(ctx, pc, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9}, client, DefaultConfig())
			if derr == nil {
				_ = conn.Close()
				t.Fatal("Dial took a Config capped below TLS 1.3")
			}
			if ctx.Err() != nil || !strings.Contains(derr.Error(), "MaxVersion") {
				t.Errorf("Dial = %v (context: %v), want an immediate refusal naming MaxVersion", derr, ctx.Err())
			}
		})
	}
}

// A Config GetConfigForClient returns is held to TLS 1.3 on a copy, its cap
// as its floor: left at TLS 1.2 with the floor raised, it admits no version
// at all, and a client offering TLS 1.3 would be turned away.
func TestAConfigForClientCappedBelowTLS13IsRaisedOnACopy(t *testing.T) {
	base := ServerTLSForTest(t)
	capped := base.Clone()
	capped.MaxVersion = tls.VersionTLS12
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return capped, nil }

	got, err := serverTLSConfig(base).GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if got.MinVersion != tls.VersionTLS13 || got.MaxVersion != tls.VersionTLS13 {
		t.Errorf("the returned Config has versions [%#x, %#x], want TLS 1.3 alone", got.MinVersion, got.MaxVersion)
	}
	if capped.MaxVersion != tls.VersionTLS12 {
		t.Error("the Config GetConfigForClient returned was changed; it is the caller's")
	}
}
