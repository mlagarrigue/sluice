package quic

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
)

// countingHole is a blackHole that counts what is written through it.
type countingHole struct {
	*blackHole
	writes atomic.Int32
}

func (c *countingHole) WriteTo(p []byte, to net.Addr) (int, error) {
	c.writes.Add(1)
	return c.blackHole.WriteTo(p, to)
}

// A direct attempt bootstrapConn refuses at the address's bound — a
// handshake proved the address's last place after admission read the bound
// — is told CONNECTION_REFUSED, as an Initial refused at admission is (RFC
// 9000 §5.2.2). The connection built for it pays the amplification limit
// with nothing received yet, so the close abort queued was held, and the
// client heard nothing until its handshake timeout. The witness is the
// admission's own refusal of the same address.
func TestABootstrapRefusalAtTheBoundIsTold(t *testing.T) {
	spc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(spc, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{MaxConnsPerIP: 1})
	if err != nil {
		_ = spc.Close()
		t.Fatal(err)
	}
	defer l.Close()
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}
	l.mu.Lock()
	l.connsByIP[l.connKey(from)] = 1 // one proven connection at the address
	l.mu.Unlock()

	adm := &countingHole{blackHole: newBlackHole()}
	defer adm.Close()
	l.dispatch(sealedClientInitial(t, []byte("dcid-bound-0001"), []byte("scid-1")), from, adm, 0)
	if n := adm.writes.Load(); n != 1 {
		t.Fatalf("witness: admission wrote %d datagrams for an address at its bound, want its CONNECTION_REFUSED", n)
	}

	dg := sealedClientInitial(t, []byte("dcid-bound-0002"), []byte("scid-2"))
	h, _, err := parseLongHeader(dg)
	if err != nil {
		t.Fatal(err)
	}
	keys, ok := initialPacketDecrypts(h)
	if !ok {
		t.Fatal("setup: the Initial does not decrypt")
	}
	boot := &countingHole{blackHole: newBlackHole()}
	defer boot.Close()
	l.bootstrapConn(dg, from, h, nil, &keys, boot, 0)
	if n := boot.writes.Load(); n != 1 {
		t.Errorf("bootstrapConn refused a direct attempt at the bound with %d datagrams, want one CONNECTION_REFUSED", n)
	}
}

// A connection that cannot be built leaves nothing in the listener. With a
// preferred address it is routed before its handshake starts; kept, each
// failure would count against MaxConns for the listener's life. The failure
// is crypto/tls refusing to start under a MinVersion below TLS 1.3, which Go
// 1.26 does; a later crypto/tls holds QUIC to TLS 1.3 by itself and starts,
// and the refused case is then left to the CI job on Go 1.26.
func TestAConnectionThatCannotBeBuiltIsForgotten(t *testing.T) {
	for _, breaks := range []bool{false, true} {
		cfg := ServerTLSForTest(t)
		l, err := NewListener(loopbackSocket(t), cfg, DefaultConfig(), ListenerConfig{Advanced: AdvancedListenerConfig{PreferredSocket: loopbackSocket(t)}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		if breaks {
			cfg.MinVersion = tls.VersionTLS12
			if !quicStartRefused(cfg) {
				t.Log("this crypto/tls starts a QUIC server under MinVersion TLS 1.2; the refused case is not played")
				continue
			}
		}
		dg := sealedClientInitial(t, []byte("dcid-unbuilt"), []byte("scid-1"))
		l.dispatch(dg, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}, l.pc, 0)
		l.mu.Lock()
		conns, routes := len(l.keysOf), len(l.byDCID)
		l.mu.Unlock()
		if built := conns == 1; built == breaks {
			t.Errorf("handshake refused by crypto/tls %v: %d connections under %d identifiers in the listener", breaks, conns, routes)
		}
	}
}

// quicStartRefused reports whether crypto/tls refuses to start a QUIC
// server handshake under cfg.
func quicStartRefused(cfg *tls.Config) bool {
	q := tls.QUICServer(&tls.QUICConfig{TLSConfig: cfg})
	defer func() { _ = q.Close() }()
	return q.Start(context.Background()) != nil
}
