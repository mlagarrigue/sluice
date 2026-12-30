package quic_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic"
)

// chainOrderCerts mints a self-signed CA and a leaf it signs, and returns
// both DER encodings with the leaf's key.
//
// The CA carries digitalSignature next to certSign on purpose: a chain
// listed CA first puts the CA at entry 0, which checkOwnCertificates reads
// as the leaf, and without digitalSignature it would refuse the chain for
// that Key Usage rule (RFC 9846 §4.5.1.2) before the order ever played.
func chainOrderCerts(t *testing.T) (caDER, leafDER []byte, leafKey *ecdsa.PrivateKey) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "chain order CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err = x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "chain order leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return caDER, leafDER, leafKey
}

// dialChain runs one handshake over loopback with the server and client
// configs given. It returns what Dial returned and whether the listener
// delivered a connection, waiting a moment for one that never comes.
func dialChain(t *testing.T, serverCfg, clientCfg *tls.Config) (client *quic.Conn, accepted bool, dialErr error) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientPC.Close() })
	l, err := quic.NewListener(pc, serverCfg, quic.DefaultConfig(), quic.ListenerConfig{})
	if err != nil {
		t.Fatalf("NewListener refused the chain: %v; whether the first entry is the certificate of PrivateKey is not checked there", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	got := make(chan *quic.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(got)
			return
		}
		got <- c
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, dialErr = quic.Dial(ctx, clientPC, l.Addr(), clientCfg, quic.DefaultConfig())
	if client != nil {
		t.Cleanup(func() { _ = client.Close() })
	}
	select {
	case c := <-got:
		if c != nil {
			t.Cleanup(func() { _ = c.Close() })
			return client, true, dialErr
		}
	case <-time.After(time.Second):
	}
	return client, false, dialErr
}

// RFC 9846 §4.5.1: the sender's certificate must come in the first entry,
// and the peer checks the handshake signature (CertificateVerify, made with
// PrivateKey) against that entry's key. A tls.Certificate built by hand with
// the CA before the leaf is not checked when it is configured, and fails
// every full handshake: a peer that lets the chain pass reads the CA's key
// against a signature made with the leaf's. The same two certificates, leaf first, succeed.
//
// A resumed handshake sends no chain (§2.2) and is not affected: a ticket
// taken from a server with the leaf first resumes at one with the CA first.
func TestAChainWhoseFirstEntryIsNotTheLeafFailsEveryFullHandshake(t *testing.T) {
	caDER, leafDER, leafKey := chainOrderCerts(t)
	chain := func(der ...[]byte) tls.Certificate {
		return tls.Certificate{Certificate: der, PrivateKey: leafKey}
	}
	serverCfg := func(c tls.Certificate) *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{c},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h3"},
		}
	}

	t.Run("server chain", func(t *testing.T) {
		// InsecureSkipVerify lifts the client's chain verification: only
		// the handshake signature decides.
		client := clientTLS()
		_, _, err := dialChain(t, serverCfg(chain(leafDER, caDER)), client)
		if err != nil {
			t.Fatalf("Dial with the leaf first = %v, want the handshake to succeed", err)
		}
		_, _, err = dialChain(t, serverCfg(chain(caDER, leafDER)), client)
		if err == nil {
			t.Fatal("Dial with the CA first succeeded, want the handshake to fail")
		}
		// The client refuses locally, from crypto/tls, so the error is neither a
		// ConnectionError nor an ErrQUIC. Observed: "quic: the handshake refused
		// data: tls: invalid signature by the server certificate: ECDSA
		// verification failure".
		if !strings.Contains(err.Error(), "invalid signature") {
			t.Fatalf("Dial with the CA first = %v, want the handshake signature refused", err)
		}
	})

	t.Run("client chain under mutual authentication", func(t *testing.T) {
		server := serverCfg(serverTLS(t).Certificates[0])
		server.ClientAuth = tls.RequireAnyClientCert
		client := func(c tls.Certificate) *tls.Config {
			cfg := clientTLS()
			cfg.Certificates = []tls.Certificate{c}
			return cfg
		}
		_, accepted, err := dialChain(t, server, client(chain(leafDER, caDER)))
		if err != nil || !accepted {
			t.Fatalf("leaf first: Dial = %v, accepted = %v, want a completed handshake", err, accepted)
		}
		c, accepted, err := dialChain(t, server, client(chain(caDER, leafDER)))
		if accepted {
			t.Fatal("the server accepted a client whose chain does not start with its certificate")
		}
		// The client finishes first in TLS 1.3, so Dial normally returns and
		// the refusal arrives as the server's close; Dial failing with it is
		// the same refusal seen earlier.
		if err == nil {
			select {
			case <-c.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("the server never closed the connection")
			}
			err = c.Err()
		}
		// Observed: "quic: the peer closed the connection: transport code 0x133".
		if ce, ok := errors.AsType[*quic.ConnectionError](err); !ok || ce.Application || ce.Code != 0x0133 {
			t.Errorf("client chain starting with the CA ended with %v, want the server's close with transport code 0x0133 (decrypt_error)", err)
		}
	})

	t.Run("a resumed handshake is not affected", func(t *testing.T) {
		// Two listeners that open each other's tickets, one per order.
		listen := func(der ...[]byte) net.Addr {
			cfg := serverCfg(chain(der...))
			cfg.SetSessionTicketKeys([][32]byte{{1}})
			pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			l, err := quic.NewListener(pc, cfg, quic.DefaultConfig(), quic.ListenerConfig{SessionTickets: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			echoListener(t, l)
			return l.Addr()
		}
		cache := newTicketCache()
		dialCached(t, listen(leafDER, caDER), cache)
		select {
		case <-cache.stored:
		case <-time.After(10 * time.Second):
			t.Fatal("no session ticket reached the client")
		}
		if !dialCached(t, listen(caDER, leafDER), cache).ConnectionState().DidResume {
			t.Error("the server with the CA first ran a full handshake, want the ticket resumed")
		}
	})
}
