package quic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// ticketKeyCache is a client session cache that counts what crypto/tls and
// this package ask of it, and says when a ticket lands.
type ticketKeyCache struct {
	gets, puts atomic.Int32
	landed     chan struct{}
}

func newTicketKeyCache() *ticketKeyCache { return &ticketKeyCache{landed: make(chan struct{}, 1)} }

func (c *ticketKeyCache) Get(string) (*tls.ClientSessionState, bool) {
	c.gets.Add(1)
	return nil, false
}

func (c *ticketKeyCache) Put(string, *tls.ClientSessionState) {
	c.puts.Add(1)
	select {
	case c.landed <- struct{}{}:
	default:
	}
}

// crypto/tls files a ticket under tlsCfg.ServerName and reads it back under
// the same key; with no ServerName the key would be "", which it never reads
// or writes in QUIC. earlyTLSConfig read and wrote that key all the same, on
// a cache the caller shares with other Dials: with no ServerName it must
// leave the cache alone.
func TestEarlyTLSConfigLeavesTheCacheAloneWithoutAServerName(t *testing.T) {
	cache := newTicketKeyCache()
	cfg := ClientTLSForTest()
	cfg.ServerName = ""
	cfg.ClientSessionCache = cache
	got, early := earlyTLSConfig(cfg)
	if got != cfg || !early {
		t.Errorf("earlyTLSConfig = (%p, %v), want the caller's config with 0-RTT", got, early)
	}
	if g, p := cache.gets.Load(), cache.puts.Load(); g != 0 || p != 0 {
		t.Errorf("the cache saw %d Get and %d Put with no ServerName, want none", g, p)
	}
}

// What the Dial godoc says of crypto/tls: a QUIC handshake has no net.Conn
// whose address could key a ticket, so with no ServerName none is stored,
// and with one it is. The ServerName run is the control against a cache that
// never sees a ticket at all.
func TestCryptoTLSStoresNoTicketWithoutAServerName(t *testing.T) {
	for _, tt := range []struct {
		name       string
		serverName string
		wantPut    bool
	}{
		{"without a ServerName", "", false},
		{"with a ServerName", "127.0.0.1", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			serverPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			// The listener issues tickets when it admits 0-RTT.
			l, err := NewListener(serverPC, ServerTLSForTest(t), DefaultConfig(), ListenerConfig{EarlyData: true})
			if err != nil {
				_ = serverPC.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			go echoEachStream(l)
			clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = clientPC.Close() })

			cache := newTicketKeyCache()
			cfg := ClientTLSForTest()
			cfg.ServerName = tt.serverName
			cfg.ClientSessionCache = cache
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := Dial(ctx, clientPC, l.Addr(), cfg, DefaultConfig())
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = c.Close() }()
			// The server sends its ticket right after the handshake and
			// before it answers a stream: when the echo is back, the ticket
			// has been read or never will.
			s, err := c.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.WriteFinal([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(s); err != nil {
				t.Fatal(err)
			}
			if tt.wantPut {
				select {
				case <-cache.landed:
				case <-ctx.Done():
					t.Fatal("no ticket reached the cache under a ServerName")
				}
			}
			if got := cache.puts.Load() > 0; got != tt.wantPut {
				t.Errorf("ticket stored = %v, want %v", got, tt.wantPut)
			}
			if !tt.wantPut && cache.gets.Load() != 0 {
				t.Errorf("%d Get on the cache with no ServerName, want none", cache.gets.Load())
			}
		})
	}
}
