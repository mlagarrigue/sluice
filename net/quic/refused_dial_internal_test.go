package quic

import (
	"crypto/tls"
	"net"
	"testing"
)

// countingCache is a session cache without a ticket, which counts the looks.
type countingCache struct{ gets int }

func (c *countingCache) Get(string) (*tls.ClientSessionState, bool) { c.gets++; return nil, false }
func (c *countingCache) Put(string, *tls.ClientSessionState)        {}

// A DialEarly refused for its arguments leaves the session cache alone, as a
// Dial refused for the same ones does: taking the ticket out and putting it
// back is what a connection that will be tried pays.
func TestARefusedDialEarlyLeavesTheSessionCacheAlone(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}
	pc := newBlackHole()
	defer pc.Close()
	for name, dial := range map[string]func(*tls.Config) error{
		"Dial": func(cfg *tls.Config) error {
			_, err := Dial(t.Context(), pc, addr, cfg, DefaultConfig())
			return err
		},
		"DialEarly": func(cfg *tls.Config) error {
			_, err := DialEarly(t.Context(), pc, addr, cfg, DefaultConfig())
			return err
		},
	} {
		cache := &countingCache{}
		cfg := ClientTLSForTest()
		cfg.ClientSessionCache = cache
		cfg.NextProtos = nil // refused: QUIC requires ALPN
		if err := dial(cfg); err == nil {
			t.Fatalf("setup: %s accepted a Config without ALPN", name)
		}
		if cache.gets != 0 {
			t.Errorf("a refused %s read the session cache %d times, want none", name, cache.gets)
		}
	}
}
