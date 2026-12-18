package quic

import (
	"errors"
	"testing"
)

// One forged Initial must not buy a large ring: the Initial space of an
// address that has proved nothing takes CRYPTO data no further ahead than the
// one congestion window a client may send before an acknowledgement (RFC 9002
// §7.2). Proven, the address has the whole window.
func TestCryptoWindowOfAnUnprovenAddress(t *testing.T) {
	for _, tc := range []struct {
		name     string
		unproven bool
		window   uint64
	}{
		{"unproven", true, unprovenCryptoBuffer},
		{"proven", false, maxCryptoBuffer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newIdleServerConn(t)
			c.mu.Lock()
			c.amplActive = tc.unproven
			c.mu.Unlock()
			if err := c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: tc.window - 1, Data: []byte{1}}); err != nil {
				t.Fatalf("the last byte of the window: %v, want it parked", err)
			}
			if ring := len(c.spaces[spaceInitial].crypto.ring); uint64(ring) != tc.window {
				t.Errorf("ring of %d bytes, want %d", ring, tc.window)
			}
			err := c.handleCrypto(spaceInitial, Frame{Type: frameCrypto, offset: tc.window, Data: []byte{1}})
			if te := (&transportError{}); !errors.As(err, &te) || te.code != transportCryptoBufferExceeded {
				t.Errorf("a byte past the window: %v, want CRYPTO_BUFFER_EXCEEDED", err)
			}
		})
	}
}
