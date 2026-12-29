package quic

import (
	"crypto/tls"
	"fmt"
	"testing"
)

// RFC 9000 §14: no datagram leaves larger than the path carries, and the
// handshake packets are no exception. A CRYPTO chunk is cut for the packet it
// rides in, whose long header grows with both connection identifiers, the
// Retry token of an Initial, and whose frame header grows with the offset:
// whatever those are, the datagram stays within maxDatagram.
func TestNoCryptoDatagramExceedsMaxDatagram(t *testing.T) {
	// One offset per width of a variable-length integer: 1, 2 and 4 bytes.
	offsets := []uint64{0, 64, 1 << 14}
	for _, tc := range []struct {
		name  string
		level tls.QUICEncryptionLevel
		space int
		token int
	}{
		{"initial", tls.QUICEncryptionLevelInitial, spaceInitial, 0},
		{"initial/token=20", tls.QUICEncryptionLevelInitial, spaceInitial, 20},
		{"initial/token=100", tls.QUICEncryptionLevelInitial, spaceInitial, 100},
		{"handshake", tls.QUICEncryptionLevelHandshake, spaceHandshake, 0},
	} {
		for _, dcid := range []int{0, 8, 20} {
			for _, scid := range []int{8, 20} {
				for _, off := range offsets {
					t.Run(fmt.Sprintf("%s/dcid=%d/scid=%d/off=%d", tc.name, dcid, scid, off), func(t *testing.T) {
						pcA, pcB := newLoopbackPair(t)
						tap := newTap(pcA)
						c := assembleConn(tap, pcB.LocalAddr(), []byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
						t.Cleanup(func() { _ = c.Close() })
						if err := c.installInitial([]byte("dcid0000")); err != nil {
							t.Fatal(err)
						}
						c.mu.Lock()
						c.amplActive = false
						c.spaces[spaceHandshake].sealer = c.spaces[spaceInitial].sealer
						c.dcid, c.scid = make([]byte, dcid), make([]byte, scid)
						c.retryToken = make([]byte, tc.token)
						c.spaces[tc.space].cryptoOff = off
						limit := c.maxDatagram
						c.mu.Unlock()
						if err := c.sendCrypto(tc.level, make([]byte, 3*limit)); err != nil {
							t.Fatal(err)
						}
						w := tap.recorded()
						if len(w) == 0 {
							t.Fatal("nothing left")
						}
						for _, x := range w {
							if len(x.data) > limit {
								t.Errorf("datagram of %d bytes, maxDatagram %d", len(x.data), limit)
							}
						}
					})
				}
			}
		}
	}
}
