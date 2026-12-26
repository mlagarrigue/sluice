package quic

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// sealedAt seals one packet of the application space for c: a 1-RTT short
// header, or a 0-RTT long header, with packet number pn and the frames given.
func sealedAt(t *testing.T, c *Conn, sealer *packetSealer, early bool, pn uint64, frames []byte) []byte {
	t.Helper()
	const pnLen = 4
	var header []byte
	if early {
		header = []byte{0xc0 | packetZeroRTT<<4 | (pnLen - 1), 0, 0, 0, 1, byte(len(c.scid))}
		header = append(header, c.scid...)
		header = append(header, byte(len(c.dcid)))
		header = append(header, c.dcid...)
		header = varint.Append(header, uint64(pnLen+len(frames)+16))
	} else {
		header = append([]byte{0x40 | (pnLen - 1)}, c.scid...)
	}
	pnOffset := len(header)
	header = append(header, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn))
	pkt, err := sealer.Seal(nil, header, frames, pn, pnOffset, pnLen)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// Packets held for keys are replayed one by one when the keys land. The
// replay of the one that closed the connection ends there: the held packet
// behind it is dropped, not acted on, as the packet behind a closing one in a
// datagram is.
func TestPacketsHeldForKeysAreNotReplayedAfterOneThatClosed(t *testing.T) {
	closing := []byte{frameConnectionClose, 0, 0, 0}
	ping := []byte{framePing}
	secret := make([]byte, 32)

	t.Run("keys installed", func(t *testing.T) {
		c := boundsConn(t, true)
		sealer, err := newPacketSealer(secret)
		if err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		for pn, frames := range [][]byte{closing, ping} {
			c.deferred[spaceApplication] = append(c.deferred[spaceApplication],
				deferredPacket{raw: sealedAt(t, c, sealer, false, uint64(pn), frames), at: time.Now()})
		}
		c.mu.Unlock()
		if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, false); err != nil {
			t.Fatal(err)
		}
		wantClosedWithLargest(t, c)
	})

	t.Run("0-RTT released", func(t *testing.T) {
		c := boundsConn(t, false)
		sealer, err := newPacketSealer(secret)
		if err != nil {
			t.Fatal(err)
		}
		opener, err := newPacketOpener(secret)
		if err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.earlyOpener = opener
		c.earlyAccepted = make(chan struct{})
		for pn, frames := range [][]byte{closing, ping} {
			c.deferredEarly = append(c.deferredEarly,
				deferredPacket{raw: sealedAt(t, c, sealer, true, uint64(pn), frames), at: time.Now()})
		}
		c.mu.Unlock()
		if err := c.releaseEarly(); err != nil {
			t.Fatal(err)
		}
		wantClosedWithLargest(t, c)
	})
}

// wantClosedWithLargest checks that the first held packet, number 0, closed c
// and that the second, number 1, was not read.
func wantClosedWithLargest(t *testing.T, c *Conn) {
	t.Helper()
	select {
	case <-c.closed:
	default:
		t.Fatal("the held CONNECTION_CLOSE did not close the connection; the test is checking the wrong thing")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := c.spaces[spaceApplication].largest; got != 0 {
		t.Errorf("largest packet number read = %d, want 0: the packet held behind the closing one was read", got)
	}
}
