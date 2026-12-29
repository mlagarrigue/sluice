package quic

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// A packet held for keys is read again, when they land, as the datagram it
// came in: from the address and by the socket it arrived on, not from those
// of the datagram that brought the keys, nor from the peer's address of the
// moment. The PATH_RESPONSE a held PATH_CHALLENGE earns leaves where the
// challenge came from (RFC 9000 §8.2.2, §9.6).
func TestAHeldPacketIsReplayedFromWhereItArrived(t *testing.T) {
	for _, tc := range []struct {
		name string
		// setup puts the connection in the state the keys' datagram leaves it:
		// the last one read came from elsewhere, by another socket, or the
		// peer's address has moved since.
		setup func(c *Conn, other *recordingPC, moved net.Addr)
	}{
		{"control: the last datagram came the same way", func(*Conn, *recordingPC, net.Addr) {}},
		{"the last datagram arrived on another socket", func(c *Conn, other *recordingPC, _ net.Addr) { c.rxVia = other }},
		{"the last datagram came from another address", func(c *Conn, _ *recordingPC, moved net.Addr) { c.rxFrom = moved }},
		{"the peer's address moved since", func(c *Conn, _ *recordingPC, moved net.Addr) { c.peer = moved }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := &recordingPC{addr: fakeFuzzAddr("rp35:main")}
			other := &recordingPC{addr: fakeFuzzAddr("rp35:other")}
			peer := fakeFuzzAddr("rp35:peer")
			moved := fakeFuzzAddr("rp35:moved")
			c := newConn(main, peer, []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
			t.Cleanup(func() { _ = c.Close() })
			secret := make([]byte, 32)
			sealer, err := newPacketSealer(secret)
			if err != nil {
				t.Fatal(err)
			}
			challenge := append(varint.Append(nil, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8)
			c.mu.Lock()
			c.handshakeConfirmed = true
			c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: []byte("peercid1")})
			c.deferred[spaceApplication] = append(c.deferred[spaceApplication],
				deferredPacket{raw: sealedAt(t, c, sealer, false, 0, challenge), at: time.Now(), from: peer})
			tc.setup(c, other, moved)
			c.mu.Unlock()
			if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, true); err != nil {
				t.Fatal(err)
			}
			if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, false); err != nil {
				t.Fatal(err)
			}
			onMain, onOther := main.recorded(), other.recorded()
			if len(onMain) == 0 {
				t.Fatalf("the held PATH_CHALLENGE was not answered on the socket it arrived on (%d writes on the other)", len(onOther))
			}
			if len(onOther) != 0 {
				t.Errorf("%d datagrams left on the socket of the datagram that brought the keys", len(onOther))
			}
			if got := onMain[0].to.String(); got != "rp35:peer" {
				t.Errorf("the response went to %s, want rp35:peer, where the challenge came from", got)
			}
		})
	}
}

// Once the replay ends, the connection reads the origin of the datagram that
// brought the keys again, not that of the last packet it replayed: the rest
// of that datagram is still to be read from where it came.
func TestTheReplayGivesBackTheOriginOfTheKeysDatagram(t *testing.T) {
	main := &recordingPC{addr: fakeFuzzAddr("held:main")}
	other := &recordingPC{addr: fakeFuzzAddr("held:other")}
	peer := fakeFuzzAddr("held:peer")
	last := fakeFuzzAddr("held:last")
	c := newConn(main, peer, []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	secret := make([]byte, 32)
	sealer, err := newPacketSealer(secret)
	if err != nil {
		t.Fatal(err)
	}
	ping := varint.Append(nil, framePing)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.deferred[spaceApplication] = append(c.deferred[spaceApplication],
		deferredPacket{raw: sealedAt(t, c, sealer, false, 0, ping), at: time.Now(), from: peer})
	// The datagram that brings the keys: from another address, by the other socket.
	c.rxFrom, c.rxVia = last, other
	c.mu.Unlock()
	if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, true); err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, false); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.deferred[spaceApplication]); n != 0 {
		t.Fatalf("%d packets still held, the replay did not run", n)
	}
	if c.rxFrom != last || c.rxVia != other {
		t.Errorf("after the replay rxFrom = %v and rxVia = %v, want %v and the other socket, those of the datagram that brought the keys", c.rxFrom, c.rxVia, last)
	}
}

// A held packet is counted under the ECN codepoint it arrived with, not the
// one of the datagram that brought the keys: a CE mark on a held packet must
// reach the space's count, or the ACK the peer reads under-reports
// congestion (RFC 9000 §13.4.1).
func TestAHeldPacketIsCountedUnderItsOwnECNMark(t *testing.T) {
	main := &recordingPC{addr: fakeFuzzAddr("held:main")}
	peer := fakeFuzzAddr("held:peer")
	c := newConn(main, peer, []byte("peercid0"), []byte("selfcid0"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	secret := make([]byte, 32)
	sealer, err := newPacketSealer(secret)
	if err != nil {
		t.Fatal(err)
	}
	ping := varint.Append(nil, framePing)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.deferred[spaceApplication] = append(c.deferred[spaceApplication],
		deferredPacket{raw: sealedAt(t, c, sealer, false, 0, ping), at: time.Now(), from: peer, ecn: ecnCE})
	// The datagram that brings the keys carries no mark.
	c.rxECN = ecnNotECT
	c.mu.Unlock()
	if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, true); err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, secret, false); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.deferred[spaceApplication]); n != 0 {
		t.Fatalf("%d packets still held, the replay did not run", n)
	}
	if got := c.spaces[spaceApplication].ack.ecn[ecnCE]; got != 1 {
		t.Errorf("CE count of the application space = %d, want 1 for the held CE packet", got)
	}
}
