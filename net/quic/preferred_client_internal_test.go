package quic

import (
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// What a client that moved to its server's preferred address does with the
// address of the handshake (RFC 9000 §9.6.1, §9.6.2).

// arrivedClient is a client that has moved to its server's preferred address,
// with the server's sealer, the address of the handshake and the preferred
// one. Its server issued two identifiers more.
func arrivedClient(t *testing.T) (c *Conn, pc *recordingPC, server *packetSealer, original, preferred net.Addr) {
	t.Helper()
	pc = &recordingPC{addr: fakeFuzzAddr("arrived:self")}
	original, preferred = fakeFuzzAddr("arrived:original"), fakeFuzzAddr("arrived:preferred")
	c = newConn(pc, original, []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	sec, err := initialSecrets([]byte("arrived-keys"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, sec.Client, true); err != nil {
		t.Fatal(err)
	}
	if err := c.install(tls.QUICEncryptionLevelApplication, tls.TLS_AES_128_GCM_SHA256, sec.Server, false); err != nil {
		t.Fatal(err)
	}
	server, err = newSealerSuite(sec.Server, aes128Suite)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.handshakeConfirmed = true
	for i := uint64(1); i <= 3; i++ {
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: i, cid: fmt.Appendf(nil, "peercid%d", i)})
	}
	c.preferred = preferred
	c.probePreferredAddressLocked(time.Now())
	data := c.pathProbe.data
	c.mu.Unlock()
	if err := c.receive(shortPacket(t, server, 0, []byte("selfcid0"), 0, pathResponse(data)), preferred); err != nil {
		t.Fatal(err)
	}
	if !sameAddr(c.RemoteAddr(), preferred) {
		t.Fatal("setup: the client did not move to the preferred address")
	}
	return c, pc, server, original, preferred
}

// §9.6.2: "The server MUST send non-probing packets from its original
// address until it receives a non-probing packet from the client at its
// preferred address and until the server has validated the new path." A
// client that has moved reads them, and sends nothing back there (§9.6.1):
// neither the acknowledgement nor the answer to a challenge. Nothing that
// comes from there moves it.
func TestAClientThatMovedStillReadsTheHandshakesAddress(t *testing.T) {
	for name, payload := range map[string][]byte{
		"data":        {framePing, 0, 0, 0},
		"a challenge": append(varint.Append([]byte{framePing}, framePathChallenge), 1, 2, 3, 4, 5, 6, 7, 8),
		"a response":  append([]byte{framePing}, pathResponse([8]byte{8, 7, 6, 5, 4, 3, 2, 1})...),
	} {
		t.Run(name, func(t *testing.T) {
			c, pc, server, original, preferred := arrivedClient(t)
			n := len(pc.recorded())
			c.mu.Lock()
			dcid, probe, migrations, local, pool := string(c.dcid), c.pathProbe.pending, c.migrations, c.pathLocalSeq, len(c.peerCIDs)
			c.mu.Unlock()
			for pn := uint64(1); pn <= 2; pn++ { // two: the second is acknowledged at once
				if err := c.receive(shortPacket(t, server, 0, []byte("selfcid0"), pn, payload), original); err != nil {
					t.Fatal(err)
				}
			}
			c.mu.Lock()
			largest, discarded := c.spaces[spaceApplication].largest, c.discarded
			if !sameAddr(c.peer, preferred) || string(c.dcid) != dcid || c.pathProbe.pending != probe || c.migrations != migrations ||
				c.pathLocalSeq != local || len(c.peerCIDs) != pool || len(c.answered) != 0 || c.pathUnprovenLocked() {
				t.Errorf("toward %v under %q, %d migrations: a packet from the address left moved the client", c.peer, c.dcid, c.migrations)
			}
			c.mu.Unlock()
			if largest != 2 || discarded != 0 {
				t.Errorf("largest packet read %d, %d discarded; want both packets read", largest, discarded)
			}
			sent := pc.recorded()[n:]
			if len(sent) == 0 {
				t.Error("the packets were never acknowledged")
			}
			for _, w := range sent {
				if !sameAddr(w.to, preferred) {
					t.Errorf("%d bytes went to %v, want everything at %v", len(w.data), w.to, preferred)
				}
			}
		})
	}
}

// A datagram that does not authenticate changes nothing from the address of
// the handshake either: counted and dropped, as from the path in use. Any
// other address stays unread.
func TestAClientThatMovedDropsWhatDoesNotAuthenticate(t *testing.T) {
	c, pc, server, original, preferred := arrivedClient(t)
	n := len(pc.recorded())
	c.mu.Lock()
	dcid, idle := string(c.dcid), c.idleDeadline
	c.mu.Unlock()
	forged := shortPacket(t, server, 0, []byte("selfcid0"), 1, []byte{framePing, 0, 0, 0})
	forged[len(forged)-1] ^= 1
	if err := c.receive(forged, original); err != nil {
		t.Fatal(err)
	}
	genuine := shortPacket(t, server, 0, []byte("selfcid0"), 1, []byte{framePing, 0, 0, 0})
	if err := c.receive(genuine, fakeFuzzAddr("arrived:elsewhere")); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.discarded != 2 || c.failedOpens != 1 {
		t.Errorf("%d datagrams discarded, %d of them opened in vain; want 2 and 1, the one from the address of the handshake", c.discarded, c.failedOpens)
	}
	if !sameAddr(c.peer, preferred) || string(c.dcid) != dcid || !c.idleDeadline.Equal(idle) || c.spaces[spaceApplication].largest != 0 {
		t.Errorf("a datagram nobody authenticated changed the client: toward %v under %q", c.peer, c.dcid)
	}
	if got := len(pc.recorded()) - n; got != 0 {
		t.Errorf("%d datagrams answer it", got)
	}
}
