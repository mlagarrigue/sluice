package quic

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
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
	sec, err := initialSecrets([]byte("appkeys0"))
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
// client that has moved reads them, and acknowledges them from the path it is
// on (§9.6.1). Nothing that comes from there moves it.
func TestAClientThatMovedStillReadsTheHandshakesAddress(t *testing.T) {
	for name, payload := range map[string][]byte{
		"data":       {framePing, 0, 0, 0},
		"a response": append([]byte{framePing}, pathResponse([8]byte{8, 7, 6, 5, 4, 3, 2, 1})...),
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

// challengeFrom is a PATH_CHALLENGE the client reads from addr beside data,
// naming the identifier of its own that the path in use does.
func challengeFrom(t *testing.T, c *Conn, server *packetSealer, addr net.Addr, pn uint64) {
	t.Helper()
	payload := append(varint.Append([]byte{framePing}, framePathChallenge), byte(pn), 2, 3, 4, 5, 6, 7, 8)
	if err := c.receive(shortPacket(t, server, 0, []byte("selfcid0"), pn, payload), addr); err != nil {
		t.Fatal(err)
	}
}

// RFC 9000 §8.2.2: "an endpoint MUST respond", and the answer "MUST be sent
// on the network path where the PATH_CHALLENGE frame was received". A client
// that moved answers the address of the handshake there and sends it nothing
// else, under an identifier no other address was sent (§9.5): a challenge
// that names the identifier in use is no rebinding of the server's. A repeat
// takes no second one, and nothing moves.
func TestAClientThatMovedAnswersAChallengeFromTheHandshakesAddress(t *testing.T) {
	c, pc, server, original, preferred := arrivedClient(t)
	n := len(pc.recorded())
	challengeFrom(t, c, server, original, 1)
	challengeFrom(t, c, server, original, 2)
	answers := writesTo(pc.recorded()[n:], original)
	if len(answers) != 2 {
		t.Fatalf("%d datagrams went to the address of the handshake, want an answer to each of the 2 challenges", len(answers))
	}
	for i, w := range answers {
		if got := string(w.data[1:9]); got != "peercid2" || len(w.data) != 1200 {
			t.Errorf("answer %d: %d bytes under %q, want 1200 under peercid2", i+1, len(w.data), got)
		}
		if f := openShort(t, w.data, 8); len(f) != 1 || f[0].Type != framePathResponse {
			t.Errorf("answer %d carries %d frames, want the PATH_RESPONSE alone", i+1, len(f))
		}
	}
	for _, w := range writesTo(pc.recorded()[n:], preferred) {
		if got := string(w.data[1:9]); got != "peercid1" {
			t.Errorf("a datagram went to the preferred address under %q, want peercid1", got)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, preferred) || string(c.dcid) != "peercid1" || c.migrations != 1 || c.pathUnprovenLocked() {
		t.Errorf("toward %v under %q, %d migrations: the challenge moved the client", c.peer, c.dcid, c.migrations)
	}
}

// With no identifier left that went nowhere else, the challenge goes
// unanswered (RFC 9000 §9.5).
func TestAClientThatMovedAnswersNothingUnderTheIdentifierInUse(t *testing.T) {
	c, pc, server, original, _ := arrivedClient(t)
	c.mu.Lock()
	c.peerCIDs = slices.DeleteFunc(c.peerCIDs, func(e peerCID) bool { return e.seq != c.currentPeerSeq })
	c.mu.Unlock()
	n := len(pc.recorded())
	challengeFrom(t, c, server, original, 1)
	for _, w := range writesTo(pc.recorded()[n:], original) {
		t.Errorf("%d bytes went to the address of the handshake under %q, want silence", len(w.data), w.data[1:9])
	}
}

// A client that rebinds while the preferred address is unproven probes it
// beside the original (§9.6.3): it answers a challenge from there under the
// identifier that probe went under, and spends no other on the address.
func TestAChallengeFromThePreferredCandidateIsAnsweredUnderItsIdentifier(t *testing.T) {
	first, second := &recordingPC{addr: fakeFuzzAddr("cand:first")}, &recordingPC{addr: fakeFuzzAddr("cand:second")}
	c := newConn(first, fakeFuzzAddr("cand:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	preferred := fakeFuzzAddr("cand:preferred")
	c.mu.Lock()
	c.handshakeConfirmed = true
	for i := uint64(1); i <= 3; i++ {
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: i, cid: fmt.Appendf(nil, "peercid%d", i)})
	}
	c.preferred = preferred
	c.probePreferredAddressLocked(time.Now())
	c.mu.Unlock()
	if err := c.Rebind(second); err != nil {
		t.Fatal(err)
	}
	probeFrom(t, c, preferred, 0)
	sent := writesTo(second.recorded(), preferred)
	if len(sent) != 2 {
		t.Fatalf("%d datagrams went to the preferred address, want the probe and the answer", len(sent))
	}
	if probe, answer := sent[0].data[1:9], sent[1].data[1:9]; string(probe) != string(answer) || string(probe) != "peercid3" {
		t.Errorf("the probe left under %q and the answer under %q, want both under peercid3", probe, answer)
	}
}

// The identifier an answer took comes back: to the Rebind that finds no other,
// whose caller tries again once the server has replaced it, and with any
// Rebind, since no identifier serves two local addresses (RFC 9000 §9.5), a
// new address behind the same socket included.
func TestARebindTakesBackTheIdentifierOfAnAnswer(t *testing.T) {
	t.Run("refused without it", func(t *testing.T) {
		c, _, server, original, _ := arrivedClient(t)
		c.mu.Lock()
		c.peerCIDs = slices.DeleteFunc(c.peerCIDs, func(e peerCID) bool { return e.seq > 2 })
		c.mu.Unlock()
		challengeFrom(t, c, server, original, 1)
		fresh := &recordingPC{addr: fakeFuzzAddr("arrived:new")}
		if err := c.Rebind(fresh); !errors.Is(err, ErrNoFreshConnectionID) {
			t.Fatalf("Rebind with the last identifier held by an answer: %v, want ErrNoFreshConnectionID", err)
		}
		if got := retiredSeqs(t, c); !slices.Contains(got, 2) {
			t.Fatalf("identifiers %v retired, want 2 among them, for the server to replace", got)
		}
		if waiting := controlFrames(t, c); len(waiting) != 0 {
			t.Errorf("%d control frames wait for a packet this idle client has no reason to send", len(waiting))
		}
		issueCIDs(t, c, 0, time.Now(), 4)
		if err := c.Rebind(fresh); err != nil {
			t.Errorf("Rebind with the replacement issued: %v", err)
		}
	})
	t.Run("on the same socket", func(t *testing.T) {
		c, pc, server, original, _ := arrivedClient(t)
		issueCIDs(t, c, 0, time.Now(), 4)
		challengeFrom(t, c, server, original, 1)
		if err := c.Rebind(pc); err != nil {
			t.Fatal(err)
		}
		n := len(pc.recorded())
		challengeFrom(t, c, server, original, 2)
		answers := writesTo(pc.recorded()[n:], original)
		if len(answers) != 1 || string(answers[0].data[1:9]) != "cli-cid4" {
			t.Errorf("%d answers from the new local address, want one, under cli-cid4", len(answers))
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !retired(c, 2) {
			t.Error("the identifier of the answer sent from the address left was not retired")
		}
	})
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
