package quic

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Where a server goes when the path its client moved to does not validate,
// and the peer has retired the identifier of the last validated one: RFC
// 9000 §9.3.2 has it return there, and ends a connection only when it "has
// no state about the last validated peer address".

// limited is a server with the active_connection_id_limit given, whose
// client filled it.
func limited(t *testing.T, name string, limit uint64) (*Conn, *recordingPC) {
	t.Helper()
	c, pc := newMigratableServer(t, name)
	c.mu.Lock()
	c.params.ActiveConnIDLimit = limit
	c.mu.Unlock()
	for seq := uint64(1); seq < limit; seq++ {
		issueCIDs(t, c, 0, time.Now(), seq)
	}
	return c, pc
}

// replaceAll has the peer replace every identifier of a server at its limit.
func replaceAll(t *testing.T, c *Conn, limit uint64) {
	t.Helper()
	for seq := limit; seq < 2*limit; seq++ {
		issueCIDs(t, c, limit, time.Now(), seq)
	}
}

// onlyUnder reports every datagram to addr, past the first skip, that left
// under another identifier than cid.
func onlyUnder(t *testing.T, pc *recordingPC, addr fakeFuzzAddr, skip int, cid string) {
	t.Helper()
	for _, w := range writesTo(pc.recorded(), addr)[skip:] {
		if got := string(w.data[1:9]); got != cid {
			t.Errorf("a datagram to %v went under %q, want %q", addr, got, cid)
		}
	}
}

// RFC 9000 §9.5 forbids an identifier sent to another address, not the one
// this address was already answered under. A client on A moves to B, replaces
// its identifiers, probes A and other addresses until none is unused, and
// goes back to A, or falls silent: the server returns to A either way.
func TestAReturnTakesTheIdentifierTheValidatedAddressWasAnsweredUnder(t *testing.T) {
	for _, limit := range []uint64{2, 3, 4} {
		for _, byPacket := range []bool{true, false} {
			t.Run(fmt.Sprintf("limit %d, the client's packet %v", limit, byPacket), func(t *testing.T) {
				c, pc := limited(t, "ret", limit)
				a := fakeFuzzAddr("ret:peerA")
				if !moveFrom(t, c, "ret:B", 1) {
					t.Fatal("setup: the server did not follow its client to B")
				}
				replaceAll(t, c, limit)
				for i := range limit - 2 {
					probeFrom(t, c, fakeFuzzAddr(fmt.Sprintf("ret:X%d", i)), 10+i)
				}
				n := len(writesTo(pc.recorded(), a))
				probeFrom(t, c, a, 3)
				answers := writesTo(pc.recorded(), a)[n:]
				if len(answers) == 0 {
					t.Fatal("setup: A's challenge was not answered")
				}
				if byPacket {
					moveFrom(t, c, a, 3)
				} else {
					runProbeTimers(c, time.Now())
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				if cid := string(answers[0].data[1:9]); c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != cid {
					t.Errorf("on %v under %q, ended with %v; want %v under %q, the one it was answered under", c.peer, c.dcid, c.closeErr, a, cid)
				}
			})
		}
	}
}

// RFC 9000 §9.5: an endpoint that "might receive packets from a new source
// address with the same Destination Connection ID field value ... MAY
// continue to use the current connection ID". Copies of the packets of a
// client that never left A, forwarded from other addresses, name the
// identifier A does: the return to A needs no unused one.
func TestAReturnFromARebindingKeepsTheIdentifierInUse(t *testing.T) {
	for _, limit := range []uint64{2, 4} {
		for _, byPacket := range []bool{true, false} {
			t.Run(fmt.Sprintf("limit %d, the client's packet %v", limit, byPacket), func(t *testing.T) {
				c, _ := limited(t, "copies", limit)
				a := fakeFuzzAddr("copies:peerA")
				moveFrom(t, c, "copies:V0", 0)
				replaceAll(t, c, limit)
				for i := uint64(1); i < limit; i++ {
					if !moveFrom(t, c, fakeFuzzAddr(fmt.Sprintf("copies:V%d", i)), 0) {
						t.Fatalf("setup: the server did not follow copy %d", i)
					}
				}
				c.mu.Lock()
				inUse := string(c.dcid)
				if c.pickPeerCIDLocked(true) >= 0 {
					t.Error("setup: an unused identifier remains")
				}
				c.mu.Unlock()
				if byPacket {
					moveFrom(t, c, a, 0)
				} else {
					runProbeTimers(c, time.Now())
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != inUse {
					t.Errorf("on %v under %q, ended with %v; want %v under %q", c.peer, c.dcid, c.closeErr, a, inUse)
				}
			})
		}
	}
}

// stalled is a server on B, which named an identifier of its own and never
// answered, with none of the peer's left to return to A under: X was answered
// under the last.
func stalled(t *testing.T) (c *Conn, pc *recordingPC, now time.Time) {
	t.Helper()
	c, pc = limited(t, "stall", 2)
	if !moveFrom(t, c, "stall:B", 1) {
		t.Fatal("setup: the server did not follow its client to B")
	}
	replaceAll(t, c, 2)
	probeFrom(t, c, "stall:X", 2)
	c.mu.Lock()
	c.amplRecv += 2400 // the two frames came from B
	c.mu.Unlock()
	now = runProbeTimers(c, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeErr != nil || !sameAddr(c.peer, fakeFuzzAddr("stall:B")) {
		t.Fatalf("with no identifier to return to A under: on %v, ended with %v; want still on B", c.peer, c.closeErr)
	}
	return c, pc, now
}

// A server with no identifier its return could go under keeps the
// connection and its path, unproven, asks for a replacement, and starts
// nothing again on its own: the idle timeout ends a peer that is gone.
func TestAReturnWithoutAnIdentifierWaitsForThePeer(t *testing.T) {
	c, pc, now := stalled(t)
	a, b := fakeFuzzAddr("stall:peerA"), fakeFuzzAddr("stall:B")
	onlyUnder(t, pc, a, 0, "peercid0")
	if got := retiredSeqs(t, c); !strings.Contains(fmt.Sprint(got), "3") {
		t.Errorf("identifiers %v retired, want 3 among them, X's: the peer is at its limit", got)
	}
	c.mu.Lock()
	if len(c.control) != 0 {
		t.Error("the retirement that asks for a replacement waits for a packet of the peer's")
	}
	if !c.pathUnprovenLocked() || !c.amplActive {
		t.Error("the path that never answered passes for validated")
	}
	if next := runPathTimers(c, now.Add(time.Hour)); !next.IsZero() {
		t.Errorf("a path timer is armed for %v without a packet of the peer's", next)
	}
	c.mu.Unlock()
	if n := challengesTo(t, pc, b); n != 1+pathProbeMaxRetransmits {
		t.Errorf("%d challenges to B, want one series of %d", n, 1+pathProbeMaxRetransmits)
	}

	c.mu.Lock()
	c.idleTimeout, c.idleDeadline = time.Minute, now.Add(time.Minute)
	c.mu.Unlock()
	c.actOnDeadlines(now.Add(2 * time.Hour))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeErr == nil {
		t.Error("the idle timeout does not end the connection")
	}
}

// The peer's next packet starts the validation of the path in use again,
// once; from the address to return to, it gets there as soon as the
// replacement is issued.
func TestAPacketOfThePeersResumesAReturnThatWaited(t *testing.T) {
	a, b := fakeFuzzAddr("stall:peerA"), fakeFuzzAddr("stall:B")
	t.Run("from the path in use, which answers", func(t *testing.T) {
		c, pc, now := stalled(t)
		n := challengesTo(t, pc, b)
		for range 3 {
			moveFrom(t, c, b, 1)
		}
		if got := challengesTo(t, pc, b) - n; got != 1 {
			t.Fatalf("%d challenges to B on its packets, want 1", got)
		}
		c.mu.Lock()
		data := c.pathProbe.data
		c.mu.Unlock()
		if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !sameAddr(c.peer, b) || c.pathUnprovenLocked() {
			t.Errorf("after B answered: on %v, unproven %v; want B, proven", c.peer, c.pathUnprovenLocked())
		}
	})
	t.Run("from the path in use, silent again", func(t *testing.T) {
		c, _, now := stalled(t)
		issueCIDs(t, c, 2, now, 4)
		moveFrom(t, c, b, 1)
		runProbeTimers(c, now)
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "cli-cid4" {
			t.Errorf("on %v under %q, ended with %v; want %v under cli-cid4", c.peer, c.dcid, c.closeErr, a)
		}
	})
	t.Run("from the validated address", func(t *testing.T) {
		c, pc, now := stalled(t)
		n := len(writesTo(pc.recorded(), a))
		for range 2 {
			if moveFrom(t, c, a, 3) {
				t.Fatal("the server returned to A with no identifier to send there under")
			}
		}
		c.mu.Lock()
		pending, owed := c.pathProbe.pending, c.pathProbe.owed
		c.mu.Unlock()
		if !pending || owed {
			t.Errorf("B's validation under way %v, owed %v; want only the first", pending, owed)
		}
		if got := len(writesTo(pc.recorded(), a)) - n; got != 0 {
			t.Fatalf("%d datagrams to A under an identifier sent to B", got)
		}
		issueCIDs(t, c, 2, now, 4)
		if !moveFrom(t, c, a, 3) {
			t.Fatal("with the replacement issued, the server does not return to A")
		}
		onlyUnder(t, pc, a, n, "cli-cid4")
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closeErr != nil || c.pathUnprovenLocked() || string(c.dcid) != "cli-cid4" {
			t.Errorf("back on A under %q, unproven %v, ended with %v; want cli-cid4, proven", c.dcid, c.pathUnprovenLocked(), c.closeErr)
		}
	})
}

// RFC 9000 §9.3.2: "If an endpoint has no state about the last validated peer
// address, it MUST close the connection silently".
func TestAConnectionWithNoPathEverValidatedEndsSilently(t *testing.T) {
	c, pc := newMigratableServer(t, "never")
	issueCIDs(t, c, 0, time.Now(), 1, 2, 3)
	c.mu.Lock()
	c.amplActive, c.amplRecv = true, 1200 // the address of the handshake, unproven
	c.mu.Unlock()
	moveTo(t, c, fakeFuzzAddr("never:B"), 1200, time.Now())
	now := time.Now()
	c.mu.Lock()
	for range 1 + pathProbeMaxRetransmits {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	ended, silent := c.closeErr != nil, c.closeSent
	c.mu.Unlock()
	if !ended || !silent {
		t.Fatalf("ended %v, with nothing said %v; want both", ended, silent)
	}
	for _, w := range pc.recorded() {
		for _, f := range openShort(t, w.data, 8) {
			if f.Type == frameConnectionClose || f.Type == frameConnectionClose|1 {
				t.Error("a CONNECTION_CLOSE left")
			}
		}
	}
}

// RFC 9000 §8.2.3: an answer to a challenge cut short validates the address,
// not the path MTU. The same wait, when it is the full-size validation that
// failed: the path stays unproven, no larger datagram is tried on it, and a
// move from it still returns to the path validated before.
func TestAPathProvenInAddressAloneWaitsUnproven(t *testing.T) {
	c, _ := limited(t, "half", 2)
	a, b, now := fakeFuzzAddr("half:peerA"), fakeFuzzAddr("half:B"), time.Now()
	c.mu.Lock()
	c.rxLocalCIDSeq = 1
	c.mu.Unlock()
	moveTo(t, c, b, 40, now)
	c.mu.Lock()
	data := c.pathProbe.data
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	replaceAll(t, c, 2)
	probeFrom(t, c, "half:X", 2)
	now = runProbeTimers(c, now)
	c.mu.Lock()
	peer, capped, unproven := c.peer, c.amplActive, c.pathUnprovenLocked()
	c.mu.Unlock()
	if capped || !unproven || !sameAddr(peer, b) {
		t.Fatalf("on %v, limited %v, unproven %v; want B, its address proven and its size not", peer, capped, unproven)
	}
	c.mu.Lock()
	c.fragmentable, c.pmtu.acked = false, int64(pmtuEarnedAfter())
	c.maybeProbePMTULocked()
	if c.pmtu.inFlight || c.pmtu.done {
		t.Error("the search past 1200 bytes went on, on a path that has not carried 1200")
	}
	c.mu.Unlock()
	issueCIDs(t, c, 2, now, 4)
	if !moveFrom(t, c, "half:C", 3) {
		t.Fatal("with the replacement issued, the server does not follow its client to C")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.lastValidatedPeer, a) {
		t.Errorf("the path to return to is %v, want %v: B was never proven", c.lastValidatedPeer, a)
	}
}

// RFC 9000 §9.5: an endpoint "MUST NOT reuse a connection ID when sending
// from more than one local address", and its exception for a rebinding holds
// "while still sending from the same local address". A server that followed
// its client to another socket keeps the identifier in use there, even for
// packets that name the one the validated path does.
func TestAReturnToAnotherSocketIsNoRebinding(t *testing.T) {
	c, pc := limited(t, "socket", 2)
	b, pref := fakeFuzzAddr("socket:B"), &recordingPC{addr: "socket:preferred"}
	rxFromNewAddress(c, b, 1200, true)
	c.mu.Lock()
	c.rxVia = pref
	c.mu.Unlock()
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	replaceAll(t, c, 2)
	probeFrom(t, c, "socket:X", 9)
	n := len(pc.recorded())
	runProbeTimers(c, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pc != pref || !sameAddr(c.peer, b) || c.closeErr != nil || !c.pathUnprovenLocked() {
		t.Errorf("toward %v, on the preferred socket %v, ended with %v; want %v from it, unproven", c.peer, c.pc == pref, c.closeErr, b)
	}
	if got := len(pc.recorded()) - n; got != 0 {
		t.Errorf("%d datagrams left the socket of the validated path", got)
	}
}

// RFC 9000 §5.1.2: the identifier the validated address was answered under
// is that path's once the server returned under it, and is retired with it.
func TestAnAnsweredIdentifierIsRetiredWithThePathReturnedTo(t *testing.T) {
	c, _ := limited(t, "once", 3)
	a, pref := fakeFuzzAddr("once:peerA"), &recordingPC{addr: "once:preferred"}
	if !moveFrom(t, c, "once:B", 1) {
		t.Fatal("setup: the server did not follow its client to B")
	}
	replaceAll(t, c, 3)
	probeFrom(t, c, a, 7)
	if !moveFrom(t, c, a, 7) {
		t.Fatal("setup: the server did not return to A")
	}
	c.mu.Lock()
	onA := c.currentPeerSeq
	c.mu.Unlock()
	challengeOnPreferred(t, c, pref, time.Now())
	answerProbe(t, c, time.Now())
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pc != pref {
		t.Fatal("setup: the server did not move to its preferred socket")
	}
	if !retired(c, onA) {
		t.Errorf("identifier %d, of the path left, is still pooled", onA)
	}
}

// RFC 9000 §10.2.2: an endpoint that receives a CONNECTION_CLOSE "MUST NOT
// send further packets" once draining. A server whose path in use is owed a
// validation (no identifier let it return to the validated one) starts that
// validation on the peer's next packet, but not on one that closes the
// connection, whether it comes from the address in use or from another. The
// witness is a PING from the address in use, which draws the owed challenge.
func TestAConnectionCloseDrawsNoOwedValidation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		payload    []byte
		from       fakeFuzzAddr
		challenged bool
	}{
		{"ping from the address in use", []byte{framePing}, "stall:B", true},
		{"close from the address in use", []byte{frameConnectionClose, 0, 0, 0}, "stall:B", false},
		{"close from a new address", []byte{frameConnectionClose, 0, 0, 0}, "stall:C", false},
		{"ping then close from the address in use", []byte{framePing, frameConnectionClose, 0, 0, 0}, "stall:B", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, pc, _ := stalled(t)
			c.mu.Lock()
			owed, pending := c.pathProbe.owed, c.pathProbe.pending
			c.mu.Unlock()
			if !owed || pending {
				t.Fatalf("setup: owed %v, pending %v; want a validation owed and not under way", owed, pending)
			}
			before := len(pc.recorded())

			rxFromNewAddress(c, tc.from, 1200, true)
			c.mu.Lock()
			c.rxVia, c.rxLocalCIDSeq = nil, 1
			c.mu.Unlock()
			_ = c.frames(spaceApplication, tc.payload, time.Now())

			sent := pc.recorded()[before:]
			challenges := challengesTo(t, pc, fakeFuzzAddr("stall:B")) - (1 + pathProbeMaxRetransmits)
			if tc.challenged {
				if challenges != 1 {
					t.Errorf("%d challenges to B on a PING, want the owed one", challenges)
				}
				return
			}
			for _, w := range sent {
				t.Errorf("wrote %d bytes to %v after the CONNECTION_CLOSE, want nothing", len(w.data), w.to)
			}
		})
	}
}
