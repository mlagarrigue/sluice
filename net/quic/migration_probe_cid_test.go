package quic

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// The identifier a probe given up went under is retired (RFC 9000 §5.1.2):
// a RETIRE_CONNECTION_ID is queued for it and it leaves the pool. Marked
// used and kept, it was out of every pick for the life of the connection,
// and the peer, which saw nothing retired, had no reason to issue a
// replacement: against a server that issued two identifiers, Rebind
// returned ErrNoFreshConnectionID for good.

// seqOf is the pool sequence of cid, and whether it is pooled. Callers hold
// mu.
func seqOf(c *Conn, cid []byte) (uint64, bool) {
	for _, e := range c.peerCIDs {
		if bytes.Equal(e.cid, cid) {
			return e.seq, true
		}
	}
	return 0, false
}

// retired reports whether seq left the pool with a RETIRE_CONNECTION_ID
// queued, sent since or not. Callers hold mu.
func retired(c *Conn, seq uint64) bool {
	for _, e := range c.peerCIDs {
		if e.seq == seq {
			return false
		}
	}
	return c.retiredSelfLocked(seq)
}

// A client's probe of the server's preferred address that the server never
// answers.
func TestAPreferredAddressProbeGivenUpRetiresItsIdentifier(t *testing.T) {
	pref := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2).To4(), Port: 4433}
	c, _ := newPreferredClient(t, "probe-cid-pref", pref)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.confirmLocked()
	seq, ok := seqOf(c, c.pathProbe.targetCID)
	if c.pathProbe.target == nil || !ok || seq == c.currentPeerSeq {
		t.Fatal("setup: no probe toward the preferred address under an identifier of its own")
	}
	now := c.pathProbe.sentAt
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	if c.pathProbe.pending || c.pathProbe.target != nil {
		t.Fatal("setup: the probe is still alive")
	}
	if !retired(c, seq) {
		t.Errorf("sequence %d of the probe given up: not retired (pool %v, retires %v)", seq, c.peerCIDs, c.controlRetires)
	}
}

// A server's probe from its preferred socket that the client never answers.
func TestAServersProbeGivenUpRetiresItsIdentifier(t *testing.T) {
	c, _ := newMigratableServer(t, "probe-cid-via")
	pref := &recordingPC{addr: fakeFuzzAddr("probe-cid-via:preferred")}
	tok := make([]byte, 16)
	for _, f := range []struct {
		seq uint64
		cid string
	}{{1, "cli-cid1"}, {2, "cli-cid2"}} {
		if err := c.frames(spaceApplication, ncidFrame(f.seq, 0, []byte(f.cid), tok), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	c.amplActive = false
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = c.peer, pref, 1200, true
	c.mu.Unlock()
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	seq, ok := seqOf(c, c.pathProbe.targetCID)
	if c.pathProbe.via == nil || !ok || seq == c.currentPeerSeq {
		t.Fatal("setup: no probe from the preferred socket under an identifier of its own")
	}
	now := c.pathProbe.sentAt
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	if c.pathProbe.pending || c.pathProbe.via != nil {
		t.Fatal("setup: the probe is still alive")
	}
	if !retired(c, seq) {
		t.Errorf("sequence %d of the probe given up: not retired (pool %v, retires %v)", seq, c.peerCIDs, c.controlRetires)
	}
}

// A Rebind while the preferred address is probed: the probe from the old
// socket is given up, and so, at a second Rebind, is the first one's
// candidate (§9.6.3) — each one's identifier with it.
func TestARebindRetiresTheIdentifiersOfThePreferredProbesItReplaces(t *testing.T) {
	first := &recordingPC{addr: fakeFuzzAddr("probe-cid-cand:first")}
	c := newConn(first, fakeFuzzAddr("probe-cid-cand:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	for i := 1; i <= 7; i++ {
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: uint64(i), cid: fmt.Appendf(nil, "peercid%d", i)})
	}
	c.preferred = fakeFuzzAddr("probe-cid-cand:preferred")
	c.probePreferredAddressLocked(time.Now())
	initial, ok := seqOf(c, c.pathProbe.targetCID)
	c.mu.Unlock()
	if !ok {
		t.Fatal("setup: no probe toward the preferred address")
	}
	rebind := func(n string) {
		t.Helper()
		if err := c.Rebind(&recordingPC{addr: fakeFuzzAddr("probe-cid-cand:" + n)}); err != nil {
			t.Fatal(err)
		}
	}
	rebind("a")
	c.mu.Lock()
	candidate, ok := seqOf(c, c.preferredCandidate.cid)
	if !ok {
		c.mu.Unlock()
		t.Fatal("setup: no candidate after the first Rebind")
	}
	if !retired(c, initial) {
		t.Errorf("sequence %d of the probe the first Rebind gave up: not retired (retires %v)", initial, c.controlRetires)
	}
	c.mu.Unlock()
	rebind("b")
	c.mu.Lock()
	defer c.mu.Unlock()
	if next, ok := seqOf(c, c.preferredCandidate.cid); !ok || next == candidate {
		t.Fatal("setup: the candidate was not replaced")
	}
	if !retired(c, candidate) {
		t.Errorf("sequence %d of the candidate the second Rebind replaced: not retired (retires %v)", candidate, c.controlRetires)
	}
}

// A server's probe from its preferred socket ended by what follows it
// rather than by its timer. RFC 9000 §5.1.2: "An endpoint MUST NOT forget a
// connection ID without retiring it".
func TestAServersProbeReplacedRetiresItsIdentifier(t *testing.T) {
	addrB := fakeFuzzAddr("probe-cid-replaced:peerB")
	move := func(c *Conn, to net.Addr, now time.Time) {
		rxFromNewAddress(c, to, 1200, true)
		c.maybeMigrate([]Frame{{Type: framePing}}, now)
	}
	challengeOn := func(t *testing.T, c *Conn, pref net.PacketConn, now time.Time) {
		t.Helper()
		c.mu.Lock()
		c.rxVia = pref
		c.mu.Unlock()
		if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), now); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.rxVia = nil
		c.mu.Unlock()
	}
	for _, tc := range []struct {
		name string
		// before brings the connection to the probe under test, replace
		// ends that probe.
		before, replace func(t *testing.T, c *Conn, pref net.PacketConn, now time.Time)
	}{
		{
			"by a move to an address not validated", nil,
			func(_ *testing.T, c *Conn, _ net.PacketConn, now time.Time) { move(c, addrB, now) },
		},
		{
			"by a return to the validated address",
			func(t *testing.T, c *Conn, pref net.PacketConn, now time.Time) {
				t.Helper()
				move(c, addrB, now)
				challengeOn(t, c, pref, now)
			},
			func(_ *testing.T, c *Conn, _ net.PacketConn, now time.Time) {
				move(c, fakeFuzzAddr("probe-cid-replaced:peerA"), now)
			},
		},
		{
			"by a challenge that follows its answer",
			func(t *testing.T, c *Conn, _ net.PacketConn, now time.Time) {
				t.Helper()
				c.mu.Lock()
				data := c.pathProbe.data
				c.mu.Unlock()
				if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
					t.Fatal(err)
				}
			},
			challengeOn,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newMigratableServer(t, "probe-cid-replaced")
			now := time.Now()
			pref := probeFromPreferred(t, c, "probe-cid-replaced", now)
			if tc.before != nil {
				tc.before(t, c, pref, now)
			}
			c.mu.Lock()
			seq, ok := seqOf(c, c.pathProbe.targetCID)
			onPref := c.pathProbe.via == net.PacketConn(pref)
			c.mu.Unlock()
			if !ok || !onPref {
				t.Fatal("setup: no probe from the preferred socket under an identifier of its own")
			}
			tc.replace(t, c, pref, now)
			c.mu.Lock()
			defer c.mu.Unlock()
			if !retired(c, seq) {
				t.Errorf("identifier %d of the probe replaced: not retired (retires %v)", seq, c.controlRetires)
			}
			if _, ok := seqOf(c, c.dcid); !ok {
				t.Errorf("the identifier in use, %q, left the pool", c.dcid)
			}
		})
	}
}

// serverOnItsLastIdentifier brings a server to the state a Retire Prior To
// leaves it in: the client's address A is on the handshake socket, the
// client has challenged the server's preferred socket from A (the server
// probes from that socket, under sequence 1), and the client then repeats
// sequence 1 with a Retire Prior To that takes sequence 0, the identifier the
// path in use sends under. Sequence 1 is all that is left in the pool.
func serverOnItsLastIdentifier(t *testing.T, name string) (c *Conn, a net.Addr, now time.Time) {
	t.Helper()
	c, _ = newMigratableServer(t, name)
	a = fakeFuzzAddr(name + ":peerA")
	pref := &recordingPC{addr: fakeFuzzAddr(name + ":preferred")}
	tok := make([]byte, 16)
	now = time.Now()
	frames := func(payload []byte) {
		t.Helper()
		if err := c.frames(spaceApplication, payload, now); err != nil {
			t.Fatal(err)
		}
	}
	frames(ncidFrame(1, 0, []byte("cli-cid1"), tok))
	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = a, pref, 1200, true
	c.mu.Unlock()
	frames(append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1))
	c.mu.Lock()
	c.rxVia = nil
	probing := c.pathProbe.via == net.PacketConn(pref) && string(c.pathProbe.targetCID) == "cli-cid1"
	c.mu.Unlock()
	if !probing {
		t.Fatal("setup: no probe from the preferred socket under sequence 1")
	}
	frames(ncidFrame(1, 1, []byte("cli-cid1"), tok))
	return c, a, now
}

// RFC 9000 §9.5: "An endpoint MUST NOT reuse a connection ID when sending
// from more than one local address". A Retire Prior To that leaves only the
// identifier a server's probe from its preferred socket goes out under gives
// the path in use that identifier (§5.1.2: the peer "MUST stop using" the
// retired one), and the probe, which would send from a second socket under
// it, is given up rather than left sharing it.
func TestARetirePriorToThatLeavesOnlyTheServersProbeIdentifierGivesTheProbeUp(t *testing.T) {
	c, _, _ := serverOnItsLastIdentifier(t, "rpt-via")
	c.mu.Lock()
	defer c.mu.Unlock()
	if string(c.dcid) != "cli-cid1" {
		t.Fatalf("sends name %q after sequence 0 was retired, want the only identifier left, \"cli-cid1\"", c.dcid)
	}
	if c.pathProbe.pending || c.pathProbe.via != nil || c.pathProbe.targetCID != nil {
		t.Errorf("the probe from the preferred socket stays (pending %v, from a socket %v) under %q, the identifier the path in use sends under; want it given up",
			c.pathProbe.pending, c.pathProbe.via != nil, c.pathProbe.targetCID)
	}
}

// The path in use after such a Retire Prior To keeps its identifier through a
// move to another address: the path left is challenged under it (RFC 9000
// §9.3.3) and the connection returns there, under it, when the new address
// never answers (§9.3.2).
func TestTheIdentifierOfThePathLeftOutlivesAMoveAfterARetirePriorTo(t *testing.T) {
	c, a, now := serverOnItsLastIdentifier(t, "rpt-left")
	b := fakeFuzzAddr("rpt-left:peerB")
	if err := c.frames(spaceApplication, ncidFrame(2, 1, []byte("cli-cid2"), make([]byte, 16)), now); err != nil {
		t.Fatal(err)
	}

	rxFromNewAddress(c, b, 1200, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, b) || !c.pathProbe.oldPending {
		t.Fatalf("setup: on %v, old path challenged %v; want B, and A challenged", c.peer, c.pathProbe.oldPending)
	}
	if retired(c, 1) {
		t.Error("the identifier of the path left was retired while that path is challenged")
	}
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	if c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "cli-cid1" {
		t.Errorf("after B never answered: on %v under %q, ended with %v; want %v under cli-cid1", c.peer, c.dcid, c.closeErr, a)
	}
}

// The retirement of the probe replaced leaves ahead of the new address's
// challenge and takes its bytes from the same amplification budget (RFC
// 9000 §8.1). A challenge it leaves no room to expand to 1200 bytes does
// not prove the path carries them: §8.2.1 wants a second validation.
func TestARetirementAheadOfAChallengeCountsAgainstItsSize(t *testing.T) {
	c, pc := newMigratableServer(t, "probe-cid-budget")
	addrB := fakeFuzzAddr("probe-cid-budget:peerB")
	now := time.Now()
	probeFromPreferred(t, c, "probe-cid-budget", now)
	rxFromNewAddress(c, addrB, 400, true) // a budget of 1200 bytes, the challenge's alone
	c.maybeMigrate([]Frame{{Type: framePing}}, now)

	sent := writesTo(pc.recorded(), addrB)
	if len(sent) == 0 || len(sent[len(sent)-1].data) >= 1200 {
		t.Fatalf("setup: %d datagrams to B; want the last, the challenge, under 1200 bytes", len(sent))
	}
	c.mu.Lock()
	data := c.pathProbe.data
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pathProbe.pending || !c.pathProbe.full {
		t.Errorf("after the answer to a challenge of %d bytes: probe pending %v, at full size %v; want a second one at 1200",
			len(sent[len(sent)-1].data), c.pathProbe.pending, c.pathProbe.full)
	}
}

// RFC 9000 §9.5: "an endpoint MUST NOT reuse a connection ID when sending to
// more than one destination address." A server that offered a preferred
// address may retire the handshake's identifier before the handshake is
// confirmed, which moves the handshake's path onto the identifier offered for
// the preferred address. The probe of that address then takes another one
// never used, or is not sent when the pool holds none.
func TestAPreferredAddressProbeNeverReusesTheIdentifierOfTheHandshakePath(t *testing.T) {
	pref := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2).To4(), Port: 4433}
	token := bytes.Repeat([]byte{9}, 16)
	cases := []struct {
		name      string
		frames    []struct{ seq, retire uint64 }
		wantProbe bool
	}{
		{"retire prior to 1 moves the path onto the preferred identifier", []struct{ seq, retire uint64 }{{2, 1}}, true},
		{"sequence 1 left the pool and another identifier is free", []struct{ seq, retire uint64 }{{2, 2}, {3, 0}}, true},
		{"no identifier is free", []struct{ seq, retire uint64 }{{2, 2}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, pc := newPreferredClient(t, "probe-cid-reuse", pref)
			for _, f := range tc.frames {
				cid := []byte(fmt.Sprintf("srv-cid%d", f.seq))
				if err := c.frames(spaceApplication, ncidFrame(f.seq, f.retire, cid, token), time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			inUse := append([]byte(nil), c.dcid...)
			sent := len(pc.recorded())
			c.confirmLocked()
			probed := false
			for _, w := range pc.recorded()[sent:] {
				if sameAddr(w.to, pref) {
					probed = true
				}
			}
			if probed != tc.wantProbe {
				t.Fatalf("challenge sent to the preferred address = %v, want %v", probed, tc.wantProbe)
			}
			if probed && bytes.Equal(inUse, c.pathProbe.targetCID) {
				t.Errorf("identifier %q serves the handshake's address and the challenge to the preferred one", inUse)
			}
		})
	}
}

// RFC 9000 §9.5: "an endpoint MUST NOT reuse a connection ID when sending to
// more than one destination address". A Retire Prior To that leaves the path
// in use only the identifier the path it left is challenged under (§9.3.3),
// and the one a return there would go under (§9.3.2), gives the path in use
// that identifier (§5.1.2: the peer "MUST stop using" the retired one): the
// challenge of the path left is ended rather than left sharing it, and the
// return, which has no identifier of its own any more, goes nowhere.
func TestARetirePriorToThatLeavesOnlyTheIdentifierOfThePathLeftEndsItsChallenge(t *testing.T) {
	c, pc := newMigratableServer(t, "rpt-old")
	a, b := fakeFuzzAddr("rpt-old:peerA"), fakeFuzzAddr("rpt-old:peerB")
	tok := make([]byte, 16)
	now := time.Now()
	frames := func(payload []byte) {
		t.Helper()
		if err := c.frames(spaceApplication, payload, now); err != nil {
			t.Fatal(err)
		}
	}
	fromB := func() {
		c.mu.Lock()
		c.rxLocalCIDSeq = 1 // another identifier of this end than A's: a new path, not a rebinding
		c.mu.Unlock()
	}
	frames(ncidFrame(1, 0, []byte("cli-cid1"), tok))
	frames(ncidFrame(2, 0, []byte("cli-cid2"), tok))

	rxFromNewAddress(c, b, 1200, true)
	fromB()
	frames(append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1))
	frames(ncidFrame(2, 1, []byte("cli-cid2"), tok))
	rxFromNewAddress(c, b, 1200, true)
	fromB()
	frames([]byte{framePing})

	c.mu.Lock()
	if !sameAddr(c.peer, b) || string(c.dcid) != "cli-cid1" || !c.pathProbe.oldPending || c.pathProbe.oldSeq != 2 {
		t.Fatalf("setup: on %v under %q, old path challenged %v under sequence %d; want B under cli-cid1, A challenged under sequence 2",
			c.peer, c.dcid, c.pathProbe.oldPending, c.pathProbe.oldSeq)
	}
	c.mu.Unlock()
	before := len(pc.recorded())

	frames(ncidFrame(2, 2, []byte("cli-cid2"), tok))

	c.mu.Lock()
	defer c.mu.Unlock()
	if string(c.dcid) != "cli-cid2" {
		t.Fatalf("sends name %q after sequence 1 was retired, want the only identifier left, \"cli-cid2\"", c.dcid)
	}
	if c.pathProbe.oldPending && c.pathProbe.oldSeq == c.currentPeerSeq {
		t.Errorf("the challenge of the path left is pending under sequence %d, the identifier the path in use sends under; want it ended", c.pathProbe.oldSeq)
	}
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	for _, w := range writesTo(pc.recorded()[before:], a) {
		if cid := string(w.data[1:9]); cid == "cli-cid2" {
			t.Errorf("a datagram left for A under %q, the identifier of the path in use at B", cid)
		}
	}
	if sameAddr(c.peer, a) && string(c.dcid) == "cli-cid2" {
		t.Errorf("the connection returned to A under %q, the identifier it had taken at B; want no return until A has an identifier of its own", c.dcid)
	}
	if c.closeErr != nil {
		t.Errorf("the connection ended with %v", c.closeErr)
	}
}

// RFC 9000 §9.3.2: an endpoint "MUST revert to using the last validated peer
// address when validation of a new peer address fails". A NAT rebinding with
// no identifier to spare keeps the identifier of the path left; when the peer
// then rotates the identifier of this end on the new path, nothing has taken
// that identifier from the path left (no Retire Prior To did), and the
// return to it goes under the current one (§9.5: "it MAY continue to use the
// current connection ID with the new remote address while still sending from
// the same local address").
func TestAReturnAfterARotationOnTheRebindingPathStillGoesUnderTheCurrentIdentifier(t *testing.T) {
	c, _ := newMigratableServer(t, "rot-return")
	a, b := fakeFuzzAddr("rot-return:peerA"), fakeFuzzAddr("rot-return:peerB")
	now := time.Now()

	rxFromNewAddress(c, b, 1200, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	if !sameAddr(c.peer, b) || string(c.dcid) != "peercid0" {
		t.Fatalf("setup: on %v under %q, want B under peercid0", c.peer, c.dcid)
	}
	// The peer rotates the identifier of this end on B.
	c.rxLocalCIDSeq = 1
	c.mu.Unlock()
	rxFromNewAddress(c, b, 1200, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)

	c.mu.Lock()
	defer c.mu.Unlock()
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	if !sameAddr(c.peer, a) || string(c.dcid) != "peercid0" {
		t.Errorf("after the validation of B failed: on %v under %q, want A under peercid0", c.peer, c.dcid)
	}
	if c.closeErr != nil {
		t.Errorf("the connection ended with %v", c.closeErr)
	}
}

// RFC 9000 §9.5, "an endpoint MUST NOT reuse a connection ID when sending to
// more than one destination address": when a Retire Prior To leaves the path
// in use a choice among identifiers already employed, the one the path left
// is challenged under (§9.3.3) comes last, so the challenge keeps its
// identifier and the path in use takes the other.
func TestARetirePriorToLeavesThePathLeftItsIdentifierWhenAnotherEmployedOneIsFree(t *testing.T) {
	c, _ := newMigratableServer(t, "rpt-rank")
	a := fakeFuzzAddr("rpt-rank:peerA")
	tok := make([]byte, 16)
	now := time.Now()
	for _, f := range []struct {
		seq uint64
		cid string
	}{{1, "cli-cid1"}, {2, "cli-cid2"}} {
		if err := c.frames(spaceApplication, ncidFrame(f.seq, 0, []byte(f.cid), tok), now); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	for i := range c.peerCIDs {
		c.peerCIDs[i].used = true
	}
	// A path left, challenged under the lowest sequence of the two.
	c.pathProbe.oldPending, c.pathProbe.oldSeq = true, 1
	c.pathProbe.oldPeer, c.pathProbe.oldPC = a, c.pc
	c.mu.Unlock()

	if err := c.frames(spaceApplication, ncidFrame(2, 1, []byte("cli-cid2"), tok), now); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if string(c.dcid) != "cli-cid2" {
		t.Errorf("the path in use sends under %q after sequence 0 was retired, want \"cli-cid2\": sequence 1 is the path left's", c.dcid)
	}
	if !c.pathProbe.oldPending {
		t.Error("the challenge of the path left was ended, want it kept under sequence 1")
	}
}

// RFC 9000 §9.3.2: the path in use that cannot fall back to the last validated
// path, the identifier of which a Retire Prior To has given it, is validated
// anew at once, under that identifier: a challenge is pending as the frame
// ends, not owed until the peer's next packet.
func TestARetirePriorToThatTakesTheIdentifierOfTheLastValidatedPathChallengesThePathInUse(t *testing.T) {
	c, _ := newMigratableServer(t, "rpt-anew")
	a := fakeFuzzAddr("rpt-anew:peerA")
	pref := &recordingPC{addr: fakeFuzzAddr("rpt-anew:preferred")}
	tok := make([]byte, 16)
	now := time.Now()
	frames := func(payload []byte) {
		t.Helper()
		if err := c.frames(spaceApplication, payload, now); err != nil {
			t.Fatal(err)
		}
	}
	frames(ncidFrame(1, 0, []byte("cli-cid1"), tok))
	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = a, pref, 1200, true
	c.mu.Unlock()
	frames(append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1))
	c.mu.Lock()
	c.rxVia = nil
	// The path in use is unproven; the last validated one is another address
	// of the peer's, which sent under sequence 1 and named another identifier
	// of this end: not a NAT rebinding.
	c.amplActive = true
	c.lastValidatedPeer, c.lastValidatedPC = fakeFuzzAddr("rpt-anew:peerOld"), c.pc
	c.lastValidatedSeq, c.lastValidatedLocalSeq, c.pathLocalSeq, c.rxLocalCIDSeq = 1, 0, 1, 1
	probing := c.pathProbe.via == net.PacketConn(pref) && string(c.pathProbe.targetCID) == "cli-cid1"
	c.mu.Unlock()
	if !probing {
		t.Fatal("setup: no probe from the preferred socket under sequence 1")
	}

	frames(ncidFrame(1, 1, []byte("cli-cid1"), tok))

	c.mu.Lock()
	defer c.mu.Unlock()
	if string(c.dcid) != "cli-cid1" {
		t.Fatalf("sends name %q after sequence 0 was retired, want \"cli-cid1\"", c.dcid)
	}
	if !c.pathProbe.pending {
		t.Errorf("no challenge is pending on the path in use (owed %v): it has no path to fall back to and waits for the peer's next packet",
			c.pathProbe.owed)
	}
}

// RFC 9000 §5.1.2, "Endpoints SHOULD retire connection IDs when they are no
// longer actively using either the local or destination address for which
// the connection ID was used". The identifier of the last validated path that
// an unproven path took by a Retire Prior To no longer takes a return there
// (§9.5), so nothing holds it once the connection has moved on: when the next
// path fails to validate and no identifier may go back, it is retired, and the
// peer, at its active_connection_id_limit, issues the replacement the return
// then goes under. Held instead, the connection stayed on the failed path
// until its idle timeout.
func TestATakenIdentifierOfTheLastValidatedPathIsRetiredOnceAnotherPathFails(t *testing.T) {
	c, _ := newMigratableServer(t, "taken-held")
	a := fakeFuzzAddr("taken-held:peerA")
	b, cAddr := fakeFuzzAddr("taken-held:peerB"), fakeFuzzAddr("taken-held:peerC")
	tok := make([]byte, 16)
	now := time.Now()
	frames := func(payload []byte) {
		t.Helper()
		if err := c.frames(spaceApplication, payload, now); err != nil {
			t.Fatal(err)
		}
	}
	moveTo := func(addr net.Addr, localSeq uint64) {
		c.mu.Lock()
		c.rxLocalCIDSeq = localSeq // another identifier of this end than the last path's: not a rebinding
		c.mu.Unlock()
		rxFromNewAddress(c, addr, 1200, true)
		c.maybeMigrate([]Frame{{Type: framePing}}, now)
	}
	c.mu.Lock()
	c.params.ActiveConnIDLimit = 2
	c.mu.Unlock()
	frames(ncidFrame(1, 0, []byte("cli-cid1"), tok))

	moveTo(b, 1)
	// Retire Prior To 1 takes A's identifier; the resent challenge of A takes
	// sequence 2, which becomes the one a return to A goes under.
	frames(ncidFrame(2, 1, []byte("cli-cid2"), tok))
	c.mu.Lock()
	c.oldPathDeadlineLocked(now.Add(time.Hour))
	c.mu.Unlock()
	// Retire Prior To 2 leaves B only that one.
	frames(ncidFrame(2, 2, []byte("cli-cid2"), tok))
	frames(ncidFrame(3, 2, []byte("cli-cid3"), tok))
	moveTo(cAddr, 2)

	c.mu.Lock()
	if !sameAddr(c.peer, cAddr) || string(c.dcid) != "cli-cid3" || c.lastValidatedSeq != 2 || !c.lastValidatedTaken {
		t.Fatalf("setup: on %v under %q, last validated sequence %d taken %v; want C under cli-cid3, sequence 2 taken",
			c.peer, c.dcid, c.lastValidatedSeq, c.lastValidatedTaken)
	}
	for range pathProbeMaxRetransmits + 2 {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	if !retired(c, 2) {
		t.Errorf("after the validation of C failed, sequence 2 is still pooled (%v): no return may go under it, and a peer at its limit issues no replacement",
			c.peerCIDs)
	}
	c.mu.Unlock()

	frames(ncidFrame(4, 2, []byte("cli-cid4"), tok))
	moveTo(a, 0)

	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, a) || string(c.dcid) != "cli-cid4" {
		t.Errorf("after the peer's replacement and its packet from A: on %v under %q, want A under cli-cid4", c.peer, c.dcid)
	}
	if c.closeErr != nil {
		t.Errorf("the connection ended with %v", c.closeErr)
	}
}
