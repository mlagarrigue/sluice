package quic

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// RFC 9000 §9.4: "Packets sent on the old path MUST NOT contribute to
// congestion control or RTT estimation for the new path." The first
// PATH_CHALLENGE toward the path being left goes out from migrateLocked
// before the peer address changes, so neither its destination nor its
// socket tells it apart from the path in use: its record must still count
// as the old path's, and its loss — certain when the old binding is dead,
// a NAT rebinding's case — must leave the new path's window alone.
func TestOldPathChallengeIsNotTheNewPaths(t *testing.T) {
	c, _ := appConn(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.peer
	c.peerCIDs = []peerCID{{seq: 1, cid: []byte("cid1")}, {seq: 0, cid: []byte("cid0"), used: true}}
	c.currentPeerSeq = 0
	sp := &c.spaces[spaceApplication]
	first := sp.nextPN
	c.migrateLocked(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, c.pc, time.Now())
	if sameAddr(c.peer, old) {
		t.Fatal("the connection did not move")
	}
	var challenge *sentPacket
	for i := range sp.sent.packets {
		if sp.sent.packets[i].pn == first {
			challenge = &sp.sent.packets[i]
		}
	}
	if challenge == nil {
		t.Fatalf("no record for packet %d, the old path's challenge", first)
	}
	if sp.sent.onPath(challenge) {
		t.Errorf("the old path's first PATH_CHALLENGE (pn %d) counts as a packet of the new path", first)
	}

	// Only the old path's challenge is lost, by the time threshold: the
	// loss timer runs past it with a later number acknowledged.
	before := c.cc.window()
	later := time.Now().Add(2 * time.Second)
	sp.sent.largestAcked, sp.sent.hasLargestAcked = first+1, true
	sp.sent.lossTime = later.Add(-time.Millisecond)
	c.mu.Unlock()
	c.actOnDeadlines(later)
	c.mu.Lock()
	for i := range sp.sent.packets {
		if sp.sent.packets[i].pn == first {
			t.Fatal("the old path's challenge was not declared lost")
		}
	}
	if w := c.cc.window(); w < before {
		t.Errorf("the old path's challenge lost: the new path's window went from %d to %d", before, w)
	}
}

// issueCIDs has the peer issue "cli-cid<seq>" for each sequence, under the
// Retire Prior To given.
func issueCIDs(t *testing.T, c *Conn, retire uint64, now time.Time, seqs ...uint64) {
	t.Helper()
	for _, seq := range seqs {
		if err := c.frames(spaceApplication, ncidFrame(seq, retire, fmt.Appendf(nil, "cli-cid%d", seq), make([]byte, 16)), now); err != nil {
			t.Fatal(err)
		}
	}
}

// moveTo has the client's next non-probing packet arrive from addr.
func moveTo(t *testing.T, c *Conn, addr net.Addr, size int, now time.Time) {
	t.Helper()
	rxFromNewAddress(c, addr, size, true)
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, addr) {
		t.Fatalf("setup: the server did not follow its client to %v", addr)
	}
}

// runProbeTimers runs the path timers until every probe is given up.
func runProbeTimers(c *Conn, now time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	for range 2 * (pathProbeMaxRetransmits + 2) {
		now = now.Add(time.Hour)
		c.pathProbeDeadlineLocked(now)
	}
	return now
}

// stranded lists the identifiers this end has sent under, that no path uses
// and that were never retired. Callers hold mu.
func stranded(c *Conn) []uint64 {
	var seqs []uint64
	for _, e := range c.peerCIDs {
		if e.used && e.seq != c.currentPeerSeq {
			seqs = append(seqs, e.seq)
		}
	}
	return seqs
}

// A Retire Prior To takes the identifier of the path left while that path
// is still challenged (RFC 9000 §9.3.3): the resends go under a fresh one,
// which is then the old path's. Once the new path answers it serves nothing
// and is retired (§5.1.2), whether the move had changed identifier or, a
// NAT rebinding without a spare, kept the one in use (§9.5).
func TestTheFreshIdentifierOfThePathLeftIsRetiredWithIt(t *testing.T) {
	for _, spare := range []bool{true, false} {
		t.Run(fmt.Sprintf("spare identifier at the move %v", spare), func(t *testing.T) {
			c, _ := newMigratableServer(t, "old-fresh")
			now := time.Now()
			if spare {
				issueCIDs(t, c, 0, now, 1)
			}
			moveTo(t, c, fakeFuzzAddr("old-fresh:peerB"), 1200, now)
			issueCIDs(t, c, 2, now, 2, 3)
			c.mu.Lock()
			now = now.Add(time.Hour)
			c.pathProbeDeadlineLocked(now)
			data, fresh, current := c.pathProbe.data, c.pathProbe.oldSeq, c.currentPeerSeq
			c.mu.Unlock()
			if fresh == 0 || fresh == current {
				t.Fatalf("setup: the old path is challenged under identifier %d, the new one uses %d; want a fresh one of its own", fresh, current)
			}
			if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if s := stranded(c); len(s) != 0 {
				t.Errorf("identifiers %v serve no path and were never retired", s)
			}
		})
	}
}

// The same, the new path never answering: the server returns to the last
// validated address (RFC 9000 §9.3.2) under the identifier that address has
// seen since, which it may go on using (§9.5), and does not end for want of
// another.
func TestARevertUsesTheFreshIdentifierOfThePathLeft(t *testing.T) {
	c, _ := newMigratableServer(t, "old-revert")
	now := time.Now()
	issueCIDs(t, c, 0, now, 1)
	moveTo(t, c, fakeFuzzAddr("old-revert:peerB"), 1200, now)
	issueCIDs(t, c, 1, now, 2)
	runProbeTimers(c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := fakeFuzzAddr("old-revert:peerA"); c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "cli-cid2" {
		t.Errorf("after B never answered: on %v under %q, ended with %v; want %v under cli-cid2", c.peer, c.dcid, c.closeErr, a)
	}
}

// A fresh identifier taken to challenge an unproven path left is that
// path's alone: the last validated address is another one, and a return
// there must not name it (RFC 9000 §9.5: "an endpoint MUST NOT reuse a
// connection ID when sending to more than one destination address").
func TestARevertLeavesTheFreshIdentifierOfAnUnprovenPathLeft(t *testing.T) {
	c, pc := newMigratableServer(t, "old-chain")
	a, b := fakeFuzzAddr("old-chain:peerA"), fakeFuzzAddr("old-chain:peerB")
	now := time.Now()
	// Two NAT rebindings without a spare: A, B and C share identifier 0.
	moveTo(t, c, b, 1200, now)
	moveTo(t, c, fakeFuzzAddr("old-chain:peerC"), 1200, now)
	issueCIDs(t, c, 1, now, 1, 2, 3)
	n := len(writesTo(pc.recorded(), b))
	runProbeTimers(c, now)
	toB := writesTo(pc.recorded(), b)[n:]
	if len(toB) == 0 || string(toB[0].data[1:9]) != "cli-cid2" {
		t.Fatalf("setup: %d challenges to B after its identifier was retired, want some under cli-cid2", len(toB))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "cli-cid3" {
		t.Errorf("after C never answered: on %v under %q, ended with %v; want %v under cli-cid3, sent to no other address", c.peer, c.dcid, c.closeErr, a)
	}
	if s := stranded(c); len(s) != 0 {
		t.Errorf("identifiers %v serve no path and were never retired", s)
	}
}
