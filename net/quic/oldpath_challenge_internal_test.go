package quic

import (
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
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

// leaveForValidated has the client of a server on A move to C, validated
// beforehand, and returns the two addresses.
func leaveForValidated(t *testing.T, c *Conn, name string, now time.Time) (a, to net.Addr) {
	t.Helper()
	a, to = fakeFuzzAddr(name+":peerA"), fakeFuzzAddr(name+":peerC")
	issueCIDs(t, c, 0, now, 1, 2, 3)
	validateBeforeMove(t, c, to, now)
	moveTo(t, c, to, 1200, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.amplActive || c.pathProbe.pending || !c.pathProbe.oldPending {
		t.Fatalf("setup: C limited %v, probed %v, A challenged %v; want only the last", c.amplActive, c.pathProbe.pending, c.pathProbe.oldPending)
	}
	return a, to
}

// RFC 9000 §9.3.3: an endpoint "MUST validate the previously active path",
// and "if the path is no longer viable, the validation attempt will time
// out and fail". A move to a validated address leaves no probe of the path
// in use: the challenge of the path left runs on a deadline of its own,
// resent as often as any, then given up with the identifier it went under,
// and no later probe revives it.
func TestThePathLeftTimesOutWithoutAProbeOfThePathInUse(t *testing.T) {
	c, pc := newMigratableServer(t, "old-timer")
	now := time.Now()
	a, to := leaveForValidated(t, c, "old-timer", now)
	now = runProbeTimers(c, now)
	toA := writesTo(pc.recorded(), a)
	if len(toA) != 1+pathProbeMaxRetransmits {
		t.Errorf("%d challenges to the address left, want %d", len(toA), 1+pathProbeMaxRetransmits)
	}
	for _, w := range toA {
		if got := string(w.data[1:9]); got != "peercid0" {
			t.Errorf("a challenge to the address left went under %q, want peercid0, its own", got)
		}
	}
	c.mu.Lock()
	if s := stranded(c); c.pathProbe.oldPending || len(s) != 0 {
		t.Errorf("after the last resend: challenge pending %v, identifiers %v neither in use nor retired", c.pathProbe.oldPending, s)
	}
	// Another probe, from the preferred socket, long after.
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = to, &recordingPC{addr: "old-timer:preferred"}, 1200, true
	c.mu.Unlock()
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), now); err != nil {
		t.Fatal(err)
	}
	runProbeTimers(c, now)
	if n := len(writesTo(pc.recorded(), a)) - len(toA); n != 0 {
		t.Errorf("%d datagrams left for the address left on the timer of another probe", n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := stranded(c); len(s) != 0 {
		t.Errorf("identifiers %v serve no path and were never retired", s)
	}
}

// The first challenge of the path left is lost and the second answered: the
// path is validated, its identifier retired, and nothing more goes there. An
// answer to the preferred socket's probe meanwhile says nothing of the path
// left and ends neither.
func TestThePathLeftIsValidatedByItsResentChallenge(t *testing.T) {
	c, pc := newMigratableServer(t, "old-answer")
	now := time.Now()
	a, to := leaveForValidated(t, c, "old-answer", now)
	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = to, &recordingPC{addr: "old-answer:preferred"}, 1200, true
	c.mu.Unlock()
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.rxVia = nil
	preferred, first := c.pathProbe.data, c.pathProbe.oldData
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(preferred), now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	c.mu.Lock()
	next := c.pathProbeDeadlineLocked(now)
	second, pending := c.pathProbe.oldData, c.pathProbe.oldPending
	c.mu.Unlock()
	if !pending || second == first || next.IsZero() {
		t.Fatalf("the lost challenge: pending %v, renewed %v, next deadline %v; want it resent, and another deadline", pending, second != first, next)
	}
	if err := c.frames(spaceApplication, pathResponse(second), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	if c.pathProbe.oldPending || !retired(c, 0) {
		t.Errorf("after the answer: challenge pending %v, identifier 0 retired %v; want it ended and retired", c.pathProbe.oldPending, retired(c, 0))
	}
	c.mu.Unlock()
	n := len(writesTo(pc.recorded(), a))
	runProbeTimers(c, now)
	if got := len(writesTo(pc.recorded(), a)); n != 2 || got != n {
		t.Errorf("%d challenges to the address left at the answer, %d after; want 2 and no more", n, got)
	}
}

// An unproven path left keeps its own amplification books (RFC 9000 §8.1)
// for the deadline of its challenge: never more than three times what it
// sent, whatever the resends.
func TestTheDeadlineOfAnUnprovenPathLeftStaysWithinItsBudget(t *testing.T) {
	for _, size := range []int{40, 300, 600, 1200} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			c, pc := newMigratableServer(t, "old-budget")
			b, to := fakeFuzzAddr("old-budget:peerB"), fakeFuzzAddr("old-budget:peerC")
			now := time.Now()
			issueCIDs(t, c, 0, now, 1, 2, 3)
			moveTo(t, c, b, size, now)
			validateBeforeMove(t, c, to, now)
			moveTo(t, c, to, 1200, now)
			runProbeTimers(c, now)
			total := 0
			for _, w := range writesTo(pc.recorded(), b) {
				total += len(w.data)
			}
			if total == 0 || total > 3*size {
				t.Errorf("%d bytes left for an unproven address that sent %d, want some, at most %d", total, size, 3*size)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.pathProbe.oldPending || !sameAddr(c.peer, to) || c.closeErr != nil {
				t.Errorf("challenge pending %v, on %v, ended with %v; want it given up and the connection on C", c.pathProbe.oldPending, c.peer, c.closeErr)
			}
			if s := stranded(c); len(s) != 0 {
				t.Errorf("identifiers %v serve no path and were never retired", s)
			}
		})
	}
}

// RFC 9000 §9.3.3: "In response to an apparent migration, endpoints MUST
// validate the previously active path using a PATH_CHALLENGE frame". A
// migration forged to an address validated beforehand is no less apparent:
// the address left is challenged with the move, at full size and under its
// own identifier.
func TestAMoveToAValidatedAddressChallengesTheAddressLeft(t *testing.T) {
	c, pc := newMigratableServer(t, "old-prevalidated")
	now := time.Now()
	a, to := fakeFuzzAddr("old-prevalidated:peerA"), fakeFuzzAddr("old-prevalidated:peerC")
	issueCIDs(t, c, 0, now, 1)
	validateBeforeMove(t, c, to, now)
	if n := challengesTo(t, pc, a); n != 0 {
		t.Fatalf("setup: %d challenges to the address in use before the move", n)
	}
	moveTo(t, c, to, 1200, now)
	if n := challengesTo(t, pc, a); n != 1 {
		t.Fatalf("%d challenges to the address left with the move, want 1", n)
	}
	if w := writesTo(pc.recorded(), a)[0].data; len(w) < 1200 || string(w[1:9]) != "peercid0" {
		t.Errorf("the address left was challenged in %d bytes under %q, want at least 1200 under peercid0", len(w), w[1:9])
	}
}
