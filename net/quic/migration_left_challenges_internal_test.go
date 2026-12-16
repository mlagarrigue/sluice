package quic

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// ping has the client's next PING arrive from addr in a datagram of 60 bytes,
// and checks that the server then sends to addr.
func ping(t *testing.T, c *Conn, addr net.Addr, now time.Time) {
	t.Helper()
	rxFromNewAddress(c, addr, 60, true)
	if err := c.frames(spaceApplication, []byte{framePing}, now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, addr) {
		t.Fatalf("a non-probing packet from %v left the server sending to %v", addr, c.peer)
	}
}

// pingOn is ping on the socket pc, for that packet alone.
func pingOn(t *testing.T, c *Conn, pc net.PacketConn, addr net.Addr, now time.Time) {
	t.Helper()
	use := func(pc net.PacketConn) net.PacketConn {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := c.rxVia
		c.rxVia = pc
		return was
	}
	was := use(pc)
	ping(t, c, addr, now)
	use(was)
}

// answerOnce has the peer echo the challenge of the path in use.
func answerOnce(t *testing.T, c *Conn, now time.Time) {
	t.Helper()
	c.mu.Lock()
	data := c.pathProbe.data
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
}

// prove has the peer echo every challenge of the path in use: the one that
// proves its address and, when that was cut short, the full-size one that
// follows.
func prove(t *testing.T, c *Conn, now time.Time) {
	t.Helper()
	for {
		c.mu.Lock()
		pending := c.pathProbe.pending
		c.mu.Unlock()
		if !pending {
			return
		}
		answerOnce(t, c, now)
	}
}

// probeTimeout is the delay the path timers run on now.
func probeTimeout(c *Conn) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.probeIntervalLocked(0)
}

func fullSize(ws []recordedWrite) int {
	n := 0
	for _, w := range ws {
		if len(w.data) >= 1200 {
			n++
		}
	}
	return n
}

// spendChallenges has the client leave its proven address a and come back
// until the path it leaves is challenged no more, all at now.
func spendChallenges(t *testing.T, c *Conn, a net.Addr, now time.Time) {
	t.Helper()
	for i := range maxProvenChallengesPerPTO {
		ping(t, c, fakeFuzzAddr(fmt.Sprintf("spent:%d", i)), now)
		ping(t, c, a, now)
	}
}

// A peer that alternates between its validated address and new ones is
// followed each time, and draws maxProvenChallengesPerPTO challenges of 1200
// bytes toward the validated one per probe timeout, counted from the first,
// however often it alternates. Each move drew one.
func TestAlternatingAddressesDrawABoundedNumberOfChallengesPerPTO(t *testing.T) {
	const many = 40
	c, pc := newMigratableServer(t, "alt")
	a, start := fakeFuzzAddr("alt:peerA"), time.Now().Add(time.Hour)
	for period := range 3 {
		pto := probeTimeout(c)
		for _, at := range []struct {
			after        time.Duration
			rounds, want int
		}{
			{0, 1, 1},
			{pto / 2, 1, 1},
			{pto - 1, many, maxProvenChallengesPerPTO - 2},
		} {
			before := fullSize(writesTo(pc.recorded(), a))
			for i := range at.rounds {
				ping(t, c, fakeFuzzAddr(fmt.Sprintf("alt:%d-%v-%d", period, at.after, i)), start.Add(at.after))
				ping(t, c, a, start.Add(at.after))
			}
			if n := fullSize(writesTo(pc.recorded(), a)) - before; n != at.want {
				t.Errorf("probe timeout %d, %v after its first challenge: %d datagrams of 1200 bytes for %d alternations, want %d", period+1, at.after, n, at.rounds, at.want)
			}
		}
		start = start.Add(pto)
	}
}

// The same from the preferred socket: a packet there draws the server's own
// challenge (RFC 9000 §9.6.2), every move drops that probe, and the next
// packet drew another.
func TestAlternatingAddressesDrawABoundedNumberOfPreferredProbes(t *testing.T) {
	c, _ := newMigratableServer(t, "via")
	c.mu.Lock()
	c.dcid, c.peerCIDs = nil, []peerCID{{seq: 0, used: true}}
	c.mu.Unlock()
	pref := &recordingPC{addr: "via:preferred"}
	a, now := fakeFuzzAddr("via:peerA"), time.Now().Add(time.Hour)
	alternate := func() int {
		before := len(pref.recorded())
		for i := range 40 {
			pingOn(t, c, pref, a, now)
			ping(t, c, fakeFuzzAddr(fmt.Sprintf("via:%d", i)), now)
			ping(t, c, a, now)
		}
		return len(pref.recorded()) - before
	}
	for range 2 {
		if n := alternate(); n == 0 || n > maxProvenChallengesPerPTO {
			t.Errorf("%d challenges from the preferred socket in a probe timeout, want 1 to %d", n, maxProvenChallengesPerPTO)
		}
		now = now.Add(probeTimeout(c))
	}
}

// The two kinds share the bound, and only a challenge that leaves counts: a
// client that has issued no identifier for the preferred path draws none, and
// is probed there as soon as it has.
func TestThePreferredProbeSharesTheBound(t *testing.T) {
	for _, byMoves := range []bool{true, false} {
		t.Run(fmt.Sprintf("spent by moves %v", byMoves), func(t *testing.T) {
			c, _ := newMigratableServer(t, "share")
			a, pref, now := fakeFuzzAddr("share:peerA"), &recordingPC{addr: "share:preferred"}, time.Now().Add(time.Hour)
			want := 0
			if byMoves {
				spendChallenges(t, c, a, now)
			} else {
				want = 1
				for range maxProvenChallengesPerPTO {
					pingOn(t, c, pref, a, now)
				}
			}
			if n := len(pref.recorded()); n != 0 {
				t.Fatalf("setup: %d datagrams from the preferred socket", n)
			}
			issueCIDs(t, c, 0, now, 1)
			pingOn(t, c, pref, a, now)
			if n := len(pref.recorded()); n != want {
				t.Errorf("%d challenges from the preferred socket, want %d", n, want)
			}
			pingOn(t, c, pref, a, now.Add(probeTimeout(c)))
			if n := len(pref.recorded()); n != 1 {
				t.Errorf("%d challenges from the preferred socket a probe timeout later, want 1", n)
			}
		})
	}
}

// Someone off path who forwards copies of the client's packets can forward
// the challenge and its answer too, and have its own address validated. The
// client's next packet brings the connection back all the same, "move back
// to that path" (RFC 9000 §9.3.3), however many times that has happened in
// the probe timeout and whether or not the client had time to answer the
// challenge of its own address.
func TestTheClientIsFollowedBackFromAForwardersValidatedAddress(t *testing.T) {
	for _, answers := range []bool{true, false} {
		t.Run(fmt.Sprintf("client answers %v", answers), func(t *testing.T) {
			c, _ := newMigratableServer(t, "fwd")
			client, forwarder, now := fakeFuzzAddr("fwd:peerA"), fakeFuzzAddr("fwd:X"), time.Now().Add(time.Hour)
			for range 4 * maxProvenChallengesPerPTO {
				ping(t, c, forwarder, now)
				prove(t, c, now)
				ping(t, c, client, now)
				if answers {
					prove(t, c, now)
				}
			}
		})
	}
}

// Toward an address not validated the challenge is paid for by what that
// address sent (§8.1): it goes out with the bound spent.
func TestThePathLeftUnprovenIsChallengedWithTheBoundSpent(t *testing.T) {
	c, pc := newMigratableServer(t, "chain")
	a, b, now := fakeFuzzAddr("chain:peerA"), fakeFuzzAddr("chain:B"), time.Now().Add(time.Hour)
	spendChallenges(t, c, a, now)
	moveTo(t, c, b, 1200, now) // whose budget covers a second challenge
	before := challengesTo(t, pc, b)
	ping(t, c, fakeFuzzAddr("chain:C"), now)
	if n := challengesTo(t, pc, b) - before; n != 1 {
		t.Errorf("%d challenges to the unproven path left, want 1", n)
	}
}

// An address can be validated and its path not yet, when the challenge was
// cut short (§8.2.1). Left then, with the bound spent, it is challenged: the
// answer proves the path, and makes it the one to fall back to.
func TestThePathLeftOfUnprovenSizeIsChallengedWithTheBoundSpent(t *testing.T) {
	c, _ := newMigratableServer(t, "size")
	a, b, now := fakeFuzzAddr("size:peerA"), fakeFuzzAddr("size:B"), time.Now().Add(time.Hour)
	spendChallenges(t, c, a, now)
	ping(t, c, b, now)
	answerOnce(t, c, now)
	c.mu.Lock()
	addressOnly := !c.amplActive && c.pathUnprovenLocked()
	c.mu.Unlock()
	if !addressOnly {
		t.Fatal("setup: want the address of B proven and its full size not")
	}
	ping(t, c, fakeFuzzAddr("size:copy"), now)
	c.mu.Lock()
	data := c.pathProbe.oldData
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	runProbeTimers(c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, b) {
		t.Errorf("the new path given up, the server sends to %v, want %v", c.peer, b)
	}
}

// Past the bound, a move that copied packets forged while the client is
// silent is undone as any other, when the new path does not validate
// (§9.3.2): toward the path left, not an earlier one.
func TestAPathLeftUnchallengedIsTheOneToFallBackTo(t *testing.T) {
	c, pc := newMigratableServer(t, "silent")
	a, b, now := fakeFuzzAddr("silent:peerA"), fakeFuzzAddr("silent:B"), time.Now().Add(time.Hour)
	spendChallenges(t, c, a, now)
	ping(t, c, b, now)
	prove(t, c, now)
	before := challengesTo(t, pc, b)
	ping(t, c, fakeFuzzAddr("silent:copy"), now)
	runProbeTimers(c, now)
	if n := challengesTo(t, pc, b) - before; n != 0 {
		t.Errorf("%d challenges to the path left past the bound, want none, then or from the timers", n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, b) || c.closeErr != nil {
		t.Errorf("the new path given up, the server sends to %v (closed: %v), want %v", c.peer, c.closeErr, b)
	}
}

// The path left unchallenged takes the place of the one left before it. An
// address left unproven, its §8.1 budget spent, and proven since would
// otherwise stay under that budget, and the client's probe from there go
// unanswered.
func TestAProbeFromAPathLeftUnchallengedIsAnswered(t *testing.T) {
	c, pc := newMigratableServer(t, "stale")
	a, b, now := fakeFuzzAddr("stale:peerA"), fakeFuzzAddr("stale:B"), time.Now().Add(time.Hour)
	spendChallenges(t, c, a, now)
	ping(t, c, b, now)
	ping(t, c, fakeFuzzAddr("stale:C"), now) // B left unproven, its 180 bytes spent
	prove(t, c, now)
	ping(t, c, b, now)
	prove(t, c, now)
	ping(t, c, fakeFuzzAddr("stale:D"), now)
	prove(t, c, now)
	before := len(writesTo(pc.recorded(), b))
	rxFromNewAddress(c, b, 1200, true)
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), "12345678"...), now); err != nil {
		t.Fatal(err)
	}
	if n := len(writesTo(pc.recorded(), b)) - before; n == 0 {
		t.Error("the client's probe from the path left drew no answer")
	}
}

// Moves to paths that each validate need one spare identifier at most,
// challenged or not: the one left is retired as soon as the new path
// answers, which is what brings the next, and no timer stays armed.
func TestMovesPastTheBoundNeedOneSpareIdentifier(t *testing.T) {
	c, pc := newMigratableServer(t, "pair")
	left, now := net.Addr(fakeFuzzAddr("pair:peerA")), time.Now().Add(time.Hour)
	for i := range uint64(2 * maxProvenChallengesPerPTO) {
		issueCIDs(t, c, 0, now, i+1)
		to := fakeFuzzAddr(fmt.Sprintf("pair:to%d", i))
		before := challengesTo(t, pc, left)
		rxFromNewAddress(c, to, 1200, true)
		c.mu.Lock()
		c.rxLocalCIDSeq = i + 1
		c.mu.Unlock()
		if err := c.frames(spaceApplication, []byte{framePing}, now); err != nil {
			t.Fatal(err)
		}
		want := 0
		if i < maxProvenChallengesPerPTO {
			want = 1
		}
		if n := challengesTo(t, pc, left) - before; n != want {
			t.Errorf("move %d: %d challenges to the path left, want %d", i+1, n, want)
		}
		prove(t, c, now)
		c.mu.Lock()
		if !sameAddr(c.peer, to) || c.pathUnprovenLocked() || !retired(c, i) || !c.pathProbeDeadlineLocked(now).IsZero() {
			t.Errorf("move %d: at %v, unproven %v, identifier %d retired %v; want %v, proven, retired, and no timer armed", i+1, c.peer, c.pathUnprovenLocked(), i, retired(c, i), to)
		}
		c.mu.Unlock()
		left = to
	}
}
