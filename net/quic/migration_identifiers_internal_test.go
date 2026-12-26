package quic

import (
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// What keeps an identifier of the peer, and what retires it: RFC 9000
// §5.1.2 has it retired once no path uses it, §9.3.2 has a failed migration
// return to the last validated path, which takes that path's identifier.

// challengeOnPreferred has the client's PATH_CHALLENGE arrive on the socket
// pref from the address the server sends to, and returns the data of the
// server's own probe from there (RFC 9000 §9.6.2).
func challengeOnPreferred(t *testing.T, c *Conn, pref *recordingPC, now time.Time) [8]byte {
	t.Helper()
	c.mu.Lock()
	c.rxFrom, c.rxVia, c.rxDatagramLen, c.rxHighest = c.peer, pref, 1200, true
	c.mu.Unlock()
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pathProbe.pending || c.pathProbe.via != pref {
		t.Fatal("setup: no probe from the preferred socket")
	}
	return c.pathProbe.data
}

// RFC 9000 §9.3.2: "an endpoint MUST revert to using the last validated
// peer address when validation of a new peer address fails". Packets of a
// client that never left A, copied and forwarded from several addresses
// ahead of the genuine ones, leave the identifier A was reached under
// alone, however many: the client's next packet brings the server back.
func TestPacketsCopiedFromSeveralAddressesDoNotEndTheConnection(t *testing.T) {
	for n := 1; n <= 3; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			c, _ := newMigratableServer(t, "copied")
			issueCIDs(t, c, 0, time.Now(), 1, 2, 3)
			for _, v := range []fakeFuzzAddr{"copied:V1", "copied:V2", "copied:V3"}[:n] {
				if !moveFrom(t, c, v, 0) {
					t.Fatalf("setup: the server did not follow the copy from %v", v)
				}
			}
			back := moveFrom(t, c, "copied:peerA", 0)
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.closeErr != nil || !back || string(c.dcid) != "peercid0" {
				t.Fatalf("after the client's own packet: on %v under %q, ended with %v; want copied:peerA under peercid0", c.peer, c.dcid, c.closeErr)
			}
			if s := stranded(c); len(s) != 0 {
				t.Errorf("identifiers %v serve no path and were never retired", s)
			}
		})
	}
}

// A moves to B, then a NAT rebinding without a spare takes B's identifier to
// C. B answers its challenge and becomes the path to return to, so the
// identifier of A serves nothing: it is retired, the client replaces it, and
// its next move finds an identifier to be followed under. Kept, it held one
// of the two places of the client's limit for good.
func TestAPathProvenAfterwardsReleasesTheIdentifierOfTheOneBefore(t *testing.T) {
	c, _ := newMigratableServer(t, "shared")
	now := time.Now()
	c.mu.Lock()
	c.params.ActiveConnIDLimit = 2
	c.mu.Unlock()
	issueCIDs(t, c, 0, now, 1)
	if !moveFrom(t, c, "shared:B", 1) || !moveFrom(t, c, "shared:C", 1) {
		t.Fatal("setup: the server did not follow its client to B, then C")
	}
	c.mu.Lock()
	old, shared := c.pathProbe.oldData, c.currentPeerSeq == 1 && c.pathProbe.oldSeq == 1
	c.mu.Unlock()
	if !shared {
		t.Fatal("setup: B and C do not share their identifier")
	}
	if err := c.frames(spaceApplication, pathResponse(old), now); err != nil {
		t.Fatal(err)
	}
	now = runProbeTimers(c, now)
	c.mu.Lock()
	peer, current, closeErr := c.peer, c.currentPeerSeq, c.closeErr
	if !retired(c, 0) {
		t.Errorf("identifiers %v serve no path and were never retired", stranded(c))
	}
	c.mu.Unlock()
	if !sameAddr(peer, fakeFuzzAddr("shared:B")) || current != 1 || closeErr != nil {
		t.Fatalf("after C never answered, on %v under identifier %d, ended with %v; want B under 1", peer, current, closeErr)
	}
	issueCIDs(t, c, 0, now, 2) // the replacement
	if !moveFrom(t, c, "shared:D", 2) {
		t.Error("with the replacement issued, the server does not follow its client to D")
	}
}

// RFC 9000 §9.5: "an endpoint MUST NOT reuse a connection ID when sending
// to more than one destination address". A move to the preferred socket
// leaves the path the connection came from still challenged (§9.3.3), and
// that challenge its identifier: retired, each resend took a fresh one.
func TestAMoveToThePreferredSocketKeepsTheIdentifierOfTheChallengedPath(t *testing.T) {
	c, pc := newMigratableServer(t, "pref-old")
	now := time.Now()
	a, _ := leaveForValidated(t, c, "pref-old", now)
	pref := &recordingPC{addr: "pref-old:preferred"}
	data := challengeOnPreferred(t, c, pref, now)
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	c.maybeMigrate([]Frame{{Type: framePing}}, now)
	c.mu.Lock()
	moved, pending := c.pc == pref, c.pathProbe.oldPending
	c.mu.Unlock()
	if !moved || !pending {
		t.Fatalf("setup: on the preferred socket %v, A challenged %v; want both", moved, pending)
	}
	runProbeTimers(c, now)
	toA := append(writesTo(pc.recorded(), a), writesTo(pref.recorded(), a)...)
	if len(toA) != 1+pathProbeMaxRetransmits {
		t.Errorf("%d challenges to the address left, want %d", len(toA), 1+pathProbeMaxRetransmits)
	}
	for _, w := range toA {
		if got := string(w.data[1:9]); got != "peercid0" {
			t.Errorf("a challenge to the address left went under %q, want peercid0, its own", got)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := stranded(c); len(s) != 0 {
		t.Errorf("after the last resend, identifiers %v serve no path and were never retired", s)
	}
}

// RFC 9000 §8.2.1: an answer to a challenge cut short by the amplification
// limit validates the address, not the path MTU, and a second validation at
// full size follows. Until it ends the path is unproven: its failure
// returns to the last validated path, whose identifier is still there.
func TestAnAnswerToAShortChallengeKeepsTheIdentifierOfTheFallback(t *testing.T) {
	c, _ := newMigratableServer(t, "short")
	now := time.Now()
	issueCIDs(t, c, 0, now, 1)
	moveTo(t, c, fakeFuzzAddr("short:peerB"), 40, now)
	c.mu.Lock()
	data, full := c.pathProbe.data, c.pathProbe.full
	c.mu.Unlock()
	if full {
		t.Fatal("setup: the first challenge left at full size")
	}
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	if retired(c, 0) {
		t.Error("the identifier of the validated path was retired while the new one is unproven")
	}
	c.mu.Unlock()
	runProbeTimers(c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := fakeFuzzAddr("short:peerA"); c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "peercid0" {
		t.Errorf("after the full-size validation failed: on %v under %q, ended with %v; want %v under peercid0", c.peer, c.dcid, c.closeErr, a)
	}
	if s := stranded(c); len(s) != 0 {
		t.Errorf("identifiers %v serve no path and were never retired", s)
	}
}

// A retirement the bound on the control queue's refuses (queueRetireLocked)
// is not lost: the next path that ends retires the identifier.
func TestARetirementRefusedByTheBoundIsMadeLater(t *testing.T) {
	c := abandonedSetup(t, "refused")
	probeFrom(t, c, "refused:B", 1)
	probeFrom(t, c, "refused:C", 2)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.controlRetires = []uint64{90, 91, 92, 93, 94, 95, 96, 97}
	c.reclaimAnsweredLocked()
	if s := stranded(c); !slices.Equal(s, []uint64{1, 2}) {
		t.Fatalf("setup: identifiers %v kept past the bound, want [1 2]", s)
	}
	c.controlRetires = nil
	c.reclaimAnsweredLocked()
	if !retired(c, 1) || !retired(c, 2) {
		t.Errorf("identifiers %v still pooled once the queue drained", stranded(c))
	}
}

// An identifier whose retirement the bound refused stays pooled, sent to an
// address answered and held by nothing. When a Retire Prior To takes the one
// the path in use goes under (RFC 9000 §5.1.2: "the peer MUST stop using the
// corresponding connection IDs"), that path moves to one never used if any is
// left (§9.5: "a value that has not been used on another path"). Failing
// that it takes the refused one before one another path holds, which would
// end that path, and it takes the refused one when nothing else is left.
func TestARetirePriorToTakesARefusedRetirementOnlyWhenNoFreshOneIsLeft(t *testing.T) {
	for _, tc := range []struct {
		name   string
		probes uint64   // addresses answered, under sequences 1 to probes
		forget []uint64 // the sequences whose address is forgotten while the queue is full
		seq    uint64   // the NEW_CONNECTION_ID that retires sequence 0, in use
		retire uint64
		want   uint64
	}{
		{"one never used is left", 2, []uint64{1}, 4, 1, 3},
		{"only used ones are left", 3, []uint64{3}, 3, 1, 3},
		{"it is the last one left", 3, []uint64{1, 2, 3}, 3, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := abandonedSetup(t, "refused-rpt")
			for seq := uint64(1); seq <= tc.probes; seq++ {
				probeFrom(t, c, fakeFuzzAddr("refused-rpt:"+strconv.FormatUint(seq, 10)), seq)
			}
			c.mu.Lock()
			c.controlRetires = []uint64{90, 91, 92, 93, 94, 95, 96, 97}
			for _, seq := range tc.forget {
				c.answered = slices.DeleteFunc(c.answered, func(a answeredPath) bool {
					s, ok := seqOf(c, a.cid)
					return ok && s == seq
				})
				c.retireUnusedPeerCIDsLocked()
			}
			for _, seq := range tc.forget {
				if s, ok := seqOf(c, fmt.Appendf(nil, "cli-cid%d", seq)); !ok || s != seq {
					t.Fatalf("setup: sequence %d left the pool past the bound", seq)
				}
			}
			c.controlRetires = nil // drained: the forced retirements fit
			held := len(c.answered)
			c.mu.Unlock()

			if err := c.frames(spaceApplication, peerCIDFrame(tc.seq, tc.retire), time.Now()); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if want := fmt.Sprintf("cli-cid%d", tc.want); c.currentPeerSeq != tc.want || string(c.dcid) != want {
				t.Errorf("the path in use went under sequence %d (%q), want %d (%q); pool %v",
					c.currentPeerSeq, c.dcid, tc.want, want, c.peerCIDs)
			}
			if len(c.answered) != held {
				t.Errorf("%d addresses answered kept their identifier, want %d: the move ended a path that held one",
					len(c.answered), held)
			}
		})
	}
}

// RFC 9000 §9.5: "an endpoint MUST NOT reuse a connection ID when sending
// to more than one destination address", but for a NAT rebinding, which the
// identifier of this end a packet names tells apart. A return to the
// validated path returns to the one that path named: the address given up,
// probed again under the identifier it always named, is then no rebinding of
// the path in use and is answered under an identifier of its own.
func TestAfterARevertTheAddressGivenUpIsAnsweredUnderItsOwnIdentifier(t *testing.T) {
	for _, tc := range []struct {
		name string
		// provesB has the client move on to C, and B answer its challenge:
		// the server returns to B, not A.
		provesB      bool
		back, failed fakeFuzzAddr
		backUnder    string
		failedNames  uint64
		fresh        string // the first identifier no address was sent to
	}{
		{"to the path validated before the move", false, "revert-id:peerA", "revert-id:B", "peercid0", 1, "cli-cid2"},
		{"to the path left, proven since", true, "revert-id:B", "revert-id:C", "cli-cid1", 2, "cli-cid3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, pc := newMigratableServer(t, "revert-id")
			now := time.Now()
			issueCIDs(t, c, 0, now, 1, 2, 3)
			if !moveFrom(t, c, "revert-id:B", 1) {
				t.Fatal("setup: the server did not follow its client to B")
			}
			if tc.provesB {
				if !moveFrom(t, c, "revert-id:C", 2) {
					t.Fatal("setup: the server did not follow its client to C")
				}
				c.mu.Lock()
				old := c.pathProbe.oldData
				c.mu.Unlock()
				if err := c.frames(spaceApplication, pathResponse(old), now); err != nil {
					t.Fatal(err)
				}
			}
			runProbeTimers(c, now)
			c.mu.Lock()
			peer, dcid := c.peer, string(c.dcid)
			c.mu.Unlock()
			if !sameAddr(peer, tc.back) || dcid != tc.backUnder {
				t.Fatalf("setup: after the validation failed, on %v under %q; want %v under %q", peer, dcid, tc.back, tc.backUnder)
			}
			n := len(writesTo(pc.recorded(), tc.failed))
			probeFrom(t, c, tc.failed, tc.failedNames)
			answers := writesTo(pc.recorded(), tc.failed)[n:]
			if len(answers) == 0 {
				t.Fatal("the challenge of the address given up was not answered")
			}
			for _, w := range answers {
				if got := string(w.data[1:9]); got != tc.fresh {
					t.Errorf("the address given up was answered under %q, want %q, sent to no address", got, tc.fresh)
				}
			}
			if tc.provesB {
				// Nor is A's, two moves behind, a rebinding of B.
				issueCIDs(t, c, 0, now, 4)
				a := fakeFuzzAddr("revert-id:peerA")
				n := len(writesTo(pc.recorded(), a))
				probeFrom(t, c, a, 0)
				if w := writesTo(pc.recorded(), a)[n:]; len(w) != 1 || string(w[0].data[1:9]) != "cli-cid4" {
					t.Errorf("A's challenge drew %d answers, want one under cli-cid4, sent to no address", len(w))
				}
			}
		})
	}
}

// The packet that brings the server back to the validated path may name
// another identifier than that path did before (RFC 9000 §5.1.2: "An endpoint
// can change the connection ID it uses for a peer to another available one at
// any time"). The path's is then the packet's: a NAT rebinding right after
// names it too, and is followed without a spare (§9.5).
func TestAReturnUnderARotatedIdentifierIsThePathsFromThen(t *testing.T) {
	c, _ := newMigratableServer(t, "rotated")
	issueCIDs(t, c, 0, time.Now(), 1)
	if !moveFrom(t, c, "rotated:B", 1) || !moveFrom(t, c, "rotated:peerA", 2) {
		t.Fatal("setup: the server did not follow its client to B and back")
	}
	if !moveFrom(t, c, "rotated:nat", 2) {
		t.Error("a rebinding of the path in use, under the identifier that path last named, was not followed")
	}
}

// RFC 9000 §5.1.2: a peer may "replace all active connection IDs" at once,
// with a NEW_CONNECTION_ID per identifier in one datagram. The first leaves
// this end one, for the path in use: a server probing from its preferred
// socket on a path still unproven has none for that probe, which says
// nothing of the path. Its validation goes on, and when it fails the
// replacements that followed serve the return to the validated one (§9.3.2).
func TestReplacingEveryIdentifierDoesNotEndAnUnprovenMigration(t *testing.T) {
	c, pc := newMigratableServer(t, "replace")
	now := time.Now()
	b := fakeFuzzAddr("replace:B")
	issueCIDs(t, c, 0, now, 1, 2)
	moveTo(t, c, b, 1200, now)
	challengeOnPreferred(t, c, &recordingPC{addr: "replace:preferred"}, now)
	n := challengesTo(t, pc, b)
	if err := c.frames(spaceApplication, slices.Concat(
		ncidFrame(3, 3, []byte("cli-cid3"), make([]byte, 16)),
		ncidFrame(4, 3, []byte("cli-cid4"), make([]byte, 16)),
	), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	peer, closeErr := c.peer, c.closeErr
	c.mu.Unlock()
	if closeErr != nil || !sameAddr(peer, b) {
		t.Fatalf("after the replacement: on %v, ended with %v; want still on %v", peer, closeErr, b)
	}
	if got := challengesTo(t, pc, b) - n; got != 1 {
		t.Errorf("%d challenges to the path in use once the preferred socket's was given up, want 1", got)
	}
	runProbeTimers(c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := fakeFuzzAddr("replace:peerA"); c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "cli-cid4" {
		t.Errorf("after B never answered: on %v under %q, ended with %v; want %v under cli-cid4", c.peer, c.dcid, c.closeErr, a)
	}
	if s := stranded(c); len(s) != 0 {
		t.Errorf("identifiers %v serve no path and were never retired", s)
	}
}

// The same replacement on a path proven: the probe of the preferred socket
// ends for want of an identifier, and the path in use has nothing to prove.
func TestReplacingEveryIdentifierLeavesAProvenPathAlone(t *testing.T) {
	c, pc := newMigratableServer(t, "replace-proven")
	now := time.Now()
	probeFromPreferred(t, c, "replace-proven", now)
	issueCIDs(t, c, 4, now, 4)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pathProbe.pending || c.pathProbe.via != nil || string(c.dcid) != "cli-cid4" {
		t.Errorf("after the replacement: a probe pending %v, under %q; want none, under cli-cid4", c.pathProbe.pending, c.dcid)
	}
	if n := challengesTo(t, pc, c.peer); n != 0 {
		t.Errorf("%d challenges to a path in use already proven", n)
	}
}

// Past the addresses a server remembers answering (maxAnsweredPaths), the
// oldest one's identifier is retired: nothing is sent under it again.
func TestTheOldestAddressAnsweredGivesItsIdentifierBack(t *testing.T) {
	c, _ := newMigratableServer(t, "oldest")
	c.mu.Lock()
	c.params.ActiveConnIDLimit = maxAnsweredPaths + 2
	c.mu.Unlock()
	for seq := uint64(1); seq <= maxAnsweredPaths+1; seq++ {
		issuePeerCID(t, c, seq)
		if got := retiredSeqs(t, c); len(got) != 0 {
			t.Fatalf("identifiers %v retired with %d addresses answered, want none", got, seq-1)
		}
		probeFrom(t, c, fakeFuzzAddr("oldest:"+strconv.FormatUint(seq, 10)), seq)
	}
	if got := retiredSeqs(t, c); !slices.Equal(got, []uint64{1}) {
		t.Errorf("identifiers %v retired once one address more was answered, want [1]", got)
	}
}

// A client that Rebinds while it probes the server's preferred address holds
// four identifiers: the one of the path left, until the new one is proven,
// the new path's, the preferred address's, and one answering the server's
// own challenge from there. The preferred address answering ends the first
// two at once (RFC 9000 §9.6.3).
func TestARebindHoldsTheIdentifierOfEachPathStillProbed(t *testing.T) {
	c := newConn(&recordingPC{addr: "hold:first"}, fakeFuzzAddr("hold:peer"), []byte("peercid0"), []byte("selfcid0"), true, DefaultConfig())
	defer c.Close()
	c.pinPeerSCID([]byte("peercid0"))
	installAppSealer(t, c)
	c.mu.Lock()
	c.handshakeConfirmed = true
	c.params.ActiveConnIDLimit = 5
	c.mu.Unlock()
	now := time.Now()
	issueCIDs(t, c, 1, now, 2, 1, 3, 4, 5) // sequence 0 gone: the path in use goes under 2
	preferred := fakeFuzzAddr("hold:preferred")
	c.mu.Lock()
	c.preferred = preferred
	c.probePreferredAddressLocked(now)
	c.mu.Unlock()
	if err := c.Rebind(&recordingPC{addr: "hold:second"}); err != nil {
		t.Fatal(err)
	}
	probeFrom(t, c, preferred, 7)
	c.mu.Lock()
	data, gone := c.preferredCandidate.data, slices.Clone(c.peerRetiredSelf)
	c.mu.Unlock()
	if !slices.Equal(gone, []uint64{1}) {
		t.Fatalf("after the Rebind, identifiers %v retired, want [1], the one of the probe from the old socket", gone)
	}
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameAddr(c.peer, preferred) || c.currentPeerSeq != 4 || !retired(c, 2) || !retired(c, 3) || retired(c, 5) {
		t.Errorf("after the preferred address answered: on %v under identifier %d, pool %v; want %v under 4, with 5 alone beside it", c.peer, c.currentPeerSeq, c.peerCIDs, preferred)
	}
}

// A move to the preferred socket waits for its probe's answer and for the
// client's data there (RFC 9000 §9.6.2), in either order. Whichever comes
// last retires the identifier of the socket left.
func TestAMoveToThePreferredSocketRetiresTheIdentifierLeftInEitherOrder(t *testing.T) {
	for _, answerFirst := range []bool{true, false} {
		t.Run("answer first "+strconv.FormatBool(answerFirst), func(t *testing.T) {
			c, _ := newMigratableServer(t, "pref-order")
			now := time.Now()
			pref := &recordingPC{addr: "pref-order:preferred"}
			issueCIDs(t, c, 0, now, 1, 2)
			data := challengeOnPreferred(t, c, pref, now)
			answer := func() {
				if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
					t.Fatal(err)
				}
			}
			move := func() { c.maybeMigrate([]Frame{{Type: framePing}}, now) }
			first, last := move, answer
			if answerFirst {
				first, last = answer, move
			}
			first()
			if got := retiredSeqs(t, c); len(got) != 0 {
				t.Fatalf("identifiers %v retired before the move, want none", got)
			}
			last()
			c.mu.Lock()
			moved := c.pc == pref
			c.mu.Unlock()
			if got := retiredSeqs(t, c); !moved || !slices.Equal(got, []uint64{0}) {
				t.Errorf("moved %v, identifiers %v retired; want the move and [0], the one of the socket left", moved, got)
			}
		})
	}
}

// A challenge cut short may be the preferred socket's: its answer
// moves the server there (RFC 9000 §9.6.2) and starts the validation at full
// size on that path, which falls back like any other when it fails.
func TestAShortAnswerOnThePreferredSocketKeepsTheIdentifierOfTheFallback(t *testing.T) {
	c, _ := newMigratableServer(t, "short-pref")
	now := time.Now()
	b, pref := fakeFuzzAddr("short-pref:peerB"), &recordingPC{addr: "short-pref:preferred"}
	issueCIDs(t, c, 0, now, 1, 2)
	moveTo(t, c, b, 300, now)
	challengeOnPreferred(t, c, pref, now)
	now = now.Add(time.Hour)
	c.mu.Lock()
	c.amplRecv += 300 // more from B: room for a resend of at most 900 bytes
	c.pathProbeDeadlineLocked(now)
	c.mu.Unlock()
	sent := writesTo(pref.recorded(), b)
	last := sent[len(sent)-1].data
	probe := openShort(t, last, 8)
	if len(last) >= 1200 || len(probe) != 1 || probe[0].Type != framePathChallenge {
		t.Fatalf("setup: the resend left in %d bytes with %d frames, want a PATH_CHALLENGE cut short", len(last), len(probe))
	}
	c.maybeMigrate([]Frame{{Type: framePing}}, now) // still from B on the preferred socket
	if err := c.frames(spaceApplication, pathResponse([8]byte(probe[0].Data)), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	moved, unproven, gone := c.pc == pref, c.pathUnprovenLocked(), retired(c, 0)
	c.mu.Unlock()
	if !moved || !unproven {
		t.Fatalf("setup: moved to the preferred socket %v, its validation under way %v; want both", moved, unproven)
	}
	if gone {
		t.Error("the identifier of the validated path was retired while the new one is unproven")
	}
	runProbeTimers(c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := fakeFuzzAddr("short-pref:peerA"); c.closeErr != nil || !sameAddr(c.peer, a) || string(c.dcid) != "peercid0" {
		t.Errorf("after the full-size validation failed: on %v under %q, ended with %v; want %v under peercid0", c.peer, c.dcid, c.closeErr, a)
	}
	if s := stranded(c); len(s) != 0 {
		t.Errorf("identifiers %v serve no path and were never retired", s)
	}
}

// answeredOnPreferred is a server whose probe from its preferred socket the
// client answered, having missed the first datagram from there: the answer to
// its own challenge.
func answeredOnPreferred(t *testing.T, name string, limit uint64) (*Conn, *recordingPC) {
	t.Helper()
	c, _ := limited(t, name, limit)
	pref := &recordingPC{addr: fakeFuzzAddr(name + ":preferred")}
	now := time.Now()
	challengeOnPreferred(t, c, pref, now)
	c.mu.Lock()
	c.pathProbeDeadlineLocked(now.Add(time.Hour)) // the server's challenge again, alone
	data := c.pathProbe.data
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pathProbe.via != pref || !c.pathProbe.viaValidated || c.pathProbe.pending {
		t.Fatal("setup: the preferred socket's path is not validated")
	}
	return c, pref
}

// RFC 9000 §8.2.2: "an endpoint MUST respond" to a PATH_CHALLENGE. The
// preferred socket's path has its identifier already, so a challenge the
// client repeats there is answered though none is unused, and the client's
// first data there moves the server (§9.6.2).
func TestARepeatedChallengeOnThePreferredSocketNeedsNoUnusedIdentifier(t *testing.T) {
	c, pref := answeredOnPreferred(t, "pref-again", 2)
	n := len(pref.recorded())
	if err := c.frames(spaceApplication, append(varint.Append(nil, framePathChallenge), 8, 7, 6, 5, 4, 3, 2, 1), time.Now()); err != nil {
		t.Fatal(err)
	}
	answers := pref.recorded()[n:]
	if len(answers) != 1 || string(answers[0].data[1:9]) != "cli-cid1" {
		t.Fatalf("%d datagrams answer the repeated challenge, want one, under cli-cid1", len(answers))
	}
	if f := openShort(t, answers[0].data, 8); len(f) != 1 || f[0].Type != framePathResponse {
		t.Errorf("the answer carries %d frames, want the PATH_RESPONSE alone: the path is validated", len(f))
	}
	c.maybeMigrate([]Frame{{Type: framePing}}, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pc != pref || string(c.dcid) != "cli-cid1" {
		t.Errorf("after the client's data there: on the preferred socket %v under %q, want it under cli-cid1", c.pc == pref, c.dcid)
	}
}

// RFC 9000 §5.1.2: an identifier is retired once its path is not "actively"
// used. A validated path from the preferred socket that the client never
// moved to gives its identifier back when a move elsewhere finds none: a
// client with a single spare could issue no other, and was never followed.
func TestAnUnusedPreferredPathGivesItsIdentifierToAMove(t *testing.T) {
	for _, limit := range []uint64{2, 3} {
		t.Run(strconv.FormatUint(limit, 10), func(t *testing.T) {
			c, _ := answeredOnPreferred(t, "pref-idle", limit)
			if limit == 3 {
				probeFrom(t, c, "pref-idle:X", 2) // holds the other, and was answered last
			}
			if moveFrom(t, c, "pref-idle:B", 3) {
				t.Fatal("setup: a move was followed with no unused identifier")
			}
			if got := retiredSeqs(t, c); len(got) != 1 {
				t.Fatalf("identifiers %v retired, want one, for the client to replace", got)
			}
			issueCIDs(t, c, 0, time.Now(), limit)
			if !moveFrom(t, c, "pref-idle:B", 3) {
				t.Error("with the replacement issued, the server does not follow its client")
			}
		})
	}
}

// onShortPath is a server on B, whose address answered a challenge cut short
// by the amplification limit: the full-size validation is under way.
func onShortPath(t *testing.T, name string, now time.Time) (*Conn, *recordingPC, fakeFuzzAddr) {
	t.Helper()
	c, pc := newMigratableServer(t, name)
	b := fakeFuzzAddr(name + ":B")
	issueCIDs(t, c, 0, now, 1, 2, 3)
	moveTo(t, c, b, 40, now)
	answerProbe(t, c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.amplActive || !c.pathProbe.pending || !c.pathUnprovenLocked() {
		t.Fatal("setup: no full-size validation of B under way")
	}
	return c, pc, b
}

// answerProbe has the client echo the challenge in flight.
func answerProbe(t *testing.T, c *Conn, now time.Time) {
	t.Helper()
	c.mu.Lock()
	data := c.pathProbe.data
	c.mu.Unlock()
	if err := c.frames(spaceApplication, pathResponse(data), now); err != nil {
		t.Fatal(err)
	}
}

// RFC 9000 §8.2.1: "the endpoint MUST perform a second path validation by
// sending a PATH_CHALLENGE frame in a datagram of at least 1200 bytes." A
// probe from the preferred socket takes its place, not its purpose: the path
// in use stays unproven, its fallback kept, and when that probe ends with
// nothing moved, the validation starts again.
func TestAPreferredProbeLeavesTheFullSizeValidationOwed(t *testing.T) {
	for _, answered := range []bool{false, true} {
		t.Run("B answers "+strconv.FormatBool(answered), func(t *testing.T) {
			now := time.Now()
			c, pc, b := onShortPath(t, "owed", now)
			challengeOnPreferred(t, c, &recordingPC{addr: "owed:preferred"}, now)
			c.mu.Lock()
			unproven, gone := c.pathUnprovenLocked(), retired(c, 0)
			c.mu.Unlock()
			if !unproven || gone {
				t.Errorf("with the preferred socket probed: B unproven %v, the fallback's identifier retired %v; want only the first", unproven, gone)
			}
			n := len(writesTo(pc.recorded(), b))
			c.mu.Lock()
			for range 1 + pathProbeMaxRetransmits {
				now = now.Add(time.Hour)
				if runPathTimers(c, now).IsZero() {
					t.Error("no path timer is armed while B awaits its validation")
				}
			}
			c.mu.Unlock()
			sent := writesTo(pc.recorded(), b)[n:]
			if len(sent) == 0 || len(sent[len(sent)-1].data) < 1200 {
				t.Fatalf("%d datagrams to B once the preferred socket's probe was given up, want its challenge again, at 1200 bytes", len(sent))
			}
			want, under := fakeFuzzAddr("owed:peerA"), "peercid0"
			if answered {
				want, under = b, "cli-cid1"
				answerProbe(t, c, now)
			}
			runProbeTimers(c, now)
			c.mu.Lock()
			defer c.mu.Unlock()
			if !sameAddr(c.peer, want) || string(c.dcid) != under || c.pathUnprovenLocked() || c.closeErr != nil {
				t.Errorf("on %v under %q, unproven %v, ended with %v; want %v under %q, proven", c.peer, c.dcid, c.pathUnprovenLocked(), c.closeErr, want, under)
			}
		})
	}
}

// The same rule for the preferred socket's own probe: it rides in the answer
// to the client's challenge, cut short with it, and its echo then proves the
// address alone. The second validation goes from that socket, under the same
// identifier, whether the client moves there before it, or after.
func TestAPreferredProbeCutShortIsFollowedByOneAtFullSize(t *testing.T) {
	for _, movesFirst := range []bool{false, true} {
		t.Run("the client moves first "+strconv.FormatBool(movesFirst), func(t *testing.T) {
			now := time.Now()
			c, _ := newMigratableServer(t, "cut")
			b, pref := fakeFuzzAddr("cut:B"), &recordingPC{addr: "cut:preferred"}
			issueCIDs(t, c, 0, now, 1, 2, 3)
			moveTo(t, c, b, 40, now)
			c.mu.Lock()
			c.amplRecv += 100 // the client's challenge, from B
			c.mu.Unlock()
			challengeOnPreferred(t, c, pref, now)
			if w := pref.recorded(); len(w) != 1 || len(w[0].data) >= 1200 {
				t.Fatalf("setup: %d datagrams from the preferred socket, want one, under 1200 bytes", len(w))
			}
			move := func() { c.maybeMigrate([]Frame{{Type: framePing}}, now) }
			if movesFirst {
				move()
			}
			answerProbe(t, c, now)
			w := pref.recorded()[1:]
			if len(w) == 0 {
				t.Fatal("no second validation follows the answer to a challenge cut short")
			}
			if last := w[len(w)-1].data; len(last) < 1200 || string(last[1:9]) != "cli-cid2" {
				t.Fatalf("the second challenge left the preferred socket in %d bytes under %q, want 1200 under cli-cid2", len(last), last[1:9])
			}
			if !movesFirst {
				move()
			}
			c.mu.Lock()
			moved, unproven, gone := c.pc == pref, c.pathUnprovenLocked(), retired(c, 0)
			if c.pathProbe.owed {
				t.Error("what the path left was owed followed the server to the preferred socket")
			}
			c.mu.Unlock()
			if !moved || !unproven || gone {
				t.Fatalf("on the preferred socket %v, unproven %v, the fallback's identifier retired %v; want the first two", moved, unproven, gone)
			}
			answerProbe(t, c, now)
			runProbeTimers(c, now)
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.pc != pref || !sameAddr(c.peer, b) || c.pathUnprovenLocked() {
				t.Errorf("after the full-size answer: on the preferred socket %v toward %v, unproven %v; want it toward %v, proven", c.pc == pref, c.peer, c.pathUnprovenLocked(), b)
			}
			if s := stranded(c); len(s) != 0 {
				t.Errorf("identifiers %v serve no path and were never retired", s)
			}
		})
	}
}

// The same data goes out again when the client repeats its challenge: one
// datagram cut short among those that carried it, and its echo proves no
// size.
func TestAPreferredProbeRepeatedShortIsNotAFullSizeOne(t *testing.T) {
	now := time.Now()
	c, _ := newMigratableServer(t, "repeat")
	issueCIDs(t, c, 0, now, 1, 2, 3)
	moveTo(t, c, fakeFuzzAddr("repeat:B"), 1200, now)
	pref := &recordingPC{addr: "repeat:preferred"}
	challengeOnPreferred(t, c, pref, now)
	c.mu.Lock()
	c.amplSent = 3*c.amplRecv - 300
	c.mu.Unlock()
	challengeOnPreferred(t, c, pref, now)
	if w := pref.recorded(); len(w) != 2 || len(w[0].data) < 1200 || len(w[1].data) >= 1200 {
		t.Fatalf("setup: %d datagrams from the preferred socket, want one of 1200 bytes, then a shorter one", len(w))
	}
	c.mu.Lock()
	c.pathProbe.retransmits = pathProbeMaxRetransmits // answered on its last resend
	c.mu.Unlock()
	answered := now.Add(time.Minute)
	answerProbe(t, c, answered)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pathProbe.pending || !c.pathUnprovenLocked() {
		t.Error("no validation at full size follows")
	}
	if c.pathProbe.oldPending {
		t.Error("the path left is still challenged, the new address proven")
	}
	if p := &c.pathProbe; p.via != pref || p.retransmits != 0 || !p.sentAt.Equal(answered) {
		t.Errorf("the second validation starts with %d resends spent, from %v; want none, from the answer, %v", p.retransmits, p.sentAt, answered)
	}
}

// The identifier of this end a proven path names is recorded as the path is
// left, not when its first packet came: A rotated to 5 before its client
// moved. Back on A, a challenge from elsewhere under 0, which A no longer
// names, is no rebinding of it (RFC 9000 §9.5), and A's identifier is not
// for it.
func TestAReturnRestoresTheIdentifierTheProvenPathLastNamed(t *testing.T) {
	c, pc := newMigratableServer(t, "last-named")
	a, x, now := fakeFuzzAddr("last-named:peerA"), fakeFuzzAddr("last-named:X"), time.Now()
	issueCIDs(t, c, 0, now, 1, 2, 3)
	moveFrom(t, c, a, 5)
	if !moveFrom(t, c, "last-named:B", 1) {
		t.Fatal("setup: the server did not follow its client to B")
	}
	runProbeTimers(c, now)
	c.mu.Lock()
	peer, dcid := c.peer, string(c.dcid)
	c.mu.Unlock()
	if !sameAddr(peer, a) || dcid != "peercid0" {
		t.Fatalf("setup: after B never answered, on %v under %q; want %v under peercid0", peer, dcid, a)
	}
	probeFrom(t, c, x, 0)
	if len(writesTo(pc.recorded(), x)) == 0 {
		t.Fatal("X's challenge was not answered")
	}
	onlyUnder(t, pc, x, 0, "cli-cid2")
}

// A move to an address validated beforehand owes nothing, whatever the path
// left did (RFC 9000 §9.3: validation is "if validation is not already
// underway").
func TestAMoveToAValidatedAddressOwesNoValidation(t *testing.T) {
	now := time.Now()
	c, _, _ := onShortPath(t, "owes-none", now)
	challengeOnPreferred(t, c, &recordingPC{addr: "owes-none:preferred"}, now)
	c.mu.Lock()
	c.rxVia, c.rxLocalCIDSeq = nil, 6
	c.mu.Unlock()
	to := fakeFuzzAddr("owes-none:C")
	validateBeforeMove(t, c, to, now)
	moveTo(t, c, to, 1200, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pathUnprovenLocked() || c.pathProbe.pending {
		t.Errorf("on C, validated before the move: unproven %v, challenged %v; want neither", c.pathUnprovenLocked(), c.pathProbe.pending)
	}
}

// A move that finds no identifier does not take the one of a probe still
// waiting for its answer: the path timers end that one.
func TestAMoveWithoutAnIdentifierLeavesAPendingPreferredProbe(t *testing.T) {
	leaves := func(t *testing.T, c *Conn, want string) {
		t.Helper()
		if moveFrom(t, c, "pending:C", 3) {
			t.Fatal("setup: a move was followed with no unused identifier")
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.pathProbe.pending || string(c.pathProbe.targetCID) != want {
			t.Errorf("the probe from the preferred socket: pending %v under %q, want it under %s", c.pathProbe.pending, c.pathProbe.targetCID, want)
		}
	}
	pref := &recordingPC{addr: "pending:preferred"}
	t.Run("its first validation", func(t *testing.T) {
		c, _ := limited(t, "pending", 2)
		challengeOnPreferred(t, c, pref, time.Now())
		leaves(t, c, "cli-cid1")
	})
	t.Run("its second, at full size", func(t *testing.T) {
		c, _ := limited(t, "pending", 3)
		moveTo(t, c, fakeFuzzAddr("pending:B"), 40, time.Now())
		c.mu.Lock()
		c.amplRecv += 100 // the client's challenge, from B
		c.mu.Unlock()
		challengeOnPreferred(t, c, pref, time.Now())
		answerProbe(t, c, time.Now())
		leaves(t, c, "cli-cid2")
	})
}

// An answer at full size from the preferred socket, whose probe took the
// place of the path in use's, serves for both: the peer's address is the
// same, and the fallback's identifier is retired.
func TestAFullSizeAnswerOnThePreferredSocketOwesNothingMore(t *testing.T) {
	now := time.Now()
	c, _, b := onShortPath(t, "serves", now)
	challengeOnPreferred(t, c, &recordingPC{addr: "serves:preferred"}, now)
	answerProbe(t, c, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pathUnprovenLocked() || !retired(c, 0) || !runPathTimers(c, now.Add(time.Hour)).IsZero() || !sameAddr(c.peer, b) {
		t.Errorf("on %v, unproven %v, the fallback's identifier retired %v; want B, proven, with no timer left", c.peer, c.pathUnprovenLocked(), retired(c, 0))
	}
}
