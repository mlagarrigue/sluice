package quic

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/net/quic/udp"
)

// An ACK whose space saw marked packets is type 0x03 and carries the three
// counts after its ranges (RFC 9000 §19.3.2); one whose space saw none is
// the plain type 0x02. Both parse, and the counts read back.
func TestAckFrameCarriesECNCounts(t *testing.T) {
	ranges := []pnRange{{10, 12}, {3, 5}, {0, 0}}
	plain := appendAckFrame(nil, ranges, 0, [3]uint64{})
	f, rest, err := parseFrame(plain)
	if err != nil || len(rest) != 0 || f.Type != frameACK {
		t.Fatalf("plain ACK: type %#x rest %d err %v", f.Type, len(rest), err)
	}
	if _, ok := ackECNCounts(f); ok {
		t.Fatal("a plain ACK reported ECN counts")
	}

	want := [3]uint64{70000, 1, 3} // ECT(0) past one varint byte, ECT(1), CE
	withECN := appendAckFrame(nil, ranges, 0, want)
	f, rest, err = parseFrame(withECN)
	if err != nil || len(rest) != 0 || f.Type != frameACK|1 {
		t.Fatalf("ECN ACK: type %#x rest %d err %v", f.Type, len(rest), err)
	}
	got, ok := ackECNCounts(f)
	if !ok || got != want {
		t.Fatalf("counts %v ok %v, want %v", got, ok, want)
	}
	// The ranges still decode as before: the counts sit after them.
	var seen []pnRange
	if err := decodeAckRanges(f.largest, f.Data, func(lo, hi uint64) { seen = append(seen, pnRange{lo, hi}) }); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(ranges) || seen[0] != ranges[0] || seen[2] != ranges[2] {
		t.Fatalf("ranges %v, want %v", seen, ranges)
	}
	// Truncated counts are a malformed frame, not a plain ACK.
	if _, _, err := parseFrame(withECN[:len(withECN)-1]); err == nil {
		t.Fatal("a truncated ECN ACK parsed")
	}
}

// The tracker counts each recorded packet under its datagram's codepoint
// and reports the counts in the ACK it encodes; a duplicate counts nothing.
func TestAckTrackerReportsECNCounts(t *testing.T) {
	var a ackTracker
	now := time.Now()
	for pn, cp := range []uint8{ecnECT0, ecnECT0, ecnCE, ecnNotECT, ecnECT0} {
		if a.record(uint64(pn), now) && cp != ecnNotECT {
			a.ecn[cp]++
		}
	}
	if a.record(1, now) {
		t.Fatal("a duplicate was recorded")
	}
	f, _, err := parseFrame(a.encodeAck(nil, now))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ackECNCounts(f); !ok || got != [3]uint64{3, 0, 1} {
		t.Fatalf("counts %v ok %v, want [3 0 1]", got, ok)
	}
}

// The path marks its first ten packets, then nothing until an ACK validates
// the marks, then everything; a socket that cannot mark never marks.
func TestECNStateMarksTestPacketsThenWaits(t *testing.T) {
	var e ecnState
	e.reset(true)
	for i := range ecnTestPackets {
		if e.mark() != ecnECT0 {
			t.Fatalf("test packet %d left unmarked", i)
		}
	}
	if e.phase != ecnUnknown || e.mark() != ecnNotECT {
		t.Fatalf("after the test packets: phase %d, mark %d", e.phase, e.mark())
	}
	e.phase = ecnCapable
	if e.mark() != ecnECT0 {
		t.Fatal("a capable path left a packet unmarked")
	}
	e.reset(false)
	if e.phase != ecnFailed || e.mark() != ecnNotECT {
		t.Fatal("a socket that cannot mark marked")
	}
}

// §13.4.2.1: counts that grow by at least the newly acknowledged marked
// packets validate the path; a frame without counts for marked packets, a
// count that decreases, a codepoint never applied, or more marked arrivals
// than departures fail it; and a frame that does not raise the largest
// acknowledged number never fails it, whatever it carries.
func TestECNValidationOutcomes(t *testing.T) {
	// The frame's Largest Acknowledged is what "raises the largest" reads:
	// each frame below names its own.
	ack := func(largest uint64, counts [3]uint64, withCounts bool) Frame {
		c := [3]uint64{}
		if withCounts {
			c = counts
		}
		f, _, err := parseFrame(appendAckFrame(nil, []pnRange{{5, largest}}, 0, c))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	fresh := func(sent uint64) *Conn {
		c := &Conn{}
		c.ecn.reset(true)
		c.spaces[spaceApplication].ecnSent = sent
		return c
	}
	acked := ackOutcome{newlyAckedECT0: 5, newlyAckedECT0OnPath: 5}

	c := fresh(5)
	if newCE := c.validateECNLocked(spaceApplication, ack(9, [3]uint64{5, 0, 0}, true), acked); newCE != 0 {
		t.Fatalf("matching counts reported %d new CE marks, want 0", newCE)
	}
	if c.ecn.phase != ecnCapable || c.spaces[spaceApplication].ecnLast != [3]uint64{5, 0, 0} {
		t.Fatalf("matching counts: phase %d last %v", c.ecn.phase, c.spaces[spaceApplication].ecnLast)
	}
	// CE marks stand in for ECT(0) ones: the network remarked, not cleared,
	// and the two marks are the congestion signal the controller hears.
	c = fresh(5)
	if newCE := c.validateECNLocked(spaceApplication, ack(9, [3]uint64{3, 0, 2}, true), acked); newCE != 2 {
		t.Fatalf("ECT(0)+CE covering the packets reported %d new CE marks, want 2", newCE)
	}
	if c.ecn.phase != ecnCapable {
		t.Fatalf("ECT(0)+CE covering the packets: phase %d", c.ecn.phase)
	}
	// The same counts again, under an unchanged largest: old news, no
	// second signal. Then one more mark in a frame that raises it: one.
	if newCE := c.validateECNLocked(spaceApplication, ack(9, [3]uint64{3, 0, 2}, true), ackOutcome{}); newCE != 0 {
		t.Fatalf("a frame that does not raise the largest reported %d new CE marks, want 0", newCE)
	}
	c.spaces[spaceApplication].ecnSent = 10
	if newCE := c.validateECNLocked(spaceApplication, ack(10, [3]uint64{7, 0, 3}, true), acked); newCE != 1 {
		t.Fatalf("one more CE mark reported as %d, want 1", newCE)
	}
	// Decreasing counts, on a path already validated: failed, no signal.
	c = fresh(20)
	c.validateECNLocked(spaceApplication, ack(9, [3]uint64{5, 0, 0}, true), acked)
	c.spaces[spaceApplication].ecnSent = 20
	if newCE := c.validateECNLocked(spaceApplication, ack(10, [3]uint64{4, 0, 1}, true), acked); newCE != 0 || c.ecn.phase != ecnFailed {
		t.Fatalf("decreasing counts: phase %d, %d new CE marks, want failed and 0", c.ecn.phase, newCE)
	}
	c = fresh(5)
	c.validateECNLocked(spaceApplication, ack(9, [3]uint64{}, false), acked)
	if c.ecn.phase != ecnFailed {
		t.Fatalf("no counts for marked packets: phase %d", c.ecn.phase)
	}
	c = fresh(5)
	c.validateECNLocked(spaceApplication, ack(9, [3]uint64{4, 0, 0}, true), acked)
	if c.ecn.phase != ecnFailed {
		t.Fatalf("one mark cleared: phase %d", c.ecn.phase)
	}
	c = fresh(5)
	c.validateECNLocked(spaceApplication, ack(9, [3]uint64{5, 1, 0}, true), acked)
	if c.ecn.phase != ecnFailed {
		t.Fatalf("ECT(1) never applied: phase %d", c.ecn.phase)
	}
	c = fresh(5)
	c.validateECNLocked(spaceApplication, ack(9, [3]uint64{6, 0, 0}, true), acked)
	if c.ecn.phase != ecnFailed {
		t.Fatalf("more arrivals than departures: phase %d", c.ecn.phase)
	}
	// Reordered news — a frame below the largest already read: the same
	// bad frames change nothing.
	for _, f := range []Frame{ack(9, [3]uint64{}, false), ack(9, [3]uint64{1, 1, 1}, true)} {
		c = fresh(5)
		c.spaces[spaceApplication].ecnLargest, c.spaces[spaceApplication].ecnSawAck = 20, true
		c.validateECNLocked(spaceApplication, f, ackOutcome{newlyAckedECT0: 5, newlyAckedECT0OnPath: 5})
		if c.ecn.phase != ecnTesting {
			t.Fatalf("a frame that did not raise the largest acknowledged changed the phase to %d", c.ecn.phase)
		}
	}
	// A plain ACK of unmarked packets — before any test packet — is fine.
	c = fresh(0)
	c.validateECNLocked(spaceApplication, ack(9, [3]uint64{}, false), ackOutcome{})
	if c.ecn.phase != ecnTesting {
		t.Fatalf("a plain ACK of unmarked packets changed the phase to %d", c.ecn.phase)
	}
}

// The counts of every ACK that raises the largest acknowledged are kept,
// the one that fails validation and those read once it has failed: a path
// change resets the validation (ecnState.reset), and the first valid ACK
// after it reports as new only the CE marks counted since. Before, the
// counts stayed those of the last ACK that passed, and the first valid ACK
// on the new path took every CE mark of the failed phase for congestion.
func TestECNCountsOfAFailedPhaseAreNotNewAfterAPathChange(t *testing.T) {
	ack := func(largest uint64, counts [3]uint64) Frame {
		f, _, err := parseFrame(appendAckFrame(nil, []pnRange{{5, largest}}, 0, counts))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, tt := range []struct {
		name   string
		failed []Frame // read once validation has failed
	}{
		{"the failing ACK carries the marks", nil},
		{"an ACK of the failed phase carries more", []Frame{ack(11, [3]uint64{5, 0, 4})}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &Conn{}
			c.ecn.reset(true)
			sp := &c.spaces[spaceApplication]
			sp.ecnSent = 5
			c.validateECNLocked(spaceApplication, ack(9, [3]uint64{5, 0, 0}), ackOutcome{newlyAckedECT0: 5, newlyAckedECT0OnPath: 5})
			// Five more leave marked; two come back CE and three cleared.
			sp.ecnSent = 10
			c.validateECNLocked(spaceApplication, ack(10, [3]uint64{5, 0, 2}), ackOutcome{newlyAckedECT0: 5, newlyAckedECT0OnPath: 5})
			if c.ecn.phase != ecnFailed {
				t.Fatalf("setup: phase %d after cleared marks, want failed", c.ecn.phase)
			}
			last := [3]uint64{5, 0, 2}
			for _, f := range tt.failed {
				c.validateECNLocked(spaceApplication, f, ackOutcome{})
				last, _ = ackECNCounts(f)
			}
			c.ecn.reset(true) // a path change
			sp.ecnSent = 13
			want := [3]uint64{last[0] + 3, 0, last[2]} // three more ECT(0), no new CE
			if newCE := c.validateECNLocked(spaceApplication, ack(12, want), ackOutcome{newlyAckedECT0: 3, newlyAckedECT0OnPath: 3}); newCE != 0 {
				t.Errorf("the first valid ACK after the path change reported %d new CE marks, want 0", newCE)
			}
			if c.ecn.phase != ecnCapable {
				t.Errorf("phase %d after the first valid ACK, want capable", c.ecn.phase)
			}
		})
	}
}

// A connection accepted by Accept validates ECN as one behind a Listener
// does: the server reads the first datagram's mark through udp and hands
// it in with the bytes, the client's ECT(0) Initial is counted as such, and
// the acknowledgement covering it validates the client's path (RFC 9000
// §13.4.2.1). Counted Not-ECT, as before Accept took the mark, it fails.
func TestECNValidatesBehindAccept(t *testing.T) {
	serverPC, clientPC := newLoopbackPair(t)
	server := serverPC.(*net.UDPConn)
	if err := udp.EnableECN(server); err != nil {
		if errors.Is(err, errors.ErrUnsupported) {
			t.Skip("ECN is read on Linux, Darwin and Windows only")
		}
		t.Fatal(err)
	}
	serverCfg := ServerTLSForTest(t)

	type result struct {
		conn *Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		buf := make([]byte, 2048)
		oob := make([]byte, udp.PacketInfoLen)
		n, oobn, _, from, err := server.ReadMsgUDP(buf, oob)
		if err != nil {
			done <- result{nil, err}
			return
		}
		ecn, ok := udp.PacketECN(oob[:oobn])
		if !ok {
			done <- result{nil, errors.New("the first datagram arrived without its ECN field")}
			return
		}
		c, err := Accept(server, datagram{Peer: from, Payload: buf[:n], ECN: ecn}, serverCfg, DefaultConfig())
		done <- result{c, err}
	}()

	client, err := Dial(context.Background(), clientPC, serverPC.LocalAddr(), ClientTLSForTest(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.conn.Close()

	client.mu.Lock()
	phase := client.ecn.phase
	client.mu.Unlock()
	if phase != ecnCapable {
		t.Fatalf("client ECN phase %d after the handshake, want %d (capable)", phase, ecnCapable)
	}
}

// RFC 9000 §13.4.2.1 gates ECN validation on an ACK frame that increases
// "the largest acknowledged packet number" — the frame's field — and RFC
// 9002 §7.3.3 has a rise of the CE count enter recovery. This end tracks
// ack-eliciting packets only, so a frame whose largest is one of its
// ACK-only packets, and which newly acknowledges nothing tracked, still
// raises the field: its CE increase is read on it, and stored, so the next
// frame does not report it again.
func TestECNReadsACEIncreaseOnAFrameThatAcknowledgesOnlyAnACKOnlyPacket(t *testing.T) {
	ackFrame := func(t *testing.T, largest uint64, counts [3]uint64) Frame {
		t.Helper()
		f, _, err := parseFrame(appendAckFrame(nil, []pnRange{{0, largest}}, 0, counts))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	now := time.Now()
	var s sentTracker
	// Packets 0..2 ack-eliciting and tracked; packet 3 ACK-only, never
	// recorded in the flight.
	for pn := range uint64(3) {
		s.record(sentPacket{pn: pn, sentAt: now.Add(time.Duration(pn) * time.Millisecond), size: 1200, ackEliciting: true, ect0: true})
	}
	c := &Conn{}
	c.ecn.reset(true)
	c.spaces[spaceApplication].ecnSent = 5

	outA, err := s.markAcked(2, []byte{0, 2})
	if err != nil {
		t.Fatal(err)
	}
	if newCE := c.validateECNLocked(spaceApplication, ackFrame(t, 2, [3]uint64{3, 0, 0}), outA); newCE != 0 || c.ecn.phase != ecnCapable {
		t.Fatalf("frame A: %d new CE marks, phase %d; want 0 and capable", newCE, c.ecn.phase)
	}
	s.release(now, &rttEstimator{}, nil, nil, &outA)

	// Frame B: Largest Acknowledged 3, the ACK-only packet, remarked CE.
	outB, err := s.markAcked(3, []byte{0, 3})
	if err != nil {
		t.Fatal(err)
	}
	if outB.newlyAckedCount != 0 {
		t.Fatalf("frame B newly acknowledges %d tracked packets, want 0; the case under test is not reached", outB.newlyAckedCount)
	}
	if newCE := c.validateECNLocked(spaceApplication, ackFrame(t, 3, [3]uint64{3, 0, 1}), outB); newCE != 1 {
		t.Fatalf("frame B raises Largest Acknowledged from 2 to 3 with one more CE mark; %d new marks read on it, want 1", newCE)
	}

	// Frame C newly acknowledges a tracked packet with the same CE count:
	// nothing new.
	s.record(sentPacket{pn: 4, sentAt: now.Add(5 * time.Millisecond), size: 1200, ackEliciting: true, ect0: true})
	outC, err := s.markAcked(4, []byte{0, 4})
	if err != nil {
		t.Fatal(err)
	}
	if newCE := c.validateECNLocked(spaceApplication, ackFrame(t, 4, [3]uint64{4, 0, 1}), outC); newCE != 0 {
		t.Fatalf("frame C reports %d new CE marks for the one frame B already reported", newCE)
	}
}

// ecnAfterMove is a confirmed server that sent three PINGs marked ECT(0),
// then followed its client to a new address. The recording socket cannot
// mark, so the state a markable socket gives is installed by hand where the
// package arms it: the start of the connection and the path change
// (ecnState.reset(true), what resetPathStateLocked does through
// useSocketOptions on a socket that marks). It returns the connection and
// the packet numbers of the three packets sent before the move.
func ecnAfterMove(t *testing.T, name string, move bool) (c *Conn, first, last uint64) {
	t.Helper()
	c, _ = newMigratableServer(t, name)
	now := time.Now()
	if err := c.frames(spaceApplication, ncidFrame(1, 0, []byte("cli-cid1"), make([]byte, 16)), now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.ecn.reset(true)
	// The number the sender leaves unused is drawn at random
	// (sentTracker.skipNumber); pinned out of reach, so the ranges these
	// tests acknowledge hold only numbers that were sent.
	sp := &c.spaces[spaceApplication]
	sp.sent.skipArmed, sp.sent.nextSkip = true, 1<<60
	first = sp.nextPN
	c.mu.Unlock()
	ecnSendMarked(t, c, 3)
	c.mu.Lock()
	last = c.spaces[spaceApplication].nextPN - 1
	c.mu.Unlock()
	if move {
		ecnMove(t, c, name)
	}
	return c, first, last
}

// ecnMove makes c follow its client to a new address and arms the new path's
// ECN test, as ecnAfterMove does.
func ecnMove(t *testing.T, c *Conn, name string) {
	t.Helper()
	now := time.Now()
	rxFromNewAddress(c, fakeFuzzAddr(name+":peerB"), 1200, true)
	if err := c.frames(spaceApplication, []byte{framePing}, now); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	moved := sameAddr(c.peer, fakeFuzzAddr(name+":peerB"))
	c.ecn.reset(true)
	c.mu.Unlock()
	if !moved {
		t.Fatal("the server did not follow its client to the new address")
	}
}

// ecnSendMarked sends n ack-eliciting packets on the current path and checks
// they left marked.
func ecnSendMarked(t *testing.T, c *Conn, n int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.spaces[spaceApplication].ecnSent
	for range n {
		if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.spaces[spaceApplication].ecnSent - before; got != uint64(n) {
		t.Fatalf("%d packets left marked, want %d", got, n)
	}
}

func ecnAck(t *testing.T, c *Conn, ranges []pnRange, counts *[3]uint64) ecnPhase {
	t.Helper()
	var frame []byte
	if counts != nil {
		frame = appendAckFrame(nil, ranges, 0, *counts)
	} else {
		frame = appendAckFrame(nil, ranges, 0, [3]uint64{})
	}
	if err := c.frames(spaceApplication, frame, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ecn.phase
}

// RFC 9000 §13.4.2: ECN is validated for each path. After a path change, an
// ACK of packets sent before it says nothing of the new path: it neither
// validates the path with the counts of the path left, nor fails it for
// marks that path lost; the new path's own test packet still decides.
func TestECNAckOfThePathLeftDoesNotJudgeTheNewPath(t *testing.T) {
	tests := []struct {
		name string
		left *[3]uint64 // what the peer reports for the three packets of the path left
		own  [3]uint64  // the cumulative counts once the new path's packet arrived
	}{
		{name: "matching counts do not validate", left: &[3]uint64{3, 0, 0}, own: [3]uint64{4, 0, 0}},
		{name: "no counts do not fail", left: nil, own: [3]uint64{1, 0, 0}},
		{name: "short counts do not fail", left: &[3]uint64{1, 0, 0}, own: [3]uint64{2, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, first, last := ecnAfterMove(t, "ecnleft", true)
			if got := ecnAck(t, c, []pnRange{{first, last}}, tt.left); got != ecnTesting {
				t.Fatalf("phase %d after an ACK of the path left, want testing (%d)", got, ecnTesting)
			}
			ecnSendMarked(t, c, 1)
			c.mu.Lock()
			own := c.spaces[spaceApplication].nextPN - 1
			c.mu.Unlock()
			if got := ecnAck(t, c, []pnRange{{own, own}}, &tt.own); got != ecnCapable {
				t.Errorf("phase %d after an ACK of the new path's own packet, want capable (%d)", got, ecnCapable)
			}
		})
	}
}

// A frame that acknowledges packets of both paths cannot say which one lost
// the marks its counts fall short of: the path in use fails, since not
// marking is the safe side.
func TestECNMixedAckWithShortCountsFailsTheNewPath(t *testing.T) {
	c, first, last := ecnAfterMove(t, "ecnmixed", true)
	ecnSendMarked(t, c, 1)
	c.mu.Lock()
	own := c.spaces[spaceApplication].nextPN - 1
	c.mu.Unlock()
	if got := ecnAck(t, c, []pnRange{{own, own}, {first, last}}, &[3]uint64{3, 0, 0}); got != ecnFailed {
		t.Errorf("phase %d after four marked packets acknowledged with three marks counted, want failed (%d)", got, ecnFailed)
	}
}

// RFC 9000 §9.4: packets sent on the old path must not contribute to
// congestion control for the new path. A CE mark the peer counted on a packet
// of the path left is that path's congestion: the controller of the new path
// does not hear it, and hears the next mark on a packet of its own, once.
func TestECNCEMarkOfThePathLeftDoesNotSignalTheNewPath(t *testing.T) {
	c, first, last := ecnAfterMove(t, "ecnleftce", true)
	c.mu.Lock()
	spy := &spyController{congestionController: c.cc}
	c.cc = spy
	c.mu.Unlock()
	marked := func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		return spy.marked
	}

	// Three packets of the path left, one of them counted CE.
	ecnAck(t, c, []pnRange{{first, last}}, &[3]uint64{2, 0, 1})
	if got := marked(); got != 0 {
		t.Fatalf("the controller of the new path heard %d CE signals for a mark of the path left, want 0", got)
	}

	// The frame after it must not read that rise as new.
	ecnSendMarked(t, c, 1)
	c.mu.Lock()
	own := c.spaces[spaceApplication].nextPN - 1
	c.mu.Unlock()
	ecnAck(t, c, []pnRange{{own, own}}, &[3]uint64{2, 0, 2})
	if got := marked(); got != 1 {
		t.Fatalf("the controller heard %d CE signals after a mark on the new path's own packet, want 1", got)
	}
}

// ecnSendAckOnly sends one ACK-only packet marked ECT(0), which the sender
// does not track, and returns its number.
func ecnSendAckOnly(t *testing.T, c *Conn) uint64 {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.spaces[spaceApplication].ecnSent
	if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{ackOnly: true}); err != nil {
		t.Fatal(err)
	}
	if got := c.spaces[spaceApplication].ecnSent - before; got != 1 {
		t.Fatalf("%d ACK-only packets left marked, want 1", got)
	}
	// Read after the send: the number before it may be one the sender
	// leaves unused on purpose (takePNLocked).
	return c.spaces[spaceApplication].nextPN - 1
}

// A frame that acknowledges packets of the path left and an ACK-only packet
// of the new path, which the sender does not track, still reports the new
// path's mark: the CE rise goes to the controller (it cannot be split).
func TestECNCEMarkOnAnACKOnlyPacketOfTheNewPathIsHeardBesideTheOldPathsAcks(t *testing.T) {
	c, first, last := ecnAfterMove(t, "ecnmixedackonly", true)
	own := ecnSendAckOnly(t, c)
	c.mu.Lock()
	spy := &spyController{congestionController: c.cc}
	c.cc = spy
	c.mu.Unlock()

	ecnAck(t, c, []pnRange{{own, own}, {first, last}}, &[3]uint64{3, 0, 1})
	c.mu.Lock()
	defer c.mu.Unlock()
	if spy.marked != 1 {
		t.Fatalf("the controller heard %d CE signals for a mark on the new path's ACK-only packet, want 1", spy.marked)
	}
}

// The same rise on a frame whose largest acknowledged number is below the
// path in use's first one speaks of the path left only, ACK-only packets
// included: the controller of the new path does not hear it, and the next
// frame does not read it as new.
func TestECNCEMarkOnAnACKOnlyPacketOfThePathLeftDoesNotSignalTheNewPath(t *testing.T) {
	c, _, _ := ecnAfterMove(t, "ecnleftackonly", false)
	left := ecnSendAckOnly(t, c)
	ecnMove(t, c, "ecnleftackonly")
	c.mu.Lock()
	spy := &spyController{congestionController: c.cc}
	c.cc = spy
	c.mu.Unlock()

	ecnAck(t, c, []pnRange{{left, left}}, &[3]uint64{3, 0, 1})
	c.mu.Lock()
	got := spy.marked
	c.mu.Unlock()
	if got != 0 {
		t.Fatalf("the controller of the new path heard %d CE signals for a mark on an ACK-only packet of the path left, want 0", got)
	}
}

// Without a path change the same ACK validates the path: the change is what
// the tests above turn on.
func TestECNAckOfThePathInUseValidatesIt(t *testing.T) {
	c, first, last := ecnAfterMove(t, "ecnsame", false)
	if got := ecnAck(t, c, []pnRange{{first, last}}, &[3]uint64{3, 0, 0}); got != ecnCapable {
		t.Errorf("phase %d after a valid ACK on an unchanged path, want capable (%d)", got, ecnCapable)
	}
}

// RFC 9000 §13.4.2: a path change hands the new path a fresh ECN test on
// what its socket gives.
func TestPathChangeRearmsECN(t *testing.T) {
	c := newIdleServerConn(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sharedOptions = func(net.PacketConn) socketOptions {
		return socketOptions{fragmentable: true, ecn: true}
	}
	c.ecn = ecnState{phase: ecnFailed, tested: 3}
	c.resetPathStateLocked()
	if c.ecn.phase != ecnTesting || c.ecn.tested != 0 {
		t.Errorf("after a path change ecn = %+v, want a fresh test (phase %d)", c.ecn, ecnTesting)
	}
}

// ecnSendOffPath sends one tracked packet off the path in use, the PATH_CHALLENGE
// the connection sends to the address it left, and returns its number. The
// packet leaves marked ECT(0) during the test and is booked off the path.
func ecnSendOffPath(t *testing.T, c *Conn) uint64 {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[spaceApplication]
	first, before := sp.nextPN, sp.ecnSent
	c.sendOldPathChallengeLocked()
	if sp.nextPN == first || sp.ecnSent == before {
		t.Fatal("the old-path challenge sent no marked packet")
	}
	pn := sp.nextPN - 1
	last := &sp.sent.packets[len(sp.sent.packets)-1]
	if last.pn != pn || !last.offPath || !last.ect0 {
		t.Fatalf("the last packet sent is %+v, want the old-path challenge, off the path and marked", *last)
	}
	if pn < sp.sent.pathStartPN {
		t.Fatalf("the off-path packet %d is below pathStartPN %d; the case under test is not reached", pn, sp.sent.pathStartPN)
	}
	return pn
}

// RFC 9002 attributes a CE increase to the packet of largest number
// acknowledged: a frame whose largest is a packet sent off the path in use
// (RFC 9000 §9.4: probes do not contribute to congestion control) speaks of
// no packet of that path, unless it also newly acknowledges an ECT(0) packet
// the path sent.
func TestECNCEMarkOnAnOffPathPacketDoesNotSignalThePathInUse(t *testing.T) {
	c, _, _ := ecnAfterMove(t, "ecnoffpath", true)
	off := ecnSendOffPath(t, c)
	c.mu.Lock()
	spy := &spyController{congestionController: c.cc}
	c.cc = spy
	c.mu.Unlock()

	ecnAck(t, c, []pnRange{{off, off}}, &[3]uint64{2, 0, 1})
	c.mu.Lock()
	got := spy.marked
	c.mu.Unlock()
	if got != 0 {
		t.Fatalf("the controller heard %d CE signals for a mark on a packet sent off the path in use, want 0", got)
	}
}

// The same frame that also newly acknowledges an ECT(0) packet the path in
// use sent keeps the whole rise: the counts do not say which packet was
// marked, and reducing is the safe side (a choice, not a property).
func TestECNCEMarkOnAnOffPathPacketBesideAPacketOfThePathInUseIsHeard(t *testing.T) {
	c, _, _ := ecnAfterMove(t, "ecnoffpathmixed", true)
	ecnSendMarked(t, c, 1)
	c.mu.Lock()
	own := c.spaces[spaceApplication].nextPN - 1
	c.mu.Unlock()
	off := ecnSendOffPath(t, c)
	c.mu.Lock()
	spy := &spyController{congestionController: c.cc}
	c.cc = spy
	c.mu.Unlock()

	ecnAck(t, c, []pnRange{{own, off}}, &[3]uint64{3, 0, 1})
	c.mu.Lock()
	got := spy.marked
	c.mu.Unlock()
	if got != 1 {
		t.Fatalf("the controller heard %d CE signals for a frame that acknowledges a packet of the path in use, want 1", got)
	}
}
