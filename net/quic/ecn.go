package quic

import (
	"net"

	"github.com/mlagarrigue/sluice/net/quic/udp"
)

// ECN codepoints: the two low bits of the IP TOS byte or traffic class
// (RFC 3168 §5), as net/quic/udp reports and sets them.
const (
	ecnNotECT uint8 = 0
	ecnECT1   uint8 = 1
	ecnECT0   uint8 = 2
	ecnCE     uint8 = 3
)

// ecnTestPackets is how many packets leave marked ECT(0) on a new path
// before this end stops marking and waits for the peer's acknowledgements
// to say whether the marks survive (RFC 9000 §13.4.2 suggests ten).
const ecnTestPackets = 10

// ecnPhase is where one path stands in ECN validation.
type ecnPhase uint8

const (
	ecnTesting ecnPhase = iota // the first packets leave marked; their ACKs decide
	ecnUnknown                 // test packets sent, nothing marked until an ACK validates them
	ecnCapable                 // validated: every packet leaves marked
	ecnFailed                  // validation failed, or the socket cannot mark: nothing marked
)

// ecnState is one path's ECN validation (RFC 9000 §13.4.2, a reduction of
// Appendix A.4): mark the first packets ECT(0), then mark everything once
// an ACK proves the marks arrive and are reported, or nothing once one
// proves they do not. It is reset with the rest of the path state on
// every path change (resetPathStateLocked). The counts the peer reports
// are cumulative per packet-number space, over every path, and validated
// there, in validateECNLocked. The verdict is the path in use's, and only a
// frame that newly acknowledges packets that path sent as ECT(0) gives one:
// a frame without such a packet validates nothing and fails nothing for a
// shortfall of marks or a missing ECN section. A frame whose largest
// acknowledged number is below the path in use's first one (the path left's,
// tracked packets or not), or is a tracked packet sent off the path in use,
// signals no CE rise to the congestion controller unless it also newly
// acknowledges an ECT(0) packet the path in use sent (RFC 9000 §9.4; RFC 9002
// §7). A largest acknowledged at or above pathStartPN that is not tracked is
// taken for one the path in use sent: an ACK-only packet, never recorded, or
// a packet sent off the path in use, declared lost and acknowledged late,
// which an earlier sentTracker.release removed from the record, so
// ackOutcome.mark never sees it (markAcked reaches it through lateAcked). Its
// rise is then counted as the path in use's, the safe side. Two checks read
// the cumulative counts alone and still fail the path without a packet of its
// own: counts that decrease, and a nonzero ECT(1) count or more marked
// arrivals than departures in the space.
//
// What A.4 does and this does not: notice that every test packet was
// lost. The state then stays unknown, which marks nothing — the same
// outcome as failed, reached without a verdict.
type ecnState struct {
	phase  ecnPhase
	tested int
}

// reset arms validation for a new path, or disables it where the socket
// cannot set the field at all.
// A path whose validation failed stays failed until the path changes:
// RFC 9000 §13.4.2.2 lets an endpoint revalidate later, which would mark
// again on a path that already dropped or bleached marks, for what the next
// migration gives anyway.
func (e *ecnState) reset(markable bool) {
	*e = ecnState{phase: ecnFailed}
	if markable {
		e.phase = ecnTesting
	}
}

// mark returns the codepoint the next datagram leaves with, and counts it
// against the test budget.
func (e *ecnState) mark() uint8 {
	switch e.phase {
	case ecnTesting:
		e.tested++
		if e.tested >= ecnTestPackets {
			e.phase = ecnUnknown
		}
		return ecnECT0
	case ecnCapable:
		return ecnECT0
	}
	return ecnNotECT
}

// validateECNLocked checks the ECN counts of one ACK frame against what
// this end sent in that space (§13.4.2.1), and moves the path to capable
// or failed. out is what markAcked made of the frame: the ECT(0) packets it
// newly acknowledges in all, and those the current path sent (the verdict
// reads the second, the arithmetic the first). It returns how many
// more packets the frame reports as CE-marked than the last one read in
// that space (§13.4.2.1's "increase in the ECN-CE count"): the congestion
// signal the controller reads, zero when the counts fail validation, the
// frame is old news, or the rise is not the path in use's. RFC 9002 (A.7 and
// B, ProcessECN) attributes a CE rise to the packet of largest number
// acknowledged, whose send time dates the event; the path is attributed the
// same way. The controller of the path in use hears the rise of a frame when
// the packet of largest number acknowledged left on that path, or when the
// frame newly acknowledges an ECT(0) packet that path sent
// (newlyAckedECT0OnPath > 0). That packet left on the path in use when its
// number is not below pathStartPN and it is not a tracked packet sent off the
// path (sentTracker.onPath); a number not tracked from pathStartPN on counts
// as having left on it: an ACK-only packet, or a packet sent off the path in
// use that was declared lost and is acknowledged late, which release has
// already removed from the record, so ackOutcome.mark never sees it. In other
// cases the function returns 0 and keeps ecnLast. A frame mixed in the first
// sense keeps the whole rise: the cumulative counts do not say which packets
// were marked, and reducing is the safe side. The date the caller passes to
// onMarked in such a frame is out.latestSentAt, the latest send time among
// all the tracked packets it newly acknowledges, whichever path sent them, so
// it can come from a packet off the path in use. That is a choice, not a
// property. Callers hold mu.
// Appendix A.4's two extra failure cases — every marked packet lost, or
// every one CE-marked — are not applied: they would fail ECN on a burst of
// loss or on a queue fully congested, where the marks are doing their job;
// the counts' own checks (§13.4.2.1) are the ones kept.
func (c *Conn) validateECNLocked(space int, f Frame, out ackOutcome) (newCE int) {
	sp := &c.spaces[space]
	// The frame's own Largest Acknowledged field, not the largest tracked
	// packet it newly acknowledges: this end tracks ack-eliciting packets
	// only, and a frame whose largest is one of its ACK-only packets still
	// raises the field and carries counts that may have grown. Read on the
	// tracked packets alone, its CE increase would wait for a later frame.
	raised := !sp.ecnSawAck || f.largest > sp.ecnLargest
	if raised {
		sp.ecnLargest, sp.ecnSawAck = f.largest, true
	}
	if !raised {
		// A frame that does not increase the largest acknowledged number
		// is old or reordered news, and MUST NOT fail validation.
		return 0
	}
	counts, ok := ackECNCounts(f)
	if !ok {
		// A peer that reports no counts for packets that left marked
		// either cannot read the field or sits behind a path that
		// clears it; either way the marks buy nothing.
		if out.newlyAckedECT0OnPath > 0 {
			c.ecn.phase = ecnFailed
		}
		return 0
	}
	// Kept whatever the verdict, and once validation has failed too: a
	// path change starts it again (ecnState.reset), and the CE marks the
	// peer counted until then are not new on the next path.
	prev := sp.ecnLast
	sp.ecnLast = counts
	if c.ecn.phase == ecnFailed {
		return 0
	}
	switch {
	case counts[0] < prev[0] || counts[1] < prev[1] || counts[2] < prev[2]:
		// Counts only grow; a decrease is a peer that lost track.
		c.ecn.phase = ecnFailed
	case counts[0]-prev[0]+counts[2]-prev[2] < uint64(out.newlyAckedECT0) && out.newlyAckedECT0OnPath > 0: //nolint:gosec // G115: a count of packets, positive
		// Fewer ECT(0)-or-CE arrivals than packets that left ECT(0): the
		// network cleared the mark on some of them. The shortfall fails
		// the current path only when the frame acknowledges some of its
		// packets: with none, the counts say nothing of it, and the guard below
		// still reads the counts. A frame mixing both paths cannot say whose
		// marks went missing, and not marking is the safe side: it fails
		// the current path.
		c.ecn.phase = ecnFailed
	case counts[1] != 0 || counts[0]+counts[2] > sp.ecnSent:
		// A codepoint this end never applied, or more marked arrivals
		// than departures: something on the path remarks packets.
		c.ecn.phase = ecnFailed
	default:
		if out.newlyAckedECT0OnPath > 0 {
			c.ecn.phase = ecnCapable
		}
		if (f.largest < sp.sent.pathStartPN || out.largestOffPath) && out.newlyAckedECT0OnPath == 0 {
			// The packet of largest number acknowledged did not leave on the
			// path in use (below its first number, ACK-only ones included, or
			// a tracked off-path packet), and the frame acknowledges no ECT(0)
			// packet of that path: the CE rise is not its own (RFC 9000 §9.4,
			// RFC 9002 §7). ecnLast already holds the counts, so the next
			// frame does not read the rise as new.
			return 0
		}
		// Bounded by ecnSent, a count of this end's packets: fits an int.
		return int(counts[2] - prev[2]) //nolint:gosec // G115: see above
	}
	return 0
}

// ecnSocket asks pc's kernel to report the ECN field of every datagram
// read from it, and reports whether the socket can carry marks at all —
// one answer for both directions, since a platform that offers one offers
// the other.
func ecnSocket(pc net.PacketConn) bool {
	switch pc := pc.(type) {
	case *net.UDPConn:
		return udp.EnableECN(pc) == nil
	case *sourcedConn:
		return udp.EnableECN(pc.UDPConn) == nil
	}
	return false
}

// dfSocket sets the Don't Fragment option on pc, with the per-flow IPv6
// label where the platform has one (udp.Configure): RFC 9000 §14 asks for
// DF "if possible", and on the caller's *net.UDPConn it is — the same
// socket ecnSocket already configures. Best effort, like ecnSocket: a
// platform without the option, or a socket of another type, leaves the
// datagrams fragmentable and the transport's search (pmtu.go) the only
// guard. Idempotent: a socket udp.Listen already configured takes the
// option again without change.
//
// It reports false when pc is a socket it configures and the option could
// not be set — a platform without it, a socket that refused it: the path
// search must not run there (Conn.fragmentable). A socket of another type
// reports true: it is the caller's, configured as the caller chose.
func dfSocket(pc net.PacketConn) bool {
	switch pc := pc.(type) {
	case *net.UDPConn:
		return udp.Configure(pc) == nil
	case *sourcedConn:
		return udp.Configure(pc.UDPConn) == nil
	}
	return true
}

// socketOptions is what configuring a socket gave.
type socketOptions struct {
	fragmentable bool // Don't Fragment could not be set (dfSocket)
	ecn          bool // the socket reports and sets the ECN field (ecnSocket)
}

// configureSocket sets on pc the options this package sends and reads with:
// several system calls. A [Listener] makes them once per socket, when it
// opens, and never for a connection it manages, on admission or on a path
// change; a connection that owns its socket makes them on each new path
// (socketOptionsLocked), since [Conn.Rebind] hands it a socket the caller
// opened.
func configureSocket(pc net.PacketConn) socketOptions {
	return socketOptions{fragmentable: !dfSocket(pc), ecn: ecnSocket(pc)}
}

// socketOptionsLocked returns what configuring c.pc gave: the [Listener]'s
// record of its shared socket, or, on a socket the connection owns, what
// configuring it now gives. Callers hold mu.
func (c *Conn) socketOptionsLocked() socketOptions {
	if c.sharedOptions != nil {
		return c.sharedOptions(c.pc)
	}
	return configureSocket(c.pc)
}

// useSocketOptions takes what configuring c.pc gave, before anything leaves
// on it: datagrams that must not be fragmented (§14), and ECN marks, which
// need a socket that reports the field — one that cannot leaves the path on
// failed, which marks nothing (§13.4.2.2).
func (c *Conn) useSocketOptions(opts socketOptions) {
	c.fragmentable, c.ecnRecv = opts.fragmentable, opts.ecn
	c.ecn.reset(opts.ecn)
}

// readDatagram reads one datagram from pc and, where the socket reports it
// (ecnOK, from ecnSocket), the ECN field it arrived with. oob is scratch
// for the control messages, at least udp.PacketInfoLen long.
func readDatagram(pc net.PacketConn, ecnOK bool, buf, oob []byte) (n int, from net.Addr, ecn uint8, err error) {
	if uc, ok := pc.(*net.UDPConn); ok && ecnOK {
		n, oobn, _, addr, err := uc.ReadMsgUDP(buf, oob)
		if err != nil {
			return 0, nil, 0, err
		}
		ecn, _ = udp.PacketECN(oob[:oobn])
		return n, addr, ecn, nil
	}
	n, from, err = pc.ReadFrom(buf)
	return n, from, 0, err
}

// writeMarked sends one datagram with its ECN field set to ecn, through
// the socket's control message. A socket this cannot drive sends it
// unmarked; the records say marked, and the peer's counts then fail
// validation, which is the right outcome for a path that cannot mark.
// oob is scratch, returned grown for reuse.
func writeMarked(pc net.PacketConn, b []byte, to net.Addr, ecn uint8, oob []byte) (scratch []byte, err error) {
	ua, isUDP := to.(*net.UDPAddr)
	var uc *net.UDPConn
	switch pc := pc.(type) {
	case *net.UDPConn:
		uc, oob = pc, oob[:0]
	case *sourcedConn:
		uc, oob = pc.UDPConn, append(oob[:0], pc.oob...)
	}
	if uc == nil || !isUDP {
		_, err = pc.WriteTo(b, to)
		return oob, err
	}
	ap := ua.AddrPort()
	oob = udp.AppendECN(oob, ecn, ap.Addr())
	_, _, err = uc.WriteMsgUDPAddrPort(b, oob, ap)
	return oob, err
}

// ackECNCounts returns the ECT(0), ECT(1) and CE counts of an ACK frame of
// type 0x03 (§19.3.2), false for a plain ACK. parseACK proved the frame
// decodes; the walk here only finds where the ranges end.
func ackECNCounts(f Frame) (counts [3]uint64, ok bool) {
	if f.Type&1 == 0 {
		return counts, false
	}
	var count, skip uint64
	b, err := takeVarints(f.Data, &count, &skip)
	if err != nil {
		return counts, false
	}
	for range count {
		if b, err = takeVarints(b, &skip, &skip); err != nil {
			return counts, false
		}
	}
	if _, err = takeVarints(b, &counts[0], &counts[1], &counts[2]); err != nil {
		return counts, false
	}
	return counts, true
}
