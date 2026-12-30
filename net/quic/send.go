package quic

import (
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"sync"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// The send path. Every packet leaves through writePacketLocked, which is what
// makes the bookkeeping single-sourced: packet numbers, in-flight accounting,
// retransmission state and Initial padding all happen in one place, under the
// connection's lock. Most come to it by sendPacketLocked, which waits for the
// keys, and for the window and the pacer when the caller asks
// (sendOpts.waitCwnd), then adds the acknowledgement, the grants and the
// control frames owed; a CONNECTION_CLOSE, an acknowledgement sent alone and
// a path MTU probe go to it directly.

// sendOpts is what a caller declares about the payload it is sending.
type sendOpts struct {
	// waitCwnd blocks until the congestion window has room. Stream data
	// waits; control frames, acknowledgements and probes do not — an ACK is
	// how the window reopens, and a probe is how a stall is detected, so
	// making either wait would be the deadlock it exists to break.
	//
	// RFC 9002 §7 says a sender MUST NOT send if bytes in flight would
	// exceed the window "unless PTO or entering recovery", and this is where
	// that rule is kept and where it is knowingly not: the window gates
	// stream data (here), the retransmission queue and the control queue
	// (canSend in retransmitLocked and takeQueuedLocked), which is every
	// send that can be large or repeated. A RESET_STREAM, a STOP_SENDING,
	// the keepalive PING, the PING of a graceful close and the PING joined
	// to an ACK sent alone (sendAckAloneLocked, one per ackAlonePingEvery
	// packet numbers) go out ungated (the sites say "see
	// sendOpts.waitCwnd"): each is a few dozen bytes,
	// one per application action or timer, and holding it behind the window
	// would hold what it frees — a reset waits on the data it cancels, a
	// keepalive misses the idle clock it serves. Flow-control grants are the
	// same choice, written at takeQueuedLocked. The excess is bounded by the
	// count of such events, as a probe's is by the PTO (§7.5), and all of
	// it together by the sent record's bound (maxTrackedPackets): a peer
	// that acknowledges none of these sends fills the record, and is
	// closed at its next packet.
	//
	// Two ungated sends answer the peer instead, at the peer's pace, and
	// carry their own bound. The RESET_STREAM that answers a STOP_SENDING
	// holds its stream's slot while its record stands (maybeRemoveLocked):
	// a peer that never acknowledges has as many in flight as streams it
	// may open. A PATH_RESPONSE on the path in use fits in the window or
	// waits for room (heldResponse), up to the sent record's bound rather
	// than its half (canAnswerLocked); one toward another path leaves
	// ungated, while fewer than maxOffPathAnswers off-path packets wait for
	// their acknowledgement (answerPathChallengesLocked).
	waitCwnd bool
	// deadline bounds that wait (Stream.SetWriteDeadline); nil, or a zero
	// time, waits without bound. It points at the stream's deadline rather
	// than copying it, and is read under mu at every wake: SetWriteDeadline
	// moves it while the writer waits, and wakes the writer to see it.
	deadline *time.Time
	// recheck is asked, after every wake from that wait — and before and
	// after every sleep of the wait for keys (awaitSealLocked), which
	// releases mu too — whether the payload is still owed; a non-nil
	// answer abandons the send and is what the caller returns. Ping's is
	// its context's error. The wait releases mu, so the state the
	// caller checked before building the frame may be gone by the time the
	// window reopens — and for a STREAM frame that state is the stream's.
	// Callers hold mu when it runs.
	//
	// What it is for. A writer parked here had already built its frame at
	// s.writeOff and charged its credit. A STOP_SENDING arriving meanwhile
	// is read on the receive goroutine, which abandons this end's sending
	// direction and answers RESET_STREAM with a final size of exactly that
	// s.writeOff (§3.5, onStopSendingLocked) — then broadcasts, and the
	// writer would wake up and send its frame at the offset just declared
	// final. RFC 9000 §3.3 forbids a STREAM frame after RESET_STREAM, and
	// §4.5 has the receiver answer bytes past the final size with
	// FINAL_SIZE_ERROR, as this package, quic-go and ngtcp2 do: the whole
	// connection would die, with every other request in flight on it, because
	// one request was cancelled.
	recheck func() error
	// ackOnly marks a packet that elicits no acknowledgement and is not
	// counted in flight (RFC 9002 §2).
	ackOnly bool
	// carriesAck says an ACK frame rode along with the payload: what
	// completes this end's answer to the peer's key update (RFC 9001 §6.2).
	carriesAck bool
	// ackDue says that ACK paid a debt — owed, or waiting on the
	// delayed-ACK timer — rather than riding along because Initial and
	// Handshake packets always carry one (resend). Only a debt is owed
	// again when the packet is withheld (withholdLocked).
	ackDue bool
	// lineage is the payload's, when it comes off the retransmission queue
	// (retransmitLocked, a probe): the sent record keeps it beside the
	// packet (sentTracker.recordResend), which a loss
	// queues the payload again in (queueLost), and a withheld payload
	// goes back to the queue in it (withholdLocked), so the
	// acknowledgement of another packet that carried it still finds it
	// (handleAck).
	lineage *lineage
	// noRetrans drops the payload from loss recovery: a probe resends bytes
	// that are already queued elsewhere, and recording them again would
	// duplicate them on the next loss.
	noRetrans bool
	// to overrides the destination address, nil meaning the peer's current
	// one. Only a PATH_RESPONSE uses it (RFC 9000 §9.3: the answer goes
	// back to the address the challenge came from, which during a
	// migration is not the path in use).
	to net.Addr
	// via overrides the socket the datagram leaves from, nil meaning the
	// connection's own. Only a PATH_RESPONSE uses it: §8.2.2 wants the
	// answer on the path the challenge arrived by, and on a server with a
	// preferred address (§9.6) that may be the other socket.
	via net.PacketConn
	// dcid overrides the destination identifier a short header names, nil
	// meaning the one in use. A datagram for a path other than the one in
	// use sets it — a probe, an answer on a new address, a challenge to the
	// path left: that path is reached under an identifier never used on
	// another (§9.5), while the path in use keeps its own.
	dcid []byte
	// own declares the payload freshly allocated and never touched again by
	// the caller, so the retransmission record may keep it instead of
	// copying it — one whole-payload copy per packet on the hot paths that
	// build their frame per call (Stream.Write, the retransmission queue).
	own bool
	// spare, with own, says the payload was built in a buffer of
	// streamFrames (takeStreamFrame): the acknowledgement hands it back. A
	// payload anything else may still read is not spare.
	spare bool
	// padTo expands a 1-RTT datagram with PADDING to this size — or, on a
	// path still under the §8.1 limit, to as much of it as the budget
	// allows. PATH_CHALLENGE and PATH_RESPONSE use it: §8.2.1 wants them
	// expanded "unless the anti-amplification limit does not permit", and
	// a probe padded past the budget is not sent at all.
	padTo int
	// pmtuProbe marks a DPLPMTUD probe (pmtu.go): recorded in flight so its
	// acknowledgement proves the size and its loss moves to the next try,
	// but released from flight without a congestion event when lost.
	pmtuProbe bool
	// leaving marks a packet sent on the path this end is moving off: off
	// the path for recovery (RFC 9000 §9.4), whatever its destination and
	// socket say. The old path's first PATH_CHALLENGE needs it — it leaves
	// before the peer address and the socket change, so neither tells it
	// apart from the path in use (migrateLocked).
	leaving bool
	// close marks this end's own CONNECTION_CLOSE: the one packet
	// writePacketLocked still writes once closeSent is set, and one that
	// never coalesces — it must leave now.
	close bool
}

// chunkMargin is what maxStreamChunk leaves of a datagram for what is not
// payload: a short header under the longest connection identifier (1+20),
// the packet number (4), the AEAD tag (16) and a frame header, with a few
// bytes to spare for an acknowledgement that rides along. Not a bound for
// every packet: a 0-RTT one has a long header (streamChunkLocked).
const chunkMargin = 64

// maxStreamChunk is how much payload fits one packet of the common kind — a
// 1-RTT one — whatever the stream, and the cut of those callers that carry no
// stream frame of their own. A STREAM frame is cut by streamChunkLocked and a
// CRYPTO frame by cryptoChunkLocked, which know their packet's header.
func (c *Conn) maxStreamChunk() int {
	return c.maxDatagram - chunkMargin
}

// streamChunkLocked is how much payload s's next STREAM frame carries: the
// datagram less what the packet costs beyond it (packetOverhead, which knows
// a 0-RTT packet's long header with both connection identifiers) and the
// frame's own header at its longest for this stream and this offset — the
// type, the identifier, the offset and a length of at most maxDatagram. Never
// less than maxStreamChunk's margin leaves, so that the common packet keeps
// its size and its room for an acknowledgement; more only where the header
// asks for it. Callers hold mu.
func (c *Conn) streamChunkLocked(s *Stream) int {
	header := 1 + varintBytes(uint64(s.id)) + varintBytes(s.writeOff) + varintBytes(uint64(c.maxDatagram)) //nolint:gosec // G115: a datagram size, positive
	return c.maxDatagram - max(chunkMargin, c.packetOverhead(spaceApplication)+header)
}

// cryptoChunkLocked is how much handshake data space's next CRYPTO frame
// carries: the datagram less what the packet costs beyond it (packetOverhead,
// which counts both connection identifiers and an Initial's Retry token) and
// the frame's own header at its longest for this offset. Never less than
// maxStreamChunk's margin leaves, with the token's field taken out of it, so
// that the common packet keeps its size and its room for an acknowledgement;
// more only where the header asks for it. Callers hold mu.
func (c *Conn) cryptoChunkLocked(space int) int {
	header := 1 + varintBytes(c.spaces[space].cryptoOff) + varintBytes(uint64(c.maxDatagram)) //nolint:gosec // G115: a datagram size, positive
	margin := chunkMargin
	if space == spaceInitial && len(c.retryToken) > 0 {
		margin += varintBytes(uint64(len(c.retryToken))) + len(c.retryToken)
	}
	return c.maxDatagram - max(margin, c.packetOverhead(space)+header)
}

// sendPacketLocked seals payload as one packet in space's level and writes it
// as one datagram. Callers hold mu.
//
// sendPacketLocked runs in this order: send nothing once the connection is
// closing or draining; wait for the space's keys, rechecking what the caller
// built if it waited; wait for the congestion window and the pacer when the
// caller asks; read the clock, now that the waits are over; put the
// acknowledgement this space owes in front, unless the packet leaves off the
// path in use; append the grants and control frames owed in the application
// space; then seal and write the datagram (writePacketLocked).
func (c *Conn) sendPacketLocked(space int, payload []byte, opts sendOpts) error {
	if c.draining || c.closeSent {
		return errClosed
	}
	sp := &c.spaces[space]
	waited := !c.canSealLocked(sp, space)
	if err := c.awaitSealLocked(sp, space, opts.deadlineLocked(), opts.recheck); err != nil {
		return err
	}
	if waited && opts.recheck != nil {
		// The wait for keys releases mu as the wait for the window below
		// does, and the caller's frame was built before it: a Reset in
		// between declares the final size at the bytes written so far, and
		// this frame would go past it (RFC 9000 §19.4, FINAL_SIZE_ERROR at
		// the peer).
		if err := opts.recheck(); err != nil {
			return err
		}
	}

	if opts.waitCwnd {
		// The first packet of a write is where it asks whether the sender
		// had run out of data (writeBeginLocked): on this clock reading, and
		// only if the window has room at once — a write that waits for the
		// window found it full.
		check := c.limitCheck
		c.limitCheck = false
		for {
			// Lost data first (RFC 9000 §13.3): a writer woken by the
			// acknowledgement that opened the window may reach here before
			// the retransmission pass that follows the packet's frames,
			// and would otherwise spend the window on new data while the
			// queue waits. The pass takes what the window and the pacer
			// allow; the check below then sees the window it left.
			if c.spaces[space].retrans.len() > 0 {
				c.retransmitLocked()
			}
			ready := c.canSendLocked(len(payload) + 64)
			if ready {
				// The window has room; the pacer decides *when*. A deficit
				// arms a deadline the timer loop answers with a broadcast —
				// an ACK arriving sooner broadcasts too, and the loop simply
				// re-prices the wait.
				now := time.Now()
				if check && c.checkAppLimitedLocked(now) {
					c.appLimitedMarks++
				}
				rate := c.cc.pacingRate(c.rtt.current())
				c.pacer.refill(now, rate)
				d := c.pacer.delay(rate)
				if d == 0 {
					c.writeSent = now
					break
				}
				c.armPaceLocked(now.Add(d))
			}
			check = false
			if err := c.waitForCreditLocked(opts.deadlineLocked()); err != nil {
				return err
			}
			if c.draining || c.closeSent {
				return errClosed
			}
			if err := c.awaitSealLocked(sp, space, opts.deadlineLocked(), opts.recheck); err != nil {
				return err
			}
			if opts.recheck != nil {
				if err := opts.recheck(); err != nil {
					return err
				}
			}
			// The datagram size may have fallen while this waited — a
			// black hole detected, a migration, a Rebind — and a payload
			// cut for the old size would leave larger than the path was
			// just found to carry (§14.2). The caller cuts it again.
			if c.packetOverhead(space)+len(payload) > c.maxDatagram {
				return errRefit
			}
		}
	}

	if space == spaceApplication && (len(payload) > 0 || len(c.grants) > 0) {
		// Asked before a frame leaves its queue or an ACK is settled for
		// this packet: writePacketLocked refuses it all the same, and what
		// it would have carried is then nowhere. Control frames alone stop
		// earlier, at canSendLocked's half of the bound; a PATH_RESPONSE
		// stops at the bound itself, before it is sent (canAnswerLocked).
		if err := c.recordRoomLocked(); err != nil {
			return err
		}
	}

	// Anything owed rides along: this space's acknowledgement, and the
	// grant and control queues (application space) — as much of them as
	// fits beside the payload under maxDatagram, cut on a frame boundary;
	// the rest waits for the next packet, or for flushControlLocked, which
	// sends packet after packet until the queues are empty. Neither queue
	// rides a payload that goes again, resent or probed (see below). Any
	// other packet takes the grants — their cwnd exemption is theirs, not
	// the carrier's — while the control queue rides only when the window has
	// room for the extra bytes: a cwnd-exempt carrier (a grant flush, a
	// PING) must not smuggle past the window what flushControlLocked just
	// deferred for lacking it.
	//
	// A noRetrans packet carries neither: nothing records it for recovery,
	// so frames riding it would be gone for good if it were lost — or
	// withheld by the amplification budget, which skips such a packet
	// outright. They stay queued for the next packet that recovery covers.
	//
	// The ACK is encoded first — its size decides the room left — and
	// settled last: an empty call from flushControlLocked, when the window
	// has no room for the control queue, sends nothing and owes it still.
	//
	// An ACK not yet owed rides too: §13.2.1 says an endpoint SHOULD send an
	// ACK frame with other frames when there are new ack-eliciting packets
	// to acknowledge. Carrying only an owed one would leave the delayed ACK
	// of a request to its own datagram 25 ms after the response has gone
	// without it — up to one ACK-only packet per request on a server
	// answering small requests, measured at 0.6 per request with 20,000
	// requests over HTTP/3.
	now := time.Now()
	var ack []byte
	// Not off the path in use: a datagram toward another address or from
	// another socket is a probe — PATH_CHALLENGE, PATH_RESPONSE, PADDING
	// (§9.1) — and an ACK would make it non-probing, which a server must
	// not send toward an address it has seen no non-probing packet from
	// (§9) nor from its preferred address before that path is validated
	// (§9.6.2). The ACK waits for the next packet on the path; an answer
	// on the path itself keeps it (§9.3.3 has that one non-probing).
	offPath := (opts.via != nil && opts.via != c.pc) || (opts.to != nil && !sameAddr(opts.to, c.peer))
	// In the Initial and Handshake spaces an ACK rides every packet once
	// anything was received there, owed or not — §13.2.1's "when sending a
	// packet for any reason, an endpoint SHOULD attempt to include an ACK
	// frame if one has not been sent recently". A handshake whose one ACK
	// is lost otherwise leaves the peer blind until it next elicits one:
	// under loss, a client's two ACKs of quiche's first ServerHello half can
	// both drop while its probes get through bare, and quiche's PTO resends
	// only that first half, never the lost tail, until Dial expires. A few
	// bytes in packets that leave
	// rarely, and the client's Initials are padded to 1200 anyway.
	resend := space != spaceApplication && len(sp.ack.ranges) > 0
	if owed := sp.ack.owes(now); !offPath && (owed || sp.ack.pending() || resend) {
		ack = sp.ack.encodeAck(c.ackScratch[:0], now)
		c.ackScratch = ack
		// An ACK that does not fit beside the payload under maxDatagram
		// leaves ahead in a packet of its own, as flushAcksLocked would
		// send it. A peer that opens maxAckRanges gaps makes the frame a
		// few hundred bytes, and a full stream chunk (maxStreamChunk)
		// leaves room for the header, the tag and a short ACK, not that
		// one: carried anyway, the datagram would exceed what the path
		// and the peer accept (§14.1 — the peer may discard it outright).
		// The chunk is not cut, so a full chunk stays one packet; the
		// extra datagram is the price of the peer's gaps. One not yet owed
		// simply stays behind for its timer.
		//
		// The same holds for the congestion window (RFC 9002 §7): the gates
		// that let this packet through — the writer's above, the
		// retransmission and CRYPTO passes — counted the payload and 64
		// bytes of header, tag and slack, which a short ACK fits in and a
		// gapped one does not. An ACK-only packet is not in flight, so
		// leaving ahead keeps the flight under the window; a packet over
		// the window without its ACK is cwnd-exempt (a probe, a grant
		// flush) and keeps it. The application space only: a client's
		// Initial is padded to 1200 bytes whatever it carries, and the
		// handshake spaces' ACKs stay short.
		size := c.packetOverhead(space) + len(ack) + len(payload)
		if len(payload) > 0 && (size > c.maxDatagram || space == spaceApplication && c.ackOverflowsWindowLocked(size, len(ack))) {
			if owed {
				_ = c.writePacketLocked(sp, space, sp.ack.appendAck(nil, now), nil, sendOpts{ackOnly: true}, now)
			}
			ack = nil
		}
	}
	retransPart := payload
	// The queues do not ride a payload that goes again: a packet has one
	// lineage, and an acknowledgement of another packet that carried the
	// payload says nothing of frames that only this one would. They leave in
	// the next packet (flushControlLocked).
	if space == spaceApplication && !opts.noRetrans && opts.lineage == nil && (len(c.grants) > 0 || len(c.control) > 0) {
		room := c.maxDatagram
		if len(payload) > 0 {
			// Nor past what the anti-amplification limit leaves: the queues
			// would have the payload withheld with them.
			room = min(room, c.amplLeftLocked())
		}
		room -= c.packetOverhead(space) + len(ack) + len(payload)
		if queued := c.takeQueuedLocked(room, len(ack)+len(payload)); len(queued) > 0 {
			retransPart = append(queued, payload...)
			opts.spare = false // the record keeps queued's buffer now, not the caller's
			// Control frames are cheap to lose only if someone resends
			// them; they carry window and stream grants, so they are
			// retransmittable and ride the same recovery as the payload.
			payload = retransPart
		}
	}
	if len(payload) == 0 {
		return nil
	}
	if len(ack) > 0 {
		payload = append(ack[:len(ack):len(ack)], payload...)
		opts.ackDue = sp.ack.owes(now) || sp.ack.pending()
		sp.ack.settle()
		opts.carriesAck = true
	}

	return c.writePacketLocked(sp, space, payload, retransPart, opts, now)
}

// ackOverflowsWindowLocked reports whether a packet of size bytes, ack of
// them its ACK frame, would fit the congestion window without the ACK and
// does not with it. Read off the window, not through canSend: the payload
// leaves either way, so this is no refusal for §7.8 to count. Callers hold
// mu.
func (c *Conn) ackOverflowsWindowLocked(size, ack int) bool {
	room := c.cc.window() - c.cc.bytesInFlight()
	return size > room && size-ack <= room
}

// shortPacketOverhead is what a 1-RTT packet costs on the wire beyond its
// payload: the short header, the packet number and the AEAD tag.
func (c *Conn) shortPacketOverhead() int {
	const pnLen = 4
	return 1 + len(c.dcid) + pnLen + 16
}

// sendsEarlyLocked reports whether an application packet sent now leaves in
// 0-RTT: a DialEarly client before its 1-RTT keys (writePacketLocked).
// Callers hold mu.
func (c *Conn) sendsEarlyLocked() bool {
	return c.spaces[spaceApplication].sealer == nil && c.earlySealer != nil
}

// errRefit is sendPacketLocked's answer to a waiting writer whose payload no
// longer fits the datagram size it woke to: nothing was sent, and the
// writer builds its frame again for the size now in force.
var errRefit = errors.New("quic: the datagram size fell while the packet waited")

// errRecordFull is writePacketLocked's refusal of an ack-eliciting packet
// while the application space's sent record is at its bound.
var errRecordFull = errors.New("quic: the sent record is at its bound")

// recordRoomLocked is errRecordFull when the application space's sent record
// is at its bound (maxTrackedPackets): a packet that would join it is not
// sent, and the peer that let it fill is told at its next packet
// (recordFullLocked). Callers hold mu.
func (c *Conn) recordRoomLocked() error {
	if c.trackedLocked() < c.spaces[spaceApplication].sent.bound() {
		return nil
	}
	c.recordFull = true
	return errRecordFull
}

// canSendLocked is the congestion window's answer for n more bytes, with
// the sent record's half-bound behind it (maxTrackedPackets): every send
// the window gates but a PATH_RESPONSE on the path in use (canAnswerLocked)
// asks here, so a flow the window would let grow past the record's bound
// waits for acknowledgements instead. Callers hold mu.
func (c *Conn) canSendLocked(n int) bool {
	return c.cc.canSend(n) && 2*c.trackedLocked() < c.spaces[spaceApplication].sent.bound()
}

// canAnswerLocked is canSendLocked for a PATH_RESPONSE on the path in use:
// the congestion window's answer for n more bytes, with the record's full
// bound behind it rather than its half. RFC 9000 §8.2.2 lets congestion
// control alone delay the answer, and the half-bound is not congestion
// control; the full bound is the record's memory limit, which nothing
// ack-eliciting passes (recordRoomLocked), so an answer that meets it waits
// for an acknowledgement instead of being dropped there. What the answers
// take of the room above the half is bounded twice: by the window, which
// counts each of them in flight at up to 1200 bytes and grows only on
// acknowledgements, and by the peer's own packets: one answer packet per
// packet of challenges, more only when its answers fill more than one
// datagram. Past the window, or at the record's bound, one answer only is
// held (holdResponseLocked).
// The other sends above the half — grants, a RESET_STREAM in answer, path
// challenges, probes — find less room only while the peer leaves the
// answers unacknowledged, the case the record's bound closes on
// (recordFullLocked). Callers hold mu.
func (c *Conn) canAnswerLocked(n int) bool {
	return c.cc.canSend(n) && c.trackedLocked() < c.spaces[spaceApplication].sent.bound()
}

// trackedLocked is how many packets the application space's sent record
// holds, counting the gathered one not yet sealed, which joins it when
// sealed. Callers hold mu.
func (c *Conn) trackedLocked() int {
	n := len(c.spaces[spaceApplication].sent.packets)
	if p := c.dgramPend; p != nil && p.space == spaceApplication && !p.opts.ackOnly {
		n++
	}
	return n
}

// packetOverhead is what a packet of space costs on the wire beyond its
// payload: its header, the packet number and the AEAD tag. A long header's
// Length field is counted at two bytes, which covers any packet under
// maxDatagram. An application packet sent in 0-RTT carries a long header,
// sixteen bytes or so more than the short one it is counted at otherwise.
// Callers hold mu.
func (c *Conn) packetOverhead(space int) int {
	if space == spaceApplication && !c.sendsEarlyLocked() {
		return c.shortPacketOverhead()
	}
	const pnLen = 4
	n := 1 + 4 + 1 + len(c.dcid) + 1 + len(c.scid) + 2 + pnLen + 16
	if space == spaceInitial {
		n += varintBytes(uint64(len(c.retryToken))) + len(c.retryToken)
	}
	return n
}

// takeQueuedLocked lifts what fits in room bytes off the grant queue, then
// the control queue, whole frames only, and returns it as a fresh slice, nil
// when neither queue gives anything. Only the control bytes ask the
// congestion window (carried is what the packet already holds, counted
// against the window with them): refused, they stay queued and the grants
// still go. Both queues are this end's own encoding, so cutting them is a
// walk with the one frame parser. A NEW_CONNECTION_ID lifted counts as
// sent from here (sentLocalSeq): its packet lost, loss recovery sends the
// frame again under the same sequence.
//
// The control queue's stale frames — what changed while the queue held them
// made them stale (markControlStaleLocked) — leave it here, before the cut,
// when the window lets any of it go (controlStale): the *_BLOCKED frames carry the
// limit blocking "at the time that they are transmitted" (RFC 9000 §13.3),
// and a queue the window holds back is not transmitted, so it is walked once
// when it can leave, not once per grant or refund. The prune drops no
// RETIRE_CONNECTION_ID or NEW_CONNECTION_ID, so the two counters still match
// the queue. Callers hold mu.
func (c *Conn) takeQueuedLocked(room, carried int) []byte {
	var out []byte
	if n, _, _ := cutFrames(c.grants, room); n > 0 {
		out = append(out, c.grants[:n]...)
		c.grants = c.grants[n:]
		if len(c.grants) == 0 {
			c.grants = nil
		}
		room -= n
	}
	if c.controlStale && c.canSendLocked(carried+len(out)+64) {
		c.controlStale = false
		if c.control = c.pruneStaleLocked(c.control); len(c.control) == 0 {
			c.control = nil
		}
	}
	if n, retires, newCIDs := cutFrames(c.control, room); n > 0 && c.canSendLocked(carried+len(out)+n+64) {
		out = append(out, c.control[:n]...)
		c.control = c.control[n:]
		if len(c.control) == 0 {
			retires, newCIDs = len(c.controlRetires), len(c.controlNewCIDs)
		}
		if newCIDs > 0 {
			// Queued in the order issued, so the last to leave is the highest.
			c.sentLocalSeq = max(c.sentLocalSeq, c.controlNewCIDs[newCIDs-1]+1)
		}
		c.controlRetires = c.controlRetires[retires:]
		c.controlNewCIDs = c.controlNewCIDs[newCIDs:]
		if len(c.control) == 0 {
			c.control, c.controlRetires, c.controlNewCIDs = nil, nil, nil
		}
	}
	return out
}

// cutFrames is the length of the longest prefix of q that ends on a frame
// boundary and is no longer than room, with how many RETIRE_CONNECTION_ID
// and NEW_CONNECTION_ID frames that prefix holds — the two queue counters
// that must follow the frames out. The whole queue when it fits, without a
// walk; q holds frames this end encoded, so the parse cannot fail, and a
// failure would only leave the rest queued.
func cutFrames(q []byte, room int) (n, retires, newCIDs int) {
	if len(q) <= room {
		return len(q), 0, 0
	}
	for n < len(q) {
		f, rest, err := parseFrame(q[n:])
		if err != nil {
			return n, retires, newCIDs
		}
		l := len(q) - n - len(rest)
		if n+l > room {
			return n, retires, newCIDs
		}
		n += l
		switch f.Type {
		case frameRetireConnectionID:
			retires++
		case frameNewConnectionID:
			newCIDs++
		}
	}
	return n, retires, newCIDs
}

// initialPadding is how many zero bytes an Initial packet's payload needs so
// the full datagram reaches 1200 bytes (RFC 9000 §14.1), given the header
// already written, the packet number's width, and the payload's length
// before padding — all excluding the length field and the 16-byte AEAD tag,
// which this adds itself. Alone in its datagram, a packet's header is far
// too short for the padding to leave its Length field without a consistent
// width (initialPaddingAfter), so the width is the minimal one and dropped.
func initialPadding(headerLen, pnLen, payloadLen int) int {
	pad, _ := initialPaddingAfter(0, headerLen, pnLen, payloadLen)
	return pad
}

// initialPaddingAfter is initialPadding for a packet that closes a datagram
// already holding before bytes of other packets (§12.2 coalescing): the
// padding tops the whole datagram up to 1200, not this packet alone. It also
// returns the width the Length field is to be encoded on, which sealLocked
// honours.
//
// The length field's own width depends on what it is about to describe,
// which depends on how much padding closes the gap to 1200 — a circularity
// solved in two steps: size the padding against the width the unpadded
// length needs, and if the padded length crossed a varint threshold (64,
// 16384, ...), widen the field and shrink the padding by as much. There is
// at most one threshold between "no padding" and 1200 bytes, so one step
// back is all it takes — and the shrunk padding may land the length right
// under the threshold again, where no width is consistent with its own
// padding (before + headerLen = 1135 with a closing packet of 43 payload
// bytes or fewer: width 1 pads the length to 64, width 2 to 63). The wider
// field then stays, encoded on more bytes than its value needs: RFC 9000 §16
// allows every field but the frame type to be, and the datagram still
// lands on 1200 exactly. A fixed-point loop here panicked on that input.
func initialPaddingAfter(before, headerLen, pnLen, payloadLen int) (pad, lengthWidth int) {
	lengthWidth = varintBytes(uint64(pnLen + payloadLen + 16)) //nolint:gosec // G115: a sum of packet lengths, positive
	pad = max(1200-(before+headerLen+lengthWidth+pnLen+payloadLen+16), 0)
	if got := varintBytes(uint64(pnLen + payloadLen + pad + 16)); got > lengthWidth { //nolint:gosec // G115: a sum of packet lengths, positive
		lengthWidth = got
		pad = max(1200-(before+headerLen+lengthWidth+pnLen+payloadLen+16), 0)
	}
	return pad, lengthWidth
}

// takePNLocked consumes the next packet number of sp. In the application
// space it leaves a number unused about once per congestion window (RFC
// 9000 §21.4), so that a peer acknowledging numbers it never received
// can be caught; see sentTracker.skipNumber. The gap stays a number short
// of §12.3's 2^62-1 ceiling, which writePacketLocked checked just above.
func (c *Conn) takePNLocked(sp *space, space int) uint64 {
	if space == spaceApplication && sp.nextPN+1 < 1<<62-1 {
		window := uint64(10) // RFC 9002 §7.2's initial window, for a connection not yet set up
		if cwnd := c.cc.window(); c.maxDatagram > 0 && cwnd > 0 {
			window = uint64(cwnd / c.maxDatagram) //nolint:gosec // G115: both are positive
		}
		if sp.sent.skipNumber(sp.nextPN, window) {
			sp.nextPN++
		}
	}
	pn := sp.nextPN
	sp.nextPN++
	return pn
}

// pendingPacket is a packet built but not yet sealed: everything
// writePacketLocked decided — header up to the Length field, payload,
// packet number, destination — waiting for the one thing it cannot know
// alone, how much §14.1 padding it carries. When Initial and Handshake
// packets coalesce into one datagram (§12.2), only the packet that closes
// the datagram pads, and only once the datagram's size is known.
type pendingPacket struct {
	sp          *space
	space       int
	early       bool   // a 0-RTT packet: long header, sealed with Conn.earlySealer
	prefix      []byte // the long header up to, not including, Length
	payload     []byte
	retransPart []byte
	pn          uint64
	opts        sendOpts
	now         time.Time
	dest        net.Addr
	onPath      bool
	ecn         uint8 // the codepoint its datagram leaves with (§13.4.2)
}

// gatherLocked turns datagram coalescing on or off. On: writePacketLocked
// accumulates Initial and Handshake packets into one datagram and writes
// nothing. Off: whatever gathered is flushed, padded as §14.1 asks, in one
// write. The receive-and-pump sequence runs with it on, so the ACK a
// datagram provokes and the CRYPTO flight TLS answers it with leave
// together — where before, each padded itself to 1200 bytes and left
// alone. Callers hold mu.
func (c *Conn) gatherLocked(on bool) {
	c.gather = on
	if !on {
		c.flushDatagramLocked()
	}
}

// minInitialDatagram is the size a datagram carrying a client's Initial
// packet, or a server's ack-eliciting one, is padded to (RFC 9000 §14.1).
const minInitialDatagram = 1200

// owedOnPathLocked is what the gathered datagram will still add to amplSent
// when it leaves as it is: the packet not yet sealed, which sealLocked
// counts, and the padding §14.1 asks for when it carries an Initial. Zero
// when nothing is gathered for the path in use. Callers hold mu.
func (c *Conn) owedOnPathLocked() int {
	if p := c.dgramPend; p == nil || !p.onPath {
		return 0
	}
	n := c.gatheredLenLocked()
	if c.dgramPad {
		n = max(n, minInitialDatagram)
	}
	return n - len(c.dgram)
}

// amplCostLocked is what amplSent grows by, the gathered datagram included,
// once a packet of size bytes leaves on the path in use. pad says that its
// datagram is owed §14.1's padding, which size does not count while
// gathering. A packet that fits joins the gathered datagram, and the
// padding covers both; any other closes that datagram, which leaves with
// its own padding, and opens the next. Callers hold mu.
func (c *Conn) amplCostLocked(size int, pad, gathering bool) int {
	if n := c.gatheredLenLocked(); gathering && n > 0 && n+size <= c.maxDatagram {
		n += size
		if pad || c.dgramPad {
			n = max(n, minInitialDatagram)
		}
		return n - len(c.dgram)
	}
	if pad {
		size = max(size, minInitialDatagram)
	}
	return c.owedOnPathLocked() + size
}

// gatheredLenLocked is the size the gathered datagram would have if sealed
// now, padding excluded. Callers hold mu.
func (c *Conn) gatheredLenLocked() int {
	n := len(c.dgram)
	if p := c.dgramPend; p != nil {
		n += sealedLen(len(p.prefix), len(p.payload), 0)
	}
	return n
}

// sealedLen is a long-header packet's size on the wire: header prefix,
// Length field, packet number, payload with pad, AEAD tag.
func sealedLen(prefixLen, payloadLen, pad int) int {
	const pnLen = 4
	return prefixLen + varintBytes(uint64(pnLen+payloadLen+pad+16)) + pnLen + payloadLen + pad + 16 //nolint:gosec // G115: a sum of packet lengths, positive
}

// cryptoRoomLocked is how much CRYPTO payload still fits beside what the
// gathered datagram holds, header and frame overhead deducted — so a
// Handshake chunk sized to it fills the room an Initial's padding would
// otherwise waste. Zero when not gathering or when the room is too small
// to be worth a packet; the caller then takes its ordinary chunk, which
// starts a new datagram. Callers hold mu.
func (c *Conn) cryptoRoomLocked() int {
	if !c.gather || (len(c.dgram) == 0 && c.dgramPend == nil) {
		return 0
	}
	// Long header: first byte, version, two length-prefixed identifiers, a
	// token length (Initial only; Handshake carries none, but one byte of
	// slack is cheaper than a branch), a two-byte Length, four-byte packet
	// number, 16-byte tag; then the CRYPTO frame's type, offset and length
	// varints at their widest plausible.
	overhead := 1 + 4 + 1 + len(c.dcid) + 1 + len(c.scid) + 1 + 2 + 4 + 16 + 1 + 8 + 4
	room := c.maxDatagram - c.gatheredLenLocked() - overhead
	if room < 32 {
		return 0
	}
	return room
}

// flushDatagramLocked seals the pending packet — with the §14.1 padding when
// an Initial in the datagram requires it — and writes the datagram. A
// connection whose sending was halted since the packets were gathered drops
// them instead. It may have entered draining: §10.2.2, "an endpoint in the
// draining state MUST NOT send any packets", and a peer's CONNECTION_CLOSE
// coalesced behind an ack-eliciting packet arrives after that packet's
// acknowledgement was gathered. Or it ended in silence on another goroutine
// (suppressCloseLocked), the gathering being no single hold of mu. The guards
// of writePacketLocked and sendPacketLocked cannot see a packet already
// built. Callers hold mu.
func (c *Conn) flushDatagramLocked() {
	if c.dgramPend == nil && len(c.dgram) == 0 {
		return
	}
	if c.sendHalted.Load() {
		c.dgramPend, c.dgram, c.dgramPad = nil, c.dgram[:0], false
		return
	}
	c.flushBatchLocked() // what was sent before leaves before
	if p := c.dgramPend; p != nil {
		c.dgramPend = nil
		pad, lengthWidth := 0, 0
		if c.dgramPad {
			pad, lengthWidth = initialPaddingAfter(len(c.dgram), len(p.prefix), 4, len(p.payload))
		}
		// sealLocked fails only on Seal's invariant guards (a header
		// sample too short), which the constant 4-byte packet number makes
		// unreachable: there is no error here to handle.
		c.dgram, _ = c.sealLocked(c.dgram, p, pad, lengthWidth)
	}
	if n := len(c.dgram); c.dgramPad && n > 0 && n < minInitialDatagram {
		// An Initial is in the datagram and nothing is left to carry its
		// padding: the packet that was to close it was dropped (a 0-RTT
		// packet the server refused, or one whose keys were discarded or
		// replaced) or was never built. RFC 9000 §14.1 has the datagram
		// expanded "by adding PADDING frames to the Initial packet or by
		// coalescing the Initial packet", and says Initial packets "can
		// even be coalesced with invalid packets, which a receiver will
		// discard": zeros, which never begin a packet (readHeader), fill
		// it. They are charged as the padding of a packet would be, to the
		// amplification budget of the path in use (every Initial leaves on
		// it) and to nothing else: the datagram's packets were counted when
		// sealed, and the padding of an ACK-only packet is never in flight.
		c.dgram = append(c.dgram, make([]byte, minInitialDatagram-n)...)
		if c.amplActive {
			c.amplSent += int64(minInitialDatagram - n)
		}
	}
	if len(c.dgram) > 0 {
		_ = c.writeLocked(c.pc, c.dgram, c.peer, c.dgramECN)
	}
	c.dgram = c.dgram[:0]
	c.dgramPad = false
}

// dropDatagramLocked gives up the gathered datagram without writing it, for
// a caller about to take back what it carried. The pending packet, not yet
// sealed or recorded, goes back to the retransmission queue as a packet the
// amplification limit stops does (withholdLocked); the packets already sealed
// stay recorded as sent, and the caller owes them the same, takeAll on their
// space, which also gives their bytes back to the window. Callers hold mu.
func (c *Conn) dropDatagramLocked() {
	if p := c.dgramPend; p != nil {
		withholdLocked(p.sp, p.retransPart, p.opts)
	}
	c.dgramPend, c.dgram, c.dgramPad = nil, c.dgram[:0], false
}

// setDCIDLocked changes the destination connection ID this end sends under:
// a Retry's, the one the server's first packet pins, or a pooled one a
// migration, a rebind or a NEW_CONNECTION_ID's Retire Prior To moves to
// (adoptPeerCIDAtLocked), which may come before the handshake is confirmed
// — the pool fills from the peer's first 1-RTT packets, read under the
// pump's gathering — while the Initial and Handshake spaces still gather.
// The gathered datagram does not survive the change. A packet in it was
// built under the old identifier, one built after goes out under the new,
// and RFC 9000 §12.2 has it that "Senders MUST NOT coalesce QUIC packets
// with different connection IDs into a single UDP datagram." What was
// gathered leaves first, under the identifier it was built with; with
// nothing gathered, which is the rule once the handshake is confirmed, this
// writes nothing. This is the one place c.dcid is assigned after
// construction. Callers hold mu.
func (c *Conn) setDCIDLocked(cid []byte) {
	c.flushDatagramLocked()
	c.dcid = cid
}

// writePacketLocked is the wire half of sendPacketLocked: header, seal,
// padding, the datagram write, and the recovery bookkeeping — or, while
// gathering, everything but the seal and the write, which
// flushDatagramLocked finishes for the whole datagram at once.
//
// In order:
//
//  1. Refuse a connection that is draining or has said its close, and
//     decide whether this packet coalesces (Initial and Handshake only).
//  2. Build the header for the packet's space — long, or short with the key
//     phase, or 0-RTT for a DialEarly client before its 1-RTT keys.
//  3. Choose the destination (the peer, or a path being probed) and its
//     padding, and size the datagram.
//  4. Check the limits that may stop it: the amplification limit before the
//     peer's address is validated (§8.1), on the path or off it, the packet
//     number space (§12.3) and the AEAD's confidentiality limit (RFC 9001
//     §6.6).
//  5. Gathering: queue the packet for flushDatagramLocked. Otherwise take
//     the packet number, seal, and write — or keep it for the write batch.
func (c *Conn) writePacketLocked(sp *space, space int, payload, retransPart []byte, opts sendOpts, now time.Time) error {
	// Every packet passes here — acknowledgements, probes, retransmissions
	// and control frames included, not only what sendPacketLocked guards —
	// so this is where the two closed states refuse them. RFC 9000 §10.2.2:
	// an endpoint in the draining state "MUST NOT send any packets". Once
	// this end's CONNECTION_CLOSE left, §10.2.1 has the closing state keep
	// "only enough information to generate a packet containing a
	// CONNECTION_CLOSE frame": no MUST NOT, a choice, that nothing else
	// leaves. The close itself is the exception
	// (sendCloseLocked sets closeSent before writing it, and the closing
	// state replays the kept datagram without coming through here).
	if c.draining || (c.closeSent && !opts.close) {
		return errClosed
	}
	if space == spaceApplication && !opts.ackOnly {
		if err := c.recordRoomLocked(); err != nil {
			return err
		}
	}
	const pnLen = 4
	// A DialEarly client before its 1-RTT keys sends application data in
	// 0-RTT packets: a long header of type 1, sealed with the early keys
	// (RFC 9001 §4.6, RFC 9000 §17.2.3). Known here because the coalescing
	// decision below turns on it.
	early := space == spaceApplication && sp.sealer == nil && c.earlySealer != nil
	// Only Initial and Handshake packets coalesce, and never a
	// CONNECTION_CLOSE, which must leave now. Anything else first flushes
	// what gathered, so order on the wire is the order of sending.
	//
	// Two packets of one level may share the datagram: each call here is a
	// packet of its own, its acknowledgement in front, and a level's next
	// send during the same pump — sendCrypto's next chunk cut to the room
	// left, a Finished after the ACK of the server's flight — joins the
	// datagram as a second packet, not as frames of the first. §12.2 has
	// it the other way with a SHOULD: "An endpoint SHOULD include multiple
	// frames in a single packet if they are to be sent at the same
	// encryption level, instead of coalescing multiple packets at the same
	// encryption level." Not applied here, during the handshake only (the
	// 0-RTT case is ADR 0019's): merging would reopen the pending packet —
	// its payload, the part loss recovery resends, the acknowledgement it
	// carries — to save one header and one AEAD tag, some forty bytes,
	// in two or three datagrams per handshake. TestHandshakeFlightsCoalesce
	// logs what a loopback handshake sends: two Initial packets in the
	// server's second datagram, two Handshake packets beside the client's
	// Initial in its fourth.
	//
	// 0-RTT packets coalesce too, and for a reason of their own: they carry
	// a long header, so they have a Length field and may precede another
	// packet in the same datagram, which a short-header 1-RTT packet never
	// can (§12.2 — it has no Length field, so it is always the last packet
	// of its datagram). They coalesce under gathering, as the Initial and
	// Handshake packets do — gatherLocked(false) closes the datagram, and a
	// Retry's resend of the 0-RTT flight (handleRetry) runs under it — and
	// otherwise only while another writer is inside [Stream.Write] or
	// waiting for mu to get there (writersIn), because only then does the
	// gathered datagram have a known closer: the last writer out flushes
	// it. One writer on its own sends at once.
	//
	// What that is worth. A client that opens many streams at once and
	// writes a small request on each — 40 requests the moment the
	// connection opens, the shape of a 0-RTT resumption and of any
	// multiplexed request burst — would otherwise send one
	// datagram per write and a second for the end of each stream: some 140
	// datagrams of about 200 bytes for 10 KB of requests. A path that queues
	// 25 datagrams drops most of such a burst, and RFC 9001 §4.6.1 has the
	// lost 0-RTT data resent in 1-RTT packets once the keys are there,
	// which the interop runner counts against a 0-RTT client (at most
	// 0.5 x FILENAMELEN x NUM_FILES bytes in 1-RTT). Any path with a queue
	// does the same: a sender that pays a datagram per frame loses the ones
	// the queue has no room for, and pays for them twice.
	gathering := !opts.close && ((c.gather && (space != spaceApplication || early)) ||
		(early && c.writersIn.Load() > 1))
	if !gathering {
		c.flushDatagramLocked()
	}
	// The header and the sealed packet live in per-connection scratch:
	// both are consumed before this function returns — the header copied
	// into the sealed packet, the packet handed to WriteTo, which may not
	// retain it — and mu serialises every writer, so neither is ever alive
	// twice. Two allocations per packet, measured away.
	header := c.hdrScratch[:0]
	defer func() { c.hdrScratch = header[:0] }()
	needPad := false
	if space == spaceApplication && !early {
		// Short header, fixed bit set, §17.4 spin, RFC 9001 §6 key phase.
		// Under another identifier than c.dcid the spin bit is drawn for
		// this packet: c.spin, drawn for c.dcid, would tie the two.
		if opts.dcid != nil {
			header = append(header, 0x40|drawSpin()|c.ku.phase|byte(pnLen-1))
			header = append(header, opts.dcid...)
		} else {
			header = append(header, 0x40|c.spin|c.ku.phase|byte(pnLen-1))
			header = append(header, c.dcid...)
		}
	} else {
		typ := byte(packetInitial)
		switch {
		case early:
			typ = packetZeroRTT
		case space == spaceHandshake:
			typ = packetHandshake
		}
		header = append(header, 0xc0|typ<<4|byte(pnLen-1), 0, 0, 0, 1, byte(len(c.dcid))) //nolint:gosec // G115: a connection ID is at most 20 bytes; version 1
		header = append(header, c.dcid...)
		header = append(header, byte(len(c.scid))) //nolint:gosec // G115: a connection ID is at most 20 bytes
		header = append(header, c.scid...)
		if typ == packetInitial {
			header = varint.Append(header, uint64(len(c.retryToken)))
			header = append(header, c.retryToken...)
		}
		// An Initial must leave in a 1200-byte datagram (RFC 9000 §14.1) —
		// clients expand *every* datagram carrying one (ACKs and closes
		// included: a conformant server discards the smaller ones, and a
		// discarded ACK is a whole flight spuriously retransmitted), servers
		// the ack-eliciting ones, so path MTU is proven both ways. The
		// padding is PADDING frames *inside* a packet: zeros appended after
		// one would be parsed as a next packet and dropped as garbage, which
		// flushDatagramLocked accepts only when no packet is left to carry
		// the frames. Alone, the Initial pads itself; coalesced, the packet
		// closing the datagram does (flushDatagramLocked), so Handshake
		// payload fills the room.
		needPad = typ == packetInitial && (c.isClient || !opts.ackOnly)
		if needPad && !gathering {
			if pad := initialPadding(len(header), pnLen, len(payload)); pad > 0 {
				payload = append(payload[:len(payload):len(payload)], make([]byte, pad)...)
			}
		}
	}
	// Where this datagram goes: the peer's current address, unless the
	// caller is answering a PATH_CHALLENGE back to the address it came from.
	dest := c.peer
	onPath := true
	if opts.to != nil && !sameAddr(opts.to, c.peer) {
		dest, onPath = opts.to, false
	}
	// An off-path destination has books of its own when it is the address
	// the datagram in hand came from (Conn.offPath): what goes there is
	// bounded like any unvalidated address. A client's probe of the
	// server's preferred address is off the path too, but that address
	// sent nothing yet and is not being answered — it is not bounded.
	budgeted := !onPath && c.offPath.addr != nil && sameAddr(dest, c.offPath.addr)
	// The path left behind unproven keeps books of its own, because it is
	// neither of the two addresses above: §9.3.3's challenge is resent
	// there by the probe timer, after the move gave amplRecv and amplSent
	// to the new path (pathProbe.oldRecv).
	oldBudgeted := !onPath && !c.pathProbe.oldValidated &&
		c.pathProbe.oldPeer != nil && sameAddr(dest, c.pathProbe.oldPeer)
	if opts.padTo > 0 && space == spaceApplication {
		target := c.padTargetLocked(opts.padTo, onPath, budgeted, oldBudgeted)
		if pad := target - (len(header) + pnLen + len(payload) + 16); pad > 0 {
			payload = append(payload[:len(payload):len(payload)], make([]byte, pad)...)
		}
	}
	// RFC 9000 §10.3: every packet SHOULD be at least 22 bytes longer than
	// the identifier this end asks the peer to send under, so that the
	// peer's stateless reset — 21 bytes at the least — is never the
	// shortest thing addressed here. A short header is 21 bytes with the
	// peer's identifier, the packet number and the tag: a PING toward a
	// peer with short identifiers fell under it. Long headers carry both
	// identifiers and clear it. An ACK-only packet padded here stays out of
	// the flight like any ACK-only packet: a few bytes, never acknowledged
	// for their own sake (RFC 9002 §2 counts PADDING in flight so that a
	// padded probe is congestion-controlled, which this is not). A copy:
	// payload may be the head of a retransmission chunk whose tail shares
	// its array.
	if space == spaceApplication && !early {
		if pad := 22 + len(c.scid) - (len(header) + pnLen + len(payload) + 16); pad > 0 {
			payload = append(payload[:len(payload):len(payload)], make([]byte, pad)...)
		}
	}
	// The packet's size on the wire, known exactly before sealing. While
	// gathering, the padding its datagram may be owed is still to come:
	// amplCostLocked counts it.
	size := len(header) + pnLen + len(payload) + 16
	if space != spaceApplication || early {
		size = sealedLen(len(header), len(payload), 0)
	}
	// RFC 9000 §8.1: this end has not validated the peer's address, so it
	// may not send more than three times what that address has sent it —
	// the limit that keeps an unvalidated client from turning this server
	// into traffic aimed at somebody else. The accounting is the current
	// path's; an off-path PATH_RESPONSE answers a challenge inside an
	// authenticated packet, which only the peer can produce — not an
	// amplification primitive.
	withheld := c.amplActive && onPath && c.amplSent+int64(c.amplCostLocked(size, needPad, gathering)) > 3*c.amplRecv
	if withheld && !c.closing.capturing {
		withholdLocked(sp, retransPart, opts)
		return nil
	}
	if budgeted && c.offPath.sent+int64(size) > 3*c.offPath.recv {
		// Past what the off-path address has earned: nothing leaves. The
		// only thing sent there is a PATH_RESPONSE, which regenerates — the
		// peer sends another challenge if it still needs one (§8.2.2).
		return nil
	}
	if oldBudgeted && c.pathProbe.oldSent+int64(size) > 3*c.pathProbe.oldRecv {
		// Same for the unproven path left behind: the challenge is given
		// up rather than sent past the budget, which nothing raises again:
		// oldRecv was counted up to the migration. A legitimate peer still
		// there answers the one that did go, or sends from that address
		// again, which makes it the path in use, with its own books.
		return nil
	}

	// RFC 9000 §12.3: a sender whose packet number reaches 2^62-1 closes
	// without a CONNECTION_CLOSE — there is no number left to send one
	// under. Key update renews keys, never numbers, so this guard is its
	// own.
	if sp.nextPN >= 1<<62-1 {
		err := fmt.Errorf("%w: the packet-number space is exhausted", ErrQUIC)
		c.failLocked(err)
		c.closeAsyncLocked()
		return err
	}

	// RFC 9001 §6.6: AES-GCM keys are spent after 2^23 sealed packets
	// (atConfidentialityLimitLocked). The check skips the CONNECTION_CLOSE
	// itself: closeSent is set before it is written, and the refusal
	// reserved it a slot under the limit.
	keys := sp.sealer
	if early {
		keys = c.earlySealer
	}
	if !c.closeSent && keys.sealed >= keys.k.confLimit-1 {
		if space == spaceApplication && !early {
			if ok, err := c.initiateKeyUpdateLocked(); err != nil {
				return err
			} else if ok {
				return c.writePacketLocked(sp, space, payload, retransPart, opts, now)
			}
		}
		return c.atConfidentialityLimitLocked()
	}

	if gathering {
		// A packet that would not fit beside what gathered closes that
		// datagram and opens the next. The pending packet is sealed when
		// its successor arrives — it is then known not to be the closer —
		// and the header prefix is copied out of the scratch it was built
		// in.
		if c.gatheredLenLocked()+size > c.maxDatagram {
			c.flushDatagramLocked()
		}
		if p := c.dgramPend; p != nil {
			c.dgramPend = nil
			c.dgram, _ = c.sealLocked(c.dgram, p, 0, 0) // unreachable error, as in flushDatagramLocked
		}
		if c.dgramPend == nil && len(c.dgram) == 0 {
			// The datagram's mark is decided when it opens; every packet
			// coalesced into it is recorded with the same one.
			c.dgramECN = c.ecn.mark()
		}
		pn := c.takePNLocked(sp, space)
		c.dgramPend = &pendingPacket{
			sp: sp, space: space, early: early, prefix: append([]byte(nil), header...), payload: payload,
			retransPart: retransPart, pn: pn, opts: opts, now: now, dest: dest, onPath: onPath, ecn: c.dgramECN,
		}
		if needPad {
			c.dgramPad = true
		}
		return nil
	}

	pn := c.takePNLocked(sp, space)
	p := pendingPacket{
		sp: sp, space: space, early: early, prefix: header, payload: payload,
		retransPart: retransPart, pn: pn, opts: opts, now: now, dest: dest, onPath: onPath, ecn: c.ecn.mark(),
	}
	if c.batching && space == spaceApplication && !early && opts.via == nil && onPath {
		return c.batchLocked(&p, size)
	}
	c.flushBatchLocked()
	spent := c.amplSent
	pkt, err := c.sealLocked(c.pktScratch[:0], &p, 0, 0)
	if err != nil {
		return err
	}
	c.pktScratch = pkt
	if withheld {
		// The CONNECTION_CLOSE, sealed now or never: it stays with the
		// closing state, which sends it once the peer's datagrams have paid
		// for it (answerClosing).
		c.amplSent = spent
		c.keepClosingDatagramLocked(c.pc, pkt, dest)
		return nil
	}
	pc := c.pc
	if opts.via != nil {
		pc = opts.via
	}
	if err := c.writeLocked(pc, pkt, dest, p.ecn); err != nil {
		return fmt.Errorf("%w: %w", errSentUnwritten, err)
	}
	return nil
}

// errSentUnwritten marks the error of a packet sealed and recorded for
// recovery whose datagram the socket then refused. As far as recovery goes
// the packet left and was lost (sealLocked): its frames go again when the
// loss is declared. A caller that charged credit for the packet keeps it
// charged — given back, it would be spent twice, once by the frame recovery
// resends and once by whatever takes it next.
var errSentUnwritten = errors.New("quic: a recorded packet's datagram was not written")

// padTargetLocked is padTo, the size a datagram is expanded to, within what
// the address it goes to has earned: the path in use's budget (onPath), an
// off-path address's (budgeted) or the unproven path left's (oldBudgeted).
// §8.2.1: the datagram is expanded to 1200 "unless the anti-amplification
// limit for the path does not permit sending a datagram of this size". It
// then validates the address and not the path MTU, which is what the section
// expects and what a later full-size validation settles. Callers hold mu.
func (c *Conn) padTargetLocked(padTo int, onPath, budgeted, oldBudgeted bool) int {
	if c.amplActive && onPath {
		padTo = min(padTo, amplBudget(c.amplRecv, c.amplSent))
	}
	if budgeted {
		padTo = min(padTo, amplBudget(c.offPath.recv, c.offPath.sent))
	}
	if oldBudgeted {
		padTo = min(padTo, amplBudget(c.pathProbe.oldRecv, c.pathProbe.oldSent))
	}
	return padTo
}

// withholdLocked puts back a packet the amplification limit stops (RFC
// 9000 §8.1): withheld, not dropped. (The CONNECTION_CLOSE of a connection
// that holds its closing state does not come here: see writePacketLocked.)
// Handshake bytes exist only here —
// crypto/tls does not re-emit them — so losing them would kill every
// handshake whose first flight overflows the budget, which a real
// certificate chain does. The payload goes back to the front of the
// retransmission queue, in the lineage it came off the queue in
// (sendOpts.lineage), and retransmitLocked sends it once the peer's next
// datagram raises amplRecv. An ACK was settled when it was encoded, so its
// debt is owed again (rearm) for the flush that follows that datagram —
// when there was a debt: an ACK that rode along only because Initial and
// Handshake packets always carry one owed nothing, and rearmed it would
// leave alone after the peer's next datagram even when that datagram
// elicited nothing, which RFC 9000 §13.2.1 forbids ("An endpoint MUST NOT
// send a non-ack-eliciting packet in response to a non-ack-eliciting
// packet"). A packet sent without retransmission — a PMTU probe, a PATH_CHALLENGE, a
// PATH_RESPONSE — is skipped: what sends it again is its own timer, or the
// peer's next challenge. No packet number was consumed. Callers hold mu.
func withholdLocked(sp *space, retransPart []byte, opts sendOpts) {
	if opts.ackOnly || opts.ackDue {
		sp.ack.rearm()
	}
	if !opts.ackOnly && !opts.noRetrans && len(retransPart) > 0 {
		if !opts.own {
			retransPart = append([]byte(nil), retransPart...)
		}
		sp.retrans.pushFirst(opts.lineage, retransPart)
	}
}

// atConfidentialityLimitLocked ends the connection whose keys are spent and
// cannot be rotated. RFC 9001 §6.6: AES-GCM keys are spent after 2^23
// sealed packets. At the 1-RTT level the sender MUST rotate before that
// (§6), which it may once the handshake is confirmed and a packet under the
// current keys was acknowledged (§6.1) — the §6.5 wait is a SHOULD, and the
// limit a MUST, so it does not apply here; writePacketLocked tries that
// first. Where rotation is not yet permitted, or at the levels whose keys
// never rotate, the connection ends with AEAD_LIMIT_REACHED instead of
// degrading the cipher. §6.6 has an endpoint that reaches a limit "stop
// using the connection and only send stateless resets", and in the next
// sentence makes it RECOMMENDED to close with AEAD_LIMIT_REACHED before
// getting there: the second is what happens here, one CONNECTION_CLOSE
// under the keys in use and nothing more under them — the MUST describes
// the state of an endpoint that went past the limit without closing, which
// this one never does. The integrity limit (receive.go) reads §6.6 the same
// way. Callers hold mu.
func (c *Conn) atConfidentialityLimitLocked() error {
	err := &transportError{
		code: transportAEADLimitReached,
		err:  fmt.Errorf("%w: this key sealed its 2^23 packets and no key update was possible", ErrQUIC),
	}
	c.failLocked(err)
	c.sendCloseLocked(transportAEADLimitReached, false)
	c.closeAsyncLocked()
	return err
}

// sealLocked finishes a built packet — Length field and packet number for a
// long header, pad bytes of PADDING, the seal — appends it to dst, and does
// the recovery bookkeeping: amplification spent, the sent record, bytes in
// flight, pacing, the idle clock. A long-header prefix is completed in
// place when dst is the pending packet's own copy, or into scratch when it
// is the per-packet header. Callers hold mu.
//
// The bookkeeping comes before the write on purpose: batched and coalesced
// packets are sealed long before their datagram leaves, and a write that
// fails is a packet the network lost — recovery declares it so and resends
// its payload, releasing the window it held, exactly as for a loss on the
// wire. No queued frame is sized past maxDatagram (sendPacketLocked cuts
// the queues to it, under the packet's real header, and sends a waiting
// writer back to cut its frame again when the size fell meanwhile); a
// DPLPMTUD probe is, on purpose, padded to the size it tries. And
// maxDatagram is what the path search believes, not what the outgoing
// interface will carry: a probe above the interface MTU comes
// back EMSGSIZE, since the socket forbids fragmenting (udp.Configure), and
// that needs no special case either — the probe is never acknowledged, and
// the search reads its loss and caps the path where the interface does
// (pmtu.go).
//
// pad is the §14.1 padding to append to the payload, and lengthWidth the
// width to encode the long header's Length field on when it is wider than
// the value needs (initialPaddingAfter); zero means the minimal encoding.
func (c *Conn) sealLocked(dst []byte, p *pendingPacket, pad, lengthWidth int) ([]byte, error) {
	const pnLen = 4
	sp := p.sp
	sealer := sp.sealer
	if p.early {
		sealer = c.earlySealer
	}
	if sp.discarded {
		// The keys left between building and sealing — a Handshake packet
		// retiring the Initial space under an Initial still pending. What
		// it carried is gone with the space, as discardSpaceLocked says.
		return dst, nil
	}
	if sealer == nil {
		// A 0-RTT packet whose keys the 1-RTT ones replaced: the space
		// lives on, so its frames go back to the front of the
		// retransmission queue and leave again under 1-RTT (RFC 9000
		// §13.3). handleTLSEvent flushes such a packet before dropping the
		// keys; this is the guard for any path that would not.
		withholdLocked(sp, p.retransPart, p.opts)
		return dst, nil
	}
	payload := p.payload
	if pad > 0 {
		payload = append(payload[:len(payload):len(payload)], make([]byte, pad)...)
	}
	header := p.prefix
	if p.space != spaceApplication || p.early {
		// The length covers the packet number and the sealed payload, tag
		// included.
		length := uint64(pnLen + len(payload) + 16)
		if lengthWidth > varintBytes(length) {
			header = appendVarintOn(header, length, lengthWidth)
		} else {
			header = varint.Append(header, length)
		}
	}
	pnOffset := len(header)
	for i := pnLen - 1; i >= 0; i-- {
		header = append(header, byte(p.pn>>(8*uint(i)))) //nolint:gosec // G115: keeps the low octet of each shift
	}
	before := len(dst)
	out, err := sealer.Seal(dst, header, payload, p.pn, pnOffset, pnLen)
	if err != nil {
		return dst, err
	}
	size := len(out) - before
	switch {
	case c.amplActive && p.onPath:
		c.amplSent += int64(size)
	case !p.onPath && c.offPath.addr != nil && sameAddr(p.dest, c.offPath.addr):
		c.offPath.sent += int64(size)
	case !p.onPath && !c.pathProbe.oldValidated && c.pathProbe.oldPeer != nil &&
		sameAddr(p.dest, c.pathProbe.oldPeer):
		c.pathProbe.oldSent += int64(size)
	}
	// RFC 9001 §6.2: an acknowledgement sent under the keys that answered
	// the peer's rotation, covering the packet that carried it, is what
	// completes the update — from here the peer may rotate again. The
	// packet is covered once it was recorded for acknowledgement, which
	// sp.largest reaching it proves (processPacket sets both together).
	if p.space == spaceApplication && c.ku.responseDue && (p.opts.ackOnly || p.opts.carriesAck) && sp.largest >= c.ku.responsePN {
		c.ku.responseDue = false
	}

	// A client's first Handshake packet is the moment its Initial keys are
	// done for good (RFC 9001 §4.9.1).
	if p.space == spaceHandshake && c.isClient {
		c.discardSpaceLocked(spaceInitial)
	}

	if p.ecn == ecnECT0 {
		p.sp.ecnSent++ // ACK-only packets included: the peer counts them too
	}
	if p.opts.ackOnly {
		return out, nil
	}
	offPath := !p.onPath || p.opts.leaving || (p.opts.via != nil && p.opts.via != c.pc)
	record := sentPacket{pn: p.pn, sentAt: p.now, size: size, ackEliciting: true, pmtuProbe: p.opts.pmtuProbe, ect0: p.ecn == ecnECT0, offPath: offPath}
	c.delivery.onSent(&record, c.cc.bytesInFlight())
	if p.opts.pmtuProbe {
		// Counted here, not where the probe was decided: a packet refused
		// before sealing (number space or key exhausted) was never a try.
		c.pmtu.inFlight, c.pmtu.probePN = true, p.pn
		c.pmtu.probes++
	}
	var resent *lineage
	if !p.opts.noRetrans && len(p.retransPart) > 0 {
		resent = p.opts.lineage
		if p.opts.own {
			record.payload, record.spare = p.retransPart, p.opts.spare
		} else {
			record.payload = append([]byte(nil), p.retransPart...)
		}
	}
	sp.sent.record(record)
	if resent != nil {
		sp.sent.recordResend(p.pn, resent)
	}
	sp.lastElicit = p.now
	if !offPath {
		// A packet off the path in use is not this path's flight: neither
		// its acknowledgement nor its loss takes it back out (onPath).
		c.cc.onSent(p.now, size)
	}
	// Every send spends pacing tokens — probes, ACKs and grants occupy the
	// wire like anything else — but only the waitCwnd gate above ever waits
	// on them (the pacer's doc says why the rest must not).
	c.pacer.refill(p.now, c.cc.pacingRate(c.rtt.current()))
	c.pacer.spend(size)
	// The first ack-eliciting send since the last receive restarts the idle
	// clock (§10.1): the peer is about to owe an answer. Later sends into the
	// same silence do not — an endpoint transmitting at a dead peer must not
	// keep extending its own idle timeout with every retransmission.
	if c.idleTimeout != 0 && !c.elicitingSinceRecv {
		c.idleDeadline = p.now.Add(c.idleTimeout)
	}
	c.elicitingSinceRecv = true
	c.armKeepAliveLocked(p.now)
	c.kickTimer()
	return out, nil
}

// sendCrypto sends handshake bytes as CRYPTO frames at their level, split to
// fit the datagram — a certificate chain does not fit one packet.
func (c *Conn) sendCrypto(l tls.QUICEncryptionLevel, data []byte) error {
	space := spaceFor(l)
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(data) > 0 {
		n := min(len(data), c.cryptoChunkLocked(space))
		if n <= 0 {
			// handleRetry takes no token this long (retryTokenFits); were one
			// taken, no CRYPTO byte would fit beside it.
			return fmt.Errorf("%w: a %d-byte Retry token leaves no room for CRYPTO data", ErrQUIC, len(c.retryToken))
		}
		// Beside a gathered Initial, a chunk cut to the room left fills the
		// datagram the Initial would otherwise pad with zeros (§14.1): the
		// ServerHello's Initial and the first of the certificate chain
		// travel together instead of in two 1200-byte datagrams.
		if room := c.cryptoRoomLocked(); room > 0 && room < n {
			n = room
		}
		frame := varint.Append(nil, frameCrypto)
		frame = varint.Append(frame, c.spaces[space].cryptoOff)
		frame = varint.Append(frame, uint64(n))
		frame = append(frame, data[:n]...)
		c.spaces[space].cryptoOff += uint64(n)
		data = data[n:]
		// CRYPTO obeys the congestion window like everything else (RFC 9002
		// §7) — but it must not *wait* on it: the credit arrives on the same
		// loop that is sending this, during the handshake. What does not fit
		// queues behind the lost payloads, and retransmitLocked drains it as
		// acknowledgements reopen the window.
		//
		// Behind them whatever stopped them: once a chunk waits, every later
		// one queues after it, in offset order. The anti-amplification
		// budget withholds a packet by putting it back at the head of the
		// queue, which is right for the head retransmitLocked just took and
		// would reverse a fresh certificate chain chunk by chunk: the budget
		// lifted, a server would send its Handshake CRYPTO from offset 8870
		// down to 4326, and kwik, which buffers the 4096 out-of-order bytes
		// RFC 9000 §7.5 requires and no more, closes with
		// CRYPTO_BUFFER_EXCEEDED on the first.
		sp := &c.spaces[space]
		if sp.retrans.len() > 0 || !c.canSendLocked(len(frame)+64) {
			sp.retrans.pushLast(nil, frame)
			continue
		}
		if err := sentOrRecorded(c.sendPacketLocked(space, frame, sendOpts{})); err != nil {
			return err // a refused datagram's CRYPTO goes again with recovery
		}
	}
	return nil
}

// flushControlLocked sends whatever control frames are queued, now, in
// their own packets — as many as maxDatagram needs. Used when nothing else
// is about to leave and the peer needs them to make progress — a MAX_DATA
// the peer is blocked on does not wait for this end to have data of its
// own.
//
// Grants flush regardless of the congestion window: they are how a blocked
// peer resumes sending, and withholding them until ACKs reopen the window is
// a deadlock when the peer's sending is what produces those ACKs. The rest
// of the control queue obeys cwnd (RFC 9002 §7): when there is no room it
// stays queued, rides the next packet that passes the window, or flushes on
// a later call — one runs after every processed packet, so an ACK that
// reopens the window releases it.
//
// Before each packet it tops the issued connection identifiers back up: a
// retirement that found the queue full (issueLocalCIDsLocked) left a
// deficit, made up here — this runs after every processed packet — once
// the packet before freed the room.
func (c *Conn) flushControlLocked() {
	c.flushControlOnLocked(sendOpts{})
}

// flushControlOnLocked is flushControlLocked with every packet sent under
// opts. leaving is the one it takes (sendOldPathChallengeLocked): what
// drains just before a migration leaves on the path being left, and RFC
// 9000 §9.4 keeps it off the new path's books; probing that path's MTU is
// then pointless, and the probe waits for the new one.
func (c *Conn) flushControlOnLocked(opts sendOpts) {
	if c.spaces[spaceApplication].sealer == nil {
		return
	}
	// The DPLPMTUD probe waits on the same things the control queue does —
	// a validated path, room in the window — and is retried from the same
	// place, and so is a PATH_RESPONSE a full window held back.
	if !opts.leaving {
		c.maybeProbePMTULocked()
	}
	c.sendHeldResponseLocked(opts.leaving)
	for {
		c.issueLocalCIDsLocked()
		before := len(c.grants) + len(c.control)
		if before == 0 {
			return
		}
		if err := c.sendPacketLocked(spaceApplication, nil, opts); err != nil {
			return
		}
		if len(c.grants)+len(c.control) == before {
			return // the window has no room for what is left; it waits
		}
	}
}

// flushAcksLocked answers every space that owes an acknowledgement with
// nothing else to carry it.
func (c *Conn) flushAcksLocked(now time.Time) {
	for space := range c.spaces {
		sp := &c.spaces[space]
		if sp.discarded || sp.sealer == nil || !sp.ack.owes(now) {
			continue
		}
		c.sendAckAloneLocked(sp, space, now)
	}
}

// ackAlonePingEvery is how many packet numbers an ACK sent alone may take
// beyond the last packet that asks for an acknowledgement before the next one
// carries a PING. An ACK-only packet takes a number and joins no record
// (sealLocked), so a peer that asks for acknowledgements and gives none
// leaves nothing to bound how far the number runs ahead of the largest one
// acknowledged, and RFC 9000 §17.1 has the number's four-byte encoding
// decode only while that gap stays under 2^31. §13.2.4 names the remedy: "a
// receiver could send a PING or other small ack-eliciting frame occasionally".
// Every such PING joins the record, so a peer that answers none fills it
// (maxTrackedPackets) and is closed (recordFullLocked): the PING that finds
// the record full is the (maxTrackedPackets+1)-th, at about that many slices
// of numbers, and the peer's next packet closes. Skipped numbers (§21.4) are
// inside the count, taken from the same counter. The assertion below keeps
// one more slice than that under 2^31, whatever the cipher: the gap at
// closing is about 2^30, half the limit.
const ackAlonePingEvery = 1 << 15

const _ = uint(1<<31 - (maxTrackedPackets+2)*ackAlonePingEvery)

// sendAckAloneLocked sends the ACK sp owes in a packet of its own, with a
// PING joined once ackAlonePingEvery numbers went by with no packet asking for
// an acknowledgement. The application space only: the Initial and Handshake
// spaces are discarded as the handshake moves on (discardSpaceLocked), and
// nothing here bounds their gap before that. The one peer that can stretch
// it is a server that withholds HANDSHAKE_DONE from a client whose TLS is
// done, when no handshake deadline runs any more; what it would gain, past
// 2^31 Handshake packets of its own, is ACKs it cannot read in a space it
// refuses to leave. The count is read off the record and the
// largest acknowledged, not kept: the last recorded packet is the latest that
// asks, and a peer's acknowledgement empties the record and moves largestAcked past it.
// Everything above largestAcked leaves the record only by being
// acknowledged (detectLost stops at it; takeAll discards a space), so the
// distance cannot be hidden by a loss. Callers hold mu.
//
// The ACK that rides ahead of a packet of data (sendPacketLocked) needs none
// of this: that packet asks for an acknowledgement itself.
func (c *Conn) sendAckAloneLocked(sp *space, space int, now time.Time) {
	ack := sp.ack.appendAck(nil, now)
	if len(ack) == 0 {
		return
	}
	if space == spaceApplication && c.ackAloneNeedsPingLocked(sp) {
		// An ACK owed, not ack-only: the packet is recorded, carries the ACK
		// (the key update's answer, §6.2) and has nothing to retransmit, and
		// the amplification limit has the ACK owed again (withholdLocked).
		// Ungated by the congestion window: see sendOpts.waitCwnd.
		ping := append(ack[:len(ack):len(ack)], framePing)
		err := c.writePacketLocked(sp, space, ping, nil, sendOpts{carriesAck: true, ackDue: true}, now)
		if !errors.Is(err, errRecordFull) {
			return
		}
		// The record is at its bound: the packet that would join it stays
		// unsent and the peer is closed at its next packet. The ACK still
		// goes, so that a peer that does answer is not left blind.
	}
	_ = c.writePacketLocked(sp, space, ack, nil, sendOpts{ackOnly: true}, now)
}

// ackAloneNeedsPingLocked reports whether ackAlonePingEvery numbers or more
// were taken since the last packet that asks for an acknowledgement and is
// still recorded, or since the largest one acknowledged. Callers hold mu.
func (c *Conn) ackAloneNeedsPingLocked(sp *space) bool {
	base := uint64(0)
	if sp.sent.hasLargestAcked {
		base = sp.sent.largestAcked
	}
	if n := len(sp.sent.packets); n > 0 {
		base = max(base, sp.sent.packets[n-1].pn)
	}
	return sp.nextPN-base >= ackAlonePingEvery
}

// queueLostLocked puts the payloads of packets a detection pass declared
// lost back on the space's send queue, and moves the counters Stats reports
// for it: packets lost, and payload bytes that will go again. Both detection
// paths (an ACK, the loss timer) end here, so a count lives in one place.
//
// In the application space, what the connection's state has made stale
// leaves a payload before it is queued, as it does at the queue's head
// (replayHeadLocked): a pass that the window stops at the head would
// otherwise let stale payloads pile up behind it. Each payload is queued in
// its lineage, which a late acknowledgement marks (handleAck).
func (c *Conn) queueLostLocked(sp *space, out ackOutcome) {
	c.lostPackets += out.lostCount
	app := sp == &c.spaces[spaceApplication]
	for _, l := range out.lost {
		payload := l.payload
		if app {
			if payload = c.pruneStaleLocked(payload); len(payload) == 0 {
				continue
			}
		}
		sp.retrans.pushLast(l.lineage, payload)
		c.bytesRetransmitted += uint64(len(payload))
	}
}

// armPaceLocked asks the timer loop to come back at until — unless an
// earlier pace deadline is already armed — for whoever the pacer stopped:
// a parked writer, or the retransmission pass. Callers hold mu.
func (c *Conn) armPaceLocked(until time.Time) {
	if c.paceDeadline.IsZero() || until.Before(c.paceDeadline) {
		c.paceDeadline = until
		c.kickTimer()
	}
}

// retransmitLocked drains the queues of lost payloads, best effort under the
// congestion window and the pacer: what the window refuses goes when the
// next ACK opens it again; what the pacer's bucket does not hold whole goes
// at the pace deadline, when the timer loop runs the next pass. One pass
// therefore sends at most one bucket — the initial window, the burst RFC
// 9002 §7.7 permits — rather than whatever the window leaves after an ACK
// that releases most of a large flight and declares the rest lost.
// Nothing parks here: the read and timer loops call it, and so does a writer
// that waits for the window.
func (c *Conn) retransmitLocked() {
	// The read loop calls this after every packet it receives, and almost
	// always every queue is empty: then there is nothing to pace, and the
	// clock read, the controller's rate and the bucket's refill below would
	// be paid per packet for nothing. Skipping the refill changes nothing
	// either — it credits the time elapsed since the last one, capped at
	// the burst, so the next refill credits the same total.
	if c.spaces[spaceInitial].retrans.len() == 0 && c.spaces[spaceHandshake].retrans.len() == 0 &&
		c.spaces[spaceApplication].retrans.len() == 0 {
		c.pruneResetIDsLocked()
		return
	}
	rate := c.cc.pacingRate(c.rtt.current())
	c.pacer.refill(time.Now(), rate)
	for space := range c.spaces {
		sp := &c.spaces[space]
		// canSealLocked, not the space's own keys: the 0-RTT payloads a
		// Retry put back (handleRetry) go again in 0-RTT, before the 1-RTT
		// keys exist.
		if !c.canSealLocked(sp, space) {
			continue
		}
		for sp.retrans.len() > 0 {
			payload, rest := c.fitLocked(space, c.replayHeadLocked(space))
			if len(payload) == 0 {
				sp.retrans.popFirst() // nothing of it is owed any more
				continue
			}
			if !c.canSendLocked(len(payload) + 64) {
				return
			}
			if d := c.pacer.until(len(payload)+c.packetOverhead(space), rate); d > 0 {
				c.armPaceLocked(time.Now().Add(d))
				return
			}
			l := sp.retrans.first().lineage
			if rest != nil {
				l = sp.retrans.cutFirst(rest)
			} else {
				sp.retrans.popFirst()
			}
			left := sp.retrans.len()
			if err := c.sendPacketLocked(space, payload, sendOpts{own: true, lineage: l}); err != nil {
				return
			}
			if sp.retrans.len() > left {
				// The anti-amplification budget blocked the send and the
				// payload is back at the head of the queue: nothing more
				// can leave until the peer's next datagram raises it.
				return
			}
		}
	}
	c.pruneResetIDsLocked()
}

// fitLocked cuts a payload recorded for retransmission to what one packet
// of space carries under maxDatagram, returning the part to send now and
// the rest (nil when it all fits). A payload sent under a larger datagram
// size — before a black hole or a new path brought it back to 1200
// (pmtu.go) — would otherwise be resent whole into the path that just lost
// it. The caller has pruned the payload of what the connection's state made
// stale since (replayHeadLocked, takeProbeLocked); a payload with nothing
// left comes back empty, and the caller owes nothing for it. Callers hold
// mu.
func (c *Conn) fitLocked(space int, payload []byte) (now, rest []byte) {
	if len(payload) == 0 {
		return nil, nil
	}
	return fitFrames(payload, c.maxDatagram-c.packetOverhead(space))
}

// replayHeadLocked is the head of space's retransmission queue, which a
// queue must have, pruned of the frames the connection's state has made
// stale (pruneStaleLocked) and written back in its place before anything
// decides whether it leaves. A frame dropped is then gone from the queue
// whatever follows — the window or the pacer stopping the pass, a probe
// that finds no room — which is what lets the prune give its announcement
// back: a *_BLOCKED frame dropped from a copy the queue still held whole
// would be queued twice at the next exhaustion. Only the application space
// holds stale frames. Callers hold mu.
func (c *Conn) replayHeadLocked(space int) []byte {
	sp := &c.spaces[space]
	head := sp.retrans.first().payload
	if space != spaceApplication {
		return head
	}
	if pruned := c.pruneStaleLocked(head); len(pruned) != len(head) {
		head = pruned
		sp.retrans.setFirst(head)
	}
	return head
}

// streamDataRecvdLocked reports whether s's sending direction is in RFC 9000
// §3.1's terminal "Data Recvd" state: its FIN has been sent and every byte
// up to it acknowledged. From there nothing may be sent for the stream, a
// RESET_STREAM included (§3.3), and §3.5 asks for one on STOP_SENDING only
// in "Ready" or "Send" ("Data Sent" may defer it). The state is read on
// demand, from the payloads still tracked in the application space — the
// packets in flight, the lost ones waiting to go again, and the 0-RTT
// packet a writer left gathered for the next one (dgramPend), not yet
// sealed into the record — rather than kept per packet or per stream: an
// acknowledged packet leaves the record, a lost one puts its payload on the
// queue, and a payload a probe lifted travels in the probe, which is
// tracked too; so a STREAM frame of s found nowhere is a STREAM frame
// acknowledged. The walk costs a parse of what is tracked on the event that
// asks, and nothing per packet or per ACK; and it is walked once per
// stream, since "Data Recvd" is terminal and the verdict is kept
// (s.dataRecvd). A peer that holds its own direction open
// may ask again with every STOP_SENDING, and each walk would cost the
// whole flight. Callers hold mu.
func (c *Conn) streamDataRecvdLocked(s *Stream) bool {
	if s.dataRecvd {
		return true
	}
	if !s.sendClosed || s.writeReset {
		return false
	}
	sp := &c.spaces[spaceApplication]
	for i := range sp.sent.packets {
		if carriesStream(sp.sent.packets[i].payload, s.id) {
			return false
		}
	}
	for _, q := range sp.retrans.all() {
		if carriesStream(q.payload, s.id) {
			return false
		}
	}
	if p := c.dgramPend; p != nil && p.space == spaceApplication && carriesStream(p.payload, s.id) {
		return false
	}
	s.dataRecvd = true
	return true
}

// carriesStream reports whether payload holds a STREAM frame of stream id.
// A payload that does not parse, which cannot happen, is read as carrying
// it: the safe answer keeps the stream out of "Data Recvd".
func carriesStream(payload []byte, id StreamID) bool {
	for n := 0; n < len(payload); {
		f, tail, err := parseFrame(payload[n:])
		if err != nil {
			return true
		}
		if f.IsStream() && f.StreamID == id {
			return true
		}
		n = len(payload) - len(tail)
	}
	return false
}

// noteResetLocked records that this end reset stream id, for the replay
// filter: the mark is the next application packet number, so that every
// packet that may carry a STREAM frame of the stream is older than it — the
// RESET_STREAM itself leaves at the mark and carries none.
//
// The control queue is filtered at the same moment: a STREAM_DATA_BLOCKED a
// parked writer queued waits there for the congestion window, which the
// RESET_STREAM does not wait for, and would leave after it — §3.3 forbids
// the frame in "Reset Sent". Callers hold mu.
func (c *Conn) noteResetLocked(id StreamID) {
	if c.resetIDs == nil {
		c.resetIDs = make(map[StreamID]uint64)
	}
	mark := c.spaces[spaceApplication].nextPN
	if len(c.resetIDs) == 0 || mark < c.resetMinMark {
		c.resetMinMark = mark
	}
	c.resetIDs[id] = mark
	c.resetOrder = append(c.resetOrder, resetMark{id: id, mark: mark})
	c.control = c.pruneStaleLocked(c.control)
}

// resetMark is one entry of Conn.resetOrder: a stream reset, and the mark it
// was noted at. A stream reset again later has a later entry too; the
// earlier one, no longer its mark in resetIDs, is passed over.
type resetMark struct {
	id   StreamID
	mark uint64
}

// pruneStaleLocked drops from payload — a lost packet's frames, about to go
// again, or the control queue — the frames the connection's state has made
// stale since they were written. Every other frame goes as it was, the
// RESET_STREAM above all when that is what was lost. The payload comes back
// untouched, without a copy, when nothing is dropped; a payload that does
// not parse, which cannot happen, goes whole. Callers hold mu.
//
// What is stale (RFC 9000 §3.3, §13.3):
//   - STREAM and STREAM_DATA_BLOCKED of a stream this end has reset: after
//     RESET_STREAM an endpoint ceases transmission and retransmission of
//     both (§3.3, §19.4);
//   - STREAM_DATA_BLOCKED and DATA_BLOCKED whose limit is no longer the one
//     blocking: they "always include the limit that is causing blocking at
//     the time that they are transmitted" (§13.3), and a stream whose
//     sending part is closed or gone — "Data Sent", "Data Recvd", which
//     §3.3 forbids the frame from — blocks on nothing;
//   - STREAMS_BLOCKED whose announcement no longer stands, because the peer
//     raised the limit it names or a refused 0-RTT started the counts over:
//     until then the open the limit refused is told to the peer (§4.6,
//     §19.14), whether or not lower identifiers are still free;
//   - MAX_STREAM_DATA once the receiving part is in "Size Known" or "Reset
//     Recvd", or gone (§13.3 SHOULD stop; §3.3: the receiver sends it in
//     "Recv" only);
//   - STOP_SENDING once the receiving part is in "Data Recvd" or "Reset
//     Recvd", or gone (§13.3: sent until then; §3.3: not after a
//     RESET_STREAM was received).
//
// A DATA_BLOCKED or STREAM_DATA_BLOCKED frame dropped here may never have
// reached the peer, so the announcement it made is given back
// (unannounceLocked): the caller keeps what comes back in place of payload,
// so the frame is gone. A STREAMS_BLOCKED frame is dropped only once its flag
// is cleared, by the raise or the refused 0-RTT that ended the announcement
// (raisePeerMaxStreamsLocked, rejectEarlyLocked). Every place a stale frame
// disappears runs through here: the control queue's prunes
// (noteResetLocked, rejectEarlyLocked, and takeQueuedLocked's for whatever
// marked a queue that held anything: markControlStaleLocked), and a lost packet's payload
// as it is queued (queueLostLocked) and as it goes again
// (replayHeadLocked). A probe (takeProbeLocked) prunes a copy of the payload
// of a packet in flight, the original still in it, so it gives nothing back
// until it lifts that payload: the packet then carries nothing a loss would
// queue again, and the announcements of the frames dropped from the copy are
// given back.
//
// Giving an announcement back (unannounceLocked) has the limit announced
// again at its next exhaustion. It does not mean the dropped frame never
// reached the peer: the packet a probe lifted the payload of, a packet
// declared lost, the second copy of a probe sent twice (sendProbeLocked,
// sendProbesLocked) may each still deliver it, and the peer is then told
// twice of one limit. A repeat tells it nothing false: the frame that goes
// again carries the limit in force when it is transmitted (§13.3, above).
func (c *Conn) pruneStaleLocked(payload []byte) []byte {
	return c.pruneLocked(payload, true)
}

// pruneLocked is pruneStaleLocked, giving back the announcement of each
// *_BLOCKED frame it drops when giveBack is set: unset, for a payload whose
// original still travels (takeProbeLocked). Callers hold mu.
func (c *Conn) pruneLocked(payload []byte, giveBack bool) []byte {
	var kept []byte
	n := 0
	for n < len(payload) {
		f, tail, err := parseFrame(payload[n:])
		if err != nil {
			return payload
		}
		l := len(payload) - n - len(tail)
		drop := c.staleLocked(&f)
		if drop && giveBack {
			c.unannounceLocked(&f)
		}
		switch {
		case drop && kept == nil:
			kept = append(make([]byte, 0, len(payload)), payload[:n]...)
		case !drop && kept != nil:
			kept = append(kept, payload[n:n+l]...)
		}
		n += l
	}
	if kept == nil {
		return payload
	}
	return kept
}

// staleLocked is pruneStaleLocked's verdict on one frame. It judges only;
// what a dropped DATA_BLOCKED or STREAM_DATA_BLOCKED frame's flag becomes is
// unannounceLocked's.
//
// A DATA_BLOCKED or STREAM_DATA_BLOCKED frame is stale when its limit is no
// longer blocked, in §4.1's sense (see sendBlockedFramesLocked): credit came
// back, the limit moved, or the sending part is closed. A STREAMS_BLOCKED
// frame is stale when its announcement no longer stands: the peer raised the
// limit it names, or a refused 0-RTT started the counts over, either of
// which cleared the flag (bidiBlockedTold, uniBlockedTold). The open it
// tells of was refused at that limit, and lower identifiers still free do
// not end the announcement (§4.6, §19.14).
//
// The verdict does not read the parked writers, which the tick does
// (resendBlockedFramesLocked), for two reasons: §13.3 asks for the frame
// again "only while the endpoint is blocked on the corresponding limit",
// which a writer that left on its deadline does not end; and
// sendBlockedFramesLocked empties the queue before the caller counts its
// writer (parkOnCreditLocked), so a verdict needing the writer would drop an
// announcement before its writer is counted. Callers hold mu.
func (c *Conn) staleLocked(f *Frame) bool {
	switch {
	case f.IsStream():
		_, reset := c.resetIDs[f.StreamID]
		return reset
	case f.Type == frameStreamDataBlocked:
		if _, reset := c.resetIDs[f.StreamID]; reset {
			return true
		}
		s := c.streams[f.StreamID]
		return s == nil || s.sendClosed || s.sendQ.avail() != 0 || s.sendQ.max != f.value
	case f.Type == frameDataBlocked:
		return c.connSend.avail() != 0 || c.connSend.max != f.value
	case f.Type == frameStreamsBlocked, f.Type == frameStreamsBlocked|1:
		told, limit := c.streamsBlockedStateLocked(f.Type&1 != 0)
		return !*told || *limit != f.value
	// RFC 9000 §13.3: an updated credit is sent when the packet carrying
	// the most recent one is lost, so a credit frame a newer value has
	// superseded is owed nothing. Kept, a peer that acknowledges only its
	// newest packet would grow the queue by one grant per stream it
	// retires, for as long as the connection lives.
	case f.Type == frameMaxData:
		return f.value < c.connRecv.max
	case f.Type == frameMaxStreams:
		return f.value < c.localMaxStreamsBidi
	case f.Type == frameMaxStreams|1:
		return f.value < c.localMaxStreamsUni
	case f.Type == frameMaxStreamData:
		s := c.streams[f.StreamID]
		if s == nil {
			return true
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.fin || s.readReset || f.value < s.recvQ.max
	case f.Type == FrameStopSending:
		s := c.streams[f.StreamID]
		if s == nil {
			return true
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.recvDone || s.readReset
	}
	return false
}

// unannounceLocked gives back the announcement f made, f being a
// DATA_BLOCKED or STREAM_DATA_BLOCKED frame pruneStaleLocked drops, when f
// names the limit still in force: its flag (sendQuota.blockedSent) said the
// peer was told of that limit, and the frame now dropped is what was to tell
// it. The next exhaustion at the limit announces it again (RFC 9000 §4.1).
// The limit is stale yet in force when credit came back through a refund
// (Stream.write gives back the credit of a packet that did not go). A frame
// at an older limit leaves the flag alone: the grant that raised the limit
// already cleared it, and it may stand for the limit in force since. A
// STREAMS_BLOCKED frame is dropped only once its flag is cleared, so it gives
// back nothing. Callers hold mu.
func (c *Conn) unannounceLocked(f *Frame) {
	switch f.Type {
	case frameDataBlocked:
		if c.connSend.max == f.value {
			c.connSend.blockedSent = false
		}
	case frameStreamDataBlocked:
		if s := c.streams[f.StreamID]; s != nil && s.sendQ.max == f.value {
			s.sendQ.blockedSent = false
		}
	}
}

// pruneResetIDsLocked forgets the reset streams nothing in flight predates:
// with the retransmission queue empty and every packet in flight sent at or
// after a stream's mark, no STREAM frame of it can come back. Called at the
// end of a replay pass, which is when the queue is known empty. A peer
// stream that finished while its record stood kept its slot
// (maybeRemoveLocked) and retires now; the read loop sends the MAX_STREAMS
// that earns.
//
// It runs at the end of every packet received, and the table can hold as
// many streams as the peer may open: the walk happens only once the oldest
// packet in flight has reached resetMinMark, a peer that leaves an old
// packet unacknowledged buys no walk at all with the packets it sends
// meanwhile, and a walk looks only at the entries it forgets
// (resetOrder).
func (c *Conn) pruneResetIDsLocked() {
	sp := &c.spaces[spaceApplication]
	if len(c.resetIDs) == 0 || sp.retrans.len() > 0 {
		return
	}
	oldest := sp.nextPN
	if len(sp.sent.packets) > 0 {
		oldest = sp.sent.packets[0].pn
	}
	if oldest < c.resetMinMark {
		return
	}
	c.resetWalks++
	for len(c.resetOrder) > 0 && c.resetOrder[0].mark <= oldest {
		e := c.resetOrder[0]
		c.resetOrder = c.resetOrder[1:]
		c.resetVisits++
		if mark, held := c.resetIDs[e.id]; held && mark == e.mark {
			delete(c.resetIDs, e.id)
			if s := c.streams[e.id]; s != nil {
				c.maybeRemoveLocked(s)
			}
		}
	}
	if len(c.resetOrder) == 0 {
		c.resetOrder = nil // every entry of the map had one: the map is empty too
		return
	}
	c.resetMinMark = c.resetOrder[0].mark
}

// fitFrames cuts payload, frames this end encoded, so that the first part
// is no longer than room: whole frames while they fit, then the first one
// that does not, split in two if it carries stream or handshake data —
// the same bytes at the same offsets, the FIN on the second half. A first
// frame that cannot be split leaves whole, as it was sent before; so does
// a payload that does not parse, which cannot happen.
func fitFrames(payload []byte, room int) (now, rest []byte) {
	if len(payload) <= room {
		return payload, nil
	}
	n := 0
	for n < len(payload) {
		f, tail, err := parseFrame(payload[n:])
		if err != nil {
			return payload, nil
		}
		l := len(payload) - n - len(tail)
		if n+l <= room {
			n += l
			continue
		}
		if first, second := splitDataFrame(f, room-n); first != nil {
			return append(payload[:n:n], first...), append(second, tail...)
		}
		break
	}
	if n == 0 {
		return payload, nil
	}
	// Capped: the rest lies in the same array right behind, and a head that
	// grew in place (padding does) would overwrite it.
	return payload[:n:n], payload[n:]
}

// splitDataFrame re-encodes a STREAM or CRYPTO frame as two: the first no
// longer than room, carrying as many bytes as fit, the second the rest.
// Nil when f is another type or room leaves no byte of data.
func splitDataFrame(f Frame, room int) (first, second []byte) {
	stream := f.IsStream()
	if !stream && f.Type != frameCrypto {
		return nil, nil
	}
	header := 1 + varintBytes(f.offset) + varintBytes(uint64(max(room, 0)))
	if stream {
		header += varintBytes(uint64(f.StreamID))
	}
	k := room - header
	if k <= 0 || k >= len(f.Data) {
		return nil, nil
	}
	encode := func(dst []byte, off uint64, data []byte, fin bool) []byte {
		if stream {
			dst = varint.Append(dst, frameStream|streamOFF|streamLEN|boolBit(fin, streamFIN))
			dst = appendStreamID(dst, f.StreamID)
		} else {
			dst = varint.Append(dst, frameCrypto)
		}
		dst = varint.Append(dst, off)
		dst = varint.Append(dst, uint64(len(data)))
		return append(dst, data...)
	}
	first = encode(nil, f.offset, f.Data[:k], false)
	second = encode(nil, f.offset+uint64(k), f.Data[k:], f.Fin)
	return first, second
}

// sendProbeLocked answers a probe timeout in one space with two datagrams
// (RFC 9002 §6.2.4 allows two, so that one lost probe does not cost a whole
// doubled interval; probes may exceed the congestion window, §7): the two
// oldest unacknowledged payloads — they are the most likely lost — or, when
// only one is left to resend, that one twice. A ping goes out alone when
// there is nothing to resend but an answer is still owed. The queue of
// declared losses goes first; the rest is lifted from the oldest packets in
// flight, which stay there (liftOldestResendable says why), and sent as new
// packets counted on top of them (RFC 9002 §7.5).
//
// Two datagrams every time, not only when two payloads wait: a client whose
// ClientHello spans two Initial packets and whose second one is lost holds
// exactly one payload to resend, and an amplification-limited server can
// send nothing until that payload arrives. Each interval doubles, so the
// eighth datagram leaves after 7 intervals at two per probe and after 63 at
// one — past the five seconds a server waits for a handshake, on a path of
// 30 ms. Two copies of one payload cost one spurious duplicate per probe on
// a flight of one packet, the price §6.2.4 names for the same payload
// "ensuring the highest priority frames arrive first".
//
// Two is also what a server's first flight needs: a ServerHello with a
// post-quantum key share spans two Initial packets, and a client that
// holds only the first cannot read anything the server sends after it.
// A probe carries old data, not new (§6.2.4 prefers new data but permits
// this): writers here are synchronous — unsent data lives in a blocked
// Stream.Write's own stack, not in a queue a probe could pull from — and
// what a probe answers is "did my oldest packet die?", which resending that
// packet answers in one round trip where new data would take two.
//
// Under the limit of an unvalidated client (§8.1) the payloads are cut to
// what the budget still holds and the second datagram leaves only if it
// fits too: a probe the limit withholds elicits nothing, and a client that
// waits in silence then waits until the handshake deadline.
func (c *Conn) sendProbeLocked(space int) {
	sp := &c.spaces[space]
	if sp.discarded || sp.sealer == nil {
		return
	}
	left := c.amplLeftLocked()
	over := 0 // known only when the budget binds: nothing reads it otherwise
	if left < probeDatagrams*c.maxDatagram {
		over = c.probeOverheadLocked(space)
	}
	// room is the payload the next datagram may carry, and spend takes a
	// datagram carrying n bytes of payload off the budget.
	room := func() int {
		if left >= c.maxDatagram {
			return c.maxDatagram // takeProbeLocked cuts to the packet
		}
		return probeCapacity(space, left) - over
	}
	spend := func(n int) {
		size := min(over+n, c.maxDatagram)
		if space == spaceInitial {
			size = max(size, minInitialDatagram)
		}
		left -= size
	}
	if room() < 1 {
		return
	}
	var payloads [probesPerSpace]queuedPayload
	// Taken before any is sent: the copies are recorded as they go, and
	// the newest of them must not be the next one lifted. A payload
	// fitLocked empties — frames of a stream reset since — fills no slot:
	// the next one is looked at instead.
	n := 0
	for n < probesPerSpace {
		r := room()
		if r < minProbe {
			break
		}
		p, ok := c.takeProbeLocked(space, r)
		if !ok {
			break
		}
		if len(p.payload) > 0 {
			payloads[n] = p
			n++
			spend(len(p.payload))
		}
	}
	taken := payloads[:n] // what left the queue or the record, each once
	switch n {
	case 0:
		_ = c.sendPacketLocked(space, []byte{framePing}, sendOpts{})
		return
	case 1:
		if room() >= len(payloads[0].payload) {
			payloads[1] = payloads[0]
			n = probesPerSpace
		}
	}
	for i, p := range payloads[:n] {
		if err := c.sendPacketLocked(space, p.payload, sendOpts{own: true, lineage: p.lineage}); errors.Is(err, errRecordFull) {
			// Refused before it was recorded (the record at its bound):
			// what this packet and the ones behind it carry goes back to
			// the queue's head rather than nowhere, each in the lineage
			// it was taken in. A lone payload's second
			// copy refused leaves nothing to put back: the first is in the
			// record.
			for j := len(taken) - 1; j >= i; j-- {
				sp.retrans.pushFirst(taken[j].lineage, taken[j].payload)
			}
			return
		}
	}
}

// probesPerSpace is how many payloads a probe takes from one space, and
// probeDatagrams how many datagrams one expiry of the probe timeout sends,
// every space it probes together: RFC 9002 §6.2.4, "a sender MAY send up
// to two full-sized datagrams containing ack-eliciting packets [...] to
// transmit data from multiple packet number spaces".
//
// minProbe is the payload under which a cut one is not worth its packet
// (cryptoRoomLocked's floor).
const (
	probesPerSpace = 2
	probeDatagrams = 2
	minProbe       = 32
)

// amplLeftLocked is how many bytes the anti-amplification limit still lets
// this end send on the path in use (RFC 9000 §8.1), what the gathered
// datagram still owes deducted; math.MaxInt when the peer's address is
// validated and nothing limits it. Callers hold mu.
func (c *Conn) amplLeftLocked() int {
	if !c.amplActive {
		return math.MaxInt
	}
	return max(amplBudget(c.amplRecv, c.amplSent)-c.owedOnPathLocked(), 0)
}

// amplBudget is what three times the bytes received from an address leaves to
// send there (RFC 9000 §8.1), sent already spent. The counts are 64 bits
// wide and an int may not be: past what it holds, the largest one.
func amplBudget(recv, sent int64) int { return int(min(3*recv-sent, math.MaxInt)) }

// probeCapacity is the size a datagram opened by a packet of space may have
// with left bytes to send: none for an Initial that cannot be padded to
// §14.1's 1200 bytes.
func probeCapacity(space, left int) int {
	if space == spaceInitial && left < minInitialDatagram {
		return 0
	}
	return left
}

// probeOverheadLocked is what a probe of space carries besides its payload:
// header and tag, and the ACK that rides it (sendPacketLocked) — every
// packet of a handshake space once anything was received there, one with an
// acknowledgement due in the application space — at its longest
// (longestAck), so that a probe decided on still fits the same budget when
// it is sent, whatever the clock did meanwhile. A 1-RTT packet is
// counted long enough for one byte of payload to reach the length
// writePacketLocked pads it to (RFC 9000 §10.3). Callers hold mu.
func (c *Conn) probeOverheadLocked(space int) int {
	n := c.packetOverhead(space)
	if space == spaceApplication {
		n = max(n, 21+len(c.scid))
	}
	ack := &c.spaces[space].ack
	if space != spaceApplication || ack.immediate || ack.pending() {
		n += ack.longestAck()
	}
	return n
}

// probeFitsLocked reports whether the anti-amplification limit leaves room
// for the smallest probe of space, a PING: a full datagram for an Initial
// (§14.1), that one packet elsewhere. Callers hold mu.
func (c *Conn) probeFitsLocked(space int) bool {
	left := c.amplLeftLocked()
	return left >= c.maxDatagram ||
		probeCapacity(space, left) > c.probeOverheadLocked(space)
}

// takeProbeLocked takes space's next payload to probe with, cut to room
// bytes: the queue of declared losses first, then the oldest packet in
// flight, whose payload is lifted (liftOldestResendable) — the packet
// stays in flight and in the count (RFC 9002 §7.5: probes are
// additionally in flight); only its payload travels, pruned of stale
// frames, whose announcements are given back once the payload is lifted
// (pruneStaleLocked). What is cut off goes
// to the head of the queue. A payload taken whole from the queue comes
// with its lineage; one cut, with the lineage of the part taken, the rest
// keeping its own (cutFirst); one lifted from a packet in flight, with the
// lineage that packet keeps, or a part's of it when it is cut. One queued for no
// lost packet gets a lineage here, since a probe may send it twice. False
// when nothing is left, or when the next payload leaves nothing within room:
// it is then taken from nowhere. An empty payload with true is one the prune
// emptied, taken all the same. Callers hold mu.
func (c *Conn) takeProbeLocked(space, room int) (queuedPayload, bool) {
	sp := &c.spaces[space]
	queued := sp.retrans.len() > 0
	original := sp.sent.oldestResendable()
	next := original
	switch {
	case queued:
		next = c.replayHeadLocked(space)
	case next == nil:
		return queuedPayload{}, false
	case space == spaceApplication:
		// The original still travels until the lift below, which may not
		// come: the prune gives nothing back yet.
		next = c.pruneLocked(next, false)
	}
	now, rest := c.fitLocked(space, next)
	if len(now) > room {
		var cut []byte
		if now, cut = fitFrames(now, room); len(now) > room {
			return queuedPayload{}, false
		}
		rest = append(cut[:len(cut):len(cut)], rest...)
	}
	var l *lineage
	switch {
	case queued && len(rest) > 0:
		l = sp.retrans.cutFirst(rest)
	case queued:
		l = sp.retrans.first().lineage
		sp.retrans.popFirst()
	default:
		lifted, _ := sp.sent.liftOldestResendable()
		l = lifted.lineage
		if len(next) != len(original) {
			// Lifted, the packet in flight carries nothing a loss would
			// queue again: the announcements of the frames dropped from the
			// copy are given back (pruneStaleLocked says what that means).
			c.pruneStaleLocked(original)
		}
		if len(rest) > 0 {
			var kept *lineage
			l, kept = l.cut()
			sp.retrans.pushFirst(kept, rest)
		}
	}
	if l == nil {
		l = new(lineage)
	}
	return queuedPayload{payload: now, lineage: l}, true
}

// sendProbesLocked answers one expiry of the probe timeout in the spaces
// given, in the order of their numbers: Initial first, since a client
// reads nothing else before the ServerHello. One space is sendProbeLocked.
// Several share its two datagrams: each space's payloads in turn, two at
// most as sendProbeLocked takes them, coalesced (RFC 9000 §12.2,
// gatherLocked), and a payload that would open a third datagram is cut to
// the room left in the second (fitFrames) — its rest queued — or left
// where it is when no room is left. Everything fitting in one datagram,
// that datagram goes twice, as a lone payload does in sendProbeLocked.
//
// Two datagrams a space would be four for a server whose Initial and
// Handshake flights are both unacknowledged: two Initial datagrams padded
// to 1200 bytes and two Handshake ones, 3 932 bytes a probe under the
// three-to-one limit of an unvalidated client (§8.1), whose budget would run
// out after two probes where it holds three or four: on a path that corrupts
// the client's next datagrams, the server then waits, silent, for a client
// whose own probes back off, until its handshake deadline closes the
// connection. The packets are laid out
// before any is sent, at a size never under the sealed one, so the
// datagrams written are never more than counted here — nor, under that
// limit, larger than what it leaves: the second datagram is then as long as
// the rest of the budget, and carries no Initial when that is under the
// 1200 bytes §14.1 asks for. Callers hold mu.
func (c *Conn) sendProbesLocked(spaces []int) {
	if len(spaces) == 1 {
		c.sendProbeLocked(spaces[0])
		return
	}
	type probe struct {
		space   int
		payload []byte
		lineage *lineage // a payload's from the queue (takeProbeLocked)
		ping    bool
	}
	var plan []probe
	// The datagram being filled: the bytes laid out in it, the most it may
	// hold, and what it costs the budget, §14.1's padding included. left is
	// the budget behind it.
	left := c.amplLeftLocked()
	used, fill, limit, cost := 0, 0, 0, 0
	over := c.probeOverheadLocked
	// fresh is the size a datagram opened by a packet of space may have.
	fresh := func(space int) int {
		if used >= probeDatagrams {
			return 0
		}
		return min(c.maxDatagram, probeCapacity(space, left-cost))
	}
	// place lays a packet of size bytes out: beside the gathered ones, or
	// opening the next datagram while the probe has one. A 1-RTT packet
	// is the last of its datagram (§12.2): nothing joins it.
	place := func(space, size int) bool {
		switch {
		case fill > 0 && fill+size <= limit:
			fill += size
			cost = max(cost, fill)
		case size <= fresh(space):
			limit = fresh(space)
			left -= cost
			used, fill, cost = used+1, size, size
			if space == spaceInitial {
				cost = max(size, minInitialDatagram)
			}
		default:
			return false
		}
		if space == spaceApplication {
			limit = fill
		}
		return true
	}
	// room is the payload a packet of space may carry within both.
	room := func(space int) int {
		return max(limit-fill, fresh(space)) - over(space)
	}
	for _, space := range spaces {
		sp := &c.spaces[space]
		if sp.discarded || sp.sealer == nil {
			continue
		}
		n := 0
		for n < probesPerSpace {
			r := room(space)
			if r < minProbe {
				break
			}
			p, ok := c.takeProbeLocked(space, r)
			if !ok {
				break
			}
			if len(p.payload) == 0 {
				continue
			}
			place(space, over(space)+len(p.payload))
			plan = append(plan, probe{space: space, payload: p.payload, lineage: p.lineage})
			n++
		}
		// Nothing to resend but an answer owed: a ping, as sendProbeLocked.
		if n == 0 && sp.sent.oldestResendable() == nil && sp.retrans.len() == 0 && place(space, over(space)+1) {
			plan = append(plan, probe{space: space, payload: []byte{framePing}, ping: true})
		}
	}
	if len(plan) == 0 {
		return
	}
	gather := c.gather
	c.gather = true
	rounds := 1
	if used == 1 && left-cost >= cost {
		rounds = probeDatagrams
	}
	// refused marks the payloads the record at its bound turned away in the
	// first round: they were taken off a queue or the record, and go back
	// to the queue's head instead of nowhere; the second round
	// skips them.
	var refused []bool
	for round := range rounds {
		if round > 0 {
			c.flushDatagramLocked()
		}
		for i, p := range plan {
			if len(refused) > i && refused[i] {
				continue
			}
			err := c.sendPacketLocked(p.space, p.payload, sendOpts{own: !p.ping, lineage: p.lineage})
			if round == 0 && !p.ping && errors.Is(err, errRecordFull) {
				if refused == nil {
					refused = make([]bool, len(plan))
				}
				refused[i] = true
			}
		}
	}
	for i := len(plan) - 1; i >= 0; i-- {
		if len(refused) > i && refused[i] {
			c.spaces[plan[i].space].retrans.pushFirst(plan[i].lineage, plan[i].payload)
		}
	}
	c.gather = gather
	if !gather {
		c.flushDatagramLocked()
	}
}

// earlyResendLimit is how many times a server resends its Initial flight
// ahead of the probe timeout (RFC 9002 §6.2.3). The RFC finds once enough
// for a single loss; corruption comes in bursts of up to three on an
// emulated path, and quinn's client can resend its ClientHello five times
// while all seven of this end's ServerHello datagrams arrive corrupted and
// the 10 s handshake deadline runs out on a PTO backoff of 1, 2 and 4 s. Twice keeps the §6.2.3 warning — a server that answers
// every packet it cannot use risks an endless exchange — and each resend
// still spends the anti-amplification budget like any other.
const earlyResendLimit = 2

// resendEarlyLocked is §6.2.3's early resend: a client repeating Initial
// CRYPTO bytes this end already took has not received this end's Initial
// answer, so a server with Initial data still unacknowledged resends it now
// as a probe would, instead of waiting out the timer. Only the server: a
// client's Initial flight is the ClientHello, which the server's own
// answer acknowledges. Callers hold mu.
func (c *Conn) resendEarlyLocked() {
	if c.isClient || c.earlyResends >= earlyResendLimit {
		return
	}
	sp := &c.spaces[spaceInitial]
	if sp.discarded || sp.sealer == nil {
		return
	}
	pending := sp.retrans.len() > 0
	for i := range sp.sent.packets {
		pending = pending || (sp.sent.packets[i].ackEliciting && len(sp.sent.packets[i].payload) > 0)
	}
	if !pending {
		return
	}
	c.earlyResends++
	c.sendProbeLocked(spaceInitial)
}

// deadlineLocked is the deadline the window's wait is bounded by now: the
// stream's current one, not the one it had when the frame was built.
func (o sendOpts) deadlineLocked() time.Time {
	if o.deadline == nil {
		return time.Time{}
	}
	return *o.deadline
}

// waitForCreditLocked parks the caller on cond until the congestion window
// or the pacer lets a packet go, the connection ends, or deadline passes
// (zero: never; os.ErrDeadlineExceeded when it does). A writer out of its
// stream's credit waits on the stream instead (waitForStreamCreditLocked).
// The read loop must never call it: the read loop is what delivers the
// acknowledgements that open the window.
//
// The deadline is checked before parking, not after: the timer loop's
// broadcast at the deadline wakes the writer, whose own loop comes back
// here — still out of credit — and finds the time passed.
func (c *Conn) waitForCreditLocked(deadline time.Time) error {
	return c.waitOnLocked(&c.cond, deadline)
}

// waitForConnCreditLocked is waitForCreditLocked for a writer on s whose
// stream has room and whose connection's credit is spent: it queues s at
// the end of the connection's credit waiters and parks on s's own cond,
// which a MAX_DATA reaches when s is first (wakeCreditWaiterLocked), and
// s's reset, STOP_SENDING or write deadline reach directly
// (wakeCreditLocked). A writer that leaves on an error once its turn came
// passes the credit on, as one that took it does.
func (c *Conn) waitForConnCreditLocked(s *Stream, deadline time.Time) error {
	if s.credit == nil {
		s.credit = sync.NewCond(&c.mu)
	}
	c.queueCreditLocked(s)
	err := c.waitOnLocked(s.credit, deadline)
	c.unqueueCreditLocked(s)
	if err != nil {
		c.passCreditLocked()
	}
	return err
}

// queueCreditLocked puts s at the end of the connection's credit waiters,
// unless it is in the list already. Callers hold mu.
func (c *Conn) queueCreditLocked(s *Stream) {
	if s.creditQueued {
		return
	}
	s.creditQueued, s.creditPrev, s.creditNext = true, c.creditTail, nil
	if c.creditTail != nil {
		c.creditTail.creditNext = s
	} else {
		c.creditHead = s
	}
	c.creditTail = s
}

// unqueueCreditLocked takes s out of the connection's credit waiters, if it
// is there. Callers hold mu.
func (c *Conn) unqueueCreditLocked(s *Stream) {
	if !s.creditQueued {
		return
	}
	if s.creditPrev != nil {
		s.creditPrev.creditNext = s.creditNext
	} else {
		c.creditHead = s.creditNext
	}
	if s.creditNext != nil {
		s.creditNext.creditPrev = s.creditPrev
	} else {
		c.creditTail = s.creditPrev
	}
	s.creditQueued, s.creditPrev, s.creditNext = false, nil, nil
}

// wakeCreditWaiterLocked wakes the first writer parked on the connection's
// credit, out of the list. Callers hold mu.
func (c *Conn) wakeCreditWaiterLocked() {
	if s := c.creditHead; s != nil {
		c.unqueueCreditLocked(s)
		s.credit.Broadcast()
	}
}

// passCreditLocked wakes the next writer parked on the connection's credit
// when some is left: a MAX_DATA woke one, and what that one did not take
// is the next one's. Callers hold mu.
func (c *Conn) passCreditLocked() {
	if c.connSend.avail() > 0 {
		c.wakeCreditWaiterLocked()
	}
}

// wakeAllLocked wakes every parked writer, whichever cond it waits on —
// the connection's, and each stream's, for its credit or the
// connection's — for what ends or changes them all: a close, a refused
// 0-RTT, new keys. It walks the stream table, and the credit waiters in
// case one's stream has left the table. Callers hold mu.
func (c *Conn) wakeAllLocked() {
	c.wakeWritersLocked()
	c.openers.Broadcast()
	for _, s := range c.streams {
		s.wakeCreditLocked()
	}
	for s := c.creditHead; s != nil; s = s.creditNext {
		s.wakeCreditLocked()
	}
}

// wakeWindowLocked wakes the writers parked on cond — the congestion
// window, the pacer, the stream limit, the keys — and no one waiting for
// credit: an acknowledgement, a pacing tick or a MAX_STREAMS gives none.
// Neither the writers parked on their stream's credit nor those parked on
// the connection's (creditHead), which a MAX_DATA wakes one at a time: a
// peer that starves n writers of credit while it acknowledges, or raises
// MAX_STREAMS by one per two-byte frame, would otherwise buy n wake-ups per
// frame (BenchmarkStreamLimitTrickle). Callers hold mu.
func (c *Conn) wakeWindowLocked() {
	c.cond.Broadcast()
}

// wakeWritersLocked wakes the writers on cond, for what ends a write
// whatever it waits for — its stream reset, its write deadline passed; the
// writers parked on their stream's credit or on the connection's are woken
// by the stream (wakeCreditLocked). Callers hold mu.
func (c *Conn) wakeWritersLocked() {
	c.cond.Broadcast()
}

// waitForStreamCreditLocked parks a writer whose stream's credit is spent on
// that stream's own cond, which a MAX_STREAM_DATA for the stream, its write
// deadline, its reset and wakeAllLocked broadcast.
func (c *Conn) waitForStreamCreditLocked(s *Stream, deadline time.Time) error {
	if s.credit == nil {
		s.credit = sync.NewCond(&c.mu)
	}
	return c.waitOnLocked(s.credit, deadline)
}

// parkOnCreditLocked is the wait of a writer out of credit: on the stream's
// own cond when the stream's credit is spent, else on the connection's
// queue. It counts the writer at each limit that is spent now (connParked,
// Stream.sendParked) for as long as it waits, whatever ends the wait —
// credit, deadline, reset, close — which is what the periodic *_BLOCKED
// frame reads (resendBlockedFramesLocked). Callers hold mu, which the wait
// releases and takes back.
func (c *Conn) parkOnCreditLocked(s *Stream) error {
	atConn, atStream := c.connSend.avail() == 0, s.sendQ.avail() == 0
	if atConn {
		c.connParked++
	}
	if atStream {
		s.sendParked++
	}
	var err error
	if atStream {
		err = c.waitForStreamCreditLocked(s, s.writeDeadline)
	} else {
		err = c.waitForConnCreditLocked(s, s.writeDeadline)
	}
	if atConn {
		c.connParked--
	}
	if atStream {
		s.sendParked--
	}
	return err
}

// wakeCreditLocked wakes the writer parked on s's credit, if any. Callers
// hold mu.
func (s *Stream) wakeCreditLocked() {
	if s.credit != nil {
		s.credit.Broadcast()
	}
}

// waitOnLocked is the two waits' body, parking on cond.
func (c *Conn) waitOnLocked(cond *sync.Cond, deadline time.Time) error {
	select {
	case <-c.closed:
		return errClosed
	default:
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	// Nothing built waits with the writer, and while it sleeps the
	// batch is closed: whoever takes mu meanwhile — the read loop and its
	// acknowledgements — writes at once, as outside Stream.write.
	batching := c.batching
	c.flushBatchLocked()
	// Nor does a gathered datagram: a writer that sleeps on the window
	// while holding the 0-RTT packets of other writers would keep the peer
	// waiting for the very data that opens it.
	c.flushDatagramLocked()
	if c.sendOutLocked() {
		// mu was released to write the queue: what the writer waits for
		// may have arrived meanwhile, and its own loop looks again before
		// parking.
		return nil
	}
	c.batching = false
	cond.Wait()
	c.batching = batching
	select {
	case <-c.closed:
		return errClosed
	default:
	}
	return nil
}

// A limit of credit — the connection's or one stream's — is blocked in the
// sense of RFC 9000 §4.1: "If a sender has sent data up to the limit, it
// will be unable to send new data and is considered blocked". The limit in
// force stopped this end and nothing has lifted it: credit spent, limit
// unchanged, sending part open. That is all "blocked" means in this package
// for DATA_BLOCKED and STREAM_DATA_BLOCKED; it is what the §13.3 replay of a
// lost frame of either asks (staleLocked). STREAMS_BLOCKED is due by its own
// rule, that its announcement stands (staleLocked). What the timer asks is
// narrower and goes by another name, a blocked limit a writer waits at:
// credit spent and at least one writer parked at it (avail() == 0 &&
// parked > 0), §4.1's "sender that is flow control limited" with "data to
// write". Two functions
// say so to the peer, and sendQuota.blockedSent governs only the first:
//
//   - sendBlockedFramesLocked, as a writer finds no credit, announces the limit
//     at once, once per limit (blockedSent, which a grant takes back, and
//     so does the prune that drops the frame at the limit in force,
//     unannounceLocked);
//   - resendBlockedFramesLocked, the timer, is the keepalive and reads the
//     writers, never blockedSent, which it sets on the frame it queues.
//
// A writer that parks at a spent limit nobody waits at, and whose
// announcement blockedSent says was made already, makes the tick due at
// once: it is the only one that will speak for this writer, and a tick
// disarmed since the writer before it left would otherwise wait a whole
// interval, which can end after the idle timeout. The tick's own rules —
// nothing ack-eliciting in flight, the same frame not already queued — bound
// what leaves. With the last writer gone the next tick queues nothing and
// disarms.
//
// sendBlockedFramesLocked tells the peer this end is out of credit, once per
// limit (RFC 9000 §4.1): the peer is entitled to know it is the bottleneck,
// and a probe of the same name is what unsticks a lost MAX_DATA.
//
// It also arms the periodic re-announcement (§4.1's second half): a writer
// can stay parked here longer than either end's idle timeout, and the one
// *_BLOCKED frame sent at the limit — once acknowledged — leaves nothing
// ack-eliciting in flight to keep the connection alive while it waits.
// Callers hold mu, and park the writer (parkOnCreditLocked) before releasing
// it, so the tick it makes due finds the writer counted.
func (c *Conn) sendBlockedFramesLocked(s *Stream) {
	due := false
	if c.connSend.avail() == 0 {
		if !c.connSend.blockedSent {
			c.connSend.blockedSent = true
			c.control = appendFrame(c.control, frameDataBlocked, c.connSend.max)
		} else if c.connParked == 0 {
			due = true
		}
	}
	if s.sendQ.avail() == 0 {
		if !s.sendQ.blockedSent {
			s.sendQ.blockedSent = true
			c.control = appendStreamFrame(c.control, frameStreamDataBlocked, s.id, s.sendQ.max)
		} else if s.sendParked == 0 {
			due = true
		}
	}
	c.flushControlLocked()
	// The flush sends and never releases mu, so this tick, due at once, cannot
	// run before the caller has counted its writer.
	if ivl := c.blockedResendInterval(); ivl > 0 {
		switch now := time.Now(); {
		case due:
			c.blockedResend = now
			c.kickTimer()
		case c.blockedResend.IsZero():
			c.blockedResend = now.Add(ivl)
			c.kickTimer()
		}
	}
}

// blockedResendInterval is the cadence of §4.1's periodic *_BLOCKED
// re-announcement: a third of the smaller announced idle timeout, so a
// parked sender speaks up several times before either end could declare the
// connection idle. Zero — no re-announcement — when neither end enforces an
// idle timeout, because then there is nothing for the silence to kill.
func (c *Conn) blockedResendInterval() time.Duration {
	limit := c.idleTimeout
	if c.hasPeerParams && c.peerParams.MaxIdleTimeout != 0 {
		peer := c.peerParams.MaxIdleTimeout
		if limit == 0 || peer < limit {
			limit = peer
		}
	}
	if limit == 0 {
		return 0
	}
	return max(limit/3, 10*time.Millisecond)
}

// resendBlockedFramesLocked is the timer half of §4.1: while a writer is
// still parked at a flow-control limit it re-queues that limit's *_BLOCKED
// frame — deliberately past the once-per-limit flag, which governs the
// immediate announcement, not the keepalive — and re-arms itself. When no
// writer is counted at any limit it disarms.
//
// A limit is blocked in §4.1's sense when its credit is spent (see
// sendBlockedFramesLocked); a lost frame goes again for as long as that
// holds, which staleLocked judges without reading the writers. The tick asks
// for more: a blocked limit a writer waits at, §4.1's "sender that is flow
// control limited" that "has data to write" — a spent credit and a writer
// parked at it (avail() == 0 && parked > 0), the writers counted at each limit
// (Conn.connParked, Stream.sendParked). Its frame is a keepalive, owed to a
// sender with something to send. A writer that left on its deadline
// or its context, or that was reset or closed, leaves the credit as it was,
// and a limit nobody waits at has no data to send; its frame, acknowledged,
// would only restart the idle timer of an end with nothing left to say. The
// tick does not read blockedSent: a grant takes it back while the writers
// behind the one it served stay parked, and they are blocked all the same.
// It sets it on each frame it queues, which announces the limit as the
// writer's would: the grant that raises the limit then keeps that frame
// from leaving if the window still holds it (raiseSendLimitLocked), and a
// writer out of credit at the same limit queues no second one. The frames
// it reads as waiting may include such stale ones, at an older limit than
// any it would queue, so they hide none of its own.
//
// The tick is armed for as long as a writer is counted at a limit, credit or
// not: a MAX_DATA wakes one writer, and the one it woke may leave the limit
// spent again, with another still counted at it, after a tick that found the
// credit and disarmed — nothing would then send, or arm, for the writer behind.
// A tick that finds credit with writers counted queues nothing and re-arms;
// the woken writers leave the count at once, and the next tick disarms.
//
// A tick queues a frame only when the text asks for one: "when it has no
// ack-eliciting packets in flight" — one in flight is already what keeps the
// idle timers from expiring — and only if the same frame does not still
// wait to leave, in the control queue or, its packet lost, in the
// retransmission queue, which a shut congestion window both holds back:
// a keepalive is one frame per limit, not one per tick. Without the second
// condition, a peer announcing a one-millisecond max_idle_timeout (a tick
// every 10 ms) while the window stays shut would grow the queue by six bytes
// per limit per tick, without bound.
func (c *Conn) resendBlockedFramesLocked(now time.Time) {
	blocked := false
	inFlight := c.elicitingInFlightLocked()
	// The frames already waiting are read once per tick: asking the queue for
	// each blocked stream would walk the whole of it every time, B²/2 parses
	// for B streams parked at their limit, which BenchmarkResendBlocked
	// measures at 16, 256 and 4096 streams.
	var held map[blockedKey]bool
	queue := func(typ byte, id StreamID, q *sendQuota) {
		blocked = true
		if inFlight {
			return
		}
		if held == nil {
			held = c.heldBlockedLocked()
		}
		if k := (blockedKey{typ, id, q.max}); !held[k] {
			held[k] = true
			q.blockedSent = true
			if typ == frameDataBlocked {
				c.control = appendFrame(c.control, frameDataBlocked, q.max)
			} else {
				c.control = appendStreamFrame(c.control, frameStreamDataBlocked, id, q.max)
			}
		}
	}
	counted := c.connParked > 0
	if c.connSend.avail() == 0 && c.connParked > 0 {
		queue(frameDataBlocked, 0, &c.connSend)
	}
	for _, s := range c.streams {
		// Not for a stream whose sending part is closed — reset since, or
		// its FIN sent: nothing waits for its credit any more, §3.3 forbids
		// the frame after RESET_STREAM and from "Data Recvd", and "Data
		// Sent" has no need of it.
		if s.sendParked > 0 && !s.sendClosed {
			counted = true
			if s.sendQ.avail() == 0 {
				queue(frameStreamDataBlocked, s.id, &s.sendQ)
			}
		}
	}
	if !counted {
		c.blockedResend = time.Time{}
		return
	}
	if blocked {
		c.flushControlLocked()
	}
	c.blockedResend = now.Add(c.blockedResendInterval())
}

// elicitingInFlightLocked reports whether an ack-eliciting packet of any
// space still waits for its acknowledgement. Callers hold mu.
func (c *Conn) elicitingInFlightLocked() bool {
	for i := range c.spaces {
		if sp := &c.spaces[i]; !sp.discarded {
			if _, ok := sp.sent.oldestEliciting(); ok {
				return true
			}
		}
	}
	return false
}

// blockedKey names one *_BLOCKED frame: its type, its stream (zero for
// DATA_BLOCKED) and the limit it announces. The queue holds this end's own
// encoding, so equal keys are equal bytes.
type blockedKey struct {
	typ   byte
	id    StreamID
	limit uint64
}

// heldBlockedLocked is the set of *_BLOCKED frames waiting to leave, in the
// control queue or, after a loss, in the retransmission queue, read in one
// walk of each. Callers hold mu.
func (c *Conn) heldBlockedLocked() map[blockedKey]bool {
	// A size hint, not a bound: the queue holds other frames too, and few of
	// any kind are under three bytes.
	held := make(map[blockedKey]bool, len(c.control)/3)
	read := func(q []byte) {
		for len(q) > 0 {
			f, rest, err := parseFrame(q)
			if err != nil {
				return
			}
			if f.Type == frameDataBlocked || f.Type == frameStreamDataBlocked {
				held[blockedKey{f.Type, f.StreamID, f.value}] = true
			}
			q = rest
		}
	}
	read(c.control)
	for _, p := range c.spaces[spaceApplication].retrans.all() {
		read(p.payload)
	}
	return held
}

// creditConsumed reports application-consumed stream bytes to flow control,
// queueing the grants the consumption earned. Called by Stream.Read with no
// locks held.
func (c *Conn) creditConsumed(streamID StreamID, n uint64, streamGrant bool, nextStreamMax uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if streamGrant {
		c.grants = appendStreamFrame(c.grants, frameMaxStreamData, streamID, nextStreamMax)
	}
	if c.connRecv.consume(n) {
		c.grants = appendFrame(c.grants, frameMaxData, c.connRecv.nextMax())
	}
	c.flushControlLocked()
}

// kickTimer wakes the timer loop when a deadline now comes before the one it
// sleeps until. One that only moved later needs no wake-up, and that is what
// most packets do to the probe and idle timeouts: the loop wakes at the old
// instant, finds nothing due and arms the new one. Callers hold mu, and have
// made their change: the deadline the loop armed (timerAt) is written under
// the same lock, so a change it did not read is compared with what it armed.
func (c *Conn) kickTimer() {
	next := c.nextDeadlineLocked()
	if next.IsZero() || (!c.timerAt.IsZero() && !next.Before(c.timerAt)) {
		return
	}
	c.timerAt = next
	c.wakeTimer()
}

// wakeTimer makes the timer loop run a pass, whatever it sleeps until. The
// channel holds one wake-up, so one sent between a pass and the sleep that
// follows it is found there.
func (c *Conn) wakeTimer() {
	select {
	case c.timerKick <- struct{}{}:
	default:
	}
}

// writeLocked sends one datagram and keeps the one thing a failed send can
// say that matters: on Linux, the ICMP port-unreachable answering an
// earlier datagram on a connected socket is reported by whichever syscall
// comes next, often a send. The handshake counts those refusals alongside
// the ones its reads see, so a Dial to a closed port fails on the first
// probe rather than waiting for a read to be the one that hears it.
//
// Every failure is also counted (WriteFailures): most callers send best
// effort — loss recovery resends what a failed write lost — so the error
// stops there, and the count is what keeps a socket refusing every send
// from being silent.
//
// The datagram never overtakes one sealed before it. While a writer has
// sendQ out of mu (sendOutLocked), it joins the queue, copied, and returns
// nil: its failure is counted when the sender writes it. Otherwise what
// the queue still holds leaves first, under mu. A packet number arriving
// ahead of lower ones reads to the peer as a gap, which it acknowledges at
// once (RFC 9000 §13.2.1), and the acknowledgement as a loss here.
func (c *Conn) writeLocked(pc net.PacketConn, b []byte, to net.Addr, ecn uint8) error {
	if c.closing.capturing {
		c.keepClosingDatagramLocked(pc, b, to) // the CONNECTION_CLOSE, for the closing state
	}
	if c.sending {
		if c.closeWriting {
			// The CONNECTION_CLOSE leaves now, beside the sender rather than
			// behind it: whoever closes the connection may close its socket
			// the moment Close returns — a Listener does — and a close still
			// queued then never left, the peer waiting out its idle timeout.
			// Its own scratch: the sender owns oobScratch.
			if ecn != ecnNotECT {
				_, err := writeMarked(pc, b, to, ecn, nil)
				return c.wroteLocked(err)
			}
			_, err := pc.WriteTo(b, to)
			return c.wroteLocked(err)
		}
		c.sendQ = append(c.sendQ, queuedWrite{
			b: append([]byte(nil), b...), seg: len(b), n: 1, pc: pc, to: to, ecn: ecn,
		})
		return nil
	}
	c.drainLocked()
	return c.wroteLocked(c.writeOne(pc, b, to, ecn))
}

// writeOne is one datagram's system call. Its caller owns oobScratch: it
// holds mu while nobody is sending, or it is the sender.
func (c *Conn) writeOne(pc net.PacketConn, b []byte, to net.Addr, ecn uint8) error {
	if ecn != ecnNotECT {
		var err error
		c.oobScratch, err = writeMarked(pc, b, to, ecn, c.oobScratch)
		return err
	}
	_, err := pc.WriteTo(b, to)
	return err
}

// wroteLocked is writeLocked's accounting of one write's outcome, shared
// with the queued writes (settleLocked). Callers hold mu.
func (c *Conn) wroteLocked(err error) error {
	if err != nil {
		c.writeFailures++
		if isRefusal(err) {
			c.writeRefusals++
			c.writeRefusal = err
			if c.hsSyncRead && c.incoming == nil {
				// Wake the handshake's blocking read so it re-counts the
				// refusals now rather than at its deadline (hsWake).
				c.hsWake = true
				_ = c.pc.SetReadDeadline(time.Now())
			}
		}
	}
	return err
}

// maxBatchSegments and maxBatchBytes bound one batch: the kernel's
// UDP_MAX_SEGMENTS on the oldest kernels that offer segmentation (4.18),
// and what one UDP datagram — the unit sendmsg hands over before cutting —
// may carry.
const (
	maxBatchSegments = 64
	maxBatchBytes    = 65507
)

// batchLocked seals p at the end of the batch instead of writing it. size
// is its exact sealed length, known before sealing (writePacketLocked): a
// packet that cannot join — larger than the batch's segments, after a
// shorter one closed it, or past the bounds — first flushes the batch and
// opens the next. The recovery bookkeeping is sealLocked's, as for any
// packet; only the write is deferred, to sendOutLocked. Callers hold mu.
func (c *Conn) batchLocked(p *pendingPacket, size int) error {
	if c.batchN > 0 && (c.batchShort || size > c.batchSeg || p.ecn != c.batchECN ||
		c.batchN == maxBatchSegments || len(c.batch)+size > maxBatchBytes) {
		c.flushBatchLocked() // one segmented write carries one ECN mark
	}
	if c.batchN == 0 && cap(c.batch) < max(c.batchHint, minBatchBuf) {
		c.batch = c.batchBufLocked()
	}
	out, err := c.sealLocked(c.batch, p, 0, 0)
	if err != nil {
		return err
	}
	size = len(out) - len(c.batch)
	c.batch = out
	switch {
	case c.batchN == 0:
		c.batchSeg, c.batchECN = size, p.ecn
	case size < c.batchSeg:
		c.batchShort = true
	}
	c.batchN++
	if c.batchN == maxBatchSegments || len(c.batch)+c.batchSeg > maxBatchBytes {
		// Full: no packet of this size joins it, and closing it now leaves
		// the writer's next turn with the batch empty, free to send it.
		c.flushBatchLocked()
	}
	return nil
}

// flushBatchLocked closes what batchLocked gathered and queues it for the
// wire (sendQ), where it leaves in one system call where the socket offers
// segmentation, one write per datagram where it does not (writeQueued).
// The destination is the peer's current address: batching only takes
// packets bound for it, and the peer cannot change while the batch is open
// — that takes mu, which a batching writer releases only with the batch
// empty (sendOutLocked, waitOnLocked). A datagram of the batch that
// the socket then refuses is no error of the write that built it, as for any
// recorded packet (sentOrRecorded): settleLocked counts it in
// Stats.WriteFailures, and loss recovery resends its frames. Callers hold
// mu, and the queue then leaves at the writer's next turn or ahead of the
// next datagram written.
func (c *Conn) flushBatchLocked() {
	if c.batchN == 0 {
		return
	}
	c.sendQ = append(c.sendQ, queuedWrite{
		b: c.batch, seg: c.batchSeg, n: c.batchN, pc: c.pc, to: c.peer, ecn: c.batchECN, batch: true,
	})
	c.batch, c.batchN, c.batchShort = nil, 0, false // batchLocked takes the next
}

// queuedWrite is one entry of sendQ: b holds n datagrams sealed back to
// back, seg bytes each but a shorter last, bound for to through pc. batch
// marks a flushed batch, whose buffer goes round for the next one. The rest
// is the write's outcome, which settleLocked accounts under mu.
type queuedWrite struct {
	b     []byte
	seg   int
	n     int
	pc    net.PacketConn
	to    net.Addr
	ecn   uint8
	batch bool

	segmented, refusedGSO bool
	errs                  []error
}

// maxQueuedWrites is the queue a writer seals ahead of the sender before
// it parks (sendOutLocked): enough to keep the sender busy, short enough
// that a write never holds more than a few batches nobody has sent.
// maxSendFree bounds the buffers kept for reuse.
const (
	maxQueuedWrites = 4
	maxSendFree     = 64
	// minBatchBuf is the least a batch buffer is made with: a datagram.
	minBatchBuf = 2048
)

// batchBufLocked returns an empty buffer for a batch opening, of at least
// batchHint bytes: the free one of the least capacity that holds them, or a
// new one. A batch grown packet by packet from a small buffer reallocated
// half a dozen times, and with the buffers going round the queue (sendFree)
// a list1000-h3 answer allocated 476 KB per request where it allocated 322
// before the queue; one of a whole batch's capacity for every batch held 64
// KB per writer queued in a burst, one packet each. Callers hold mu.
func (c *Conn) batchBufLocked() []byte {
	need := min(max(c.batchHint, minBatchBuf), maxBatchBytes)
	best := -1
	for i, b := range c.sendFree {
		if cap(b) >= need && (best < 0 || cap(b) < cap(c.sendFree[best])) {
			best = i
		}
	}
	if best < 0 {
		return make([]byte, 0, need)
	}
	b := c.sendFree[best]
	last := len(c.sendFree) - 1
	c.sendFree[best] = c.sendFree[last]
	c.sendFree[last] = nil
	c.sendFree = c.sendFree[:last]
	return b
}

// trimSendFreeLocked lets go of the written buffers but one once the
// connection looks idle — an acknowledgement left nothing in flight, no
// write is in progress, nothing waits to be written: a burst of writers
// fills the list, and kept whole it would stay on an idle connection, up to
// maxSendFree batches. The one kept serves the next lone write, whose batch
// would otherwise be allocated anew each time. Trimmed at the end of every
// write instead, it would be emptied between two writes of a burst and the
// buffers allocated again. Callers hold mu.
func (c *Conn) trimSendFreeLocked() {
	if c.writers != 0 || c.sending || len(c.sendQ) > 0 || len(c.sendFree) <= 1 {
		return
	}
	big := 0 // the largest is kept: it serves any lone write
	for i, b := range c.sendFree {
		if cap(b) > cap(c.sendFree[big]) {
			big = i
		}
	}
	c.sendFree[0], c.sendFree[big] = c.sendFree[big], c.sendFree[0]
	clear(c.sendFree[1:])
	c.sendFree = c.sendFree[:1]
}

// sendOutLocked writes sendQ with mu released, so that the read loop and
// the other writers take mu while the system call runs: on a bulk transfer
// the call is most of what a Stream.Write held mu for. One goroutine sends
// at a time (sending), and everyone else queues behind it, so the wire
// order stays the sealing order. A writer that finds the queue taken
// returns at once while the queue is short, and parks on sendCond once it
// holds maxQueuedWrites entries; the sender then hands it the rest after
// its current round instead of draining what that writer seals, so no
// Write sends another's data for long. It reports whether mu was released.
//
// Callers hold mu with the batch empty, at a point where mu may be
// released, as at waitForCreditLocked: Stream.write between two packets,
// at its end, and before it parks on credit. Batching is off while mu is
// released: whoever takes mu meanwhile writes as outside Stream.write.
func (c *Conn) sendOutLocked() bool {
	released := false
	batching := c.batching
	c.batching = false
	for c.sending && len(c.sendQ) >= maxQueuedWrites {
		c.sendWaiters++
		c.sendCond.Wait()
		c.sendWaiters--
		released = true
	}
	if !c.sending && len(c.sendQ) > 0 {
		c.sending, released = true, true
		for len(c.sendQ) > 0 {
			q := c.sendQ
			c.sendQ = c.sendSpare[:0]
			noGSO := c.noGSO
			c.mu.Unlock()
			for i := range q {
				if c.sendHalted.Load() {
					break // halted: what is left of the queue is settled unwritten
				}
				c.writeQueued(&q[i], &noGSO)
			}
			c.mu.Lock()
			for i := range q {
				c.settleLocked(&q[i])
				q[i] = queuedWrite{}
			}
			c.sendSpare = q[:0]
			if c.sendWaiters > 0 {
				break // a parked writer sends what is left
			}
		}
		c.sending = false
		if c.sendWaiters > 0 {
			c.sendCond.Broadcast()
		}
	}
	c.batching = batching
	return released
}

// enterDrainingLocked puts the connection in the draining state (§10.2.2)
// and halts what a writer still holds out of mu. Callers hold mu.
func (c *Conn) enterDrainingLocked() {
	c.draining = true
	c.sendHalted.Store(true)
}

// suppressCloseLocked ends the sending side without a CONNECTION_CLOSE:
// an idle timeout, a failed migration. Nothing a writer still holds queued
// leaves after it either. Callers hold mu.
func (c *Conn) suppressCloseLocked() {
	c.closeSent = true
	c.sendHalted.Store(true)
}

// drainLocked writes sendQ under mu, for a datagram that must leave behind
// it while nobody is sending (writeLocked). Callers hold mu.
func (c *Conn) drainLocked() {
	for i := range c.sendQ {
		noGSO := c.noGSO
		c.writeQueued(&c.sendQ[i], &noGSO)
		c.settleLocked(&c.sendQ[i])
		c.sendQ[i] = queuedWrite{}
	}
	c.sendQ = c.sendQ[:0]
}

// writeQueued writes one entry: in one system call where the socket offers
// segmentation (writeSegments), one write per datagram where it does not.
// noGSO starts as the connection's and records a refusal for the entries
// after this one; the outcome stays in e for settleLocked. Its caller owns
// oobScratch (writeOne).
func (c *Conn) writeQueued(e *queuedWrite, noGSO *bool) {
	if e.n > 1 && !*noGSO {
		var ok bool
		var err error
		c.oobScratch, ok, err = writeSegments(e.pc, e.b, e.seg, e.to, e.ecn, c.oobScratch)
		if ok {
			e.segmented = true
			if err != nil {
				e.errs = append(e.errs, err)
			}
			return
		}
		e.refusedGSO, *noGSO = true, true
	}
	for b := e.b; len(b) > 0; {
		if c.sendHalted.Load() {
			return // halted between two datagrams of the entry
		}
		k := min(e.seg, len(b))
		if err := c.writeOne(e.pc, b[:k], e.to, e.ecn); err != nil {
			e.errs = append(e.errs, err)
		}
		b = b[k:]
	}
}

// settleLocked accounts a written entry as writeLocked accounts its own
// write, and keeps its buffer for reuse. Callers hold mu.
func (c *Conn) settleLocked(e *queuedWrite) {
	if e.segmented {
		c.segmented++
	}
	if e.refusedGSO {
		c.noGSO = true
	}
	for _, err := range e.errs {
		_ = c.wroteLocked(err)
	}
	if e.batch && len(c.sendFree) < maxSendFree {
		// A batch's buffer for the next batch (batchBufLocked); a single
		// datagram's copy is its own size.
		c.sendFree = append(c.sendFree, e.b[:0])
	}
}

// canSealLocked reports whether a packet of space can be sealed now: the
// space's own keys, or for the application space a DialEarly client's 0-RTT
// keys before the 1-RTT ones arrive. Callers hold mu.
func (c *Conn) canSealLocked(sp *space, space int) bool {
	if sp.discarded {
		return false
	}
	return sp.sealer != nil || (space == spaceApplication && c.earlySealer != nil)
}

// awaitSealLocked returns once a packet of space can be sealed, or the
// error that says it never will: errClosed on a connection that is closing,
// as from every other call on one. The one wait is a DialEarly client whose
// 0-RTT the server refused: crypto/tls reports the refusal just before the
// 1-RTT keys, the 0-RTT keys are gone, and a stream opened in between waits
// the instant until the 1-RTT ones are in. Callers hold mu.
//
// The instant is the server's to stretch: one that withholds its Finished
// holds the keys until the handshake timeout. deadline bounds the wait as it
// bounds the wait for the window (sendOpts.deadline; zero: none), and the
// timer loop's broadcast at a stream's write deadline wakes this cond too.
// recheck, if any, is asked before each sleep (sendOpts.recheck): what ends
// the wait may have come before the first, its broadcast with it.
func (c *Conn) awaitSealLocked(sp *space, space int, deadline time.Time, recheck func() error) error {
	for !c.canSealLocked(sp, space) {
		if c.draining || c.closeSent || c.closeErr != nil {
			return errClosed // closing, whichever of these the wake came after
		}
		if sp.discarded || space != spaceApplication || !c.earlyRejected {
			return fmt.Errorf("%w: nothing to seal packets with at level %d", ErrQUIC, space)
		}
		if recheck != nil {
			if err := recheck(); err != nil {
				return err
			}
		}
		if err := c.waitOnLocked(&c.cond, deadline); err != nil {
			return err
		}
	}
	return nil
}
