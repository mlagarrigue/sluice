package quic

import (
	"fmt"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Flow control, RFC 9000 §4. Two directions, two levels.
//
// Sending honours the peer's limits: stream data stops at what MAX_DATA and
// MAX_STREAM_DATA granted, and the writer *waits* for more credit rather than
// refusing — the same decision the HTTP/2 side records in ADR 0008, made at
// the transport here. Receiving enforces this endpoint's own limits: a peer
// that sends past what it was granted has violated an authenticated protocol
// rule, and that is one of the few things that legitimately ends a
// connection.
//
// Credit is granted back as data is *consumed*, not as it arrives — the gap
// between the two is exactly the memory a slow reader is allowed to occupy,
// which is what makes the receive window the architecture's S1 bound for this
// transport.

// sendQuota is one level's view of how much the peer allows.
type sendQuota struct {
	max         uint64 // the peer's grant, cumulative
	sent        uint64 // consumed against it
	blockedSent bool   // a *_BLOCKED frame was queued at this limit, and no prune dropped it from the last place it waited to go: the control queue, a lost payload, a payload a probe lifted (unannounceLocked)
}

// avail is how much may be sent right now.
func (q *sendQuota) avail() uint64 {
	if q.sent >= q.max {
		return 0
	}
	return q.max - q.sent
}

// grant raises the limit; a peer may re-announce an older one, which means
// nothing and is ignored (§4.1). It reports whether anything was gained.
func (q *sendQuota) grant(limit uint64) bool {
	if limit <= q.max {
		return false
	}
	q.max = limit
	q.blockedSent = false
	return true
}

// markControlStaleLocked is the rule for a change that may make a frame of
// the control queue stale (staleLocked) and does not prune the queue itself,
// as a reset and a refused 0-RTT do (noteResetLocked, rejectEarlyLocked): it
// marks a queue that holds anything, and an empty queue not at all. The mark
// (controlStale) asks for a prune, which takeQueuedLocked runs once before
// its next cut that can leave. A limit's blockedSent cannot say whether a
// frame waits there — a second copy of one, pruned from another queue, may
// have given its announcement back — and the prune walks the queue, which
// the callers do not do themselves: b grants to b streams blocked behind a
// shut window would each parse the whole queue under mu, as
// BenchmarkGrantsToBlockedStreams measures. Callers hold mu.
func (c *Conn) markControlStaleLocked() {
	if len(c.control) != 0 {
		c.controlStale = true
	}
}

// raiseSendLimitLocked is grant for a limit the peer raises — the
// connection's credit or one stream's — on a MAX_DATA, a MAX_STREAM_DATA or
// its transport parameters. The control queue may hold a *_BLOCKED frame at
// the old limit, which the congestion window holds back; it would leave
// after the grant, at a limit no longer blocking, and these frames "always
// include the limit that is causing blocking at the time that they are
// transmitted" (RFC 9000 §13.3). So the grant marks the queue
// (markControlStaleLocked). Callers hold mu.
func (c *Conn) raiseSendLimitLocked(q *sendQuota, limit uint64) bool {
	if !q.grant(limit) {
		return false
	}
	c.markControlStaleLocked()
	return true
}

// refundSendLocked gives back n bytes of credit q was charged for a packet
// that did not go. Credit back at a limit may leave a *_BLOCKED frame in the
// control queue naming a limit that no longer blocks (§13.3), so the refund
// marks the queue (markControlStaleLocked) and walks nothing: the prune runs
// once, whatever the number of refunds. The limit is unchanged, so the prune
// keeps the frame if the credit is spent again by then, and gives the
// announcement back when it drops it (unannounceLocked). Callers hold mu.
func (c *Conn) refundSendLocked(q *sendQuota, n uint64) {
	q.sent -= n
	c.markControlStaleLocked()
}

// recvQuota is one level's view of what this endpoint has granted.
type recvQuota struct {
	max      uint64 // announced to the peer, cumulative
	window   uint64 // how far ahead of consumption the announcement runs
	highest  uint64 // highest offset (or offset sum) received
	consumed uint64 // released to the application
}

func newRecvQuota(window uint64) recvQuota {
	return recvQuota{max: window, window: window}
}

// receive accounts newly received bytes and refuses what was never granted.
func (q *recvQuota) receive(newHighest uint64) error {
	if newHighest <= q.highest {
		return nil
	}
	if newHighest > q.max {
		// RFC 9000 §4.1: a sender past the advertised stream or connection
		// limit is FLOW_CONTROL_ERROR; the code is attached here, at the one
		// place both levels share, and survives the context callers add.
		return &transportError{
			code: transportFlowControl,
			err:  fmt.Errorf("%w: the peer sent to offset %d of %d granted", errFlowControl, newHighest, q.max),
		}
	}
	q.highest = newHighest
	return nil
}

// consume releases bytes to the application and reports whether the peer
// should be granted more: once less than half the window remains under the
// announced limit, the announcement is renewed rather than letting the
// sender drain it to zero and stall a round trip (§4.2 leaves the policy
// open; half-window is the usual one). The threshold is window/2 rounded
// down and at least one byte, so a window of one to three bytes, whose
// half is at most one, renews only once everything announced is spent, and
// a window of four renews when one byte or none remains.
// A window of zero admits no byte and renews nothing. Once max has saturated
// at varint.Max it cannot rise, so a renewal would repeat the last
// announcement: consume asks for none.
func (q *recvQuota) consume(n uint64) (grant bool) {
	q.consumed += n
	return q.window > 0 && q.max < varint.Max && q.max-q.consumed < max(q.window/2, 1)
}

// nextMax is the announcement consume asked for. It raises max here, as
// the grant is computed, not when the MAX_DATA or MAX_STREAM_DATA carrying
// it leaves — so the bound receive enforces can run a few microseconds
// ahead of what the peer was told. RFC 9000 §19.9 and §19.10 word the
// FLOW_CONTROL_ERROR against the value "it has sent"; a chosen deviation:
// it spares only a peer already past what it was told, under the grant it
// is about to receive, and a second bound (sent, computed) would double
// the hot path's accounting to refuse a peer the next grant covers anyway.
// returnStreamSlotLocked makes the same choice for MAX_STREAMS (§19.11).
//
// The announcement saturates at varint.Max: a MAX_DATA or MAX_STREAM_DATA
// carries a variable-length integer, whose range ends at 2^62-1 (§16), and
// no offset past 2^62-1 can be delivered on a stream, as no flow control
// credit can cover it (§19.8). Config.Validate accepts windows up to that value,
// so consumed + window can pass it; the comparison below also keeps the
// sum from wrapping a uint64 whatever the two operands.
func (q *recvQuota) nextMax() uint64 {
	if q.window > varint.Max-min(q.consumed, varint.Max) {
		q.max = varint.Max
	} else {
		q.max = q.consumed + q.window
	}
	return q.max
}

// errFlowControl marks a peer that sent past its grant — a protocol
// violation on an authenticated packet, and connection-fatal by design.
var errFlowControl = fmt.Errorf("%w: flow control violated", ErrQUIC)

// initialStreamSendLimit picks the initial per-stream credit this end may
// send, which depends on who opened the stream and in which direction it
// runs (§18.2: "local" and "remote" are named from the announcer's side).
func initialStreamSendLimit(params TransportParameters, id StreamID, isClient bool) uint64 {
	switch {
	case id&0x02 != 0: // unidirectional: only its opener sends
		return params.InitialMaxStreamDataUni
	case (id&0x01 == 0) == isClient:
		// This endpoint opened it, so the peer's "remote" limit applies.
		return params.InitialMaxStreamDataBidiRemote
	default:
		return params.InitialMaxStreamDataBidiLocal
	}
}

func initialStreamRecvLimit(params TransportParameters, id StreamID, isClient bool) uint64 {
	switch {
	case id&0x02 != 0:
		return params.InitialMaxStreamDataUni
	case (id&0x01 == 0) == isClient:
		// This endpoint opened it, so its own "local" announcement applies.
		return params.InitialMaxStreamDataBidiLocal
	default:
		return params.InitialMaxStreamDataBidiRemote
	}
}
