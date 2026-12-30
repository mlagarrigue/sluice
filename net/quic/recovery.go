package quic

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"time"
)

// Loss detection and congestion control, RFC 9002 — the part of a transport
// that cannot be observed on a loopback, which is why it is tested against a
// harness that drops packets on purpose.
//
// The shape is the RFC's, cut to what this connection sends: every packet
// carrying retransmittable frames is remembered until acknowledged; an ACK
// updates the round-trip estimate, releases what it covers, and declares
// older packets lost by packet distance or by time; a probe timeout resends
// the oldest unacknowledged payload when ACKs stop arriving at all. Loss puts
// a packet's frames back on a queue, not the packet itself: retransmission is
// new packets with old frames, never the same bytes again (§6.1).

// Timing constants, RFC 9002 §6 and Appendix A.
const (
	// packetThreshold declares a packet lost once a packet sent three or
	// more packets after it has been acknowledged (§6.1.1) — packets, not
	// numbers: see sentTracker.skippedAbove.
	packetThreshold = 3
	// timeThresholdNum/Den scale the round trip by 9/8 for time-based loss
	// (§6.1.2).
	timeThresholdNum = 9
	timeThresholdDen = 8
	// granularity is the timer's floor: below it, loss timers fire on noise.
	granularity = time.Millisecond
	// persistentCongestionThreshold is how many probe intervals of
	// unbroken loss make persistent congestion (§7.6.1, kPersistentCongestionThreshold).
	persistentCongestionThreshold = 3
	// initialRTT stands in before the first sample (§6.2.2).
	initialRTT = 333 * time.Millisecond
)

// rttEstimator is §5's smoothed round-trip state.
type rttEstimator struct {
	latest   time.Duration
	min      time.Duration
	smoothed time.Duration
	variance time.Duration
	sampled  bool
	// firstAt is when the first sample was taken (B.8's first_rtt_sample),
	// zero before: only a loss sent after it counts toward persistent
	// congestion (detectLost).
	firstAt time.Time
}

// sample folds in one measurement, taken when an ACK newly covers the largest
// packet it names and that packet was ack-eliciting (§5.1). ackDelay is the
// peer's declared hold — subtracted so its ACK pacing does not read as path
// latency, but never below the smallest round trip seen, which is the RFC's
// guard against a peer whose declared delay swallows the path entirely.
//
// A round trip measured at zero is one shorter than the clock's tick, not an
// absent one: Windows reads the monotonic clock at the system timer's
// period, and a loopback or LAN round trip falls inside it. Discarded, it
// would leave such a connection on the initial 333 ms for good — a PTO near
// a second and a closing period near three. It counts as kGranularity, the
// timer granularity RFC 9002 §6.1.2 recommends (1 ms), the smallest interval
// this end can tell from nothing.
func (r *rttEstimator) sample(rtt, ackDelay time.Duration) {
	if rtt < 0 {
		return
	}
	if rtt == 0 {
		rtt = granularity
	}
	r.latest = rtt
	if !r.sampled {
		r.sampled = true
		r.min = rtt
		r.smoothed = rtt
		r.variance = rtt / 2
		return
	}
	if rtt < r.min {
		r.min = rtt
	}
	adjusted := rtt
	if adjusted-ackDelay >= r.min {
		adjusted -= ackDelay
	}
	diff := r.smoothed - adjusted
	if diff < 0 {
		diff = -diff
	}
	r.variance = (3*r.variance + diff) / 4
	r.smoothed = (7*r.smoothed + adjusted) / 8
}

// resetAfterPersistentCongestion restarts the estimate from the newest
// sample, as from a first one: RFC 9002 §5.2 says an endpoint SHOULD set
// min_rtt to the newest sample once persistent congestion is established
// — otherwise a path whose RTT has risen keeps an old minimum that makes
// every later sample look late, and persistent congestion is declared again
// and again — and §5.3 lets smoothed_rtt be reset with it "after a
// disruptive network event", which this is; the variance follows as on a
// first sample. The first-sample date is kept: what happened before the
// collapse still happened.
func (r *rttEstimator) resetAfterPersistentCongestion() {
	if !r.sampled {
		return
	}
	r.min = r.latest
	r.smoothed = r.latest
	r.variance = r.latest / 2
}

// sampleAt is sample on the ACK path, which also dates the first sample.
func (r *rttEstimator) sampleAt(now time.Time, rtt, ackDelay time.Duration) {
	r.sample(rtt, ackDelay)
	if r.sampled && r.firstAt.IsZero() {
		r.firstAt = now
	}
}

// current is the working estimate: the smoothed value once there is one, the
// RFC's stand-in before.
func (r *rttEstimator) current() time.Duration {
	if !r.sampled {
		return initialRTT
	}
	return r.smoothed
}

// pto is the probe timeout for one space (§6.2.1). maxAckDelay is added only
// in the application space, where the peer is allowed to sit on an ACK.
func (r *rttEstimator) pto(maxAckDelay time.Duration) time.Duration {
	v := 4 * r.variance
	if !r.sampled {
		v = 2 * initialRTT
	}
	if v < granularity {
		v = granularity
	}
	return r.current() + v + maxAckDelay
}

// packetFate is what the ACK frame being processed decided of a packet.
type packetFate uint8

const (
	fateOpen  packetFate = iota // still in flight
	fateAcked                   // newly acknowledged
	fateLost                    // declared lost
)

// sentPacket is one packet in flight: what to resend if it is lost, and what
// its acknowledgement releases.
type sentPacket struct {
	pn     uint64
	sentAt time.Time
	size   int
	// payload holds the packet's retransmittable frames, encoded. ACK and
	// PADDING are excluded when the packet is built: acknowledgements are
	// regenerated from current state, never replayed, and padding is a
	// property of the datagram that carried it.
	payload []byte
	// The delivery estimator's snapshot of the connection when this packet
	// left (draft-ietf-ccwg-bbr-07 §4.1.2.2): bytes delivered so far, how
	// long before this send the count last moved and the flight's first
	// send happened — offsets from sentAt rather than the two instants,
	// which keeps the record 32 bytes smaller and the acknowledgement path
	// to one subtraction — the flight this packet joined, itself included
	// (P.tx_in_flight), and the bytes declared lost so far (P.lost). Read
	// once, when the packet is acknowledged (deliveryEstimator.update) or
	// declared lost (declareLost).
	delivered      int64
	sendElapsed    time.Duration // P.sent_time - P.first_sent_time
	sinceDelivered time.Duration // P.sent_time - P.delivered_time
	txInFlight     int
	lost           int64
	ackEliciting   bool
	// fate is the working mark of markAcked and of detectLost: none
	// survives an ACK frame, release removing the packets marked
	// (Conn.handleAck).
	fate packetFate
	// ackedBelow says a packet between this one and the one recorded
	// before it was acknowledged: an ACK-only packet, which the record never
	// holds (sealLocked), or one that has left it. It outlives the frame.
	ackedBelow bool
	// pmtuProbe marks a DPLPMTUD probe (pmtu.go): its loss releases its
	// bytes from flight but is no congestion event (RFC 9000 §14.4), and
	// its acknowledgement or loss is reported by number to the search.
	pmtuProbe bool
	// ect0 marks a packet whose datagram left with the ECT(0) codepoint,
	// which the peer's ECN counts must then account for (§13.4.2.1).
	ect0 bool
	// offPath marks a packet sent off the path in use — a PATH_RESPONSE
	// toward the address a challenge came from, a PATH_CHALLENGE toward a
	// preferred address or a candidate, anything from another local
	// socket — while that path stays the same: RFC 9002 §7, such packets
	// "do not alter the current path's congestion controller", and §5.3,
	// they "do not contribute RTT samples to the current path". It never
	// entered the flight (sealLocked), and onPath treats it as a previous
	// path's packet.
	offPath bool
	// appLimited is the snapshot's last field: whether the sender was
	// application-limited when the packet left.
	appLimited bool
	// spare marks a payload built in a buffer of streamFrames
	// (sendOpts.spare), which the acknowledgement hands back. A path
	// that moves the payload out of the record — a probe lifting it, a
	// loss queueing it — leaves the mark behind: the buffer then lives as
	// long as whoever took the payload.
	spare bool
}

// sentTracker is one packet-number space's in-flight bookkeeping. Packets are
// appended in order — the packet number only grows — so the slice is sorted
// by construction and pruned from the front as acknowledgements arrive.
type sentTracker struct {
	packets []sentPacket
	// store is the whole array packets lies in, from its first slot: an ACK
	// advances packets from the front (closeGap), and record moves it back
	// to the start once it reaches the array's end with most of the array
	// free before it — where append alone would allocate a new array each
	// time, the record of a steady flow regrowing every window or so.
	store []sentPacket
	// handBack, when set, receives the acknowledged spare frames in place
	// of streamFrames: a test's tracker sees what comes back without
	// touching what every connection shares. Nil on a connection's.
	handBack func([]byte)
	// limit is the record's bound, maxTrackedPackets when zero (see
	// there); a test lowers it.
	limit int
	// offPathOut is how many offPath packets the record holds that are
	// neither acknowledged nor declared lost (countOffPathAnswerLocked).
	offPathOut int
	lossTime   time.Time // when the earliest time-threshold candidate matures
	// lost remembers, ascending by number, the packets declared lost whose
	// payload went to the retransmission queue, each with the payload's
	// lineage: a late acknowledgement of one — the packet arrived after
	// all, reordered — marks the lineage, whose payloads then leave the
	// queue (RFC 9000 §13.3: no retransmission of what was acknowledged,
	// "including after being declared lost"). Bounded at lostMemory
	// entries, the oldest forgotten first: by then the payload has long
	// gone again, and a late acknowledgement has nothing to spare.
	lost []lostEntry
	// resends holds, ascending by number, the lineage of each recorded
	// packet whose payload came off the retransmission queue or from a
	// probe (sendOpts.lineage), or was lifted by one
	// (liftOldestResendable): a loss of that packet queues the payload again
	// in it, so the acknowledgement of any packet that carried the same
	// information, in time or late, still finds it (queueLost, ackResends).
	// Kept apart from the record so that a packet carrying no resent
	// payload, every packet of a connection without loss, pays nothing for
	// it (recordResend says how the table is pruned and bounded).
	resends []resendEntry
	// largestAcked persists across ACK frames (RFC 9002 A.10): loss
	// thresholds compare against everything the peer has ever acknowledged,
	// not just what this one frame newly covered — an ACK that repeats old
	// news must still be able to mature a pending loss.
	largestAcked    uint64
	hasLargestAcked bool
	// skips are the packet numbers this end deliberately never used (RFC
	// 9000 §21.4), the latest at skips[0], nSkips of them: a peer that
	// acknowledges one acknowledged something it cannot have received, and
	// is closed with PROTOCOL_VIOLATION before its invented ACKs open the
	// congestion window — caught is the number it named. The latest gap is
	// enough for that: an attacker acknowledging every number up to the
	// largest it sees hits it within a window. The packet threshold needs
	// the older ones (skippedAbove): the latest is usually still in flight,
	// and the gap a reordered packet straddles is a window below it. Gaps
	// land at least a quarter of a flight apart while the window doubles,
	// so four reach back past the largest acknowledged. nextSkip is where
	// the next gap goes; skipArmed says whether it has been drawn yet.
	skips  [4]uint64
	nSkips int
	caught uint64
	// refusedBelow is set on a client whose 0-RTT the server refused: every
	// application packet number below it went out in 0-RTT and was
	// forgotten (rejectEarlyLocked), and an ACK naming one is
	// PROTOCOL_VIOLATION (RFC 9001 §4.6.2), caught naming it.
	refusedBelow uint64
	nextSkip     uint64
	skipArmed    bool
	// pathStartPN is the first packet number of the current path in this
	// space (RFC 9000 §9.4). A packet numbered below it was sent on a
	// previous path: its acknowledgement or loss still leaves the record —
	// and a lost payload is still queued for retransmission, this time on
	// the current path — but it "MUST NOT contribute to congestion control
	// or RTT estimation for the new path": no flight bytes released, no
	// window growth, no congestion event, no round-trip sample. Zero until
	// the first migration, which no packet predates. Numbers are taken and
	// recorded under mu, so the one mark, the next number at the moment the
	// path changed, tells the two paths apart without a clock, which a
	// coarse one or a caller's stale reading would blur; and it is cheaper
	// than a path tag per packet: the record is sorted by number, so one
	// comparison per acknowledged or lost packet is the whole cost.
	pathStartPN uint64
}

// onPath reports whether p was sent on the current path: not before the
// last migration (see pathStartPN), and not off it since (offPath).
func (s *sentTracker) onPath(p *sentPacket) bool {
	return !p.offPath && p.pn >= s.pathStartPN
}

// errOptimisticAck is markAcked's verdict on an ACK that covers the skipped
// number; handleAck turns it into the connection error.
var errOptimisticAck = errors.New("quic: the peer acknowledged a packet number that was skipped on purpose")

func (s *sentTracker) record(p sentPacket) {
	if p.offPath {
		s.offPathOut++
	}
	if n := len(s.packets); n > 0 && s.hasLargestAcked && s.packets[n-1].pn < s.largestAcked {
		p.ackedBelow = true // the largest acknowledged lies between the two
	}
	if n := len(s.packets); n == cap(s.packets) {
		if n < cap(s.store)/2 {
			// Back to the front: the slots past n held packets now copied
			// down or already freed, and are cleared for their payloads.
			copy(s.store, s.packets)
			clear(s.store[n:])
			s.packets = s.store[:n]
		} else {
			s.packets = append(s.packets, p)
			s.store = s.packets[:cap(s.packets)]
			return
		}
	}
	s.packets = append(s.packets, p)
}

// maxTrackedPackets bounds the application space's sent record, the one
// structure every ack-eliciting packet joins and only an ACK empties. The
// sends the congestion window gates stop at half of it (Conn.canSendLocked):
// an honest flow levels off there — 16,384 packets, some 23 MB in flight at
// 1,452 bytes, 1.9 Gbit/s at a 100 ms round trip; arithmetic, not a
// measurement — and waits for acknowledgements as it would for the window.
// A PATH_RESPONSE on the path in use is gated by the window and goes on to
// the bound itself (Conn.canAnswerLocked): RFC 9000 §8.2.2 lets only
// congestion control delay it. The sends the window does not gate
// (sendOpts.waitCwnd: grants, a RESET_STREAM in answer, path challenges,
// probes) are one per event, and reach the bound only from a peer that
// acknowledges none of them: past it nothing ack-eliciting is sent
// (writePacketLocked), and the next packet the peer sends closes the
// connection (recordFullLocked). One bound for every send rather than
// one per frame type: a send added later, gated or not, is under it
// by construction, with no bound of its own to add.
const maxTrackedPackets = 1 << 15

// bound is the record's limit.
func (s *sentTracker) bound() int {
	if s.limit > 0 {
		return s.limit
	}
	return maxTrackedPackets
}

// skipNumber reports whether pn is the number to leave unused, and draws the
// next gap when it is. window is the congestion window in packets: gaps land
// a window apart on average (uniform in [½w, 1½w)), so one number per window
// is the whole cost, and an optimistic acknowledger — whose gain is a window
// of unearned growth — is caught within the window it tries to steal. The
// draw is from crypto/rand, once per window: a peer must not be able to
// guess where the gap is, which is what makes it a detector rather than a
// convention.
func (s *sentTracker) skipNumber(pn, window uint64) bool {
	if !s.skipArmed {
		s.skipArmed = true
		s.nextSkip = pn + skipGap(window)
		return false
	}
	if pn < s.nextSkip {
		return false
	}
	copy(s.skips[1:], s.skips[:])
	s.skips[0], s.nSkips = pn, min(s.nSkips+1, len(s.skips))
	s.nextSkip = pn + 1 + skipGap(window)
	return true
}

// skippedAbove is how many numbers between pn and the largest acknowledged
// were never sent. The packet threshold counts packets sent after pn
// (§6.1.1, "similar to TCP", whose threshold counts segments), and a
// skipped number is not one: counted, a datagram that two successors overtook
// across a gap would be declared lost at a threshold of two, below the SHOULD
// NOT of §6.1.1 — a spurious congestion event about once per window of
// reordering under the threshold. A gap older than the four kept lies more
// than a flight below the largest, past any packet the count could still
// spare.
func (s *sentTracker) skippedAbove(pn uint64) uint64 {
	var n uint64
	for _, k := range s.skips[:s.nSkips] {
		if pn < k && k < s.largestAcked {
			n++
		}
	}
	return n
}

func skipGap(window uint64) uint64 {
	window = max(window, 2)
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24
	return window/2 + binary.LittleEndian.Uint64(b[:])%window
}

// ackOutcome is what processing one ACK frame yields.
type ackOutcome struct {
	// largestOnPath is the highest packet of the current path the frame
	// newly acknowledged, zero when it has none.
	largestOnPath uint64
	// newLargest says the frame raised the largest acknowledged: it newly
	// acknowledges a packet, tracked or not.
	newLargest      bool
	declared        int // packets detectLost marked, for release
	newlyAcked      int // bytes released from flight (current path only)
	newlyAckedCount int // packets released, whichever path sent them
	// largestOffPath says the frame's largest acknowledged was newly
	// acknowledged and is a tracked packet sent off the path in use (a
	// probe, a challenge to the address left, a PATH_RESPONSE elsewhere):
	// the CE rise it carries is not that path's (validateECNLocked).
	largestOffPath   bool
	largestWasNew    bool // the frame's largest was newly acknowledged…
	largestEliciting bool // …ack-eliciting and sent on this path: what a sample needs
	largestSentAt    time.Time
	// latestSentAt is when the most recent tracked packet the frame newly
	// acknowledges was sent — the largest itself when that one is tracked.
	// It dates a congestion event (RFC 9002 B.7) where largestSentAt
	// cannot: only ack-eliciting packets are recorded, and the peer
	// acknowledges every number it received, ACK-only ones included; a
	// frame whose largest is one of those leaves largestSentAt at zero,
	// which reads as "before the recovery began" and would drop the CE mark
	// it carries (§7.3.1 MUST).
	latestSentAt time.Time
	lostBytes    int
	lostCount    uint64 // packets behind lostBytes, for Stats.LostPackets
	// lostPackets is how many of lostBytes' packets the batch declares,
	// BBR's loss events; crossing the first lost packet whose losses
	// crossed BBR's threshold (lossEvent).
	lostPackets     int
	crossing        lostPacket
	lost            []queuedPayload // payloads to queue for retransmission, each in its lineage
	delivered       bool            // the frame marked a lineage the retransmission queue may hold a payload of (lateAcked, ackResends)
	sawAckEliciting bool            // any newly acked packet was ack-eliciting
	// newlyAckedECT0 counts the newly acked packets that left marked ECT(0),
	// whichever path sent them: the peer's counts are cumulative over paths, and
	// the arithmetic of RFC 9000 §13.4.2.1 reads them against this total.
	// newlyAckedECT0OnPath counts those the current path sent: the verdict is
	// the current path's (§13.4.2, validation per path), and a frame that
	// acknowledges none of its marked packets neither validates it nor fails it
	// for what only the path left did.
	newlyAckedECT0       int
	newlyAckedECT0OnPath int
	// latestLossSent is when the *newest* lost packet in this batch was
	// sent, which is what gates a congestion event (RFC 9002 B.8): one
	// pre-recovery straggler in a batch must not shield a genuinely new
	// loss epoch from the window reduction it deserves.
	latestLossSent time.Time
	// lostSpan is the longest interval between the send times of two
	// ack-eliciting packets this batch declared lost with nothing
	// acknowledged between them — what RFC 9002 §7.6.2 measures against
	// the persistent-congestion duration, which the connection knows and
	// the tracker does not (it includes the peer's max_ack_delay).
	lostSpan time.Duration
	// probeAcked and probeLost report a DPLPMTUD probe's fate by packet
	// number (pmtu.go matches it against the probe in flight); probeLostBytes
	// leave flight without the window shrinking.
	probeAcked, probeLost     bool
	probeAckedPN, probeLostPN uint64
	probeLostBytes            int
	// largeAcked and largeLost feed the black-hole indicator (pmtu.go):
	// a packet above 1200 bytes acknowledged on this path, and how many
	// such packets were declared lost.
	largeAcked bool
	largeLost  int
}

// The tracker's side of an ACK frame runs in three steps, in RFC 9002
// A.7's order, with the connection's own steps between them
// (Conn.handleAck): markAcked finds what the frame newly acknowledges; the
// connection takes the round-trip sample and reads the ECN counts;
// detectLost declares what the new largest acknowledged leaves behind, and
// the connection reports those losses — the congestion event, then
// persistent congestion; release hands each acknowledged packet to the
// controller last. The order is what the window sees: one pass would grow
// the window by a slow-start flight and then halve the result, where A.7
// halves first and grows nothing sent before the recovery period the losses
// just opened (B.5).

// markAcked marks what the ranges cover and reads the frame's
// acknowledgement side into the outcome: what it newly acknowledges, and
// whether the largest it names is among that. largest is the frame's own
// largest field; decodeAckRanges walks its encoded ranges. Nothing leaves
// the record here: release does that, after detectLost.
func (s *sentTracker) markAcked(largest uint64, rangeData []byte) (ackOutcome, error) {
	var out ackOutcome

	// Both sides are ordered — s.packets ascending by construction (the
	// packet number only grows), the frame's ranges strictly descending by
	// encoding (parseACK proved each one sits gap+2 below the previous) — so
	// one two-pointer merge marks every acknowledged packet without a map and
	// without rescanning the slice per range. An ACK may name billions of
	// packets; only the ones still in s.packets cost anything.
	i := len(s.packets) - 1
	optimistic := false
	err := decodeAckRanges(largest, rangeData, func(lo, hi uint64) {
		if lo < s.refusedBelow && !optimistic {
			optimistic, s.caught = true, lo
		}
		for _, k := range s.skips[:s.nSkips] {
			if lo <= k && k <= hi && !optimistic {
				// The range names a number that was never sent (§21.4).
				// The marks already set stay set: the verdict closes the
				// connection, and this tracker with it.
				optimistic, s.caught = true, k
			}
		}
		if optimistic {
			return
		}
		i = s.below(i, hi)
		if i+1 < len(s.packets) {
			s.packets[i+1].ackedBelow = true
		}
		for i >= 0 && s.packets[i].pn >= lo {
			if p := &s.packets[i]; p.fate != fateAcked {
				p.fate = fateAcked
				if p.offPath {
					s.offPathOut--
				}
				out.mark(p, s.onPath(p), largest)
			}
			i--
		}
	})
	if err != nil {
		return out, err
	}
	if optimistic {
		return out, errOptimisticAck
	}
	if len(s.lost)+len(s.resends) > 0 {
		s.markLineages(&out, largest, rangeData)
	}

	// The largest ever acknowledged persists (A.10). It is
	// the frame's Largest Acknowledged field, as A.7 keeps it, not the
	// largest tracked packet the frame newly acknowledged: ACK-only packets
	// are not tracked (sealLocked), and three of them acknowledged above a
	// gap are the three packets §6.1's threshold counts — read off the
	// tracked ones, the packet in the gap waited for the time threshold.
	// The receive path refused a field naming a packet never sent first.
	if !s.hasLargestAcked || largest > s.largestAcked {
		out.newLargest = true
		s.largestAcked = largest
		s.hasLargestAcked = true
	}
	return out, nil
}

// below returns the highest index at or under i whose packet number is at
// most hi, or -1. It gallops down — steps of 1, 2, 4, … — then bisects the
// last step, so it costs the logarithm of how far it moves: a step or two
// when the peer is current, and no walk through the window above an old
// largest. An ACK arrives a round trip after the largest packet it names
// was sent, with a window's worth sent since, and stepping down through those
// one at a time would make every frame O(window) — O(window²) per round trip
// on a long fat path, or on purpose from a peer acknowledging one old packet
// per frame.
func (s *sentTracker) below(i int, hi uint64) int {
	top := i + 1 // every index from top up holds a number above hi
	for step := 1; i >= 0 && s.packets[i].pn > hi; step <<= 1 {
		top = i
		i -= step
	}
	lo := max(i, 0) // the answer is in [lo-1, top-1]
	for lo < top {
		mid := int(uint(lo+top) >> 1)
		if s.packets[mid].pn <= hi {
			lo = mid + 1
		} else {
			top = mid
		}
	}
	return lo - 1
}

// mark books one newly acknowledged packet.
func (out *ackOutcome) mark(p *sentPacket, onPath bool, largest uint64) {
	out.newlyAckedCount++
	if p.ect0 {
		out.newlyAckedECT0++
		if onPath {
			out.newlyAckedECT0OnPath++
		}
	}
	if onPath {
		out.largestOnPath = max(out.largestOnPath, p.pn)
		out.newlyAcked += p.size
		if p.size > pmtuBaseSize {
			out.largeAcked = true
		}
	}
	if p.ackEliciting {
		out.sawAckEliciting = true
	}
	if p.pmtuProbe && !out.probeAcked {
		out.probeAcked, out.probeAckedPN = true, p.pn
	}
	if p.pn == largest {
		out.largestWasNew = true
		out.largestOffPath = p.offPath
		out.largestEliciting = p.ackEliciting && onPath
		out.largestSentAt = p.sentAt
	}
	if p.sentAt.After(out.latestSentAt) {
		out.latestSentAt = p.sentAt
	}
}

// detectLost declares lost what the largest acknowledged leaves behind
// (§6.1): anything packetThreshold below it, or sent before it and older
// than the time threshold — which the round-trip sample this frame just
// took sets, A.7 sampling before it detects. Whatever is too young for
// either arms the loss timer instead. The scan runs on every ACK, not just
// the ones with news: the timer is cleared here, and an ACK that repeats
// old news, left unscanned, would disarm a pending loss deadline for good —
// the loss then surfacing only on a later new ACK, or on the PTO. Nothing
// past the
// largest acknowledged can be lost, so the scan stops there. It marks and
// moves nothing: release removes the lost with the acknowledged, in one
// compaction.
//
// The same pass measures the batch for RFC 9002 §7.6: the longest span
// between the send times of two ack-eliciting packets declared lost with
// nothing acknowledged between them — the only state it needs is where the
// current run began, because the order here is the send order. An
// acknowledged packet between two losses starts the run over, whichever
// frame acknowledged it and whether or not the record held it: those of this
// frame are still there, marked, and any other left its mark on the packet
// recorded above it (sentPacket.ackedBelow). Only a loss sent after the first
// round-trip sample counts (§7.6.2, B.8): before it, the probe timeout ran
// on the initial RTT, and the span would measure a guess.
func (s *sentTracker) detectLost(now time.Time, rtt *rttEstimator, est *deliveryEstimator, out *ackOutcome) {
	s.lossTime = time.Time{}
	if !s.hasLargestAcked {
		return
	}
	threshold := max(time.Duration(timeThresholdNum)*max(rtt.current(), rtt.latest)/timeThresholdDen, granularity)
	lostBefore := now.Add(-threshold)
	var runStart time.Time
	for i := range s.packets {
		p := &s.packets[i]
		if p.pn > s.largestAcked {
			break
		}
		if p.fate == fateAcked || p.ackedBelow {
			runStart = time.Time{}
		}
		if p.fate == fateAcked {
			continue
		}
		lostByCount := p.pn+packetThreshold+s.skippedAbove(p.pn) <= s.largestAcked
		lostByTime := p.pn < s.largestAcked && !p.sentAt.After(lostBefore)
		if lostByCount || lostByTime {
			p.fate = fateLost
			out.declared++
			if s.declareLost(out, p, est) && !rtt.firstAt.IsZero() && p.sentAt.After(rtt.firstAt) {
				if runStart.IsZero() {
					runStart = p.sentAt
				} else if span := p.sentAt.Sub(runStart); span > out.lostSpan {
					out.lostSpan = span
				}
			}
			continue
		}
		if p.pn < s.largestAcked && s.lossTime.IsZero() {
			// Not lost yet by time, but older than the largest: it will
			// be, if nothing acknowledges it by then.
			s.lossTime = p.sentAt.Add(threshold)
		}
	}
	if est != nil {
		est.lost += int64(out.lostBytes)
	}
}

// release removes what markAcked and detectLost marked, and hands each
// acknowledged packet of the current path to the delivery estimator, then
// to cc, in number order (B.5 grows the window per packet). A.7 calls it
// after the losses, so a packet sent before the recovery period they
// opened releases its flight and grows nothing. est yields the frame's
// rate sample; cc and est are nil when a test drives the tracker alone.
// The walk stops at the last marked packet and moves the rest of the
// record in one copy.
func (s *sentTracker) release(now time.Time, rtt *rttEstimator, cc congestionController, est *deliveryEstimator, out *ackOutcome) {
	left := out.newlyAckedCount + out.declared
	if left == 0 {
		return
	}
	i := 0
	for i < len(s.packets) && s.packets[i].fate == fateOpen {
		i++
	}
	kept := s.packets[:i]
	if est != nil && out.newlyAckedCount > 0 {
		est.begin()
	}
	for ; i < len(s.packets) && left > 0; i++ {
		p := &s.packets[i]
		if p.fate != fateAcked {
			if p.fate == fateLost {
				left--
			} else {
				kept = append(kept, *p)
			}
			continue
		}
		left--
		if p.spare {
			// Acknowledged: nothing resends these bytes now, and the
			// record held the one reference (sentPacket.spare).
			if s.handBack != nil {
				s.handBack(p.payload)
			} else {
				releaseStreamFrame(p.payload)
			}
			p.payload, p.spare = nil, false
		}
		if !s.onPath(p) {
			continue
		}
		if est != nil {
			est.update(p)
		}
		if cc != nil {
			ev := ackEvent{now: now, sentAt: p.sentAt, size: p.size, srtt: rtt.current()}
			if est != nil {
				ev.delivered = int(est.delivered - p.delivered)
				ev.txInFlight, ev.lost = p.txInFlight, int(est.lost-p.lost)
				ev.sendElapsed, ev.sinceDelivered, ev.appLimited = p.sendElapsed, p.sinceDelivered, p.appLimited
				// Sent times rise with numbers: the highest newly
				// marked of this path is the newest the estimator
				// counts, and its sample is the frame's
				// (ackEvent.rated). One off the path may stand above it.
				ev.rated = p.pn == out.largestOnPath && ev.rateSample().reliable(rtt.min)
			}
			cc.onAcked(ev)
		}
	}
	s.closeGap(kept, i)
	if est != nil && out.newlyAckedCount > 0 {
		est.finish(now, rtt.min)
	}
}

// closeGap closes the gap freed packets leave in the record: kept is what
// stays of s.packets[:i], compacted at its front, and s.packets[i:] is
// untouched. It moves whichever side is shorter. Moving the tail down —
// everything sent after the last packet freed — would cost a window's worth of
// copying per ACK frame, since an ACK names packets a round trip old, and
// per loss-timer expiry; the packets kept below the freed run are the few
// still waiting on reordering, so they move up instead and the slice
// advances from the front, as a queue does. The front slots are cleared
// for the payloads they still reference; append reallocates once the
// capacity behind the advanced front runs out, which amortises as any
// append does.
func (s *sentTracker) closeGap(kept []sentPacket, i int) {
	if len(kept) == i {
		return // nothing freed
	}
	if tail := len(s.packets) - i; len(kept) < tail {
		dst := i - len(kept)
		copy(s.packets[dst:i], kept)
		clear(s.packets[:dst])
		s.packets = s.packets[dst:]
	} else {
		old := s.packets
		s.packets = append(kept, old[i:]...)
		// The slots past the new length still hold the freed records, and
		// their payloads with them: cleared, as the front is above, or a
		// connection gone quiet keeps a whole flight's payloads reachable
		// until new sends overwrite them.
		clear(old[len(s.packets):])
	}
}

// collectTimeLosses declares the packets whose loss timer has now matured,
// set by a previous ACK that left them too young to call.
//
// Only packets sent before the largest acknowledged one are candidates
// (RFC 9002 §6.1, A.10's DetectAndRemoveLostPackets): a packet sent after
// the ACK that armed the timer has nothing newer delivered to prove it
// missing, however old it grows. Age alone is not enough: an early loss
// costs a duplicate and a congestion event, and a sweep by age halves the
// window one run in ten on a clean loopback — a DPLPMTUD probe's hole arms
// the timer, and the transfer behind it, older than the 1 ms floor and
// acknowledged a moment later, is swept up as lost
// (TestLossTimerSparesPacketsPastLargestAcked).
//
// A DPLPMTUD probe that matured is reported apart (probeLost and the
// probe's bytes), never in lostBytes: its loss is no congestion event.
func (s *sentTracker) collectTimeLosses(now time.Time, rtt *rttEstimator, est *deliveryEstimator) (out ackOutcome) {
	if s.lossTime.IsZero() || now.Before(s.lossTime) {
		return out
	}
	threshold := max(time.Duration(timeThresholdNum)*max(rtt.current(), rtt.latest)/timeThresholdDen, granularity)
	// Lost once sent at or before this instant: A.10's time_sent <=
	// lost_send_time. Strictly before spared a packet at the instant its
	// timer matured and re-armed the timer on that same instant, which the
	// timer loop then waited out with a zero wait until the clock moved
	// (TestLossTimerDeclaresAtTheInstantItMatures).
	lostBefore := now.Add(-threshold)
	s.lossTime = time.Time{}
	// The candidates are the record's head: numbers rise with the record,
	// and the first packet past the largest acknowledged ends them. Past it,
	// nothing is a candidate or a reason to re-arm the timer — the next ACK
	// that covers something newer scans it (detectLost) — and nothing is
	// visited: the whole record, up to maxTrackedPackets, would otherwise be
	// walked and rewritten at every expiry, which a peer leaving a young hole
	// under a recent ACK re-arms.
	kept := s.packets[:0]
	i := 0
	for ; i < len(s.packets) && s.packets[i].pn <= s.largestAcked; i++ {
		p := &s.packets[i]
		if !p.sentAt.After(lostBefore) {
			s.declareLost(&out, p, est)
			continue
		}
		if s.lossTime.IsZero() {
			s.lossTime = p.sentAt.Add(threshold)
		}
		kept = append(kept, *p)
	}
	s.closeGap(kept, i)
	if est != nil {
		est.lost += int64(out.lostBytes)
	}
	return out
}

// declareLost books one packet the ACK path or the loss timer declared lost.
// A DPLPMTUD probe is reported apart (probeLost and its bytes), never as a
// congestion event. A payload whose lineage is already delivered (acknowledged
// under another number) is neither queued nor kept. Any other payload is
// queued for retransmission whatever path sent it; but only a packet sent on
// the current path releases flight bytes and dates the loss — the newest loss
// gates the congestion event (RFC 9002 B.8) — because a previous path's loss says nothing about this
// one (RFC 9000 §9.4, pathStartPN). It reports whether the loss counts for
// persistent congestion: ack-eliciting (§7.6.2) and on this path.
//
// A congestion loss also counts toward est's C.lost, packet by packet in
// number order as BBRHandleLostPacket runs (draft-ietf-ccwg-bbr-07
// §5.5.10.2), the first packet whose losses since it left exceed BBR's
// threshold kept as the batch's crossing, and as one loss event of the
// loss round Startup reads (§5.3.1.3). A lost probe or a previous path's
// packet is neither.
func (s *sentTracker) declareLost(out *ackOutcome, p *sentPacket, est *deliveryEstimator) bool {
	if p.offPath {
		s.offPathOut--
	}
	onPath := s.onPath(p)
	if p.pmtuProbe {
		out.probeLost, out.probeLostPN = true, p.pn
		if onPath {
			out.probeLostBytes += p.size
		}
		return false
	}
	out.lostCount++
	if len(p.payload) > 0 || len(s.resends) > 0 {
		s.queueLost(out, p)
	}
	if !onPath {
		return false
	}
	out.lostBytes += p.size
	if p.size > pmtuBaseSize {
		out.largeLost++
	}
	if p.sentAt.After(out.latestLossSent) {
		out.latestLossSent = p.sentAt
	}
	if est != nil && out.crossing.size == 0 {
		// C.lost as it stands after this packet: the scan adds the batch
		// to it when done.
		if lost := int(est.lost-p.lost) + out.lostBytes; lossTooHigh(lost, p.txInFlight) {
			out.crossing = lostPacket{size: p.size, txInFlight: p.txInFlight, lost: lost, appLimited: p.appLimited}
		}
	}
	out.lostPackets++
	return p.ackEliciting
}

// queueLost hands packet p's payload, p just declared lost, to the
// retransmission queue in the lineage p was recorded in (s.resends), or in a
// new one: the payload's first loss. A lineage marked already — another packet
// given the same payload was acknowledged — is delivered, and its payload is not
// queued again (RFC 9000 §13.3). A packet whose payload a probe lifted has
// nothing to queue, but it is remembered: acknowledged after all, it tells that
// what the probe resends arrived.
func (s *sentTracker) queueLost(out *ackOutcome, p *sentPacket) {
	l := s.resendLineage(p.pn)
	if l == nil {
		if len(p.payload) == 0 {
			return
		}
		l = new(lineage)
	}
	if l.delivered() {
		return
	}
	if len(p.payload) > 0 {
		out.lost = append(out.lost, queuedPayload{payload: p.payload, lineage: l})
	}
	s.rememberLost(p.pn, l)
}

// lostMemory bounds sentTracker.lost. lateAcked marks what it takes in one
// 64-bit word, hence the bound on the bound.
const lostMemory = 64

var _ [64 - lostMemory]struct{} // lateAcked's word holds a bit per entry

// lostEntry is a packet declared lost whose payload was queued again, or
// lifted by a probe before (liftOldestResendable), and the payload's lineage,
// which a late acknowledgement of the packet marks.
type lostEntry struct {
	pn      uint64
	lineage *lineage
}

// rememberLost records packet pn, declared lost, whose payload is queued
// for retransmission in lineage l. s.lost stays ascending by packet number,
// which is the order losses are declared in nearly always — the insert is
// an append — and past lostMemory the lowest number, the oldest packet, is
// forgotten.
func (s *sentTracker) rememberLost(pn uint64, l *lineage) {
	if len(s.lost) == lostMemory {
		if pn < s.lost[0].pn {
			return // older than all it would displace
		}
		copy(s.lost, s.lost[1:])
		s.lost = s.lost[:lostMemory-1]
	}
	i := len(s.lost)
	for i > 0 && s.lost[i-1].pn > pn {
		i--
	}
	s.lost = append(s.lost, lostEntry{})
	copy(s.lost[i+1:], s.lost[i:])
	s.lost[i] = lostEntry{pn: pn, lineage: l}
}

// resendEntry is a recorded packet given a payload other packets carry or may
// carry, and the payload's lineage.
type resendEntry struct {
	pn      uint64
	lineage *lineage
}

// recordResend notes that recorded packet pn carries, or carried until a
// probe lifted it, a payload of lineage l. s.resends stays ascending: a packet
// just recorded goes at its end, one a probe lifts from, older, at its place
// among the others.
//
// An entry is dead once its packet has left the record — acknowledged,
// declared lost, or the record emptied (takeAll, which drops the table
// with it). The dead are swept when the table is full, before it grows:
// what survives is live, one entry per recorded packet at most, and the
// table doubles only when more than half of it survives. So it never
// holds more than about twice as many entries as the record holds
// packets — 65,536 against the 32,768 of maxTrackedPackets, a megabyte —
// whatever the peer acknowledges and whatever it leaves unanswered: the
// peer chooses which packets are lost, and so how many resends there are,
// but only the record's bound decides how many of them can be alive at
// once. The sweep costs a binary search per entry and leaves at least half
// the table free, so each entry pays for a few searches; nothing else on
// the acknowledgement path sweeps the table.
func (s *sentTracker) recordResend(pn uint64, l *lineage) {
	if len(s.resends) == cap(s.resends) {
		s.sweepResends()
		if len(s.resends) > cap(s.resends)/2 {
			s.resends = slices.Grow(s.resends, len(s.resends))
		}
	}
	l.carriers++
	i := len(s.resends)
	for i > 0 && s.resends[i-1].pn > pn {
		i--
	}
	s.resends = slices.Insert(s.resends, i, resendEntry{pn: pn, lineage: l})
}

// sweepResends drops the entries whose packet has left the record. Both
// are ascending by number, so each search starts where the last one ended.
func (s *sentTracker) sweepResends() {
	kept := s.resends[:0]
	i := 0
	for _, e := range s.resends {
		j, found := slices.BinarySearchFunc(s.packets[i:], e.pn, func(p sentPacket, pn uint64) int { return cmp.Compare(p.pn, pn) })
		i += j
		if found {
			kept = append(kept, e)
		}
	}
	clear(s.resends[len(kept):])
	s.resends = kept
}

// resendLineage is the lineage recordResend noted for recorded packet pn, nil
// when it noted none. A dead entry never answers
// for another packet: numbers are not reused.
func (s *sentTracker) resendLineage(pn uint64) *lineage {
	if len(s.resends) == 0 {
		return nil
	}
	j, found := slices.BinarySearchFunc(s.resends, pn, func(e resendEntry, pn uint64) int { return cmp.Compare(e.pn, pn) })
	if !found {
		return nil
	}
	return s.resends[j].lineage
}

// markLineages marks the lineage of every packet the frame acknowledges that
// has one, declared lost before or not. One test in markAcked guards both
// walks: a connection without loss pays for nothing else.
func (s *sentTracker) markLineages(out *ackOutcome, largest uint64, rangeData []byte) {
	if len(s.lost) > 0 {
		s.lateAcked(out, largest, rangeData)
	}
	if len(s.resends) > 0 {
		s.ackResends(out, largest, rangeData)
	}
}

// lateAcked takes the entries of s.lost that the frame's ranges cover —
// packets declared lost that arrived after all — marks their lineages acked
// and sets out.delivered. Called only when s.lost holds something, which no
// connection without loss does.
//
// The ranges come strictly descending and s.lost is ascending, so one merge
// from the top of both visits each range and each entry once, as markAcked
// does against s.packets: an ACK costs its own walk plus the table once,
// never ranges times entries, which a peer would buy at two bytes a range.
func (s *sentTracker) lateAcked(out *ackOutcome, largest uint64, rangeData []byte) {
	j := len(s.lost) - 1
	var took uint64
	_ = decodeAckRanges(largest, rangeData, func(lo, hi uint64) {
		for ; j >= 0 && s.lost[j].pn >= lo; j-- {
			if s.lost[j].pn <= hi {
				took |= 1 << j
			}
		}
	})
	if took == 0 {
		return
	}
	kept := s.lost[:0]
	for k, e := range s.lost {
		if took&(1<<k) == 0 {
			kept = append(kept, e)
		} else {
			e.lineage.acked = true
		}
	}
	clear(s.lost[len(kept):])
	s.lost = kept
	out.delivered = true
}

// ackResends marks the lineage of each recorded packet the frame's ranges
// cover, when it has one: every other packet given the same payload — the one
// a probe lifted it from, the probe's second copy — then resends nothing when
// it is lost (queueLost), and what the queue holds of it leaves (handleAck).
// Only a lineage given to several packets asks for that walk of the queue: the
// peer buys one with a packet a probe or a second loss resent, never with
// each resend it acknowledges.
//
// It walks the ranges a second time, beside markAcked, whose loop stays as it
// is for a connection without loss. A table whose packets have all left the
// record is emptied here, so that one past its losses pays no more either.
func (s *sentTracker) ackResends(out *ackOutcome, largest uint64, rangeData []byte) {
	newest := s.resends[len(s.resends)-1].pn
	if len(s.packets) == 0 || s.packets[0].pn > newest {
		clear(s.resends)
		s.resends = s.resends[:0]
		return
	}
	i := s.below(len(s.packets)-1, newest)
	_ = decodeAckRanges(largest, rangeData, func(lo, hi uint64) {
		for i = s.below(i, hi); i >= 0 && s.packets[i].pn >= lo; i-- {
			if l := s.resendLineage(s.packets[i].pn); l != nil && !l.acked {
				l.acked = true
				out.delivered = out.delivered || l.carriers > 1
			}
		}
	})
}

// oldestEliciting is what the probe timeout is armed on.
func (s *sentTracker) oldestEliciting() (sentPacket, bool) {
	for _, p := range s.packets {
		if p.ackEliciting {
			return p, true
		}
	}
	return sentPacket{}, false
}

// liftOldestResendable takes the payload of the oldest packet a probe can
// resend and leaves the packet itself in flight, now without a payload. The
// probe timeout sends that payload again as new packets, and RFC 9002 §7.5
// has them counted additionally in flight: the original stays in the
// record and in the count until its own acknowledgement or its loss retires
// it, like any other packet — a late acknowledgement of it is a sample, not
// a number nobody knows. Nothing is marked lost at the timeout, which RFC
// 9002 §6.2 forbids: a lost payload is resent, a lost packet is for §6.1 to
// declare. Its payload goes with the probe so that a loss
// declared later does not queue the same frames a third time, and so that
// the next timeout moves on: with the payload left in place a probe copy
// would be anonymous — acknowledged under its own number, it would tell the
// record nothing about the packet it copied, which would stay the oldest
// resendable, be copied again at every backoff step, and shadow every
// packet behind it. A server whose two-packet Initial flight is lost would
// then resend the first packet forever and never the second, and the
// client, holding half a ServerHello, would wait out the handshake. Nor is
// the packet removed from the record: that would keep the flight the same
// size when §7.5 says it must grow.
//
// The payload comes with its lineage, which the packet keeps too: whichever of
// it and the probe's copies is acknowledged first, the others resend nothing
// (RFC 9000 §13.3).
func (s *sentTracker) liftOldestResendable() (queuedPayload, bool) {
	p := s.oldestToResend()
	if p == nil {
		return queuedPayload{}, false
	}
	l := s.resendLineage(p.pn)
	if l == nil {
		l = new(lineage)
		s.recordResend(p.pn, l)
	}
	l.carriers++ // the probe's copy, whole or in the parts of a cut
	lifted := queuedPayload{payload: p.payload, lineage: l}
	p.payload, p.spare = nil, false // the buffer goes with the payload
	return lifted, true
}

// oldestToResend is the oldest packet whose payload a probe can resend, nil
// when there is none. A payload whose lineage is delivered is not one: it is
// dropped from its packet on the way, since nothing will ask for it again.
func (s *sentTracker) oldestToResend() *sentPacket {
	for i := range s.packets {
		p := &s.packets[i]
		if !p.ackEliciting || len(p.payload) == 0 {
			continue
		}
		if s.resendLineage(p.pn).delivered() {
			p.payload, p.spare = nil, false
			continue
		}
		return p
	}
	return nil
}

// oldestResendable is the payload liftOldestResendable would lift next,
// left in place: a probe sizes it before it takes it (takeProbeLocked).
func (s *sentTracker) oldestResendable() []byte {
	if p := s.oldestToResend(); p != nil {
		return p.payload
	}
	return nil
}

// takeAll empties the tracker, returning every retransmittable payload — what
// discarding a space's keys does to its in-flight state is drop it, and what
// a Retry does is queue it again under new keys.
func (s *sentTracker) takeAll() (payloads [][]byte, bytes int) {
	for _, p := range s.packets {
		bytes += p.size
		if len(p.payload) > 0 {
			payloads = append(payloads, p.payload)
		}
	}
	s.packets, s.store = nil, nil
	s.resends = nil // their packets are gone with the record
	s.offPathOut = 0
	s.lossTime = time.Time{}
	return payloads, bytes
}

// congestionController is what the connection asks of its congestion
// control, whatever the algorithm behind it (RFC 9002 §7 names NewReno as
// one choice among several). Every site that sends, acknowledges or loses a
// packet talks to it through these methods and nothing else, so a second
// algorithm is a second implementation and no change to the sending code.
// Events are passed by value — no allocation per packet. Callers hold the
// connection's lock.
type congestionController interface {
	// canSend reports whether bytes more may leave now; a refusal is also
	// the utilisation signal of §7.8 (see newReno.canSend).
	canSend(bytes int) bool
	// onSent adds a packet's bytes to the flight.
	onSent(now time.Time, bytes int)
	// onAcked is called once per newly acknowledged packet sent on the
	// current path, in packet-number order (RFC 9002 B.5 runs the growth
	// test per packet); the frame's newest, last, carries the frame's
	// sample (ackEvent.rated).
	onAcked(ev ackEvent)
	// onLost is called once per batch of losses declared together — one
	// ACK frame or one loss-timer expiry (§7.3.2: one congestion event).
	onLost(ev lossEvent)
	// onPersistentCongestion follows onLost in the same batch when the
	// losses span more than the persistent-congestion duration (§7.6).
	onPersistentCongestion()
	// onMarked is called for an ACK frame whose ECN counts passed
	// validation and report more CE marks than before (RFC 9000 §13.4.2):
	// the network is signalling congestion without dropping. It comes
	// before the frame's losses are detected and its acknowledged packets
	// released, the order of RFC 9002 A.7.
	// Controllers that read loss only ignore it.
	onMarked(ev markEvent)
	// onLifted releases bytes that leave the flight record without being
	// acknowledged or lost: a lost DPLPMTUD probe, a discarded space, a
	// Retry. (Not a probe timeout's: what it resends stays in flight,
	// RFC 9002 §7.5.)
	onLifted(bytes int)
	// pacingRate is how fast the pacer may release bytes, in bytes per
	// second, given the current smoothed round trip (§7.7).
	pacingRate(srtt time.Duration) float64
	// window and bytesInFlight are read by Stats and by the packet-number
	// skip (sentTracker.skipNumber sizes its gaps in windows).
	window() int
	bytesInFlight() int
	// setMaxDatagram follows a DPLPMTUD success: the per-datagram unit of
	// window growth changes, the window itself does not (pmtu.go).
	setMaxDatagram(bytes int)
}

// ackEvent is one newly acknowledged packet, as onAcked sees it.
type ackEvent struct {
	now    time.Time     // when the acknowledgement was processed
	sentAt time.Time     // when the packet left
	size   int           // bytes it occupied on the wire
	srtt   time.Duration // the smoothed round trip, this frame's sample included (A.7)
	// The delivery estimator's reading for this packet (deliveryEstimator):
	// delivered is how many bytes the network delivered between the
	// packet's send and this acknowledgement, itself included; sendElapsed
	// and sinceDelivered are the packet's snapshot (sentPacket). rateSample
	// turns them into the draft's sample.
	delivered      int
	sendElapsed    time.Duration
	sinceDelivered time.Duration
	appLimited     bool
	// txInFlight is the flight the packet joined, itself included
	// (RS.tx_in_flight, §2.3), and lost the bytes declared lost since it
	// left, this frame's losses included — A.7 declares them before it
	// releases the acknowledged (RS.lost = C.lost - P.lost): what
	// IsInflightTooHigh weighs
	// (§5.5.10.2).
	txInFlight int
	lost       int
	// rated marks the newest packet the frame delivered on the path when its
	// sample is reliable (rateSample.reliable): the one sample per
	// acknowledgement the draft defines (§4.1.2.3), and the only one BBR's
	// max filter reads (§5.5.5). The frame's older packets yield samples of
	// their own, noisier and more of them; the filter would keep their
	// highest.
	rated bool
}

// markEvent is one ACK frame's newly reported CE marks, as onMarked sees
// them: the peer counts marked packets, not bytes, and names no packet
// (RFC 9000 §19.3.2), so the event is a count at a time, not a packet.
// latestSent is when the latest tracked packet the frame acknowledges left —
// what RFC 9002 B.7 dates the congestion event with.
type markEvent struct {
	now        time.Time
	latestSent time.Time
	packets    int
}

// rateSample is one acknowledgement's delivery-rate sample
// (draft-ietf-ccwg-bbr-07 §4.1.2.1.3): delivered bytes over interval, the
// longer of the flight's send interval and its acknowledgement interval
// (§4.1.1.2.4) — the longer one filters the implausible rates that ACK
// compression and aggregation produce. The rate itself is a
// division the consumer does (deliveryRate). Zero interval means nothing
// was delivered.
type rateSample struct {
	delivered  int
	interval   time.Duration
	appLimited bool // the newest delivered packet was sent application-limited (§4.1.1.3)
}

// reliable says the sample measures the path (§4.1.2.3): an interval
// shorter than the minimum round trip is a spuriously retransmitted
// packet's acknowledgement, and would read as a rate the path never had.
func (rs rateSample) reliable(minRTT time.Duration) bool {
	return rs.interval > 0 && rs.interval >= minRTT
}

// deliveryRate is the sample in bytes per second, zero when there is none.
func (rs rateSample) deliveryRate() float64 {
	if rs.interval <= 0 {
		return 0
	}
	return float64(rs.delivered) / rs.interval.Seconds()
}

// rateSample is the sample this packet yields (§4.1.2.3) — the frame's own
// sample when the packet is the newest the frame delivered (rated). Computed
// here and not on the ACK path, which computes it once per frame to rate
// the newest: a subtraction of instants per acknowledged packet was
// measured at a fifth of that path's cost, for a figure Reno and CUBIC
// never read.
func (ev ackEvent) rateSample() rateSample {
	return rateSample{
		delivered:  ev.delivered,
		interval:   max(ev.sendElapsed, ev.now.Sub(ev.sentAt)+ev.sinceDelivered),
		appLimited: ev.appLimited,
	}
}

// deliveryEstimator is the draft's per-connection state (§4.1.2.1.1): how
// much the network has delivered over the connection's lifetime, when that
// count last moved, and the send time the current flight is measured from.
// Every acknowledgement yields one rateSample, readable from each ackEvent
// the controller is handed and kept for Stats.DeliveryRate when it is
// reliable. Reno and CUBIC grow on acknowledgements alone; BBR lives on
// it. Only packets of the current path count: a previous path's
// deliveries are not evidence about this one (RFC 9000 §9.4, see
// sentTracker.pathStartPN).
type deliveryEstimator struct {
	// The counts over the connection's life are int64, past what an int
	// holds on a 32-bit platform; a difference between two of them, what a
	// packet's time in flight moved them by, is an int.
	delivered     int64     // C.delivered: bytes acknowledged so far, pure ACKs excluded
	lost          int64     // C.lost: bytes declared lost so far, on the current path
	deliveredTime time.Time // C.delivered_time: when delivered last moved
	firstSentTime time.Time // C.first_sent_time: the newest delivered packet's send, or the first send after idle
	// appLimited is C.app_limited: the delivered count the connection must
	// pass before the bubble of idle time has left the pipeline, zero when
	// the sender is not application-limited (§4.1.1.3, §4.1.2.4).
	appLimited int64
	// The newest packet the acknowledgement in progress delivered (rs.prior_*
	// in §4.1.2.1.3), copied field by field — the record it came from is
	// compacted under it — and sampled says whether there is one yet.
	// finish turns them into cur, the frame's sample.
	sampled        bool
	priorDelivered int64
	sendElapsed    time.Duration
	sinceDelivered time.Duration
	newestSentAt   time.Time
	newestLimited  bool
	cur            rateSample
	// rate is Stats.DeliveryRate: the last sample that was reliable and not
	// application-limited, in bytes per second; zero until there is one.
	rate float64
}

// onSent snapshots the connection's delivery state into a packet about to
// leave (§4.1.2.2, OnPacketSent); inFlight is the flight before it. An
// empty flight is idle: the flight starting now is measured from now, not
// from the last acknowledgement, which may be long gone.
func (e *deliveryEstimator) onSent(p *sentPacket, inFlight int) {
	if inFlight == 0 {
		e.firstSentTime, e.deliveredTime = p.sentAt, p.sentAt
	}
	p.delivered = e.delivered
	p.sendElapsed = p.sentAt.Sub(e.firstSentTime)
	p.sinceDelivered = p.sentAt.Sub(e.deliveredTime)
	p.txInFlight = inFlight + p.size
	p.lost = e.lost
	p.appLimited = e.appLimited != 0
}

// markAppLimited records that the sender ran out of data while the window
// had room (§4.1.2.4): every sample until the bytes now in flight are
// delivered is application-limited — the bubble of idle time this leaves in
// the pipeline takes a round trip to drain. Never zero, which means unmarked.
func (e *deliveryEstimator) markAppLimited(inFlight int) {
	e.appLimited = max(e.delivered+int64(inFlight), 1)
}

// begin opens an acknowledgement's sample (§4.1.2.3, GenerateRateSample).
func (e *deliveryEstimator) begin() {
	e.cur, e.sampled = rateSample{}, false
}

// update counts one newly acknowledged packet of the current path as
// delivered and remembers it as the newest (§4.1.2.3, UpdateRateSample).
// Packets come in number order, which is send order, so each one is the
// most recently sent so far — the draft's IsNewestPacket, which orders by
// send time and then by packet number.
func (e *deliveryEstimator) update(p *sentPacket) {
	e.delivered += int64(p.size)
	e.sampled = true
	e.priorDelivered = p.delivered
	e.sendElapsed, e.sinceDelivered = p.sendElapsed, p.sinceDelivered
	e.newestSentAt = p.sentAt
	e.newestLimited = p.appLimited
}

// finish closes the acknowledgement's sample from its newest packet, lifts
// the application-limited mark once the bubble has been delivered, and
// keeps the sample for Stats when it is reliable and not
// application-limited.
func (e *deliveryEstimator) finish(now time.Time, minRTT time.Duration) {
	if !e.sampled {
		return
	}
	e.deliveredTime = now
	e.firstSentTime = e.newestSentAt
	e.cur = rateSample{
		delivered:  int(e.delivered - e.priorDelivered),
		interval:   max(e.sendElapsed, now.Sub(e.newestSentAt)+e.sinceDelivered),
		appLimited: e.newestLimited,
	}
	if e.appLimited != 0 && e.delivered > e.appLimited {
		e.appLimited = 0
	}
	if e.cur.appLimited || !e.cur.reliable(minRTT) {
		return
	}
	e.rate = e.cur.deliveryRate()
}

// writeBeginLocked opens a Stream write. The draft checks for an
// application-limited phase upon each write from the application, before
// its data is sent (§4.1.2.4, CheckIfApplicationLimited); here that check
// rides the write's first packet (sendPacketLocked), on the clock reading
// the pacer takes anyway, and only for a write that starts alone: writers
// here are synchronous, so unsent data lives in a blocked Write's own
// stack, and a second write in progress means the sender has data.
func (c *Conn) writeBeginLocked() {
	c.writers++
	c.limitCheck = c.writers == 1
}

// writeEndLocked closes what writeBeginLocked opened.
func (c *Conn) writeEndLocked() {
	c.writers--
	c.limitCheck = false
}

// checkAppLimitedLocked is the check of a write that starts alone, at now,
// its first packet cleared by the window — and, with no write in progress
// to judge for itself, of an ACK or a timer about to retransmit, judged on
// the flight before they change it (BBR §4.1.2.4's three sites; handleAck,
// timer.go). The two latter run only before a retransmission they decide:
// an idle ACK marks nothing a later write would not mark for itself, and
// the marks it would add depend on the peer's acknowledgement delay, which
// the tests counting marks per write would then read as noise. The sender
// had run out of data if
// a write last sent more than a pacing slot ago: a write that starts as the
// previous one ends finds the sender out of data for an instant no packet
// could have used, which is a bulk transfer's shape at every chunk, and
// marking it would discount nearly every sample of the transfer. The slot
// is one datagram at the pacing rate, floored at the timer granularity:
// the pacer releases shorter deficits at once (pacer.delay), so a gap
// shorter than that is one it would have closed with a burst. Without the
// floor, a bulk transfer would be marked two and three times; with it, the
// flush of the previous write's batch, which follows its last pacing
// decision, stays inside the gap the floor forgives. The first write follows
// no other. With the window not full (RFC 9002 §7.8's underused window) and
// no lost payload waiting to be resent, the samples of the next round trip
// measure the application, not the path.
//
// BBR §4.1.2.1.1 tracks pending_transmissions, lost_out and retrans_out
// for this check (§4.1.2.4). Here "no lost payload waiting" is lost_out <=
// retrans_out, since a loss is resent through the retrans queue and nowhere
// else; pending_transmissions, the bytes below the transport (the GSO
// batch, the kernel), is not read: the batch is flushed before any wait on
// the window, and the kernel's queue would cost a system call per sample
// for a mark that is rarely wrong.
func (c *Conn) checkAppLimitedLocked(now time.Time) (marked bool) {
	if !c.writeSent.IsZero() {
		gap := now.Sub(c.writeSent)
		if gap <= granularity {
			return false
		}
		if rate := c.cc.pacingRate(c.rtt.current()); rate > 0 && gap <= time.Duration(float64(c.maxDatagram)/rate*float64(time.Second)) {
			return false
		}
	}
	for i := range c.spaces {
		if c.spaces[i].retrans.len() > 0 {
			return false
		}
	}
	c.delivery.markAppLimited(c.cc.bytesInFlight())
	return true
}

// lossEvent is one batch of losses, as onLost sees it. latestSent is the
// send time of the newest packet in the batch: B.8's gate for whether the
// batch is a new congestion event or belongs to a recovery period already
// paid for.
//
// packets is how many packets the batch declares lost, one loss event each
// (draft-ietf-ccwg-bbr-07 §2.13, §5.3.1.3). crossing is, of the packets BBR's
// loss response handles one by one in number order (§5.5.10.2,
// BBRHandleLostPacket), the first whose losses since it left exceed the
// 2% a probe may cause of the flight it was sent into (lossTooHigh); zero
// size if none did. The response reacts to that one packet, once per
// probe, and to none after it: the batch's other packets leave it nothing
// to read.
type lossEvent struct {
	now        time.Time
	latestSent time.Time
	bytes      int
	packets    int
	crossing   lostPacket
}

// lossEvent is the congestion event of a batch of losses on the current
// path.
func (out *ackOutcome) lossEvent(now time.Time) lossEvent {
	return lossEvent{now: now, latestSent: out.latestLossSent, bytes: out.lostBytes, packets: out.lostPackets, crossing: out.crossing}
}

// lostPacket is a lost packet as BBR's loss response reads it: its size,
// the flight it joined, itself included (P.tx_in_flight), and the bytes
// declared lost between its send and its own loss, itself included
// (RS.lost = C.lost - P.lost), and whether it left application-limited
// (RS.is_app_limited = P.is_app_limited).
type lostPacket struct {
	size       int
	txInFlight int
	lost       int
	appLimited bool
}

// newController builds the controller a connection's parameters name, at
// its initial window for the current datagram size. Two sites build one —
// newConn and a migration's resetPathStateLocked — and neither knows the
// algorithms by name. est is the connection's delivery estimator: BBR
// marks it application-limited during ProbeRTT, as the draft's
// MarkConnectionAppLimited does (C.app_limited has one owner).
//
// The default case is NewReno, and it is also what an unknown algorithm
// runs: newConn has already folded one into CongestionNewReno so that
// Stats.Algorithm names the controller built here.
//
// The default slow start is HyStart++ for CUBIC (RFC 9438 §4.10) and the
// standard one for NewReno. Reno with HyStart++ was measured against Reno
// alone on the eight gated path benchmarks (gate-path.sh, eight rounds,
// 2026-10-16): seven within 1.6%, BenchmarkTransferBottleneck 13% slower
// (868 to 985 ms), so NewReno keeps the standard one. The cost is not
// traced; the likely reading, unverified, is an exit below the window the
// loss would have reached, which Reno climbs back a datagram per round
// trip and CUBIC's curve in a few.
func newController(cfg CongestionConfig, maxDatagram int, est *deliveryEstimator) congestionController {
	switch cfg.Algorithm {
	case CongestionCubic:
		c := newCubic(maxDatagram)
		if cfg.SlowStart == SlowStartStandard {
			c.hs.disarm()
		}
		c.noFastConvergence = cfg.DisableFastConvergence
		return c
	case CongestionBBR:
		return newBBR3(maxDatagram, est)
	default:
		c := newNewReno(maxDatagram)
		if cfg.SlowStart == SlowStartHyStart {
			c.hs = newHystart()
		}
		return c
	}
}

// newReno is §7's congestion controller, the RFC's own default and the
// defensible minimum: nothing fancier belongs here without measurement.
type newReno struct {
	cwnd          int
	ssthresh      int
	inFlight      int
	recoveryStart time.Time // packets sent before this do not shrink the window again
	maxDatagram   int
	// credit counts the bytes acknowledged in avoidance since the window
	// last grew: a window's worth grows it by one datagram (§7.3.3's
	// ceiling, met exactly — RFC 3465's byte counting). B.5's per-packet
	// maxDatagram·size/cwnd falls short of it: the window grows within the
	// window it is divided by, a byte lost per window at 2 MB. The price is
	// the datagram arriving at the window's end rather than spread over it:
	// measured against B.5 (gate-path.sh, three runs of eight rounds),
	// BurstLoss 0.8–1% and Loss1pct 1.6–4.7% slower, the rest flat.
	credit int
	// hs is the initial slow start's HyStart++ state (hystart.go); the zero
	// value is disarmed, the standard slow start (see newController).
	hs hystart
	// Window utilisation, judged per round trip the way Linux's
	// tcp_is_cwnd_limited does (RFC 9002 §7.8 leaves the detection to the
	// implementation): limited records that a send was refused for lack of
	// window this round, maxInFlight the largest flight the round reached,
	// and roundMark when it began — the round is over once a packet sent
	// at or after the mark is acknowledged, and the next send starts a new
	// one. Zero while a round waits for its first send.
	limited     bool
	maxInFlight int
	roundMark   time.Time
	// ssPace is the slow-start pacing rate, in windows per smoothed round
	// trip: 2 for NewReno, 2.5 for CUBIC (pacingRate says why they differ).
	ssPace float64
}

var _ congestionController = (*newReno)(nil)

// initialWindow is §7.2's initial congestion window for a datagram size,
// floored the way the RFC floors it. pmtu.go reads it too: a path is probed
// once it has had twice that many bytes acknowledged (pmtuEarnedAfter).
func initialWindow(maxDatagram int) int {
	return max(min(10*maxDatagram, 14720), 2*maxDatagram)
}

func newNewReno(maxDatagram int) *newReno {
	return &newReno{cwnd: initialWindow(maxDatagram), ssthresh: 1 << 30, maxDatagram: maxDatagram, ssPace: 2}
}

func (c *newReno) window() int              { return c.cwnd }
func (c *newReno) bytesInFlight() int       { return c.inFlight }
func (c *newReno) setMaxDatagram(bytes int) { c.maxDatagram = bytes }

// windowLimited is the §7.8 utilisation test over the current round, Linux's
// tcp_is_cwnd_limited: in avoidance the window was the limit if a send was
// refused for lack of it; in slow start, also if the flight reached half
// the window — a paced sender doubling its window each round trip rarely
// hits the window itself, but its flight comes within a few datagrams of
// it, while an application-limited one sits far below.
func (c *newReno) windowLimited() bool {
	return c.limited || (c.cwnd < c.ssthresh && 2*c.maxInFlight >= c.cwnd)
}

// canSend is the congestion gate alone — bursts are not bounded here. The
// §7.7 burst bound as a per-ACK allowance of one initial window, measured on
// a clean 20ms-RTT path, collapses goodput fifty-fold
// (BenchmarkTransferClean, 35.5 to 0.70 MB/s — one burst per round trip,
// because a burst's ACKs arrive as one cluster and the allowance starves
// between clusters). §7.7 is pacing's job — a timer-released send rate — or
// nothing.
//
// A refusal is also the utilisation signal §7.8 asks for: the window was
// what stopped the sender, and onAcked may grow it on what this flight
// earns. Every send path asks here, so no site has to remember to report.
func (c *newReno) canSend(bytes int) bool {
	if c.inFlight+bytes > c.cwnd {
		c.limited = true
		return false
	}
	return true
}

// onSent adds to the flight and, after a round-closing ACK, opens the next
// round on the sender's own evidence: the reset happens here and not when
// the ACK arrived so that the flight it measures is one the sender has
// had the chance to refill — a clump of acknowledgements drained by the
// read loop before the writer takes the lock would otherwise read as an
// application that stopped sending.
func (c *newReno) onSent(now time.Time, bytes int) {
	c.inFlight += bytes
	if c.roundMark.IsZero() {
		c.roundMark = now
		c.limited = false
		c.maxInFlight = 0
	}
	c.maxInFlight = max(c.maxInFlight, c.inFlight)
}

// onLifted releases the bytes of a packet that leaves the flight record
// without an acknowledgement or a loss — a lost DPLPMTUD probe (RFC 9000
// §14.4), a discarded space, a Retry — and the window does not move: none
// of these is a congestion event. Floored as a guard only: a previous path's
// packets are filtered out before they reach here (sentTracker.pathStartPN).
func (c *newReno) onLifted(bytes int) { c.inFlight = max(c.inFlight-bytes, 0) }

// onMarked is a congestion event dated by the latest tracked packet the
// frame acknowledges (RFC 9002 §7.3.2, B.7 ProcessECN): the window halves
// and the recovery period opens, as on a loss, unless one is already
// running. handleAck calls it before the losses are detected and the acked
// packets released, which is A.7's order (ProcessECN, then
// DetectAndRemoveLostPackets, then OnPacketsAcked). The marked packets were
// delivered, so the flight does not move.
func (c *newReno) onMarked(ev markEvent) {
	c.onLost(lossEvent{now: ev.now, latestSent: ev.latestSent})
}

// pacingRate is 5/4 of the window per smoothed round trip — the RFC's
// "slightly higher than necessary" rate (§7.7), so pacing never becomes
// the throughput ceiling — and ssPace windows in slow start, where the
// window itself doubles per round trip and pacing at the current cwnd
// would lag the growth it is spreading (measured: ~3% off a clean 20ms
// path's goodput; §7.7 permits a higher slow-start rate). The round trip
// is floored at the timer's granularity: below it the rate is meaningless
// and the division is unsafe.
//
// ssPace is 2 for NewReno and 2.5 for CUBIC, each the faster of the two on
// the paths that tell them apart. At 2.5, a 50 Mbit/s path with five
// milliseconds of buffer overflows a round early in about half of
// NewReno's transfers: the slow start's one loss event then halves a
// window of ~160 kB instead of ~230 kB, and the transfer takes 1,000 ms
// instead of 840 (BenchmarkTransferBottleneck, 74 of 160 in the slow mode;
// at 2, 80 of 80 within 816-856 ms, and RTT80Shallow 5.4 s → 4.6 s). CUBIC
// at 2 loses 15% on RTT80Shallow (3.8 s → 4.4 s) and gains nothing on
// Bottleneck (docs/benchmarks.md).
//
// Conservative Slow Start is the exception: HyStart++ grows the window a
// quarter per round trip there, and five quarters cover it — pacing at
// twice the window would burst into the buffer it just saw filling.
func (c *newReno) pacingRate(srtt time.Duration) float64 {
	g := 1.25
	if c.cwnd < c.ssthresh && (!c.hs.armed || !c.hs.css) {
		g = c.ssPace
	}
	return g * float64(c.cwnd) / max(srtt, granularity).Seconds()
}

// absorb is the part of an acknowledgement every loss-based controller
// shares, whatever curve it grows its window along: the packet leaves the
// flight, closes its round if it was sent after the round's mark, and the
// result says whether it earns growth at all — not if it predates the
// recovery start (B.5's per-packet test, see onAcked), not if the window
// was not what limited the sender this round (§7.8, see onAcked). CUBIC
// (cubic.go) calls it first and grows its own way on a yes.
func (c *newReno) absorb(ev ackEvent) bool {
	c.inFlight = max(c.inFlight-ev.size, 0)
	useful := c.windowLimited()
	if !c.roundMark.IsZero() && !ev.sentAt.Before(c.roundMark) {
		c.roundMark = time.Time{}
	}
	// RFC 9002 B.5: in recovery iff sent_time <= recovery_start_time, so
	// only a packet sent strictly after the period began earns growth.
	return useful && (c.recoveryStart.IsZero() || ev.sentAt.After(c.recoveryStart))
}

// onAcked grows the window: by the packet's bytes in slow start, or what
// HyStart++ grants while the initial one is armed, by one datagram per
// window's worth in avoidance (§7.3.1, §7.3.3). A packet sent
// before recovery began releases flight but earns nothing (B.5 applies that
// test per packet, which is why this is called per packet: one
// pre-recovery straggler in an ACK must not silence the growth of
// everything sent after the exit).
//
// A window the sender does not fill must not grow either (§7.8): a long
// connection of small exchanges would otherwise inflate it far past the
// path's capacity and burst into loss on its first large transfer. The
// test is Linux's tcp_is_cwnd_limited, over the current round: in
// avoidance the window grows only if a send was refused for lack of it;
// in slow start, also if the flight reached half the window — a paced
// sender doubling its window each round trip rarely hits the window
// itself, but its flight comes within a few datagrams of it, while an
// application-limited one sits far below. A packet sent at or after the
// round's mark closes the round, and the next send opens the next one.
func (c *newReno) onAcked(ev ackEvent) {
	inRound := !c.roundMark.IsZero()
	earns := c.absorb(ev)
	if c.cwnd < c.ssthresh {
		c.slowStart(ev, earns, inRound && c.roundMark.IsZero())
		return
	}
	if !earns {
		return
	}
	c.credit += ev.size
	if c.credit >= c.cwnd {
		c.credit -= c.cwnd
		c.cwnd += c.maxDatagram
	}
}

// slowStart is one acknowledgement in slow start, shared with CUBIC
// (RFC 9438 §4.10 keeps Reno's): the window grows by the packet's bytes,
// or by what HyStart++ grants while the initial slow start is armed — it
// reads every acknowledgement's round trip, earning or not; closed says
// this one ended a round (see absorb). When HyStart++ ends the slow start
// the threshold is the window, and nothing grows on this acknowledgement.
func (c *newReno) slowStart(ev ackEvent, earns, closed bool) {
	gain := ev.size
	if c.hs.armed {
		var exit bool
		if gain, exit = c.hs.grow(ev.size, ev.now.Sub(ev.sentAt), closed); exit {
			c.ssthresh = c.cwnd
			return
		}
	}
	if earns {
		c.cwnd += gain
	}
}

// onLost shrinks the window once per recovery period (§7.3.2): a whole
// window's losses are one congestion event, not one each. latestSent is the
// send time of the newest packet in the batch — B.8's gate: if even the
// newest predates the recovery start, the whole batch belongs to the epoch
// already paid for; if it does not, this is a new epoch, however many
// stragglers ride along.
//
// Nothing is sent from here. B.6's OnCongestionEvent ends with
// MaybeSendOnePacket — "a packet can be sent to speed up loss recovery",
// a may — and this end does not take it: the retransmissions the loss
// queued leave through retransmitLocked as the reduced window admits them,
// which costs at most one round trip of recovery when that window is
// already full, and a packet sent past the window right after a loss adds
// to the very load the loss reported. The PTO covers the case where no
// acknowledgement comes at all. The same holds for cubic and bbr3, whose
// onLost say so by reference.
func (c *newReno) onLost(ev lossEvent) {
	c.inFlight = max(c.inFlight-ev.bytes, 0)
	if !c.recoveryStart.IsZero() && !ev.latestSent.After(c.recoveryStart) {
		return // B.5/B.6: sent at or before the start, inside the period
	}
	c.recoveryStart = ev.now
	c.cwnd = max(c.cwnd/2, 2*c.maxDatagram)
	c.ssthresh = c.cwnd
	c.credit = 0
	c.hs.disarm()
}

// onPersistentCongestion collapses the window to its minimum (§7.6.2, B.8):
// an ACK just proved that everything sent over more than three probe
// intervals was lost — the path is not dropping a packet, it was gone. The
// slow-start threshold is not touched here: the loss event that precedes
// this call in the same batch (onLost, B.8's order) already halved it, and
// the window climbs back to it in slow start the way a TCP sender does
// after an RTO (RFC 5681 §3.1). The recovery period is cleared so that the
// first loss on the revived path is a new event.
func (c *newReno) onPersistentCongestion() {
	c.cwnd = 2 * c.maxDatagram
	c.recoveryStart = time.Time{}
	c.credit = 0
	c.hs.disarm()
}

// pacer spreads sends over time at the rate the congestion controller
// names (RFC 9002 §7.7) instead of letting a window leave as one line-rate
// burst. It is a token bucket: tokens refill continuously at that rate,
// and the bucket holds one initial window, which is the burst §7.7 permits
// a sender without finer timing. The rate is the controller's to choose —
// NewReno prices its window over the round trip, a model-based controller
// prices the path's bandwidth — and the pacer only converts it to a wait.
//
// The naive alternative — a per-ACK burst allowance — collapses the goodput
// of a clean 20ms path fifty-fold (measured, see newReno.canSend); time, not
// the ack clock, has to be what refills the bucket.
//
// Two senders obey the pacer. The application writer's blocking path waits
// on it (sendPacketLocked's waitCwnd loop, woken by the timer loop at the
// pace deadline), going as soon as the bucket is not in deficit and pricing
// the dip for the next sender. The retransmission pass (retransmitLocked)
// does not park — the read and timer loops call it — so it asks whether the
// bucket holds the packet whole (until), stops when it does not, and the
// timer loop runs the next pass at the pace deadline: one pass sends at
// most the bucket, which is the burst §7.7 bounds. A retransmission never
// waits past its probe timeout for all that, which would answer loss with
// more loss: the probe lifts the head of the queue, pacer or not
// (sendProbeLocked). Everything else — probes, acknowledgements, grants —
// spends tokens, because it occupies the wire, but is never delayed by them.
type pacer struct {
	// tokens is how many bytes may leave now. One send may drive it
	// negative; the deficit is what the next sender waits out.
	tokens int64
	// burst is the bucket's capacity, the initial window of the datagram
	// size in use (setMaxDatagram).
	burst int64
	last  time.Time // when tokens last refilled; zero until the first send
}

// setMaxDatagram makes the bucket the initial window of datagrams of this
// size, the burst RFC 9002 §7.7 allows: "If the maximum datagram size
// changes during the connection, the initial congestion window SHOULD be
// recalculated with the new size" (§7.2). It is two datagrams at least, so
// until always has a packet the bucket can hold whole. A larger bucket is
// not credited, only allowed to fill at the pacing rate; a smaller one loses
// what it no longer holds.
func (p *pacer) setMaxDatagram(bytes int) {
	p.burst = int64(initialWindow(bytes))
	p.tokens = min(p.tokens, p.burst)
}

// refill credits the time elapsed since the last call at rate bytes per
// second. Callers hold the connection's lock, like every pacer method.
func (p *pacer) refill(now time.Time, rate float64) {
	if p.last.IsZero() {
		p.tokens = p.burst
		p.last = now
		return
	}
	elapsed := now.Sub(p.last)
	if elapsed <= 0 {
		return
	}
	p.last = now
	// Float, not integer: a benchmark-sized window (2^30) over a
	// millisecond is a rate that, times an elapsed in nanoseconds,
	// overflows int64 long before the arithmetic rounds wrong, and a
	// float64 carries both magnitudes exactly enough for a byte count.
	add := rate * elapsed.Seconds()
	if add >= float64(p.burst-p.tokens) {
		p.tokens = p.burst
	} else {
		p.tokens += int64(add)
	}
}

// spend takes bytes out of the bucket, below zero if they are not there:
// what was sent was sent, and the deficit prices it for whoever sends next.
func (p *pacer) spend(bytes int) { p.tokens -= int64(bytes) }

// delay is how long a paced sender must wait before its next send at rate
// bytes per second, zero when it may go now. Deficits smaller than one
// timer granularity are released immediately rather than armed: the timer
// cannot honour them, and rounding down bounds the overshoot to one
// granularity's worth of line rate — rate-proportional, unlike the
// unbounded burst pacing exists to prevent.
func (p *pacer) delay(rate float64) time.Duration {
	if p.tokens >= 0 || rate <= 0 {
		return 0
	}
	d := time.Duration(float64(-p.tokens) / rate * float64(time.Second))
	if d < granularity {
		return 0
	}
	return d
}

// until is how long until the bucket holds bytes whole at rate bytes per
// second, zero when it does now. No granularity rounding here, unlike
// delay: a retransmission released early would exceed the burst the bucket
// bounds, and the timer loop sleeps any duration. Rounded up to the
// microsecond so that the refill at the deadline, truncated to the byte,
// does not fall one byte short and cost a loop turn.
func (p *pacer) until(bytes int, rate float64) time.Duration {
	short := int64(bytes) - p.tokens
	if short <= 0 || rate <= 0 {
		return 0
	}
	return time.Duration(math.Ceil(float64(short)/rate*1e6)) * time.Microsecond
}
