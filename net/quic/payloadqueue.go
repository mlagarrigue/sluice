package quic

import "slices"

// lineage is what a payload declared lost, or lifted by a probe, shares with
// every form it takes until it is delivered: the copy queued again, that copy
// pruned of stale frames, sent again, twice by a probe, and lost again. Every
// packet that carried one of these forms carried the same information, so the
// acknowledgement of any of them, in time or late (RFC 9000 §13.3), marks the
// lineage acked, and what still waits in it leaves the queue (handleAck) or no
// longer enters it (queueLost).
//
// A cut gives each part its own lineage, whose parent is the whole's
// (cut): a packet that carried one part only marks that part, and a packet
// that carried the whole marks the parent, which covers both. Nil is no
// lineage: a payload queued for another reason than a loss — a Retry's
// restart, a CRYPTO frame the window held back. A packet has one lineage at
// most: control frames do not ride a payload that has one (sendPacketLocked).
type lineage struct {
	parent *lineage
	acked  bool
	// carriers counts the packets the payload was given to, whole or in
	// parts (sentTracker.recordResend, liftOldestResendable). With one, its
	// acknowledgement in time leaves nothing of the payload elsewhere; with
	// more, the queue may hold what another one lost (ackResends).
	carriers int32
}

// delivered reports whether l, or a whole it was cut from, was marked acked.
// The walk is as long as the chain of cuts: each cut leaves parts shorter
// than the whole, so a chain never holds more links than its first payload
// held bytes.
func (l *lineage) delivered() bool {
	for ; l != nil; l = l.parent {
		if l.acked {
			return true
		}
	}
	return false
}

// cut returns the lineages of the two parts a cut makes of a payload of
// lineage l, in one allocation; none for a payload of none.
func (l *lineage) cut() (first, rest *lineage) {
	if l == nil {
		return nil, nil
	}
	parts := &[2]lineage{{parent: l}, {parent: l}}
	return &parts[0], &parts[1]
}

// queuedPayload is one payload waiting to go again, and its lineage.
type queuedPayload struct {
	payload []byte
	lineage *lineage
}

// payloadQueue is a space's payloads waiting to go again, the next to leave
// first. What was lost joins at the end; what a packet could not take — the
// amplification limit withheld it, the sent record refused it, a cut left
// it — goes back to the front. Both cost amortised constant time, whatever is
// queued: a peer sets the length by what it leaves unacknowledged, and the
// number of returns by what it sends.
type payloadQueue struct {
	slots []queuedPayload // slots[:head] are free, and zero; the queue is the rest
	head  int
}

// len is how many payloads wait.
func (q *payloadQueue) len() int { return len(q.slots) - q.head }

// all is the queue in order, for reading: it borrows the slots.
func (q *payloadQueue) all() []queuedPayload { return q.slots[q.head:] }

// first is the next payload to leave, the zero value on an empty queue.
func (q *payloadQueue) first() queuedPayload {
	if q.len() == 0 {
		return queuedPayload{}
	}
	return q.slots[q.head]
}

// setFirst replaces the next payload to leave, of a queue that has one, by
// that payload pruned: its lineage stays, the information is the same.
func (q *payloadQueue) setFirst(p []byte) { q.slots[q.head].payload = p }

// cutFirst replaces the next payload to leave, of a queue that has one, by
// rest, what is left of it once the first part is cut off to be sent, and
// returns the lineage that part leaves in. Each part has its own, daughter
// of the whole's (lineage.cut).
func (q *payloadQueue) cutFirst(rest []byte) *lineage {
	s := &q.slots[q.head]
	first, kept := s.lineage.cut()
	s.payload, s.lineage = rest, kept
	return first
}

// popFirst drops the next payload to leave, of a queue that has one. An
// emptied queue keeps no array.
func (q *payloadQueue) popFirst() {
	q.slots[q.head] = queuedPayload{}
	q.head++
	q.releaseIfEmpty()
}

// pushLast queues payloads behind the others, in lineage l.
func (q *payloadQueue) pushLast(l *lineage, payloads ...[]byte) {
	if n := q.len(); len(q.slots)+len(payloads) > cap(q.slots) && q.head > n {
		// More free slots in front than payloads: the queue moves down onto
		// them rather than into a larger array.
		copy(q.slots, q.slots[q.head:])
		clear(q.slots[n:])
		q.slots, q.head = q.slots[:n], 0
	}
	for _, p := range payloads {
		q.slots = append(q.slots, queuedPayload{payload: p, lineage: l})
	}
}

// pushFirst queues payloads, in their order and in lineage l, ahead of the
// others. Without room in front the queue moves to an array with as much
// as it will then hold.
func (q *payloadQueue) pushFirst(l *lineage, payloads ...[]byte) {
	if q.head < len(payloads) {
		room := len(payloads) + q.len()
		slots := make([]queuedPayload, room+q.len())
		copy(slots[room:], q.all())
		q.slots, q.head = slots, room
	}
	q.head -= len(payloads)
	for i, p := range payloads {
		q.slots[q.head+i] = queuedPayload{payload: p, lineage: l}
	}
}

// remove drops the payloads drop reports true for.
func (q *payloadQueue) remove(drop func(queuedPayload) bool) {
	kept := slices.DeleteFunc(q.all(), drop)
	q.slots = q.slots[:q.head+len(kept)]
	q.releaseIfEmpty()
}

func (q *payloadQueue) releaseIfEmpty() {
	if q.len() == 0 {
		*q = payloadQueue{}
	}
}
