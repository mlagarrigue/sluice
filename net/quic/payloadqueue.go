package quic

import "slices"

// lostPN names the packet declared lost that a queued payload waits in the
// name of, as its number plus one: zero, the value of a payload queued for
// another reason (a Retry's restart, a CRYPTO frame the window held back),
// names none. A late acknowledgement of the packet takes off the queue what
// still waits under its number (handleAck).
type lostPN uint64

// lostAs is the name of packet pn, declared lost.
func lostAs(pn uint64) lostPN { return lostPN(pn + 1) }

// queuedPayload is one payload waiting to go again, and the packet declared
// lost it waits in the name of.
type queuedPayload struct {
	payload []byte
	lost    lostPN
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

// setFirst replaces the next payload to leave, of a queue that has one. The
// packet it waits in the name of stays: what replaces it is that payload
// pruned, or the rest of it after a cut.
func (q *payloadQueue) setFirst(p []byte) { q.slots[q.head].payload = p }

// popFirst drops the next payload to leave, of a queue that has one. An
// emptied queue keeps no array.
func (q *payloadQueue) popFirst() {
	q.slots[q.head] = queuedPayload{}
	q.head++
	q.releaseIfEmpty()
}

// pushLast queues payloads behind the others, in the name of lost.
func (q *payloadQueue) pushLast(lost lostPN, payloads ...[]byte) {
	if n := q.len(); len(q.slots)+len(payloads) > cap(q.slots) && q.head > n {
		// More free slots in front than payloads: the queue moves down onto
		// them rather than into a larger array.
		copy(q.slots, q.slots[q.head:])
		clear(q.slots[n:])
		q.slots, q.head = q.slots[:n], 0
	}
	for _, p := range payloads {
		q.slots = append(q.slots, queuedPayload{payload: p, lost: lost})
	}
}

// pushFirst queues payloads, in their order and in the name of lost, ahead
// of the others. Without room in front the queue moves to an array with as
// much as it will then hold.
func (q *payloadQueue) pushFirst(lost lostPN, payloads ...[]byte) {
	if q.head < len(payloads) {
		room := len(payloads) + q.len()
		slots := make([]queuedPayload, room+q.len())
		copy(slots[room:], q.all())
		q.slots, q.head = slots, room
	}
	q.head -= len(payloads)
	for i, p := range payloads {
		q.slots[q.head+i] = queuedPayload{payload: p, lost: lost}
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
