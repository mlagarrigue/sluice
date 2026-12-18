package quic

import "slices"

// payloadQueue is a space's payloads waiting to go again, the next to leave
// first. What was lost joins at the end; what a packet could not take — the
// amplification limit withheld it, the sent record refused it, a cut left
// it — goes back to the front. Both cost amortised constant time, whatever is
// queued: a peer sets the length by what it leaves unacknowledged, and the
// number of returns by what it sends.
type payloadQueue struct {
	slots [][]byte // slots[:head] are free, and nil; the queue is the rest
	head  int
}

// len is how many payloads wait.
func (q *payloadQueue) len() int { return len(q.slots) - q.head }

// all is the queue in order, for reading: it borrows the slots.
func (q *payloadQueue) all() [][]byte { return q.slots[q.head:] }

// first is the next payload to leave, nil on an empty queue.
func (q *payloadQueue) first() []byte {
	if q.len() == 0 {
		return nil
	}
	return q.slots[q.head]
}

// setFirst replaces the next payload to leave, of a queue that has one.
func (q *payloadQueue) setFirst(p []byte) { q.slots[q.head] = p }

// popFirst drops the next payload to leave, of a queue that has one. An
// emptied queue keeps no array.
func (q *payloadQueue) popFirst() {
	q.slots[q.head] = nil
	q.head++
	q.releaseIfEmpty()
}

// pushLast queues payloads behind the others.
func (q *payloadQueue) pushLast(payloads ...[]byte) {
	if n := q.len(); len(q.slots)+len(payloads) > cap(q.slots) && q.head > n {
		// More free slots in front than payloads: the queue moves down onto
		// them rather than into a larger array.
		copy(q.slots, q.slots[q.head:])
		clear(q.slots[n:])
		q.slots, q.head = q.slots[:n], 0
	}
	q.slots = append(q.slots, payloads...)
}

// pushFirst queues payloads, in their order, ahead of the others. Without room
// in front the queue moves to an array with as much as it will then hold.
func (q *payloadQueue) pushFirst(payloads ...[]byte) {
	if q.head < len(payloads) {
		room := len(payloads) + q.len()
		slots := make([][]byte, room+q.len())
		copy(slots[room:], q.all())
		q.slots, q.head = slots, room
	}
	q.head -= len(payloads)
	copy(q.slots[q.head:], payloads)
}

// remove drops the payloads drop reports true for.
func (q *payloadQueue) remove(drop func([]byte) bool) {
	kept := slices.DeleteFunc(q.all(), drop)
	q.slots = q.slots[:q.head+len(kept)]
	q.releaseIfEmpty()
}

func (q *payloadQueue) releaseIfEmpty() {
	if q.len() == 0 {
		*q = payloadQueue{}
	}
}
