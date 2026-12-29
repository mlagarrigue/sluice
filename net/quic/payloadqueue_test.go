package quic

import (
	"slices"
	"testing"
)

// queueOf is a queue holding payloads, in order and in no lineage.
func queueOf(payloads ...[]byte) payloadQueue {
	var q payloadQueue
	q.pushLast(nil, payloads...)
	return q
}

// The queue against a plain slice, over every operation: the payloads keep
// their order, and each the lineage it was queued in.
func TestPayloadQueueKeepsTheOrder(t *testing.T) {
	var q payloadQueue
	var want []queuedPayload
	next := byte(0)
	payload := func() []byte { next++; return []byte{next} }
	for i := range 200 {
		switch i % 7 {
		case 0, 1:
			a, b := payload(), payload()
			l := new(lineage)
			q.pushLast(l, a, b)
			want = append(want, queuedPayload{a, l}, queuedPayload{b, l})
		case 2, 3:
			a, b := payload(), payload()
			q.pushFirst(nil, a, b)
			want = append([]queuedPayload{{a, nil}, {b, nil}}, want...)
		case 4, 5:
			q.popFirst()
			want = want[1:]
		case 6:
			drop := func(p queuedPayload) bool { return p.payload[0]%5 == 0 }
			q.remove(drop)
			want = slices.DeleteFunc(want, drop)
		}
		same := func(a, b queuedPayload) bool { return a.payload[0] == b.payload[0] && a.lineage == b.lineage }
		if !slices.EqualFunc(q.all(), want, same) {
			t.Fatalf("after operation %d: %v, want %v", i, q.all(), want)
		}
		if len(want) > 0 && !same(q.first(), want[0]) {
			t.Fatalf("after operation %d: first %v, want %v", i, q.first(), want[0])
		}
		// A slot outside the queue holds nothing: a payload left there would
		// stay reachable, and unfreed, until the array goes.
		free := slices.Concat(q.slots[:q.head], q.slots[len(q.slots):cap(q.slots)])
		if held := slices.IndexFunc(free, func(p queuedPayload) bool { return p.payload != nil || p.lineage != nil }); held >= 0 {
			t.Fatalf("after operation %d: free slot %d of %d still holds %v", i, held, len(free), free[held])
		}
	}
	for q.len() > 0 {
		q.popFirst()
	}
	if q.slots != nil || q.first().payload != nil {
		t.Errorf("an emptied queue keeps an array of %d, first %v", cap(q.slots), q.first())
	}
}

// What a packet could not take goes back to the front without moving what is
// queued behind it: a peer sets the length of the queue, and sends what makes a
// payload come back.
func TestPuttingAPayloadBackDoesNotMoveTheQueue(t *testing.T) {
	const queued = 20_000
	sp := &space{}
	for range queued {
		sp.retrans.pushLast(nil, []byte{framePing})
	}
	last := func() *queuedPayload { all := sp.retrans.all(); return &all[len(all)-1] }
	moves := 0
	for range queued {
		before := last()
		withholdLocked(sp, []byte{framePing}, sendOpts{own: true})
		if last() != before {
			moves++
		}
	}
	if moves > 2 {
		t.Errorf("%d returns moved the %d payloads queued %d times, want twice at most", queued, queued, moves)
	}
}

// A grant leaves its queue only for a packet the sent record has room for:
// refused after, it would be lost, and the peer would wait for credit this end
// believes given.
func TestAGrantTheSentRecordRefusesStaysQueued(t *testing.T) {
	for _, full := range []bool{false, true} {
		c, _ := appConn(t)
		c.mu.Lock()
		sp := &c.spaces[spaceApplication]
		for pn := range uint64(2) {
			sp.sent.record(sentPacket{pn: pn, ackEliciting: true, payload: []byte{framePing}})
		}
		sp.nextPN = 2
		if full {
			sp.sent.limit = 2
		}
		c.grants = appendFrame(c.grants, frameMaxData, 1<<20)
		c.flushControlLocked()
		if c.recordFull != full || (sp.nextPN == 2) != full {
			t.Errorf("setup: record full %v, next packet %d; want full %v", c.recordFull, sp.nextPN, full)
		}
		if kept := len(c.grants) > 0; kept != full {
			t.Errorf("record full %v: the grant is still queued %v", full, kept)
		}
		c.mu.Unlock()
	}
}

// payloadsOf is what queued holds, without the lineages: for a message.
func payloadsOf(queued []queuedPayload) [][]byte {
	out := make([][]byte, len(queued))
	for i, q := range queued {
		out[i] = q.payload
	}
	return out
}
