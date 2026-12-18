package quic

import (
	"slices"
	"testing"
)

// The queue against a plain slice, over every operation.
func TestPayloadQueueKeepsTheOrder(t *testing.T) {
	var q payloadQueue
	var want []byte
	next := byte(0)
	payload := func() []byte { next++; return []byte{next} }
	for i := range 200 {
		switch i % 7 {
		case 0, 1:
			a, b := payload(), payload()
			q.pushLast(a, b)
			want = append(want, a[0], b[0])
		case 2, 3:
			a, b := payload(), payload()
			q.pushFirst(a, b)
			want = append([]byte{a[0], b[0]}, want...)
		case 4, 5:
			q.popFirst()
			want = want[1:]
		case 6:
			drop := func(b byte) bool { return b%5 == 0 }
			q.remove(func(p []byte) bool { return drop(p[0]) })
			want = slices.DeleteFunc(want, drop)
		}
		got := make([]byte, 0, q.len())
		for _, p := range q.all() {
			got = append(got, p[0])
		}
		if !slices.Equal(got, want) {
			t.Fatalf("after operation %d: %v, want %v", i, got, want)
		}
		if len(want) > 0 && q.first()[0] != want[0] {
			t.Fatalf("after operation %d: first %d, want %d", i, q.first()[0], want[0])
		}
		// A slot outside the queue holds nothing: a payload left there would
		// stay reachable, and unfreed, until the array goes.
		free := slices.Concat(q.slots[:q.head], q.slots[len(q.slots):cap(q.slots)])
		if held := slices.IndexFunc(free, func(p []byte) bool { return p != nil }); held >= 0 {
			t.Fatalf("after operation %d: free slot %d of %d still holds %v", i, held, len(free), free[held])
		}
	}
	for q.len() > 0 {
		q.popFirst()
	}
	if q.slots != nil || q.first() != nil {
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
		sp.retrans.pushLast([]byte{framePing})
	}
	last := func() *[]byte { all := sp.retrans.all(); return &all[len(all)-1] }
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
