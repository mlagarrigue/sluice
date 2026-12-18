package quic

import (
	"testing"
	"time"
)

// reachablePayloads counts the payloads the record's array still holds, in
// the slots before and behind the record as well as in it.
func reachablePayloads(s *sentTracker) int {
	n := 0
	for i := range s.store {
		if s.store[i].payload != nil {
			n++
		}
	}
	return n
}

// An ACK that frees a whole flight — a connection about to go quiet —
// leaves no payload reachable behind the record's length. Compacting by
// moving the tail down left the freed records in the slots past the new
// length, payloads included, until new sends overwrote them.
func TestAFullyAcknowledgedFlightLeavesNoPayloadReachable(t *testing.T) {
	var s sentTracker
	var rtt rttEstimator
	now := time.Now()
	for i := range 8 {
		s.record(sentPacket{pn: uint64(i), sentAt: now, size: 100, ackEliciting: true, payload: []byte{byte(i), 1, 2, 3}})
		s.packets[i].fate = fateAcked
	}
	if n := reachablePayloads(&s); n != 8 {
		t.Fatalf("the flight holds %d payloads before the ACK, want 8", n)
	}
	out := ackOutcome{newlyAckedCount: 8}
	s.release(now, &rtt, nil, nil, &out)
	if n := reachablePayloads(&s); n > 0 {
		t.Errorf("a fully acknowledged flight leaves %d payloads reachable", n)
	}
}

// The loss timer frees the record's head through the same compaction: once
// the last packets in flight are declared lost, the retransmission queue
// holds their payloads and the record none.
func TestAFlightLostByTimeLeavesNoPayloadReachable(t *testing.T) {
	var s sentTracker
	var rtt rttEstimator
	rtt.sample(10*time.Millisecond, 0)
	now := time.Now()
	for i := range 3 {
		s.record(sentPacket{pn: uint64(i), sentAt: now, size: 100, ackEliciting: true, payload: []byte{byte(i), 1, 2, 3}})
	}
	var peer ackTracker
	peer.record(2, now)
	f := ackFrameFor(t, &peer)
	if _, err := s.processAck(now, f.largest, f.Data, &rtt, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := reachablePayloads(&s); n != 2 {
		t.Errorf("with packet 2 acknowledged the record reaches %d payloads, want the 2 in flight", n)
	}
	out := s.collectTimeLosses(s.lossTime, &rtt, nil)
	if len(out.lost) != 2 {
		t.Fatalf("the loss timer declared %d packets lost, want 2", len(out.lost))
	}
	if n := reachablePayloads(&s); n > 0 {
		t.Errorf("a flight lost by time leaves %d payloads reachable", n)
	}
}
