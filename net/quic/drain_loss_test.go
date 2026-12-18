package quic

import (
	"context"
	"testing"
	"time"
)

// Shutdown waits for the flight to empty. A packet with nothing to resend —
// here a PING sent noRetrans, as a DPLPMTUD probe or a PATH_CHALLENGE is —
// left alone in flight by an ACK of a newer one, and then declared lost by
// the loss timer, empties it without queueing or sending anything: nothing
// woke the wait, and Shutdown stayed parked until its context ended.
func TestShutdownEndsWhenTheLossTimerEmptiesTheFlight(t *testing.T) {
	c, _ := appConn(t)
	ackInFlight(t, c)
	c.mu.Lock()
	// A round trip of 100 ms, so that the loss delay (9/8 of it) is far
	// above a coarse clock's tick: under a near-zero sample it fell to its
	// 1 ms floor, and on Windows the probe was declared lost by the ACK
	// itself, before the timer this test fires was ever armed.
	c.rtt.sampled = true
	c.rtt.latest, c.rtt.min, c.rtt.smoothed = 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	c.rtt.variance = 50 * time.Millisecond
	sp := &c.spaces[spaceApplication]
	if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{noRetrans: true}); err != nil {
		c.mu.Unlock()
		t.Fatal(err)
	}
	newer := sp.nextPN
	if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
		c.mu.Unlock()
		t.Fatal(err)
	}
	c.mu.Unlock()
	ack := appendAckFrame(nil, []pnRange{{lo: newer, hi: newer}}, 0, [3]uint64{})
	if err := c.frames(spaceApplication, ack, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	n, armed := len(sp.sent.packets), !sp.sent.lossTime.IsZero()
	c.mu.Unlock()
	if n != 1 || !armed {
		t.Fatalf("setup: %d in flight, loss timer armed %v; want the probe alone, the timer armed", n, armed)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Shutdown(ctx) }()
	time.Sleep(200 * time.Millisecond) // Shutdown parked on the flight
	c.mu.Lock()
	at := sp.sent.lossTime.Add(time.Millisecond)
	c.mu.Unlock()
	c.actOnDeadlines(at)
	c.mu.Lock()
	empty, queued := c.flightEmptyLocked(), sp.retrans.len()
	c.mu.Unlock()
	if !empty || queued != 0 {
		t.Fatalf("after the loss timer: flight empty %v, %d queued; want empty and nothing to resend", empty, queued)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Shutdown = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the flight is empty after the loss timer, and Shutdown is still parked")
	}
}

// The same wait, when the packet the loss timer takes is the last DPLPMTUD
// probe of a search: a probe lost is reported apart from the other losses
// and nothing follows it, so nothing woke Shutdown either.
func TestShutdownEndsWhenTheLossTimerTakesTheLastPMTUProbe(t *testing.T) {
	c, _ := appConn(t)
	ackInFlight(t, c)
	c.mu.Lock()
	c.rtt.sampled = true
	c.rtt.latest, c.rtt.min, c.rtt.smoothed = 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	c.rtt.variance = 50 * time.Millisecond
	sp := &c.spaces[spaceApplication]
	probePN := sp.nextPN
	size := c.maxDatagram + pmtuPrecision/2
	c.pmtu.inFlight, c.pmtu.probePN, c.pmtu.size, c.pmtu.tries = true, probePN, size, pmtuMaxProbes-1
	probe := sendOpts{noRetrans: true, padTo: size, pmtuProbe: true}
	if err := c.writePacketLocked(sp, spaceApplication, []byte{framePing}, nil, probe, time.Now()); err != nil {
		c.mu.Unlock()
		t.Fatal(err)
	}
	newer := sp.nextPN
	if err := c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}); err != nil {
		c.mu.Unlock()
		t.Fatal(err)
	}
	c.mu.Unlock()
	ack := appendAckFrame(nil, []pnRange{{lo: newer, hi: newer}}, 0, [3]uint64{})
	if err := c.frames(spaceApplication, ack, time.Now()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Shutdown(ctx) }()
	time.Sleep(200 * time.Millisecond) // let Shutdown park on the flight

	c.mu.Lock()
	if sp.sent.lossTime.IsZero() || len(sp.sent.packets) != 1 {
		c.mu.Unlock()
		t.Fatalf("setup: %d packets in flight, loss timer armed %v", len(sp.sent.packets), !sp.sent.lossTime.IsZero())
	}
	at := sp.sent.lossTime.Add(time.Millisecond)
	c.mu.Unlock()
	c.actOnDeadlines(at)
	c.mu.Lock()
	empty := c.flightEmptyLocked()
	c.mu.Unlock()
	if !empty {
		t.Fatal("setup: the flight is not empty after the loss timer")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Shutdown = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the flight is empty after the loss timer took the last PMTU probe, and Shutdown is still parked")
	}
}
