package quic

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mlagarrigue/sluice/internal/dgram"
)

// queueLostPayloads sets a connection up as the tail of a long transfer
// left it: the window grown to a hundred datagrams, the last ACK having
// released the flight and declared thirty payloads lost, each one packet's
// worth. It returns the initial window, the burst RFC 9002 §7.7 bounds a
// retransmission pass to. Callers hold mu.
func queueLostPayloads(t *testing.T, c *Conn) (sp *space, initial int) {
	t.Helper()
	sp = &c.spaces[spaceApplication]
	nr, ok := c.cc.(*newReno)
	if !ok {
		t.Fatalf("default controller is %T", c.cc)
	}
	initial = nr.cwnd
	nr.cwnd = 100 * 1200
	payload := make([]byte, 1100)
	payload[0] = framePing // PING then PADDING: a payload one packet carries
	for range 30 {
		sp.retrans.pushLast(append([]byte(nil), payload...))
	}
	return sp, initial
}

// RFC 9002 §7.7: "Senders MUST either use pacing or limit such bursts", and
// a burst SHOULD be limited to the initial window. One pass of
// retransmitLocked, with the window wide open, sends at most the pacer's
// bucket — one initial window, plus what the pacing rate refilled while the
// pass ran, a packet's worth under the race detector — and leaves the rest
// queued. Before the pass asked the pacer, it sent all thirty.
func TestRetransmitPassIsBoundedByTheInitialWindow(t *testing.T) {
	c, _ := newKeyedConn(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	sp, initial := queueLostPayloads(t, c)
	rate := c.cc.pacingRate(c.rtt.current())
	start := time.Now()
	c.retransmitLocked()
	elapsed := time.Since(start)
	sent, bytes := 0, 0
	for i := range sp.sent.packets {
		sent++
		bytes += sp.sent.packets[i].size
	}
	if left := sp.retrans.len(); sent+left != 30 {
		t.Fatalf("sent %d packets, %d payloads still queued: the harness did not drive the queue as intended", sent, left)
	}
	if allowance := initial + int(rate*elapsed.Seconds()); bytes > allowance {
		t.Fatalf("one pass of retransmitLocked sent %d packets, %d bytes, in %v; §7.7 bounds a burst to the initial window (%d bytes), the bucket to that plus the rate's refill (%d bytes)", sent, bytes, elapsed, initial, allowance)
	}
	if sent == 0 {
		t.Fatal("a pass with a full bucket sent nothing")
	}
}

// The twin: what the pacer held back leaves on its own, pass after pass at
// the pace deadline the timer loop answers, without an ACK to prompt it and
// well before the probe timeout — a retransmission delayed past its PTO
// would answer loss with more loss. Under synctest, over an in-memory pair:
// on a shared macOS runner the real clock let the first pass drain the
// queue (run 43908454823), the bucket refilling while the pass ran.
func TestRetransmitRestLeavesByTheTimerBeforeThePTO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pcA, pcB := dgram.Pair()
		t.Cleanup(func() { _ = pcA.Close(); _ = pcB.Close() })
		go func() { // the peer reads, so that no write waits on a full queue
			buf := make([]byte, 2048)
			for {
				if _, _, err := pcB.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
		c, _ := newKeyedConnOn(t, pcA, pcB)
		c.mu.Lock()
		sp, _ := queueLostPayloads(t, c)
		start := time.Now()
		c.retransmitLocked()
		left := sp.retrans.len()
		pto := c.rtt.pto(c.peerMaxAckDelayLocked())
		c.mu.Unlock()
		if left == 0 {
			t.Fatal("the first pass drained the queue: nothing left for the timer to send")
		}
		for {
			c.mu.Lock()
			left = sp.retrans.len()
			c.mu.Unlock()
			if left == 0 {
				break
			}
			if time.Since(start) > pto {
				t.Fatalf("%d payloads still queued after the probe timeout (%v): the pace deadline did not bring them out", left, pto)
			}
			time.Sleep(time.Millisecond)
		}
	})
}

// A datagram the path has proven it carries leaves at the first
// retransmission pass that finds the bucket full, however large: the bucket
// is the initial window of the datagram size in use (RFC 9002 §7.2). Left
// at the one of 1200 bytes, 12,000, it never held a datagram larger than
// that whole, and a lost one left only with a probe timeout.
func TestALostPayloadOfTheProvenSizeLeavesOnAFullBucket(t *testing.T) {
	for _, size := range []int{1452, 8952, 60000, pmtuMaxSize} {
		c, cc := appConn(t)
		c.mu.Lock()
		c.pmtu.inFlight, c.pmtu.probePN, c.pmtu.size = true, 7, size
		c.pmtuProbeAckedLocked(7)
		cc.cwnd = 1 << 22
		sp := &c.spaces[spaceApplication]
		sp.retrans = payloadQueue{slots: [][]byte{slices.Repeat([]byte{framePing}, 2*size)}}
		c.pacer.tokens, c.pacer.last = c.pacer.burst, time.Now()
		before := sp.nextPN
		c.retransmitLocked()
		if sp.nextPN == before {
			t.Errorf("a lost payload of a path proven at %d bytes stays queued with the bucket full at %d", size, c.pacer.burst)
		}
		c.mu.Unlock()
	}
}

// The bucket's capacity follows the datagram size both ways, and the change
// itself lets nothing more out: a larger one fills at the pacing rate, and
// what a smaller one cannot hold is gone, at a black hole as at a new path.
func TestThePacerBucketFollowsTheDatagramSize(t *testing.T) {
	const jumbo = 60000
	for _, tc := range []struct {
		name   string
		shrink func(*Conn)
	}{
		{"black hole", (*Conn).blackHoleLocked},
		{"new path", (*Conn).resetPathStateLocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := appConn(t)
			c.mu.Lock()
			defer c.mu.Unlock()
			if got, want := c.pacer.burst, int64(initialWindow(1200)); got != want {
				t.Fatalf("bucket of a new connection = %d, want %d", got, want)
			}
			c.pacer.tokens, c.pacer.last = 100, time.Now()
			c.pmtu.inFlight, c.pmtu.probePN, c.pmtu.size = true, 7, jumbo
			c.pmtuProbeAckedLocked(7)
			if got, want := c.pacer.burst, int64(initialWindow(jumbo)); got != want {
				t.Errorf("bucket at %d bytes a datagram = %d, want %d", jumbo, got, want)
			}
			if c.pacer.tokens != 100 {
				t.Errorf("the larger size credited the bucket: %d tokens, want the 100 it held", c.pacer.tokens)
			}
			c.pacer.tokens = c.pacer.burst
			tc.shrink(c)
			if got, want := c.pacer.burst, int64(initialWindow(1200)); got != want || c.pacer.tokens > want {
				t.Errorf("back at 1200 bytes: bucket %d holding %d, want at most %d", got, c.pacer.tokens, want)
			}
		})
	}
}
