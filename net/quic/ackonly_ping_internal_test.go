package quic

import (
	"testing"
	"time"
)

func nextNumber(c *Conn) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.spaces[spaceApplication].nextPN
}

// A peer that asks for acknowledgements and never gives one leaves this end
// sending ACK-only packets, which take a packet number and enter no record:
// nothing bounds how far the number runs ahead of the largest acknowledged
// one, and RFC 9000 §17.1 needs that gap under 2^31 for the four bytes the
// number is written in to decode. §13.2.4 has the sender "send a PING
// frame ... occasionally" to get an acknowledgement; the tests drive the
// two sites that send an ACK alone, flushAcksLocked and the delayed-ACK
// timer.

// ackOnlyPaths are the two places an ACK leaves alone.
var ackOnlyPaths = []struct {
	name string
	send func(c *Conn, now time.Time)
}{
	{"flush", func(c *Conn, now time.Time) {
		c.mu.Lock()
		c.flushAcksLocked(now)
		c.mu.Unlock()
	}},
	{"timer", func(c *Conn, now time.Time) { c.actOnDeadlines(now) }},
}

// ackOnlyRounds has the peer send pairs of ack-eliciting packets, each pair
// making an ACK due at once, and lets the connection answer through send
// after every pair, until this end's next packet number reaches upTo. Numbers
// are the count, not the rounds: the sender leaves one unused now and then
// (RFC 9000 §21.4). next is the peer's next packet number.
func ackOnlyRounds(c *Conn, upTo uint64, next *uint64, send func(*Conn, time.Time)) {
	now := time.Now()
	for {
		c.mu.Lock()
		done := c.spaces[spaceApplication].nextPN >= upTo
		c.mu.Unlock()
		if done {
			return
		}
		c.mu.Lock()
		sp := &c.spaces[spaceApplication]
		for range 2 {
			sp.ack.record(*next, now)
			sp.ack.onAckEliciting(spaceApplication, now, false)
			*next++
		}
		c.mu.Unlock()
		send(c, now)
	}
}

// recordedNumbers is the packet numbers the application space's sent record
// holds: only packets that ask for an acknowledgement.
func recordedNumbers(c *Conn) []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var pns []uint64
	for _, p := range c.spaces[spaceApplication].sent.packets {
		pns = append(pns, p.pn)
	}
	return pns
}

func TestAckOnlyPacketsCarryAPingOncePerSlice(t *testing.T) {
	const slice = 1 << 15
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			c := unackedResetServer(t)
			var next uint64
			ackOnlyRounds(c, 3*slice+100, &next, path.send)
			pns := recordedNumbers(c)
			if len(pns) < 3 {
				t.Fatalf("%d packets asked for an acknowledgement after %d packet numbers of ACK-only packets to a peer that never answers; want at least 3 (one per %d)", len(pns), 3*slice+100, slice)
			}
			prev := uint64(0)
			for _, pn := range pns {
				if gap := pn - prev; gap < slice || gap > slice+16 {
					t.Errorf("packet %d follows %d: a gap of %d numbers, want %d (a few more where a number was skipped)", pn, prev, gap, slice)
				}
				prev = pn
			}
		})
	}
}

func TestOrdinaryAckOnlyPacketsStayUnsolicited(t *testing.T) {
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			c := unackedResetServer(t)
			var next uint64
			ackOnlyRounds(c, 1000, &next, path.send)
			if pns := recordedNumbers(c); len(pns) != 0 {
				t.Fatalf("%d of 1000 ACK-only packets asked for an acknowledgement; RFC 9000 §13.2.1 forbids answering an ACK with one", len(pns))
			}
		})
	}
}

func TestAnAnsweredPingRestartsTheCount(t *testing.T) {
	const slice = 1 << 15
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			c := unackedResetServer(t)
			var next uint64
			ackOnlyRounds(c, slice+16, &next, path.send)
			if n := len(recordedNumbers(c)); n != 1 {
				t.Fatalf("%d packets asked for an acknowledgement after one slice; want 1", n)
			}
			ackInFlight(t, c)
			if n := len(recordedNumbers(c)); n != 0 {
				t.Fatalf("%d packets still recorded after the peer answered", n)
			}
			answered := nextNumber(c)
			ackOnlyRounds(c, answered+slice-200, &next, path.send)
			if n := len(recordedNumbers(c)); n != 0 {
				t.Fatalf("%d packets asked for an acknowledgement less than a slice after the last answer", n)
			}
			ackOnlyRounds(c, answered+slice+200, &next, path.send)
			if n := len(recordedNumbers(c)); n != 1 {
				t.Fatalf("%d packets asked for an acknowledgement a slice after the last answer; want 1", n)
			}
		})
	}
}

// With the record lowered, a peer that never answers fills it with the
// pings and is closed at its next packet: the record's bound, not the
// number space, ends the connection, with the number still far under 2^31.
func TestAPeerThatNeverAnswersFillsTheRecordAndIsClosed(t *testing.T) {
	const slice, limit = 1 << 15, 3
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			c := unackedResetServer(t)
			c.mu.Lock()
			c.spaces[spaceApplication].sent.limit = limit
			c.mu.Unlock()
			var next uint64
			ackOnlyRounds(c, (limit+2)*slice, &next, path.send)
			if n := len(recordedNumbers(c)); n != limit {
				t.Fatalf("%d packets recorded, want the record's bound %d", n, limit)
			}
			c.mu.Lock()
			gap := c.spaces[spaceApplication].nextPN
			c.mu.Unlock()
			if gap > (limit+2)*slice+64 {
				t.Errorf("the number ran %d ahead of anything acknowledged, past what %d records of one slice allow", gap, limit)
			}
			if err := c.frames(spaceApplication, []byte{framePing}, time.Now()); err == nil {
				t.Fatal("the peer's next packet did not close the connection although it answered none of the pings")
			}
		})
	}
}
