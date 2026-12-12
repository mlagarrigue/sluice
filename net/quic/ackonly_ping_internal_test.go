package quic

import (
	"testing"
	"testing/synctest"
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
// number is written in to decode. §13.2.4 has such a receiver "send a PING or
// other small ack-eliciting frame occasionally" to get an acknowledgement;
// the tests drive the two sites that send an ACK alone, flushAcksLocked and
// the delayed-ACK timer.
//
// Each case runs under synctest: newConn starts the connection's timer
// goroutine, and on the real clock a case lasting past the probe timeout of
// the recorded PING (about a second, under load) let it send a probe of its
// own, an extra ack-eliciting packet that broke the counts below.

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
func ackOnlyRounds(t *testing.T, c *Conn, upTo uint64, next *uint64, send func(*Conn, time.Time)) {
	t.Helper()
	now := time.Now()
	// Every answer takes a number, so the rounds cannot outnumber the
	// numbers to go: a send that stopped taking them fails here rather than
	// loops.
	for rounds := max(upTo, nextNumber(c)) - nextNumber(c) + 16; ; rounds-- {
		if rounds == 0 {
			t.Fatalf("no packet number reached %d: the sends stopped taking numbers at %d", upTo, nextNumber(c))
		}
		if nextNumber(c) >= upTo {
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
			synctest.Test(t, func(t *testing.T) {
				c := unackedResetServer(t)
				var next uint64
				ackOnlyRounds(t, c, 3*slice+100, &next, path.send)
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
		})
	}
}

func TestOrdinaryAckOnlyPacketsStayUnsolicited(t *testing.T) {
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := unackedResetServer(t)
				var next uint64
				ackOnlyRounds(t, c, 1000, &next, path.send)
				if pns := recordedNumbers(c); len(pns) != 0 {
					t.Fatalf("%d of 1000 ACK-only packets asked for an acknowledgement; RFC 9000 §13.2.1: \"an endpoint MUST NOT send an ack-eliciting frame in all packets that would otherwise be non-ack-eliciting\"", len(pns))
				}
			})
		})
	}
}

func TestAnAnsweredPingRestartsTheCount(t *testing.T) {
	const slice = 1 << 15
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := unackedResetServer(t)
				var next uint64
				ackOnlyRounds(t, c, slice+16, &next, path.send)
				if n := len(recordedNumbers(c)); n != 1 {
					t.Fatalf("%d packets asked for an acknowledgement after one slice; want 1", n)
				}
				ackInFlight(t, c)
				if n := len(recordedNumbers(c)); n != 0 {
					t.Fatalf("%d packets still recorded after the peer answered", n)
				}
				answered := nextNumber(c)
				ackOnlyRounds(t, c, answered+slice-200, &next, path.send)
				if n := len(recordedNumbers(c)); n != 0 {
					t.Fatalf("%d packets asked for an acknowledgement less than a slice after the last answer", n)
				}
				ackOnlyRounds(t, c, answered+slice+200, &next, path.send)
				if n := len(recordedNumbers(c)); n != 1 {
					t.Fatalf("%d packets asked for an acknowledgement a slice after the last answer; want 1", n)
				}
			})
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
			synctest.Test(t, func(t *testing.T) {
				c := unackedResetServer(t)
				c.mu.Lock()
				c.spaces[spaceApplication].sent.limit = limit
				c.mu.Unlock()
				var next uint64
				ackOnlyRounds(t, c, (limit+2)*slice, &next, path.send)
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
		})
	}
}

// The packet that joins a PING to an ACK still pays the ACK's debt: held back
// by the amplification limit it owes the ACK again and takes no number, and
// sent it completes the answer to a key update (RFC 9001 §6.2) and enters
// the record.
func TestThePingJoinedToAnAckPaysTheAcksDebt(t *testing.T) {
	const slice = 1 << 15
	for _, path := range ackOnlyPaths {
		t.Run(path.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := unackedResetServer(t)
				now := time.Now()
				c.mu.Lock()
				sp := &c.spaces[spaceApplication]
				sp.nextPN = slice
				sp.largest = 10
				c.ku.responseDue, c.ku.responsePN = true, 5
				c.amplActive, c.amplRecv, c.amplSent = true, 0, 0
				for pn := range uint64(2) {
					sp.ack.record(pn, now)
					sp.ack.onAckEliciting(spaceApplication, now, false)
				}
				c.mu.Unlock()

				path.send(c, now)
				c.mu.Lock()
				owes, taken, due := sp.ack.owes(now), sp.nextPN, c.ku.responseDue
				c.mu.Unlock()
				if !owes || taken != slice || !due || len(recordedNumbers(c)) != 0 {
					t.Fatalf("withheld by the amplification limit: ACK owed %v, next number %d (want %d), key update answer still due %v, %d recorded; want owed, none taken, due, none recorded",
						owes, taken, slice, due, len(recordedNumbers(c)))
				}

				c.mu.Lock()
				c.amplActive = false
				c.mu.Unlock()
				path.send(c, now)
				c.mu.Lock()
				due = c.ku.responseDue
				c.mu.Unlock()
				if due || len(recordedNumbers(c)) != 1 {
					t.Fatalf("sent: key update answer still due %v, %d recorded; want it complete and one packet recorded", due, len(recordedNumbers(c)))
				}
			})
		})
	}
}
