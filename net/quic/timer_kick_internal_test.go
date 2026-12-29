package quic

import (
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// newTimerConn is a connection past its handshake whose timer loop the test
// plays itself: what wakes the loop is read off timerKick (woken).
func newTimerConn(t *testing.T) *Conn {
	t.Helper()
	c := assembleConn(&fuzzSink{addr: "timer:self"}, fakeFuzzAddr("timer:peer"),
		[]byte("dcid0000"), []byte("scid0000"), false, DefaultConfig())
	t.Cleanup(func() { _ = c.Close() })
	installAppSealer(t, c)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handshakeConfirmed = true
	return c
}

// woken takes the wake-up waiting for the timer loop, if there is one.
func woken(c *Conn) bool {
	select {
	case <-c.timerKick:
		return true
	default:
		return false
	}
}

func sendPing(t *testing.T, c *Conn) {
	t.Helper()
	sendPingIn(t, c, spaceApplication)
}

func sendPingIn(t *testing.T, c *Conn, space int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.sendPacketLocked(space, []byte{framePing}, sendOpts{}); err != nil {
		t.Fatal(err)
	}
}

// The first packet that asks for an acknowledgement arms a probe timeout
// ahead of the idle timeout the timer loop sleeps until, and wakes it. The
// next ones only push that timeout back, and wake no one: the loop was
// woken for every packet sent, to find nothing due.
func TestASendWakesTheTimerLoopOnlyForAnEarlierDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTimerConn(t)
		idle := c.actOnDeadlines(time.Now())
		if idle.IsZero() {
			t.Fatal("setup: no idle timeout armed")
		}
		sendPing(t, c)
		if !woken(c) {
			t.Fatal("the first packet in flight left the timer loop asleep until the idle timeout")
		}
		probe := c.actOnDeadlines(time.Now())
		if !probe.Before(idle) {
			t.Fatalf("the loop sleeps %v, want less than the idle timeout", time.Until(probe))
		}
		woken(c)
		for i := range 3 {
			time.Sleep(time.Millisecond)
			sendPing(t, c)
			if woken(c) {
				t.Fatalf("packet %d only moved the probe timeout later, and woke the timer loop", i+2)
			}
		}
		// Woken at the old instant, the loop finds the probe not due yet and
		// goes back to sleep until it is.
		time.Sleep(time.Until(probe))
		if next := c.actOnDeadlines(time.Now()); c.ptoFired != 0 || !next.Equal(probe.Add(3*time.Millisecond)) {
			t.Errorf("%d probe timeouts fired and the next deadline is %v after the old one, want none and 3ms", c.ptoFired, next.Sub(probe))
		}
	})
}

// The connection's own timer loop, asleep until the idle timeout, sends the
// probe of a packet nobody acknowledges when it is due: counted from the
// last packet sent, not from the first, which is the one that woke it.
func TestTheTimerLoopProbesOnTimeForPacketsSentWhileItSleeps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTimerConn(t)
		go c.timerLoop()
		synctest.Wait() // asleep until the idle timeout
		fired := func() uint64 {
			synctest.Wait()
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.ptoFired
		}
		sendPing(t, c)
		synctest.Wait()
		time.Sleep(10 * time.Millisecond)
		sendPing(t, c)
		c.mu.Lock()
		due := c.ptoDeadlineLocked(&c.spaces[spaceApplication], spaceApplication)
		c.mu.Unlock()
		time.Sleep(time.Until(due) - time.Nanosecond)
		if n := fired(); n != 0 {
			t.Fatalf("%d probe timeouts before the last packet's was due", n)
		}
		time.Sleep(time.Nanosecond)
		if n := fired(); n != 1 {
			t.Fatalf("%d probe timeouts once due, want 1", n)
		}
	})
}

// A deadline that comes forward after the loop computed how long to sleep,
// and before it sleeps, is found by the sleep. One that comes forward again
// before the loop runs is served by the same wake-up.
func TestADeadlineMovedForwardAsTheTimerLoopGoesToSleepIsServed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTimerConn(t)
		s := newStream(c, 1)
		c.mu.Lock()
		c.streams[1] = s
		c.mu.Unlock()
		now := time.Now()
		arm := func(d time.Duration) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.setStreamDeadlineLocked(s, false, now.Add(d))
		}
		sleep := c.actOnDeadlines(now) // the loop's pass; it does not sleep yet
		arm(2 * time.Second)
		arm(time.Second)
		if !woken(c) {
			t.Fatalf("a deadline 1s away left the loop to sleep %v", sleep.Sub(now))
		}
		if next := c.actOnDeadlines(now); !next.Equal(now.Add(time.Second)) {
			t.Fatalf("the loop sleeps %v, want 1s", next.Sub(now))
		}
		arm(3 * time.Second)
		if woken(c) {
			t.Error("a deadline moved later woke the timer loop")
		}
		arm(500 * time.Millisecond)
		if !woken(c) {
			t.Error("a deadline moved before the one the loop sleeps until did not wake it")
		}
		// Once that one has matured, the loop sleeps until the idle timeout
		// again, and what comes before it counts anew.
		time.Sleep(500 * time.Millisecond)
		if next := c.actOnDeadlines(time.Now()); !next.Equal(sleep) {
			t.Fatalf("the loop sleeps %v, want the idle timeout", time.Until(next))
		}
		arm(2 * time.Second)
		if !woken(c) {
			t.Error("a deadline armed after another matured left the loop asleep until the idle timeout")
		}
	})
}

// An acknowledgement the amplification budget withheld has no deadline of
// its own. A datagram from the client that raises the budget releases it,
// even one that cannot be read: the timer loop makes a pass for it.
func TestAnUnreadableDatagramReleasesTheWithheldAck(t *testing.T) {
	b := newProbeBudget(t, 0, nil, nil, true)
	c := b.c
	c.mu.Lock()
	c.spaces[spaceInitial].ack.rearm()
	c.mu.Unlock()
	c.actOnDeadlines(b.now)
	woken(c)
	if writes, _ := b.written(); len(writes) != 0 {
		t.Fatalf("setup: %d datagrams left past the budget", len(writes))
	}
	garbage := make([]byte, 1200)
	for i := range garbage {
		garbage[i] = byte(i*7) | 0x80
	}
	if err := c.receiveGathered(rawDatagram{data: garbage, from: c.peer}); err != nil {
		t.Fatal(err)
	}
	if !woken(c) {
		t.Fatal("the datagram reopened the budget and left the timer loop asleep")
	}
	c.actOnDeadlines(b.now)
	c.mu.Lock()
	c.gatherLocked(false)
	c.mu.Unlock()
	if writes, _ := b.written(); len(writes) == 0 {
		t.Error("the withheld acknowledgement did not leave")
	}
}

// timerStream is a stream of c with credit to write, in its table.
func timerStream(c *Conn) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := newStream(c, 1)
	s.sendQ.max, c.connSend.max = 1<<20, 1<<20
	c.streams[1] = s
	return s
}

// settle has the timer loop make a pass, and returns when it sleeps until.
func settle(c *Conn) time.Time {
	at := c.actOnDeadlines(time.Now())
	woken(c)
	return at
}

// disown drops the acknowledgements c owes: frames handed to it without
// their packets ask for one, of no packet, that never leaves.
func disown(c *Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.spaces[spaceApplication].ack = ackTracker{}
}

// timerPeer gives c the keys to read what its peer sends in space, the
// application's or the Handshake one, and returns the function that has the
// peer send one packet there.
func timerPeer(t *testing.T, c *Conn, space int) func(payload []byte) {
	t.Helper()
	secrets, err := initialSecrets([]byte("app keys")) // appOpener's
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(secrets.Client)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.spaces[space].opener = appOpener(t)
	c.mu.Unlock()
	pn := uint64(0)
	return func(payload []byte) {
		t.Helper()
		var packet []byte
		if space == spaceHandshake {
			packet = handshakePacket(t, sealer, c.scid, c.dcid, pn, payload)
		} else {
			packet = shortPacket(t, sealer, 0, c.scid, pn, payload)
		}
		pn++
		if err := c.receiveGathered(rawDatagram{data: packet, from: c.peer}); err != nil {
			t.Fatal(err)
		}
	}
}

// armLoss has c send two packets in space and its peer acknowledge the
// second alone, a round trip of 8 ms later: the first is lost 9/8 of that
// after it left, the instant returned.
func armLoss(t *testing.T, c *Conn, space int) time.Time {
	t.Helper()
	send := timerPeer(t, c, space)
	sent := time.Now()
	sendPingIn(t, c, space)
	sendPingIn(t, c, space)
	time.Sleep(8 * time.Millisecond)
	settle(c)
	send(appendAckFrame(nil, []pnRange{{lo: 1, hi: 1}}, 0, [3]uint64{}))
	return sent.Add(9 * time.Millisecond)
}

// Each deadline the timer loop serves, armed the way the connection arms it
// and due before the one the loop sleeps until, wakes the loop, which then
// sleeps until that very instant.
func TestEveryDeadlineArmedEarlierWakesTheTimerLoop(t *testing.T) {
	for _, tc := range []struct {
		name string
		// arm brings the deadline about and returns the instant it is due.
		arm func(t *testing.T, c *Conn) time.Time
	}{
		{"keepalive", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			if err := c.SetKeepAlive(5 * time.Second); err != nil {
				t.Fatal(err)
			}
			return time.Now().Add(5 * time.Second)
		}},
		{"challenge of the path in use", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			now := time.Now()
			issueCIDs(t, c, 0, now, 1, 2, 3)
			disown(c)
			settle(c)
			moveTo(t, c, fakeFuzzAddr("timer:peerB"), 1200, now)
			c.mu.Lock()
			old := c.pathProbe.oldData
			c.mu.Unlock()
			// The challenge of the path left, due at the same instant, is
			// answered.
			if err := c.frames(spaceApplication, pathResponse(old), now); err != nil {
				t.Fatal(err)
			}
			disown(c)
			due := now.Add(probeTimeout(c))
			// The probe timeout is due then too, until a later packet moves it.
			time.Sleep(time.Millisecond)
			sendPing(t, c)
			return due
		}},
		{"challenge of the path left", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			now := time.Now()
			to := fakeFuzzAddr("timer:peerC")
			issueCIDs(t, c, 0, now, 1, 2, 3)
			validateBeforeMove(t, c, to, now)
			rxFromNewAddress(c, c.peer, 1200, true) // the client has not moved yet
			ackInFlight(t, c)
			disown(c)
			settle(c)
			moveTo(t, c, to, 1200, now) // validated: no challenge there
			due := now.Add(probeTimeout(c))
			time.Sleep(time.Millisecond) // as above
			sendPing(t, c)
			return due
		}},
		{"pacer", func(_ *testing.T, c *Conn) time.Time {
			s := timerStream(c)
			c.mu.Lock()
			rate := c.cc.pacingRate(c.rtt.current())
			c.pacer.refill(time.Now(), rate)
			c.pacer.spend(int(2 * c.pacer.burst))
			due := time.Now().Add(c.pacer.delay(rate))
			c.mu.Unlock()
			go func() { _, _ = s.Write([]byte("paced")) }()
			synctest.Wait()
			return due
		}},
		{"stream read", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			due := time.Now().Add(2 * time.Second)
			if err := timerStream(c).SetReadDeadline(due); err != nil {
				t.Fatal(err)
			}
			return due
		}},
		{"stream write", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			due := time.Now().Add(2 * time.Second)
			if err := timerStream(c).SetWriteDeadline(due); err != nil {
				t.Fatal(err)
			}
			return due
		}},
		{"blocked frames", func(_ *testing.T, c *Conn) time.Time {
			s := timerStream(c)
			c.mu.Lock()
			// The limit was announced for a writer that still waits at it: no
			// frame leaves now, whose own deadlines would wake the loop, and the
			// tick is not due at once, as it is for the first writer to park.
			s.sendQ.max, s.sendQ.blockedSent, s.sendParked = 0, true, 1
			due := time.Now().Add(c.idleTimeout / 3)
			c.mu.Unlock()
			go func() { _, _ = s.Write([]byte("blocked")) }()
			synctest.Wait()
			return due
		}},
		{"acknowledgement", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			timerPeer(t, c, spaceApplication)([]byte{framePing})
			return time.Now().Add(ackTimerDelay)
		}},
		{"loss", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			return armLoss(t, c, spaceApplication)
		}},
		{"loss in the Handshake space", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			c.mu.Lock()
			c.handshakeConfirmed = false
			c.spaces[spaceHandshake].sealer = c.spaces[spaceApplication].sealer // stand-in keys
			c.mu.Unlock()
			return armLoss(t, c, spaceHandshake)
		}},
		{"probe timeout", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			sendPing(t, c)
			return time.Now().Add(probeTimeout(c))
		}},
		{"idle timeout", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			send := timerPeer(t, c, spaceApplication)
			// The peer announces less than this end did; the loop hears of
			// it with the next packet.
			raw := appendParameters(nil, TransportParameters{MaxIdleTimeout: 5 * time.Second, initialSourceCID: c.dcid})
			if err := c.handlePeerParameters(raw); err != nil {
				t.Fatal(err)
			}
			send([]byte{0}) // PADDING, which asks for no acknowledgement
			return time.Now().Add(5 * time.Second)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTimerConn(t)
				asleep := settle(c)
				due := tc.arm(t, c)
				if !due.Before(asleep) {
					t.Fatalf("setup: due %v after the instant the loop sleeps until, want before", due.Sub(asleep))
				}
				if !woken(c) {
					t.Errorf("the timer loop was left asleep %v past the deadline", asleep.Sub(due))
				}
				if next := c.actOnDeadlines(time.Now()); !next.Equal(due) {
					t.Errorf("the loop sleeps until %v after the deadline, want 0s", next.Sub(due))
				}
			})
		})
	}
}

// A writer that parks at a limit already announced, where nobody waited, has
// nothing queued to wake the timer loop: the tick it makes due at once is the
// only thing that will speak for it, and a loop left asleep until the idle
// timeout would close the connection before it ran.
func TestAWriterParkingAtAnAnnouncedLimitWakesTheTimerLoop(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(c *Conn, s *Stream)
	}{
		{"connection", func(c *Conn, _ *Stream) { c.connSend.max, c.connSend.blockedSent, c.connParked = 0, true, 0 }},
		{"stream", func(_ *Conn, s *Stream) { s.sendQ.max, s.sendQ.blockedSent, s.sendParked = 0, true, 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTimerConn(t)
				s := timerStream(c)
				asleep := settle(c)
				c.mu.Lock()
				tc.set(c, s)
				c.mu.Unlock()
				go func() { _, _ = s.Write([]byte("blocked")) }()
				synctest.Wait()
				if !woken(c) {
					t.Errorf("the timer loop was left asleep %v past the due tick", time.Until(asleep))
				}
			})
		})
	}
}

// A deadline that has passed and that a pass does not act on is not one to
// sleep until: the loop would make pass after pass, holding mu, for as long
// as whatever keeps it from acting lasts.
func TestADeadlineThatCannotBeServedDoesNotSpinTheTimerLoop(t *testing.T) {
	for _, tc := range []struct {
		name string
		// arm brings the deadline about and returns the instant it is due.
		arm func(t *testing.T, c *Conn) time.Time
	}{
		{"keepalive without 1-RTT keys", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			c.mu.Lock()
			c.handshakeConfirmed = false
			c.spaces[spaceApplication].sealer = nil
			c.mu.Unlock()
			if err := c.SetKeepAlive(5 * time.Second); err != nil {
				t.Fatal(err)
			}
			return time.Now().Add(5 * time.Second)
		}},
		{"probe timeout while a loss timer is armed", func(t *testing.T, c *Conn) time.Time {
			t.Helper()
			sendPing(t, c)
			due := time.Now().Add(probeTimeout(c))
			c.mu.Lock()
			c.spaces[spaceApplication].sent.lossTime = due.Add(time.Second)
			c.mu.Unlock()
			return due
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTimerConn(t)
				time.Sleep(time.Until(tc.arm(t, c)))
				for pass := range 3 {
					now := time.Now()
					if next := c.actOnDeadlines(now); !next.After(now) {
						t.Errorf("pass %d: the next one is due %v after it, want later", pass+1, next.Sub(now))
					}
				}
			})
		})
	}
}

// A stream's deadline given without a monotonic reading — parsed, or
// computed from a date — is held on the monotonic clock like the
// connection's own. Compared on the wall clock, once that clock was stepped
// past it, it passed for the earliest of all, and nothing due before it
// woke the timer loop.
func TestAWallClockStepPastAStreamDeadlineHidesNoOther(t *testing.T) {
	for name, set := range map[string]func(*Stream, time.Time) error{
		"read": (*Stream).SetReadDeadline, "write": (*Stream).SetWriteDeadline,
	} {
		t.Run(name, func(t *testing.T) {
			c := newTimerConn(t)
			s := timerStream(c)
			settle(c)
			if err := set(s, time.Now().Add(10*time.Second).Round(0)); err != nil {
				t.Fatal(err)
			}
			settle(c)
			// The wall clock is stepped an hour forward.
			now := monotonicAhead(t, time.Now().Add(time.Hour), -time.Hour)
			pace := now.Add(5 * time.Millisecond)
			c.mu.Lock()
			c.armPaceLocked(pace)
			c.mu.Unlock()
			if !woken(c) {
				t.Error("the pacer's deadline, 5ms away, left the timer loop asleep until the stream's, 10s away")
			}
			if next := c.actOnDeadlines(now); !next.Equal(pace) {
				t.Errorf("the loop sleeps %v, want 5ms", next.Sub(now))
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.streamDeadline.IsZero() {
				t.Error("the stream's deadline matured with the step of the wall clock, 10s early")
			}
		})
	}
}

// A deadline too far from now for a Duration stays on its side of now, and
// the zero time still removes one.
func TestAStreamDeadlineOutOfRangeKeepsItsSide(t *testing.T) {
	c := newTimerConn(t)
	s := timerStream(c)
	for _, past := range []time.Time{time.Unix(1, 0), time.Time{}.Add(1)} {
		_ = s.SetDeadline(past)
		if _, err := s.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Read under a deadline of %v = %v, want os.ErrDeadlineExceeded", past, err)
		}
		if _, err := s.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Write under a deadline of %v = %v, want os.ErrDeadlineExceeded", past, err)
		}
	}
	armed := func() time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.streamDeadline
	}
	_ = s.SetDeadline(time.Date(9999, time.January, 1, 0, 0, 0, 0, time.UTC))
	if at := armed(); time.Until(at) < 100*365*24*time.Hour {
		t.Errorf("a deadline in the year 9999 is armed at %v", at)
	}
	_ = s.SetDeadline(time.Time{})
	if at := armed(); !at.IsZero() {
		t.Errorf("the zero time left a deadline armed at %v", at)
	}
}

// slowSink is a fuzzSink each write to takes 5 ms; began is when each
// started.
type slowSink struct {
	fuzzSink
	mu    sync.Mutex
	began []time.Time
}

func (s *slowSink) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.mu.Lock()
	s.began = append(s.began, time.Now())
	s.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	return len(p), nil
}

// The time a pass of the timer loop takes to write is not added to the
// sleep that follows it: the next deadline is served when it is due.
func TestTheTimerLoopIsOnTimeAfterASlowWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTimerConn(t)
		sink := &slowSink{fuzzSink: fuzzSink{addr: "timer:slow"}}
		c.mu.Lock()
		c.pc = sink
		c.mu.Unlock()
		start := time.Now()
		if err := c.SetKeepAlive(100 * time.Millisecond); err != nil {
			t.Fatal(err)
		}
		go c.timerLoop()
		time.Sleep(350 * time.Millisecond)
		sink.mu.Lock()
		defer sink.mu.Unlock()
		if len(sink.began) != 3 {
			t.Fatalf("%d PINGs in 350ms of silence, want one every 100ms", len(sink.began))
		}
		for i, at := range sink.began {
			if want := time.Duration(i+1) * 100 * time.Millisecond; at.Sub(start) != want {
				t.Errorf("PING %d left after %v, want %v", i+1, at.Sub(start), want)
			}
		}
	})
}
