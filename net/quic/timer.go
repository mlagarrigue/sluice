package quic

import "time"

// The timer loop: one goroutine per connection that owns every deadline, from
// the delayed acknowledgement to the idle timeout (see actOnDeadlines). It
// sleeps until the earliest of them, acts, and recomputes. The send and
// receive paths kick it when a deadline moves before the one it sleeps until
// (kickTimer). One that moves later is left alone: the loop wakes at the old
// instant, finds nothing due and sleeps until the new one.

// timerLoop runs from newConn until the connection closes.
func (c *Conn) timerLoop() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		wait := time.Hour // nothing armed; a kick will wake us
		if next := c.actOnDeadlines(time.Now()); !next.IsZero() {
			// Counted from here, not from the instant the pass was given:
			// it waited for mu and wrote to the socket meanwhile.
			wait = time.Until(next)
		}
		// Go ≥1.23 timers: Reset discards a pending expiry, no drain needed.
		timer.Reset(wait)

		select {
		case <-c.closed:
			return
		case <-c.timerKick:
		case <-timer.C:
		}
	}
}

// idleDeadlineLocked is the idle deadline the connection acts on: the last
// activity plus the effective timeout, floored at three probe timeouts
// (RFC 9000 §10.1: "endpoints MUST increase the idle timeout period to be at
// least three times the current Probe Timeout (PTO)"). Zero when no idle
// timeout runs. Every loop that waits for the idle timeout reads it from
// here, never c.idleDeadline: the raw deadline is past while the floor still
// holds the connection, and a loop that waited on it would wake at once and
// spin, holding c.mu at each turn, until the floored one.
//
// On a lossy or high-RTT path the recovery probes still legitimately
// outstanding are the opposite of idleness, and tearing down under them
// abandons a connection that was busy repairing itself: that is what the
// floor is for. It applies whether or not something is in flight: §10.1's
// "allows for multiple PTOs to expire" is the reason for the rule, not a
// condition on it.
//
// The PTO in the floor is the base one, without the doubling of consecutive
// probe timeouts: a floor that doubled with them would stay ahead of every
// next probe, and a dead path would not close while they double. What that
// leaves, once the floor is what holds the connection and nothing is
// acknowledged, is one or two probe timeouts in the application space, by
// where the idle clock started. The first fires a PTO after the last
// ack-eliciting packet (ptoDeadlineLocked, space.lastElicit), and
// actOnDeadlines looks at the idle deadline first.
//
// Case A, an ack-eliciting packet has gone out since the last receive
// (elicitingSinceRecv): the idle clock runs from the first of them, and the
// floored deadline is three PTOs after it. The second probe fires two PTOs
// after the first, three after the last packet, never before that deadline:
// at most one probe, and only when the last packet went out less than two
// PTOs after the first; when it went out two or more, the connection closes
// before any probe.
//
// Case B, none has gone out since the last receive: a packet arrived after
// the last ack-eliciting one without acknowledging it (the ACK of an older packet),
// and the path then fell silent. The first probe is itself the first
// ack-eliciting send since that receive and restarts the idle clock, so the
// floored deadline is three PTOs after the probe. The second fires two PTOs
// after the first, a PTO before that deadline: two probes leave. The third
// would fall four PTOs after the second, past it.
//
// The floor has no cap. The peer chooses most of a PTO — its max_ack_delay,
// legal up to 2^14-1 ms (§18.2), and the smoothed RTT its delayed
// acknowledgements inflate — so a Listener's connection may keep its slot
// for three times that once the peer goes silent: 49 s from max_ack_delay
// alone. A peer that wants to hold a slot can already do so for as long as
// it likes by sending a PING now and then; what bounds that is MaxConns and
// MaxConnsPerIP, and a cap here would break the MUST without bounding it.
func (c *Conn) idleDeadlineLocked() time.Time {
	if c.idleTimeout == 0 || c.idleDeadline.IsZero() {
		return time.Time{}
	}
	return c.idleDeadline.Add(c.effectiveIdleLocked() - c.idleTimeout)
}

// effectiveIdleLocked is the idle timeout in force: the negotiated one,
// raised to three probe timeouts (see idleDeadlineLocked). Zero when
// neither end announced one.
func (c *Conn) effectiveIdleLocked() time.Duration {
	if c.idleTimeout == 0 {
		return 0
	}
	return max(c.idleTimeout, 3*c.rtt.pto(c.peerMaxAckDelayLocked()))
}

// actOnDeadlines fires whatever matured, in this order: close a connection
// whose idle timeout passed; send the keepalive PING that is due; retransmit
// an unanswered PATH_CHALLENGE; retransmit what the pacer held back and wake
// the writers parked on it; fire the streams' read and write deadlines;
// re-announce a *_BLOCKED; then, per packet number space, send the delayed
// acknowledgement that is due, declare the losses its loss timer waited for,
// and see whether its probe timeout matured; send the probes of those that
// did, looking for a black hole after repeated ones; and return the earliest
// deadline still ahead, recorded as the one the loop sleeps until (timerAt).
func (c *Conn) actOnDeadlines(now time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The idle timeout, first: if the connection is dead there is nothing
	// else worth doing.
	if idleDeadline := c.idleDeadlineLocked(); !idleDeadline.IsZero() && !now.Before(idleDeadline) {
		c.mu.Unlock()
		c.idleExpired()
		c.mu.Lock()
		c.timerAt = time.Time{}
		return c.timerAt
	}

	// The keepalive (Conn.SetKeepAlive): a PING into silence, so that both
	// idle clocks restart (§10.1.2). Only with 1-RTT keys in hand — before
	// them the handshake's own packets are the activity — and rearmed here
	// before the send, so a send that fails cannot make the loop spin.
	if sp := &c.spaces[spaceApplication]; !c.keepAliveDeadline.IsZero() && !sp.discarded && sp.sealer != nil {
		if !now.Before(c.keepAliveDeadline) {
			c.armKeepAliveLocked(now)
			_ = c.sendPacketLocked(spaceApplication, []byte{framePing}, sendOpts{}) // ungated: see sendOpts.waitCwnd
		}
	}

	// An unanswered PATH_CHALLENGE on a migrated path retransmits on its own
	// probe-timeout backoff — the same timer loop, not a second timer system.
	c.pathProbeDeadlineLocked(now)

	// The pace deadline: a writer parked by sendPacketLocked, or a
	// retransmission pass the pacer stopped. When it matures, run the
	// pass — it arms the deadline again if the bucket still falls short —
	// then wake the writer to re-price behind it. The broadcast is cheap
	// and the writer re-checks everything, so firing early (an ACK moved
	// the deadline) or spuriously costs one loop turn, not correctness.
	if !c.paceDeadline.IsZero() && !now.Before(c.paceDeadline) {
		c.paceDeadline = time.Time{}
		c.retransmitLocked()
		c.wakeWindowLocked()
	}

	// A stream's read or write deadline (Stream.SetReadDeadline): the
	// earliest one armed is what sleeps here; when it matures, the streams
	// it holds are woken and the next earliest takes its place.
	if !c.streamDeadline.IsZero() && !now.Before(c.streamDeadline) {
		c.streamDeadline = c.expireStreamDeadlinesLocked(now)
	}

	// A writer parked at a flow-control limit re-announces *_BLOCKED
	// periodically (§4.1): with its one announcement acknowledged it has
	// nothing else in flight, and silence is how a waiting sender gets
	// idle-timed out by the very peer it is waiting on.
	if !c.blockedResend.IsZero() && !now.Before(c.blockedResend) {
		c.resendBlockedFramesLocked(now)
	}

	// Spaces whose probe timeout matured this pass. The probes go out after
	// the loop, under one backoff step: RFC 9002 A.9 counts PTO expiries,
	// not spaces probed, and a pass that probes Initial and Handshake
	// together is one expiry — counting it twice quadruples the next
	// interval and reaches the persistent-congestion collapse a probe early.
	var expired [3]bool
	anyExpired := false
	for space := range c.spaces {
		sp := &c.spaces[space]
		if sp.discarded {
			continue
		}

		// A delayed acknowledgement that matured.
		if sp.sealer != nil && sp.ack.owes(now) {
			c.sendAckAloneLocked(sp, space, now)
		}

		// The loss timer: packets an ACK left too young to declare. BBR
		// §4.1.2.4's check at the beginning of a timer that may send,
		// judged before the losses move the flight, run only before the
		// retransmission it decides (see handleAck).
		if lt := sp.sent.lossTime; !lt.IsZero() && !now.Before(lt) {
			idle := c.writers == 0 && c.cc.bytesInFlight() < c.cc.window()
			out := sp.sent.collectTimeLosses(now, &c.rtt, &c.delivery)
			if out.lostCount > 0 {
				if idle && c.checkAppLimitedLocked(now) {
					c.appLimitedResends++
				}
				c.queueLostLocked(sp, out)
				if out.lostBytes > 0 { // see handleAck: a previous path's losses carry no bytes
					c.cc.onLost(out.lossEvent(now))
				}
				c.retransmitLocked()
				// The losses left the flight, and drain waits on cond for
				// it to empty: a lost packet with nothing to resend (a
				// probe, a PATH_CHALLENGE, a stale payload) queues and
				// sends nothing that would wake it.
				c.cond.Broadcast()
			}
			c.settleProbeLocked(out)
		}

		// The probe timeout: ACKs stopped arriving entirely. Not while a
		// loss timer is armed anywhere (RFC 9002 §6.2.1): the question a
		// probe would ask — is anything getting through? — is one loss
		// detection is already about to answer, sooner.
		if c.anyLossTimerArmedLocked() {
			continue
		}
		if pto := c.ptoDeadlineLocked(sp, space); !pto.IsZero() && !now.Before(pto) {
			expired[space], anyExpired = true, true
		}
	}
	if anyExpired {
		c.ptoCount++
		c.ptoFired++
		if c.ptoCount >= pmtuMaxProbes {
			// Nothing acknowledged for three probe intervals: on a path
			// that carried full-size datagrams, that is a black hole
			// until proven otherwise (pmtu.go), and the probes below
			// leave at 1200 bytes.
			c.blackHoleLocked()
		}
		// The window is not touched: a timeout proves nothing about the
		// path (RFC 9002 §6.2), and persistent congestion is a span of
		// losses an ACK establishes (§7.6, handleAck), not a count of
		// probes: a count would collapse it under a sender that pauses
		// between small writes, which restarts this timer at every send
		// without a single acknowledgement (§7.6.1).
		var probed []int
		for space, fired := range expired {
			sp := &c.spaces[space]
			if !fired {
				// RFC 9002 §6.2.4: a space whose own timer has not fired
				// is probed along with the one that did when it has data
				// in flight and may be probed at all (ptoDeadlineLocked
				// says when: keys, handshake confirmed for 1-RTT, budget)
				// — the peer may hold receive keys for only one of the
				// two spaces, and would otherwise wait out the other's
				// own, later deadline.
				fired = !sp.discarded && sp.sealer != nil && !c.ptoDeadlineLocked(sp, space).IsZero()
			}
			if fired {
				// The same check before a probe, which resends old data
				// (sendProbeLocked): the probe timeout is the other timer
				// BBR §4.1.2.4 names.
				if c.writers == 0 && c.cc.bytesInFlight() < c.cc.window() && c.checkAppLimitedLocked(now) {
					c.appLimitedResends++
				}
				probed = append(probed, space)
			}
		}
		// One expiry, two datagrams in all, whatever the spaces probed
		// (§6.2.4, sendProbesLocked).
		c.sendProbesLocked(probed)
		for _, space := range probed {
			sp := &c.spaces[space]
			d := c.ptoDeadlineLocked(sp, space)
			if !d.IsZero() && !d.After(now) {
				// No probe left: the record at its bound refused it
				// (errRecordFull), or the send failed. Its clock restarts
				// as a sent probe's would; left where it was, a backoff
				// capped at 2^10 returns a deadline already past, and the
				// timer loop runs again at once, under mu, until the idle
				// timeout.
				sp.lastElicit = now
			}
		}
	}
	// Read at the end, not as the pass goes: what one step sends may arm or
	// move the deadline of another.
	c.timerAt = c.nextDeadlineLocked()
	return c.timerAt
}

// nextDeadlineLocked is the earliest of the deadlines actOnDeadlines acts
// on, zero when none is armed. It changes nothing: kickTimer asks it whether
// the timer loop sleeps too long. Callers hold mu.
func (c *Conn) nextDeadlineLocked() time.Time {
	var next time.Time
	earlier := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	if sp := &c.spaces[spaceApplication]; !sp.discarded && sp.sealer != nil {
		earlier(c.keepAliveDeadline)
	}
	earlier(c.newPathDueLocked())
	earlier(c.oldPathDueLocked())
	earlier(c.paceDeadline)
	earlier(c.streamDeadline)
	earlier(c.blockedResend)
	lossTimer := c.anyLossTimerArmedLocked()
	for space := range c.spaces {
		sp := &c.spaces[space]
		if sp.discarded {
			continue
		}
		earlier(sp.ack.due)
		earlier(sp.sent.lossTime)
		if !lossTimer { // a loss timer stands in for the probe timeout (actOnDeadlines)
			earlier(c.ptoDeadlineLocked(sp, space))
		}
	}
	earlier(c.idleDeadlineLocked())
	return next
}

// anyLossTimerArmedLocked reports whether any space has a time-threshold
// loss deadline pending, which is what suppresses the probe timeout.
func (c *Conn) anyLossTimerArmedLocked() bool {
	for i := range c.spaces {
		if !c.spaces[i].discarded && !c.spaces[i].sent.lossTime.IsZero() {
			return true
		}
	}
	return false
}

// ptoDeadlineLocked is when space's probe fires: a probe interval after the
// last ack-eliciting packet left, doubled per unanswered probe (§6.2.1).
// Zero when nothing is in flight there — with one exception, the client's
// anti-deadlock arm below.
func (c *Conn) ptoDeadlineLocked(sp *space, space int) time.Time {
	// §6.2.1: no application-space probe before the handshake confirms —
	// the server may not be able to read 1-RTT packets yet, and the
	// Handshake space's own PTO covers the interval.
	if space == spaceApplication && !c.handshakeConfirmed {
		return time.Time{}
	}
	// §6.2.2.1: a server whose anti-amplification budget holds no probe of
	// this space does not arm its PTO at all — what a probe sends counts
	// against the very limit that stops it — until the client's next
	// datagram reopens the budget; that datagram kicks the timer (receiveAt),
	// and a deadline then found in the past fires at once. The count is
	// left alone meanwhile: climbing with every probe the budget withholds
	// would double the interval of probes that never leave, and make the
	// first one to leave a pile of PINGs. The question is each space's own:
	// under 1200 bytes no ack-eliciting Initial may leave (RFC 9000 §14.1),
	// and a Handshake packet still does.
	if !c.probeFitsLocked(space) {
		return time.Time{}
	}
	if _, ok := sp.sent.oldestEliciting(); !ok {
		if sp.retrans.len() == 0 {
			// §6.2.2.1: a client whose flight is fully acknowledged while
			// the server may still be amplification-blocked keeps the PTO
			// armed anyway — the server has nothing it is allowed to send
			// until this end sends again, and two endpoints each waiting
			// for the other is the deadlock the probe exists to break.
			antiDeadlock := c.isClient && !c.peerAddrValidated && space == c.antiDeadlockSpaceLocked()
			if !antiDeadlock {
				return time.Time{}
			}
		}
	}
	maxAckDelay := time.Duration(0)
	if space == spaceApplication {
		maxAckDelay = c.peerMaxAckDelayLocked()
	}
	// RFC 9002 §6.2.1 doubles the PTO at every expiry; the shift is capped
	// at 2^10 so it cannot overflow a Duration, which stops the doubling at
	// the eleventh consecutive PTO. Reached only on a connection kept past
	// its idle timeout with nothing ever acknowledged, and the cost is one
	// probe pair per 1024 further PTOs instead of none.
	interval := c.rtt.pto(maxAckDelay) << min(c.ptoCount, 10)
	base := sp.lastElicit
	if base.IsZero() {
		// The anti-deadlock arm can land on a space nothing has left from
		// yet (Handshake keys installed, Finished not yet sent); the clock
		// then runs from the newest send anywhere.
		for i := range c.spaces {
			if le := c.spaces[i].lastElicit; le.After(base) {
				base = le
			}
		}
	}
	if base.IsZero() {
		return time.Time{}
	}
	return base.Add(interval)
}

// antiDeadlockSpaceLocked is where an unvalidated client's empty-flight
// probe goes: the Handshake space once its keys exist — proof enough for
// the server to validate on — and the Initial space before that (whose
// probes RFC 9000 §14.1 pads to 1200, like any client Initial).
func (c *Conn) antiDeadlockSpaceLocked() int {
	if hs := &c.spaces[spaceHandshake]; !hs.discarded && hs.sealer != nil {
		return spaceHandshake
	}
	if in := &c.spaces[spaceInitial]; !in.discarded && in.sealer != nil {
		return spaceInitial
	}
	return -1
}
