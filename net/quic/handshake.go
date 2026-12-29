package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// installInitial derives the Initial keys, which need no handshake: they come
// from the connection identifier the client picked, so anyone who saw the
// first packet can read them. They authenticate, they do not hide.
func (c *Conn) installInitial(dcid []byte) error {
	s, err := initialSecrets(dcid)
	if err != nil {
		return err
	}
	return c.installInitialKeys(s, nil)
}

// installInitialKeys installs already-derived Initial secrets; opener, when
// non-nil, is one already built for the peer's direction.
func (c *Conn) installInitialKeys(s secrets, opener *packetOpener) error {
	mine, theirs := s.Client, s.Server
	if !c.isClient {
		mine, theirs = s.Server, s.Client
	}
	sealer, err := newPacketSealer(mine)
	if err != nil {
		return err
	}
	if opener == nil {
		if opener, err = newPacketOpener(theirs); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.spaces[spaceInitial].sealer = sealer
	c.spaces[spaceInitial].opener = opener
	c.mu.Unlock()
	return nil
}

func (c *Conn) start() error {
	c.tls.SetTransportParameters(appendParameters(nil, c.params.TransportParameters))
	if err := c.tls.Start(context.Background()); err != nil {
		return fmt.Errorf("quic: starting the handshake: %w", err)
	}
	return nil
}

// endTLS stops crypto/tls's handshake goroutine. Start runs the handshake on
// a goroutine of its own, which returns when the handshake completes and
// otherwise waits for data until [tls.QUICConn.Close]: a connection
// abandoned mid-handshake — a client that sent one Initial and left, a Dial
// that timed out — would keep that goroutine and the TLS state it holds for
// the life of the process. Called by the goroutine that feeds TLS (QUICConn
// is not safe for concurrent use), once nothing more will be fed; a no-op
// on a completed handshake, one never started, or a second call.
func (c *Conn) endTLS() {
	if c.tls != nil {
		_ = c.tls.Close()
	}
}

// handshake runs until TLS says it is done, carrying CRYPTO both ways. Lost
// flights are the timer loop's problem — its probe timeout retransmits them —
// so this loop only has to keep reading.
//
// ctx's deadline replaces the default one, and its cancellation closes the
// connection, which every wait below already watches for.
//
// On a connection that owns its socket the handshake is the socket's reader
// until a read loop takes over: a close meanwhile leaves the socket, and
// gone, to it (closing.loop), and a failed handshake hands them back once
// it has stopped reading (releaseSocket), or once the closing state it
// holds ends (holdClosing) — the read deadline the close's jolt left to
// wake it cleared with them.
func (c *Conn) handshake(ctx context.Context) error {
	c.mu.Lock()
	c.closing.loop = c.incoming == nil && !c.closing.left
	c.mu.Unlock()
	err := c.driveHandshake(ctx)
	if err != nil {
		c.endTLS()
		c.mu.Lock()
		held := c.closing.loop && c.closing.active.Load()
		c.mu.Unlock()
		if held {
			// The close left a held closing or draining state
			// (Config.HoldClosing) on a socket no read loop will ever read —
			// it starts only after a handshake that succeeds. Held here as
			// that loop would hold it, then left: the socket handed back
			// with its read deadline cleared, gone closed, Wait released.
			// releaseSocket alone waits for a leave nothing would make.
			go c.holdClosing(make([]byte, c.recvBufSize()))
		} else {
			c.releaseSocket()
		}
	}
	return err
}

// driveHandshake is handshake's body; every error it returns has closed the
// connection.
//
// driveHandshake runs in this order: start TLS on a client; set the
// handshake's deadline — the default or the handshake budget, replaced by
// ctx's, extendable only when this package chose it; tie ctx's cancellation to
// the close; then loop until the handshake completes or fails — pump TLS's
// events, send the flight they produce as one datagram, send the ticket a
// server owes once done, read and process the next datagram, give up after too
// many refusals heard from nobody or past the deadline, and report a
// connection the peer closed meanwhile as itself.
func (c *Conn) driveHandshake(ctx context.Context) error {
	if c.isClient {
		if err := c.start(); err != nil {
			_ = c.Close()
			return err
		}
	}
	start := time.Now()
	c.mu.Lock()
	budget := DefaultHandshakeTimeout
	if c.handshakeBudget > 0 {
		budget = c.handshakeBudget
	}
	deadline := start.Add(budget)
	ctxDeadline, fromCtx := ctx.Deadline()
	if fromCtx {
		deadline = ctxDeadline
	}
	// Only a deadline this package chose may move: a caller's context says
	// what the caller wants, and a client has no address of the peer's to
	// see validated.
	c.hsStart, c.hsDeadline, c.hsExtendable = start, deadline, !fromCtx && !c.isClient
	c.mu.Unlock()
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		c.fail(abandonedErr(ctx))
		_ = c.Close()
		close(fired)
	})
	defer stop()
	c.mu.Lock()
	c.hsSyncRead = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.hsSyncRead = false
		c.mu.Unlock()
	}()
	// ctxErr turns a deadline the context set into the error of a handshake
	// its context ended, abandonedErr's: ErrQUIC and the context's cause,
	// rather than a bare timeout. When the socket's read deadline fires a
	// hair before the context's own timer marks it done, that mark is
	// waited for, the cause being known only once it is there — for at
	// most ctxDoneGrace, after which the deadline alone is the cause.
	ctxErr := func(err error) error {
		if fromCtx && ctx.Err() == nil && !time.Now().Before(deadline) {
			grace := time.NewTimer(ctxDoneGrace)
			defer grace.Stop()
			select {
			case <-ctx.Done():
			case <-grace.C:
				return abandonedWith(context.DeadlineExceeded)
			}
		}
		if ctx.Err() != nil {
			return abandonedErr(ctx)
		}
		return err
	}
	var (
		heard     bool  // a datagram was read from the socket
		sockErr   error // the last socket read error
		sockErrs  int   // socket read errors so far
		readFails int   // consecutive ones, for the backoff
		rb        readBufs
	)
	for {
		// The flight TLS produces leaves as one datagram where it fits
		// (§12.2): gathered across pump, flushed before the next read.
		c.mu.Lock()
		c.gatherLocked(true)
		deadline = c.hsDeadline // extendHandshakeLocked may have moved it
		c.mu.Unlock()
		done, err := c.pump()
		if done && err == nil && c.sendsTicket {
			err = c.issueTicket()
		}
		c.mu.Lock()
		if done {
			c.handshakeCompleteLocked()
		}
		c.gatherLocked(false)
		c.mu.Unlock()
		if err != nil {
			c.abort(err)
			return err
		}
		if done {
			if !stop() {
				// The context ended it in the same instant; the
				// connection is closed, or about to be.
				<-fired
				return c.endedDuringHandshakeErr()
			}
			// From here the read loop takes the socket over, and with it
			// closing.loop: its exit, not the close, frees the socket.
			go c.readLoop()
			return nil
		}
		c.mu.Lock()
		wRefusals, wRefusal := c.writeRefusals, c.writeRefusal
		c.mu.Unlock()
		if sockErr == nil {
			sockErr = wRefusal
		}
		if !heard && sockErrs+wRefusals >= handshakeRefusalLimit {
			c.abort(sockErr)
			return sockErr
		}
		if time.Now().After(deadline) {
			var err error = errHandshakeTimedOut
			if sockErr != nil && !heard {
				// Refused and never heard from: the refusal is the
				// better diagnosis than a bare timeout.
				err = sockErr
			}
			err = ctxErr(err)
			c.abort(err)
			return err
		}
		// A connection that ended under the handshake — a Version
		// Negotiation, the peer's CONNECTION_CLOSE (a listener's stateless
		// refusal included) — is reported now and as itself: reading on
		// would only wait out the deadline and call it a timeout.
		select {
		case <-c.closed:
			return c.endedDuringHandshakeErr()
		default:
		}
		got, err := c.readOne(deadline, &rb)
		if got {
			heard = true
			readFails = 0
		}
		if err == nil {
			continue
		}
		select {
		case <-c.closed:
			return c.endedDuringHandshakeErr()
		default:
		}
		if !got && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, net.ErrClosed) {
			// A socket read error under the handshake is, on UDP, an ICMP
			// surfacing: ECONNREFUSED on a connected Linux socket,
			// WSAECONNRESET on a Windows socket that reports it — not one
			// net or udp.Configure opened, which turn the report off, so
			// on those a Dial to a closed port waits out the deadline
			// (isRefusal). Unauthenticated, so read past like
			// readLoop does — one forged ICMP must not kill a handshake —
			// but a port that is really closed answers every flight with
			// one, and Dial should say so, not wait out the deadline.
			// The rule: fail with the socket's error once
			// handshakeRefusalLimit of them arrived with no datagram ever
			// read; once something has been heard, only the deadline ends
			// the handshake.
			c.noteReadError()
			sockErr = err
			sockErrs++
			readFails++
			if !heard && sockErrs+wRefusals >= handshakeRefusalLimit {
				c.abort(err)
				return err
			}
			if readFails > 1 && !c.readBackoff(readFails) {
				return c.endedDuringHandshakeErr()
			}
			continue
		}
		c.mu.Lock()
		deadline = c.hsDeadline
		c.mu.Unlock()
		if !got && errors.Is(err, os.ErrDeadlineExceeded) && ctx.Err() == nil && time.Now().Before(deadline) {
			// Not the deadline: a send refusal woke the read (hsWake) so
			// the refusal count at the top of the loop is re-taken now,
			// or the deadline moved while the read waited on the old one.
			continue
		}
		if !got && sockErr != nil && !heard && errors.Is(err, os.ErrDeadlineExceeded) {
			err = ctxErr(sockErr) // as at the deadline check above
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// The read saw the deadline before the top of the loop did:
			// the same timeout, under the same error.
			err = ctxErr(errHandshakeTimedOut)
		}
		c.abort(err)
		return err
	}
}

// errHandshakeTimedOut is what a handshake past its deadline ends with,
// whichever check sees the deadline first — the top of the handshake loop,
// or the read waiting on it: [ErrQUIC], as every handshake that does not
// complete, and [os.ErrDeadlineExceeded], the error the read itself
// returned, which a caller testing for a passed deadline looks for.
var errHandshakeTimedOut = &markedError{"quic: the handshake did not complete before its deadline", []error{ErrQUIC, os.ErrDeadlineExceeded}}

// extendHandshakeLocked moves a server's handshake deadline, once, to the
// handshake's start plus the connection's idle timeout, when that is later:
// called when the client's first Handshake packet authenticates, which
// validates its address (RFC 9000 §8.1). From then on the client is as
// proven as any established peer, and RFC 9000 §10.1 ends those by the idle
// timeout, not by a clock started at their first packet. A fixed deadline
// closes handshakes that are alive: under 30 % loss a client's Finished can
// go missing with its next probe due 12 s in, past a 10 s deadline, and the
// server closes with INTERNAL_ERROR a client still working through its
// losses. The pending slot a client can hold grows with it, from the
// HandshakeTimeout to the idle timeout — but only for a client that
// answered from its own address with the handshake keys, which could as
// well complete and hold a connection that long. Callers hold mu.
func (c *Conn) extendHandshakeLocked() {
	if !c.hsExtendable {
		return
	}
	c.hsExtendable = false
	if c.idleTimeout == 0 {
		return
	}
	if d := c.hsStart.Add(c.idleTimeout); d.After(c.hsDeadline) {
		c.hsDeadline = d
	}
}

// abandonedErr is the error a handshake ended by its context reports.
func abandonedErr(ctx context.Context) error { return abandonedWith(context.Cause(ctx)) }

// abandonedWith is abandonedErr for a given cause.
func abandonedWith(cause error) error {
	return fmt.Errorf("%w: the handshake was abandoned: %w", ErrQUIC, cause)
}

// ctxDoneGrace bounds how long a handshake past its context's deadline
// waits for the context to say it is done. A context's own timer marks it
// within a scheduler tick of the deadline, well under a millisecond on an
// idle machine and a few on a loaded one; a second is far past that, and
// short against any handshake deadline worth setting. A context still not
// done by then does not close at its deadline, which the Context contract
// asks of it, and is not waited on further.
const ctxDoneGrace = time.Second

// handshakeRefusalLimit is how many socket refusals, read or send side, a
// handshake that has heard nothing yet takes as "the port is closed". Two,
// not one, so a single forged ICMP is survived; not more, because a closed
// port answers one refusal per flight and flights are PTO-spaced: counting
// the send-side one too, a Dial to a closed port on Linux fails at the
// first probe, ~1 s, where a third would wait to ~3 s.
const handshakeRefusalLimit = 2

// endedDuringHandshakeErr is why a connection closed before its handshake
// finished: the recorded cause — the peer's close is one, whatever its
// code, so a refused ALPN reaches the dialer as the [*ConnectionError]
// carrying 0x0178 — else this end's own Close, which is still a handshake
// that did not happen.
func (c *Conn) endedDuringHandshakeErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeErr != nil {
		return c.closeErr
	}
	return fmt.Errorf("%w: the connection closed during the handshake", ErrQUIC)
}

// issueTicket has crypto/tls write the connection's one session ticket —
// marked for 0-RTT, with what earlyGate needs to admit it, when the
// listener has EarlyData — and sends it, in the application space where RFC 9001 §4.5 puts it, beside
// the HANDSHAKE_DONE handshakeCompleteLocked adds — gathered into one datagram.
// Called once the handshake is complete, on a server: before then
// crypto/tls refuses, and on a client it has no ticket to send.
func (c *Conn) issueTicket() error {
	opts, ok := c.ticketOptions(time.Now())
	if !ok {
		return nil // the chain is over: the client's next connection is a full handshake
	}
	if err := c.tls.SendSessionTicket(opts); err != nil {
		return err
	}
	_, err := c.pump()
	return err
}

// installEarly installs the 0-RTT read keys of a server whose resumption's
// 0-RTT was accepted. Nothing is read with them yet: releaseEarly does that
// once this end can also write in 1-RTT.
func (c *Conn) installEarly(suiteID uint16, secret []byte) error {
	s, err := suiteFor(suiteID)
	if err != nil {
		return err
	}
	opener, err := newOpenerSuite(secret, s)
	if err != nil {
		return err
	}
	// The ticket was reserved when crypto/tls asked about the resumption
	// (eligible): the 0-RTT it has just accepted is the one the reservation
	// is for, and the reservation is now spent for good.
	c.mu.Lock()
	c.earlyOpener = opener
	c.earlyTaken = true
	c.mu.Unlock()
	return nil
}

// reserveEarlyTicket is the server's half of a resumption: a client resumes,
// and its 0-RTT stands only if this listener admits the ticket (ADR 0019);
// otherwise crypto/tls answers without early_data, and no 0-RTT packet is
// read (RFC 9001 §4.6.2). The ticket is reserved here; installEarly confirms
// the reservation when the 0-RTT is accepted, and releaseEarlyTicketLocked
// gives it back otherwise. Recorded under mu, as the close that gives it
// back reads it; a connection already ended gives it back at once.
func (c *Conn) reserveEarlyTicket(ss *tls.SessionState) {
	if !ss.EarlyData {
		return
	}
	var id []byte
	ok := false
	if c.early != nil {
		id, ok = c.early.eligible(ss.Extra, time.Now())
	}
	c.mu.Lock()
	if c.earlyEnded {
		if ok {
			c.early.release(id)
		}
		ok = false
	} else {
		c.earlyTicket = append([]byte(nil), id...)
	}
	c.mu.Unlock()
	if !ok {
		ss.EarlyData = false
	}
}

// releaseEarlyTicketLocked gives the listener's register back a ticket this
// connection reserved (eligible) and never used: the handshake ended
// without the early keys, or the connection ends before it did. Idempotent;
// a reservation installEarly confirmed stays spent. Callers hold mu.
func (c *Conn) releaseEarlyTicketLocked() {
	if c.earlyTicket == nil {
		return
	}
	if !c.earlyTaken && c.early != nil {
		c.early.release(c.earlyTicket)
	}
	c.earlyTicket = nil
}

// releaseEarly runs on a server whose 0-RTT was accepted, once its 1-RTT
// write keys are in: crypto/tls hands them out in the same flight as the
// early secret, and nothing — an ACK for a 0-RTT packet, the application's
// first write — can leave in the application space before them. It reads
// the 0-RTT packets that arrived before the early secret and tells the
// listener the connection may be accepted now.
func (c *Conn) releaseEarly() error {
	c.mu.Lock()
	if c.earlyOpener == nil || c.earlyReleased {
		c.mu.Unlock()
		return nil
	}
	c.earlyReleased = true
	held := c.deferredEarly
	c.deferredEarly = nil
	rxECN := c.rxECN
	c.mu.Unlock()
	close(c.earlyAccepted)
	err := c.replayHeld(held)
	c.mu.Lock()
	if err == nil {
		c.rxECN = rxECN
	}
	c.mu.Unlock()
	return err
}

// replayHeld reads again the packets that waited for keys, each as the
// datagram it came in: stamped with when it actually arrived, the address it
// came from, the socket it arrived on and the ECN mark of its own datagram,
// not those of the datagram that brought the keys, which are put back when
// the replay ends. It stops at the first packet that closed the connection,
// as receiveAt stops within a datagram: what waits behind a CONNECTION_CLOSE
// would open streams and deliver bytes on a connection that is over. Called
// without the lock, opening a packet takes it.
func (c *Conn) replayHeld(held []deferredPacket) error {
	c.mu.Lock()
	from, via := c.rxFrom, c.rxVia
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.rxFrom, c.rxVia = from, via
		c.mu.Unlock()
	}()
	for _, pkt := range held {
		select {
		case <-c.closed:
			return nil
		default:
		}
		c.mu.Lock()
		c.rxECN, c.rxVia, c.rxReplay = pkt.ecn, pkt.via, true
		c.mu.Unlock()
		err := c.receiveAt(pkt.raw, pkt.from, pkt.at)
		c.mu.Lock()
		c.rxReplay = false
		c.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// HandshakeComplete returns a channel closed when the handshake completes.
// A connection from [Dial] has completed it already, and so has one from
// [Listener.Accept] unless the listener has [ListenerConfig.EarlyData]:
// that one may not have, and what it received until then may be a replay of
// another client's first flight. A connection whose handshake fails before
// completing never closes the channel, and one whose TLS fails on an event
// after completion has closed it already: select on [Conn.Done] beside it.
func (c *Conn) HandshakeComplete() <-chan struct{} { return c.hsComplete }

// handshakeCompleteLocked is the transition TLS reports: the server confirms at
// once and tells the client with HANDSHAKE_DONE; the client confirms when
// that frame arrives (§4.1.2 of RFC 9001). Handshake keys are dropped on
// confirmation (§4.9.2). Called under mu.
func (c *Conn) handshakeCompleteLocked() {
	close(c.hsComplete)
	if !c.isClient {
		c.control = varint.Append(c.control, frameHandshakeDone)
		c.confirmLocked()
		c.flushControlLocked()
	}
}

// confirmLocked marks the handshake confirmed and discards handshake keys.
func (c *Conn) confirmLocked() {
	if c.handshakeConfirmed {
		return
	}
	c.rxProgress = true
	c.handshakeConfirmed = true
	c.peerAddrValidated = true
	c.discardSpaceLocked(spaceHandshake)
	// Both ends now offer the alternatives a migrating, rebinding or
	// rotation-forcing peer will need.
	c.issueLocalCIDsLocked()
	// A client whose server would rather be reached elsewhere starts
	// validating that path now (§9.6.1: "once the handshake is confirmed")
	// — the earliest moment the section allows, and the connection keeps using the handshake's path until
	// the answer arrives.
	if c.isClient && c.preferred != nil && !sameAddr(c.preferred, c.peer) {
		c.preferredDue = true
		c.probePreferredAddressLocked(time.Now())
	}
	// DPLPMTUD's BASE state (RFC 9000 §14.3.1): the path may now be probed
	// for more than 1200 bytes.
	c.maybeProbePMTULocked()
}

// discardSpaceLocked drops a space's keys and every timer and in-flight
// packet with them (RFC 9001 §4.9): what was sent there is either implicitly
// delivered — the handshake moved past it — or gone for good, and
// retransmitting it under discarded keys would be garbage on the wire. CRYPTO
// bytes still parked there past a gap are noted (strandedCrypto) rather than
// refused here, on a send path that cannot close: a client discards Initial
// with its first Handshake packet, which a probe can send between the
// Handshake write key and the read key, and the read key's arrival then ends
// the connection (strandedCryptoLocked).
func (c *Conn) discardSpaceLocked(space int) {
	sp := &c.spaces[space]
	if sp.discarded {
		return
	}
	sp.discarded = true
	if c.strandedCrypto == nil {
		c.strandedCrypto = strandedCryptoErr(space, sp.crypto.held)
	}
	sp.sealer, sp.opener = nil, nil
	_, inFlight := sp.sent.takeAll()
	sp.retrans = payloadQueue{}
	sp.crypto.release()
	c.cc.onLifted(inFlight)
	c.deferred[space] = nil
	sp.ack = ackTracker{}
	// RFC 9002 A.11: the backoff was about this space's unanswered
	// probes, and the handshake just moved past it.
	c.ptoCount = 0
	c.kickTimer()
}

// pump drains the events crypto/tls has ready, sending what it asks to send
// and installing what it hands back. done reports that the handshake
// completed somewhere in the drain; the drain runs to the end of the queue
// regardless, because crypto/tls queues the 1-RTT read secret right behind
// QUICHandshakeDone (RFC 9001 §5.7: no 1-RTT packet is decrypted before the
// handshake completes), and a pump that stopped at the first would leave the
// key in the queue: every client, and every server without tickets, would end
// its handshake with no 1-RTT opener, and the 1-RTT packets already deferred —
// the request a client coalesces with its Finished, a server's 0.5-RTT data
// — would wait for the peer's next datagram, a round trip plus its
// max_ack_delay later.
func (c *Conn) pump() (done bool, err error) {
	for {
		e := c.tls.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			return done, nil
		}
		d, err := c.handleTLSEvent(e)
		if err != nil {
			return done, err
		}
		done = done || d
	}
}

// handleTLSEvent acts on one crypto/tls event; done reports the handshake
// complete. One case per event kind: a read or write secret installs keys
// (0-RTT's apart from the application space's); QUICResumeSession admits or
// refuses a resumption and its 0-RTT; QUICStoreSession keeps a ticket;
// QUICRejectedEarlyData fails what 0-RTT carried; QUICWriteData sends
// CRYPTO bytes; QUICTransportParameters reads the peer's; QUICHandshakeDone
// completes the handshake; QUICErrorEvent returns crypto/tls's error; any
// other kind is counted and passed over.
func (c *Conn) handleTLSEvent(e tls.QUICEvent) (done bool, err error) {
	switch e.Kind {
	case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
		if e.Level == tls.QUICEncryptionLevelEarly {
			// The 0-RTT secret, never filed under the application space
			// (spaceFor would, and it would seal 1-RTT packets with a key
			// the peer holds only for 0-RTT). On a server, crypto/tls hands
			// out the read secret only for a resumption whose 0-RTT it
			// accepted, which the QUICResumeSession case below allows only
			// when the listener admits the ticket: the client's 0-RTT
			// packets are read with it (installEarly). On a client, the
			// write secret comes only when DialEarly offered 0-RTT — the
			// same case declines it for Dial — and seals what is sent
			// before the 1-RTT keys (installEarlySealer).
			switch {
			case !c.isClient && e.Kind == tls.QUICSetReadSecret:
				return false, c.installEarly(e.Suite, e.Data)
			case c.isClient && e.Kind == tls.QUICSetWriteSecret && c.wantsEarly:
				return false, c.installEarlySealer(e.Suite, e.Data)
			}
			return false, nil
		}
		if err := c.install(e.Level, e.Suite, e.Data, e.Kind == tls.QUICSetWriteSecret); err != nil {
			return false, err
		}
		// A client's 0-RTT keys go inside install, with the 1-RTT sealer.
		if e.Level == tls.QUICEncryptionLevelApplication && e.Kind == tls.QUICSetWriteSecret && !c.isClient {
			return false, c.releaseEarly()
		}
		return false, nil
	case tls.QUICResumeSession:
		if !c.isClient {
			// The chain this resumption continues, for the ticket this
			// connection issues (ticketOptions).
			c.ticketChainOrigin = ticketChainOrigin(e.SessionState.Extra)
			c.reserveEarlyTicket(e.SessionState)
			return false, nil
		}
		// This client resumes from a ticket. It offers 0-RTT only under
		// DialEarly, and only with the server's parameters remembered
		// beside the ticket: they are what 0-RTT must be sent under (RFC
		// 9000 §7.4.1). Dial offers none, so its ticket costs the server
		// no 0-RTT admission. Admitted here is not offered yet: crypto/tls
		// still leaves early_data out of a ClientHello whose ALPN or suite
		// is not the ticket's, and it says it offered by handing out the
		// 0-RTT write secret (installEarlySealer).
		if e.SessionState.EarlyData {
			p, ok := rememberedParams(e.SessionState.Extra)
			if !c.wantsEarly || !ok {
				e.SessionState.EarlyData = false
			} else {
				c.mu.Lock()
				c.remembered = p
				c.mu.Unlock()
			}
		}
		return false, nil
	case tls.QUICStoreSession:
		c.storeSession(e.SessionState)
		return false, nil
	case tls.QUICRejectedEarlyData:
		// The server refused 0-RTT (§4.6.2). Under DialEarly, what went
		// out in it is undone (rejectEarlyLocked); otherwise nothing was
		// sent under the early secret, and the rejection is a non-event,
		// not one of the kinds UnhandledTLSEvents counts.
		c.mu.Lock()
		if c.wantsEarly {
			c.rejectEarlyLocked()
		}
		c.mu.Unlock()
		return false, nil
	case tls.QUICWriteData:
		return false, c.sendCrypto(e.Level, e.Data)
	case tls.QUICTransportParameters:
		if c.isClient {
			c.peerParamsRaw = append([]byte(nil), e.Data...)
		}
		return false, c.handlePeerParameters(e.Data)
	case tls.QUICHandshakeDone:
		// RFC 9001 §8.1: ALPN is mandatory. NewListener refuses a Config
		// without NextProtos, but not one GetConfigForClient returns, and
		// crypto/tls negotiates the empty protocol without complaint when
		// neither side names one. The server ends the handshake as a
		// failed negotiation would: no_application_protocol, 0x0178 on
		// the wire (closeCodeFor). A client needs no check: Dial refuses
		// a Config without NextProtos, and crypto/tls refuses a server
		// that selects nothing from a client that offered something.
		if !c.isClient && c.tls.ConnectionState().NegotiatedProtocol == "" {
			return false, fmt.Errorf("quic: TLS: the handshake negotiated no application protocol (RFC 9001 §8.1): %w",
				tls.AlertError(120))
		}
		// A server that reserved a ticket and installed no early keys
		// served a resumption without 0-RTT: the ticket keeps its 0-RTT.
		c.mu.Lock()
		c.releaseEarlyTicketLocked()
		c.mu.Unlock()
		return true, nil
	case tls.QUICErrorEvent:
		// crypto/tls reports a failed handshake here (Go ≥1.25) as
		// well as through HandleData's return; either way the
		// handshake is over. e.Err wraps the AlertError closeCodeFor
		// maps to the §4.8 crypto range.
		return false, fmt.Errorf("quic: TLS: %w", e.Err)
	default:
		// An event this package does not act on — a kind a newer
		// crypto/tls added, or one this end never provokes, such as the
		// request for transport parameters it sets before Start — is not
		// fatal, but it is not silent either: UnhandledTLSEvents. The two
		// session events are not of these: both ends enable them
		// (EnableSessionEvents) and both are handled above.
		c.unhandledTLSEvents.Add(1)
		return false, nil
	}
}

// idleDuration converts an announced max_idle_timeout (max_ack_delay uses
// it too) to a Duration, saturating. The field is a varint of up to 2^62-1
// milliseconds, far past what a Duration holds, and a wrapped product turns
// a peer's "practically never" into a deadline already passed. The
// saturation point is a whole number of milliseconds: appendParameters
// re-encodes the Duration in milliseconds, and a value that is not one
// (math.MaxInt64 is not) would parse back different, which
// FuzzParseParameters checks.
func idleDuration(ms uint64) time.Duration {
	const most = uint64(math.MaxInt64 / int64(time.Millisecond))
	if ms > most {
		ms = most
	}
	return time.Duration(ms) * time.Millisecond
}

// earlyWriteStillLocked reports that this end would put application data in
// a 0-RTT packet: the early write keys are in and the application space has
// none yet, which is exactly writePacketLocked's own test. Callers hold mu.
func (c *Conn) earlyWriteStillLocked() bool {
	return c.earlySealer != nil && c.spaces[spaceApplication].sealer == nil
}

// applyPeerLimitsLocked takes the peer's flow-control and stream limits as
// this end's bounds on what it may send: the connection credit, the stream
// counts, and the per-stream credit of every stream already open. Held back
// while 0-RTT packets are still being written, where the remembered ones
// apply (§7.4.1). Callers hold mu.
func (c *Conn) applyPeerLimitsLocked(p TransportParameters) {
	// Raised, never lowered, like the credit: a MAX_STREAMS read while the
	// limits were held has already moved the counts past the initial ones.
	c.raiseSendLimitLocked(&c.connSend, p.InitialMaxData)
	c.raisePeerMaxStreamsLocked(false, p.InitialMaxStreamsBidi)
	c.raisePeerMaxStreamsLocked(true, p.InitialMaxStreamsUni)
	// Streams opened before the grants arrived: the 0-RTT ones, which wrote
	// under the ticket's per-stream limit, and otherwise none in the
	// ordinary order of things, but harmless to repair. §7.4.1 names this
	// limit with the others — "A server might provide larger initial stream
	// flow control limits for streams than the remembered values that a
	// client applies when sending 0-RTT" — so it waits with them.
	for _, s := range c.streams {
		c.raiseSendLimitLocked(&s.sendQ, initialStreamSendLimit(p, s.id, c.isClient))
	}
	// Whoever raises the limits wakes what the old ones stopped: a writer
	// parked on the remembered credit has room now. Held back, the raise no
	// longer rides handlePeerParameters' own broadcast.
	c.wakeAllLocked()
}

// sendLimitsLocked is the parameter set this end's sending is bounded by:
// the peer's, or the ticket's remembered ones for as long as the peer's
// are held back behind 0-RTT packets still being written (§7.4.1,
// limitsHeld). A stream born in that window takes its credit from here, not
// from c.peerParams, which already holds the peer's values. Callers hold mu.
func (c *Conn) sendLimitsLocked() TransportParameters {
	if c.limitsHeld {
		return c.remembered
	}
	return c.peerParams
}

// handlePeerParameters validates and adopts what the peer announced. The
// checks are RFC 9000 §7.3's authentication of the handshake against the
// packets that carried it: the identifiers each side saw on the wire must be
// the ones the handshake names, or someone spliced two conversations.
func (c *Conn) handlePeerParameters(raw []byte) error {
	p, err := parseParameters(raw)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	// Every refusal below is TRANSPORT_PARAMETER_ERROR (parameterError says
	// which section names it for which check).
	if !p.hasInitialSourceCID {
		// §7.3: mandatory for both endpoints. Checked apart from the
		// comparison below: against a peer whose identifier is zero-length
		// an absent parameter compared equal to the empty identifier.
		return parameterError(fmt.Errorf("%w: the peer omitted initial_source_connection_id", ErrQUIC))
	}
	if !bytes.Equal(p.initialSourceCID, c.dcid) {
		return parameterError(fmt.Errorf("%w: the peer's initial_source_connection_id is not the identifier its packets carry", ErrQUIC))
	}
	switch {
	case c.isClient:
		if !bytes.Equal(p.originalDCID, c.initialDCID) {
			return parameterError(fmt.Errorf("%w: the server did not echo the original destination identifier", ErrQUIC))
		}
		// retry_source_connection_id binds this handshake to the Retry that
		// redirected it (RFC 9000 §7.3): present iff a Retry actually
		// happened, and then exactly the identifier that Retry carried —
		// kept in retrySCID, because c.dcid has usually already moved on to
		// the server's own identifier by the time the parameters arrive.
		if c.retried {
			if !p.hasRetrySourceCID || !bytes.Equal(p.retrySourceCID, c.retrySCID) {
				return parameterError(fmt.Errorf("%w: the server did not echo the Retry's source identifier", ErrQUIC))
			}
		} else if p.hasRetrySourceCID {
			return parameterError(fmt.Errorf("%w: retry_source_connection_id without a Retry", ErrQUIC))
		}
	// §18.2: the four server-only announcements a client must not send.
	case p.originalDCID != nil:
		return parameterError(fmt.Errorf("%w: a client sent original_destination_connection_id", ErrQUIC))
	case p.hasRetrySourceCID:
		return parameterError(fmt.Errorf("%w: a client sent retry_source_connection_id", ErrQUIC))
	case p.sawStatelessResetToken:
		return parameterError(fmt.Errorf("%w: a client sent stateless_reset_token", ErrQUIC))
	case p.sawPreferredAddress:
		return parameterError(fmt.Errorf("%w: a client sent preferred_address", ErrQUIC))
	}
	// §18.2's own bounds: above 20 and 2^14 or more are "invalid"
	// (max_udp_payload_size below 1200 is refused by the parser, which is
	// where its default is filled in too).
	if p.ackDelayExponent > 20 {
		return parameterError(fmt.Errorf("%w: ack_delay_exponent %d is over 20", ErrQUIC, p.ackDelayExponent))
	}
	if p.maxAckDelay >= 1<<14*time.Millisecond {
		return parameterError(fmt.Errorf("%w: max_ack_delay %v is over the protocol maximum", ErrQUIC, p.maxAckDelay))
	}

	c.peerParams = p
	c.hasPeerParams = true
	c.paramsRemembered = false
	if c.isClient && len(p.statelessResetToken) == 16 {
		// §10.3.1: the handshake parameter's token belongs to the peer's
		// sequence-0 identifier, exactly as a NEW_CONNECTION_ID's token
		// belongs to the identifier it rides with.
		for i := range c.peerCIDs {
			if c.peerCIDs[i].seq == 0 {
				copy(c.peerCIDs[i].token[:], p.statelessResetToken)
				c.notePeerTokenLocked(c.peerCIDs[i].token, true)
			}
		}
	}
	if c.isClient && p.preferredAddress != nil {
		// §18.2: a server that chose a zero-length identifier for itself
		// cannot offer a preferred address — nothing in its packets would
		// tell the connection apart on the new path — and a client treats
		// the offer as TRANSPORT_PARAMETER_ERROR. Refused before anything
		// of the offer is kept.
		if len(c.peerSCID) == 0 {
			return parameterError(fmt.Errorf("%w: preferred_address from a server using a zero-length connection ID", ErrQUIC))
		}
		// §5.1.1: the identifier offered with preferred_address is sequence
		// 1 of the peer's pool, token included, whether or not this end
		// ever moves there. The move itself waits for confirmation
		// (confirmLocked), as §9.6 requires.
		pa := p.preferredAddress
		c.peerCIDs = append(c.peerCIDs, peerCID{seq: 1, cid: append([]byte(nil), pa.cid...), token: pa.statelessResetToken})
		c.notePeerTokenLocked(pa.statelessResetToken, true)
		// The address is probed at 1200 bytes with no amplification
		// limit, so one nothing could answer from is not taken: loopback
		// offered by a server reached elsewhere (§21.5.6), the unspecified
		// address, a multicast group, port 0. The client stays where it is.
		if addr := pa.addrFor(c.peer); usablePreferredAddr(c.peer, addr) {
			c.preferred = addr
		}
	}
	// RFC 9000 §7.4.1: "Remembered transport parameters apply to the new
	// connection until the handshake completes and the client starts
	// sending 1-RTT packets. Once the handshake completes, the client uses
	// the transport parameters established in the handshake." A client that
	// offered 0-RTT is still writing 0-RTT packets here — the server's
	// parameters arrive in EncryptedExtensions, while this end's 1-RTT
	// write keys come only after the rest of the server's flight and this
	// client's own Finished, and writePacketLocked picks a 0-RTT packet for
	// as long as the application space has no sealer. Raised at once, the
	// limit would let stream data past the remembered one leave in a 0-RTT
	// packet. The window is open whenever the server's flight takes more than
	// one packet, which a certificate chain and §8.1's amplification limit
	// make ordinary. The raise is therefore held for the first 1-RTT
	// packet, which install does; §7.4.1 has the server's values no
	// smaller than the remembered ones, so nothing is lost by waiting.
	if c.earlyWriteStillLocked() {
		c.limitsHeld = true
	} else {
		c.applyPeerLimitsLocked(p)
	}
	// c.maxDatagram does not follow p.MaxUDPPayloadSize: the peer announces
	// what it reads, not what the *path* carries, and a datagram the path
	// swallows would be retransmitted at the same size into the same black
	// hole until the connection stalled. It bounds the search instead:
	// once the handshake is confirmed the path is probed up to
	// min(MaxDatagramSize, p.MaxUDPPayloadSize) (pmtu.go), and maxDatagram
	// rises only on a probe's acknowledgement.
	// The effective idle timeout is the smaller of the two announcements,
	// zero meaning "none" on either side (§10.1).
	peerIdle := p.MaxIdleTimeout
	switch {
	case c.idleTimeout == 0:
		c.idleTimeout = peerIdle
	case peerIdle != 0 && peerIdle < c.idleTimeout:
		c.idleTimeout = peerIdle
	}
	if c.idleTimeout != 0 {
		c.idleDeadline = time.Now().Add(c.idleTimeout)
	}
	c.wakeAllLocked()
	return nil
}

// strandedCryptoLocked is RFC 9001 §4.1.3 for the CRYPTO bytes this end
// holds itself: once TLS has provided the read keys of a level, it has
// consumed all the data of the levels below, and bytes parked there past a
// gap (reassembly.held) it never will — they reach past the end of what the
// peer had to send at that level. They are PROTOCOL_VIOLATION whether they
// parked before the keys came (install) or after (handleCrypto), and so are
// those a discard released before the read key came, which it noted
// (discardSpaceLocked). A conformant peer never sends them: a retransmission
// or a duplicate covers bytes already consumed, which fresh drops, and a
// flight reordered fills its gaps before TLS can move past it. Callers hold
// mu. The bytes crypto/tls holds unconsumed meet its own refusal instead,
// unexpected_message, which this function leaves to it.
func (c *Conn) strandedCryptoLocked() error {
	if c.strandedCrypto != nil {
		return c.strandedCrypto
	}
	top := spaceInitial
	for s := spaceApplication; s > spaceInitial; s-- {
		if c.spaces[s].opener != nil {
			top = s
			break
		}
	}
	for s := spaceInitial; s < top; s++ {
		if err := strandedCryptoErr(s, c.spaces[s].crypto.held); err != nil {
			return err
		}
	}
	return nil
}

// strandedCryptoErr is the PROTOCOL_VIOLATION of n CRYPTO bytes of space
// left parked past a gap, or nil when n is zero.
func strandedCryptoErr(space, n int) error {
	if n == 0 {
		return nil
	}
	return &transportError{
		code: transportProtocolViolation,
		err:  fmt.Errorf("%w: %d bytes of %v CRYPTO data past a gap the peer never filled, left behind by the handshake", ErrQUIC, n, levelFor(space)),
	}
}

func (c *Conn) install(l tls.QUICEncryptionLevel, suiteID uint16, secret []byte, write bool) error {
	s, err := suiteFor(suiteID)
	if err != nil {
		return err
	}
	space := spaceFor(l)
	c.mu.Lock()
	defer c.mu.Unlock()
	if write {
		sealer, err := newSealerSuite(secret, s)
		if err != nil {
			return err
		}
		if space == spaceApplication && c.isClient {
			// RFC 9001 §4.9.3: a client SHOULD discard its 0-RTT keys as
			// soon as it installs 1-RTT keys; from here everything leaves
			// in 1-RTT, retransmissions of 0-RTT data included. A 0-RTT
			// packet still gathered — built by a writer that left it for
			// the next one (writersIn > 1) — leaves first, under the keys
			// it was built for: its stream bytes are already counted as
			// sent, and only its sent record would ever send them again
			// (RFC 9000 §13.3). It leaves before the 1-RTT sealer is set,
			// in the same critical section: "once a client has installed
			// 1-RTT keys, it MUST NOT send any more 0-RTT packets" (§5.6).
			//
			// The datagram goes whatever its pending packet is: the
			// Finished, written at the Handshake level just before this
			// secret, seals the 0-RTT packet into the datagram and takes
			// its place. While the 0-RTT keys are held, one may be there.
			if c.earlySealer != nil {
				c.flushDatagramLocked()
			}
			c.earlySealer = nil
			// The verdict is in — crypto/tls reports a refusal before these
			// keys — and the streams opened from here on are 1-RTT's.
			c.earlyRefusal = nil
			c.wakeAllLocked() // a writer waiting since a refused 0-RTT (awaitSealLocked)
		}
		c.spaces[space].sealer = sealer
		if space == spaceApplication && c.limitsHeld {
			// The first 1-RTT packet can leave from here on, so the
			// server's own limits take over from the remembered ones
			// (§7.4.1, handlePeerParameters).
			c.limitsHeld = false
			c.applyPeerLimitsLocked(c.peerParams)
		}
		return nil
	}
	if space != spaceInitial {
		c.suiteIntLimit = s.intLimit
	}
	var opener *packetOpener
	if space == spaceApplication {
		// 1-RTT keys rotate (RFC 9001 §6): the opener carries the next
		// phase from the start, so the peer's first rotation costs no
		// derivation on the receive path.
		opener, err = newPhasedOpener(secret, s)
	} else {
		opener, err = newOpenerSuite(secret, s)
	}
	if err != nil {
		return err
	}
	c.spaces[space].opener = opener
	if err := c.strandedCryptoLocked(); err != nil {
		return err
	}
	held := c.deferred[space]
	c.deferred[space] = nil
	rxECN := c.rxECN
	c.mu.Unlock()
	// The keys just arrived, so whatever was waiting on them can be read
	// now — stamped with when each packet actually arrived, not with now,
	// and with the ECN mark of its own datagram, not the current one's.
	// Unlocked first: opening a packet takes the lock again.
	err = c.replayHeld(held)
	c.mu.Lock()
	if err == nil {
		c.rxECN = rxECN
	}
	return err
}
