package quic

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
	"github.com/mlagarrigue/sluice/net/quic/udp"
)

// The receive path. The rule that shapes all of it: bytes the peer has not
// proved it sent do not end the connection. Anyone can address a datagram to
// this port, so a packet that does not parse, does not authenticate, or comes
// from the wrong peer is counted and dropped (RFC 9000 §5.2, §12.2) — one
// stray or hostile datagram must cost nothing but the cycles it took to
// refuse. The rule has two regimes, each true by how the protocol is built
// rather than by a list of the functions that apply it.
//
// While the handshake rests on what an observer of the path can forge, that
// observer can make the attempt fail. RFC 9000 §21.2 admits it: such an
// attacker "can potentially send packets that will be accepted", and the
// protocol "expects that endpoints will fail to establish a connection
// rather than recovering". Four inputs are of that kind:
//
//   - an Initial packet, sealed under keys derived from a Destination
//     Connection ID that crosses the network in the clear (RFC 9001 §5.2,
//     §7): it proves only that its sender saw the first Initial. Whatever
//     connection error its frames raise ends the connection, a
//     CONNECTION_CLOSE of either type included;
//   - a Version Negotiation packet, which has no keys, the echoed identifiers
//     being its only protection (RFC 9000 §6.2, §21.2): a client that has
//     heard nothing yet abandons the attempt;
//   - a Retry packet, whose tag anyone who saw the first Initial can compute
//     (RFC 9001 §5.8). It ends nothing itself, but a forged one fails the
//     handshake it redirects: the Initial keys are derived again from the
//     identifier it names, so the real server's Initial no longer opens, and
//     the transport parameters of a server that answers do not carry the
//     retry_source_connection_id that the Retry owes (RFC 9000 §7.3);
//   - the socket's refusals, ICMP that anyone can forge: a handshake that has
//     heard no datagram yet counts handshakeRefusalLimit of them as a closed
//     port and gives up, a choice this package made.
//
// Leaving the Initial keys only shuts those inputs out. The keys go when a
// client first sends a Handshake packet and when a server first processes one
// (RFC 9001 §4.9.1); from there an Initial packet is dropped, and a Version
// Negotiation or Retry packet is discarded once the client has heard its
// server. The Handshake keys are still shared with whoever answered the first
// Initial, so until the handshake completes a forged answer can still make it
// fail: "any such tampering will cause the TLS handshake to fail" (RFC 9001
// §7).
//
// Once the handshake is complete, bytes the peer has not proved end the
// connection by two ways only, each wanted by a text: the stateless reset
// token, which the peer issued, both ends hold, and nobody else has seen (RFC
// 9000 §10.3.1, §21.2; handleStatelessReset), and the AEAD's integrity limit
// on failed authentications (RFC 9001 §6.6; openPacket). A 1-RTT packet opens
// only under keys that the two ends of the completed exchange hold, so what
// it does, a close or a violation, is the peer's doing.

// minRecvBuf is the read buffer floor, comfortably over the 1200-byte
// protocol minimum and sized for a typical Ethernet/loopback MTU.
const minRecvBuf = 2048

// recvBufSize is how large a datagram this endpoint promised the peer it can
// receive (TransportParameters.MaxUDPPayloadSize, advertised in the
// handshake), never smaller than minRecvBuf. A caller configuring a payload
// size above the floor must actually be able to read one that big: without
// this, net.PacketConn.ReadFrom silently truncates an oversized datagram, the
// truncated bytes fail parsing downstream, and the packet is dropped like any
// other malformed one — a config promise the transport quietly could not
// keep.
func (c *Conn) recvBufSize() int {
	if n := int(c.params.MaxUDPPayloadSize); n > minRecvBuf { //nolint:gosec // G115: the endpoint's own configuration, not peer input
		return n
	}
	return minRecvBuf
}

// readLoop serves the connection once the handshake is done.
func (c *Conn) readLoop() {
	if c.incoming != nil {
		c.readLoopFed()
		return
	}
	buf := make([]byte, c.recvBufSize())
	oob := make([]byte, udp.PacketInfoLen)
	// Every way out of this loop follows a close; a connection that holds
	// the closing period keeps the socket read through it from here.
	defer c.holdClosing(buf)
	readFails := 0 // consecutive transient ReadFrom errors, for the backoff
	for {
		// The socket is read under mu because [Conn.Rebind] replaces it:
		// one iteration reads one socket, and learns at the top of the
		// next that it has moved.
		c.mu.Lock()
		deadline := c.idleDeadlineLocked()
		pc, ecnOK := c.pc, c.ecnRecv
		c.mu.Unlock()
		if deadline.IsZero() {
			deadline = time.Now().Add(30 * time.Second)
		}
		if err := pc.SetReadDeadline(deadline); err != nil {
			if c.rebound(pc) {
				continue // the error belongs to a socket this end has left
			}
			c.endOnSocket(err)
			return
		}
		// Checked after arming the deadline, not before: Close wakes this
		// loop by expiring the read deadline (wakeOwnedReadLoop), and a check
		// on the other side of SetReadDeadline could overwrite that expired
		// deadline and park in ReadFrom until the idle wakeup anyway. Rebind
		// jolts the loop the same way, so the same ordering covers it.
		select {
		case <-c.closed:
			return
		default:
		}
		if c.rebound(pc) {
			continue
		}
		n, addr, ecn, err := readDatagram(pc, ecnOK, buf, oob)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) || c.rebound(pc) {
				// The idle deadline is the timer loop's to act on; the read
				// deadline only exists so this loop wakes up periodically.
				// And a socket Rebind just replaced may answer with its
				// deadline or, if the caller already closed it, ErrClosed:
				// either way it is not this connection's error any more.
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				c.endOnSocket(err)
				return
			}
			// Anything else is the socket's, not the connection's: an
			// ICMP port-unreachable can surface here (ECONNREFUSED, or
			// WSAECONNRESET on a Windows socket that reports it), and an
			// ICMP is unauthenticated — anyone can forge one, and past the
			// handshake one must not end the connection (the Listener reads
			// past the same errors). Counted, and read past; a socket that
			// keeps failing is backed off rather than spun on, and the idle
			// timeout ends the connection if nothing gets through.
			c.noteReadError()
			readFails++
			if readFails > 1 && !c.readBackoff(readFails) {
				return
			}
			continue
		}
		readFails = 0
		if err := c.processDatagram(rawDatagram{data: buf[:n], from: addr, ecn: ecn}); err != nil {
			return
		}
	}
}

// readBackoff pauses a read loop whose socket failed fails times in a row
// — 1 ms doubling to a 1 s ceiling — and reports false if the connection
// closed meanwhile.
func (c *Conn) readBackoff(fails int) bool { return readBackoff(fails, c.closed) }

// readBackoff is the pause itself, shared with the [Listener]'s read loop:
// false if stop closed meanwhile.
func readBackoff(fails int, stop <-chan struct{}) bool {
	t := time.NewTimer(min(time.Millisecond<<min(fails-2, 10), time.Second))
	defer t.Stop()
	select {
	case <-stop:
		return false
	case <-t.C:
		return true
	}
}

// processDatagram is receive followed by pump — act on what arrived, then
// send what TLS answers it with — under datagram gathering, so the ACK the
// datagram earns and the CRYPTO flight it provokes leave coalesced (§12.2)
// instead of as two 1200-byte datagrams. A non-nil return means the
// connection is already being torn down, for a reason receive or TLS gave
// (the two regimes at the head of this file; abort already sent the
// CONNECTION_CLOSE where one is owed).
func (c *Conn) processDatagram(d rawDatagram) error {
	c.mu.Lock()
	c.rxVia, c.rxECN = d.via, d.ecn
	c.gatherLocked(true)
	c.mu.Unlock()
	err := c.receive(d.data, d.from)
	var perr error
	if err == nil {
		_, perr = c.pump()
	}
	c.mu.Lock()
	c.gatherLocked(false)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if perr != nil {
		c.abort(perr)
		return perr
	}
	return nil
}

// rebound reports whether pc is no longer the connection's socket — a
// [Conn.Rebind] happened since the read loop picked it up.
func (c *Conn) rebound(pc net.PacketConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pc != pc
}

// endOnSocket ends the connection over its socket's error, as the
// socket-owning read loop meets it at either call — the deadline it arms or
// the read — or a Listener's read loop meets the close of the socket it
// shares (Listener.endOnSocket). A closed socket is named as such: the
// caller closed it under the connection, which is not a Close of the
// connection, so Err reports it, and errors.Is still finds [net.ErrClosed]
// in it. After a Close that ran first the caller may close the socket
// too: that error is not the connection's, and fail drops it — Err
// stays nil after this end closed the connection.
func (c *Conn) endOnSocket(err error) {
	if errors.Is(err, net.ErrClosed) {
		err = fmt.Errorf("quic: the socket was closed under the connection: %w", err)
	}
	c.fail(err)
	_ = c.Close()
}

// readLoopFed is readLoop for a [Listener]-managed connection: the listener
// owns the shared socket and pushes this connection's datagrams onto
// c.incoming instead, since every connection reading the same net.PacketConn
// directly would race the others for its bytes. Everything past "where did
// these bytes come from" — receive, pump, the idle deadline's wake-up
// cadence — is identical to the socket-owning readLoop above.
func (c *Conn) readLoopFed() {
	defer close(c.fedDone)
	// One timer for the loop's life, re-armed per round: a fresh one per
	// datagram would be three allocations on the receive path. Go ≥1.23
	// timers need no drain before Reset.
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-c.closed:
			return
		default:
		}
		c.mu.Lock()
		deadline := c.idleDeadlineLocked()
		c.mu.Unlock()
		if deadline.IsZero() {
			deadline = time.Now().Add(30 * time.Second)
		}
		wait := max(time.Until(deadline), 0)
		timer.Reset(wait)
		select {
		case <-c.closed:
			return
		case d, ok := <-c.incoming:
			if !ok {
				_ = c.Close()
				return
			}
			if err := c.processDatagram(d); err != nil {
				return
			}
		case <-timer.C:
			// The idle deadline is the timer loop's to act on; this only
			// exists so the loop wakes up periodically to recheck it.
		}
	}
}

// receive parses every packet in a datagram, opens what it has keys for, and
// acts on the frames. from is the datagram's sender.
//
// The return is nil for what the peer has not proved it sent, with the
// exceptions the two regimes at the head of this file list. A non-nil
// return means the connection is already being torn down.
func (c *Conn) receive(datagram []byte, from net.Addr) error {
	return c.receiveAt(datagram, from, time.Now())
}

// receiveAt is receive with the arrival time explicit, so a packet replayed
// from the deferred queue keeps the moment it actually reached this endpoint:
// the ACK delay reported back and the round-trip samples taken from its ACKs
// must not include time it spent parked waiting for keys (RFC 9000 §13.2.5,
// RFC 9002 §5.3).
//
// A datagram is read in steps, each its own method: whether its sender may be
// heard at all (admitSource), then for each packet coalesced in it the header
// and the keys it names (readHeader), the open (openPacket), what the open
// says about keys and identifiers (afterOpen), and the frames
// (processPacket). Each step says what becomes of the packet: read on, skip
// to the next one, or stop the datagram there.
func (c *Conn) receiveAt(datagram []byte, from net.Addr, now time.Time) error {
	read, limited := c.admitSource(datagram, from)
	if !read {
		return nil
	}
	if limited {
		// RFC 9002 §6.2.2.1: "When the server receives a datagram from the
		// client, the amplification limit is increased and the server
		// resets the PTO timer" — any datagram, one whose packets are all
		// discarded included: processPacket kicks the timer for the others
		// only. Once the datagram is read, so that an acknowledgement in it
		// is taken before a probe is sent for want of one. A whole pass,
		// and not only an earlier deadline: it also sends the
		// acknowledgement the spent budget withheld, which has none
		// (ackTracker.rearm).
		defer c.wakeTimer()
	}
	datagramLen := len(datagram)
	// RFC 9000 §12.2: every packet coalesced into a datagram names the
	// destination identifier of the first one; a later packet naming
	// another is ignored — that packet alone, the rest of the datagram
	// is still read. Checked on the plaintext header, before any key is
	// tried, so a forgery coalesced behind a genuine packet costs no open.
	var datagramDCID []byte
	var pkt rxPacket
	for len(datagram) > 0 {
		verdict, err := c.readHeader(&pkt, datagram, datagramLen, &datagramDCID)
		switch verdict {
		case rxStop:
			return err
		case rxSkip:
			datagram = pkt.rest
			continue
		}
		verdict, err = c.openPacket(&pkt, now)
		switch verdict {
		case rxStop:
			return err
		case rxSkip:
			datagram = pkt.rest
			continue
		}
		verdict, err = c.afterOpen(&pkt, now)
		switch verdict {
		case rxStop:
			return err
		case rxSkip:
			datagram = pkt.rest
			continue
		}
		if err := c.processPacket(pkt.space, pkt.early, pkt.pn, pkt.payload, now); err != nil {
			return err
		}
		// The packet may have ended the connection — the peer's
		// CONNECTION_CLOSE closes it once the packet's frames are done. What
		// follows in the datagram is dropped, not acted on: its frames would
		// open streams and deliver bytes on a connection that is over.
		select {
		case <-c.closed:
			return nil
		default:
		}
		datagram = pkt.rest
	}
	return nil
}

// rxPacket is one packet of a datagram once its header is read, and once
// opened: what the steps of receiveAt hand each other.
type rxPacket struct {
	space    int
	early    bool // a 0-RTT packet, read with earlyOpener
	pnOffset int
	peerSCID []byte
	raw      []byte
	rest     []byte // what follows the packet in the datagram

	// Set by openPacket: the keys that opened the packet, which phase of
	// them, and what they opened.
	opener  *packetOpener
	used    keyUse
	pn      uint64
	payload []byte
}

// rxVerdict is what a step of receiveAt decided for the packet.
type rxVerdict uint8

const (
	rxRead rxVerdict = iota // go on with this packet
	rxSkip                  // drop this packet, read the next one
	rxStop                  // drop the rest of the datagram, with the step's error
)

// admitSource decides whether a datagram from this sender is read at all,
// counts its bytes for the amplification limit, and resets the per-datagram
// receive state.
func (c *Conn) admitSource(datagram []byte, from net.Addr) (read, limited bool) {
	c.mu.Lock()
	fromPeer := from == nil || sameAddr(from, c.peer)
	if !fromPeer && c.isClient && (c.probesPreferredLocked(from) || sameAddr(from, c.handshakePeer)) {
		// The two other addresses a client listens to; what arrives from
		// either is authenticated like anything else. The server's
		// preferred address while this end is probing it (§9.6.2): the
		// PATH_RESPONSE it should carry is what completes the move. And,
		// once there, the address of the handshake, which the server "MUST"
		// go on sending from "until it receives a non-probing packet from
		// the client at its preferred address and until the server has
		// validated the new path". The client is told of neither event, a
		// datagram sent before them may come late, and a server may have to
		// return there (§9.3.2): the address is read for as long as the
		// connection lasts.
		fromPeer = true
	}
	if !fromPeer {
		// A new source address is only ever meaningful as the opening of a
		// server-side migration (RFC 9000 §9), and migration is 1-RTT
		// business on a confirmed handshake: a client never follows anyone
		// (servers do not migrate, and the preferred address it probes is
		// admitted above), a pre-confirmation change is a spoof signal, and a
		// long-header packet from elsewhere is a stray. All of those are
		// counted and dropped, as a packet that proves nothing is.
		if c.isClient || !c.handshakeConfirmed || len(datagram) == 0 || datagram[0]&0x80 != 0 {
			c.discarded++
			c.mu.Unlock()
			return false, false
		}
	}
	// A datagram is counted once, when it arrives. A packet held for keys
	// that were not in yet — 0-RTT before the early secret, Handshake or
	// 1-RTT before theirs — comes back through here when the keys land
	// (releaseEarly, install), and counting it again would grow the §8.1
	// allowance by three times the replayed bytes while the client's
	// address is still unvalidated: 36 bytes received counted as 72, on
	// every connection whose client coalesces its 0-RTT with its Initial,
	// which is the ordinary way to send it.
	if !c.rxReplay {
		if c.amplActive && fromPeer {
			// RFC 9000 §8.1 counts raw bytes received from the peer's
			// address, authenticated or not — a datagram that fails to
			// parse still proves nothing about whether *this* end was
			// tricked into answering it, which is the only thing the limit
			// defends against. Bytes from any other address count on
			// arrival too, apart, in offPath: what answers that address
			// before anything validates it is bounded by them.
			c.amplRecv += int64(len(datagram))
			limited = true
		}
		if !fromPeer {
			if c.offPath.addr == nil || !sameAddr(c.offPath.addr, from) {
				c.offPath.addr, c.offPath.recv, c.offPath.sent = from, 0, 0
			}
			c.offPath.recv += int64(len(datagram))
		}
	}
	c.rxFrom = from
	c.rxDatagramLen = len(datagram)
	c.rxLocalCIDSeq = 0
	c.rxHighest = false
	c.rxStaleCrypto = false
	c.mu.Unlock()
	return true, limited
}

// readHeader reads the header of the packet datagram starts with and decides,
// before any key is tried, whether it is one to open: its type, the space
// its keys belong to, and the identifiers it names. datagramDCID is the
// identifier the datagram's first packet named, set by the first call. pkt
// is filled in place, one packet after another, rather than returned: a
// packet is a hundred bytes, and copying it per packet showed on the
// receive benchmarks.
func (c *Conn) readHeader(pkt *rxPacket, datagram []byte, datagramLen int, datagramDCID *[]byte) (rxVerdict, error) {
	if datagram[0] == 0 {
		// Datagram padding: PADDING frames fill the *packet*, but a peer
		// may also pad the datagram itself with zeros, and zeros never
		// begin a QUIC packet.
		if !allZero(datagram) {
			c.noteDiscard()
		}
		return rxStop, nil
	}
	if datagram[0]&0x80 == 0 {
		return c.readShortHeader(pkt, datagram, *datagramDCID)
	}
	if len(datagram) >= 5 && datagram[1]|datagram[2]|datagram[3]|datagram[4] == 0 {
		c.handleVersionNegotiation(datagram)
		return rxStop, nil
	}
	h, after, err := parseLongHeader(datagram)
	if err != nil {
		c.noteDiscard()
		return rxStop, nil //nolint:nilerr // RFC 9000 §12.2: an unparseable packet is dropped, not fatal
	}
	pkt.rest = after
	if *datagramDCID == nil {
		*datagramDCID = h.DCID
	} else if !bytes.Equal(h.DCID, *datagramDCID) {
		c.noteDiscard()
		return rxSkip, nil
	}
	pkt.peerSCID, pkt.raw, pkt.pnOffset, pkt.early = h.SCID, h.Raw, h.PNOffset, false
	switch h.Type {
	case packetInitial:
		// §17.2.2: only clients send tokens; a server's Initial must
		// carry a zero-length token field, and one that does not is
		// discarded (the MUST offers discard or PROTOCOL_VIOLATION —
		// discarding keeps this refusal from ending the connection,
		// same as every other one here).
		if c.isClient && len(h.Token) > 0 {
			c.noteDiscard()
			return rxSkip, nil
		}
		// §14.1: a server discards an Initial carried in a
		// datagram under 1200 bytes, on this path as on a
		// Listener's first one — a real client pads every one of
		// them, and answering a short forgery amplifies it toward
		// whoever its source address names. The Initial alone is
		// discarded; a packet coalesced after it is still read.
		if !c.isClient && datagramLen < 1200 {
			c.noteDiscard()
			return rxSkip, nil
		}
		pkt.space = spaceInitial
	case packetHandshake:
		pkt.space = spaceHandshake
	case packetRetry:
		c.handleRetry(h)
		return rxStop, nil
	default:
		// 0-RTT (the only long type left, §17.2): a client's early
		// data, read on a server whose listener accepted it, in the
		// application space it shares with 1-RTT (§12.3). A client
		// never receives one — a server does not send 0-RTT — and
		// drops it.
		if c.isClient {
			c.noteDiscard()
			return rxSkip, nil
		}
		pkt.space, pkt.early = spaceApplication, true
	}
	// A client's 0-RTT names the identifier its Initial named
	// until the server's first packet tells it another, so it is
	// checked by the Initial's rule.
	dcidSpace := pkt.space
	if pkt.early {
		dcidSpace = spaceInitial
	}
	if !c.expectedDCID(h.DCID, dcidSpace) {
		c.noteDiscard()
		return rxSkip, nil
	}
	return rxRead, nil
}

// readShortHeader is readHeader for a 1-RTT packet, which closes its
// datagram: nothing follows a short header.
func (c *Conn) readShortHeader(pkt *rxPacket, datagram, datagramDCID []byte) (rxVerdict, error) {
	// Every identifier this end issues is listenerCIDLen bytes —
	// the invariant that lets the length be known before knowing
	// which identifier it is.
	h, err := parseShortHeader(datagram, len(c.scid))
	if err != nil {
		c.noteDiscard()
		return rxStop, nil //nolint:nilerr // RFC 9000 §12.2: an unparseable packet is dropped, not fatal
	}
	if datagramDCID != nil && !bytes.Equal(h.DCID, datagramDCID) {
		c.noteDiscard()
		return rxStop, nil
	}
	seq, ok := c.localCIDSeqFor(h.DCID)
	if !ok {
		// A short datagram naming no identifier of this end's is
		// either noise or the peer's stateless reset (§10.3.1): a
		// reset is built to look exactly like this, found only by
		// its trailing token.
		if c.isStatelessReset(datagram) {
			return rxStop, c.handleStatelessReset()
		}
		c.noteDiscard()
		return rxStop, nil
	}
	c.mu.Lock()
	c.rxLocalCIDSeq = seq
	c.mu.Unlock()
	pkt.space, pkt.early, pkt.peerSCID, pkt.raw, pkt.pnOffset, pkt.rest = spaceApplication, false, nil, h.Raw, h.PNOffset, nil
	return rxRead, nil
}

// openPacket finds the keys for pkt and opens it: held for later when its
// keys have not arrived, dropped when they are gone, refused when it does not
// authenticate — which past the AEAD's integrity limit ends the connection.
func (c *Conn) openPacket(pkt *rxPacket, now time.Time) (rxVerdict, error) {
	c.mu.Lock()
	sp := &c.spaces[pkt.space]
	if pkt.space == spaceApplication && !c.ku.dropPrevAt.IsZero() && !now.Before(c.ku.dropPrevAt) {
		// RFC 9001 §6.5: the previous phase's read keys outlived their
		// three probe timeouts; a straggler under them is lost now.
		sp.opener = sp.opener.withoutPrevious()
		c.ku.dropPrevAt = time.Time{}
	}
	opener, largest, discarded := sp.opener, sp.largest, sp.discarded
	if pkt.early {
		opener = c.earlyOpener
		if opener == nil && !c.earlyOver() && c.early != nil {
			// Before the early secret: the ClientHello that carries it
			// may be in this very datagram, ahead of this packet, and
			// crypto/tls reads it only once the datagram is through.
			// Only on a server that admits 0-RTT (c.early): on any other
			// the secret never comes, and a packet kept would wait for
			// nothing until the connection ended.
			if len(c.deferredEarly) < 16 {
				c.deferredEarly = append(c.deferredEarly, deferredPacket{
					raw:  append([]byte(nil), pkt.raw...),
					at:   now,
					ecn:  c.rxECN,
					from: c.rxFrom,
					via:  c.rxVia,
				})
			}
			c.mu.Unlock()
			return rxSkip, nil
		}
		// No early secret and none coming: 0-RTT refused, never
		// admitted by this end, or its keys already dropped. Not one of these packets is read (RFC 9001
		// §4.6.2), and a reordered one is resent by the client in
		// 1-RTT.
		discarded = discarded || opener == nil
	}
	c.mu.Unlock()
	if discarded {
		return rxSkip, nil
	}
	if opener == nil {
		// The keys for this level have not arrived yet. Held rather than
		// dropped: a peer that finishes its handshake and writes at once
		// hits this every time rather than rarely (RFC 9001 §5.7).
		c.mu.Lock()
		if len(c.deferred[pkt.space]) < 16 {
			c.deferred[pkt.space] = append(c.deferred[pkt.space], deferredPacket{
				raw:  append([]byte(nil), pkt.raw...),
				at:   now,
				ecn:  c.rxECN,
				from: c.rxFrom,
				via:  c.rxVia,
			})
		}
		c.mu.Unlock()
		return rxSkip, nil
	}
	payload, pn, used, err := opener.openPhased(pkt.raw, pkt.pnOffset, largest)
	if err == nil {
		pkt.opener, pkt.used, pkt.pn, pkt.payload = opener, used, pn, payload
		return rxRead, nil
	}
	// A transportError is the one refusal of a packet that did
	// authenticate (reserved bits, §17.2): the peer's own
	// violation, ended as one. Everything below is bytes nobody
	// proved they sent.
	if te, ok := errors.AsType[*transportError](err); ok {
		c.abort(te)
		return rxStop, te
	}
	// A datagram that names this connection but does not
	// authenticate can still be the peer's stateless reset: a
	// resetting peer may reuse the identifier it was sent (§10.3).
	if pkt.space == spaceApplication && c.isStatelessReset(pkt.raw) {
		return rxStop, c.handleStatelessReset()
	}
	// Failed authentication: anyone can send these bytes.
	c.mu.Lock()
	c.discarded++
	c.failedOpens++
	limit := c.suiteIntLimit
	if limit == 0 {
		limit = opener.k.intLimit
	}
	overIntegrity := c.failedOpens >= limit
	c.mu.Unlock()
	if overIntegrity {
		// RFC 9001 §6.6: the failed opens are counted over the whole
		// connection, every level and key together, and past the
		// integrity limit of the selected AEAD the bound is worn out.
		// That AEAD is the negotiated suite's from the moment the
		// Handshake read keys are installed (suiteIntLimit), whatever key
		// refused the packet: an Initial's too, though it is AES-128-GCM
		// under any suite. Until then it is the limit of the key that
		// refused the packet, the Initial's, or the early key's on a
		// server that accepts 0-RTT, which is the selected suite's as well.
		// Here forgeries, counted and nothing more, end the connection,
		// because tolerating more would erode the AEAD's integrity bound.
		// It is one of the two ways bytes the peer has not proved end a
		// connection once its handshake is complete, and the only one that
		// needs nothing but their number (the other is the stateless reset
		// token; see the head of this file). Closed with AEAD_LIMIT_REACHED,
		// the way §6.6 recommends, rather than falling silent: the same
		// reading as send.go's confidentiality limit.
		err := &transportError{
			code: transportAEADLimitReached,
			err:  fmt.Errorf("%w: the connection refused its %d forged packets", ErrQUIC, limit),
		}
		c.abort(err)
		return rxStop, err
	}
	return rxSkip, nil
}

// afterOpen acts on what an authenticated packet's open says before its
// frames are read: the source identifier it pins, and the key phase it was
// read under.
func (c *Conn) afterOpen(pkt *rxPacket, now time.Time) (rxVerdict, error) {
	opener, pn, used := pkt.opener, pkt.pn, pkt.used
	if pkt.peerSCID != nil && !c.pinPeerSCID(pkt.peerSCID) {
		// RFC 9000 §7.2: a long-header packet under another source
		// identifier than the one pinned is discarded — authenticated
		// or not, since Initial keys are public and a Handshake packet
		// that changes it is the peer's own fault. Nothing in it is
		// acted on and no acknowledgement is owed for it.
		c.noteDiscard()
		return rxSkip, nil
	}
	if pkt.space == spaceApplication && used != usedNext {
		// A number read under the current keys bounds what the previous
		// keys may still open (RFC 9001 §6.5), and must not fall below one
		// older keys protected (§6.4, noteCurrentPN).
		var err error
		c.mu.Lock()
		if c.spaces[pkt.space].opener == opener {
			if used == usedCurrent {
				err = opener.noteCurrentPN(pn)
			} else {
				opener.notePreviousPN(pn)
			}
		}
		c.mu.Unlock()
		if err != nil {
			c.abort(err)
			return rxStop, err
		}
	}
	if used == usedNext {
		// The peer moved to the next key phase (RFC 9001 §6.2): the
		// read keys follow, and the send keys with them unless this end
		// is the one that moved first.
		c.mu.Lock()
		err := c.onKeyPhaseOpenedLocked(opener, pn, now)
		c.mu.Unlock()
		if err != nil {
			c.abort(err)
			return rxStop, err
		}
	}
	return rxRead, nil
}

// earlyOver reports, under mu, that no early secret will come: the 1-RTT
// read keys are in, so the handshake read the ClientHello long ago and
// crypto/tls would have handed the secret over by now. Before that, a 0-RTT
// packet may be ahead of its keys.
func (c *Conn) earlyOver() bool {
	return c.spaces[spaceApplication].opener != nil
}

// processPacket acts on one authenticated packet. now is when the packet
// arrived — for a packet replayed off the deferred queue, that is when it was
// first received, not when the keys finally let it be read.
func (c *Conn) processPacket(space int, early bool, pn uint64, payload []byte, now time.Time) error {
	c.mu.Lock()
	sp := &c.spaces[space]
	if space == spaceApplication && !early && (c.earlyOpener != nil || c.deferredEarly != nil) {
		// RFC 9001 §4.9.3: a server MAY drop its 0-RTT keys at the first
		// 1-RTT packet that authenticates; a 0-RTT packet reordered
		// behind it is resent by the client in 1-RTT. The packets held
		// for an early secret go with them — also when it never came,
		// the 0-RTT refused: nothing else would ever read or free them.
		c.earlyOpener, c.deferredEarly = nil, nil
	}
	if !sp.ack.record(pn, now) {
		// A duplicate: already processed, or forgotten. Processing it again
		// would double-deliver.
		c.mu.Unlock()
		return nil
	}
	if cp := c.rxECN; cp != ecnNotECT {
		// §13.4.1: counted once per QUIC packet processed, in its own
		// space; coalesced packets share one IP header and each count.
		sp.ack.ecn[cp]++
		c.ecnReceived[cp]++
	}
	if pn > sp.largest {
		sp.largest = pn
	}
	// Whether this packet is the newest yet received gates the §9.3
	// migration decision: only the highest-numbered non-probing packet may
	// move the path, so a straggler from an abandoned address cannot drag
	// it backwards.
	c.rxHighest = pn == sp.largest
	// Recorded only once the packet authenticated: the identifier a peer
	// sends under is what tells this end it has consumed a spare.
	if space == spaceApplication {
		c.peerLocalSeq = max(c.peerLocalSeq, c.rxLocalCIDSeq)
		for i := range c.localCIDs {
			if c.localCIDs[i].seq == c.rxLocalCIDSeq {
				c.localCIDs[i].used = true
			}
		}
	}
	if c.idleTimeout != 0 {
		// Never backwards: a deferred packet's arrival time can predate a
		// deadline a later packet already set.
		if d := now.Add(c.idleTimeout); d.After(c.idleDeadline) {
			c.idleDeadline = d
		}
	}
	// A packet was received and processed, so the next ack-eliciting send may
	// restart the idle timer again (§10.1).
	c.elicitingSinceRecv = false
	c.armKeepAliveLocked(now)
	// A server that authenticates a Handshake packet is done with Initial
	// keys (RFC 9001 §4.9.1).
	if space == spaceHandshake && !c.isClient {
		c.discardSpaceLocked(spaceInitial)
		// RFC 9000 §8.1: decrypting a Handshake-level packet from the peer
		// is itself address validation — only the real recipient of this
		// end's Initial response could have the keys to produce one. The
		// anti-amplification limit stops mattering from here.
		c.amplActive = false
		c.extendHandshakeLocked()
	}
	c.mu.Unlock()

	if err := c.framesIn(space, early, payload, now); err != nil {
		c.abort(err)
		return err
	}

	c.mu.Lock()
	// After the frames, not before: the ACK this very packet carries may be
	// the one that empties the record.
	if err := c.recordFullLocked(); err != nil {
		c.mu.Unlock()
		c.abort(err)
		return err
	}
	if c.rxStaleCrypto {
		c.rxStaleCrypto = false
		c.resendEarlyLocked()
	}
	c.flushAcksLocked(now)
	c.retransmitLocked()
	// Control frames queued while processing — grants, mostly — usually ride
	// the next data packet; when there is none coming they must not wait for
	// one, because the peer may be blocked on exactly this credit.
	c.flushControlLocked()
	c.kickTimer()
	c.mu.Unlock()
	return nil
}

// expectedDCID says whether an incoming long-header packet is addressed to
// this connection. A server keeps accepting the client's original choice on
// Initial packets — the client uses it until the server's first answer
// arrives (§7.2) — and, when its [Listener] redirected the client through a
// Retry, the identifier that Retry handed out: a post-Retry client
// addresses its Initials there, not to the original choice and not yet to
// this connection's own scid.
func (c *Conn) expectedDCID(dcid []byte, space int) bool {
	if bytes.Equal(dcid, c.scid) {
		return true
	}
	if !c.isClient && space == spaceInitial {
		if bytes.Equal(dcid, c.odcid) {
			return true
		}
		if len(c.params.retrySourceCID) > 0 && bytes.Equal(dcid, c.params.retrySourceCID) {
			return true
		}
	}
	// Any other identifier this end issued, the preferred_address one
	// first of all: it is sequence 1 of the pool (§5.1.1) and a client may
	// name it from the moment it reads the transport parameters — before
	// its Handshake flight completes, as quic-go does, and on whichever
	// path it is using. Refusing it here stalled every such handshake
	// until the server's deadline closed the connection.
	_, ok := c.localCIDSeqFor(dcid)
	return ok
}

// isStatelessResetFrom is isStatelessReset for a datagram that reached the
// listener rather than this connection: §10.3.1 compares the tail against
// "all stateless reset tokens associated with the remote address on which
// the datagram was received", so a connection whose peer is somewhere else
// is not compared at all. The listener's unroutable path is the only caller,
// and it asks only the connections its index files under that address.
func (c *Conn) isStatelessResetFrom(datagram []byte, from net.Addr) bool {
	c.mu.Lock()
	elsewhere := !sameAddr(from, c.peer)
	c.mu.Unlock()
	if elsewhere {
		return false
	}
	return c.isStatelessReset(datagram)
}

// isStatelessReset reports whether a datagram that failed to route or to
// authenticate ends in a stateless reset token the peer announced for one
// of its identifiers (RFC 9000 §10.3.1) — via the handshake's
// stateless_reset_token parameter or a NEW_CONNECTION_ID frame. Token
// comparison is constant-time; an unannounced (all-zero) slot never
// matches, so noise cannot probe for it.
func (c *Conn) isStatelessReset(datagram []byte) bool {
	if len(datagram) < 21 { // §10.3: a reset is at least 21 bytes
		return false
	}
	tail := datagram[len(datagram)-16:]
	var zero [16]byte
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.peerCIDs {
		t := &c.peerCIDs[i]
		// §10.3.1: only the tokens of identifiers this end has used — a
		// reset answers a packet, and a packet named one of those. The
		// preferred_address identifier and the NEW_CONNECTION_IDs still in
		// reserve carry tokens too, which the section says not to compare.
		if t.token == zero || !t.used {
			continue
		}
		if subtle.ConstantTimeCompare(tail, t.token[:]) == 1 {
			return true
		}
	}
	return false
}

// handleStatelessReset ends the connection the way §10.3.1 asks: silently,
// through the draining period.
// The token is one the peer issued and this end kept (RFC 9000 §10.3.1,
// §21.2), so a datagram that ends in it comes, by that secret, from an
// endpoint that once owned this connection and has no state left for it:
// there are no keys on the other side to read a CONNECTION_CLOSE with, and
// nothing to wait for.
func (c *Conn) handleStatelessReset() error {
	c.fail(ErrStatelessReset)
	c.mu.Lock()
	c.closeSent = true      // suppress the CONNECTION_CLOSE a Close would send
	c.enterDrainingLocked() // §10.3.1: "MUST enter the draining period"
	c.mu.Unlock()
	_ = c.Close()
	return ErrStatelessReset
}

// pinPeerSCID pins the connection identifier the peer chose, from the first
// authenticated long-header packet it sent, and reports whether a later
// long-header packet repeats it (RFC 9000 §7.2). A server pinned it at
// construction, from the client's first Initial; a client pins it here and
// addresses everything it sends from now on to it.
func (c *Conn) pinPeerSCID(scid []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peerCIDSet {
		return bytes.Equal(scid, c.peerSCID)
	}
	c.peerCIDSet = true
	c.peerSCID = append([]byte(nil), scid...)
	c.setDCIDLocked(c.peerSCID)
	// Sequence 0 of the peer's identifier pool is the one its first
	// packet carried (§5.1.1); NEW_CONNECTION_ID adds the rest.
	c.peerCIDs = []peerCID{{seq: 0, cid: c.dcid, used: true}}
	c.currentPeerSeq = 0
	return true
}

// handleVersionNegotiation acts on a version-negotiation packet: a client
// that has not yet heard from the server learns the server does not speak
// version 1. One that lists version 1 anyway is lying — a real server only
// lists what it would have answered — and one whose identifiers do not echo
// this connection's is not answering this connection. Both are dropped
// (§6.2).
func (c *Conn) handleVersionNegotiation(datagram []byte) {
	if !c.isClient {
		c.noteDiscard()
		return
	}
	c.mu.Lock()
	// §6.2: discarded once any other packet has been processed — a Retry
	// is one (it is authenticated by its tag, and the identifiers a
	// Version Negotiation has to echo are the ones every observer of the
	// path saw in the first flight). peerCIDSet alone would miss the
	// Retry, and a replayed first flight could end a retried handshake.
	heardPeer := c.peerCIDSet || c.retried
	initialDCID := c.initialDCID
	c.mu.Unlock()
	if heardPeer {
		c.noteDiscard()
		return
	}
	b := datagram[5:]
	dcid, b, err := connectionID(b)
	if err != nil {
		c.noteDiscard()
		return
	}
	scid, b, err := connectionID(b)
	if err != nil || !bytes.Equal(dcid, c.scid) || !bytes.Equal(scid, initialDCID) {
		c.noteDiscard()
		return
	}
	// RFC 8999 §6: a packet with no Supported Version field, or with a
	// truncated one, is ignored whole — not read up to the truncation and
	// then judged, which closed the connection on an empty list.
	if len(b) == 0 || len(b)%4 != 0 {
		c.noteDiscard()
		return
	}
	for len(b) >= 4 {
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		if v == version1 {
			c.noteDiscard()
			return
		}
		b = b[4:]
	}
	c.fail(ErrVersionNegotiation)
	_ = c.Close()
}

// retryTokenFits reports whether a Retry's token is one this client can
// repeat in every Initial packet it sends from here on (RFC 9000 §8.1.2):
// not empty (§17.2.5.2), and leaving, with its length field, at least
// minRetryCryptoRoom bytes of the room an Initial has for handshake data
// (maxStreamChunk) — 1034 bytes of token at a 1200-byte datagram. RFC 9000
// sets no bound and §17.2.5.3 expects the client to need several Initial
// packets for a long one: sendCrypto and fitFrames cut the ClientHello into
// as many as the room left asks. A server's token is a few dozen bytes to a
// few hundred (this package's own, appendRetryToken, is at most 114: an
// eight-byte time, the address's digest, two identifiers and the MAC). Past the bound no Initial could carry the
// token beside a useful CRYPTO fragment: from 1134 bytes at a 1200-byte
// datagram, not one CRYPTO byte. Callers hold mu.
func (c *Conn) retryTokenFits(token []byte) bool {
	return len(token) > 0 && varintBytes(uint64(len(token)))+len(token) <= c.maxStreamChunk()-minRetryCryptoRoom
}

// minRetryCryptoRoom is the CRYPTO data an Initial keeps beside the longest
// Retry token retryTokenFits takes: a ClientHello of 1500 bytes, one with a
// post-quantum key share, then goes in fifteen Initial packets.
const minRetryCryptoRoom = 100

// handleRetry acts on a Retry packet (§17.2.5): re-derive the Initial keys
// from the server's new identifier, remember the token, and let loss
// recovery resend the ClientHello under them. At most one Retry is honoured,
// and only before any packet from the server has authenticated — afterwards
// a Retry can only be an attacker, because a real server that answered has
// chosen not to retry (RFC 9001 §5.8 is what makes the tag check meaningful).
func (c *Conn) handleRetry(h longHeader) {
	c.mu.Lock()
	// §17.2.5.1: a Retry whose source identifier echoes the Initial's
	// destination is discarded — it would re-derive the very keys it asks
	// to replace. So is one whose destination is not the Source Connection
	// ID the Initial carried: it answers some other connection. So is one
	// whose token the Initial cannot carry beside the handshake (retryTokenFits).
	// Discarded, not consumed: a later, well-formed Retry is still honoured.
	if !c.isClient || c.retried || c.peerCIDSet || !c.retryTokenFits(h.Token) || bytes.Equal(h.SCID, c.initialDCID) || !bytes.Equal(h.DCID, c.scid) {
		c.mu.Unlock()
		c.noteDiscard()
		return
	}
	odcid := c.initialDCID
	c.mu.Unlock()

	if !verifyRetryTag(odcid, h.Raw) {
		c.noteDiscard()
		return
	}

	c.mu.Lock()
	c.retried = true
	c.retryToken = append([]byte(nil), h.Token...)
	// What is still gathered does not leave under the identifier the Retry
	// replaces: a server that sent a Retry keeps no state for it, and §7.2
	// has the client use the new identifier "for subsequent packets,
	// including any 0-RTT packets". The gathered datagram is given up, its
	// pending packet back to the queue the loop below feeds, the packets
	// sealed into it recorded as sent for that loop to take back with the
	// others.
	c.dropDatagramLocked()
	c.setDCIDLocked(append([]byte(nil), h.SCID...))
	c.retrySCID = c.dcid // pinPeerSCID will move dcid on; this must not move with it
	// The Initial packets and the 0-RTT ones both go again (§17.2.5.3: the
	// 0-RTT data "will most likely be retransmitted on receiving a Retry
	// packet"), under their next packet numbers, never the same ones: a
	// server that answers with a Retry keeps no state, so whatever 0-RTT
	// reached it before was dropped with the Initial it came beside. Only
	// the application space's packets can be 0-RTT here — no 1-RTT key
	// exists before the server's first authenticated packet, and a Retry
	// after that is discarded above.
	//
	// What leaving the 0-RTT ones out would cost: their bytes would stay in
	// flight and never be acknowledged, so the window the restarted
	// handshake has left would be the Initial packets' share of it; and the
	// payloads would wait for a loss that no ACK can declare before the
	// 1-RTT keys, and then leave in 1-RTT. lsquic's server answers with a
	// Retry a ClientHello it holds only part of when it first looks at the
	// connection (a post-quantum key share makes one span two Initial
	// packets): 34 requests sent in 0-RTT would go again in 1-RTT after the
	// handshake, 9868 bytes of 1-RTT where the interop runner allows 5000.
	for _, space := range []int{spaceInitial, spaceApplication} {
		sp := &c.spaces[space]
		payloads, inFlight := sp.sent.takeAll()
		sp.retrans.pushLast(nil, payloads...)
		c.cc.onLifted(inFlight)
	}
	// RFC 9002 §6.3: a Retry resets congestion control and loss recovery
	// state, pending timers included. The backoff is part of it: a probe
	// timeout that fired before the Retry must not double the first PTO of
	// the connection that restarts here, which has no RTT sample yet. So is
	// the pacer's bucket (§7.7), which the first flight emptied and which
	// refills at the initial window over the default 333 ms round trip:
	// left as it was, the flight that goes again here would trickle out
	// over most of that, and the 0-RTT payloads still queued when the
	// 1-RTT keys arrive would leave in 1-RTT after all.
	c.ptoCount = 0
	c.pacer.last = time.Time{}
	c.mu.Unlock()

	// New identifier, new Initial secrets (RFC 9001 §5.2).
	if err := c.installInitial(h.SCID); err != nil {
		c.abort(err)
		return
	}
	c.mu.Lock()
	c.retransmitLocked()
	c.mu.Unlock()
}

// recordFullLocked is the connection error owed once a send found the
// application space's sent record at its bound (maxTrackedPackets): the
// peer acknowledged none of as many ack-eliciting packets, which RFC 9000
// §13.2.1 has it acknowledge within max_ack_delay. Asked once each of the
// peer's packets is processed, the point where a connection error already
// closes the connection — after its frames, so that the acknowledgement
// it carries counts: a record back under its bound owes nothing. Callers
// hold mu.
func (c *Conn) recordFullLocked() error {
	if !c.recordFull {
		return nil
	}
	if c.trackedLocked() < c.spaces[spaceApplication].sent.bound() {
		c.recordFull = false // the packet just read acknowledged some
		return nil
	}
	return &transportError{
		code: transportProtocolViolation,
		err:  fmt.Errorf("%w: the peer acknowledged none of %d packets", ErrQUIC, c.spaces[spaceApplication].sent.bound()),
	}
}

// maxKeptFrames is the most frames a frame scratch keeps between packets
// for good: past any packet ordinary traffic sends, far under what a packet
// of PINGs holds.
const maxKeptFrames = 64

// keepDenseFor is how many packets a frame scratch grown past maxKeptFrames
// is kept after the last packet that needed it, when that packet was the
// first: each dense packet after it doubles the time, maxDenseDoublings
// times at most (denseWindow).
const keepDenseFor = 64

// maxDenseDoublings caps the doubling of keepDenseFor at 2^10 times, some
// 65,000 packets: a peer whose dense packets come further apart than that
// pays for the growth again, less than a byte allocated per byte it sent.
const maxDenseDoublings = 10

// keepScratch reports whether a frame scratch of capacity n is kept for the
// next packet: always when it is ordinary, and when it is larger, until
// keepDenseFor packets have passed without needing it (denseAgo).
//
// Dropped at once, the scratch a dense packet grew would be grown again by
// the next one: a peer sending packets of one-byte frames (PING, or two-byte
// MAX_DATA) would make every packet of 1 400 bytes allocate some 300 KB in
// doubling, two hundred times its size, with no bound per byte received
// (RFC 9000 §21.9). Kept for as long as such packets keep coming, the
// growth happens once; the most a connection holds is one frame per byte
// of the largest datagram it reads (recvBufSize), and only until
// keepDenseFor ordinary packets later. The count is in packets, not in time:
// a peer that goes silent after a dense packet leaves it held until the idle
// timeout, at that same bound.
//
// With that count fixed, a peer that sends a dense packet, then keepDenseFor
// ordinary ones, and again, would find the scratch dropped just before each
// dense packet and cost the growth every round — 90 bytes allocated per byte
// received. So the count of packets it is kept for doubles with each dense
// packet that comes back (denseWindow): one dense packet still leaves it
// held keepDenseFor packets, and a peer that keeps sending them keeps it as
// long as they keep coming, at no more than one dense packet already costs.
func (c *Conn) keepScratch(n int) bool {
	return n <= maxKeptFrames || c.denseAgo < c.denseWindow()
}

// denseWindow is how many packets after the last dense one keepScratch
// keeps a dense scratch: keepDenseFor, doubled for each dense packet seen
// after the first, maxDenseDoublings times at most.
func (c *Conn) denseWindow() int {
	return keepDenseFor << max(c.denseSeen-1, 0)
}

// noteParsed counts a packet that parsed to n frames for keepScratch.
func (c *Conn) noteParsed(n int) {
	switch {
	case n > maxKeptFrames:
		c.denseAgo = 0
		c.denseSeen = min(c.denseSeen+1, maxDenseDoublings+1)
	case c.denseAgo < c.denseWindow():
		c.denseAgo++
	}
}

// putScratch gives s back as the scratch *dst for the next packet, when
// keepScratch keeps it. Its frames are cleared first: their Data points into
// the packet's buffer, which a kept slot would keep alive until a later
// packet happened to write over it.
func (c *Conn) putScratch(dst *[]Frame, s []Frame) {
	clear(s)
	if c.keepScratch(cap(s)) {
		*dst = s[:0]
	}
}

// drainOnPeerClose puts this end in the draining state when the packet that
// parsed to frames carries the peer's CONNECTION_CLOSE, before any of the
// frames is acted on, not at the frame's turn. RFC 9000 §10.2.2 lets an
// endpoint that receives the frame send one packet containing a
// CONNECTION_CLOSE, and has it send no other: "MUST NOT send further
// packets". This package sends no close in answer, and a frame ahead of the
// close in the same packet — a STOP_SENDING that earns a RESET_STREAM, a
// PATH_RESPONSE that starts a validation, a Retire Prior To that moves a
// probe, a MAX_DATA that wakes a parked writer, a violation whose abort would
// close — must not make a packet leave while the packet is being read. The
// frames are still acted on, their stream bytes delivered: draining stops
// what leaves, nothing that arrives (framesIn's fourth pass,
// handlePeerClose). Packets read before this one, the earlier ones of a
// coalesced datagram included, are outside the rule: they were no close.
//
// The peer's error is recorded here too (handlePeerClose), under the lock
// that enters the draining state, not at the frame's turn. Between the two,
// an ACK ahead of the close wakes a Shutdown parked in drain, which reads the
// draining state and closes this end: an error recorded after that local
// close would be dropped (failLocked), and Err would report nil for a
// connection the peer closed first. A close the packet's level may not carry
// (admitFrame) is no close of the peer's: the violation it is is the error,
// recorded under the same lock for the same reason, and framesIn refuses
// the frame at its turn.
//
// It is the one sweep of the packet's frames for the close: maybeMigrate and
// the resumption of an owed validation read the state it sets.
func (c *Conn) drainOnPeerClose(space int, early bool, frames []Frame) {
	i := slices.IndexFunc(frames, isCloseFrame)
	if i < 0 {
		return
	}
	if early || space != spaceApplication {
		if err := admitFrame(space, early, frames[i].Type); err != nil {
			c.mu.Lock()
			c.enterDrainingLocked()
			c.failLocked(err)
			c.mu.Unlock()
			return
		}
	}
	c.handlePeerClose(frames[i])
}

// framesIn acts on one authenticated packet's frames, and owes the packet's
// acknowledgement when any of them elicits one. early says the packet is
// 0-RTT, whose frame types §12.4 restricts further. A non-nil error is a
// protocol violation for the caller to abort with. now is the packet's
// arrival time. Once the read loop runs, only that loop calls it: the
// per-packet state it uses (parseScratch, batchScratch, rxProgress) is the
// loop's alone, under no lock.
//
// It reads one packet in four passes:
//
//  1. Parse every frame (parseFrames): an empty payload or a frame that does
//     not parse ends the connection. A packet that carries the peer's
//     CONNECTION_CLOSE has this end draining from here, and the peer's error
//     recorded, before any frame is acted on (§10.2.2: nothing it provokes
//     leaves).
//  2. Owe the acknowledgement when a frame elicits one — before acting on any
//     of them, a stated deviation from §13.1 (see eliciting below).
//  3. Act on each frame in packet order, one case per type: CRYPTO to TLS,
//     ACK to loss recovery, STREAM into the packet's delivery batch, then
//     the stream and connection controls (RESET_STREAM, STOP_SENDING,
//     MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS), path validation,
//     HANDSHAKE_DONE, CONNECTION_CLOSE, identifiers, tokens and the BLOCKED
//     signals.
//  4. Settle the packet as a whole: its new stream bytes charged to the
//     connection's flow control, its PATH_CHALLENGEs answered together, its
//     stream deltas handed over as one group (dispatchDeltas: the batch
//     callback, or the streams' read buffers), and the streams whose
//     lifecycle ended in it retired last.
func (c *Conn) framesIn(space int, early bool, payload []byte, now time.Time) error {
	// RFC 9000 §12.4: a packet with no frames at all is PROTOCOL_VIOLATION.
	// A payload of nothing but PADDING contains frames and stays legal; only
	// the empty payload is refused here.
	if len(payload) == 0 {
		return &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: a packet containing no frames", ErrQUIC),
		}
	}
	// Both frame slices are per-connection scratch: one receive goroutine
	// processes one packet at a time, and nothing keeps either slice past
	// this call — the batch callback's contract is copy-what-you-keep,
	// read-mode copies into stream buffers, and a parked batch goes through
	// cloneFrames. Two slice allocations per packet, measured away.
	//
	// Taken and restored rather than borrowed in place: the field is empty
	// while the slice is in use, and putScratch refills it with the slice as
	// parseFrames grew it, when keepScratch keeps it. This function is not
	// re-entered: the packets held for want of keys are replayed by pump
	// after it returns, never from a frame handler.
	//
	// A slice grown past maxKeptFrames is kept only while dense packets
	// keep coming (keepScratch).
	parseScratch := c.parseScratch
	c.parseScratch = nil
	frames, err := parseFrames(parseScratch[:0], payload)
	c.noteParsed(len(frames))
	defer func() { c.putScratch(&c.parseScratch, frames) }()
	if err != nil {
		return &transportError{code: transportFrameEncoding, err: err}
	}
	c.drainOnPeerClose(space, early, frames)
	// The acknowledgement is owed from the parse, before any frame is acted
	// on: delivery wakes readers, and one that answers at once — a response
	// to a request — sends while this goroutine is still in the loop below.
	// Owed after the loop, the ACK would not yet be pending when that answer
	// leaves, so the answer would go without it and the delayed ACK follow in
	// a datagram of its own ackTimerDelay later.
	//
	// That is a chosen deviation from RFC 9000 §13.1, which has a packet
	// acknowledged only once "all frames contained in the packet have been
	// processed". What it costs: a writer woken by an early frame can carry
	// the ACK out while the packet's later frames are still being read, and
	// if one of those aborts the connection, the peer sees an ACK for the
	// packet that ended it — of no consequence, since the close follows.
	// What it buys is the measure above: one ACK-only datagram per request
	// gone. The trade holds while no peer is known to act on such an ACK.
	eliciting := c.oweAckFor(frames, space, now)
	// RFC 9000 §21.9: an ack-eliciting packet none of whose frames moved
	// this end's state is counted (Stats.NonProductivePackets says what is
	// done with the count); the handlers set rxProgress when they move it.
	// Cleared here and read once the frames are done: one packet at a time
	// goes through this function, so the flag is this packet's alone.
	c.rxProgress = false
	defer func() {
		if eliciting && !c.rxProgress {
			c.mu.Lock()
			c.nonProductive++
			c.mu.Unlock()
		}
	}()
	if space == spaceApplication {
		// The §9.3 decision point: a confirmed server whose client's
		// non-probing frames arrive from a new address follows it there
		// before acting on them, so everything they provoke — ACKs, grants
		// — already leaves on the new path.
		c.maybeMigrate(frames, now)
	}

	// The stream frames of one packet are delivered together: a datagram
	// carries frames for several streams at once, and handing them over as a
	// group is the whole reason this transport suits an all-batch model.
	// What is delivered is *ordered deltas* — the transport owns reordering,
	// and the layer above never needs to know an offset existed. Whether the
	// group goes to a batch callback or to per-stream read buffers is
	// decided once, after the packet, under the delivery lock.
	batchScratch := c.batchScratch
	c.batchScratch = nil
	batch := batchScratch[:0]
	defer func() { c.putScratch(&c.batchScratch, batch) }()
	var connGrowth, connReleased uint64
	// Streams whose lifecycle ended in this packet are retired only after
	// the deltas are dispatched: retiring first removes the stream from the
	// map, and the read-mode delivery that looks it up there would drop the
	// final signal — a Read blocked on it would then wait out the idle
	// timeout for an EOF that already happened.
	var ended []*Stream
	// The PATH_RESPONSE frames this packet's challenges earn, sent
	// together once every frame is read.
	var pathResponses []byte
	scratch := c.takeScratch()

	// peerClosed says the packet carried the peer's CONNECTION_CLOSE: the
	// frames after it are not acted on, but the packet's own last pass
	// still runs, and the connection closes only once it has, on every way
	// out. See the frame's case below.
	peerClosed := false
	defer func() {
		if peerClosed {
			_ = c.Close()
		}
	}()

frames:
	for _, f := range frames {
		if early || space != spaceApplication {
			if err := admitFrame(space, early, f.Type); err != nil {
				return err
			}
		}
		switch {
		case f.Type == frameCrypto:
			if err := c.handleCrypto(space, f); err != nil {
				return err
			}

		case f.Type == frameACK || f.Type == frameACK|1:
			if err := c.handleAck(space, f, now); err != nil {
				return err
			}

		case f.IsStream():
			s, tolerated, err := c.streamFor(f.StreamID, space, false)
			if err != nil {
				return err
			}
			if tolerated {
				continue
			}
			deltaStart := s.deliveredSoFar()
			grown, finished, growth, err := s.deliver(f, scratch)
			if err != nil {
				return err
			}
			delta := grown[len(scratch):]
			scratch = grown
			connGrowth = addGrowth(connGrowth, growth)
			if growth > 0 || len(delta) > 0 || finished {
				c.rxProgress = true
			}
			if len(delta) > 0 || finished {
				batch = append(batch, Frame{
					Type: frameStream, StreamID: f.StreamID,
					offset: deltaStart, Data: delta, Fin: finished, stream: s,
				})
			}
			if finished {
				ended = append(ended, s)
			}

		case f.Type == FrameResetStream:
			s, growth, released, err := c.handleResetStream(f, space)
			if err != nil {
				return err
			}
			connReleased += released
			if s != nil {
				connGrowth = addGrowth(connGrowth, growth)
				batch = append(batch, Frame{Type: FrameResetStream, StreamID: f.StreamID, value: f.value, stream: s})
				ended = append(ended, s)
			}

		case f.Type == FrameStopSending:
			s, err := c.handleStopSending(f, space)
			if err != nil {
				return err
			}
			// Handed up even when it is all the packet carries: an
			// application whose stream the peer refuses to read — HTTP/3's
			// control stream, which RFC 9114 §6.2.1 makes a connection
			// error — learns of it now, not at the next datagram that
			// carries stream data.
			if s != nil {
				batch = append(batch, Frame{Type: FrameStopSending, StreamID: f.StreamID, value: f.value, stream: s})
				// Retired, if this ended its last direction, after the
				// batch: see onStopSendingLocked.
				ended = append(ended, s)
			}

		case f.Type == frameMaxData, f.Type == frameMaxStreams, f.Type == frameMaxStreams|1:
			c.handleLimitGrant(f)

		case f.Type == frameMaxStreamData:
			if err := c.handleMaxStreamData(f, space); err != nil {
				return err
			}

		case f.Type == framePathChallenge:
			// §8.2: must be answered, on pain of the peer concluding the
			// path is dead. The answers to one packet's challenges leave
			// together once its frames are read (answerPathChallengesLocked
			// says how): one datagram, not one per frame — answered one
			// by one, a packet of k challenges from an address off the
			// path would earn k datagrams of 1200 bytes, many times what
			// it cost to send.
			pathResponses = varint.Append(pathResponses, framePathResponse)
			pathResponses = append(pathResponses, f.Data...)

		case f.Type == framePathResponse:
			c.handlePathResponse(f, now)

		case f.Type == frameHandshakeDone:
			if err := c.handleHandshakeDone(); err != nil {
				return err
			}

		case f.Type == frameConnectionClose || f.Type == frameConnectionClose|1:
			c.rxProgress = true
			// Recorded at the parse (drainOnPeerClose). Out of the loop,
			// not out of the function, and the close left to the deferred
			// call above: handlePeerClose says why.
			peerClosed = true
			break frames

		case f.Type == frameRetireConnectionID:
			moved, err := c.handleRetireConnectionID(f.value)
			if err != nil {
				return err
			}
			if moved {
				c.rxProgress = true
			}

		case f.Type == frameNewConnectionID:
			if err := c.handleNewConnectionID(f, now); err != nil {
				return err
			}

		case f.Type == frameNewToken:
			if err := c.handleNewToken(f); err != nil {
				return err
			}

		case f.Type == frameStreamDataBlocked:
			// Through streamFor like STREAM, since the peer is sending on
			// this stream: §3.2 has the frame open it, §4.6 makes one past
			// the stream limit a STREAM_LIMIT_ERROR and §19.13 one for a
			// send-only stream a STREAM_STATE_ERROR, which treating it as
			// inert like the other *_BLOCKED frames would let pass. What it says
			// — our grant is the bottleneck — consumption already answers
			// with fresh grants, so the stream it names has nothing to do.
			if _, _, err := c.streamFor(f.StreamID, space, false); err != nil {
				return err
			}

		// The other *_BLOCKED frames are the peer saying our grants are the
		// bottleneck, which consumption already answers with fresh grants.
		// All legal, all deliberately inert.
		case f.Type == frameDataBlocked,
			f.Type == frameStreamsBlocked, f.Type == frameStreamsBlocked|1,
			f.Type == framePing:
		}
	}
	c.storeScratch(scratch)

	if connGrowth > 0 || connReleased > 0 {
		c.mu.Lock()
		if err := c.connRecv.receive(c.connRecv.highest + connGrowth); err != nil {
			c.mu.Unlock()
			return err // FLOW_CONTROL_ERROR, attached by receive
		}
		// What resets released is credited after the check, against the
		// limit the packet arrived under (handleResetStream).
		if connReleased > 0 && c.connRecv.consume(connReleased) {
			c.grants = appendFrame(c.grants, frameMaxData, c.connRecv.nextMax())
		}
		c.mu.Unlock()
	}

	if len(pathResponses) > 0 && !peerClosed {
		// Before the batch is dispatched: §8.2.2 says not to delay the
		// response, and the batch callback is the caller's time.
		c.mu.Lock()
		c.answerPathChallengesLocked(pathResponses, now)
		c.mu.Unlock()
	}
	if len(batch) > 0 {
		if err := c.dispatchDeltas(batch); err != nil {
			return err
		}
	}
	if len(ended) > 0 {
		c.mu.Lock()
		for _, s := range ended {
			c.maybeRemoveLocked(s)
		}
		c.mu.Unlock()
	}
	return nil
}

// admitFrame refuses a frame its packet's level may not carry. RFC 9000
// §12.4: Initial and Handshake packets may carry only PADDING, PING, ACK,
// CRYPTO and the transport CONNECTION_CLOSE. The table is not pedantry —
// Initial keys are public, so every frame admitted at that level is a frame
// anyone who saw the first datagram can forge: a HANDSHAKE_DONE there would
// make a client discard its Handshake keys mid-handshake, for good. Called
// only for 0-RTT and the two handshake levels: a 1-RTT packet may carry
// any frame.
func admitFrame(space int, early bool, typ byte) error {
	if early {
		// RFC 9000 §12.4, Table 3: of the application frames, ACK,
		// CRYPTO, NEW_TOKEN, PATH_RESPONSE, RETIRE_CONNECTION_ID and
		// HANDSHAKE_DONE never appear in 0-RTT — the client has nothing
		// of this connection's to acknowledge, answer or retire yet.
		// RETIRE_CONNECTION_ID by the verified erratum EID 7365, which
		// corrects its row to ___1, as §12.5's text always had it.
		switch typ {
		case frameACK, frameACK | 1, frameCrypto, frameNewToken, framePathResponse, frameRetireConnectionID, frameHandshakeDone:
			return &transportError{
				code: transportProtocolViolation,
				err:  fmt.Errorf("%w: frame type %#x in a 0-RTT packet", ErrQUIC, typ),
			}
		}
	}
	if space != spaceApplication {
		switch typ {
		case framePing, frameCrypto, frameACK, frameACK | 1, frameConnectionClose:
		default:
			return &transportError{
				code: transportProtocolViolation,
				err:  fmt.Errorf("%w: frame type %#x at encryption level %d", ErrQUIC, typ, space),
			}
		}
	}
	return nil
}

// isCloseFrame reports whether f is a CONNECTION_CLOSE, of either type. The
// connection ends on the first one of a packet: this end drains and "MUST
// NOT send further packets" (RFC 9000 §10.2.2), from the parse of that
// packet on (drainOnPeerClose), whichever frames come ahead of the close in
// it.
func isCloseFrame(f Frame) bool {
	return f.Type == frameConnectionClose || f.Type == frameConnectionClose|1
}

// oweAckFor owes the packet's acknowledgement if any of its frames elicits
// one, and reports whether one did. RFC 9000 §13.2 (Table 3): ACK, PADDING
// and CONNECTION_CLOSE elicit no acknowledgement. parseFrames drops
// PADDING, so the two frame types left to skip are ACK and the close: a
// packet carrying nothing else is not ack-eliciting, and the close puts
// this end in the draining state, where nothing may leave anyway
// (§10.2.2).
func (c *Conn) oweAckFor(frames []Frame, space int, now time.Time) bool {
	for _, f := range frames {
		switch f.Type {
		case frameACK, frameACK | 1, frameConnectionClose, frameConnectionClose | 1:
			continue
		}
		c.mu.Lock()
		c.spaces[space].ack.onAckEliciting(space, now, c.rxECN == ecnCE)
		c.mu.Unlock()
		return true
	}
	return false
}

// handleResetStream ends the receive side of the stream a RESET_STREAM
// names, and returns it with the connection flow-control growth its final
// size brings and the bytes the application never consumed, which are the
// connection window's again; a nil stream is one the frame may name and
// that needs nothing (streamFor's tolerated). framesIn credits the
// released bytes once the packet's growth is checked: credited here, each
// reset would raise the limit the next one in the same packet is checked
// against, and RESET_STREAM(0, 1000) with RESET_STREAM(4, 1000) would pass
// under a connection limit of 1000 (RFC 9000 §4.1).
func (c *Conn) handleResetStream(f Frame, space int) (s *Stream, growth, released uint64, err error) {
	s, tolerated, err := c.streamFor(f.StreamID, space, false)
	if err != nil || tolerated {
		return nil, 0, 0, err
	}
	// A copy — a retransmission, or a peer repeating it — still has its
	// final size checked by abandon, and is reported to nobody: once in the
	// batch and in ended is what the reset means, and a packet of copies
	// moved nothing (RFC 9000 §21.9). Nor is a reset abandon did not record
	// because the application had taken the stream's end already.
	growth, released, recorded, err := s.abandon(f.value, f.offset)
	if err != nil || !recorded {
		return nil, 0, 0, err
	}
	c.rxProgress = true
	return s, growth, released, nil
}

// handleStopSending acts on a STOP_SENDING, and returns the stream when
// the frame stopped it — what the batch reports — or nil when it named a
// tolerated stream or one already stopped.
func (c *Conn) handleStopSending(f Frame, space int) (*Stream, error) {
	s, tolerated, err := c.streamFor(f.StreamID, space, true)
	if err != nil || tolerated {
		return nil, err
	}
	c.mu.Lock()
	// The RESET_STREAM goes at the best effort the rest of the read loop
	// sends at (flushAcksLocked, flushControlLocked, retransmitLocked): the
	// packet is recorded before it is written, so a send the socket refuses
	// is a loss that recovery repairs, and counted in WriteFailures. Returned,
	// a refusal the same socket survives anywhere else — ENETUNREACH, a
	// firewall's EPERM — would end the connection and every stream on it.
	stopped := s.onStopSendingLocked(f.value)
	c.mu.Unlock()
	if !stopped {
		return nil, nil
	}
	c.rxProgress = true
	return s, nil
}

// handleLimitGrant raises the connection's send window (MAX_DATA) or the
// number of streams this end may open (MAX_STREAMS), and wakes whoever
// waits on either.
//
// A writer waits on the connection's credit only once it is spent (Write
// takes the smaller of the stream's and the connection's), so a MAX_DATA
// wakes the parked writers only when the window it raises was spent: every
// writer shares the one cond, and a rising sequence of three-byte frames
// against a window with room would otherwise buy a wake-up per parked
// writer each. MAX_STREAM_DATA follows the same rule for its stream.
func (c *Conn) handleLimitGrant(f Frame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch f.Type {
	case frameMaxData:
		spent := c.connSend.avail() == 0
		if c.raiseSendLimitLocked(&c.connSend, f.value) {
			c.rxProgress = true
			if spent {
				// One writer parked on the connection's credit; it wakes
				// the next if it leaves credit behind (passCreditLocked).
				c.wakeCreditWaiterLocked()
			}
		}
	// A MAX_STREAMS wakes the writers waiting for a stream only when it
	// raises the limit, as MAX_DATA wakes them only when grant raises the
	// window: one that repeats the limit has nothing for them, and a peer's
	// two-byte frame would otherwise buy a wake-up per parked writer.
	case frameMaxStreams:
		if c.raisePeerMaxStreamsLocked(false, f.value) {
			c.rxProgress = true
			c.openers.Broadcast()
		}
	default: // MAX_STREAMS for unidirectional streams
		if c.raisePeerMaxStreamsLocked(true, f.value) {
			c.rxProgress = true
			c.openers.Broadcast()
		}
	}
}

// handleMaxStreamData raises one stream's send window. Through streamFor
// rather than a bare map lookup: §3.2 says a MAX_STREAM_DATA for a
// peer-initiated stream this end has not seen yet opens it, and §19.10
// makes one for a stream the peer could never grant on — a receive-only
// stream, or a locally-initiated one never opened — a STREAM_STATE_ERROR,
// not a frame to ignore.
func (c *Conn) handleMaxStreamData(f Frame, space int) error {
	s, tolerated, err := c.streamFor(f.StreamID, space, true)
	if err != nil || tolerated {
		return err
	}
	c.mu.Lock()
	spent := s.sendQ.avail() == 0
	if c.raiseSendLimitLocked(&s.sendQ, f.value) {
		c.rxProgress = true
		if spent {
			s.wakeCreditLocked() // its writer alone: see handleLimitGrant
		}
	}
	c.mu.Unlock()
	return nil
}

// handleHandshakeDone confirms the handshake on a client, the only end a
// HANDSHAKE_DONE may reach. The client confirms here and nowhere else: RFC
// 9001 §4.1.2 also lets it confirm on an acknowledged 1-RTT packet, which
// would drop the Handshake keys a round trip earlier at most, and
// HANDSHAKE_DONE always comes.
func (c *Conn) handleHandshakeDone() error {
	if !c.isClient {
		return &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: a client sent HANDSHAKE_DONE", ErrQUIC),
		}
	}
	c.mu.Lock()
	c.confirmLocked()
	c.mu.Unlock()
	return nil
}

// handleNewToken checks a NEW_TOKEN's direction, then its token. §19.7:
// only a server hands out tokens, and a server that receives one closes with
// PROTOCOL_VIOLATION — whatever the token, an empty one included, since the
// FRAME_ENCODING_ERROR §19.7 names for an empty token is the client's rule.
// A client refuses an empty token with that code, and otherwise stores
// nothing — this package never spends a token — so the frame is legal and
// inert there.
func (c *Conn) handleNewToken(f Frame) error {
	if !c.isClient {
		return &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: a client sent a NEW_TOKEN frame", ErrQUIC),
		}
	}
	if len(f.Data) == 0 {
		return &transportError{
			code: transportFrameEncoding,
			err:  fmt.Errorf("%w: a NEW_TOKEN frame with an empty token", ErrQUIC),
		}
	}
	return nil
}

// dispatchDeltas hands one packet's ordered deltas to whichever consumer the
// connection has, decided under the delivery lock so a callback registering
// mid-packet cannot double-deliver: the batch callback if one is registered
// (its return blocks the read loop, which is the back-pressure), per-stream
// read buffers otherwise — held for a future callback as well, until a Read
// makes that copy pointless (see [Conn.pending]).
func (c *Conn) dispatchDeltas(batch []Frame) error {
	c.deliverMu.Lock()
	defer c.deliverMu.Unlock()
	if c.onFrames != nil {
		if err := c.onFrames(batch); err != nil {
			return err
		}
		c.settleBatchConsumption(batch)
		// The callback has seen the end; a Read on the same stream — which
		// got no bytes, the callback did — may now report it too.
		for _, f := range batch {
			if (f.Type == frameStream && f.Fin) || f.Type == FrameResetStream {
				if s := c.streamIfOpen(f.StreamID); s != nil {
					s.endForRead()
				}
			}
		}
		return nil
	}
	for _, f := range batch {
		s := c.streamIfOpen(f.StreamID)
		if s == nil {
			continue
		}
		switch f.Type {
		case frameStream:
			if n := s.keepForRead(f.Data, f.Fin); n > 0 {
				// Dropped on a stream the application stopped reading:
				// the connection window gets the bytes back now, with no
				// stream grant, as Read would credit them.
				c.creditConsumed(f.StreamID, n, false, 0)
			}
		case FrameResetStream:
			// abandon already marked the reset under the stream's lock; the
			// reader learns of it only now, behind every delta that preceded
			// it in this batch, so the bytes the peer did send are read first.
			s.endForRead()
		}
	}
	c.holdPending(batch)
	return nil
}

// streamIfOpen looks a stream up by identifier, nil if it is gone.
func (c *Conn) streamIfOpen(id StreamID) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

// pendingFrameCost is what each held frame is charged beyond its bytes, so
// frames carrying none (FIN-only, RESET_STREAM) still count: the Frame the
// held copy keeps, 88 bytes on a 64-bit platform (a test holds it to that),
// its bytes sharing one allocation per batch (cloneFrames).
const pendingFrameCost = 88

// holdPending keeps a copy of batch for a callback that has not registered
// yet. Every byte held is also uncredited, so the connection receive window
// bounds it; the guard at twice that window only trips on a flood of
// byteless frames, and falls back to the read buffers rather than dropping
// anything. Runs under deliverMu.
func (c *Conn) holdPending(batch []Frame) {
	if c.pendingLost {
		return
	}
	if c.readTaken.Load() {
		c.abandonPending()
		return
	}
	for i := range batch {
		c.pendingBytes += uint64(len(batch[i].Data)) + pendingFrameCost
	}
	// window is fixed at construction; reading it needs no lock.
	if c.pendingBytes > 2*c.connRecv.window {
		c.abandonPending()
		return
	}
	c.pending = append(c.pending, cloneFrames(batch))
}

func (c *Conn) abandonPending() {
	c.pending, c.pendingBytes, c.pendingLost = nil, 0, true
}

// handleCrypto reassembles handshake bytes — retransmissions overlap here
// exactly as they do on streams — and feeds what is newly in order to TLS.
// Bytes parked at a level TLS has moved past end the connection
// (strandedCryptoLocked explains why a conformant peer never sends them).
func (c *Conn) handleCrypto(space int, f Frame) error {
	c.mu.Lock()
	sp := &c.spaces[space]
	end := f.offset + uint64(len(f.Data)) // offsets are below 2^62 (frame.go)
	if space == spaceInitial && len(f.Data) > 0 && end <= sp.crypto.consumed {
		c.rxStaleCrypto = true
	}
	atStart := sp.crypto.consumed == 0
	window := uint64(maxCryptoBuffer)
	if space == spaceInitial && c.amplActive {
		window = unprovenCryptoBuffer
	}
	delta, err := sp.crypto.addThenTakeWithin(window, f.offset, f.Data, nil)
	if space == spaceInitial && atStart && c.isClient && isHelloRetryRequest(delta) {
		c.earlyHRR = true
	}
	if err == nil {
		err = c.strandedCryptoLocked()
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if len(delta) == 0 {
		return nil
	}
	c.rxProgress = true
	if err := c.tls.HandleData(levelFor(space), delta); err != nil {
		return fmt.Errorf("quic: the handshake refused data: %w", err)
	}
	return nil
}

// handleAck feeds one ACK to loss recovery: release what it covers, take a
// round-trip sample, declare losses, reopen the congestion window. now is
// when the packet carrying the ACK arrived — a deferred packet's ACK must
// not read its time parked waiting for keys as path latency.
//
// handleAck runs in this order, RFC 9002 A.7's: refuse an ACK of a packet
// never sent; note whether the sender was application-limited (BBR §4.1.2.4);
// mark what the frame acknowledges, refusing an optimistic ACK; drop what
// packets declared lost then acknowledged still hold queued; take the round-
// trip sample when the largest is new and ack-eliciting; validate the ECN
// counts and react to new CE marks; declare the losses (detectLost); note
// what the acknowledgement proves — the current keys reached the peer, or a
// Handshake packet, after which the peer has validated this end's address —
// and reset the PTO backoff; react to the losses (persistent congestion,
// BBR's loss events); release the acknowledged packets to the congestion
// controller; and settle the path MTU probe.
func (c *Conn) handleAck(space int, f Frame, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	sp := &c.spaces[space]
	if f.largest >= sp.nextPN {
		return &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: the peer acknowledged packet %d, which was never sent", ErrQUIC, f.largest),
		}
	}
	// BBR §4.1.2.4's check at the beginning of ACK processing, judged on
	// the flight before this frame changes it and run only where it can
	// stamp a packet: before a retransmission this frame decides (below),
	// with no write in progress to judge for itself (checkAppLimitedLocked).
	idle := c.writers == 0 && c.cc.bytesInFlight() < c.cc.window()
	// RFC 9002 A.7's order: what the frame acknowledges, the round-trip
	// sample, the ECN counts, the losses and persistent congestion, and
	// only then the acknowledged packets to the controller (recovery.go).
	out, err := sp.sent.markAcked(f.largest, f.Data)
	if errors.Is(err, errOptimisticAck) {
		// RFC 9000 §21.4: the ACK covers a number this end skipped on
		// purpose — an acknowledgement of a packet that never existed — or
		// RFC 9001 §4.6.2: one sent in 0-RTT the server refused, which it
		// cannot have processed.
		return &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: the peer acknowledged packet %d, which was never sent", ErrQUIC, sp.sent.caught),
		}
	}
	if err != nil {
		return &transportError{code: transportFrameEncoding, err: err}
	}
	if out.delivered {
		// Packets declared lost that arrived after all, or one of several
		// given the same payload that arrived in time, their lineages
		// marked: what the queue holds in one of them, or in a part cut
		// from one, leaves it (RFC 9000 §13.3) — whatever the payload
		// became since it was queued: pruned of stale frames, cut to a
		// smaller datagram, given back by a send that was refused, resent
		// and lost again. A part cut off a payload of a packet that is
		// not the one acknowledged stays: that packet never carried the
		// other part. A resend still in flight is not queued when it is
		// lost (queueLost). One walk of the queue, each payload's chain
		// of cuts read up to its first lineage; and each remembered loss
		// is taken once, and each lineage marked once, so a peer buys a
		// walk only with a packet this end declared lost or probed.
		sp.retrans.remove(func(q queuedPayload) bool { return q.lineage.delivered() })
	}
	if out.largestWasNew && out.largestEliciting {
		var ackDelay time.Duration
		if space == spaceApplication {
			exp := c.peerAckDelayExponentLocked()
			micros := f.delay << exp
			if exp > 0 && micros>>exp != f.delay {
				micros = 1 << 62 // overflowed; any huge value behaves the same below
			}
			// Bounded so the conversion to a Duration cannot overflow: a
			// hostile 62-bit delay does not poison the estimator anyway,
			// because sample refuses any subtraction that would push the
			// round trip below the smallest one seen.
			if lim := uint64((1 << 62) / time.Microsecond); micros > lim {
				micros = lim
			}
			ackDelay = time.Duration(micros) * time.Microsecond
			// RFC 9002 §5.3: the declared delay is capped at the peer's own
			// max_ack_delay only once the handshake is confirmed — before
			// that the peer is allowed to hold ACKs longer (its own timers
			// are not fully set up), and clamping early would fold genuine
			// hold time into the round-trip estimate.
			if c.handshakeConfirmed {
				if maxDelay := c.peerMaxAckDelayLocked(); ackDelay > maxDelay {
					ackDelay = maxDelay
				}
			}
		}
		c.rtt.sampleAt(now, now.Sub(out.largestSentAt), ackDelay)
	}
	if newCE := c.validateECNLocked(space, f, out); newCE > 0 {
		// Before the frame's losses (A.7's ProcessECN): a mark is
		// congestion the network reported without dropping (§13.4.2), and
		// the controller hears it as such (draft-ietf-ccwg-bbr-07 §3.7). Dated
		// by the latest tracked packet the frame acknowledges, which is
		// the largest whenever the largest is tracked (ackOutcome.latestSentAt).
		// A frame that newly acknowledges only ACK-only packets, whose
		// sending times are not kept, is dated now: they left no later, and
		// its counts are stored, so a mark heard late is better than one a
		// zero date would have the controller file inside an old recovery
		// period and the next frame would not report again.
		latest := out.latestSentAt
		if latest.IsZero() {
			latest = now
		}
		c.cc.onMarked(markEvent{now: now, latestSent: latest, packets: newCE})
	}
	sp.sent.detectLost(now, &c.rtt, &c.delivery, &out)
	if space == spaceApplication && !c.ku.acked && sp.sent.hasLargestAcked && sp.sent.largestAcked >= c.ku.firstPN {
		// A packet under the current send keys reached the peer: both
		// sides hold this phase, and the next rotation is permitted
		// (RFC 9001 §6.1).
		c.ku.acked = true
	}
	if out.newlyAckedCount > 0 {
		c.rxProgress = true
	}
	if space == spaceHandshake {
		// An acknowledged Handshake packet is the client's proof the server
		// finished validating its address (RFC 9002 §6.2.1, A.8) — the gate for
		// the backoff reset below and for the anti-deadlock probe. Any of them
		// counts, the ACK-only ones the record never holds included.
		c.peerAddrValidated = true
	}
	if out.sawAckEliciting || out.newLargest {
		// A packet newly acknowledged ends the backoff (A.7), an ACK-only one
		// included: never recorded, it shows as a new largest.
		// §6.2.1's exception: a client must not read an Initial ACK as the
		// end of a stall — the server may still be amplification-blocked,
		// and probing it at the unbacked-off rate is what the backoff was
		// protecting it from.
		if !c.isClient || space != spaceInitial || c.peerAddrValidated {
			c.ptoCount = 0
		}
	}
	if out.lostCount > 0 {
		if idle && c.checkAppLimitedLocked(now) {
			c.appLimitedResends++
		}
		c.queueLostLocked(sp, out)
		// Losses from a previous path carry no bytes (RFC 9000 §9.4):
		// nothing to release, and no event for a window they never
		// counted against.
		if out.lostBytes > 0 {
			c.cc.onLost(out.lossEvent(now))
			// RFC 9002 §7.6: two ack-eliciting losses further apart than
			// the persistent-congestion duration — three probe intervals,
			// max_ack_delay included whatever the space (§7.6.1) — with
			// nothing acknowledged between them, both sent after the first
			// round-trip sample (§7.6.2, B.8: the initial RTT would make the
			// duration a guess; detectLost measures only those). Only an
			// ACK can establish it; probe timeouts count for nothing here,
			// by design (§7.6.1).
			if out.lostSpan > persistentCongestionThreshold*c.rtt.pto(c.peerMaxAckDelayLocked()) {
				c.cc.onPersistentCongestion()
				c.rtt.resetAfterPersistentCongestion() // §5.2 SHOULD
				c.persistentCongestions++
			}
		}
	}
	sp.sent.release(now, &c.rtt, c.cc, &c.delivery, &out)
	if len(sp.sent.packets) == 0 {
		c.trimSendFreeLocked() // nothing in flight: perhaps idle
	}
	if out.newlyAcked > 0 {
		// The controller heard each acknowledged packet; the window may
		// have grown and a writer parked on it must look again — not one
		// parked on its stream's credit, which no ACK grants.
		c.wakeWindowLocked()
		// What this path has carried, which is what earns a DPLPMTUD
		// probe (pmtu.go). Reset with the rest of the path's state on a
		// migration, since what the old path carried proves nothing
		// about the new one.
		c.pmtu.acked += int64(out.newlyAcked)
	} else if out.newlyAckedCount > 0 || out.lostCount > 0 {
		// Only packets sent off the path in use, or packets declared lost,
		// left the flight: the window did not grow, but drain waits on
		// every packet in flight, off-path ones included, and parks on cond
		// until none is left.
		c.cond.Broadcast()
	}
	c.settleProbeLocked(out)
	return nil
}

// settleProbeLocked applies what an ACK or the loss timer decided about
// DPLPMTUD: an acknowledged probe proves its size, a lost one is released
// from flight without a congestion event and the search moves on, and the
// full-size packets acknowledged or lost feed the black-hole indicator
// (pmtu.go). Callers hold mu.
func (c *Conn) settleProbeLocked(out ackOutcome) {
	c.watchBlackHoleLocked(&out)
	if out.probeLost {
		c.cc.onLifted(out.probeLostBytes)
		c.pmtuProbeLostLocked(out.probeLostPN)
		// A probe lost is reported apart from lostCount and may be the last
		// packet of the flight, with no further probe to follow: drain waits
		// on cond for the flight to empty.
		c.cond.Broadcast()
	}
	if out.probeAcked {
		c.pmtuProbeAckedLocked(out.probeAckedPN)
	}
}

// peerAckDelayExponentLocked is the scale the peer applies to its ACK delay
// fields: what it announced, or RFC 9000 §18.2's default of 3 only when it
// announced nothing. An announced 0 is a multiplier of 1, not the default —
// read as 3 it would inflate every ACK delay eightfold and with it the RTT
// sample. Callers hold mu.
func (c *Conn) peerAckDelayExponentLocked() uint64 {
	if c.hasPeerParams && c.peerParams.sawAckDelayExponent {
		return c.peerParams.ackDelayExponent
	}
	return 3
}

// peerMaxAckDelayLocked is how long the peer said it may sit on an
// acknowledgement — §18.2's default of 25 ms only when it said nothing; an
// announced 0 is 0. It caps the delay field of incoming ACKs and pads the
// probe timeout. Callers hold mu.
func (c *Conn) peerMaxAckDelayLocked() time.Duration {
	if c.hasPeerParams && c.peerParams.sawMaxAckDelay {
		return c.peerParams.maxAckDelay
	}
	return 25 * time.Millisecond
}

// streamFor resolves a stream-addressed frame: the stream, or tolerated=true
// for one that already closed — frames legitimately still in flight behind a
// FIN or a reset (§3.2) — or an error for one the peer had no right to name.
//
// sendSide says which of this end's directions the frame addresses: true for
// frames about this end's sending half (STOP_SENDING), false for frames that
// carry or end the peer's (STREAM, RESET_STREAM). On a unidirectional stream
// only one half exists, and §3.2/§3.5 make naming the missing one a
// STREAM_STATE_ERROR — honoured here before anything else, because acting on
// such a frame compounds it: a STOP_SENDING on the peer's own uni stream
// would make this end answer with a RESET_STREAM on a stream it never sends
// on, which a conformant peer must kill the connection over.
func (c *Conn) streamFor(id StreamID, space int, sendSide bool) (*Stream, bool, error) {
	if space != spaceApplication {
		return nil, false, &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: a stream frame at encryption level %d", ErrQUIC, space),
		}
	}
	if id&0x02 != 0 {
		peerInitiated := (id&1 == 0) != c.isClient
		if peerInitiated == sendSide {
			return nil, false, &transportError{
				code: transportStreamState,
				err:  fmt.Errorf("%w: the peer addressed the direction stream %d does not have", ErrQUIC, id),
			}
		}
	}
	c.mu.Lock()
	if s := c.streams[id]; s != nil && !c.pickedAheadLocked(id) {
		c.mu.Unlock()
		return s, false, nil
	}
	// Opening stream N opens every lower-numbered stream of its kind with
	// it (§2.1), so the count in use is the highest identifier's ordinal,
	// and every stream at or below it is in the table until it closes. An
	// identifier within that count and absent from the table is therefore
	// a stream that closed: its frame is tolerated — ignored, never
	// answered, no stream created, no MAX_STREAMS credit returned —
	// however long ago the closure was. §19.8 and §19.10 reserve
	// STREAM_STATE_ERROR for a locally initiated stream that "has not yet
	// been created": one past what this end opened.
	//
	// A tolerated frame is not checked against the stream's final size,
	// so data past it on a closed stream is ignored rather than answered
	// with FINAL_SIZE_ERROR. §4.5 asks for the error "even after a stream
	// is closed" with a SHOULD, and says why it is not mandatory: "the
	// endpoint needs to maintain the final size state for closed streams,
	// which could mean a significant state commitment". This end keeps none — a count per kind of stream, nothing per stream —
	// so that a peer cycling through streams costs it no memory; the
	// check is given up with the state, and a frame past the final size of
	// a closed stream is the peer's error that changes nothing here.
	count := id.count()
	uni := id&0x02 != 0
	peerInitiated := (id&1 == 0) != c.isClient
	if !peerInitiated {
		opened := c.openedBidi
		if uni {
			opened = c.openedUni
		}
		c.mu.Unlock()
		if count <= opened {
			return nil, true, nil
		}
		return nil, false, &transportError{
			code: transportStreamState,
			err:  fmt.Errorf("%w: the peer sent on stream %d, which this end never opened", ErrQUIC, id),
		}
	}
	limit := c.localMaxStreamsBidi
	seen := &c.seenPeerBidi
	if uni {
		limit = c.localMaxStreamsUni
		seen = &c.seenPeerUni
	}
	if count <= *seen {
		c.mu.Unlock()
		return nil, true, nil
	}
	if count > limit {
		c.mu.Unlock()
		return nil, false, &transportError{
			code: transportStreamLimit,
			err:  fmt.Errorf("%w: the peer opened stream %d, past the %d allowed", ErrQUIC, id, limit),
		}
	}
	// The lower-numbered streams this frame opens with its own are
	// registered too, in identifier order, so a frame for one of them that
	// arrives later — reordered, or simply sent second — finds its stream
	// rather than the closed-stream tolerance above. newStream closes the
	// direction a unidirectional stream lacks.
	//
	// A stream the application already picked by identifier (Conn.OpenStreamsTo)
	// is the one opened, not replaced: a replacement would leave the caller
	// holding a stream no frame would ever reach.
	//
	// Outside batch mode each goes to the accept queue, which never blocks
	// this loop: MAX_STREAMS bounds it (see AcceptStream). A bounded
	// channel here, 64 deep under a default limit of 100, would let the
	// 65th stream stop the read loop, and with it the acknowledgements
	// every other stream's writer waits on.
	var last *Stream
	for n := *seen + 1; n <= count; n++ {
		nid := nthStream(n, id)
		s := c.streams[nid]
		if s == nil {
			s = newStream(c, nid)
			c.streams[nid] = s
		}
		if !c.batchMode {
			s.queued = true
			c.acceptQ = append(c.acceptQ, s)
		}
		last = s
	}
	*seen = count
	c.grantHeldStreamSlotsLocked(uni)
	if !c.batchMode {
		c.signalAccept()
	}
	c.mu.Unlock()
	return last, false, nil
}

// pickedAheadLocked reports a stream of the peer's that Conn.OpenStreamsTo
// registered before the peer opened it: its first frame from the peer still
// opens it — and the lower-numbered streams with it — as any other. Callers
// hold c.mu.
func (c *Conn) pickedAheadLocked(id StreamID) bool {
	if (id&1 == 0) == c.isClient {
		return false
	}
	seen := c.seenPeerBidi
	if id&0x02 != 0 {
		seen = c.seenPeerUni
	}
	return id.count() > seen // past what the peer opened
}

// settleBatchConsumption credits flow control — per stream and per
// connection — for the bytes the batch callback consumed, queueing the
// grants earned. In batch mode the callback *is* the consumer: no Read ever
// runs, so this is the only place the consumption that earns MAX_DATA can
// be accounted. Without the connection level here, a batch-mode server
// serves InitialMaxData cumulative bytes over the connection's whole life
// and then watches a conformant peer stall forever.
func (c *Conn) settleBatchConsumption(batch []Frame) {
	// Under manual credit ([CreditOnRelease]) nothing settles here at all:
	// the batch consumer owns the moment bytes stop being retained, and
	// re-crediting them on delivery is exactly the gap that lets a peer
	// park more than the consumer's own memory bounds admit.
	c.mu.Lock()
	manual := c.manualCredit
	c.mu.Unlock()
	if manual {
		return
	}

	// Three passes so the connection lock is taken twice per batch instead
	// of twice per stream frame: resolve every stream under one take, walk
	// the per-stream quotas with no connection lock held (the lock order is
	// c.mu then s.mu, so c.mu is never taken under s.mu), then queue what the
	// walk earned under one more. The resolved pointers live in
	// per-connection scratch — this runs under deliverMu, one batch at a
	// time.
	var connBytes uint64
	settled := c.settleScratch[:0]
	defer func() {
		// Kept for the next batch as the frame scratches are, with the
		// streams it resolved cleared: a stream the application closed is
		// not held here until a later batch writes over its slot.
		clear(settled)
		if cap(settled) <= maxKeptFrames {
			c.settleScratch = settled[:0]
		} else {
			c.settleScratch = nil
		}
	}()
	c.mu.Lock()
	for i := range batch {
		f := &batch[i]
		if f.Type != frameStream || len(f.Data) == 0 {
			continue
		}
		connBytes += uint64(len(f.Data))
		if s := c.streams[f.StreamID]; s != nil {
			settled = append(settled, settledStream{s: s, n: uint64(len(f.Data))})
		}
	}
	c.mu.Unlock()

	for i := range settled {
		e := &settled[i]
		e.s.mu.Lock()
		if grant, nextMax := e.s.grantLocked(e.n); grant {
			e.grant = nextMax
		}
		e.s.mu.Unlock()
	}

	c.mu.Lock()
	for i := range settled {
		if e := &settled[i]; e.grant > 0 {
			c.grants = appendStreamFrame(c.grants, frameMaxStreamData, e.s.id, e.grant)
		}
	}
	if connBytes > 0 && c.connRecv.consume(connBytes) {
		c.grants = appendFrame(c.grants, frameMaxData, c.connRecv.nextMax())
	}
	c.flushControlLocked()
	c.mu.Unlock()
}

// SetKeepAlive makes the connection send a PING frame after every period of
// silence — nothing received, and nothing sent that asks for an
// acknowledgement — so that the peer's idle timeout, and this end's, keep
// restarting (RFC 9000 §10.1.2). Without it, a connection nobody uses for
// longer than the negotiated idle timeout ends quietly: that is the right
// outcome for a connection that is done, and the wrong one for a connection
// kept between two requests or parked in a pool. A period of zero turns the
// keepalive off, the default; a negative one is refused with an error and
// changes nothing, since it is a mistake rather than a setting.
//
// What it costs: one small packet and its acknowledgement per period of
// silence, nothing while the connection is busy. A period longer than half
// the effective idle timeout — the negotiated one, raised to three probe
// timeouts as §10.1 has it — is brought down to that half when the PING is
// scheduled, because a PING that leaves close to the deadline risks
// arriving after the peer has already given up (§10.1); a keepalive that
// holds nothing in silence would be a trap. When neither end announced an
// idle timeout the keepalive is harmless and pointless: there is no silence
// to break. [Conn.KeepAlive] reads the period in force. Safe from any
// goroutine, before or after the first stream.
func (c *Conn) SetKeepAlive(period time.Duration) error {
	if period < 0 {
		return fmt.Errorf("quic: keepalive period %v is negative — zero turns it off", period)
	}
	c.mu.Lock()
	c.keepAlive = period
	c.armKeepAliveLocked(time.Now())
	c.kickTimer()
	c.mu.Unlock()
	return nil
}

// KeepAlive reports the period a PING waits for in silence: zero when the
// keepalive is off, otherwise the period [Conn.SetKeepAlive] asked for,
// brought down to half the effective idle timeout when it was longer.
// The cap follows the effective idle timeout: this end's own until the
// peer's transport parameters arrive, the smaller of the two after, and
// never under three probe timeouts (RFC 9000 §10.1). Safe from any
// goroutine.
func (c *Conn) KeepAlive() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keepAlivePeriodLocked()
}

// keepAlivePeriodLocked is the period a PING actually waits for: the one
// asked for, capped at half the effective idle timeout — recomputed at each
// arming rather than stored, so a cap set before the peer's parameters
// arrived never goes stale. Zero when the keepalive is off. The cap is half
// of what the connection actually waits, three probe timeouts at least, not
// of the announcement: a peer announcing a millisecond would otherwise set
// the PING rate to one a millisecond, every one of them ack-eliciting.
func (c *Conn) keepAlivePeriodLocked() time.Duration {
	period := c.keepAlive
	if period == 0 {
		return 0
	}
	if idle := c.effectiveIdleLocked(); idle != 0 && period > idle/2 {
		period = max(idle/2, time.Millisecond)
	}
	return period
}

// armKeepAliveLocked schedules the next PING one period after now, or
// clears the deadline when the keepalive is off. Called wherever the
// silence breaks: a packet received, an ack-eliciting packet sent.
func (c *Conn) armKeepAliveLocked(now time.Time) {
	if period := c.keepAlivePeriodLocked(); period != 0 {
		c.keepAliveDeadline = now.Add(period)
	} else {
		c.keepAliveDeadline = time.Time{}
	}
}

// ReleaseStreamBytes reports n bytes of stream id's data released by a
// consumer under [CreditOnRelease]: no longer retained,
// so the peer may be granted that much again. The stream-level window
// advances when the stream is still live; the connection-level window
// advances regardless, because its debt survives the stream. Safe from any
// goroutine.
func (c *Conn) ReleaseStreamBytes(id StreamID, n uint64) {
	c.release(id, n, n)
}

// ReleaseConnectionCredit and ReleaseStreamCredit are the two halves of
// [Conn.ReleaseStreamBytes], for a consumer that stops counting bytes
// against the connection before it stops holding them for the stream: a
// request body handed on as it arrives, whose stream window should follow
// its reader while the connection's keeps the other streams moving. Every
// delivered byte is still released once at each level. Safe from any
// goroutine.
func (c *Conn) ReleaseConnectionCredit(n uint64) {
	c.release(0, 0, n)
}

// ReleaseStreamCredit is the stream-level half of [Conn.ReleaseStreamBytes];
// see [Conn.ReleaseConnectionCredit]. The three are kept apart rather than
// folded into one call taking two counts: the whole release is the common
// case and names no level, and a split release names the level it moves.
func (c *Conn) ReleaseStreamCredit(id StreamID, n uint64) {
	c.release(id, n, 0)
}

// release advances stream id's window by stream bytes, when the stream is
// still live, and the connection's by conn bytes.
func (c *Conn) release(id StreamID, stream, conn uint64) {
	if stream == 0 && conn == 0 {
		return
	}
	var s *Stream
	if stream > 0 {
		c.mu.Lock()
		s = c.streams[id]
		c.mu.Unlock()
	}
	var nextMax uint64
	grant := false
	if s != nil {
		s.mu.Lock()
		grant, nextMax = s.grantLocked(stream)
		s.mu.Unlock()
	}
	c.mu.Lock()
	if grant {
		c.grants = appendStreamFrame(c.grants, frameMaxStreamData, id, nextMax)
	}
	if conn > 0 && c.connRecv.consume(conn) {
		c.grants = appendFrame(c.grants, frameMaxData, c.connRecv.nextMax())
	}
	c.flushControlLocked()
	c.mu.Unlock()
}

// settledStream is one stream frame's flow-control settlement in flight
// between settleBatchConsumption's passes: the stream, the bytes the batch
// delivered on it, and the MAX_STREAM_DATA value its consumption earned
// (zero for none — a real grant is never zero, offsets being cumulative).
type settledStream struct {
	s     *Stream
	n     uint64
	grant uint64
}

// handlePeerClose acts on the peer's CONNECTION_CLOSE: record it as a
// [ConnectionError] whatever its code — NO_ERROR included, since what a
// code means is the caller's to judge — and stop sending anything, including
// a close of this end's own (§10.2.2). A close that crossed this end's own is
// read in the closing state and drains it, but Err stays nil (failLocked).
//
// It does not close the connection: framesIn does, once the packet that
// carried the frame has had its fourth pass. Without that pass the STREAM
// bytes of the same packet would be reassembled, acknowledged — so the peer
// counts them received — and then dropped, never moved to the read buffers or
// to the batch callback (dispatchDeltas); the same two frames in two packets
// are delivered normally, so whether the application saw the bytes would
// depend on how the peer had filled its packets. No text requires the
// delivery — §10.2 lets an endpoint treat open streams as implicitly reset —
// but this package's own contract announces it: Read serves s.buf first, and
// dispatchDeltas is written around "the bytes the peer did send are read
// first". The close waits for that pass too: a Read already parked wakes on
// the closed channel, and were that channel closed before the bytes reach
// s.buf, the Read would find the buffer still empty and report the close in
// their place, where a Read that came later gets the bytes.
//
// Nothing leaves for the frames of the packet, those ahead of the close
// included, nor meanwhile: framesIn has the connection draining from the
// parse of a packet that carries the close, where an endpoint "MUST NOT send
// any packets" (§10.2.2), and writePacketLocked refuses them. The frames
// ahead are still acted on, and their bytes delivered above; only what they
// provoke stays unsent.
//
// framesIn calls it from that parse (drainOnPeerClose), not at the frame's
// turn: the draining state and the error are set under one lock, so nothing
// that reads the one — a Shutdown in drain — finds the other missing.
func (c *Conn) handlePeerClose(f Frame) {
	c.mu.Lock()
	c.enterDrainingLocked()
	var err error = &ConnectionError{Code: f.value, Application: f.Type == frameConnectionClose|1, Reason: string(f.Data)}
	if cause := c.earlyCauseLocked(f); cause != nil {
		// DialEarly's doing is the cause, the peer's code the
		// symptom. A narrowed ClientHello that left without 0-RTT
		// matches the sentinel all the same, under a text that does
		// not speak of streams none were opened on.
		head := ErrEarlyDataRejected
		if !c.earlyOffered {
			head = errNoEarlySent
		}
		err = fmt.Errorf("%w: %w: %w", head, cause, err)
	}
	c.failLocked(err)
	c.mu.Unlock()
}

// earlyCauseLocked is what DialEarly did to the peer's close f, or nil.
// Only a transport close before the handshake completed can be its doing,
// and on a client one of two ways. A 0-RTT offer crypto/tls made
// (earlyOffered) that the server answered with a HelloRetryRequest
// (earlyHRR), closed with decrypt_error, CRYPTO_ERROR 0x0133: the alert a
// server that knows the ticket sends for the second ClientHello, whose
// binders crypto/tls got wrong (errEarlyHelloRetry). A ClientHello that
// offered the ticket's group alone (earlyNarrowed), refused with
// handshake_failure or insufficient_security (RFC 9846 §4.2.1),
// CRYPTO_ERROR 0x0128 or 0x0147 (RFC 9001 §4.8): the narrowing is the
// cause whether 0-RTT left with it or not, since the ticket earlyTLSConfig
// looked at may be gone — another Dial on the cache took it — before the
// handshake asks for one (errEarlyGroupRefused). The alert is all it
// reads: the same alert sent for another cause gets the same label, which
// DialEarly's godoc owns up to, and any other close is the peer's alone. A
// connection whose handshake completed survived both — a server that did
// not know the ticket checked no binder — and any close of it is the
// peer's alone. Called under mu, which handlePeerClose holds.
func (c *Conn) earlyCauseLocked(f Frame) error {
	if !c.isClient {
		return nil
	}
	select {
	case <-c.hsComplete:
		return nil
	default:
	}
	if f.Type != frameConnectionClose {
		return nil
	}
	switch {
	case c.earlyOffered && c.earlyHRR && f.value == transportCryptoErrorBase+alertDecryptError:
		return errEarlyHelloRetry
	case c.earlyNarrowed && (f.value == transportCryptoErrorBase+alertHandshakeFailure || f.value == transportCryptoErrorBase+alertInsufficientSecurity):
		return errEarlyGroupRefused
	}
	return nil
}

func (c *Conn) noteDiscard() {
	c.mu.Lock()
	c.discarded++
	c.mu.Unlock()
}

// noteReadError counts a failed read of the connection's own socket
// (Stats.ReadErrors).
func (c *Conn) noteReadError() {
	c.mu.Lock()
	c.readErrors++
	c.mu.Unlock()
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// sameAddr compares two addresses for "the same peer". It runs on every
// received datagram, so the UDP case compares netip values — no
// allocation — where rendering both to strings cost six. Unmap keeps the
// string comparison's equivalence of an IPv4 address and its IPv4-mapped
// IPv6 form, which a dual-stack socket reports interchangeably.
func sameAddr(a, b net.Addr) bool {
	if a == nil || b == nil {
		return a == b
	}
	if ua, ok := a.(*net.UDPAddr); ok {
		if ub, ok := b.(*net.UDPAddr); ok {
			pa, pb := ua.AddrPort(), ub.AddrPort()
			return pa.Port() == pb.Port() && pa.Addr().Unmap() == pb.Addr().Unmap()
		}
	}
	return a.Network() == b.Network() && a.String() == b.String()
}

// readBufs are the socket read buffers of one handshake, allocated by its
// first read and reused by the next, as readLoop reuses its own: receive
// copies what it keeps of a datagram (a packet held for its keys), never the
// buffer itself.
type readBufs struct{ buf, oob []byte }

// readOne reads one datagram and folds it in — the handshake's synchronous
// read path. got reports that a datagram was read: an error with got false
// is the socket's (or the deadline's), one with got true is what the
// datagram provoked. For a [Listener]-managed connection (c.incoming set),
// it waits on the listener's feed instead of the socket, which it does not
// own exclusively; see readLoopFed's longer explanation of why.
func (c *Conn) readOne(deadline time.Time, rb *readBufs) (got bool, err error) {
	if c.incoming != nil {
		return c.readOneFed(deadline)
	}
	if rb.buf == nil {
		rb.buf, rb.oob = make([]byte, c.recvBufSize()), make([]byte, udp.PacketInfoLen)
	}
	buf, oob := rb.buf, rb.oob
	if err := c.pc.SetReadDeadline(deadline); err != nil {
		return false, err
	}
	// After arming, as in readLoop: a Close that expired the deadline
	// before this call re-armed it would otherwise be waited out. A
	// refusal wake (hsWake) that landed before the arming is taken the
	// same way: the re-armed deadline erased its expiry.
	select {
	case <-c.closed:
		return false, net.ErrClosed
	default:
	}
	c.mu.Lock()
	woke := c.hsWake
	c.hsWake = false
	c.mu.Unlock()
	if woke {
		return false, os.ErrDeadlineExceeded
	}
	n, addr, ecn, err := readDatagram(c.pc, c.ecnRecv, buf, oob)
	if err != nil {
		return false, err
	}
	return true, c.receiveGathered(rawDatagram{data: buf[:n], from: addr, ecn: ecn})
}

// receiveGathered is receive under datagram gathering, for the handshake's
// synchronous read path: what the datagram provokes (its ACK, mostly) is
// held until handshake()'s pump has added the CRYPTO flight, and the two
// leave together.
func (c *Conn) receiveGathered(d rawDatagram) error {
	c.mu.Lock()
	c.rxVia, c.rxECN = d.via, d.ecn
	c.gatherLocked(true)
	c.mu.Unlock()
	return c.receive(d.data, d.from)
}

func (c *Conn) readOneFed(deadline time.Time) (got bool, err error) {
	wait := max(time.Until(deadline), 0)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-c.closed:
		return false, net.ErrClosed
	case d, ok := <-c.incoming:
		if !ok {
			return false, net.ErrClosed
		}
		return true, c.receiveGathered(d)
	case <-timer.C:
		return false, os.ErrDeadlineExceeded
	}
}

// takeScratch and storeScratch reuse one delta buffer across packets. Stream
// deliveries append into it and the batch callback borrows sub-slices of it
// for the duration of the call — the batch contract everywhere in this
// project. If an append outgrows it mid-packet, the earlier sub-slices keep
// the old backing array alive and stay valid; the grown one is what is kept.
func (c *Conn) takeScratch() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.deltaScratch
	if s == nil {
		s = make([]byte, 0, 4096)
	}
	c.deltaScratch = nil
	return s[:0]
}

// maxKeptDelta is the largest delta buffer kept from one packet to the next:
// far past what a packet of in-order data needs (its datagram), far under
// what a filled gap releases at once — up to the connection's window. Kept
// at that size, the buffer would be held for the connection's whole life on
// the strength of one packet; the next gap filled grows it again, once.
const maxKeptDelta = 64 << 10

func (c *Conn) storeScratch(s []byte) {
	if cap(s) > maxKeptDelta {
		s = nil
	}
	c.mu.Lock()
	c.deltaScratch = s
	c.mu.Unlock()
}

// addGrowth adds one frame's stream growth to a packet's sum, held just past
// varint.Max: a stream's growth is at most that, so neither the sum nor the
// connection's highest offset plus it can wrap, and a sum past every limit
// the connection can grant is refused as such. Summed bare, five streams
// taken to 2^62-1 in one packet would wrap it to almost nothing, and the
// connection's limit count none of their bytes.
func addGrowth(sum, growth uint64) uint64 {
	return min(sum+growth, varint.Max+1)
}
