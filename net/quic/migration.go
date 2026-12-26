package quic

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Connection-identifier rotation and server-side passive migration, RFC 9000
// §5.1 and §9.
//
// The shape in one paragraph: every connection issues alternative
// identifiers for itself (NEW_CONNECTION_ID) once its handshake confirms — a
// [Listener]-managed one registers them in the listener's demux table so a
// packet naming any of them still routes, one that owns its socket needs no
// table, every datagram on it being its own; every connection pools the
// identifiers its *peer* issues and honours Retire Prior To by switching
// what it sends under; and a
// server that sees a 1-RTT packet arrive from a new address follows the
// client there — new path unvalidated and amplification-limited until a
// PATH_CHALLENGE round trip proves it, congestion and round-trip state reset
// because the old path's numbers say nothing about the new one, the old path
// challenged too (§9.3.3), and a new path that never validates abandoned
// for the last validated one (§9.3.2).

// pathProbeMaxRetransmits is how many times an unanswered PATH_CHALLENGE is
// resent before this end gives up on a path. A server whose migrated path
// never validated reverts to the last validated one (RFC 9000 §9.3.2) —
// it does not kill the connection: if the peer is gone from both, the idle
// timer is the one deadline that already exists for exactly that silence.
const pathProbeMaxRetransmits = 3

// cidRegistrar is what a connection issues its additional identifiers
// through. A [Listener] gives each connection it manages the ability to add
// and remove routing entries in the shared demux table; a connection that
// owns its socket — [Dial], standalone accept — gets an [ownerRegistrar],
// which routes nothing. Issuing is only a SHOULD (RFC 9000 §5.1.1), but a
// peer that got no identifier cannot follow this end across a NAT rebind:
// §9.5 forbids sending under one identifier to two destination addresses,
// so a server with no spare one cannot probe the client's new address —
// quic-go logs "skipping validation of new path … since no connection ID is
// available" and keeps sending to the address the NAT abandoned, until the
// idle timer ends the connection (a NAT rebinding, against a Dial that
// issued none).
//
// Lock order: these are called with the connection's mu held and take the
// listener's own lock inside — Conn.mu before Listener.mu, never the
// reverse (nothing under Listener.mu ever takes a connection's).
type cidRegistrar interface {
	// addLocalCID mints a fresh [listenerCIDLen]-byte identifier, collision
	// -checked against the demux table, registers it as routing to c, and
	// returns it.
	addLocalCID(c *Conn) ([]byte, error)
	// removeLocalCID drops one identifier's routing entry.
	removeLocalCID(cid []byte)
	// resetTokenFor derives the stateless reset token for one identifier
	// this registrar issued (RFC 9000 §10.3). Derived, not stored: the
	// whole point of a stateless reset is that it can be sent after every
	// trace of the connection is gone, which only a key the registrar
	// keeps for its own lifetime can honour.
	resetTokenFor(cid []byte) [16]byte
	// peerTokenAdded and peerTokenRetired follow the stateless reset tokens
	// the peer announced for its identifiers, as they enter c's pool and
	// leave it: a listener finds the connection a stateless reset is for by
	// its token (Listener.resetFor), not by walking connections. A zero
	// token, an identifier the peer gave none, is never passed.
	peerTokenAdded(c *Conn, token [16]byte)
	peerTokenRetired(c *Conn, token [16]byte)
}

// ownerRegistrar is the registrar of a connection that owns its socket —
// [Dial], standalone accept. Routing is nothing: every datagram the socket
// yields belongs to this one connection whatever identifier it names, and
// receive already matches any entry of localCIDs. What remains is minting
// identifiers of scid's length (the short header is parsed at that length)
// and deriving the reset token each NEW_CONNECTION_ID must carry (§19.15)
// from a per-connection key, so none is stored. No reset is ever sent from
// here — the socket goes with the connection — which §10.3 allows: the
// token only has to be unpredictable.
type ownerRegistrar struct {
	resetKey [32]byte
}

func newOwnerRegistrar() (*ownerRegistrar, error) {
	r := &ownerRegistrar{}
	if _, err := rand.Read(r.resetKey[:]); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *ownerRegistrar) addLocalCID(c *Conn) ([]byte, error) {
	return randomID(len(c.scid))
}

func (r *ownerRegistrar) removeLocalCID([]byte) {}

func (r *ownerRegistrar) peerTokenAdded(*Conn, [16]byte) {}

func (r *ownerRegistrar) peerTokenRetired(*Conn, [16]byte) {}

// setPeerLocked is the one way peer changes once the connection is live.
// Callers hold mu.
func (c *Conn) setPeerLocked(to net.Addr) {
	c.peer = to
	c.peerSeen.Store(&to)
}

// notePeerTokenLocked tells the registrar a peer identifier's stateless
// reset token entered the pool (added) or left it. Callers hold mu.
func (c *Conn) notePeerTokenLocked(token [16]byte, added bool) {
	if c.registrar == nil || token == ([16]byte{}) {
		return
	}
	if added {
		c.registrar.peerTokenAdded(c, token)
	} else {
		c.registrar.peerTokenRetired(c, token)
	}
}

func (r *ownerRegistrar) resetTokenFor(cid []byte) [16]byte {
	mac := hmac.New(sha256.New, r.resetKey[:])
	mac.Write(cid)
	var token [16]byte
	copy(token[:], mac.Sum(nil))
	return token
}

// localCID is one identifier this end answers to. Sequence 0 is the
// connection's original scid; higher sequences were issued via
// NEW_CONNECTION_ID.
type localCID struct {
	seq uint64
	cid []byte
	// used says an authenticated packet of the peer's arrived under it:
	// an active identifier not used yet is the peer's spare, whatever its
	// sequence — a peer may move to the newest first.
	used bool
	// frame is the NEW_CONNECTION_ID that issued it, for as long as it
	// rides every challenge of a client's Rebind (renewLocalCIDsLocked):
	// until one is answered. Nil for an identifier issued by the control
	// queue, where loss recovery has charge of it.
	frame []byte
}

// peerCID is one identifier the peer issued for itself, pooled until this
// end switches its sends to it or the peer retires it. The stateless reset
// token is what isStatelessReset compares an unroutable datagram's tail
// against (§10.3.1); all-zero means the peer never announced one for this
// identifier.
type peerCID struct {
	seq   uint64
	cid   []byte
	token [16]byte
	used  bool // ever been this end's destination identifier
}

// pathProbe is one in-flight PATH_CHALLENGE on a migrated, not-yet-validated
// path.
type pathProbe struct {
	pending     bool
	data        [8]byte
	sentAt      time.Time
	retransmits int
	// fatal marks a probe whose failure ends the connection: the client
	// side of [Conn.Rebind], where the old path is gone and there is
	// nothing to fall back to. A server's probe of a migrated client is
	// never fatal while a validated path is known: the server returns to it
	// (§9.3.2, revertToValidatedLocked).
	fatal bool
	// owed says the path in use is unproven and no challenge of its own is
	// in flight. Either a probe from the preferred socket (via) took its
	// place: an answer at full size serves for both, and the end of that
	// probe without one starts the path's own again when the address is
	// proven and its size is not, and returns to the last validated path
	// when the address is not either (abandonViaProbeLocked), unless the
	// probe was given up for want of an identifier, which starts the path's
	// own again either way (giveUpPathProbeLocked). Or its
	// validation failed while no identifier of the peer's could go to the
	// path to return to, and the peer's next packet starts it again
	// (resumeValidationLocked).
	owed bool
	// target and targetCID are set while a client probes the server's
	// preferred address (§9.6.1, §9.6.2): the challenge goes there, under that
	// identifier, while everything else stays on the path in use. A
	// matching response moves the connection; silence leaves it where it
	// is, without error — the path in use still works.
	target    net.Addr
	targetCID []byte
	// via is set while a server probes the client from its preferred-address
	// socket (§9.6.2: "the server MUST probe on the path toward the client
	// from its preferred address") before the connection has moved there:
	// the challenge leaves by that socket, under targetCID, while
	// everything else still leaves by the socket in use. The client's first
	// non-probing packet on that socket moves the connection and adopts
	// the identifier; silence drops the probe and moves nothing.
	via net.PacketConn
	// sent and full record whether the current data has left and whether
	// every datagram carrying it was expanded to 1200 bytes. A response to
	// a smaller probe validates the address but not the path MTU, and
	// §8.2.1 then requires a second, full-size validation.
	sent, full bool
	// oldPending and oldData are a server's §9.3.3 challenge on the path
	// it migrated away from, which induces the legitimate peer to send
	// there — what defeats a migration forged from copied packets. oldPeer,
	// oldPC, oldSeq and oldLocalSeq are that path, the identifier it used
	// and the one of this end its packets named (Conn.pathLocalSeq); it is the
	// path left, validated or not (§9.3.3 names "the previously active
	// path", and a chained migration leaves an unproven one), and
	// oldValidated says which: an answer from an unproven one makes it the
	// last validated path, §9.3.2's fallback.
	//
	// oldRecv and oldSent are that path's own §8.1 books, carried over when
	// it is left unproven: the first challenge goes before c.peer moves, so
	// the path in use pays for it, but the resends go afterwards, toward an
	// address that is then neither c.peer nor c.offPath.addr — the only
	// off-path address writePacketLocked keeps books for. With no books of
	// their own nothing would count those bytes: four 1200-byte datagrams
	// toward an address credited with a few dozen, and §9.3.3's "any
	// subsequent migration to another path restarts this entire process" arms
	// a fresh series each time. Two authenticated packets copied from two
	// successive addresses are enough for that, and the address in the middle
	// is a victim whose source may have been forged. oldSentOnce says a
	// challenge already went, so the next carries fresh data (§8.2.1, as
	// sendPathChallengeLocked does for the path in use). oldSentAt and
	// oldRetransmits drive its resends (oldPathDeadlineLocked), whatever
	// becomes of the probe of the path in use.
	oldPending     bool
	oldData        [8]byte
	oldPeer        net.Addr
	oldPC          net.PacketConn
	oldSeq         uint64
	oldLocalSeq    uint64
	oldValidated   bool
	oldSentOnce    bool
	oldSentAt      time.Time
	oldRetransmits int
	oldRecv        int64
	oldSent        int64
	// viaValidated and viaNonProbing are §9.6.2's two conditions for a
	// server to send from its preferred address: the probe it sent from
	// via was answered, and a non-probing packet with a new largest number
	// arrived there. The move (movePreferredLocked) waits for both, in
	// either order — the client's answer may trail its first data.
	// viaLocalSeq is the local identifier that packet named, the path's.
	viaValidated  bool
	viaNonProbing bool
	viaLocalSeq   uint64
}

// preferredAddress reports the address the server asked this client to move
// to (RFC 9000 §9.6), for this connection's address family, or nil: none
// was offered, or this is a server. The move itself is automatic once the
// handshake confirms — a validated preferred path becomes the connection's
// path, counted in [Stats.Migrations]; one that never validates leaves the
// connection on the handshake's path. Internal: a caller sees the move
// through [Stats.Migrations], and only this package's tests need the
// address itself.
func (c *Conn) preferredAddress() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.preferred
}

// localCIDSeqFor says whether an incoming short-header packet's destination
// identifier is one this connection currently answers to, and which sequence
// number it carries — the RETIRE_CONNECTION_ID check in §19.16 needs the
// arrival identifier by number.
func (c *Conn) localCIDSeqFor(dcid []byte) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.localCIDs {
		if bytes.Equal(e.cid, dcid) {
			return e.seq, true
		}
	}
	return 0, false
}

// issueLocalCIDsLocked tops the set of identifiers this end answers to up to
// min(the peer's active_connection_id_limit, this end's own), issuing
// each new one as a NEW_CONNECTION_ID on the control queue — which rides the
// next packet's retransmittable payload, so a lost one is resent like any
// other control frame. This end's own limit caps it whatever the peer's
// invites: each identifier is a demux-table entry, so the figure a
// deployment chose for the peer's identifiers (4 by default, enough for a
// NAT rebind and a deliberate rotation to overlap) is the one it pays for
// its own. No-op before the handshake confirms (§5.1.1 wants
// them in 1-RTT packets the peer is known able to read), or on a connection
// a test built by hand with no registrar at all.
//
// At most limit NEW_CONNECTION_ID frames wait on the queue at once. Each
// RETIRE_CONNECTION_ID the peer sends costs it two bytes and makes this end
// queue a 29-byte replacement, and the sequences are predictable. A
// sequence still on the queue was not sent, and retiring it is the §19.16
// violation handleRetireConnectionID refuses (sentLocalSeq): a packet of
// retirements stops at the first replacement it would have to guess, where
// one of 1200 bytes could otherwise retire four hundred identifiers and
// grow the control queue at ten times the rate of the peer's line. Once the
// queue holds its limit all the same, a retirement drops the identifier
// without a replacement (§5.1.1 only asks that one SHOULD follow, and lets
// an endpoint limit what it issues); a conformant peer, which can only
// retire what it was sent, never meets the bound. The deficit is made
// up when the queue drains: flushControlLocked tops up after every
// processed packet, once the frames waiting have left.
//
// The peer is also kept with a spare when it holds on to identifiers it has
// stopped using. Once it has sent under every active identifier, with the
// set full, it has nothing left for the next new path, and
// a peer that will not reuse the current identifier on a rebound address
// (§9.5 only lets it) stops following this end: nginx logs "no available
// client ids for new path" and keeps sending to the port the NAT
// abandoned, its old identifier never retired despite §5.1.2's SHOULD
// (nginx with active_connection_id_limit 2, across a rebinding). The next
// NEW_CONNECTION_ID then carries Retire Prior To at the sequence in use
// (§5.1.2), which §5.1.1 lets exceed the peer's limit for as long as the
// retirements take; the entries below it stop counting as active but keep
// routing until the peer retires them. The value is raised again here only
// once those have all left, as §5.1.2 asks (renewLocalCIDsLocked is the one
// exception). A spare is any active identifier the peer has not sent under,
// not only a higher sequence: lsquic moves to the newest first, and a Retire
// Prior To sent while it still holds unused ones retires the identifier of
// the path it is leaving, which its own retirement then trips over (up to
// its 4.12.0, an assertion in its maybe_retire_dcid).
// Callers hold mu.
func (c *Conn) issueLocalCIDsLocked() {
	if c.registrar == nil || !c.handshakeConfirmed {
		return
	}
	limit := c.localCIDLimitLocked()
	if c.peerLocalSeq > c.localRetirePrior && c.activeLocalCIDsLocked() >= limit {
		spare, pending := false, false
		for _, e := range c.localCIDs {
			spare = spare || (e.seq >= c.localRetirePrior && !e.used)
			pending = pending || e.seq < c.localRetirePrior
		}
		if !spare && !pending {
			c.localRetirePrior = c.peerLocalSeq
		}
	}
	for c.activeLocalCIDsLocked() < limit && uint64(len(c.controlNewCIDs)) < limit {
		queue, ok := c.appendLocalCIDLocked(c.control)
		if !ok {
			return // a full table or a dying listener; the connection works without
		}
		c.control = queue
		c.controlNewCIDs = append(c.controlNewCIDs, c.nextLocalSeq-1)
	}
}

// maxNewConnectionIDFrame is the longest NEW_CONNECTION_ID frame (RFC 9000
// §19.15): a one-byte type, two integers of eight, the length, an identifier
// of twenty bytes and the reset token.
const maxNewConnectionIDFrame = 1 + 8 + 8 + 1 + 20 + 16

// appendLocalCIDLocked issues one identifier more and appends its
// NEW_CONNECTION_ID to dst, with the Retire Prior To in force. ok is false,
// and dst untouched, when the registrar gives none. Callers hold mu.
func (c *Conn) appendLocalCIDLocked(dst []byte) (_ []byte, ok bool) {
	cid, err := c.registrar.addLocalCID(c)
	if err != nil {
		return dst, false
	}
	// Derived from the registrar's key, so the listener can honour the
	// token in a stateless reset long after this connection is gone.
	token := c.registrar.resetTokenFor(cid)
	seq := c.nextLocalSeq
	c.nextLocalSeq++
	c.localCIDs = append(c.localCIDs, localCID{seq: seq, cid: cid})
	dst = appendFrame(dst, frameNewConnectionID, seq, c.localRetirePrior)
	dst = append(dst, byte(len(cid))) //nolint:gosec // G115: a connection ID is at most 20 bytes
	dst = append(dst, cid...)
	return append(dst, token[:]...), true
}

// localCIDLimitLocked is how many identifiers this end keeps active at its
// peer: the smaller of the two ends' active_connection_id_limit
// (issueLocalCIDsLocked). Callers hold mu.
func (c *Conn) localCIDLimitLocked() uint64 {
	limit := uint64(2) // the RFC 9000 §18.2 default when the peer announced nothing
	if c.hasPeerParams && c.peerParams.ActiveConnIDLimit != 0 {
		limit = c.peerParams.ActiveConnIDLimit
	}
	return min(limit, c.params.ActiveConnIDLimit)
}

// renewLocalCIDsLocked replaces every identifier the server holds of a client
// whose Rebind goes unanswered. The server may have none left to answer the
// new address under, and what would bring it others, its retirements, goes to
// the address left. The Retire Prior To the new ones carry asks for every
// earlier one back, which keeps the set within the peer's limit (§5.1.1).
//
// They ride the challenge itself and every one after it, until one is
// answered (appendChallengeLocked). RFC 9000 §9.5: "If a peer might have
// exhausted available connection IDs, a migrating endpoint could include a
// NEW_CONNECTION_ID frame in all packets sent on a new network path." The
// control queue would hold them back: a few small writes fill the congestion
// window of a path nothing is acknowledged on, and only a server that can
// answer opens it again. A challenge waits for no window, and the next one
// makes up for its loss. Those a datagram has no room for, at limits far over
// the default, do go by the queue (issueLocalCIDsLocked).
//
// The retirements an earlier Retire Prior To asked for may be among those
// lost to the address left, so this one does not wait for them, against a
// SHOULD NOT of §5.1.2. It holds to the bound the same section lets the peer
// set, "at least twice the value of the active_connection_id_limit transport
// parameter": with two sets still to come back, a third is not asked for, and
// the Rebind goes on with the identifiers sent. Callers hold mu.
func (c *Conn) renewLocalCIDsLocked() {
	if c.registrar == nil || uint64(len(c.localCIDs)) > 2*c.localCIDLimitLocked() {
		return
	}
	c.localRetirePrior = c.nextLocalSeq
	room := c.maxStreamChunk() - pathChallengeLen
	for _, e := range c.localCIDs {
		room -= len(e.frame) // an earlier Rebind's, never answered
	}
	for limit := c.localCIDLimitLocked(); room >= maxNewConnectionIDFrame && c.activeLocalCIDsLocked() < limit; {
		frame, ok := c.appendLocalCIDLocked(nil)
		if !ok {
			return
		}
		c.localCIDs[len(c.localCIDs)-1].frame = frame
		room -= len(frame)
	}
	c.issueLocalCIDsLocked()
}

// pathChallengeLen is a PATH_CHALLENGE frame's size: type and data.
const pathChallengeLen = 1 + 8

// appendChallengeLocked appends a PATH_CHALLENGE of this data, behind the
// identifiers a client's unanswered Rebind has renewed, the same frames each
// time: the same sequences, the same tokens (§19.15). They come first, for
// the peer to have them when it answers. They are probing frames like the
// challenge (§9.1), and take the place of padding. Each counts as sent from
// here (sentLocalSeq). Callers hold mu.
func (c *Conn) appendChallengeLocked(dst []byte, data [8]byte) []byte {
	for _, e := range c.localCIDs {
		if e.frame != nil {
			c.sentLocalSeq = max(c.sentLocalSeq, e.seq+1)
		}
		dst = append(dst, e.frame...)
	}
	dst = varint.Append(dst, framePathChallenge)
	return append(dst, data[:]...)
}

// challengeAnsweredLocked notes that a challenge was answered: the peer has
// the identifiers it carried, which are sent no more. The answer is matched
// on the latest data, so it speaks for a datagram that carried them all.
// Callers hold mu.
func (c *Conn) challengeAnsweredLocked() {
	for i := range c.localCIDs {
		c.localCIDs[i].frame = nil
	}
}

// activeLocalCIDsLocked counts the identifiers the peer may still hold
// active: those at or past the Retire Prior To this end has asked for.
// Callers hold mu.
func (c *Conn) activeLocalCIDsLocked() uint64 {
	var n uint64
	for _, e := range c.localCIDs {
		if e.seq >= c.localRetirePrior {
			n++
		}
	}
	return n
}

// handleRetireConnectionID acts on the peer retiring one of this end's
// identifiers (§19.16): the entry is dropped from the demux table and a
// replacement issued, keeping the active count — within the bound
// issueLocalCIDsLocked explains. The two violations the section names are
// checked first — a sequence past any this end sent (one issued but still
// queued included), and the identifier the frame's own packet arrived under
// (retiring the thing you are using to say so proves the sender confused,
// and §5.1.2 forbids honouring it). The second holds for an identifier this
// end asked back too: the peer known to do it, lsquic (4.13.0) on a path it
// was validating, never gives that path another, and would go on under one
// that routes nowhere.
// It reports whether it moved anything, which the frame loop turns into
// rxProgress. That field is the receive goroutine's alone (conn.go), and
// every handler runs on it, so setting it under the lock, as
// handleNewConnectionID and handlePathResponse do, is as safe as here at
// the call site. A duplicate retirement moves nothing and is counted
// non-productive (RFC 9000 §21.9).
func (c *Conn) handleRetireConnectionID(seq uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if seq >= c.sentLocalSeq {
		return false, &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: the peer retired connection identifier %d, which this end has not sent", ErrQUIC, seq),
		}
	}
	if seq == c.rxLocalCIDSeq {
		return false, &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: the peer retired the connection identifier its own packet arrived on", ErrQUIC),
		}
	}
	for i, e := range c.localCIDs {
		if e.seq != seq {
			continue
		}
		c.localCIDs = append(c.localCIDs[:i], c.localCIDs[i+1:]...)
		if c.registrar != nil {
			c.registrar.removeLocalCID(e.cid)
		}
		c.issueLocalCIDsLocked()
		return true, nil
	}
	// Already retired: a retransmitted frame, tolerated like any duplicate.
	return false, nil
}

// handleNewConnectionID pools an identifier the peer issued for itself
// (§19.15) and honours its Retire Prior To field — including switching this
// end's sends to a fresh identifier when the one in use is among the
// retired, which is the rotation a load balancer forces. The field is
// honoured on every accepted frame, a repeated one or one for an identifier
// this end retired included (§5.1.2: "Upon receipt of an increased Retire
// Prior To field, the peer MUST stop using the corresponding connection IDs").
// The identifier in use is retired only once sends have moved off it, so a
// frame that leaves nothing to move to holds that retirement back until the
// next frame (retirePeerCIDsBeforeLocked).
//
// Two MAYs are left aside: a stateless-reset token repeated under another
// sequence (§10.3.2) and an identifier repeated under another sequence
// (§19.15) are not looked for. Finding them is a scan of every active entry
// per frame, and the repetition only confuses the peer's own resets and
// retirements. The third case of the same MAY — a sequence number used for
// another identifier — costs one lookup in the pool, and is taken: it is
// refused as PROTOCOL_VIOLATION (§19.15).
func (c *Conn) handleNewConnectionID(f Frame, now time.Time) error {
	cid := f.Data[:len(f.Data)-16]
	var token [16]byte
	copy(token[:], f.Data[len(f.Data)-16:])
	seq, retire := f.value, f.offset

	c.mu.Lock()
	defer c.mu.Unlock()
	// §19.15: an endpoint whose peer took a zero-length identifier has
	// nothing to rotate and MUST treat the frame as PROTOCOL_VIOLATION.
	if len(c.dcid) == 0 {
		return &transportError{
			code: transportProtocolViolation,
			err:  fmt.Errorf("%w: NEW_CONNECTION_ID on a connection with a zero-length peer identifier", ErrQUIC),
		}
	}
	for i := range c.peerCIDs {
		e := &c.peerCIDs[i]
		if e.seq != seq {
			continue
		}
		if !bytes.Equal(e.cid, cid) || e.token != token {
			return &transportError{
				code: transportProtocolViolation,
				err:  fmt.Errorf("%w: NEW_CONNECTION_ID repeated sequence %d with different content", ErrQUIC, seq),
			}
		}
		// A retransmission; honouring its Retire Prior To again below is
		// idempotent.
		return c.retirePeerCIDsBeforeLocked(retire, now)
	}
	if seq < c.peerRetirePrior || c.retiredSelfLocked(seq) {
		// §5.1.2: an identifier that arrives already ordered retired is
		// retired at once, never pooled. The same for one this end retired
		// itself: the frame is a retransmission (§13.3 makes the peer
		// resend it with no exemption for an identifier retired since), and
		// pooling it as new would push the pool past the limit this end
		// advertised, which closes the connection on a conformant peer.
		// Answering with RETIRE_CONNECTION_ID again is what §19.16 asks of
		// an identifier this end will not use, and queueRetireLocked drops
		// a duplicate still waiting in the queue. Its Retire Prior To still
		// counts: §13.3 fixes the sequence number of a retransmission, not
		// that field, and §5.1.2 has an increased one obeyed.
		if err := c.retirePeerCIDsBeforeLocked(retire, now); err != nil {
			return err
		}
		return c.queueRetireLocked(seq)
	}
	c.peerCIDs = append(c.peerCIDs, peerCID{seq: seq, cid: append([]byte(nil), cid...), token: token})
	c.notePeerTokenLocked(token, true)
	c.rxProgress = true
	if err := c.retirePeerCIDsBeforeLocked(retire, now); err != nil {
		return err
	}
	// The limit this end advertised (§5.1.1, counted after retirement): more
	// simultaneously-active peer identifiers than that is the dedicated
	// error, not a generic violation.
	if uint64(len(c.peerCIDs)) > c.params.ActiveConnIDLimit {
		return &transportError{
			code: transportConnectionIDLimit,
			err: fmt.Errorf("%w: the peer keeps %d identifiers active, over the %d this end advertised",
				ErrQUIC, len(c.peerCIDs), c.params.ActiveConnIDLimit),
		}
	}
	c.probePreferredDueLocked(now)
	return nil
}

// retirePeerCIDsBeforeLocked honours a Retire Prior To threshold, the one of
// every accepted frame whatever became of its identifier: pooled, a
// duplicate, retired by either end. Every pooled sequence below it is
// answered with RETIRE_CONNECTION_ID (reliable — the control queue rides
// retransmittable payloads) and dropped, except the identifier in use. When
// that one is below the threshold too, sending moves to a pooled identifier
// and only then is the old one retired: a RETIRE_CONNECTION_ID "MUST NOT refer
// to the Destination Connection ID field of the packet in which the frame is
// contained" (§19.16). When nothing else is pooled — only a frame for an
// identifier this end retired can take the rest of the pool — the identifier
// in use stays pooled, its token noted, and sending goes on under it until
// the next frame brings an identifier: the move is tried again on every call
// while currentPeerSeq is below peerRetirePrior. It sets rxProgress when it
// changed anything. Callers hold mu.
func (c *Conn) retirePeerCIDsBeforeLocked(retire uint64, now time.Time) error {
	changed := false
	if retire > c.peerRetirePrior {
		changed = true
		c.peerRetirePrior = retire
		if err := c.dropPeerCIDsBelowLocked(retire, c.currentPeerSeq); err != nil {
			return err
		}
	}
	if c.currentPeerSeq < c.peerRetirePrior && c.switchToFreshPeerCIDLocked(now) {
		// The pool holds nothing else below the threshold, so the move went
		// to an identifier at or above it, and the old one can go.
		changed = true
		if err := c.dropPeerCIDsBelowLocked(c.peerRetirePrior, c.currentPeerSeq); err != nil {
			return err
		}
	}
	if changed {
		c.rxProgress = true
		c.reaimProbesLocked(now)
	}
	return nil
}

// dropPeerCIDsBelowLocked answers every pooled sequence below limit, bar keep,
// with RETIRE_CONNECTION_ID, lifts its stateless reset token and takes it
// out of the pool. Callers hold mu.
func (c *Conn) dropPeerCIDsBelowLocked(limit, keep uint64) error {
	kept := c.peerCIDs[:0]
	for _, e := range c.peerCIDs {
		if e.seq < limit && e.seq != keep {
			if err := c.queueRetireLocked(e.seq); err != nil {
				return err
			}
			c.notePeerTokenLocked(e.token, false)
			continue
		}
		kept = append(kept, e)
	}
	c.peerCIDs = kept
	return nil
}

// reaimProbesLocked moves a probe whose identifier a Retire Prior To has
// just taken out of the pool onto a fresh one, never used on any path
// (§9.5), or gives the probe up when there is none: §5.1.2, "upon receipt
// of an increased Retire Prior To field, the peer MUST stop using the
// corresponding connection IDs". Two probes hold an identifier of their
// own beside the one in use — a client's of the server's preferred address
// (pathProbe.target, or preferredCandidate after a Rebind), a server's
// from its preferred socket (pathProbe.via) — and every resend, and the
// move that follows an answer, would otherwise go under the retired one;
// the move to the preferred address would then find it gone and send there
// under the identifier the original path uses, two addresses under one
// identifier. The answer is matched on the challenge data, not the
// identifier, so a probe moved here is still the same probe. Given up, a
// client's probe leaves the connection where it is (§9.6.1: when validation
// fails, "the client MUST continue sending all future packets to the
// server's original IP address"), and so does a server's, which validates
// anew an unproven migration whose challenge it had replaced
// (giveUpPathProbeLocked). Callers hold mu.
func (c *Conn) reaimProbesLocked(now time.Time) {
	if p := &c.pathProbe; len(p.targetCID) > 0 && !c.pooledPeerCIDLocked(p.targetCID) {
		if cid, _, ok := c.pickFreshPeerCIDLocked(); ok {
			p.targetCID = cid
		} else {
			c.giveUpPathProbeLocked(now)
		}
	}
	if p := &c.preferredCandidate; p.pending && len(p.cid) > 0 && !c.pooledPeerCIDLocked(p.cid) {
		if cid, _, ok := c.pickFreshPeerCIDLocked(); ok {
			p.cid = cid
		} else {
			*p = preferredCandidate{}
		}
	}
}

// giveUpPathProbeLocked gives up the probe that holds an identifier of its
// own (pathProbe.targetCID) once no identifier is left for it: a client's
// leaves the connection where it is, and so does a server's, which validates
// anew an unproven migration whose challenge it had replaced rather than
// return to the last validated path as its timer would
// (abandonViaProbeLocked). Callers hold mu.
func (c *Conn) giveUpPathProbeLocked(now time.Time) {
	p := &c.pathProbe
	switch {
	case p.via == nil:
		p.pending = false
		p.target, p.targetCID = nil, nil
	case c.amplActive:
		// The path in use is an unproven migration whose own challenge the
		// probe had replaced. §9.3.2 returns to the last validated path only
		// "when validation of a new peer address fails", and a probe given
		// up because its identifier left the pool (Retire Prior To) or went
		// to the path in use says nothing of the path: returning would send
		// to an address the peer may have left. The path in use is validated
		// anew instead, whether or not the return has an identifier of its
		// own, and the failure of that validation is what returns
		// (newPathDeadlineLocked).
		c.startPathChallengeLocked(now)
		c.kickTimer()
	default:
		c.abandonViaProbeLocked(now)
	}
}

// heldByAnotherPathLocked reports whether the identifier e is set aside for a
// path other than the one in use, whatever the one in use sends under: the
// path left while it is challenged (§9.3.3); the last path validated, which a
// move that never validates returns to (§9.3.2), for as long as the path in
// use is unproven and the return may go under it (returnOwnsLastSeqLocked); a
// probe in flight, toward an address or from the preferred socket; the
// preferred candidate; or an address answered. This is the one list of
// holders: peerCIDNeededLocked keeps what it names, pickPeerCIDLocked ranks it
// last, and releaseHeldCIDLocked ends most of what it names when the path in
// use takes the identifier: not the return to the last validated path, which
// loses the identifier instead, and with it the hold, unless the two paths
// are a NAT rebinding. Callers hold mu.
func (c *Conn) heldByAnotherPathLocked(e peerCID) bool {
	p := &c.pathProbe
	if (p.oldPending && e.seq == p.oldSeq) ||
		(c.pathUnprovenLocked() && e.seq == c.lastValidatedSeq && c.returnOwnsLastSeqLocked()) {
		return true
	}
	return len(e.cid) > 0 && (bytes.Equal(e.cid, p.targetCID) ||
		bytes.Equal(e.cid, c.preferredCandidate.cid) ||
		slices.ContainsFunc(c.answered, func(a answeredPath) bool { return bytes.Equal(e.cid, a.cid) }))
}

// releaseHeldCIDLocked ends what held, for another path, the identifier the
// path in use has just taken: §9.5, "an endpoint MUST NOT reuse a connection
// ID when sending to more than one destination address" and, from a second
// socket, "when sending from more than one local address". The probe a
// server sends from its preferred socket is ended like any other: a Retire
// Prior To that leaves the path in use only that identifier does not leave
// the two sharing it. So is the challenge of the path left (§9.3.3), which
// the resends would send there under it. The return to the last validated
// path (§9.3.2) is not ended but loses the identifier (lastValidatedTaken):
// returnCIDLocked does not give it back, unless the two paths share this
// end's identifier on the same socket, a NAT rebinding, where §9.5 lets the
// return "continue to use the current connection ID"; otherwise the return
// waits for one of its own. Callers hold mu.
func (c *Conn) releaseHeldCIDLocked(now time.Time) {
	cid := c.dcid
	if c.pathUnprovenLocked() && c.currentPeerSeq == c.lastValidatedSeq {
		c.lastValidatedTaken = true
	}
	if len(c.pathProbe.targetCID) > 0 && bytes.Equal(cid, c.pathProbe.targetCID) {
		c.giveUpPathProbeLocked(now)
	}
	if len(c.preferredCandidate.cid) > 0 && bytes.Equal(cid, c.preferredCandidate.cid) {
		c.preferredCandidate = preferredCandidate{}
	}
	if c.pathProbe.oldPending && c.pathProbe.oldSeq == c.currentPeerSeq {
		c.pathProbe.oldPending = false
	}
	c.answered = slices.DeleteFunc(c.answered, func(a answeredPath) bool { return bytes.Equal(cid, a.cid) })
}

// pooledPeerCIDLocked reports whether cid is still in the pool of peer
// identifiers. Callers hold mu.
func (c *Conn) pooledPeerCIDLocked(cid []byte) bool {
	for i := range c.peerCIDs {
		if bytes.Equal(c.peerCIDs[i].cid, cid) {
			return true
		}
	}
	return false
}

// queueRetireLocked queues one RETIRE_CONNECTION_ID, bounded. Every
// NEW_CONNECTION_ID whose Retire Prior To equals its own sequence costs the
// peer a dozen bytes and makes this end queue a retirement; a peer that
// then withholds its ACKs keeps the congestion window shut, the control
// queue never drains, and it grows by one frame per frame received.
// §5.1.2 lets an endpoint bound the retirements it tracks — it should
// allow at least twice active_connection_id_limit — and treat exceeding
// the bound as CONNECTION_ID_LIMIT_ERROR. A retirement still waiting in
// the queue is not queued twice: copies of one NEW_CONNECTION_ID for a
// sequence already retired each ask for it again (§19.16), and §19.15 says
// "receipt of the same frame multiple times MUST NOT be treated as a
// connection error" — without the check, twenty copies in one datagram
// fill the bound with the same frame and end the connection. The check
// reads the sequences of the retirements waiting (controlRetires), at most
// the bound, not the whole queue: a parse of every frame in it, the
// blocked frames of every stream at its limit included, cost each copy a
// walk of the queue a peer holding its ACKs keeps full. Callers hold mu.
func (c *Conn) queueRetireLocked(seq uint64) error {
	if slices.Contains(c.controlRetires, seq) {
		return nil
	}
	limit := max(2*min(c.params.ActiveConnIDLimit, maxActiveConnIDLimit), 8)
	if uint64(len(c.controlRetires)) >= limit {
		return &transportError{
			code: transportConnectionIDLimit,
			err: fmt.Errorf("%w: the peer forced %d connection identifier retirements this end has not yet sent",
				ErrQUIC, len(c.controlRetires)),
		}
	}
	c.control = appendFrame(c.control, frameRetireConnectionID, seq)
	c.controlRetires = append(c.controlRetires, seq)
	return nil
}

// switchToFreshPeerCIDLocked moves this end's sends, on the path in use, to
// a pooled peer identifier once a Retire Prior To has taken the one in use:
// §5.1.2, "the peer MUST stop using the corresponding connection IDs". It
// prefers one never used on any path, the lowest sequence among those, the
// change §9.5 allows "at any time": "to a value that has not been used on
// another path". Failing that it falls back to a used one, which has gone
// out on another path, as a rule to another address: sending under it here
// is the reuse §9.5 forbids, "an endpoint MUST NOT reuse a connection ID
// when sending to more than one destination address", but keeping the
// retired one breaks §5.1.2's MUST, and nothing else is left. The fallback
// costs one identifier seen on two paths, one of which this end has left or
// gives up now. Among used ones, one no other path holds comes first: a
// retirement the bound on the control queue refused leaves it pooled
// (retirePeerCIDLocked), and taking it ends nothing. One another path holds
// comes last, and when it is all that is left it goes to the path in use,
// and what held it is given up (releaseHeldCIDLocked): a probe, a
// candidate, an address answered, the challenge of the path left. The
// return to the last validated path is the exception that is not ended but
// stripped: that path has no identifier of its own until the peer issues
// one, except across a NAT rebinding, where the return goes on under the
// identifier in use (returnCIDLocked). It reports false when nothing but the
// identifier in use is pooled: a Retire Prior To repeated by a frame for an
// identifier this end retired can leave it so, and it then stays pooled, its
// retirement held back (§19.16), until the next frame brings an identifier
// (retirePeerCIDsBeforeLocked tries again). Retiring the identifier left is
// that caller's, once the switch has moved sends off it. A move to another
// peer address goes through mayFollowLocked instead. Callers hold mu.
//
// RFC 9000 §9.5 lets an endpoint change the identifier it sends under at
// any time; this one changes it on a new path only. On the same path a
// change unlinks nothing that address and timing do not already link, and
// it spends the peer's identifiers.
func (c *Conn) switchToFreshPeerCIDLocked(now time.Time) bool {
	pick := c.pickPeerCIDLocked(false)
	if pick < 0 {
		return false
	}
	c.adoptPeerCIDAtLocked(pick)
	c.releaseHeldCIDLocked(now)
	return true
}

// pickPeerCIDLocked chooses the pooled peer identifier a switch would move
// to — never the current one; one never used on any path before one that
// was, and a used one no other path holds before one that is held
// (heldByAnotherPathLocked), the lowest sequence among equals — or -1 when
// there is none. Both used ranks have gone out on another path; the first
// is a retirement the bound refused (retirePeerCIDLocked), which a switch
// takes without ending anything, the second one that switch would take from
// the path holding it. With unusedOnly, a used identifier is not a candidate:
// Rebind sends from a new local address, where §9.5 forbids reusing one.
// Callers hold mu.
func (c *Conn) pickPeerCIDLocked(unusedOnly bool) int {
	rank := func(e *peerCID) int {
		switch {
		case !e.used:
			return 0
		case c.heldByAnotherPathLocked(*e):
			return 2
		}
		return 1
	}
	pick := -1
	for i := range c.peerCIDs {
		e := &c.peerCIDs[i]
		if e.seq == c.currentPeerSeq || (unusedOnly && e.used) {
			continue
		}
		if pick == -1 || rank(e) < rank(&c.peerCIDs[pick]) ||
			(rank(e) == rank(&c.peerCIDs[pick]) && e.seq < c.peerCIDs[pick].seq) {
			pick = i
		}
	}
	return pick
}

// adoptPeerCIDAtLocked moves this end's sends to the pooled identifier at
// index i. Callers hold mu.
func (c *Conn) adoptPeerCIDAtLocked(i int) {
	e := &c.peerCIDs[i]
	e.used = true
	c.setDCIDLocked(e.cid)
	c.currentPeerSeq = e.seq
	// A fresh identifier starts a fresh linkability epoch; a spin value
	// carried across the rotation would tie the two (§17.4).
	c.rollSpinLocked()
}

// retirePeerCIDLocked retires one pooled peer identifier this end chose to
// stop using (§5.1.2): the RETIRE_CONNECTION_ID is queued and the entry
// leaves the pool, so nothing here sends under it again (§19.16). The
// control queue's bound on retirements is the peer's budget, counted
// against what its Retire Prior To forces; a retirement of this end's own
// that would cross it is not queued, and the identifier stays pooled as
// used until the next path that ends retires it (retireUnusedPeerCIDsLocked)
// or a Retire Prior To does. Meanwhile a Rebind never picks it, and the
// switch a Retire Prior To forces takes it only when no identifier never used
// is left, before one another path holds (switchToFreshPeerCIDLocked).
// Callers hold mu.
func (c *Conn) retirePeerCIDLocked(seq uint64) {
	if seq == c.currentPeerSeq {
		return
	}
	if err := c.queueRetireLocked(seq); err != nil {
		return
	}
	kept := c.peerCIDs[:0]
	for _, e := range c.peerCIDs {
		if e.seq != seq {
			kept = append(kept, e)
		} else {
			c.notePeerTokenLocked(e.token, false)
		}
	}
	c.peerCIDs = kept
	c.noteRetiredSelfLocked(seq)
}

// retireUnusedPeerCIDsLocked retires every peer identifier this end has sent
// under that no path needs any more (peerCIDNeededLocked). RFC 9000 §5.1.2:
// "Endpoints SHOULD retire connection IDs when they are no longer actively
// using either the local or destination address for which the connection ID
// was used" — and a peer at its limit issues the replacement the next move
// needs (§9.5) only for one retired. It is called wherever a path, or the
// probe of one, stops living, once the state says what remains: what is kept
// is computed from that state, never carried from one move to the next.
// Callers hold mu.
func (c *Conn) retireUnusedPeerCIDsLocked() {
	for _, e := range slices.Clone(c.peerCIDs) { // each retirement edits the pool
		if e.used && !c.peerCIDNeededLocked(e) {
			c.retirePeerCIDLocked(e.seq)
		}
	}
}

// peerCIDNeededLocked reports whether something may still be sent under the
// peer identifier e: it is the one in use, or another path holds it
// (heldByAnotherPathLocked): the last path proven, which a move that never
// validates returns to (§9.3.2), for as long as the path in use is unproven
// and the return may go under it; the path left, while that path is
// challenged (§9.3.3); a path being
// probed — the preferred address's, from either end — or an address
// answered (Conn.answered). Callers hold mu.
func (c *Conn) peerCIDNeededLocked(e peerCID) bool {
	return e.seq == c.currentPeerSeq || c.heldByAnotherPathLocked(e)
}

// maxRetiredSelf bounds peerRetiredSelf. Every entry is one identifier this
// end retired and whose NEW_CONNECTION_ID the peer may still retransmit;
// §13.3 has that retransmission follow the original by a probe timeout or
// two, so a handful is the window and the ring never grows with the
// connection's age.
const maxRetiredSelf = 32

// noteRetiredSelfLocked records a sequence this end retired, dropping the
// oldest once the ring is full. Callers hold mu.
func (c *Conn) noteRetiredSelfLocked(seq uint64) {
	if c.retiredSelfLocked(seq) {
		return
	}
	if len(c.peerRetiredSelf) == maxRetiredSelf {
		c.peerRetiredSelf = append(c.peerRetiredSelf[:0], c.peerRetiredSelf[1:]...)
	}
	c.peerRetiredSelf = append(c.peerRetiredSelf, seq)
}

// retiredSelfLocked reports whether this end retired seq of its own accord.
// Callers hold mu.
func (c *Conn) retiredSelfLocked(seq uint64) bool {
	return slices.Contains(c.peerRetiredSelf, seq)
}

// probingOnly reports whether a packet carried nothing but the frames §9.1
// calls probing: PATH_CHALLENGE, PATH_RESPONSE, NEW_CONNECTION_ID and
// PADDING (already stripped by the parser, so an all-padding packet arrives
// here empty). Everything else — an ACK included — is use of the path.
func probingOnly(frames []Frame) bool {
	for _, f := range frames {
		switch f.Type {
		case framePathChallenge, framePathResponse, frameNewConnectionID:
		default:
			return false
		}
	}
	return true
}

// carriesClose reports whether a packet carries a CONNECTION_CLOSE, of either
// type. The connection ends on it: this end drains and "MUST NOT send further
// packets" (RFC 9000 §10.2.2), so nothing is owed to the address it came from.
func carriesClose(frames []Frame) bool {
	for _, f := range frames {
		if f.Type == frameConnectionClose || f.Type == frameConnectionClose|1 {
			return true
		}
	}
	return false
}

// loopbackMigration reports whether a move from addr from to addr to would
// land on a loopback address the peer was not using: a *net.UDPAddr on
// 127.0.0.0/8 or ::1 (IPv4-mapped forms unmapped, as sameAddr compares),
// reached from any other address. An address of another type is never
// loopback.
func loopbackMigration(from, to net.Addr) bool {
	return isLoopback(to) && !isLoopback(from)
}

// usablePreferredAddr reports whether to, an address a server offered in
// preferred_address, is one a client reached at from may move to: a UDP
// address, a port, not the unspecified address nor a multicast group, and
// not loopback unless from already is (RFC 9000 §21.5.6).
//
// A private-use (RFC 1918), unique-local or link-local address offered by a
// server reached at a public one is taken, deliberately: §21.5.6 names such
// a change a possible request forgery, then "Endpoints SHOULD NOT refuse to
// use an address unless they have specific knowledge about the network",
// which this package has none of. What leaves for the address before it is
// validated is the probe alone (§21.5.3, probePreferredAddressLocked): a
// PATH_CHALLENGE of this end's random bytes, padded to 1200, of which the
// server chooses only the connection ID in clear — the residue §21.5.3
// names and offers no countermeasure for.
func usablePreferredAddr(from, to net.Addr) bool {
	ua, ok := to.(*net.UDPAddr)
	if !ok || ua == nil || ua.Port == 0 {
		return false
	}
	ip := ua.AddrPort().Addr().Unmap()
	return !ip.IsUnspecified() && !ip.IsMulticast() && !loopbackMigration(from, to)
}

func isLoopback(a net.Addr) bool {
	ua, ok := a.(*net.UDPAddr)
	return ok && ua.AddrPort().Addr().Unmap().IsLoopback()
}

// maybeMigrate is the §9.3 decision, taken once per authenticated 1-RTT
// packet: a confirmed server whose peer's non-probing frames arrive from a
// new address follows it there — but only on the highest-numbered packet
// yet received, so a late straggler from an address the client already left
// cannot drag the path backwards. A packet that carries a CONNECTION_CLOSE
// provokes nothing from here, whichever address it comes from (RFC 9000
// §10.2.2): it neither moves the path nor resumes the validation the path in
// use is owed (resumeValidationLocked).
//
// The same gate serves the server's own preferred address (§9.6): a packet
// that arrives on the preferred-address socket rather than the main one is
// the client having validated that path and moved, and the server moves its
// sending there with it — provided its own §9.6.2 probe left from that
// socket, under an identifier set aside for the path (§9.5); without one
// it stays where it is. §9.4's reset still applies, because the path is
// new even if the peer is not.
//
// A server that announced disable_active_migration still follows: §9 lets
// it either drop the packets from the new address or validate the path
// and follow, and this is the second way. The announcement tells the
// client not to try, not this server to refuse.
func (c *Conn) maybeMigrate(frames []Frame, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.resumeValidationLocked(frames, now)
	addrChanged := c.rxFrom != nil && !sameAddr(c.rxFrom, c.peer)
	viaChanged := c.rxVia != nil && c.rxVia != c.pc
	if !addrChanged && !viaChanged {
		// On the path in use: the identifier this packet named is the
		// path's, whatever rotation the peer made (§5.1.2).
		c.pathLocalSeq = c.rxLocalCIDSeq
		return
	}
	if c.isClient || !c.handshakeConfirmed {
		return
	}
	if !c.rxHighest || probingOnly(frames) || carriesClose(frames) {
		// A packet carrying a CONNECTION_CLOSE moves nothing either: the
		// connection is ending, and §10.2.2 forbids any packet once this end
		// drains, the validation challenges the move would send included.
		// The deferred resumption of an owed validation abstains for the
		// same packet, here and on the path in use.
		//
		// A probing packet from a new address moves nothing. Its
		// challenge's answer carries this end's own toward the address
		// (candidateChallengeLocked: RFC 9000 §9.6.3, a server SHOULD
		// validate a client's new address on a probe from it), and a move
		// there once that is echoed needs no validation of its own; a
		// probe on the preferred socket draws preferredPathChallengeLocked
		// instead (§9.6.2). A probe from a loopback address the peer was
		// not using is answered with nothing (answerPathChallengesLocked).
		return
	}
	if addrChanged && loopbackMigration(c.peer, c.rxFrom) && !c.returnsToValidatedLocked(c.rxFrom, c.rxVia) {
		// RFC 9000 §21.5.6: "Endpoints SHOULD NOT allow connections or
		// migration to a loopback address if the same service was
		// previously available at a different interface" — a loopback
		// service often has no authentication of its own, and a peer
		// that forges its source as 127.0.0.1 would have this end send it
		// up to three times what it received. The packet is processed on
		// the path in use; nothing leaves for the new address, whose
		// challenges answerPathChallengesLocked leaves unanswered, and the
		// peer that really moved there is told nothing. No option to lift
		// it (the section allows one): no deployment of this package
		// reaches a service over loopback after reaching it elsewhere, the
		// one case an option would be for. The section's next paragraph, on
		// link-local and private addresses, is not taken: it carries "a
		// significant risk of connectivity failure" the text itself names.
		//
		// A return to the loopback path this end last validated, on the
		// same socket, while the path in use is unproven is not such a
		// move: the peer was on that path, the service was never
		// "available at a different interface", and §9.3.3 has this end
		// go back to it — the undoing of a migration forged from copied
		// packets toward an address off loopback. migrateLocked reverts
		// there (returnsToValidatedLocked); nothing new is validated, and
		// no path to a loopback address the peer did not use opens.
		return
	}
	if addrChanged {
		c.migrateLocked(c.rxFrom, c.rxVia, now)
		return
	}
	if c.pathProbe.via != c.rxVia && (c.rxVia == c.handshakePC || !c.startPreferredProbeLocked(now)) {
		// No probe left from this socket, so no identifier is set aside
		// for it, and sending from it under the one in use would link the
		// two paths (§9.5). Data on the socket of the handshake starts none:
		// a server that left it sends "exclusively from its preferred IP
		// address" (§9.6.2), and what still arrives there is late.
		return
	}
	// The old socket goes on being read after the move. RFC 9000 §9.6.2
	// says the server SHOULD drop newer packets received on the old
	// address; not taken: what still arrives there is the client's flight
	// toward the address it was using a round trip ago — acknowledgements
	// and data this end wants, reordered or late — and a peer that keeps
	// sending there gains nothing, since nothing is sent back from it. The
	// section's "exclusively" is kept: non-probing packets leave from the
	// new socket only. The choice holds while no measurement shows a client
	// stuck on the old address because its packets keep being answered.
	// §9.6.2's first condition is met: a non-probing packet with a new
	// largest number on the preferred socket. The second is the answer to
	// this end's own probe from that socket, which may still be on its way
	// — the client's data and its PATH_RESPONSE take separate packets, and
	// the data may arrive first. Until both hold, non-probing packets keep
	// leaving from the original address, as the section's MUST has it.
	c.pathProbe.viaNonProbing, c.pathProbe.viaLocalSeq = true, c.rxLocalCIDSeq
	if c.pathProbe.viaValidated {
		c.movePreferredLocked()
		c.retireUnusedPeerCIDsLocked()
	}
}

// startPreferredProbeLocked has a server probe its client from the preferred
// socket on data that arrives there with no probe from it known. A client that
// sends data there has validated the path, and challenges it no more: the
// server's "MUST probe on the path toward the client from its preferred
// address" (§9.6.2) has this packet alone to start from, when the probe the
// client's challenge drew went unanswered or gave its identifier to another
// path (reclaimAnsweredLocked). It reports whether a probe left. Without an
// identifier for it one is asked for, and the client's next packet there
// tries again: one series of challenges a packet at most, none while one is
// under way, and no more in a probe timeout than mayChallengeProvenLocked
// allows. None either before the path in use is proven, whose own
// challenge it would take the place of: the packet may be a copy, its client
// deaf to the preferred address, and the failure of that probe would send the
// server back to an address the client has left (abandonViaProbeLocked).
// Callers hold mu.
func (c *Conn) startPreferredProbeLocked(now time.Time) bool {
	if c.pathUnprovenLocked() || !c.mayChallengeProvenLocked(now) {
		return false
	}
	c.flushControlLocked() // before the probe's size is decided, as in sendPathChallengeLocked
	probe, dcid := c.preferredPathChallengeLocked(now)
	if probe == nil {
		c.provenChallenges-- // none leaves
		c.reclaimAnsweredLocked()
		return false
	}
	_ = c.sendPacketLocked(spaceApplication, probe, sendOpts{noRetrans: true, via: c.rxVia, dcid: dcid, padTo: 1200})
	c.kickTimer()
	return true
}

// movePreferredLocked moves a server's sends to its preferred-address
// socket, once §9.6.2's two conditions hold (maybeMigrate,
// handlePathResponse): the identifier the probe went under is the new
// path's from here on (§9.5), and the path is new even if the peer is not,
// so §9.4's reset applies. The caller retires the identifier left
// (retireUnusedPeerCIDsLocked) once it has started the second validation an
// answer to a short probe calls for (§8.2.1), which decides what is kept.
// Callers hold mu.
func (c *Conn) movePreferredLocked() {
	c.pc = c.pathProbe.via
	c.pathLocalSeq = c.pathProbe.viaLocalSeq
	c.pathProbe.owed = false // what was owed was the path left's
	c.adoptProbedCIDLocked()
	c.migrations++
	c.resetPathStateLocked()
}

// resetPathStateLocked is §9.4's bill for a new path: congestion window and
// round-trip estimate restart from their initial state, because the old
// path's measurements are not evidence about the new one. Callers hold mu.
// The datagram size restarts from 1200 with them: the old path's DPLPMTUD
// proof is not evidence about the new one either (RFC 9000 §14.3), and the
// probe leaves once the path is validated. The flight stays recorded — what
// is unacknowledged is still owed — but numbered: packets below each
// space's next number were sent on the old path, and §9.4 says they "MUST
// NOT contribute to congestion control or RTT estimation for the new path"
// (sentTracker.pathStartPN). The boundary is a packet number taken under
// mu, not an instant: no caller's stale reading of the clock, and no clock
// tick shared by a packet of each path, can place a packet on the wrong one.
func (c *Conn) resetPathStateLocked() {
	c.rtt = rttEstimator{}
	c.resetPMTULocked()
	// ECN is validated per path (§13.4.2): the new one starts its test, on
	// what configuring its socket gave (socketOptionsLocked).
	c.useSocketOptions(c.socketOptionsLocked())
	c.cc = newController(c.params.Congestion, c.maxDatagram, &c.delivery)
	// What the delivery estimator keeps of the path left is what runs over
	// the connection's life, the delivered and lost counts, which a
	// packet's snapshot is subtracted from, and the clocks of the flight,
	// which the new controller's empty flight restarts at its first packet
	// (onSent). What describes the path itself restarts (§9.4): the last
	// sample, which Stats.DeliveryRate reads as zero until the new path
	// yields one, and the application-limited mark, a delivered count the
	// old path's flight set and the new path would have to cover first. The
	// fields of the acknowledgement in progress are rewritten by the next
	// one (begin).
	c.delivery.rate = 0
	c.delivery.appLimited = 0
	c.ptoCount = 0
	for i := range c.spaces {
		c.spaces[i].sent.pathStartPN = c.spaces[i].nextPN
	}
}

// returnsToValidatedLocked reports whether a move to addr to, by the local
// socket via (nil for the socket in use), is the peer back on the path this
// end last validated while the path in use is still unproven: the case
// migrateLocked reverts rather than migrates (§9.3.3). Callers hold mu.
func (c *Conn) returnsToValidatedLocked(to net.Addr, via net.PacketConn) bool {
	newPC := c.pc
	if via != nil {
		newPC = via
	}
	return c.lastValidatedPeer != nil && sameAddr(to, c.lastValidatedPeer) &&
		newPC == c.lastValidatedPC && c.pathUnprovenLocked()
}

// migrateLocked switches the send path to the peer's new address. Everything
// the old path proved is treated as unproven again: the address pays the
// §8.1 amplification limit until a PATH_CHALLENGE round trip validates it,
// and the congestion window and round-trip estimate restart from their
// initial state because the old path's measurements are not evidence about
// the new one (§9.4). The destination identifier moves to the one the
// address's challenge was answered under, if the peer probed first, else to
// a never-used one if the peer issued any (§9.5), else it stays: a NAT
// rebinding, the one move mayFollowLocked lets through without a spare.
// The identifier left stays for as long as it carries the challenge to the
// path left or a failed probe may fall back there (peerCIDNeededLocked).
// via, when non-nil, is the local socket the move also lands on (the
// listener's preferred-address one, §9.6). Callers hold mu.
func (c *Conn) migrateLocked(to net.Addr, via net.PacketConn, now time.Time) {
	newPC := c.pc
	if via != nil {
		newPC = via
	}
	unvalidated := c.pathUnprovenLocked()
	if c.returnsToValidatedLocked(to, via) {
		// The peer is back on the path this end last validated while the
		// new one is still unproven — the §9.3.3 outcome of a migration
		// forged from copied packets, or a peer that never really left.
		// The identifier of this end that path names is the packet's,
		// whatever rotation the peer made meanwhile.
		c.lastValidatedLocalSeq = c.rxLocalCIDSeq
		c.revertToValidatedLocked()
		return
	}
	if !c.mayFollowLocked(to, newPC) {
		// §9.3: "If the recipient has no unused connection IDs from the
		// peer, it will not be able to send anything on the new path
		// until the peer provides one." The connection stays where it
		// is; the peer's first packet from the new address after its
		// NEW_CONNECTION_ID moves it — which a peer at its limit can issue
		// only once this end retires one (reclaimAnsweredLocked).
		c.reclaimAnsweredLocked()
		return
	}
	// A candidate this end already validated from the socket in use, at
	// full size, needs no new validation: §9.3 asks for one only "if
	// validation is not already underway", and the address answered this
	// end's own challenge (candidateChallengeLocked).
	prevalidated := newPC == c.pc && slices.ContainsFunc(c.answered, func(a answeredPath) bool {
		return a.validated && a.full && a.via == newPC && sameAddr(a.from, to)
	})
	if !unvalidated {
		// The path being left is proven: it is what §9.3.2 falls back to
		// if the new one never validates.
		c.lastValidatedPeer, c.lastValidatedPC = c.peer, c.pc
		c.lastValidatedSeq, c.lastValidatedLocalSeq = c.currentPeerSeq, c.pathLocalSeq
		c.lastValidatedTaken = false
	}
	// §9.3.3 has the path being left challenged now, proven or not, under
	// the identifier it used, before anything moves: the challenge makes
	// the legitimate peer send there, which is what undoes a migration
	// forged from copied packets, and "any subsequent migration to another
	// path restarts this entire process". An unproven path left — a second
	// migration before the first validated — is challenged the same way,
	// and its answer makes it the path to fall back to. A proven path is
	// left unchallenged past a bound (mayChallengeProvenLocked).
	if data, err := randomID(8); err == nil {
		copy(c.pathProbe.oldData[:], data)
		c.pathProbe.oldPending, c.pathProbe.oldSentOnce = true, false
		c.pathProbe.oldSentAt, c.pathProbe.oldRetransmits = now, 0
		c.pathProbe.oldPeer, c.pathProbe.oldPC = c.peer, c.pc
		c.pathProbe.oldSeq, c.pathProbe.oldLocalSeq = c.currentPeerSeq, c.pathLocalSeq
		c.pathProbe.oldValidated = !unvalidated
		if unvalidated || c.mayChallengeProvenLocked(now) {
			c.sendOldPathChallengeLocked()
		} else {
			c.pathProbe.oldPending = false
		}
		// The books of the path being left, taken after its own challenge
		// has been paid for out of them: from here they are the only thing
		// bounding what goes to that address, since the move below gives
		// amplRecv and amplSent to the new path. A proven path needs none
		// — §8.1 bounds what goes to an address this end has not validated.
		c.pathProbe.oldRecv, c.pathProbe.oldSent = c.amplRecv, c.amplSent
	}
	c.setPeerLocked(to)
	c.pc = newPC
	c.pathLocalSeq = c.rxLocalCIDSeq
	c.migrations++
	c.amplActive = true
	c.amplRecv = int64(c.rxDatagramLen)
	c.amplSent = 0
	c.resetPathStateLocked()
	if cid, ok := c.answeredCIDLocked(to, newPC); !ok || !c.adoptPeerCIDLocked(cid) {
		// One never used on any path; without one, mayFollowLocked let
		// only a NAT rebinding through, and the current identifier serves.
		if i := c.pickPeerCIDLocked(true); i >= 0 {
			c.adoptPeerCIDAtLocked(i)
		}
	}
	c.answered = c.answered[:0]
	if prevalidated {
		// Nothing is left to prove on this path, and the probe pending is
		// another address's: §9.3 lets an endpoint "abandon any path
		// validation for other addresses" once it has moved. One from the
		// preferred socket goes too, answered or not: it ran to the address
		// left, its resends would take its identifier to a second one (§9.5),
		// and §9.6.2 wants the path from that socket to this address
		// validated, which the client's next packet there starts.
		c.amplActive, c.pathProbe.owed = false, false
		c.dropProbeLocked()
		c.retireUnusedPeerCIDsLocked()
		c.kickTimer()
		return
	}
	c.startPathChallengeLocked(now)
	c.kickTimer()
}

// pathUnprovenLocked reports whether the path in use still awaits its
// validation, the address's or, after a probe cut short, the full size's. A
// probe from the preferred socket (pathProbe.via, §9.6.2) or toward the
// preferred address (pathProbe.target) is about that path and says nothing
// of the one in use. Callers hold mu.
func (c *Conn) pathUnprovenLocked() bool {
	p := &c.pathProbe
	return c.amplActive || p.owed || (p.pending && p.via == nil && p.target == nil)
}

// mayFollowLocked is the one rule for sending toward a new peer address,
// to, from the local socket via, when the peer may have left no identifier
// to send under (RFC 9000 §9.5): "an endpoint MUST NOT reuse a connection
// ID when sending to more than one destination address", and one "that
// exhausts available connection IDs cannot probe new paths or initiate
// migration, nor can it respond to probes or attempts by its peer to
// migrate". It holds when the address's challenge was already answered
// under a pooled identifier, when the pool holds one never used on any
// path, or for the section's one exception: on the socket in use, a packet
// that named the identifier of this end the path already does — "network
// changes outside the control of its peer", a NAT rebinding — where the
// current identifier may go on. Without it nothing leaves for to: neither
// an answer to its challenges (answerPathChallengesLocked) nor the
// connection's traffic (migrateLocked). A peer with zero-length
// identifiers has none to reuse. Callers hold mu.
func (c *Conn) mayFollowLocked(to net.Addr, via net.PacketConn) bool {
	if len(c.dcid) == 0 {
		return true
	}
	if via == c.pc && c.rxLocalCIDSeq == c.pathLocalSeq {
		return true
	}
	if cid, ok := c.answeredCIDLocked(to, via); ok && slices.ContainsFunc(c.peerCIDs, func(e peerCID) bool { return bytes.Equal(e.cid, cid) }) {
		return true
	}
	return c.pickPeerCIDLocked(true) >= 0
}

// maxProvenChallengesPerPTO is how many challenges a server lets its peer
// draw in one probe timeout from a proven path, resends aside. A client
// that really moves draws one, or two when the network it found fails it at
// once or a NAT rebinding joins in; the third is margin.
const maxProvenChallengesPerPTO = 3

// mayChallengeProvenLocked reports whether a challenge the peer's packet calls
// for may leave, the path in use being proven, and counts it: the one for
// the path a move leaves (§9.3.3), and the one from the preferred socket
// (startPreferredProbeLocked). Each is 1200 bytes outside the congestion
// window for a packet of any size, and no §8.1 budget holds there, so a peer
// alternating between two paths would choose how much this end sends. The
// first maxProvenChallengesPerPTO go, in a window of one probe timeout that
// the first one opens.
//
// Past them a move is followed all the same: refusing it would hold a client
// away from its own address when the moves are an attacker's. The path left
// is then not challenged, and stays the one to go back to: on the peer's
// next non-probing packet there, or when the new path does not validate
// (§9.3.2). A path not proven yet is always challenged, within its budget
// or, when only its full size is in doubt, once for the round trip that
// proved its address. Callers hold mu.
func (c *Conn) mayChallengeProvenLocked(now time.Time) bool {
	if now.Sub(c.provenChallengesSince) >= c.probeIntervalLocked(0) {
		c.provenChallengesSince, c.provenChallenges = now, 0
	}
	if c.provenChallenges == maxProvenChallengesPerPTO {
		return false
	}
	c.provenChallenges++
	return true
}

// probePreferredAddressLocked is the client half of §9.6.1 and §9.6.2: a
// PATH_CHALLENGE to the server's preferred address while data keeps flowing
// on the handshake's path. handlePathResponse completes the move;
// pathProbeDeadlineLocked abandons it. Callers hold mu.
//
// The identifier is the lowest sequence never used on any path, normally the
// one offered with the address: not when sequence 1 has left the pool, or a
// Retire Prior To read before the confirmation already moved the handshake's
// path onto it. §9.6.3: the identifier offered with the address "is not
// specific to the addresses that are provided", and §9.5: "an endpoint MUST
// NOT reuse a connection ID when sending to more than one destination
// address". With none left, nothing is probed.
func (c *Conn) probePreferredAddressLocked(now time.Time) {
	data, err := randomID(8)
	if err != nil {
		return // no entropy to challenge with; the connection stays where it is
	}
	// The identifier is the preferred path's from the challenge on, answered
	// or not: marked used by the pick, a Rebind never takes it, and a Retire
	// Prior To while the probe is in flight takes it for the address in use
	// only when no other identifier is left, giving the probe up
	// (releaseHeldCIDLocked).
	cid, _, ok := c.pickFreshPeerCIDLocked()
	if !ok {
		return // nothing to probe under
	}
	c.preferredDue = false
	// The challenge goes to the target only. §8.2.2: a PATH_RESPONSE
	// "validates the path on which the PATH_CHALLENGE was sent", and the
	// answer does not say which path that was. The same data sent on the path
	// in use too would be answered there whenever the server cannot yet probe
	// from its preferred socket (no identifier of ours has reached it), and
	// that answer would move this client to an address the server never
	// answered at.
	c.startPathChallengeDataLocked(data, now)
	c.pathProbe.target = c.preferred
	c.pathProbe.targetCID = cid
	c.sendPathChallengeLocked()
	c.kickTimer()
}

// probePreferredDueLocked starts the probe the confirmation could not
// (preferredDue) once a NEW_CONNECTION_ID has brought an identifier never
// used: §9.6.1 has the client probe once the handshake is confirmed, under
// "any previously unused active connection ID" from a NEW_CONNECTION_ID as
// well as from the parameter. It waits while another probe holds the path,
// and is dropped for good by any migration (migrations != 0): while it waits
// no probe of the preferred address is in flight, so a Rebind has none to
// start again from its own socket and probes nothing there, and the client
// has no probe to complete a move to the preferred address with.
//
// The probe leaves once: probePreferredAddressLocked clears the due at its
// first launch. One abandoned for want of an identifier (reaimProbesLocked,
// releaseHeldCIDLocked) or never answered (newPathDeadlineLocked) is not
// started again by the next identifier, and the connection stays on the
// original address: §9.6.1 asks the client to "initiate path validation"
// once the handshake is confirmed, a SHOULD that one launch satisfies, and
// "If path validation fails, the client MUST continue sending all future
// packets to the server's original IP address". Callers hold mu.
func (c *Conn) probePreferredDueLocked(now time.Time) {
	if !c.preferredDue || !c.handshakeConfirmed || c.migrations != 0 || c.preferred == nil ||
		c.pathProbe.pending || c.preferredCandidate.pending {
		return
	}
	c.probePreferredAddressLocked(now)
}

// adoptPreferredPathLocked completes a client's move to the server's
// preferred address once its probe is answered: sends go there, under the
// probed identifier, with the path state reset (§9.4). Callers hold mu.
func (c *Conn) adoptPreferredPathLocked() {
	target := c.pathProbe.target
	moved := c.adoptPeerCIDLocked(c.pathProbe.targetCID)
	c.pathProbe.target, c.pathProbe.targetCID = nil, nil
	if !moved {
		// The identifier left the pool and reaimProbesLocked found none to
		// replace it, which it gives the probe up for: should an answer
		// still get here, the address in use keeps its own identifier
		// rather than lend it to a second address (§9.5).
		return
	}
	c.setPeerLocked(target)
	c.retireUnusedPeerCIDsLocked()
	c.migrations++
	c.resetPathStateLocked()
	c.kickTimer()
}

// preferredCandidate is the server's preferred address probed from a
// client's new socket beside the original (Conn.preferredCandidate): its
// own identifier, never used on any path (§9.5: the one the first probe
// went under left from the old socket), and its own challenge.
type preferredCandidate struct {
	pending, sent bool
	to            net.Addr
	cid           []byte
	data          [8]byte
}

// probesPreferredLocked reports whether from is the server's preferred
// address while this client probes it: as the path probe's target, or,
// after a Rebind restarted that probe toward the original address, as the
// candidate (§9.6.3). Its answer must be heard from there — refused before it
// is read, the PATH_RESPONSE that completes the move would never reach
// handlePathResponse. Callers hold mu.
func (c *Conn) probesPreferredLocked(from net.Addr) bool {
	if c.pathProbe.pending && c.pathProbe.target != nil && sameAddr(from, c.pathProbe.target) {
		return true
	}
	return c.preferredCandidate.pending && c.preferredCandidate.to != nil && sameAddr(from, c.preferredCandidate.to)
}

// probePreferredCandidateLocked starts the second of §9.6.3's two
// validations from a client's new socket, toward the server's preferred
// address. Without a second identifier never used — the first went to the
// original address, and an endpoint MUST NOT reuse a connection ID when
// sending to more than one destination address (§9.5) — nothing is probed:
// the original's validation alone goes on. That leaves §9.6.3's SHOULD, to
// validate both addresses concurrently, unmet; the client stays on the
// original address, where §9.6.1 keeps it unless a validation of the
// preferred one succeeds. Callers hold mu.
func (c *Conn) probePreferredCandidateLocked() {
	c.preferredCandidate = preferredCandidate{}
	if c.preferred == nil {
		return
	}
	cid, _, ok := c.pickFreshPeerCIDLocked()
	if !ok {
		return
	}
	data, err := randomID(8)
	if err != nil {
		return
	}
	p := &c.preferredCandidate
	p.pending, p.to, p.cid = true, c.preferred, cid
	copy(p.data[:], data)
	c.sendPreferredCandidateLocked()
}

// sendPreferredCandidateLocked sends the preferred candidate's challenge,
// fresh data on a resend (§8.2.1), expanded to 1200 bytes. It goes with
// every challenge toward the original address (sendPathChallengeLocked),
// on that probe's timer, until that address answers
// (promotePreferredCandidateLocked). Callers hold mu.
func (c *Conn) sendPreferredCandidateLocked() {
	p := &c.preferredCandidate
	if !p.pending {
		return
	}
	if p.sent {
		if data, err := randomID(8); err == nil {
			copy(p.data[:], data)
		}
	}
	p.sent = true
	payload := c.appendChallengeLocked(nil, p.data)
	_ = c.sendPacketLocked(spaceApplication, payload, sendOpts{noRetrans: true, to: p.to, dcid: p.cid, padTo: 1200})
}

// adoptPreferredCandidateLocked is §9.6.3's MUST once the preferred
// candidate answers: "the client MUST abandon validation of the original
// address and migrate to using the server's preferred address". Callers
// hold mu.
func (c *Conn) adoptPreferredCandidateLocked() {
	p := c.preferredCandidate
	c.preferredCandidate = preferredCandidate{}
	if !c.adoptPeerCIDLocked(p.cid) {
		// Its identifier gone from the pool (reaimProbesLocked): no move
		// under the one the path in use sends under (§9.5), and the
		// original address's validation goes on.
		return
	}
	c.pathProbe.pending, c.pathProbe.fatal = false, false
	c.setPeerLocked(p.to)
	c.retireUnusedPeerCIDsLocked()
	c.migrations++
	c.resetPathStateLocked()
	c.kickTimer()
}

// ErrMigrationDisabled is what [Conn.Rebind] returns when the server
// announced disable_active_migration (RFC 9000 §18.2) and the connection
// still sends to the address the handshake used.
var ErrMigrationDisabled = errors.New("quic: the server announced disable_active_migration (RFC 9000 §18.2)")

// ErrNoFreshConnectionID is returned by [Conn.Rebind] when the server has
// issued no connection identifier this end has never sent under: RFC 9000
// §9.5 forbids reusing one from another local address, so the connection
// stays where it is. A server issues identifiers with NEW_CONNECTION_ID —
// after the handshake, and again when this end retires the one a previous
// Rebind left behind — so the caller waits and retries; a server that
// issues none cannot be migrated to.
var ErrNoFreshConnectionID = errors.New("quic: no connection identifier never used on another path; wait for the server's NEW_CONNECTION_ID (RFC 9000 §9.5)")

// Rebind moves the connection onto pc: client-initiated migration (RFC
// 9000 §9), for a client whose network changed under it or that chooses to
// change it. The connection keeps every stream, its keys and its state; what
// changes is the socket its datagrams leave from and arrive on, and so the
// address the server sees them from.
//
// Rebind returns as soon as the first PATH_CHALLENGE has left on the new
// path. Validation is asynchronous, as on the server side: the peer's
// PATH_RESPONSE validates it, data written meanwhile already travels the new
// path, and a path the peer never answers on ends the connection with an
// error — there is no old path to fall back to, since the caller is about
// to close that socket — and without telling the peer, whose idle timeout
// ends its side. Use [Conn.Done] and [Conn.Err] to observe either outcome.
// Congestion and round-trip state restart from their initial
// values (§9.4), and sending moves to a connection identifier never used on
// any other path (§9.5): without one, Rebind is refused with
// [ErrNoFreshConnectionID] and the connection stays where it is — the
// caller waits for the server's next NEW_CONNECTION_ID and retries. Once the
// new path is validated, the identifier the old path sent under is retired
// (§5.1.2), which is what makes the server issue a replacement for the next
// Rebind.
//
// The old socket stays the caller's, to close once Rebind has returned.
// Rebind wakes the connection's read loop out of it and does not wait for
// it to leave, so that it can be called from a [Conn.OnStreamFrames]
// callback, which runs on that loop. The read under way then, or just about
// to start, may still take a datagram, which the connection receives like
// any other; the loop reads the old socket no more after it, and an error
// from closing it under that read is not the connection's.
//
// Passing the socket already in use is allowed and means "the address
// behind this socket changed": the path is re-validated under a fresh
// identifier without replacing anything. pc is any comparable
// [net.PacketConn], as [Dial] takes it.
//
// Refused before the handshake is confirmed — §9 forbids migrating
// earlier — on a server, which never migrates, on a closed connection, and
// toward a peer that uses zero-length connection IDs (§9.5: the new path
// would be linked to the old by its address alone).
// Refused with [ErrMigrationDisabled] when the server announced
// disable_active_migration (§18.2), unless the connection has since moved
// to a preferred address that server offered, other than the one the
// handshake used: the parameter forbids a new local address only towards the
// address the handshake used.
func (c *Conn) Rebind(pc net.PacketConn) error {
	if err := requireSocket("pc", pc); err != nil {
		return err
	}
	if err := checkSocket("pc", pc); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case !c.isClient:
		return errors.New("quic: a server does not migrate (RFC 9000 §9)")
	case c.incoming != nil:
		return errors.New("quic: this connection does not own its socket")
	case c.closeSent || c.draining:
		return errClosed
	case !c.handshakeConfirmed:
		return errors.New("quic: Rebind before the handshake is confirmed (RFC 9000 §9)")
	case len(c.dcid) == 0:
		// §9.5: with zero-length identifiers every path of the peer's is
		// told apart by address alone, so the new path is trivially linked
		// to the old and the section says not to migrate. The library's
		// own server never issues an empty identifier; a third-party one
		// may.
		return errors.New("quic: Rebind toward a peer that uses zero-length connection IDs (RFC 9000 §9.5)")
	case c.hasPeerParams && c.peerParams.DisableActiveMigration &&
		sameAddr(c.peer, c.handshakePeer):
		// §18.2: "MUST NOT use a new local address when sending to the
		// address that the peer used during the handshake". The test is
		// where the connection sends now, not what the peer announced: a
		// preferred address equal to the handshake's is no move, while one
		// the connection has moved to (c.peer set by adoptPreferredPathLocked
		// or adoptPreferredCandidateLocked) is not that address.
		return ErrMigrationDisabled
	}
	select {
	case <-c.closed:
		return errClosed
	default:
	}
	// §9.5: a new local address sends under an identifier never used on
	// another one. Decided before anything moves, so a refusal leaves the
	// socket, the path state and the probe exactly as they were. A pool
	// with nothing fresh — before the server's NEW_CONNECTION_ID, or one
	// Rebind past what it issued — is refused rather than sending from the
	// new socket under an identifier the old path has already used.
	fresh := c.pickPeerCIDLocked(true)
	if fresh < 0 {
		// An address answered may hold the last one: it gives it back, so that
		// the server issues the one the caller's next attempt needs.
		c.reclaimAnsweredLocked()
		c.flushControlLocked()
		return ErrNoFreshConnectionID
	}
	if !c.pathUnprovenLocked() {
		// There is no socket to fall back to, but what left the old one may
		// arrive after what leaves the new: the identifier it went under is
		// retired once the new path answers, not before.
		c.lastValidatedSeq = c.currentPeerSeq
		c.lastValidatedTaken = false
	}
	now := time.Now()
	old := c.pc
	c.pc = pc
	// A PATH_RESPONSE held for a full window answers a challenge that came
	// to the local address being left, the same socket included: §8.2.2
	// sends it on the path the challenge arrived by, and from the new
	// address the peer would take it as validating that path.
	// sendHeldResponseLocked sees a new socket, not a new address behind
	// the same one.
	c.heldResponse.owed = false
	c.migrations++
	// The old path's measurements say nothing about the new one (§9.4).
	c.resetPathStateLocked()
	c.adoptPeerCIDAtLocked(fresh)
	// The preferred address still unvalidated: its probe from the old
	// socket, or a candidate of an earlier Rebind's. Either way it is
	// probed again from this socket, or not at all.
	preferred := (c.pathProbe.pending && c.pathProbe.target != nil) || c.preferredCandidate.pending
	// The identifiers those probes went under are retired with the challenge
	// that replaces them (§5.1.2): the preferred address is probed again, if
	// at all, under a fresh one (§9.5).
	c.preferredCandidate = preferredCandidate{}
	// So are those the addresses answered from the old local address took.
	c.answered = c.answered[:0]
	c.startPathChallengeLocked(now)
	c.pathProbe.fatal = c.pathProbe.pending
	if preferred {
		// The move interrupted the probe of the server's preferred
		// address: RFC 9000 §9.6.3 has a client that must migrate before it
		// has moved to the preferred address validate both the original and
		// the preferred server address from its new address concurrently.
		c.probePreferredCandidateLocked()
	}
	c.kickTimer()
	// Jolt the read loop out of the old socket: it re-reads c.pc on its
	// next iteration. A loop that arms a later deadline on the old socket
	// after this one still leaves it: it checks rebound() between arming and
	// reading.
	_ = old.SetReadDeadline(time.Now())
	return nil
}

// startPathChallengeLocked opens path validation (§8.2): eight random bytes,
// in a datagram expanded to the 1200-byte minimum (§8.2.1 — the probe is
// also an MTU probe) or as far toward it as the amplification budget allows,
// never through loss recovery: a stale challenge proves nothing, so the
// timer loop sends another, of fresh data, on a probe-timeout backoff
// instead (newPathDeadlineLocked). Callers hold mu.
func (c *Conn) startPathChallengeLocked(now time.Time) {
	data, err := randomID(8)
	if err != nil {
		// No entropy to challenge with. The path stays unvalidated and
		// amplification-limited; the idle timer judges the rest.
		return
	}
	c.startPathChallengeDataLocked(data, now)
	c.pathProbe.owed = false
	c.retireUnusedPeerCIDsLocked()
	c.sendPathChallengeLocked()
}

// resumeValidationLocked starts the validation the path in use is owed
// (pathProbe.owed), on a packet of the peer's, wherever it came from: one
// series of challenges a packet at most, and none toward a peer that is
// gone, which the idle timeout ends. A packet that carries a
// CONNECTION_CLOSE starts none (RFC 9000 §10.2.2): the frames are read only
// in this rare state, never on the path in use's ordinary packet. Callers
// hold mu.
func (c *Conn) resumeValidationLocked(frames []Frame, now time.Time) {
	if c.pathProbe.owed && !c.pathProbe.pending && !carriesClose(frames) {
		c.startPathChallengeLocked(now)
		c.kickTimer()
	}
}

// sendPathChallengeLocked writes one PATH_CHALLENGE datagram to the current
// peer address — or, for a client probing the server's preferred address,
// to that address under an identifier never used on another path (§9.6.3:
// the one offered with the address is not specific to it) — expanded to 1200
// bytes, or to what the §8.1 budget of a still-unvalidated path allows
// (§8.2.1). A migration announced by a 40-byte datagram funds a 120-byte
// probe, not a 1200-byte one; padding past the budget would withhold the
// probe outright and leave the path unvalidated for good. Every resend
// carries fresh challenge data, so only an answer to the latest probe —
// full-size once the budget allows — counts. A client whose Rebind goes
// unanswered joins new identifiers to it (appendChallengeLocked). Callers
// hold mu.
func (c *Conn) sendPathChallengeLocked() {
	// The control queue leaves first, in its own packet: the probe is
	// never retransmitted, and grants riding it would be lost with it.
	// Before full is decided: both draw on one amplification budget.
	c.flushControlLocked()
	full := c.pathProbe.target != nil || c.fullProbeFitsLocked()
	if c.pathProbe.sent {
		// A resend carries fresh data: RFC 9000 §8.2.1 wants unpredictable
		// data in every PATH_CHALLENGE frame, and §13.3 "a different
		// payload each time". The response is matched against the latest
		// data only (handlePathResponse): a late answer to an earlier
		// challenge is ignored, and the next resend covers it. Renewed on
		// every resend, whether or not the amplification budget lets the
		// probe grow to full size.
		if data, err := randomID(8); err == nil {
			copy(c.pathProbe.data[:], data)
		}
	}
	c.pathProbe.full = full
	c.pathProbe.sent = true
	payload := c.appendChallengeLocked(nil, c.pathProbe.data)
	_ = c.sendPacketLocked(spaceApplication, payload, sendOpts{
		noRetrans: true, to: c.pathProbe.target, via: c.pathProbe.via, dcid: c.pathProbe.targetCID, padTo: 1200,
	})
	if c.preferredCandidate.sent {
		c.sendPreferredCandidateLocked() // the resend of §9.6.3's second validation
	}
}

// fullProbeFitsLocked reports whether the peer's address may be sent the
// 1200 bytes of a challenge that proves the path MTU too (§8.2.1): it is
// validated, or its §8.1 budget holds them. Callers hold mu.
func (c *Conn) fullProbeFitsLocked() bool {
	return !c.amplActive || 3*c.amplRecv-c.amplSent >= 1200
}

// answerPathChallengesLocked sends the PATH_RESPONSE frames one packet's
// challenges earned — responses, already encoded back to back — in one
// datagram to the address the packet came from (§9.3: back to the source,
// which during a migration is not the path in use), exactly once: never
// via loss recovery, since the peer retries with a fresh challenge and a
// stale response proves nothing (§8.2.2). Hence a packet of its own,
// noRetrans, with the control queue flushed first so no grant hitches a
// ride out of loss recovery.
//
// §8.2.2: the datagram MUST be expanded to 1200 bytes — the probe is also
// an MTU probe — except past the anti-amplification limit, which the
// section itself says happens only when the challenge did not arrive
// expanded. On the path in use the §8.1 books cover the send; toward any
// other address the books are Conn.offPath, seeded by the challenge's own
// datagram. Every packet asks for 1200 bytes either way, and
// writePacketLocked expands it only as far as the books allow: a challenge
// of 400 bytes or more earns a 1200-byte answer, a smaller one an answer
// of at most three times its size — never a 1200-byte reflection of a few
// spoofed-source bytes. Nine bytes per response, so one packet answers a
// packet full of challenges; a larger packet's responses take as many
// packets as needed, each one expanded. Callers hold mu.
//
// The answer waits for nothing. On the path in use it fits in the
// congestion window or does not leave: §8.2.2 has an endpoint not delay it
// "unless constrained by congestion control", and the peer's challenges
// come at the peer's pace — no application action or timer counts them, as
// sendOpts.waitCwnd requires of an ungated send. Every answer is
// ack-eliciting and tracked until acknowledged, so a peer that challenges
// without ever acknowledging would add 1200 bytes to the flight, and one
// packet to the sent record, per challenge. The record's half-bound, where
// the window's other sends stop, is not congestion control and does not
// hold the answer: it goes on to the record's bound itself, a memory limit
// no ack-eliciting packet passes (canAnswerLocked). An answer the window,
// or a record at that bound, cannot take now is held, the last one only,
// and leaves when it can (holdResponseLocked): §8.2.2 lets congestion
// control delay it, not drop it. Toward any other path the window of the
// path in use is not the constraint, and a full one would drop the one
// answer a client probing the server's preferred address waits for: those
// answers leave ungated, while fewer than maxOffPathAnswers off-path
// packets wait for their acknowledgement (countOffPathAnswerLocked).
func (c *Conn) answerPathChallengesLocked(responses []byte, now time.Time) {
	c.flushControlLocked()
	padTo := 1200
	onPath := c.rxFrom == nil || sameAddr(c.rxFrom, c.peer)
	if !onPath && loopbackMigration(c.peer, c.rxFrom) {
		// RFC 9000 §21.5.6, the rule maybeMigrate keeps for the move, kept
		// here for the answer, which no packet's frames exempt: a probing
		// packet moves nothing but would be answered as much as a
		// non-probing one. A loopback address the peer was not using is
		// sent nothing, neither the responses nor this end's own challenge
		// (candidateChallengeLocked), and the peer that really moved there
		// sees its path validation fail.
		return
	}
	offSocket := c.rxVia != nil && c.rxVia != c.pc
	// Only an answer on the path in use is that path's traffic. One toward
	// another path — a client probing the server's preferred address, or
	// arriving from a new address mid-transfer — is not constrained by the
	// window of a path it does not take, and gating it there would drop it
	// exactly when that window is full: during a transfer, the moment a
	// client probes — and a client that challenges once stays put when
	// unanswered. Its bound is
	// a count instead (countOffPathAnswerLocked), with the §8 books of the
	// off-path address on top.
	gated := onPath && !offSocket
	if gated && !c.canAnswerLocked(padTo) {
		c.holdResponseLocked(responses)
		return
	}
	if !gated && !c.countOffPathAnswerLocked() {
		// Refused before anything is spent on it: a fresh identifier
		// (newPathCIDLocked), the oldest answered address's own, this end's
		// probe marked as sent (preferredPathChallengeLocked).
		return
	}
	// A challenge that reached a server's preferred-address socket is
	// answered with this end's own probe of that path in the same packet
	// (§9.6.2), under the identifier that path gets.
	probe, dcid := c.preferredPathChallengeLocked(now)
	// §9.5: "An endpoint MUST NOT reuse a connection ID when sending from
	// more than one local address", and the identifier in use belongs to
	// the path in use. A challenge from another peer address, or one that
	// reached another local socket, therefore answers under an identifier
	// of its own — newPathCIDLocked's whole purpose, which takes one the
	// pool has never used on any path.
	//
	// The socket case asks too: a challenge that reaches a server's
	// preferred-address socket *from an address other than the client's
	// current one* gets no identifier from preferredPathChallengeLocked,
	// and refused there although the pool holds unused identifiers, nothing
	// would leave by either socket and the client's validation of the
	// offered path would fail in silence — no move to the preferred address
	// for any client whose access network gives a distinct binding toward
	// that address, which is the case §9.6.3 names. ADR 0015 records the
	// refusal for having *no* spare identifier; this is not that.
	if dcid == nil && len(c.dcid) > 0 && (!onPath || offSocket) {
		var ok bool
		if dcid, ok = c.newPathCIDLocked(); !ok {
			// No identifier the path could take: nothing leaves for it
			// (mayFollowLocked), and its validation fails until the peer
			// issues one. §9.6.1 keeps a client probing the preferred
			// address on the original one meanwhile: a stay, not a fault.
			// Recorded in ADR 0015, against §19.17's MUST.
			return
		}
	}
	if !onPath && !offSocket && probe == nil {
		probe = c.candidateChallengeLocked()
	}
	const responseLen = 1 + 8 // type, data
	per := c.maxStreamChunk() / responseLen * responseLen
	// Every datagram that carries a PATH_RESPONSE is expanded to 1200
	// bytes, as far as the amplification limit allows (§8.2.2 — the MUST is
	// per datagram, not per answer): the first one, and those behind it when
	// one packet brings more challenges than a datagram answers. The first is
	// let through by the gate above; the others pass it here, at the size
	// they will have.
	for first := true; len(responses) > 0; first = false {
		n := min(len(responses), per)
		payload := responses[:n:n]
		if len(probe) > 0 {
			payload = append(payload, probe...)
			probe = nil
		}
		if gated && !first && !c.canAnswerLocked(padTo) {
			c.holdResponseLocked(responses)
			return
		}
		if !gated && !c.countOffPathAnswerLocked() {
			return
		}
		_ = c.sendPacketLocked(spaceApplication, payload, sendOpts{noRetrans: true, to: c.rxFrom, via: c.rxVia, dcid: dcid, padTo: padTo})
		responses = responses[n:]
	}
}

// holdResponseLocked keeps the last of responses — PATH_RESPONSE frames on
// the path in use that the congestion window, or a sent record at its
// bound, cannot take now — to leave when it can: §8.2.2 lets congestion
// control delay a PATH_RESPONSE, not drop it. Callers hold mu.
func (c *Conn) holdResponseLocked(responses []byte) {
	h := &c.heldResponse
	copy(h.frame[:], responses[len(responses)-len(h.frame):])
	h.pc, h.peer, h.owed = c.pc, c.peer, true
}

// sendHeldResponseLocked sends the held PATH_RESPONSE once the window
// and the sent record have room for its datagram (canAnswerLocked),
// expanded to 1200 bytes as §8.2.2 asks; one held for a path no longer
// in use is dropped. leaving sends it as the path being left's
// (sendOpts.leaving). Callers hold mu.
func (c *Conn) sendHeldResponseLocked(leaving bool) {
	h := &c.heldResponse
	if !h.owed {
		return
	}
	if h.pc != c.pc || !sameAddr(h.peer, c.peer) {
		h.owed = false
		return
	}
	if !c.canAnswerLocked(1200) {
		return
	}
	h.owed = false
	_ = c.sendPacketLocked(spaceApplication, h.frame[:], sendOpts{noRetrans: true, padTo: 1200, leaving: leaving})
}

// maxOffPathAnswers is how many packets sent off the path in use — answers
// toward other paths, and this end's own probes of them — may wait for
// their acknowledgement before a further answer toward another path is
// refused. A validation takes one challenge and a few repeats when
// answers are lost; a peer that keeps challenging from elsewhere without
// ever acknowledging gets this many packets on the sent record, not one
// per challenge. A peer that acknowledges them is answered for as long as
// it probes: the count is of the unacknowledged, not of every answer since
// the path in use last changed, which left a peer probing a ninth time in
// the life of a path unanswered for good.
const maxOffPathAnswers = 8

// countOffPathAnswerLocked reports whether one more answer may leave toward
// a path other than the one in use: fewer than maxOffPathAnswers off-path
// packets wait for their acknowledgement (sentTracker.offPathOut). Callers
// hold mu.
func (c *Conn) countOffPathAnswerLocked() bool {
	return c.spaces[spaceApplication].sent.offPathOut < maxOffPathAnswers
}

// preferredPathChallengeLocked is the server half of §9.6.2, taken when a
// PATH_CHALLENGE arrives on the preferred-address socket from the client's
// address while the connection still sends from the main one: the client
// is validating the path the server offered, and the server "MUST probe on
// the path toward the client from its preferred address". The challenge
// rides in the same packet as the answer to the client's — the first
// datagram this end sends from that socket carries both — or alone when the
// client's data calls for it (startPreferredProbeLocked), under a peer
// identifier never used on another path (§9.5: a new local address needs
// a new identifier). Returns the frame to append and the identifier to
// send under, both nil when nothing is to be probed: a client, an
// unconfirmed handshake, a challenge that arrived on the socket in use, on
// the handshake's once the server left it ("exclusively from its preferred IP
// address", §9.6.2: the answer goes alone) or from a new address (a
// migration, §9.3's business), or no pooled identifier for the path — the
// caller then sends nothing from that
// socket, unless the client uses zero-length identifiers, which every path
// shares (§5.1.1). A probe from this socket already pending is sent again
// with new data (§13.3), since the client's repeat means the first answer was
// lost. One
// answered already leaves nothing to probe: without an unused identifier for
// another, the answer goes alone, under the one that path has. The probe is
// cut short with the datagram it rides in (pathProbe.full), and takes the
// place of the path in use's own, which stays owed (pathProbe.owed).
// Callers hold mu.
func (c *Conn) preferredPathChallengeLocked(now time.Time) (frame, dcid []byte) {
	if c.isClient || !c.handshakeConfirmed || c.rxVia == nil || c.rxVia == c.pc || c.rxVia == c.handshakePC ||
		(c.rxFrom != nil && !sameAddr(c.rxFrom, c.peer)) {
		return nil, nil
	}
	data, err := randomID(8)
	if err != nil {
		return nil, nil
	}
	if c.pathProbe.pending && c.pathProbe.via == c.rxVia {
		copy(c.pathProbe.data[:], data)
		c.pathProbe.full = c.pathProbe.full && c.fullProbeFitsLocked()
		return append(varint.Append(nil, framePathChallenge), data...), c.pathProbe.targetCID
	}
	cid, _, ok := c.pickFreshPeerCIDLocked()
	if !ok && len(c.dcid) > 0 {
		if c.pathProbe.via == c.rxVia && c.pathProbe.viaValidated {
			return nil, c.pathProbe.targetCID
		}
		return nil, nil
	}
	c.pathProbe.owed = c.pathUnprovenLocked()
	c.startPathChallengeDataLocked(data, now)
	c.pathProbe.via, c.pathProbe.targetCID = c.rxVia, cid
	c.pathProbe.sent, c.pathProbe.full = true, c.fullProbeFitsLocked()
	c.retireUnusedPeerCIDsLocked()
	return append(varint.Append(nil, framePathChallenge), data...), cid
}

// newPathCIDLocked chooses the peer identifier a PATH_RESPONSE to an
// address other than the path's goes under. §9.5: a peer that probes a new
// path does so under a new identifier of this end, and the answer MUST NOT
// name an identifier already used toward another address, or an observer
// links the two paths — so the answer takes a pooled identifier never used
// on any path, remembered so that a repeat of the challenge, and the
// migration that follows, use the same one. The section's exception is the
// NAT rebinding: on the socket in use, the challenge named the identifier
// the path in use already does, and the current identifier may serve. That
// is a server's: the two addresses of a server are no rebinding, and a client
// that moved to the preferred one answers the handshake's (§8.2.2) under
// another identifier. One probing the server's preferred address answers it
// under the identifier set aside for it (§9.6.2). With none of these — the
// peer issued nothing beyond the identifiers already used — ok is false and
// the challenge goes unanswered, the rule mayFollowLocked states: §8.2.2's
// MUST respond meets §9.5's MUST NOT reuse, and §9.5 itself says such an
// endpoint "cannot ... respond to probes". The oldest address answered then
// gives its identifier back (reclaimAnsweredLocked), so that the peer, at its
// limit, can issue the one a repeat of the challenge needs. cid is nil for
// "the one in use". Callers hold mu.
func (c *Conn) newPathCIDLocked() (cid []byte, ok bool) {
	if c.pathProbe.target != nil && sameAddr(c.rxFrom, c.pathProbe.target) {
		return c.pathProbe.targetCID, true
	}
	if p := &c.preferredCandidate; p.pending && sameAddr(c.rxFrom, p.to) {
		return p.cid, true
	}
	if !c.isClient && c.rxLocalCIDSeq == c.pathLocalSeq && (c.rxVia == nil || c.rxVia == c.pc) {
		return nil, true // on the socket in use only, as mayFollowLocked grants it
	}
	if cid, ok := c.answeredCIDLocked(c.rxFrom, c.rxVia); ok {
		for i := range c.peerCIDs {
			if bytes.Equal(c.peerCIDs[i].cid, cid) {
				return cid, true
			}
		}
		// Retired since the first answer: this one takes another.
	}
	cid, _, ok = c.pickFreshPeerCIDLocked()
	if !ok {
		c.reclaimAnsweredLocked()
		return nil, false
	}
	c.answered = slices.DeleteFunc(c.answered, c.answeredAtLocked(c.rxFrom, c.rxVia))
	c.rememberAnsweredLocked(answeredPath{from: c.rxFrom, via: c.socketLocked(c.rxVia), cid: cid})
	return cid, true
}

// rememberAnsweredLocked records a new address answered, past
// maxAnsweredPaths forgetting the oldest, whose identifier is retired: a
// later challenge from that address takes a fresh one. Callers hold mu.
func (c *Conn) rememberAnsweredLocked(a answeredPath) {
	if len(c.answered) == maxAnsweredPaths {
		c.answered = slices.Delete(c.answered, 0, 1)
	}
	c.answered = append(c.answered, a)
	c.retireUnusedPeerCIDsLocked()
}

// reclaimAnsweredLocked forgets the oldest address answered that holds an
// identifier, when a probe, a migration, a client's Rebind or a return to
// the validated path finds none left to send under. The attempt at hand still
// goes without (mayFollowLocked, returnCIDLocked), but the retirement asks
// the peer for a replacement (§5.1.2), and the next attempt finds it. The
// oldest is the address least likely still in play: one the peer is probing
// now has had its challenge answered most recently. With no such address, a
// server's path from its preferred socket goes, once validated: no data of
// the client's has come there yet, no timer ends it, and the client's next
// packet there, a challenge or data, starts it again (§9.6.2,
// startPreferredProbeLocked). Callers hold mu.
func (c *Conn) reclaimAnsweredLocked() {
	i := slices.IndexFunc(c.answered, func(a answeredPath) bool { return c.pooledPeerCIDLocked(a.cid) })
	switch {
	case i >= 0:
		c.answered = slices.Delete(c.answered, i, i+1)
	case c.pathProbe.viaValidated && !c.pathProbe.pending:
		c.dropProbeLocked()
	}
	c.retireUnusedPeerCIDsLocked()
}

// candidateChallengeLocked is a server's own PATH_CHALLENGE toward the new
// address a probe came from, to ride in the datagram that answers it: RFC
// 9000 §9.6.3, "Servers SHOULD initiate path validation to the client's
// new address upon receiving a probe packet from a different address".
// The probe's own pathProbe stays the path in use's: each candidate keeps
// its challenge in its answeredPath, sent only beside an answer — no
// timer, no datagram of its own, nothing a peer probing from everywhere
// can multiply past the answers it already draws, and bounded with them
// by maxAnsweredPaths. The client's next challenge from there draws another,
// with data of its own ("a different payload each time they are sent",
// §13.3), and the client's echo of the latest validates the address before
// it moves. Nil for a client, before confirmation, and once the address is validated.
// Callers hold mu.
func (c *Conn) candidateChallengeLocked() []byte {
	if c.isClient || !c.handshakeConfirmed || c.rxFrom == nil {
		return nil
	}
	i := slices.IndexFunc(c.answered, c.answeredAtLocked(c.rxFrom, c.rxVia))
	if i < 0 {
		// A NAT rebinding, answered under the identifier in use: no entry
		// yet.
		c.rememberAnsweredLocked(answeredPath{from: c.rxFrom, via: c.socketLocked(c.rxVia)})
		i = len(c.answered) - 1
	}
	a := &c.answered[i]
	if a.validated {
		return nil
	}
	data, err := randomID(8)
	if err != nil {
		return nil
	}
	copy(a.challenge[:], data)
	a.challenged = true
	// The answer is expanded to 1200 bytes when the address's §8.1 budget
	// allows (writePacketLocked), and the challenge rides in it. The mark
	// is this challenge's, set or cleared: only the latest one's echo
	// validates the address.
	p := &c.offPath
	a.full = p.addr != nil && sameAddr(p.addr, c.rxFrom) && 3*p.recv-p.sent >= 1200
	return append(varint.Append(nil, framePathChallenge), a.challenge[:]...)
}

// answeredPath is one new address answered under a fresh peer identifier,
// and that identifier (Conn.answered) — nil for a NAT rebinding, answered
// under the one in use. It is also a server's candidate path: its own
// challenge toward the address (candidateChallengeLocked), validated once
// echoed, and full when it left in a datagram expanded to 1200 bytes —
// what a move to the address then skips (migrateLocked).
type answeredPath struct {
	from net.Addr
	// via is the local socket the address was answered from: §9.5 forbids
	// one identifier "when sending from more than one local address", so
	// a server with a preferred address answers the same client address
	// from its two sockets under two identifiers.
	via       net.PacketConn
	cid       []byte
	challenge [8]byte
	// challenged, validated and full are the candidate's probe: sent,
	// answered, and sent at full size (§8.2.1).
	challenged, validated, full bool
}

// maxAnsweredPaths bounds the addresses remembered as answered. A peer
// probes a handful of paths at once at most (§8.2); one that spreads its
// challenges over more is answered, past the bound, under a fresh
// identifier again, as long as the pool lasts.
const maxAnsweredPaths = 4

// answeredCIDLocked is the identifier a challenge from addr, arriving on the
// socket via (nil meaning pc), was answered under, if that path is
// remembered. Callers hold mu.
func (c *Conn) answeredCIDLocked(addr net.Addr, via net.PacketConn) ([]byte, bool) {
	if i := slices.IndexFunc(c.answered, c.answeredAtLocked(addr, via)); i >= 0 {
		return c.answered[i].cid, true
	}
	return nil, false
}

// answeredAtLocked matches the answered path from addr on the socket via
// (nil meaning pc). Callers hold mu.
func (c *Conn) answeredAtLocked(addr net.Addr, via net.PacketConn) func(answeredPath) bool {
	via = c.socketLocked(via)
	return func(a answeredPath) bool { return a.via == via && sameAddr(a.from, addr) }
}

// socketLocked resolves a socket that may be nil — the datagram arrived on
// pc, or the send leaves from it — to the socket itself. Callers hold mu.
func (c *Conn) socketLocked(via net.PacketConn) net.PacketConn {
	if via == nil {
		return c.pc
	}
	return via
}

// startPathChallengeDataLocked arms the probe state around data without sending
// anything: the caller is putting the challenge in a packet of its own.
// Callers hold mu.
func (c *Conn) startPathChallengeDataLocked(data []byte, now time.Time) {
	// The probe this one replaces goes first. Its identifier is the caller's
	// to retire (retireUnusedPeerCIDsLocked), once the one the new probe goes
	// under is recorded.
	// The two §9.6.2 conditions describe a probe from pathProbe.via, so they
	// go with it: viaValidated without a socket is a validation that belongs
	// to no path, on which movePreferredLocked would move the connection to
	// a nil socket. The invariant its two call sites rely on is the one kept
	// here: viaValidated implies via != nil.
	c.dropProbeLocked()
	copy(c.pathProbe.data[:], data)
	c.pathProbe.pending = true
	c.pathProbe.fatal = false
	c.pathProbe.retransmits = 0
	c.pathProbe.sentAt = now
	c.pathProbe.sent, c.pathProbe.full = false, false
}

// pickFreshPeerCIDLocked marks as used and returns the pooled peer identifier
// of lowest sequence never used on any path, other than the one in use —
// without switching to it. Callers hold mu.
func (c *Conn) pickFreshPeerCIDLocked() (cid []byte, seq uint64, ok bool) {
	pick := -1
	for i := range c.peerCIDs {
		e := &c.peerCIDs[i]
		if e.used || e.seq == c.currentPeerSeq {
			continue
		}
		if pick == -1 || e.seq < c.peerCIDs[pick].seq {
			pick = i
		}
	}
	if pick == -1 {
		return nil, 0, false
	}
	e := &c.peerCIDs[pick]
	e.used = true
	return e.cid, e.seq, true
}

// adoptProbedCIDLocked makes the identifier a server probed the client under
// from its preferred socket the one in use, now that the connection sends
// from that socket. Callers hold mu.
func (c *Conn) adoptProbedCIDLocked() {
	c.adoptPeerCIDLocked(c.pathProbe.targetCID)
	c.pathProbe.targetCID, c.pathProbe.via = nil, nil
	c.pathProbe.viaValidated, c.pathProbe.viaNonProbing = false, false
}

// adoptPeerCIDLocked moves this end's sends to the pooled peer identifier
// given — one already set aside for the path being moved to — and reports
// whether it is still in the pool. Callers hold mu.
func (c *Conn) adoptPeerCIDLocked(cid []byte) bool {
	i := slices.IndexFunc(c.peerCIDs, func(e peerCID) bool { return bytes.Equal(e.cid, cid) })
	if i < 0 {
		return false
	}
	c.adoptPeerCIDAtLocked(i)
	return true
}

// sendOldPathChallengeLocked sends the §9.3.3 challenge to the path the
// connection left, under the identifier that path used — kept while the
// challenge is pending (peerCIDNeededLocked) — or, when a Retire Prior To
// has taken it since, under one never used on any path, which links nothing
// (§9.5 forbids reusing an identifier across paths, not taking a fresh one)
// and becomes the old path's for the resends; with no fresh one in the pool
// the challenge is given up, since any other
// identifier would tie the two paths. A peer that chose a zero-length
// identifier (§5.1) has one empty entry in the pool: found, and the
// challenge leaves under it, as §9.3.3 requires of every apparent
// migration. Expanded to 1200 bytes, or toward an unproven address as far
// as its own §8.1 books allow (pathProbe.oldRecv). Callers hold mu.
func (c *Conn) sendOldPathChallengeLocked() {
	var dcid []byte
	found := false
	for i := range c.peerCIDs {
		if c.peerCIDs[i].seq == c.pathProbe.oldSeq {
			dcid, found = c.peerCIDs[i].cid, true
		}
	}
	if !found {
		cid, seq, ok := c.takeFreshPeerCIDLocked()
		if !ok {
			c.pathProbe.oldPending = false
			return
		}
		dcid = cid
		c.replaceOldSeqLocked(seq)
	}
	if c.pathProbe.oldSentOnce {
		// A resend carries fresh data: §8.2.1 has the endpoint "use
		// unpredictable data in every PATH_CHALLENGE frame". The response
		// is matched against the latest only (handlePathResponse), as on
		// the path in use.
		if data, err := randomID(8); err == nil {
			copy(c.pathProbe.oldData[:], data)
		}
	}
	c.pathProbe.oldSentOnce = true
	payload := varint.Append(nil, framePathChallenge)
	payload = append(payload, c.pathProbe.oldData[:]...)
	// What waits in the control queue goes first. Before the move — the
	// call from migrateLocked — it leaves on the path being left, as the
	// challenge does, and like it is kept off the new path's books (§9.4):
	// its send time follows the new path's start, so neither its address
	// nor its socket would tell it apart. A resend after the move flushes
	// onto the path in use, as any flush does.
	moved := c.pc != c.pathProbe.oldPC || !sameAddr(c.peer, c.pathProbe.oldPeer)
	c.flushControlOnLocked(sendOpts{leaving: !moved})
	_ = c.sendPacketLocked(spaceApplication, payload, sendOpts{
		noRetrans: true, to: c.pathProbe.oldPeer, via: c.pathProbe.oldPC, dcid: dcid, padTo: 1200, leaving: true,
	})
}

// replaceOldSeqLocked makes seq, taken for the path left in place of an
// identifier the peer had retired, that path's in both records of it: the
// one its challenge goes under and, when it is the last validated path, the
// one a return there does (§9.3.2). Another address that shared the
// identifier gone — a NAT rebinding keeps it — does not share this one
// (§9.5). Callers hold mu.
func (c *Conn) replaceOldSeqLocked(seq uint64) {
	p := &c.pathProbe
	gone := p.oldSeq
	p.oldSeq = seq
	if c.lastValidatedSeq == gone && c.lastValidatedPC == p.oldPC &&
		c.lastValidatedPeer != nil && sameAddr(c.lastValidatedPeer, p.oldPeer) {
		c.lastValidatedSeq, c.lastValidatedTaken = seq, false
	}
}

// takeFreshPeerCIDLocked marks a pooled peer identifier never used on any
// path as used and returns it with its sequence, without moving this end's
// sends to it: for a packet that must leave on another path than the one in
// use (§9.5). ok is false when the pool holds none. Callers hold mu.
func (c *Conn) takeFreshPeerCIDLocked() (cid []byte, seq uint64, ok bool) {
	pick := c.pickPeerCIDLocked(true)
	if pick < 0 {
		return nil, 0, false
	}
	e := &c.peerCIDs[pick]
	e.used = true
	return e.cid, e.seq, true
}

// endSilentlyLocked ends the connection as §9.3.2 has a failed migration
// end, a server's or a client's Rebind: the state is discarded and nothing
// is said. A close would leave on the path that just failed, and §8.2.4
// keeps NO_VIABLE_PATH (a MAY) for a path that "exists but does not support
// the required MTU", which silence does not prove. Callers hold mu.
func (c *Conn) endSilentlyLocked(err error) {
	c.failLocked(err)
	c.suppressCloseLocked() // the CONNECTION_CLOSE a Close would send
	c.closeAsyncLocked()
}

// returnCIDLocked chooses the pooled peer identifier a return to the last
// validated path goes under, or -1: one of its own (returnOwnCIDLocked) or,
// when the packets of both paths name the same identifier of this end on the
// same socket — a NAT rebinding, where RFC 9000 §9.5 lets this end "continue
// to use the current connection ID" — the one in use. Any other has been sent
// to another address, and §9.5 forbids it here. Callers hold mu.
func (c *Conn) returnCIDLocked() int {
	if i := c.returnOwnCIDLocked(); i >= 0 {
		return i
	}
	if c.rebindingLocked() {
		return slices.IndexFunc(c.peerCIDs, func(e peerCID) bool { return e.seq == c.currentPeerSeq })
	}
	return -1
}

// rebindingLocked reports whether the path in use and the last validated one
// are on the same socket and name the same identifier of this end: the peer
// moved behind a NAT, nothing else. Callers hold mu.
func (c *Conn) rebindingLocked() bool {
	return c.lastValidatedPC == c.pc && c.lastValidatedLocalSeq == c.pathLocalSeq
}

// returnOwnsLastSeqLocked reports whether a return to the last validated path
// may go under the identifier that path used (lastValidatedSeq): the path in
// use has not taken it since, by a Retire Prior To that left only that one
// (lastValidatedTaken), or the two paths share this end's identifier on the
// same socket. Callers hold mu.
func (c *Conn) returnOwnsLastSeqLocked() bool {
	return !c.lastValidatedTaken || c.rebindingLocked()
}

// returnOwnCIDLocked chooses the pooled peer identifier a return to the last
// validated path goes under without sharing the one in use, or -1: the one
// that path used, when it may (returnOwnsLastSeqLocked); the one its address
// was answered under since, from the same socket; or one never used on any
// path. Callers hold mu.
func (c *Conn) returnOwnCIDLocked() int {
	at := func(match func(peerCID) bool) int { return slices.IndexFunc(c.peerCIDs, match) }
	if i := at(func(e peerCID) bool {
		return e.seq == c.lastValidatedSeq && c.returnOwnsLastSeqLocked()
	}); i >= 0 {
		return i
	}
	if cid, ok := c.answeredCIDLocked(c.lastValidatedPeer, c.lastValidatedPC); ok {
		if i := at(func(e peerCID) bool { return bytes.Equal(e.cid, cid) }); i >= 0 {
			return i
		}
	}
	return c.pickPeerCIDLocked(true)
}

// revertToValidatedLocked is §9.3.2's fallback, when the path in use does
// not validate or the peer is back on the last validated one: sending
// returns to that address and socket, with no amplification limit and the
// abandoned path's probe dropped. Path state resets once more (§9.4): the
// abandoned path's short history polluted it. Not counted as a migration —
// it undoes one.
//
// With no validated path known, §9.3.2 says to close silently. With one
// known and no identifier that may go there (returnCIDLocked), nothing does:
// the connection keeps the path in use, as unproven as it was, and asks the
// peer for a replacement (reclaimAnsweredLocked). §9.3.2 ends a connection
// for want of that path only, and §8.2.4 lets an endpoint "wait for a new
// path to become available". Callers hold mu.
func (c *Conn) revertToValidatedLocked() {
	if c.lastValidatedPeer == nil {
		c.dropProbeLocked()
		c.endSilentlyLocked(fmt.Errorf("%w: the migrated path never validated and no validated path remains", ErrQUIC))
		return
	}
	pick := c.returnCIDLocked()
	if pick < 0 && len(c.dcid) != 0 {
		if !c.pathProbe.pending {
			c.pathProbe.owed = true
		}
		c.reclaimAnsweredLocked()
		// Now: on the timer's call no packet follows to carry the
		// retirement, and the replacement waits for it.
		c.flushControlLocked()
		return
	}
	c.dropProbeLocked()
	c.pathProbe.oldPending, c.pathProbe.owed = false, false
	c.amplActive, c.amplRecv, c.amplSent = false, 0, 0
	if pick >= 0 {
		c.adoptPeerCIDAtLocked(pick)
	}
	c.setPeerLocked(c.lastValidatedPeer)
	c.pc, c.pathLocalSeq = c.lastValidatedPC, c.lastValidatedLocalSeq
	// The address answered is the path in use from here, and the identifier
	// it was answered under goes with that path.
	c.answered = slices.DeleteFunc(c.answered, c.answeredAtLocked(c.peer, c.pc))
	c.retireUnusedPeerCIDsLocked()
	c.resetPathStateLocked()
	c.kickTimer()
}

// handlePathResponse validates the migrated path when the peer echoes the
// outstanding challenge: the amplification limit disarms and traffic flows
// at full rate. §8.2.3 deliberately accepts the answer from any address —
// what validates a path is the challenge data coming back, not where from —
// and a response that echoes nothing outstanding is ignored rather than
// fatal: it may be the answer to a probe already given up on.
func (c *Conn) handlePathResponse(f Frame, now time.Time) {
	c.mu.Lock()
	for i := range c.answered {
		if a := &c.answered[i]; a.challenged && bytes.Equal(f.Data, a.challenge[:]) {
			// A candidate path's own challenge, echoed: the address is
			// validated before the peer moves there (§9.6.3).
			a.validated = true
			c.rxProgress = true
		}
	}
	if p := &c.preferredCandidate; p.pending && bytes.Equal(f.Data, p.data[:]) {
		c.rxProgress = true
		c.challengeAnsweredLocked()
		c.adoptPreferredCandidateLocked()
		c.mu.Unlock()
		return
	}
	if c.pathProbe.oldPending && bytes.Equal(f.Data, c.pathProbe.oldData[:]) {
		// The old path is alive. Nothing moves on that alone: the peer's
		// non-probing packets there are what move the connection back. A
		// path left unproven is proven by this answer, and from here it is
		// the one §9.3.2 falls back to.
		c.rxProgress = true
		if p := &c.pathProbe; !p.oldValidated {
			p.oldValidated = true
			c.lastValidatedPeer, c.lastValidatedPC = p.oldPeer, p.oldPC
			c.lastValidatedSeq, c.lastValidatedLocalSeq = p.oldSeq, p.oldLocalSeq
			c.lastValidatedTaken = false
		}
		c.pathProbe.oldPending = false
		c.retireUnusedPeerCIDsLocked()
	}
	if c.pathProbe.pending && bytes.Equal(f.Data, c.pathProbe.data[:]) {
		c.rxProgress = true
		c.challengeAnsweredLocked()
		// A probe from the preferred socket answers for the path in use only
		// when it replaced that path's own: the peer's address is the same.
		proves := c.pathProbe.via == nil || c.pathUnprovenLocked()
		c.pathProbe.pending = false
		c.pathProbe.fatal = false
		c.amplActive = false
		if proves {
			// The new path answers: the challenge of the old one has served.
			c.pathProbe.oldPending = false
		}
		if c.pathProbe.full {
			c.pathProbe.owed = false
		}
		if c.pathProbe.via != nil {
			// A server's probe from its preferred socket, answered: §9.6.2's
			// second condition. The move waits for the client's first
			// non-probing packet there if it has not arrived yet
			// (maybeMigrate), and happens now if it has.
			c.pathProbe.viaValidated = true
			if c.pathProbe.viaNonProbing {
				c.movePreferredLocked()
			}
		}
		switch {
		case c.pathProbe.target != nil:
			c.adoptPreferredPathLocked()
		case !c.pathProbe.full && c.pathProbe.via != nil:
			// The same second validation, from the preferred socket: the
			// client may still move there.
			c.pathProbe.pending, c.pathProbe.retransmits, c.pathProbe.sentAt = true, 0, now
			c.sendPathChallengeLocked()
			c.kickTimer()
		case !c.pathProbe.full:
			// The address is validated, the path MTU is not: §8.2.1's
			// second validation, now that no budget stands in the way.
			c.startPathChallengeLocked(now)
			c.kickTimer()
		case c.preferredCandidate.pending:
			c.promotePreferredCandidateLocked(now)
		}
		// Last: an address answered at less than full size has its second
		// validation under way by now, and keeps its fallback until that ends.
		c.retireUnusedPeerCIDsLocked()
	}
	c.mu.Unlock()
}

// promotePreferredCandidateLocked goes on with the preferred candidate's
// validation once the original address's, whose timer it shared, has
// succeeded: §9.6.3 has the client migrate whenever it succeeds. It becomes
// the path probe, as it is when no Rebind intervenes, under the same
// identifier and the same data, so that the answer to the challenge in flight
// still counts. Callers hold mu.
func (c *Conn) promotePreferredCandidateLocked(now time.Time) {
	p := c.preferredCandidate
	c.preferredCandidate = preferredCandidate{}
	c.startPathChallengeDataLocked(p.data[:], now)
	c.pathProbe.target, c.pathProbe.targetCID = p.to, p.cid
	c.pathProbe.sent, c.pathProbe.full = true, true
	c.kickTimer()
}

// dropProbeLocked ends the path probe without judging the path in use. The
// identifier set aside for a probe of the preferred address, or from the
// preferred socket, is no path's from here: the caller retires it with
// whatever else ended (retireUnusedPeerCIDsLocked). Callers hold mu.
func (c *Conn) dropProbeLocked() {
	c.pathProbe.pending = false
	c.pathProbe.target, c.pathProbe.targetCID, c.pathProbe.via = nil, nil, nil
	c.pathProbe.viaValidated, c.pathProbe.viaNonProbing = false, false
}

// abandonViaProbeLocked gives up a server's probe from its preferred
// socket: nothing moves, and the connection stays on the socket in use.
// Unless the path in use is a migration still unproven, a case only the
// probe's timer brings here (newPathDeadlineLocked; a probe given up for want
// of an identifier validates the path anew, giveUpPathProbeLocked): the probe
// replaced the migration's own (preferredPathChallengeLocked starts
// one for a challenge from the peer's new address), so its failure is that
// migration's, and §9.3.2 falls back to the last validated path. Otherwise
// the server would stay on the new address under the amplification limit with
// no probe left to lift it. When that address has answered, and only the size
// of the path is unproven, the silence of another socket's path says nothing
// of this one: its own validation, replaced, starts again (§8.2.1). Callers
// hold mu.
func (c *Conn) abandonViaProbeLocked(now time.Time) {
	c.dropProbeLocked()
	switch {
	case c.amplActive:
		c.revertToValidatedLocked()
	case c.pathProbe.owed:
		c.startPathChallengeLocked(now)
		c.kickTimer()
	default:
		c.retireUnusedPeerCIDsLocked()
	}
}

// pathProbeDeadlineLocked runs the two path challenges that may be pending,
// the path in use's and the path left's, each on its own deadline
// (newPathDueLocked, oldPathDueLocked). Callers hold mu.
func (c *Conn) pathProbeDeadlineLocked(now time.Time) {
	c.newPathDeadlineLocked(now)
	c.oldPathDeadlineLocked(now)
}

// probeIntervalLocked is how long a PATH_CHALLENGE resent so many times
// waits for its answer. RFC 9000 §9.4: the timer is RFC 9002 §6.2.1's PTO,
// max_ack_delay included as in the application space — "MUST NOT be more
// aggressive" leaves no room to drop the term because a PATH_RESPONSE is
// not delayed the way an ACK is. Callers hold mu.
func (c *Conn) probeIntervalLocked(retransmits int) time.Duration {
	return c.rtt.pto(c.peerMaxAckDelayLocked()) << min(retransmits, 10)
}

// newPathDueLocked is when the pending challenge of the path in use is next
// acted on (newPathDeadlineLocked), zero when none is pending. Callers hold
// mu.
func (c *Conn) newPathDueLocked() time.Time {
	p := &c.pathProbe
	if !p.pending {
		return time.Time{}
	}
	return p.sentAt.Add(c.probeIntervalLocked(p.retransmits))
}

// oldPathDueLocked is newPathDueLocked for the challenge of the path left
// (oldPathDeadlineLocked). Callers hold mu.
func (c *Conn) oldPathDueLocked() time.Time {
	p := &c.pathProbe
	if !p.oldPending {
		return time.Time{}
	}
	return p.oldSentAt.Add(c.probeIntervalLocked(p.oldRetransmits))
}

// oldPathDeadlineLocked resends the §9.3.3 challenge of the path left, as
// often as the path in use's own, then gives it up: "if the path is no
// longer viable, the validation attempt will time out and fail". The
// resends toward an unproven address stay within its §8.1 books
// (pathProbe.oldRecv). Does nothing before the deadline, or when none is
// armed. Callers hold mu.
func (c *Conn) oldPathDeadlineLocked(now time.Time) {
	p := &c.pathProbe
	if !p.oldPending || now.Before(c.oldPathDueLocked()) {
		return
	}
	if p.oldRetransmits >= pathProbeMaxRetransmits {
		p.oldPending = false
		c.retireUnusedPeerCIDsLocked()
		return
	}
	p.oldRetransmits++
	p.oldSentAt = now
	c.sendOldPathChallengeLocked()
}

// newPathDeadlineLocked drives the challenge retransmission from the timer
// loop: fires a fresh send on a probe-timeout backoff while the path stays
// unvalidated, and after [pathProbeMaxRetransmits] unanswered resends gives
// it up. A server then returns to the last validated path (§9.3.2). A probe
// of the preferred address leaves the connection on the path in use, as does
// a server's from that address's socket when the path in use is proven
// (abandonViaProbeLocked). A client's Rebind has no path to return to: from
// its second resend, its challenges bring the server new identifiers to
// answer under (renewLocalCIDsLocked), and the connection ends with the last.
// Does nothing before the deadline, or when none is armed. Callers hold mu.
func (c *Conn) newPathDeadlineLocked(now time.Time) {
	if !c.pathProbe.pending || now.Before(c.newPathDueLocked()) {
		return
	}
	if c.pathProbe.retransmits >= pathProbeMaxRetransmits {
		c.pathProbe.pending = false
		if c.pathProbe.via != nil {
			// A server's probe from its preferred socket that the client
			// never answered, while the client never moved either: the
			// connection is where it always was, on the socket in use,
			// and nothing is wrong (§9.6.2 has the server send non-probing
			// packets from its original address until the client's arrive
			// at the preferred one and that path is validated). The path
			// in use may be owed its own validation, which then has its
			// first deadline.
			c.abandonViaProbeLocked(now)
			return
		}
		if !c.isClient {
			// A migrated path that never validated, or validated its
			// address but not 1200 bytes of MTU: either way not a path
			// QUIC can use (§9.3.2, §14).
			c.revertToValidatedLocked()
			return
		}
		// A preferred address the server never answered at: the
		// connection stays where it is, on a path that works (§9.6.1: "If
		// path validation fails, the client MUST continue sending all
		// future packets to the server's original IP address"), and
		// nothing is wrong.
		// The identifier the probe went under serves nothing any more.
		c.dropProbeLocked()
		c.retireUnusedPeerCIDsLocked()
		if c.pathProbe.fatal {
			// A client's Rebind whose new path the server never answered
			// on. The old socket is the caller's and probably closed by
			// now: nothing to fall back to, so the connection ends, with
			// the reason rather than a later idle timeout.
			c.pathProbe.fatal = false
			c.endSilentlyLocked(fmt.Errorf("quic: the path Rebind moved to never validated (%d PATH_CHALLENGEs unanswered)", pathProbeMaxRetransmits+1))
		}
		return
	}
	if c.pathProbe.fatal && c.pathProbe.retransmits == 1 {
		// Once a Rebind, and not before its second resend, some three
		// seconds into it: most servers can answer, and the answer may take
		// longer than the first timer. A Retire Prior To sent meanwhile asks
		// back the identifier of the path such a server is validating, and
		// one that goes on sending under it there, as lsquic does, retires
		// it in a packet that names it, which handleRetireConnectionID
		// refuses (§19.16).
		c.renewLocalCIDsLocked()
	}
	c.pathProbe.retransmits++
	c.pathProbe.sentAt = now
	c.sendPathChallengeLocked()
}
