package quic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Server-generated Retry (RFC 9000 §8.1.2), the stronger of this package's
// two address-validation strategies — [ListenerConfig.AlwaysRetry] turns it
// on; the default is the anti-amplification limit alone (quic/send.go,
// quic/receive.go), which validates implicitly once a Handshake-level packet
// decrypts and costs no extra round trip.
//
// A Retry needs no connection and no server-side state to issue: everything
// a later Initial must prove is encoded into the token itself, authenticated
// with an HMAC key the issuing [Listener] holds — random per listener unless
// [AdvancedListenerConfig.RetryTokenKey] names one. With a random key a listener restart
// simply invalidates every outstanding token, which costs an abandoned
// handshake attempt a client retries from scratch — not a correctness
// problem, the same tolerance RFC 9000 already assumes of any stateless
// Retry scheme; a key kept across restarts or shared between instances
// spares even that.

// defaultRetryTokenTTL is what a zero [AdvancedListenerConfig.RetryTokenTTL] means.
const defaultRetryTokenTTL = 10 * time.Second

// spentTokens remembers each Retry token that already admitted a connection,
// keyed by the identifier the token bound (the connection's first DCID), for
// the rest of the token's life. RFC 9000 §8.1.4 asks that replay be
// prevented or limited, and the TTL alone only limits it: while the
// connection lives a replay routes to it (byDCID), but a handshake that
// fails in a millisecond frees the identifier with most of the TTL left,
// and the same token would then open a second connection from the same
// address without the round trip that validated the first. One entry per
// Retry-born connection until its token expires; past max the oldest
// admission is dropped, which bounds the memory at the price of a replay
// becoming possible again for a token older than the cap's worth of
// admissions — limited, as §8.1.4 allows, under a load the per-address and
// pending-table limits already cap elsewhere. Every method is called with
// the listener's mu held.
//
// The same register records the 0-RTT tickets an [earlyGate] admitted, with
// failClosed set: there a full register refuses the next entry instead of
// forgetting the oldest, since a 0-RTT refused costs the client a round
// trip and a replay accepted breaks RFC 9846 §8. That one is called with
// the gate's own mu held.
type spentTokens struct {
	byID       map[string]time.Time // identifier → when it may be forgotten
	order      []string             // byID's keys, oldest admission first
	max        int                  // MaxSpentRetryTokens, or MaxEarlyDataTickets
	failClosed bool                 // full: refuse, rather than forget the oldest
	swept      time.Time            // the latest expiry the sweep removed
	visits     int                  // keys forget read, for its tests
}

// defaultMaxSpentRetryTokens is what a zero
// [AdvancedListenerConfig.MaxSpentRetryTokens] means: an entry is a key of
// listenerCIDLen bytes and a time, about 125 bytes with the map's and the
// order slice's overhead, 2.04 MB measured at this figure. Reaching it takes
// that many Retry tokens consumed by connections while their entries are
// kept. An entry is kept until its token expires, unless the bound forgets
// it first, and an expired one can wait longer: the sweep removes entries
// from the front of the admission order only, so it waits behind any entry
// admitted before it whose token expires later. That wait is under one TTL
// when every token was issued on this listener's clock and the clock was
// never set back; it lasts longer with a shared key, a skewed clock or a
// clock set back. Memory stays within this bound either way.
const defaultMaxSpentRetryTokens = 1 << 14

// consume records the token or ticket id names as spent until expiry and
// reports whether it was still unspent — false is a replay, a token whose
// entry the sweep may have removed, or a full failClosed register. expiry is
// the token's own, from the time of issue it carries, hence on the wall
// clock, and the sweep removes an entry once that clock reaches its expiry.
// A clock set back afterwards makes the token verify again with no entry
// left for it, so a token expiring no later than the latest expiry swept is
// refused: it may be a replay. What that costs is a clock set back further
// than a token's lifetime, after which a fresh token is refused until the
// clock is back where the sweep had reached; a smaller step costs nothing,
// since a token issued after it expires later than anything swept. Only
// max, and release for an unused reservation (forget), drop an entry whose
// token still verifies. Expiries are not in insertion order, so an expired
// entry may wait behind a live one for the sweep: kept longer, and within
// max.
func (s *spentTokens) consume(newSCID []byte, now, expiry time.Time) bool {
	if s.byID == nil {
		s.byID = make(map[string]time.Time)
	}
	id := string(newSCID)
	if exp, spent := s.byID[id]; spent && now.Before(exp) {
		return false
	}
	for len(s.order) > 0 && !now.Before(s.byID[s.order[0]]) {
		if exp := s.byID[s.order[0]]; exp.After(s.swept) {
			s.swept = exp
		}
		delete(s.byID, s.order[0])
		s.order = s.order[1:]
	}
	if !expiry.After(s.swept) {
		return false
	}
	if len(s.order) >= s.max {
		if s.failClosed {
			return false
		}
		delete(s.byID, s.order[0])
		s.order = s.order[1:]
	}
	s.byID[id] = expiry
	s.order = append(s.order, id)
	return true
}

// forget drops an entry consume recorded, freeing its identifier and its
// slot: an admission that was reserved and not used (earlyGate.release).
// Walked from the latest admission, which a release follows by a handshake at
// most: the cost is the admissions made since, not the register's size.
func (s *spentTokens) forget(id []byte) {
	k := string(id)
	if _, ok := s.byID[k]; !ok {
		return
	}
	delete(s.byID, k)
	for i, held := range slices.Backward(s.order) {
		s.visits++
		if held == k {
			s.order = slices.Delete(s.order, i, i+1)
			return
		}
	}
}

// appendRetryPacket writes a Retry packet (RFC 9000 §17.2.5): dcid is the
// identifier to address it to (the client's own SCID from the Initial it
// answers), newSCID is the identifier the client should use as its DCID
// from here on, odcid is that Initial's destination identifier (needed only
// for the integrity tag, RFC 9001 §5.8 — it does not appear in the packet
// itself), and token is what appendRetryToken produced.
func appendRetryPacket(dst, dcid, newSCID, odcid, token []byte) []byte {
	start := len(dst)
	// Long header, fixed bit set, type 11 (Retry). The four low bits are
	// unused: RFC 9000 §17.2.5 has the server set them "to an arbitrary
	// value" and the client "MUST ignore these bits". Drawn rather than
	// zero, as appendVersionNegotiation draws its own, so no client comes
	// to depend on one value.
	var unused [1]byte
	_, _ = rand.Read(unused[:])                                         // never fails since Go 1.24
	dst = append(dst, 0xf0|unused[0]&0x0f, 0, 0, 0, 1, byte(len(dcid))) //nolint:gosec // G115: a connection ID is at most 20 bytes; version1
	dst = append(dst, dcid...)
	dst = append(dst, byte(len(newSCID))) //nolint:gosec // G115: a connection ID is at most 20 bytes
	dst = append(dst, newSCID...)
	dst = append(dst, token...)
	tag := retryTag(odcid, dst[start:])
	return append(dst, tag[:]...)
}

// appendRetryToken writes a token binding this Retry to the peer address and
// original destination identifier a later Initial must match, and to the
// server-chosen identifier (newSCID) that Initial's DCID must equal — the
// whole point being that verifying the token alone, with no connection
// table, recovers everything [newServerConn] needs to continue correctly as
// if this had been the client's first Initial.
func appendRetryToken(dst []byte, key [32]byte, peer net.Addr, odcid, newSCID []byte) []byte {
	return appendRetryTokenAt(dst, key, time.Now(), peer, odcid, newSCID)
}

// appendRetryTokenAt is appendRetryToken with the issue time explicit, so a
// test can produce a genuinely encoded token that has already expired.
func appendRetryTokenAt(dst []byte, key [32]byte, issued time.Time, peer net.Addr, odcid, newSCID []byte) []byte {
	start := len(dst)
	// Milliseconds, not seconds: a TTL below one second must still mean
	// what it says, and a second-truncated issue time ages a token by up
	// to a second at birth. Milliseconds since 1970 are far from filling a
	// varint's 62 bits.
	dst = varint.Append(dst, uint64(issued.UnixMilli()))
	// The address is bound by its digest, fixed in length: its text has
	// none, an IPv6 zone name being as long as the system lets it be, and a
	// length byte would wrap past 255.
	addr := sha256.Sum256([]byte(peer.String()))
	dst = append(dst, addr[:]...)
	dst = append(dst, byte(len(odcid))) //nolint:gosec // G115: a connection ID is at most 20 bytes
	dst = append(dst, odcid...)
	dst = append(dst, byte(len(newSCID))) //nolint:gosec // G115: a connection ID is at most 20 bytes
	dst = append(dst, newSCID...)
	mac := hmac.New(sha256.New, key[:])
	mac.Write(dst[start:])
	return mac.Sum(dst)
}

// retryToken is what appendRetryToken encoded, recovered by
// verifyRetryToken.
type retryToken struct {
	odcid, newSCID []byte
	expires        time.Time // time of issue plus the TTL, on the wall clock
}

// errForeignToken is verifyRetryToken's answer to a token this listener's
// key did not sign: too short to carry its MAC, or a MAC under another key.
// Nothing proves it was ever a Retry token — a client may be presenting a
// NEW_TOKEN from another server of the same name, or a token from a listener
// since restarted — so RFC 9000 §8.1.3 has the server treat the client as
// unvalidated, not as an error; INVALID_TOKEN (§8.1.2) is for a token
// this listener provably issued and cannot accept.
var errForeignToken = fmt.Errorf("%w: a token this listener did not issue", ErrQUIC)

// verifyRetryToken checks a token a client echoed on its post-Retry Initial:
// the HMAC must verify, the token must not have expired at now, and it must
// name the peer address it is arriving from. ttl is
// [AdvancedListenerConfig.RetryTokenTTL]; now is the caller's one reading of
// the clock, which the spent-token register is then consulted at, so a token
// verified just before it expires is not found already forgotten there. On
// success it returns the original destination identifier and server-chosen
// identifier the token bound, which is everything [newServerConn] needs
// beyond what the Initial itself carries. A token the HMAC does not
// recognise is [errForeignToken]; any other error is a token this listener
// issued and will not honour.
func verifyRetryToken(token []byte, key [32]byte, ttl time.Duration, peer net.Addr, now time.Time) (retryToken, error) {
	const macLen = sha256.Size
	if len(token) < macLen {
		return retryToken{}, errForeignToken
	}
	body, mac := token[:len(token)-macLen], token[len(token)-macLen:]
	want := hmac.New(sha256.New, key[:])
	want.Write(body)
	if subtle.ConstantTimeCompare(want.Sum(nil), mac) != 1 {
		return retryToken{}, errForeignToken
	}

	issued, rest, err := readVarint(body)
	if err != nil {
		return retryToken{}, err
	}
	issuedAt := time.UnixMilli(int64(issued)) //nolint:gosec // G115: a Unix millisecond count from a clock holding this key
	expires := issuedAt.Add(ttl)
	if !now.Before(expires) {
		return retryToken{}, fmt.Errorf("%w: an expired Retry token", ErrQUIC)
	}
	// A time of issue ahead of now is admitted, up to one TTL: instances
	// sharing RetryTokenKey on clocks a little apart honour each other's
	// tokens. Further ahead, nothing is lost by refusing — the instance
	// behind already finds tokens from the other direction expired — and a
	// token from a clock set wrong would otherwise outlive its TTL by the
	// whole error, its entry in the spent register with it.
	if issuedAt.Sub(now) > ttl {
		return retryToken{}, fmt.Errorf("%w: a Retry token issued more than its TTL ahead of this clock", ErrQUIC)
	}
	if len(rest) < sha256.Size {
		return retryToken{}, ErrTruncated
	}
	addr := sha256.Sum256([]byte(peer.String()))
	if subtle.ConstantTimeCompare(rest[:sha256.Size], addr[:]) != 1 {
		return retryToken{}, fmt.Errorf("%w: a Retry token issued to a different address", ErrQUIC)
	}
	rest = rest[sha256.Size:]
	odcid, rest, err := tokenField(rest)
	if err != nil {
		return retryToken{}, err
	}
	newSCID, _, err := tokenField(rest)
	if err != nil {
		return retryToken{}, err
	}
	return retryToken{odcid: odcid, newSCID: newSCID, expires: expires}, nil
}

// tokenField reads one length-prefixed field off a token, the same shape
// [connectionID] reads but without its 20-byte connection-identifier cap: the
// token's MAC is checked before any field is read, so each length is one this
// end wrote.
func tokenField(b []byte) (val, rest []byte, err error) {
	if len(b) == 0 {
		return nil, nil, ErrTruncated
	}
	n := int(b[0])
	return bytesN(b[1:], n)
}
