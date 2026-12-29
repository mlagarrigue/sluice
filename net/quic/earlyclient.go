package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// ErrEarlyDataRejected is what a stream opened in 0-RTT reports once the
// server refused 0-RTT ([DialEarly]): nothing written on it reached the
// application at the other end, and the stream is gone. The connection
// continues in 1-RTT; whoever opened the stream decides whether to send the
// same again on a new one (RFC 9001 §4.6.2, ADR 0019). It also opens the
// error of a connection that a HelloRetryRequest ended after its 0-RTT
// offer, or that the server's refusal of the ticket's group ended (see
// DialEarly); a refusal that came with no 0-RTT sent matches it under a
// text of its own, which says so.
var ErrEarlyDataRejected = errors.New("quic: the server refused 0-RTT; the stream's data was not delivered")

// helloRetryRequestRandom is the Random of a ServerHello that is a
// HelloRetryRequest: the SHA-256 of "HelloRetryRequest" (RFC 9846 §4.2.3).
var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// isHelloRetryRequest reports whether b, the start of the server's Initial
// CRYPTO stream, is a HelloRetryRequest: a server_hello (type 2) whose
// Random, after the four-byte message header and the two-byte
// legacy_version, is helloRetryRequestRandom. A first delivery shorter
// than that reads as no HelloRetryRequest; a server's first Initial
// carries the whole message in practice.
func isHelloRetryRequest(b []byte) bool {
	return len(b) >= 6+len(helloRetryRequestRandom) && b[0] == 2 &&
		bytes.Equal(b[6:6+len(helloRetryRequestRandom)], helloRetryRequestRandom)
}

// errEarlyHelloRetry is what a DialEarly connection ends with when the
// server answered its 0-RTT offer with a HelloRetryRequest and closed it
// before the handshake completed. crypto/tls (Go 1.26 and 1.27) computes
// the PSK binders of its second ClientHello before it drops early_data
// from it, so a server that knows the ticket cannot verify them and closes
// with decrypt_error: the connection is lost, not only its 0-RTT. A server
// that does not know the ticket checks no binder, and the connection
// completes its handshake in full.
// Nothing outside crypto/tls can mend the binders, and DialEarly has
// returned by then, so the error says what happened and what to do — dial
// again with Dial, which offers no 0-RTT and resumes through a
// HelloRetryRequest unharmed. earlyTLSConfig keeps the retry from
// happening whenever the ticket names the group the server chose; what is
// left is a ticket that names none, or a group the caller's
// CurvePreferences leave out. A server that no longer takes the ticket's
// group cannot ask for a retry of a ClientHello offering that group alone:
// it refuses it with handshake_failure or insufficient_security (see
// DialEarly).
var errEarlyHelloRetry = errors.New("the server sent a HelloRetryRequest, which crypto/tls cannot complete after a 0-RTT offer; dial again with Dial")

// errEarlyGroupRefused is what a DialEarly connection ends with when the
// server refused with handshake_failure or insufficient_security (RFC 9846
// §4.2.1) the ClientHello that offered the ticket's key exchange group
// alone (earlyTLSConfig): a server that no longer takes that group. 0-RTT
// left with that ClientHello, or did not: the ticket earlyTLSConfig looked
// at can be taken by another Dial on the same cache before the handshake
// asks for it, and the narrowed ClientHello then runs a full handshake.
// Either way the ticket is gone — the session cache hands it out once, and
// crypto/tls drops a ticket whose resumption failed — so dialing again runs
// a full handshake over the caller's groups.
var errEarlyGroupRefused = errors.New("the server refused the key exchange group the ticket names, which DialEarly offered alone; dial again, the ticket is dropped")

// errNoEarlySent opens the error of a DialEarly connection whose refusal
// of the ticket's group came with no 0-RTT sent: it matches
// ErrEarlyDataRejected, as every refusal DialEarly's godoc names does, but
// says what happened rather than what the sentinel says of streams.
var errNoEarlySent = &markedError{"quic: DialEarly sent no 0-RTT", []error{ErrEarlyDataRejected}}

// rememberedMagic opens the SessionState.Extra entry a client keeps with a
// ticket: the server's transport parameters as they arrived on the
// connection that issued it (RFC 9000 §7.4.1).
var rememberedMagic = []byte("sluice-tp\x01")

// rememberedEntry is the Extra entry for the parameters raw.
func rememberedEntry(raw []byte) []byte {
	return append(append([]byte(nil), rememberedMagic...), raw...)
}

// rememberedParams reads back the server's parameters from a ticket's Extra
// and keeps the ones RFC 9000 §7.4.1 lets 0-RTT use: not ack_delay_exponent,
// max_ack_delay, the connection identifiers, preferred_address or the
// stateless reset token, which the client "MUST NOT use" from memory — left
// at zero here, so the defaults apply until the handshake brings new ones.
func rememberedParams(extra [][]byte) (TransportParameters, bool) {
	for _, e := range extra {
		raw, ok := bytes.CutPrefix(e, rememberedMagic)
		if !ok {
			continue
		}
		p, err := parseParameters(raw)
		if err != nil {
			return TransportParameters{}, false
		}
		return TransportParameters{
			MaxIdleTimeout:                 p.MaxIdleTimeout,
			MaxUDPPayloadSize:              p.MaxUDPPayloadSize,
			InitialMaxData:                 p.InitialMaxData,
			InitialMaxStreamDataUni:        p.InitialMaxStreamDataUni,
			InitialMaxStreamDataBidiLocal:  p.InitialMaxStreamDataBidiLocal,
			InitialMaxStreamDataBidiRemote: p.InitialMaxStreamDataBidiRemote,
			InitialMaxStreamsBidi:          p.InitialMaxStreamsBidi,
			InitialMaxStreamsUni:           p.InitialMaxStreamsUni,
			ActiveConnIDLimit:              p.ActiveConnIDLimit,
			DisableActiveMigration:         p.DisableActiveMigration,
		}, true
	}
	return TransportParameters{}, false
}

// groupMagic opens the SessionState.Extra entry naming the key exchange
// group the server chose on the connection that issued the ticket.
var groupMagic = []byte("sluice-group\x01")

// groupEntry is the Extra entry for group id.
func groupEntry(id tls.CurveID) []byte {
	return binary.BigEndian.AppendUint16(append([]byte(nil), groupMagic...), uint16(id))
}

// rememberedGroup reads back the group a ticket's Extra names.
func rememberedGroup(extra [][]byte) (tls.CurveID, bool) {
	for _, e := range extra {
		if raw, ok := bytes.CutPrefix(e, groupMagic); ok && len(raw) == 2 {
			return tls.CurveID(binary.BigEndian.Uint16(raw)), true
		}
	}
	return 0, false
}

// earlyTLSConfig is cfg as DialEarly offers it: when crypto/tls will
// resume the ticket with 0-RTT, and the ticket names the group the server
// chose last time, a copy whose ClientHello offers that group alone, so
// that its key share is the one the server wants. A server that answers
// 0-RTT with a HelloRetryRequest loses the connection (errEarlyHelloRetry),
// and a server's choice of group is the one thing that sends one back to a
// resuming client: crypto/tls shares a key for one group, two with the
// default groups — the post-quantum hybrid and a classical group beside
// it, X25519 in Go 1.26 and P-384 in Go 1.27 — and never for the rest,
// and since Go 1.24 it takes the order of CurvePreferences from its own
// list, so a server that keeps P-256 alone retried every resumption by a
// client with the default groups. The group offered is the one the last
// connection used, and a group cfg no longer lists is not offered; but the
// ticket a narrowed connection receives names that group again, so the
// group holds from one DialEarly to the next, and a server that comes to
// prefer another is offered it by a Dial, or by a full handshake once no
// ticket is left (DialEarly's godoc says so).
//
// Nor is a group crypto/tls would not offer for cfg: GODEBUG (tlsmlkem=0,
// tlssecpmlkem=0) and FIPS 140-3 mode take groups out of its defaults, and
// a ticket stored before names one taken out since. A copy naming that
// group either offered no group at all (Go 1.26, which keeps only what the
// defaults hold) or offered the very group the setting withdrew (Go 1.27,
// which applies tlsmlkem to the defaults alone). crypto/tls has no API that
// says what it offers, so offeredGroups asks its ClientHello. early is
// false then: DialEarly resumes as Dial does, without 0-RTT, since the
// narrowing is what keeps a HelloRetryRequest from meeting the 0-RTT offer.
//
// Whether crypto/tls resumes the ticket, and with 0-RTT, it decides after
// it has built the ClientHello, and so after the groups are set: a ticket
// past its lifetime, or its certificate's, under cfg.Time, is dropped for a
// full handshake, and early_data is left out when the ticket's ALPN is not
// in NextProtos. A copy narrowed for such a ticket offers one group to a
// full handshake, which a server that dropped that group refuses where
// Dial connects. offersEarly asks crypto/tls the question on the narrowed
// copy itself, and a no leaves cfg as it is; so does a ticket without the
// server's parameters, under which no 0-RTT is sent (handleTLSEvent).
//
// The ticket is read from the cache under the key crypto/tls files it
// under, cfg.ServerName, and put back for the handshake to take. With no
// ServerName crypto/tls files and reads nothing in QUIC (its key would be the
// address of a net.Conn a QUIC handshake does not have), so the cache is not
// touched either. Anything else leaves cfg as it is, with 0-RTT.
func earlyTLSConfig(cfg *tls.Config) (own *tls.Config, early bool) {
	if cfg.ClientSessionCache == nil || cfg.ServerName == "" {
		return cfg, true
	}
	cache := cfg.ClientSessionCache
	unlock := cacheLocks.lock(cache) // the look and the putting back are one step for other Dials
	cs, ok := cache.Get(cfg.ServerName)
	if ok && cs != nil {
		cache.Put(cfg.ServerName, cs)
	}
	unlock()
	if !ok || cs == nil {
		return cfg, true
	}
	_, state, err := cs.ResumptionState()
	if err != nil || state == nil || !state.EarlyData {
		return cfg, true
	}
	if _, ok := rememberedParams(state.Extra); !ok {
		return cfg, true
	}
	group, ok := rememberedGroup(state.Extra)
	if !ok || (len(cfg.CurvePreferences) > 0 && !slices.Contains(cfg.CurvePreferences, group)) {
		return cfg, true
	}
	if !slices.Contains(offeredGroups(cfg.CurvePreferences), group) {
		return cfg, false
	}
	own = cfg.Clone()
	own.CurvePreferences = []tls.CurveID{group}
	if !offersEarly(own, cs) {
		return cfg, true
	}
	return own, true
}

// offersEarly reports whether crypto/tls, building cfg's ClientHello with
// the ticket cs, offers 0-RTT in it: it hands out the 0-RTT write secret
// right after such a ClientHello, and after no other. The ClientHello is
// built in memory, as clientHelloGroups builds one, and nothing leaves
// the process: the ticket comes from a cache of its own, which keeps it
// whatever crypto/tls does with it, and the copy does not draw on cfg's
// source of randomness, which the real ClientHello draws from. cfg's key
// log stays as it is: crypto/tls writes to it once the server has answered,
// which this ClientHello never is. The question costs a ClientHello and
// its key share for the ticket's group (about 150 µs and 54 KB on a
// laptop for X25519MLKEM768, 75 µs for P-256), paid by every DialEarly
// that narrows, before its first packet leaves; unlike offeredGroups's,
// the answer cannot be kept, since a ticket serves one connection.
func offersEarly(cfg *tls.Config, cs *tls.ClientSessionState) bool {
	probe := cfg.Clone()
	probe.ClientSessionCache = frozenTicket{key: cfg.ServerName, cs: cs}
	probe.Rand = nil
	client := tls.QUICClient(&tls.QUICConfig{TLSConfig: probe, EnableSessionEvents: true})
	defer func() { _ = client.Close() }()
	client.SetTransportParameters(nil)
	if client.Start(context.Background()) != nil {
		return false
	}
	for e := client.NextEvent(); e.Kind != tls.QUICNoEvent; e = client.NextEvent() {
		if e.Kind == tls.QUICSetWriteSecret && e.Level == tls.QUICEncryptionLevelEarly {
			return true
		}
	}
	return false
}

// frozenTicket is a session cache that holds one ticket and ignores every
// Put: a handshake that resumes from it offers that ticket whatever
// tickets arrive or are dropped meanwhile.
type frozenTicket struct {
	key string
	cs  *tls.ClientSessionState
}

func (f frozenTicket) Get(key string) (*tls.ClientSessionState, bool) {
	return f.cs, key == f.key
}

func (frozenTicket) Put(string, *tls.ClientSessionState) {}

// lastGroups is offeredGroups's last answer, for the GODEBUG and the
// curves it was read under: building a ClientHello costs its key shares
// (about 140 µs and 38 KB on a laptop), and a client dials under the same
// settings from one DialEarly to the next. FIPS 140-3 mode is fixed at
// start-up; GODEBUG is the one input that changes at run time
// (os.Setenv), so it keys the answer. One entry: a process that alternates
// between two lists builds a ClientHello on each change.
var lastGroups struct {
	sync.Mutex
	read    bool
	godebug string
	curves  []tls.CurveID
	groups  []tls.CurveID
}

// offeredGroups is the groups a client Config whose CurvePreferences are
// curves offers, under the GODEBUG and FIPS 140-3 mode of the moment
// (clientHelloGroups), read again only when GODEBUG or curves change.
func offeredGroups(curves []tls.CurveID) []tls.CurveID {
	godebug := os.Getenv("GODEBUG")
	lastGroups.Lock()
	defer lastGroups.Unlock()
	if !lastGroups.read || lastGroups.godebug != godebug || !slices.Equal(lastGroups.curves, curves) {
		lastGroups.read, lastGroups.godebug, lastGroups.curves = true, godebug, slices.Clone(curves)
		lastGroups.groups = clientHelloGroups(curves)
	}
	return lastGroups.groups
}

// errGroupsRead ends the server half of clientHelloGroups once it has read
// the ClientHello's groups.
var errGroupsRead = errors.New("quic: the ClientHello's groups are read")

// clientHelloGroups is the supported_groups crypto/tls lists in a
// ClientHello built under curves. crypto/tls exports no function that says
// what it offers, and the rules differ between releases, so the ClientHello
// is built, in memory, and read back by crypto/tls's own server, whose
// GetConfigForClient sees the groups; this end parses nothing. Nothing
// leaves the process and no ticket is taken: the Config is a fresh one,
// without a session cache. Nil when crypto/tls builds no ClientHello, as
// when no group is left.
func clientHelloGroups(curves []tls.CurveID) []tls.CurveID {
	client := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		ServerName:       "groups.invalid",
		NextProtos:       []string{"groups"},
	}})
	defer func() { _ = client.Close() }()
	client.SetTransportParameters(nil)
	if client.Start(context.Background()) != nil {
		return nil
	}
	var hello []byte
	for e := client.NextEvent(); e.Kind != tls.QUICNoEvent; e = client.NextEvent() {
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, e.Data...)
		}
	}
	var groups []tls.CurveID
	server := tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			groups = slices.Clone(hello.SupportedCurves)
			return nil, errGroupsRead
		},
	}})
	defer func() { _ = server.Close() }()
	if server.Start(context.Background()) != nil {
		return nil
	}
	_ = server.HandleData(tls.QUICEncryptionLevelInitial, hello)
	return groups
}

// DialEarly is [Dial] for a client that wants to send before the handshake
// ends. When tlsCfg's session cache holds a ticket the server marked for early
// data, DialEarly returns as soon as the ClientHello has left with it, and
// what the caller writes on streams it opens then travels in 0-RTT packets
// (RFC 9001 §4.6), under the transport parameters remembered with the
// ticket — a round trip earlier than after Dial. Otherwise it returns once
// the handshake completes, as Dial does. [Conn.HandshakeComplete] tells the
// two apart.
//
// Early data can be replayed by anyone who copies the flight that carried
// it, and the server cannot tell until the handshake ends: send in 0-RTT
// only what a duplicate does not hurt — RFC 9846 §8 leaves that judgement
// to the client.
//
// Early data has no forward secrecy either: it is sealed under keys derived
// from the ticket's secret alone, and whether the server can still decrypt
// it after a leak of that secret depends on how the server keeps tickets,
// which the protocol does not tell the client. Absent such knowledge, RFC
// 9846 §2.3 has the client assume 0-RTT data is not forward secret: send
// nothing in it that must stay confidential should the ticket keys leak.
//
// The server may refuse 0-RTT. Every stream opened before the refusal, one
// already finished included, then fails with [ErrEarlyDataRejected] — on
// Read, on Write, and on the next call after either; on [Stream.Reset] and
// [Stream.StopSending] too, which then send nothing — and the connection
// continues in 1-RTT, where new streams start over from the first
// identifier (RFC 9001 §4.6.2: the client resets the state of every
// stream). Sending the same again is the caller's decision, because what
// the transport cannot know is what else in the application depended on
// those streams.
//
// One refusal the connection does not survive: a server that knows the
// ticket and answers the 0-RTT offer with a HelloRetryRequest — one that
// wants a key share the ClientHello did not carry. crypto/tls (Go 1.26
// and 1.27) then sends a second ClientHello whose PSK binders the server
// cannot verify, and the server closes with decrypt_error. [Conn.Err]
// wraps [ErrEarlyDataRejected] and names the HelloRetryRequest, over
// the server's [ConnectionError]; dial again with Dial, which offers no
// 0-RTT and resumes through a HelloRetryRequest unharmed. A close of
// another code after the retry is the server's ConnectionError alone.
//
// A server that does not know the ticket (restarted, with other ticket
// keys) checks no binder: the handshake completes in full, the 0-RTT
// refused, and the connection continues in 1-RTT like any other. To keep
// the retry from happening, the ticket records the key exchange group the
// server chose, and DialEarly offers that group alone — it narrows the
// ClientHello to it — when crypto/tls resumes the ticket with 0-RTT:
// on a copy of tlsCfg, whose CurvePreferences it narrows only when they
// list the group or are empty, and only when crypto/tls would offer
// the group for tlsCfg. A ticket crypto/tls does not resume (past its
// lifetime under tlsCfg.Time, say) or resumes without 0-RTT (its ALPN,
// the application protocol, not in NextProtos) leaves tlsCfg as it is,
// as Dial would have it. The retry is left to a ticket stored without
// a group, or naming one tlsCfg leaves out.
//
// The group then holds from one DialEarly to the next: the ticket a
// narrowed connection receives names the group it offered alone. A server
// that comes to prefer another group — a post-quantum hybrid it added
// — is never offered it by a DialEarly that resumes the ticket with
// 0-RTT; a Dial, or a full handshake once no ticket is left, offers
// tlsCfg's groups, and the ticket that connection receives names the
// server's new choice, which the next DialEarly follows.
//
// A group crypto/tls would not offer — GODEBUG or FIPS 140-3 mode
// took it out of its defaults after the ticket was stored — leaves
// DialEarly to resume as Dial does, without 0-RTT: the narrowing
// never offers a group the process's settings withdrew. The ticket
// that connection receives names a group still offered, and the next
// DialEarly sends 0-RTT under it.
//
// A server that no longer takes the ticket's group, which the client
// cannot foresee, refuses the narrowed ClientHello with handshake_failure
// or insufficient_security (CRYPTO_ERROR 0x128 or 0x147, RFC 9846 §4.2.1;
// crypto/tls sends the first): that connection is lost, the ticket
// with it, and the next DialEarly runs a full handshake. [Conn.Err]
// wraps [ErrEarlyDataRejected] and says the ticket's group was refused,
// over the server's [ConnectionError]; dial again. A session cache that
// keeps tickets it hands out keeps the refused one too, and has every
// DialEarly to that server refused until it expires.
//
// The label, the part of the error that says the ticket's group was
// refused, rests on the alert alone, whose code does not say why: a
// narrowed ClientHello the server refuses with the same alert for another
// cause — no cipher suite or signature algorithm in common — is reported
// as a refused group too. The ticket is lost all the same, and the next
// DialEarly runs a full handshake and returns the server's refusal, this
// time without the label, since its ClientHello is no longer narrowed.
//
// Another Dial on the same session cache can take the ticket between
// DialEarly's look at it and its handshake: the ClientHello, narrowed
// already, then runs a full handshake without 0-RTT, and DialEarly itself
// returns the refusal, which is still the narrowing's doing. Its error
// matches [ErrEarlyDataRejected] and says no 0-RTT was sent and the ticket's
// group was refused, over the server's [ConnectionError]; dial again.
//
// ctx bounds DialEarly's own wait, as it bounds Dial's handshake. Once
// DialEarly has returned early, the rest of the handshake runs under
// [DefaultHandshakeTimeout], or under ctx's deadline when that is later; a
// handshake that fails then closes the connection, which [Conn.Done]
// reports, and [Conn.Err] says why. Past DefaultHandshakeTimeout, its
// error matches both [ErrQUIC] and [os.ErrDeadlineExceeded], or is the
// socket's own error when the socket refused a send or a read and nothing
// was heard from the peer. Past ctx's later deadline, it matches both
// [ErrQUIC] and [context.DeadlineExceeded], whatever cause ctx carries:
// the rest of the handshake holds ctx's deadline, not ctx itself. tlsCfg
// is held to the same rules as Dial's.
func DialEarly(ctx context.Context, pc net.PacketConn, addr net.Addr, tlsCfg *tls.Config, quicCfg Config) (*Conn, error) {
	c, err := newClientConn(ctx, pc, addr, tlsCfg, quicCfg, true)
	if err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	hsCtx, cancel := earlyHandshakeContext(ctx, time.Now())
	go func() {
		defer cancel()
		done <- c.handshake(hsCtx)
	}()
	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
		return c, nil
	case <-c.earlyAccepted:
		return c, nil
	case <-ctx.Done():
		_ = c.Close()
		<-done
		return nil, abandonedErr(ctx)
	}
}

// earlyHandshakeContext is the context DialEarly's handshake runs under: not
// canceled with ctx, since the handshake outlives an early return, but held
// to ctx's deadline when that is later than DefaultHandshakeTimeout from now.
// A shorter one is DialEarly's own wait's to keep (its select), and once
// DialEarly has returned the default applies, as its doc says; without the
// longer one a slow path would get the default where Dial, under the same
// ctx, waits for ctx.
func earlyHandshakeContext(ctx context.Context, now time.Time) (context.Context, context.CancelFunc) {
	hs := context.WithoutCancel(ctx)
	if d, ok := ctx.Deadline(); ok && d.After(now.Add(DefaultHandshakeTimeout)) {
		return context.WithDeadline(hs, d)
	}
	return hs, func() {}
}

// rejectEarlyLocked is a client's answer to the server's refusal of 0-RTT,
// which crypto/tls reports before the 1-RTT keys, so nothing has left in
// 1-RTT yet. RFC 9001 §4.6.2: "all connection characteristics that the
// client assumed might be incorrect" and the client "MUST reset the state
// of all streams". The packets sent in 0-RTT are forgotten — none is
// retransmitted, and none counts in flight any longer — every stream opened
// under the offer fails with ErrEarlyDataRejected, those already out of the
// table included (earlyRefusal), and the stream counters and the connection's
// flow-control account start over from the server's own parameters —
// crypto/tls reports them before the refusal, from the same
// EncryptedExtensions — or from nothing when a HelloRetryRequest refused
// 0-RTT before any arrived. A 0-RTT packet gathered but not sealed is
// dropped here, and a writer parked on the congestion window outlives the
// refusal and is cut where it surfaces: it does not refund its charge to the
// new account (Stream.writeLocked).
func (c *Conn) rejectEarlyLocked() {
	// RFC 9001 §5.6: "A client SHOULD stop sending 0-RTT data if it receives
	// an indication that 0-RTT data has been rejected." A 0-RTT packet
	// already sealed into the gathered datagram is built, numbered and
	// recorded as sent, the pacer and the window charged for it, and the
	// datagram keeps no offsets to cut it back out: it leaves with the
	// datagram, before the refusal is taken, as a packet written a moment
	// earlier would have. The pending packet is not sealed yet, and a 0-RTT
	// one is dropped here, for nothing seals it once the keys are gone.
	if p := c.dgramPend; p != nil && p.early {
		c.dgramPend = nil
	}
	c.flushDatagramLocked()
	c.earlySealer = nil
	c.earlyRejected = true
	sp := &c.spaces[spaceApplication]
	_, inFlight := sp.sent.takeAll()
	sp.sent.refusedBelow = sp.nextPN
	sp.retrans = payloadQueue{}
	c.cc.onLifted(inFlight)
	if c.earlyRefusal != nil {
		c.earlyRefusal.Store(true)
		c.earlyRefusal = nil // the streams opened from here on are 1-RTT's
	}
	for id, s := range c.streams {
		s.signal()
		s.wakeCreditLocked() // gone from the table before wakeAllLocked below
		delete(c.streams, id)
		c.dropStreamDeadlinesLocked(s)
	}
	c.openedBidi, c.openedUni = 0, 0
	// The resets noted so far are of these streams, and nothing sent
	// before the refusal is in flight any longer: kept, they would drop as
	// stale the lost STREAM frames of the streams that take the
	// identifiers next (pruneStaleLocked), whose bytes would never be
	// resent (RFC 9000 §13.3). A refused stream's Reset sends nothing and
	// notes nothing (Stream.Reset).
	c.resetIDs, c.resetOrder, c.resetMinMark = nil, nil, 0
	// The announcement of a STREAMS_BLOCKED the offer made is taken back
	// here, before the prune below, which drops a frame whose flag is
	// cleared: an opener blocked at the server's limit announces its own, as
	// one at the connection's credit does (connSend's blockedSent).
	c.bidiBlockedTold, c.uniBlockedTold = false, false
	c.connSend = sendQuota{}
	c.peerMaxStreamsBidi, c.peerMaxStreamsUni = 0, 0
	// The server's limits apply from here, below or not at all: nothing
	// waits for the 1-RTT key to apply them again.
	c.limitsHeld = false
	if c.paramsRemembered {
		c.peerParams, c.hasPeerParams, c.paramsRemembered = TransportParameters{}, false, false
	} else if c.hasPeerParams {
		c.connSend.grant(c.peerParams.InitialMaxData)
		c.peerMaxStreamsBidi = c.peerParams.InitialMaxStreamsBidi
		c.peerMaxStreamsUni = c.peerParams.InitialMaxStreamsUni
	}
	c.grants = c.grants[:0]
	// The *_BLOCKED frames a 0-RTT writer queued wait for the 1-RTT keys
	// (flushControlOnLocked), and the streams opened next take the refused
	// ones' identifiers: what the refusal made stale goes — the frames of
	// streams no longer in the table, the *_BLOCKED frames of limits it
	// started over, and the STREAMS_BLOCKED frames, whose flags it cleared
	// above.
	c.control = c.pruneStaleLocked(c.control)
	c.wakeAllLocked()
}

// applyRememberedLocked takes a ticket's remembered parameters as the
// server's until the handshake brings its own (RFC 9000 §7.4.1): they are
// what lets a stream open, and what it may send, in 0-RTT.
func (c *Conn) applyRememberedLocked(p TransportParameters) {
	c.peerParams, c.hasPeerParams, c.paramsRemembered = p, true, true
	c.connSend.grant(p.InitialMaxData)
	c.peerMaxStreamsBidi = p.InitialMaxStreamsBidi
	c.peerMaxStreamsUni = p.InitialMaxStreamsUni
}

// maxStoredTickets is how many of the server's tickets one connection
// stores. RFC 9846 §4.7.1 lets a server send any number, and each stored
// ticket carries a copy of the server's transport parameters, a block the
// server sizes itself. crypto/tls ends a QUIC connection at its seventeenth
// post-handshake message (maxUselessRecords, never reset outside TCP), an
// internal limit this bound does not lean on. A server sends one or two
// (crypto/tls one, OpenSSL two by default); the default cache keeps one
// per server; a cache keeping several single-use tickets (RFC 9846 C.4)
// gets four from a connection.
const maxStoredTickets = 4

// storeSession keeps a ticket from the server, with what a later DialEarly
// needs to send 0-RTT under it: the parameters this connection's handshake
// brought (rememberedParams), and the group the server chose, which
// DialEarly offers alone so that no HelloRetryRequest meets its 0-RTT
// (earlyTLSConfig) — on a narrowed connection, the group it offered alone,
// which DialEarly's godoc says holds. Session events being on, crypto/tls
// stores nothing itself. A ticket that fails to store is one resumption
// less, not a reason to end this connection. Past maxStoredTickets on one
// connection, a ticket is dropped unstored.
func (c *Conn) storeSession(s *tls.SessionState) {
	if c.ticketsStored >= maxStoredTickets {
		return
	}
	c.ticketsStored++
	if raw := c.peerParamsRaw; raw != nil {
		s.Extra = append(s.Extra, rememberedEntry(raw))
	}
	if id := c.tls.ConnectionState().CurveID; id != 0 {
		s.Extra = append(s.Extra, groupEntry(id))
	}
	_ = c.tls.StoreSession(s)
}
