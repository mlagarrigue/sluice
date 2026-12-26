package quic

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// Transport parameters, RFC 9000 §18. They travel inside the TLS handshake
// rather than in QUIC frames, which is what makes them authenticated by the
// same exchange that establishes the keys.

// Parameter identifiers this package writes and reads.
const (
	paramOriginalDCID           = 0x00
	paramMaxIdleTimeout         = 0x01
	paramStatelessResetToken    = 0x02
	paramMaxUDPPayloadSize      = 0x03
	paramInitialMaxData         = 0x04
	paramInitialMaxStreamBidiL  = 0x05
	paramInitialMaxStreamBidiR  = 0x06
	paramInitialMaxStreamUni    = 0x07
	paramInitialMaxStreamsBidi  = 0x08
	paramInitialMaxStreamsUni   = 0x09
	paramAckDelayExponent       = 0x0a
	paramMaxAckDelay            = 0x0b
	paramDisableActiveMigration = 0x0c
	paramPreferredAddress       = 0x0d
	paramActiveConnIDLimit      = 0x0e
	paramInitialSourceCID       = 0x0f
	paramRetrySourceCID         = 0x10
)

// TransportParameters are the limits each endpoint imposes on the other.
//
// Every one of them is a bound, and a zero credit or stream count is a real
// announcement — an endpoint that announces no data credit has announced
// none, and a peer that honours it can send nothing at all. Two fields read
// zero as "the default" instead, each saying so: MaxUDPPayloadSize (1452)
// and ActiveConnIDLimit (4). The zero value is therefore not usable
// and [Dial], accept and [NewListener] refuse it with [ErrZeroParameters]:
// start from [DefaultConfig] and change what you need. They refuse too,
// with an error naming the field, a count past 2^62-1 — the most a
// transport parameter can carry (RFC 9000 §16, §18.2) — and a stream count
// past 65,536 (maxStreamsAnnounced).
type TransportParameters struct {
	// MaxIdleTimeout ends a connection nobody is using. Zero, which RFC 9000
	// §10.1 reads as no timeout, is refused by [Dial], accept and
	// [NewListener], as a negative value is: with a peer that announces none
	// either, a connection whose peer vanished would hold its place — in a
	// Listener's tables too — until the application closed it. So is a value
	// under a millisecond, the parameter's unit, which would be announced as
	// zero; past that, a fraction of a millisecond is dropped. A connection
	// meant to live long sets a long duration. [DefaultConfig] says 30 s.
	MaxIdleTimeout time.Duration

	// MaxUDPPayloadSize is the largest datagram this endpoint will read.
	// Announced, it also caps the size the peer probes the path for
	// (RFC 9000 §14.3); what this endpoint sends is decided by its own
	// probe of the path, up to MaxDatagramSize, and the peer's announcement
	// only caps it. In bytes; zero means 1452, like MaxDatagramSize; below
	// 1200 or above 65527 (§18.2's bounds), [Dial], accept and
	// [NewListener] refuse it.
	MaxUDPPayloadSize uint64

	// InitialMaxData bounds everything the peer may send on all streams
	// together, and the five below bound it per stream, then in number of
	// streams.
	//
	// The stream counts are also a memory budget the peer spends at will: a
	// STREAM frame of a few bytes on identifier n opens every stream of its
	// type below n at once (RFC 9000 §3.2), each a Stream, a channel and two
	// table entries, so InitialMaxStreamsBidi and InitialMaxStreamsUni are
	// what one connection may make this end hold, and a Listener holds that
	// MaxConns times. Each is refused past 65,536.
	//
	// The credits are in bytes, the counts in streams. [DefaultConfig] says
	// 1 MiB for InitialMaxData, 64 KiB for InitialMaxStreamDataUni, 256 KiB
	// for each InitialMaxStreamDataBidi*, 100 bidirectional streams and 8
	// unidirectional ones.
	InitialMaxData                 uint64
	InitialMaxStreamDataUni        uint64
	InitialMaxStreamDataBidiLocal  uint64
	InitialMaxStreamDataBidiRemote uint64
	InitialMaxStreamsBidi          uint64
	InitialMaxStreamsUni           uint64

	// ackDelayExponent and maxAckDelay are the peer's, read and never
	// announced: this end writes its ACK delays at the default exponent of
	// 3 and holds an ACK 25 ms at most (localMaxAckDelay), the §18.2
	// defaults a silent endpoint promises, so there is nothing to set.
	// ackDelayExponent scales the peer's ACK delay fields, so that a peer
	// announcing another value does not skew the round-trip estimate;
	// maxAckDelay is how long the peer may sit on an acknowledgement, which
	// loss recovery adds to its probe timeout. RFC 9000 §18.2 gives the
	// defaults to a peer that is *silent*, not to one that announces 0:
	// sawAckDelayExponent and sawMaxAckDelay tell the two apart.
	ackDelayExponent    uint64
	maxAckDelay         time.Duration
	sawAckDelayExponent bool
	sawMaxAckDelay      bool

	// originalDCID is the connection identifier the client first used, echoed
	// by the server. It is what ties the handshake to the packets that
	// carried it, so an attacker cannot splice one connection's handshake
	// onto another's packets.
	originalDCID []byte

	// initialSourceCID is the identifier this endpoint used on its own first
	// packet, for the same reason.
	initialSourceCID []byte
	// hasInitialSourceCID says the parameter was present, which a
	// zero-length identifier cannot say for itself (§7.3 makes its absence
	// an error).
	hasInitialSourceCID bool

	// retrySourceCID is the identifier a server put on the Retry packet it
	// sent, echoed so the client can bind the connection it ends up with to
	// the Retry that redirected it — present only when a Retry happened.
	// hasRetrySourceCID says it was present: a Retry may carry a
	// zero-length identifier, whose echo is as empty as its absence.
	retrySourceCID    []byte
	hasRetrySourceCID bool

	// ActiveConnIDLimit is how many of the peer's connection identifiers
	// this endpoint will keep active at once (§18.2; the protocol minimum
	// and default is 2). Zero or 1 is replaced with this package's working
	// default of 4 when the connection is built, so there is always a spare
	// for the peer to rotate into. It also caps how many identifiers this
	// endpoint issues for itself, whatever the peer's own limit invites:
	// each is a routing entry a [Listener] holds, so a figure raised for
	// the peer is one this end pays for too — which is why
	// [Config.Validate] refuses more than 1024.
	ActiveConnIDLimit uint64

	// DisableActiveMigration announces that this endpoint cannot follow a
	// peer that changes address (RFC 9000 §18.2, a zero-length value; §5.2.3
	// says a server whose deployment cannot keep a connection across a change
	// of client address SHOULD announce it).
	// A client that reads it from its server refuses [Conn.Rebind] with
	// [ErrMigrationDisabled] until it has moved to a preferred_address the
	// same server offered — §18.2 forbids a new local address only towards
	// the address the handshake used. A server that announces it changes
	// nothing in how this package behaves: §9 lets such a server either
	// drop a client's packets from a new address or validate the path and
	// follow, and it follows; the announcement is for
	// deployments whose load balancer, not this server, would lose the
	// client.
	DisableActiveMigration bool

	// sawStatelessResetToken and sawPreferredAddress record that the peer
	// announced these server-only parameters (§18.2). A *client* announcing
	// either is a protocol violation a server must refuse with
	// TRANSPORT_PARAMETER_ERROR, so their presence is remembered for
	// handlePeerParameters to judge with the direction known.
	sawStatelessResetToken bool
	sawPreferredAddress    bool

	// statelessResetToken is the server's reset token for the connection
	// identifier the handshake runs on (§10.3): a later datagram ending in
	// these 16 bytes is the server saying, without any connection state
	// left, that this connection is dead. A client stores it against the
	// peer's sequence-0 identifier; a server sends one only when its
	// listener can honour it statelessly.
	statelessResetToken []byte

	// preferredAddress is the server's invitation to move the connection to
	// another address once the handshake confirms (§9.6). A [Listener] fills
	// it in from [AdvancedListenerConfig.PreferredSocket]; a client reads it
	// and migrates on its own, once the handshake confirms. Server-only: a
	// client announcing one is refused.
	preferredAddress *preferredAddress
}

// CongestionConfig is the congestion-control choice a connection is built
// with ([Config.Congestion]): the algorithm, and the two
// choices its RFCs leave to the sender. Every zero value is the
// algorithm's default; the other parameters are the RFC's. Experimental.
type CongestionConfig struct {
	// Algorithm names the controller. Unknown values run the default.
	Algorithm CongestionAlgorithm

	// SlowStart chooses how a loss-based controller (NewReno, CUBIC) ends
	// its initial slow start. The zero value is the algorithm's default:
	// HyStart++ for CUBIC, the standard slow start for NewReno. BBR's
	// Startup has its own exit and ignores it.
	// Unknown values run the default.
	SlowStart SlowStart

	// DisableFastConvergence turns off CUBIC's fast convergence (RFC 9438
	// §4.7): after a loss below the previous one, the flow remembers the
	// window it lost at instead of less, and climbs back to it sooner. The
	// RFC wants it on where flows share the path, the zero value, and off
	// for a flow alone on it. Other algorithms ignore it.
	DisableFastConvergence bool
}

// SlowStart names how the initial slow start ends ([CongestionConfig]).
// Slow start doubles the window each round trip until something says the
// path is full; the choice is what that something is.
type SlowStart uint8

const (
	// SlowStartDefault is the algorithm's own choice.
	SlowStartDefault SlowStart = iota

	// SlowStartStandard ends the slow start on the first loss or
	// congestion mark (RFC 9002 §7.3.1): the window overshoots the path by
	// up to the bottleneck's buffer before it learns.
	SlowStartStandard

	// SlowStartHyStart is RFC 9406's HyStart++: the slow start ends when
	// the round trip rises by a few milliseconds over the previous round's
	// — the bottleneck's buffer starting to fill — after a few rounds of
	// growth at a quarter of the rate to confirm the rise. A loss that
	// comes first still ends it.
	SlowStartHyStart
)

// CongestionAlgorithm names a congestion controller this package
// implements. Each one answers the same questions from the sender (when a
// packet may leave, how fast) and differs in how it reads loss.
type CongestionAlgorithm uint8

const (
	// CongestionNewReno is RFC 9002 §7's controller: the window grows by
	// one datagram per round trip and halves on each loss epoch. The
	// default, and the one every benchmark figure of this package was
	// measured with.
	CongestionNewReno CongestionAlgorithm = iota

	// CongestionCubic is RFC 9438's controller: after a loss the window
	// shrinks to seven tenths and grows back along a cubic curve, flat
	// around the size the loss happened at and steep away from it, so a
	// long round trip does not cost a window a datagram at a time.
	// Experimental: measured on this package's emulated paths only.
	CongestionCubic

	// CongestionBBR is BBR as the IETF drafts it (draft-ietf-ccwg-bbr-07, the
	// version Linux ships as BBRv3): a model of the path — the highest
	// delivery rate and the lowest round trip seen recently — with loss read
	// as evidence about how much the path holds. A round that loses more than 2% while probing bounds the
	// volume in flight, 15% of which is then left free for other flows;
	// a loss between probes cuts the rate and the volume to 0.7 of what
	// they were, until the next probe, two to three seconds later or as
	// soon as a Reno flow would have grown back. Startup also ends on
	// loss, so a shallow buffer is not overrun for three round trips.
	// Experimental: measured on this package's emulated paths only.
	CongestionBBR
)

// String is the name the dashboard prints: "newreno", "cubic", "bbr".
func (a CongestionAlgorithm) String() string {
	switch a {
	case CongestionNewReno:
		return "newreno"
	case CongestionCubic:
		return "cubic"
	case CongestionBBR:
		return "bbr"
	}
	return "CongestionAlgorithm(" + strconv.Itoa(int(a)) + ")"
}

// preferredAddress is RFC 9000 §18.2's preferred_address: up to one
// address per family a server would rather be reached at, the connection
// identifier (sequence 1) it takes into its pool, any path may use it
// (§9.6.3), and that identifier's stateless reset token. A family not offered is nil here and all-zero on
// the wire.
type preferredAddress struct {
	ipv4 *net.UDPAddr
	ipv6 *net.UDPAddr
	// CID is 1 to 20 bytes: §18.2 forbids a zero-length one, since a
	// client cannot route a path change under the identifier it is
	// leaving.
	cid                 []byte
	statelessResetToken [16]byte
}

// addrFor picks the offered address of the same family as cur, nil when
// cur is not a UDP address or no address of its family was offered.
func (p *preferredAddress) addrFor(cur net.Addr) net.Addr {
	ua, ok := cur.(*net.UDPAddr)
	if !ok || p == nil {
		return nil
	}
	if ua.IP.To4() != nil {
		if p.ipv4 == nil {
			return nil
		}
		return p.ipv4
	}
	if p.ipv6 == nil {
		return nil
	}
	return p.ipv6
}

// preferredAddressLen is the fixed part of the parameter: 4+2 for IPv4,
// 16+2 for IPv6, the identifier's length byte, and the 16-byte token.
const preferredAddressLen = 4 + 2 + 16 + 2 + 1 + 16

func appendPreferredAddress(dst []byte, p *preferredAddress) []byte {
	var v4 [4]byte
	var v4port uint16
	if p.ipv4 != nil {
		copy(v4[:], p.ipv4.IP.To4())
		v4port = uint16(p.ipv4.Port) //nolint:gosec // G115: a UDPAddr port is already 0..65535
	}
	var v6 [16]byte
	var v6port uint16
	if p.ipv6 != nil {
		copy(v6[:], p.ipv6.IP.To16())
		v6port = uint16(p.ipv6.Port) //nolint:gosec // G115: as above
	}
	dst = append(dst, v4[:]...)
	dst = append(dst, byte(v4port>>8), byte(v4port))
	dst = append(dst, v6[:]...)
	dst = append(dst, byte(v6port>>8), byte(v6port), byte(len(p.cid))) //nolint:gosec // G115: a port keeps its low octets; a connection ID is at most 20 bytes
	dst = append(dst, p.cid...)
	return append(dst, p.statelessResetToken[:]...)
}

func parsePreferredAddress(val []byte) (*preferredAddress, error) {
	// Every refusal here is TRANSPORT_PARAMETER_ERROR: §18.2 names it for
	// the identifier's length, §20.1 for a parameter "badly formatted".
	if len(val) < preferredAddressLen {
		return nil, parameterError(fmt.Errorf("%w: a preferred_address of %d bytes; at least %d are needed", ErrQUIC, len(val), preferredAddressLen))
	}
	cidLen := int(val[24])
	if cidLen == 0 || cidLen > 20 {
		// A zero-length identifier is what §18.2 names; over 20 bytes is
		// not an identifier version 1 can carry (§17.2).
		return nil, parameterError(fmt.Errorf("%w: a preferred_address with a %d-byte connection identifier", ErrQUIC, cidLen))
	}
	if len(val) != preferredAddressLen+cidLen {
		return nil, parameterError(fmt.Errorf("%w: a preferred_address of %d bytes carrying a %d-byte identifier", ErrQUIC, len(val), cidLen))
	}
	p := &preferredAddress{cid: append([]byte(nil), val[25:25+cidLen]...)}
	copy(p.statelessResetToken[:], val[25+cidLen:])
	// An all-zero address and port means the family is not offered.
	if !allZero(val[0:6]) {
		p.ipv4 = &net.UDPAddr{IP: net.IP(append([]byte(nil), val[0:4]...)), Port: int(val[4])<<8 | int(val[5])}
	}
	if !allZero(val[6:24]) {
		p.ipv6 = &net.UDPAddr{IP: net.IP(append([]byte(nil), val[6:22]...)), Port: int(val[22])<<8 | int(val[23])}
	}
	return p, nil
}

// maxStreamsAnnounced is the most streams of one type this end announces
// (InitialMaxStreamsBidi, InitialMaxStreamsUni). RFC 9000 §4.6 allows 2^60,
// and §3.2 has a STREAM frame on identifier n open every stream of its type
// below n: a frame of a few bytes makes this end build them all, a Stream,
// a channel and two table entries each. 65,536 is 650 times the default
// and a few tens of megabytes at most — the budget an operator raising the
// figure can still read — where 2^60 is no budget at all.
const maxStreamsAnnounced = 1 << 16

// maxActiveConnIDLimit is the most connection identifiers
// [TransportParameters.ActiveConnIDLimit] may ask this end to keep.
const maxActiveConnIDLimit = 1 << 10

// ErrZeroParameters reports a zero [TransportParameters]: no limit of any
// kind announced, which no caller can mean literally.
var ErrZeroParameters = errors.New("quic: zero TransportParameters announce no credit at all — start from DefaultConfig()")

// earlyCredit refuses, for a listener with EarlyData, parameters under
// which a client can send no stream byte in 0-RTT: the connection's credit
// at zero, or no stream the client may open — bidirectional or
// unidirectional — with a window of its own (RFC 9000 §7.4.1: 0-RTT is
// sent under the remembered values, and these are what the client
// remembers). The error names the field.
func (p TransportParameters) earlyCredit() error {
	if p.InitialMaxData == 0 {
		return fmt.Errorf("%w: ListenerConfig.EarlyData with TransportParameters.InitialMaxData at zero — a client could send no byte in 0-RTT", ErrQUIC)
	}
	bidi := p.InitialMaxStreamsBidi > 0 && p.InitialMaxStreamDataBidiRemote > 0
	uni := p.InitialMaxStreamsUni > 0 && p.InitialMaxStreamDataUni > 0
	if !bidi && !uni {
		return fmt.Errorf("%w: ListenerConfig.EarlyData with no stream a client may open and send on — "+
			"TransportParameters.InitialMaxStreamsBidi and InitialMaxStreamDataBidiRemote, or InitialMaxStreamsUni and InitialMaxStreamDataUni, at zero", ErrQUIC)
	}
	return nil
}

// check refuses the zero value, which would announce a connection that
// cannot move, and counts no wire form can carry.
func (p TransportParameters) check() error {
	if p.MaxIdleTimeout == 0 && p.MaxUDPPayloadSize == 0 && p.InitialMaxData == 0 &&
		p.InitialMaxStreamDataUni == 0 && p.InitialMaxStreamDataBidiLocal == 0 && p.InitialMaxStreamDataBidiRemote == 0 &&
		p.InitialMaxStreamsBidi == 0 && p.InitialMaxStreamsUni == 0 && p.ActiveConnIDLimit == 0 {
		return ErrZeroParameters
	}
	// Every count here travels as a variable-length integer (§18.2), which
	// carries up to varint.Max; the stream counts stop lower, at
	// maxStreamsAnnounced, below §4.6's 2^60. Past those, appendParameters would panic on
	// the first handshake — on a Listener, on the socket's read goroutine,
	// at the first valid Initial of any client — so the refusal is here,
	// where the caller is.
	for _, f := range [...]struct {
		name string
		v    uint64
	}{
		{"InitialMaxData", p.InitialMaxData},
		{"InitialMaxStreamDataUni", p.InitialMaxStreamDataUni},
		{"InitialMaxStreamDataBidiLocal", p.InitialMaxStreamDataBidiLocal},
		{"InitialMaxStreamDataBidiRemote", p.InitialMaxStreamDataBidiRemote},
		{"ActiveConnIDLimit", p.ActiveConnIDLimit},
	} {
		if f.v > varint.Max {
			return fmt.Errorf("quic: %s %d is past 2^62-1, the most a transport parameter can carry", f.name, f.v)
		}
	}
	if n := p.InitialMaxStreamsBidi; n > maxStreamsAnnounced {
		return fmt.Errorf("quic: InitialMaxStreamsBidi %d is past %d, the most this package announces", n, maxStreamsAnnounced)
	}
	if n := p.InitialMaxStreamsUni; n > maxStreamsAnnounced {
		return fmt.Errorf("quic: InitialMaxStreamsUni %d is past %d, the most this package announces", n, maxStreamsAnnounced)
	}
	// A negative idle timeout has no wire form: appendParameters would
	// announce zero — no timeout — while this end would keep the negative
	// value and end the connection at the floor its idle deadline is raised
	// to, three PTOs of silence.
	if p.MaxIdleTimeout <= 0 {
		return fmt.Errorf("quic: MaxIdleTimeout %v is not positive: zero would announce no idle timeout, and a connection whose peer vanished would be held until the application closes it — set a long duration instead", p.MaxIdleTimeout)
	}
	if p.MaxIdleTimeout < time.Millisecond {
		// The parameter travels in milliseconds: anything under one is
		// announced as zero, which says no idle timeout, as above.
		return fmt.Errorf("quic: MaxIdleTimeout %v is under a millisecond, the parameter's unit: it would be announced as zero, no idle timeout", p.MaxIdleTimeout)
	}
	// Every identifier this end keeps or issues is a routing entry its
	// Listener holds for the connection, so the figure is bounded here.
	if p.ActiveConnIDLimit > maxActiveConnIDLimit {
		return fmt.Errorf("quic: ActiveConnIDLimit %d is past %d, the most this package keeps", p.ActiveConnIDLimit, maxActiveConnIDLimit)
	}
	// RFC 9000 §18.2: below 1200 the announcement is invalid, and a
	// conforming peer closes the handshake with TRANSPORT_PARAMETER_ERROR;
	// above 65527 it names more than a UDP payload can hold.
	if n := p.MaxUDPPayloadSize; n != 0 && (n < pmtuBaseSize || n > pmtuMaxSize) {
		return fmt.Errorf("quic: MaxUDPPayloadSize %d is outside %d..%d", n, pmtuBaseSize, pmtuMaxSize)
	}
	return nil
}

// udpPayloadSize is the max_udp_payload_size this endpoint announces: the
// field, or 1452 when it is left at zero — never 0, which §18.2 makes
// invalid, and never less than the read buffer (recvBufSize) can hold.
func (p TransportParameters) udpPayloadSize() uint64 {
	if p.MaxUDPPayloadSize == 0 {
		return pmtuCommonSize
	}
	return p.MaxUDPPayloadSize
}

// Config is what [Dial], [DialEarly] and [NewListener] take: the transport
// parameters this endpoint announces to its peer, and the settings that stay
// on this side — how it sends, how large, and how it closes — which are
// never encoded on the wire and which the peer never sees. Start from
// [DefaultConfig] and change what you need; the embedded parameters' fields
// read and write as the Config's own (cfg.MaxIdleTimeout).
type Config struct {
	// TransportParameters are announced to the peer in the handshake
	// (RFC 9000 §18.2).
	TransportParameters

	// Congestion chooses the congestion controller this endpoint sends
	// with. The peer runs whatever it likes (RFC 9002 §7 leaves the choice
	// to each sender). Experimental: the default is NewReno until another
	// algorithm has been measured against a real client, and the zero
	// value is that default.
	Congestion CongestionConfig

	// HoldClosing makes a connection that owns its socket — one from
	// [Dial] — hold the closing and draining states of RFC 9000 §10.2
	// after a close sent or received, as a [Listener]'s connections do:
	// for three probe timeouts, ten seconds at most, its read loop keeps
	// reading the socket, answers a peer that missed this end's
	// CONNECTION_CLOSE with the close again, and absorbs what arrives
	// after the peer's own close. Without it — the zero value — the socket
	// is the caller's again when [Conn.Wait] returns, as soon as the read
	// loop that Close wakes has stopped reading it, and a late packet
	// meets whatever the caller does with it next, which §10.2 allows an
	// endpoint able to close its socket.
	//
	// A caller that keeps the socket open to dial again on it should turn
	// it on. While the state lasts the socket is not the caller's;
	// [Conn.Wait] reports when it is, and closing the socket ends the state
	// early, which §10.2 allows. A [Listener]'s connections hold the states
	// whatever it says.
	HoldClosing bool

	// MaxDatagramSize is the largest datagram this endpoint sends, once
	// its probe of the path (DPLPMTUD, RFC 9000 §14.3) proves the path
	// carries it — where MaxUDPPayloadSize, announced, is the largest it
	// reads. In bytes; zero means 1452, an Ethernet MTU less the IPv6 and UDP headers; above
	// that, the search climbs towards it — 8952 for a 9000-byte jumbo
	// path. What is probed is also bounded by the peer's announced
	// MaxUDPPayloadSize, so a jumbo path needs both ends to announce one.
	// Below 1200 (what every path must carry, §14.1) or above 65527 (the
	// largest UDP payload), [Dial], accept and [NewListener] refuse it.
	// The size reached is [Stats.DatagramSize].
	//
	// It is an int, as every local setting's size is, where
	// MaxUDPPayloadSize is a uint64 like every transport parameter: those
	// mirror the variable-length integers the wire carries, up to 2^62-1.
	MaxDatagramSize int
}

// DefaultConfig is [Config] with modest transport parameters for a
// connection that serves requests — enough for a batch of them, not enough
// to be worth attacking — and every local setting at its zero value: NewReno,
// datagrams up to 1452 bytes, the socket given back at Close.
//
// The transport parameters are a 30 s MaxIdleTimeout, a MaxUDPPayloadSize of
// 1452 bytes, 1 MiB of InitialMaxData, 256 KiB per bidirectional stream
// (InitialMaxStreamDataBidiLocal and InitialMaxStreamDataBidiRemote), 64 KiB
// per unidirectional one (InitialMaxStreamDataUni), 100 bidirectional
// streams (InitialMaxStreamsBidi, what RFC 9114 §6.1 asks an HTTP/3 server
// to permit) and 8 unidirectional ones (InitialMaxStreamsUni), and an
// ActiveConnIDLimit of 4.
func DefaultConfig() Config {
	return Config{TransportParameters: defaultParameters()}
}

// Validate reports what [Dial], [DialEarly] and [NewListener] would refuse
// in c — zero transport parameters, a count past what the wire can carry, a
// MaxDatagramSize no path can carry — and nil when they would accept it. A
// configuration read at deployment is checked with it before any socket is
// opened; the three run the same check.
func (c Config) Validate() error { return c.check() }

// check is the transport parameters' check and the local settings' bounds:
// a MaxDatagramSize no path can carry.
func (c Config) check() error {
	if err := c.TransportParameters.check(); err != nil {
		return err
	}
	if n := c.MaxDatagramSize; n != 0 && (n < pmtuBaseSize || n > pmtuMaxSize) {
		return fmt.Errorf("quic: MaxDatagramSize %d is outside %d..%d", n, pmtuBaseSize, pmtuMaxSize)
	}
	return nil
}

// defaultParameters are DefaultConfig's transport parameters.
func defaultParameters() TransportParameters {
	return TransportParameters{
		MaxIdleTimeout:                 30 * time.Second,
		MaxUDPPayloadSize:              1452, // an Ethernet MTU less IPv6 and UDP headers
		InitialMaxData:                 1 << 20,
		InitialMaxStreamDataUni:        1 << 16,
		InitialMaxStreamDataBidiLocal:  1 << 18,
		InitialMaxStreamDataBidiRemote: 1 << 18,
		// RFC 9114 §6.1: an HTTP/3 server SHOULD grant at least 100 request
		// streams, and this transport default is what ServeH3Conn inherits.
		InitialMaxStreamsBidi: 100,
		InitialMaxStreamsUni:  8,
		// Enough identifiers for a NAT rebind and a deliberate rotation to
		// overlap, few enough that the pool is not worth attacking.
		ActiveConnIDLimit: 4,
	}
}

// appendParameters encodes the parameters as the TLS extension carries them:
// a sequence of identifier, length and value, all variable-length integers
// except the value.
func appendParameters(dst []byte, p TransportParameters) []byte {
	num := func(id, v uint64) {
		dst = varint.Append(dst, id)
		dst = varint.Append(dst, uint64(varintBytes(v))) //nolint:gosec // G115: varintBytes returns 1 to 8
		dst = varint.Append(dst, v)
	}
	raw := func(id uint64, v []byte) {
		if len(v) == 0 {
			return
		}
		dst = varint.Append(dst, id)
		dst = varint.Append(dst, uint64(len(v)))
		dst = append(dst, v...)
	}
	num(paramMaxIdleTimeout, uint64(max(p.MaxIdleTimeout, 0)/time.Millisecond))
	num(paramMaxUDPPayloadSize, p.udpPayloadSize())
	num(paramInitialMaxData, p.InitialMaxData)
	num(paramInitialMaxStreamBidiL, p.InitialMaxStreamDataBidiLocal)
	num(paramInitialMaxStreamBidiR, p.InitialMaxStreamDataBidiRemote)
	num(paramInitialMaxStreamUni, p.InitialMaxStreamDataUni)
	num(paramInitialMaxStreamsBidi, p.InitialMaxStreamsBidi)
	num(paramInitialMaxStreamsUni, p.InitialMaxStreamsUni)
	if p.ActiveConnIDLimit != 0 {
		// Written only when set: zero is not an encodable announcement here
		// — the protocol floor is 2, and omission means the default.
		num(paramActiveConnIDLimit, p.ActiveConnIDLimit)
	}
	if p.DisableActiveMigration {
		dst = varint.Append(dst, paramDisableActiveMigration)
		dst = varint.Append(dst, 0) // §18.2: a zero-length value
	}
	raw(paramOriginalDCID, p.originalDCID)
	// Always, even zero-length: §7.3 makes initial_source_connection_id
	// mandatory for both endpoints, and raw's "nothing to say" shortcut
	// would turn an endpoint's empty identifier into the omission the peer
	// has to refuse.
	dst = varint.Append(dst, paramInitialSourceCID)
	dst = varint.Append(dst, uint64(len(p.initialSourceCID)))
	dst = append(dst, p.initialSourceCID...)
	raw(paramRetrySourceCID, p.retrySourceCID)
	raw(paramStatelessResetToken, p.statelessResetToken)
	if p.preferredAddress != nil {
		raw(paramPreferredAddress, appendPreferredAddress(nil, p.preferredAddress))
	}
	return dst
}

// parameterError is how every refusal of what the peer announced leaves
// the parser and handlePeerParameters: RFC 9000 §20.1 defines
// TRANSPORT_PARAMETER_ERROR for parameters "badly formatted, included an
// invalid value, omitted a mandatory transport parameter, included a
// forbidden transport parameter" — a block cut mid-varint or mid-value is
// the first case, §7.4 adds the duplicate, §18.2 each parameter's own
// bounds and the server-only ones a client sends, and §7.3 offers it (or
// PROTOCOL_VIOLATION) for identifiers that do not match the handshake's
// packets. One code for the whole family, so a peer reads "your
// parameters" rather than "my internals".
func parameterError(err error) error {
	return &transportError{code: transportParameterError, err: err}
}

// parseParameters decodes what a peer announced.
//
// An identifier this package does not know is skipped rather than refused:
// the space is extensible on purpose, and a peer that refuses the unknown is
// how a protocol stops being able to change. An identifier repeated is
// refused, though, known or not — RFC 9000 §7.4 makes it
// TRANSPORT_PARAMETER_ERROR, because two values for one limit is a peer
// this end cannot reason about.
//
// The values kept as bytes are copied out of b: the parameters live as long
// as the connection, and b is a handshake message the peer sized. bytes.Clone
// keeps a value present and empty apart from an absent one, nil.
func parseParameters(b []byte) (TransportParameters, error) {
	var p TransportParameters
	// §7.4: no identifier twice, known or not — two values for one limit
	// is a peer this end cannot reason about, and an unknown one that the
	// peer itself repeats is the same malformed block. The defined
	// identifiers all sit below 64 and take a bit each; anything above
	// (extensions, §18.1's reserved values) goes in a slice no longer than
	// the block has parameters, sorted and checked for a repeat once the
	// block is read. A scan of every earlier identifier at each one would
	// cost the square of their count, which the peer chooses at three bytes
	// an identifier: 19,000 of them fit a 64 KiB ClientHello (§7.4.2 has
	// them ignored, not refused). Refusing at the end rather than at the repeat
	// changes nothing: the block is refused whole either way.
	var seen uint64
	var seenHigh []uint64
	for len(b) > 0 {
		// A block that stops mid-varint or mid-value is a parameter
		// "badly formatted" (§20.1), and TRANSPORT_PARAMETER_ERROR names it
		// better than the INTERNAL_ERROR an unwrapped parse error would close
		// with.
		id, rest, err := readVarint(b)
		if err != nil {
			return p, parameterError(fmt.Errorf("%w: a transport parameter identifier cut short", ErrQUIC))
		}
		length, rest, err := readVarint(rest)
		if err != nil {
			return p, parameterError(fmt.Errorf("%w: transport parameter %#x has its length cut short", ErrQUIC, id))
		}
		if length > uint64(len(rest)) {
			return p, parameterError(fmt.Errorf("%w: a transport parameter of %d bytes, %d remain", ErrQUIC, length, len(rest)))
		}
		val := rest[:length]
		b = rest[length:]

		if id < 64 {
			bit := uint64(1) << id
			if seen&bit != 0 {
				return p, parameterError(fmt.Errorf("%w: transport parameter %#x appears twice", ErrQUIC, id))
			}
			seen |= bit
		} else {
			seenHigh = append(seenHigh, id)
		}

		switch id {
		case paramOriginalDCID:
			p.originalDCID = bytes.Clone(val)
		case paramInitialSourceCID:
			// Present and empty is a legal value for a peer whose own
			// identifier is zero-length; absent is a §7.3 refusal. The
			// slice alone cannot tell the two apart.
			p.initialSourceCID, p.hasInitialSourceCID = bytes.Clone(val), true
		case paramRetrySourceCID:
			p.retrySourceCID, p.hasRetrySourceCID = bytes.Clone(val), true
		case paramStatelessResetToken:
			p.sawStatelessResetToken = true
			if len(val) != 16 {
				return p, parameterError(fmt.Errorf("%w: a stateless_reset_token of %d bytes", ErrQUIC, len(val)))
			}
			p.statelessResetToken = bytes.Clone(val)
		case paramPreferredAddress:
			p.sawPreferredAddress = true
			pa, err := parsePreferredAddress(val)
			if err != nil {
				return p, err
			}
			p.preferredAddress = pa
		case paramDisableActiveMigration:
			// §18.2: "a zero-length value" — a peer that puts bytes in it
			// announced something this package cannot read, which §7.4
			// makes an invalid value.
			if len(val) != 0 {
				return p, parameterError(fmt.Errorf("%w: a disable_active_migration of %d bytes", ErrQUIC, len(val)))
			}
			p.DisableActiveMigration = true
		case paramActiveConnIDLimit:
			// §18.2: active_connection_id_limit below 2 is
			// TRANSPORT_PARAMETER_ERROR. The value caps how many identifiers
			// this end issues for itself (quic/migration.go).
			v, err := integerParameter(id, val)
			if err != nil {
				return p, err
			}
			if v < 2 {
				return p, parameterError(fmt.Errorf("%w: active_connection_id_limit %d is below the minimum of 2", ErrQUIC, v))
			}
			p.ActiveConnIDLimit = v
		case paramMaxIdleTimeout, paramMaxUDPPayloadSize, paramInitialMaxData,
			paramInitialMaxStreamBidiL, paramInitialMaxStreamBidiR, paramInitialMaxStreamUni,
			paramInitialMaxStreamsBidi, paramInitialMaxStreamsUni,
			paramAckDelayExponent, paramMaxAckDelay:
			v, err := integerParameter(id, val)
			if err != nil {
				return p, err
			}
			switch id {
			case paramMaxIdleTimeout:
				p.MaxIdleTimeout = idleDuration(v)
			case paramMaxUDPPayloadSize:
				// §18.2: "Values below 1200 are invalid" — 0 included,
				// which is not the absence the default stands in for.
				if v < pmtuBaseSize {
					return p, parameterError(fmt.Errorf("%w: max_udp_payload_size %d is below the protocol minimum", ErrQUIC, v))
				}
				p.MaxUDPPayloadSize = v
			case paramInitialMaxData:
				p.InitialMaxData = v
			case paramInitialMaxStreamBidiL:
				p.InitialMaxStreamDataBidiLocal = v
			case paramInitialMaxStreamBidiR:
				p.InitialMaxStreamDataBidiRemote = v
			case paramInitialMaxStreamUni:
				p.InitialMaxStreamDataUni = v
			case paramInitialMaxStreamsBidi, paramInitialMaxStreamsUni:
				// §4.6: over 2^60 the limit names stream identifiers no
				// varint can carry; in a parameter that is
				// TRANSPORT_PARAMETER_ERROR (the frame's twin is
				// FRAME_ENCODING_ERROR, parseFrame).
				if v > maxStreamsLimit {
					return p, parameterError(fmt.Errorf("%w: initial_max_streams %d is over 2^60", ErrQUIC, v))
				}
				if id == paramInitialMaxStreamsBidi {
					p.InitialMaxStreamsBidi = v
				} else {
					p.InitialMaxStreamsUni = v
				}
			case paramAckDelayExponent:
				p.ackDelayExponent = v
				p.sawAckDelayExponent = true
			case paramMaxAckDelay:
				p.maxAckDelay = idleDuration(v)
				p.sawMaxAckDelay = true
			}
		}
	}
	slices.Sort(seenHigh)
	for i := 1; i < len(seenHigh); i++ {
		if seenHigh[i] == seenHigh[i-1] {
			return p, parameterError(fmt.Errorf("%w: transport parameter %#x appears twice", ErrQUIC, seenHigh[i]))
		}
	}
	if seen&(1<<paramMaxUDPPayloadSize) == 0 {
		// §18.2: "The default for this parameter is the maximum permitted
		// UDP payload of 65527." Left at zero, the peer would be read as
		// accepting nothing, and the path search (pmtuCeilingLocked) would
		// never leave 1200.
		p.MaxUDPPayloadSize = pmtuMaxSize
	}
	return p, nil
}

// maxStreamsLimit is the largest stream count a MAX_STREAMS frame or an
// initial_max_streams_* parameter may carry (RFC 9000 §4.6): 2^60 streams of
// one type and direction reach stream identifier 2^62-1, the varint ceiling.
const maxStreamsLimit = 1 << 60

// integerParameter decodes a parameter whose whole value is one varint. The
// value's announced length must match the integer's own, both ways: bytes
// left after it, or a varint cut short by it, are a value this end cannot
// read, which §7.4 makes TRANSPORT_PARAMETER_ERROR.
func integerParameter(id uint64, val []byte) (uint64, error) {
	v, rest, err := readVarint(val)
	if err != nil || len(rest) != 0 {
		return 0, parameterError(fmt.Errorf("%w: transport parameter %#x is %d bytes, not one integer", ErrQUIC, id, len(val)))
	}
	return v, nil
}
