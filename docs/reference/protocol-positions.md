# Protocol positions

How the longest limits were measured or argued, and where the library
departs from a specification: the platforms, authentication, the
PostgreSQL protocol, the interop runner, the datagram size, the QUIC
transport and TLS. [Limits](../guide/limits.md) says each
limit in a line and links here.

## Platforms, in detail

What CI runs on every push, for Go 1.26 (the floor `go.mod` names) and the
latest stable release:

| System | Architecture | What runs | Supported |
|---|---|---|---|
| Linux | amd64 | the whole suite under `-race`, PostgreSQL 15 to 19, QUIC and HTTP interop | yes |
| Linux | arm64 | `net/quic/udp`, `net/quic`, `net/httpstream` under `-race` | yes for these packages; the rest is pure Go, not run |
| Windows | amd64 | the same packages; all the code is vetted for Windows from the Linux runner (`GOOS=windows go vet`) | likewise |
| macOS | arm64 | the same packages; all the code is vetted for macOS from the Linux runner (`GOOS=darwin go vet`) | likewise |
| BSD, others | — | nothing | no: builds, without "Don't Fragment" (QUIC stays at 1200 bytes) |

To contribute on Windows, use WSL: the scripts are `sh`
([CONTRIBUTING](../../CONTRIBUTING.md)). In plain words: in production,
Linux is the safe platform; Windows and macOS run the tested network code,
and the rest of the code is Go that compiles there.

## Authentication, in detail

SCRAM-SHA-256 (with channel binding over TLS, required
or disabled by `Config.ChannelBinding`),
cleartext password on explicit request, and `trust`. SCRAM-SHA-1, which
RFC 5802 §4 requires of every SCRAM client, is not implemented: no
PostgreSQL server offers it. The SCRAM username field is sent empty, as
libpq sends it: PostgreSQL takes the role from the startup packet and
ignores it, where RFC 5802 §5.1 wants a name. A password that SASLprep
(RFC 4013) would refuse — not UTF-8, a prohibited character, mixed
bidirectional text — is sent as its raw bytes, the way `pg_saslprep`
derived the role's key on the server: refusing it here would lock out a
password the server accepts.

**SASLprep's checks run before its normalisation**, as `pg_saslprep` runs
them. RFC 3454 §2 puts them the other way round: normalise the string to
Unicode's NFKC form first, then look for prohibited characters and mixed
text directions. The two orders give a different result for a few
passwords only, such as one that holds U+0341, a prohibited accent that
NFKC turns into an allowed one. The server computed the role's key in its
own order, so a client in the RFC's order would fail to log in with the
right password. This changes if PostgreSQL changes its order.

**`md5` is refused**
— on purpose: the hash stored server-side is as good as the password, and
PostgreSQL has deprecated it. The error message says what to change on
the server.

The PBKDF2 iteration count the server asks for is accepted
between 4096 (RFC 7677's floor, PostgreSQL's default) and 1,048,576, and
the salt at 16 bytes or more; a server outside that range is refused with
the field to set in the message — `Config.MinSCRAMIterations`,
`MaxSCRAMIterations`, `MinSCRAMSaltLen` — for a role stored at
`scram_iterations = 1000` (a fast test fixture) or at two million (a
hardened server). Zero means the default; a negative value is refused
before anything is sent.

## The PostgreSQL protocol, in detail

**NegotiateProtocolVersion is read as a whole version word.** A server
sends this message at startup when it speaks an older protocol than the
one asked for. The PostgreSQL documentation (§54.7) calls its first field
the newest minor version the server supports; the server writes the whole
word, major in the high half, and this connector reads it that way. A
server that sent a bare minor would be refused as a malformed message, and
none exists; `TestStartupFollowsANegotiatedDowngrade` pins the reading.

## The interop runner, in detail

The `Interop runner` workflow (the runner at revision `ab039a4`, the one
`scripts/interop-runner.sh` pins) crosses
every implementation in its list every Sunday, on each side its role
allows — 29 peer-directions — except those whose image the registry no
longer serves: mvfst (the registry answers 403). Every
case against such a peer would fail before reaching sluice;
`scripts/interop-runner.sh` keeps them in `UNPULLABLE`, leaves them out of
the matrix, and a run started against one says so. The Sunday pass
builds the endpoint from `main`, so a regression shows up before a
release carries it; the table names the commit it crossed. A release is
crossed on request: the workflow's `image` input pulls the image the
`Interop image` workflow builds from each release tag
(`ghcr.io/mlagarrigue/sluice-interop`, `latest` for the newest). The
table of its latest complete pass is on the
[`interop-results` branch](https://github.com/mlagarrigue/sluice/tree/interop-results);
a failed case, or a direction that wrote no results, is run once more.

A Sunday pass is what the [exit condition](exit-conditions.md) counts, and
none has finished green yet, while passes started by hand have; every pass,
scheduled or by hand, is listed on [the workflow's
page](https://github.com/mlagarrigue/sluice/actions/workflows/interop-runner.yml).

`interop/expected-results.json` records
every case of every implementation the workflow crosses, with the cause
of every failure, and a pass that departs from it fails the job. Green
means every case of every peer went as the record says; a case the
record marks `random`, whose outcome follows the losses the simulator
draws or a capture the runner cuts short, is accepted succeeded or
failed, its cause written beside it.
One pass does not judge it; its history does: the branch keeps the last
eight passes, and a `random` case that succeeded in none of the last six
that ran it fails the weekly job — a client that has stopped succeeding,
where one pass cannot tell that from a bad draw.

What the record holds against quic-go and ngtcp2. As a server, sluice
passes handshake, transfer, longrtt, chacha20, multiplexing, retry,
resumption, zerortt, http3, blackhole, keyupdate, amplificationlimit,
transferloss, transfercorruption, ipv6, rebind-port and rebind-addr
against both, plus ecn and connectionmigration against ngtcp2;
handshakeloss and handshakecorruption pass against quic-go and, against
ngtcp2, in most passes: under 30 % loss a handshake sometimes outlives
`ListenerConfig.HandshakeTimeout` (10 s), and under corruption a file
sometimes never arrives; both are recorded as alternating, with their
cause.

As a client it passes handshake, transfer,
longrtt, multiplexing, retry, resumption, zerortt, blackhole,
amplificationlimit, handshakeloss, transferloss, handshakecorruption,
transfercorruption, ipv6, rebind-port and rebind-addr against both, plus
ecn against ngtcp2. It refuses, with the exit status 127 the runner asks
for, what is documented as not there: QUIC v2, and on the client side
chacha20 (Go's TLS 1.3 offers no way to restrict the cipher suites it
offers), a forced key update and HTTP/3.

Failures whose cause lies outside sluice: quic-go's image refuses ecn
itself. quic-go's client never moves to a server's preferred address (the
second address a server can announce for its clients to move to), so
connectionmigration sees one path. msquic's server sometimes answers
first under the client's own connection ID (the label a QUIC packet
carries to name its connection, called an identifier below; each end
hands the other several), then changes it, and RFC 9000 §7.2 has the client discard what follows (four
client-side cases). And against ngtcp2's server, connectionmigration
fails on the client side: the runner wants a PATH_CHALLENGE (the probe an
endpoint sends to prove a path, which the other end echoes in a
PATH_RESPONSE) in the server's first packet on the new path, and ngtcp2
probes only after a non-probing packet (one that carries a frame other
than PATH_CHALLENGE, PATH_RESPONSE, NEW_CONNECTION_ID and padding), which
a client that validates first, as §9.6.2 requires, never sends there.

## Datagram size, in detail

Datagrams start at 1200 bytes, the
smallest maximum RFC 9000 §14.1 guarantees on any path QUIC runs on, and
rise by a search (DPLPMTUD, §14.3, RFC 8899 — probing for the largest
datagram the path lets through): a probe — one PING+PADDING
datagram — of 1452 bytes first (an Ethernet MTU less the IPv6 and UDP
headers), then, while nothing is lost, the ceiling itself; after the
first size lost, each probe halves the range between the last size
confirmed and the smallest lost, down to 20 bytes. A size is lost after
three unanswered probes. A tunnel with an MTU of 1420 settles within
20 bytes of its 1372 bytes of payload, the IPv6 minimum of 1280 at 1212
or more.

The ceiling is `quic.Config.MaxDatagramSize` (zero:
1452; 8952 for a 9000-byte jumbo path), bounded by the
`MaxUDPPayloadSize` the peer announces; the size reached reads in
`Stats.DatagramSize`. The search starts over at 1200 after each
migration. It needs a socket that refuses to fragment (the "Don't
Fragment" option, which the package sets on a `*net.UDPConn` on Linux,
macOS and Windows): on a platform without the option, datagrams stay at
1200 bytes, since a probe the network may fragment proves nothing. One
exception: on macOS 12 to 14 a dual-stack socket accepts the option
without applying it towards an IPv4 peer, and the search runs all the same
([limits](../guide/limits.md#the-project-as-a-whole) gives the two ways
around it).

A path that shrinks under a connection (a "black hole",
RFC 8899 §4.3) shows as three probe timeouts in a row, or three
full-size packets lost while only smaller ones are acknowledged: the size
falls back to 1200, what was lost is resent cut to that size, the search
runs again, and `Stats.MTUBlackHoles` counts the fall back. A total
outage of three probe timeouts counts too, and costs one probe once the
path is back. A completed search is not run again on a path that might
have grown. ICMP "packet too big" messages are ignored (§14.2.1 does not
require them, and `net.PacketConn` does not deliver them). The kernel
still reads them: on Linux, `udp.Configure` keeps the path MTU it caches
from one from refusing the 1200-byte datagram (`IP_PMTUDISC_PROBE`,
tested); on macOS a cached path MTU below 1200 does not refuse it either,
which CI tests through a host route of MTU 600; on Windows the socket is
set to `IP_PMTUDISC_PROBE`, which Winsock documents as ignoring the cached
path MTU — the mode is read back, its effect not measured.

A path that cannot carry 1200 bytes is therefore never detected: sending on it goes
on at probe-timeout pace, doubling each time, until the idle timeout
ends the connection; §14.2's "cease sending" has no trigger here, and
the backoff is the bound. A lost probe is not a congestion event
(§14.4).

A Retry token (the token a server sends back for the client to prove its
address, RFC 9000 §8.1.2) is repeated in every Initial packet the client
sends afterwards, and those packets stay at 1200 bytes until the handshake
ends. The client takes any token that leaves, with its length field, 100
bytes of an Initial for handshake data: a token of at most 1034 bytes at a
1200-byte datagram. The ClientHello then goes again in as many Initial
packets as the room left asks — fifteen for a 1500-byte ClientHello beside
the longest token — as RFC 9000 §17.2.5.3 expects. A Retry with a longer
token, one no Initial could carry beside a useful piece of the handshake,
is ignored as a malformed Retry would be — a later, well-formed Retry is
still honoured — and counted in `Stats.DiscardedPackets`. RFC 9000 sets no
bound; a server's token is a few dozen to a few hundred bytes, this
package's own 114 at most.

## The QUIC transport, in detail

Thirteen departures from RFC 9000 and RFC 9001 are taken by
choice, where requirements are not kept as the text writes them;
the error codes RFC 9001 asks of a TLS refusal follow in [TLS, in
detail](#tls-in-detail). A conformant peer never sees five of them:
only a peer that already breaks the protocol reaches them — past
the limits it was told, with reserved bits set, with a reset in a
long header, with a faulty frame after others in one packet — or,
for retired connection IDs, a delay no conformant peer leaves. In one,
a peer that acknowledges what it receives still gets the path validation
the text is after. A conformant peer can see the other seven, in the
one case each paragraph names: a readable close at a key's limit, where
the text asks for stateless resets alone, and, where another rule of
the same text or a bound on what this end sends or keeps comes first,
a challenge left unanswered or unsent, a path kept or taken before its
validation, and a stream closed past the bound of its reassembly. For
each: what the text says, what the package does, why, what a peer sees
of it, and the code to read in `net/quic`, by symbol and file.

**The flow-control limit enforced is the grant computed** (RFC 9000 §4.1,
§19.9, §19.10; §4.6 and §19.11 for streams). A flow-control limit is how
much the peer may send — bytes on the connection or on a stream, or
streams opened — before it is told it may send more. The text closes the
connection (FLOW_CONTROL_ERROR, STREAM_LIMIT_ERROR) when the peer goes past
the value "it has sent" — the last MAX_DATA, MAX_STREAM_DATA or
MAX_STREAMS that left. Here the limit enforced rises when the new grant is
computed, a few microseconds before the frame carrying it leaves. A peer
past what it was told, but not past what it is about to be told, is
therefore not refused. Why: keeping two bounds (sent and computed) would
double the hot path's accounting to refuse a peer the next grant covers
anyway. Code: `recvQuota.nextMax` (`flow.go`),
`Conn.returnStreamSlotLocked` (`stream.go`).

**The ACK is owed from the parse** (RFC 9000 §13.1). The text has a packet
acknowledged only once all its frames have been processed. Here the
acknowledgement is owed as soon as the packet is decrypted and parsed,
before its frames act: a reader woken by a frame that answers at once — the
response to a request — carries the ACK out with it. The cost: if a later
frame of the same packet closes the connection, the peer sees an ACK for
the packet that closed it, of no consequence since the close follows. The
gain: one ACK-only datagram fewer per request. Code: `Conn.framesIn`
(`receive.go`).

**The reserved bits of a first Initial close nothing** (RFC 9000 §17.2).
The text treats non-zero reserved bits as a PROTOCOL_VIOLATION. On the
first Initial of a connection not yet created, the `Listener` has no
connection to close: the packet is dropped silently and counted. Why:
Initial keys are public, so the packet can come from anyone; a
CONNECTION_CLOSE to an unvalidated address would be an unsolicited send
toward a possibly forged source (§8.1), and a connection created only to
be closed is the state the drop saves. A real client that sets the bits is
not conformant, and its handshake timeout tells it so. Code:
`initialPacketDecrypts` (`listener.go`).

**A stateless reset with a long header is not recognised** (RFC 9000
§10.3). The text asks that "any packet" ending in a valid reset token be
recognised. Only short headers are compared: a reset has the short-header
shape by construction, no conformant peer sends a long-header one, and
comparing the long headers that route nowhere would make every Initial of
a new client pay a lookup. Code: `Listener.resetFor` (`listener.go`),
`Conn.readShortHeader` and `Conn.openPacket` (`receive.go`).

**A NEW_CONNECTION_ID retired more than 32 retirements ago is new**
(RFC 9000 §19.15). The text forbids treating a frame received several
times as an error. The identifiers this end retired on its own are kept in
a ring of 32: a retransmission arriving after 32 other retirements is no
longer in it, enters the pool as a new identifier, and if the pool is full
the connection closes (CONNECTION_ID_LIMIT_ERROR). A retransmission follows
the original by a probe timeout or two (§13.3), and a peer retires an
identifier per path change: 33 retirements while a duplicate is in flight
do not happen with a conformant peer, and the ring does not grow with the
connection's age. Code: `maxRetiredSelf` and `Conn.handleNewConnectionID`
(`migration.go`).

**At a key's limit, the connection closes with AEAD_LIMIT_REACHED**
(RFC 9001 §6.6). The text has an endpoint that reaches a key-usage limit
"stop using the connection and only send stateless resets", and in the
next sentence recommends closing before that with AEAD_LIMIT_REACHED. The
second path is taken: one CONNECTION_CLOSE under the key in use, then the
closing state, which answers the peer with that same CONNECTION_CLOSE,
bounded. The peer gains a readable error code; the cost is a few bytes
still sent under the spent key. Code: `Conn.atConfidentialityLimitLocked`
(`send.go`), and the integrity limit in `Conn.openPacket` (`receive.go`).

**Without a spare identifier, a new path is sent nothing** (RFC 9000
§8.2.2, §19.17, §9). Each end hands the other several connection
IDs (the interop runner section above says what they are), and §9.5
forbids sending under one identifier toward two addresses, or from
two local sockets, so that no observer can link the two paths. The
text also has every PATH_CHALLENGE answered, and every change of
the peer's address validated (§9). When the peer has issued no
identifier this end has not used yet, the two collide, and §9.5 is
kept, as it says itself: an endpoint without one "cannot … respond
to probes or attempts by its peer to migrate"; §9.3 concedes as
much, such an endpoint "will not be able to send anything on the
new path until the peer provides one". A PATH_CHALLENGE from a new
address goes unanswered, and so does one that reached the socket of
the server's preferred address on a path given no identifier yet;
a move to a new address is neither validated nor followed.

The one exception is the section's own: a NAT rebinding, the peer's
address changed by a router on the way while its packets still name the
identifier the path uses, is answered and followed under that
identifier. What the peer sees otherwise: its path validation, the
round trip that proves it receives at the new address, fails, and the
connection stays on the path it has until the peer issues an identifier,
after which its next packet from the new address moves it. Why: an
answer under an identifier already used would tie the two paths for any
observer, the harm §9.5 exists to prevent, and a peer that means to move
issues a spare identifier first (§5.1.1). To revisit if a conformant
peer is seen moving without one. Code: `Conn.mayFollowLocked` and
`Conn.newPathCIDLocked` (`migration.go`); the reasons in full are in
[ADR 0015](../design/adr/0015-quic-server.md).

**One path response waits for the window** (RFC 9000 §8.2.2, §19.17). The
text has every PATH_CHALLENGE received answered by a PATH_RESPONSE, and
lets the answer be delayed only by congestion control. On the path in
use, an answer the congestion window cannot take is held and leaves when
the window opens — but one only: a second challenge arriving before then
replaces the held answer, and the first never gets one. A held answer is
also dropped if the path in use changes meanwhile: it must leave by the
path the challenge came by, which this end has left. The same holds at
the bound of the record of packets awaiting acknowledgement, 32,768
packets: no ack-eliciting packet passes that memory limit, and an answer
that meets it is held until an acknowledgement makes room. The half of
that bound, where the other sends the window governs level off, does not
hold the answer back: it is not congestion control.

On a path the connection has just moved to, the answer also counts
against the amplification limit — no more than three times the bytes
received from that address until it is validated (§8.1). This end's own
challenge on that path draws on the same limit; when what is left cannot
hold the answer, it is dropped, not held. A peer that expands its
challenge to 1200 bytes, as §8.2.1 asks, leaves room for both. Why
dropped: a held answer would wait for more bytes from the peer anyway,
and the peer's next challenge brings them and is answered in turn. To
revisit if a conformant peer is seen left without an answer on such a
path. Code: `withholdLocked` (`send.go`).

Why one answer only: §8.2.3 validates a path on the response to *any*
challenge sent on it, so the answer to the latest validates the path as
well as all of them would, and it is the one a peer that remembers only
its latest challenge waits for; a peer still probing a path that was left
sends another challenge if it wants it (§8.2.1). Holding one answer per
challenge would let a peer challenging into a full window grow a queue
without bound; one is all it can make wait. To revisit if a conformant
peer is seen waiting for the answer to a particular challenge rather than
to any of them. Code: `Conn.holdResponseLocked` and
`Conn.sendHeldResponseLocked` (`migration.go`), `Conn.canAnswerLocked`
(`send.go`), `Conn.heldResponse` (`conn.go`).

Toward another path the answer does not wait for the window, but at most
eight packets sent off the path in use (answers toward other paths,
and this end's own probes of them) may await their acknowledgement at
once: past that, a further challenge from elsewhere goes unanswered
until an acknowledgement or a declared loss lowers the count. A
peer that challenges from elsewhere without ever acknowledging
gets eight packets on the record, not one per challenge. Code:
`Conn.countOffPathAnswerLocked` and `maxOffPathAnswers` (`migration.go`),
`sentTracker.offPathOut` (`recovery.go`).

**A loopback address the peer was not using is sent nothing** (RFC 9000
§8.2.2, §19.17, §9). A loopback address — 127.0.0.0/8 (127.0.0.1 and
its neighbours) or ::1 — reaches the machine itself. §21.5.6 asks, as a
SHOULD NOT, that a connection not move to one when the service was
reached at another interface: a service on loopback often has no
authentication of its own, and a peer that forges 127.0.0.1 as its
source would have this end send there up to three times what it
received. The rule is kept against the MUSTs of the paragraph above and
of §9: a PATH_CHALLENGE from a loopback address, while the path in use
is not on loopback, draws neither a PATH_RESPONSE nor a challenge of this
end, and a move there is neither followed nor validated. A return to the
loopback path this end last validated, while the path in use is still
unproven, is not such a move: the connection goes back there (§9.3.3).
What the peer sees: one that really moved to loopback after reaching
the service elsewhere — client and server on one machine — sees its path
validation fail, and the connection stays where it was.

No option lifts the guard, though the section allows one: no deployment
of this package reaches a service over loopback after reaching it
elsewhere, the one case an option would be for. To revisit if a
conformant peer of the interop matrix probes from a loopback address it
was not using. Code: `loopbackMigration`, `Conn.maybeMigrate` and
`Conn.answerPathChallengesLocked` (`migration.go`).

**Past three in a probe timeout, the path left is not challenged**
(RFC 9000 §9.3.3). When packets start arriving from another address, the
text has the server validate the path it leaves with a PATH_CHALLENGE, so
that a client still there answers and undoes a move forged from copied
packets. Here three such challenges leave per probe timeout when that path is
proven, resends aside; past them the server follows the move and sends none.
Its own probe from the preferred socket (§9.6.2), when the client's data
calls for it, counts among the three, and past them waits for the next probe
timeout. Why:
each is 1200 bytes outside the congestion window, for a packet of any size,
and a peer alternating between two addresses would choose how much the
server sends. The cost falls on a client that stays silent after someone has
replayed its packets from several addresses: its next packet brings the
connection back, and no challenge prompts it. Code:
`Conn.mayChallengeProvenLocked` (`migration.go`); the reasons in full are in
[ADR 0015](../design/adr/0015-quic-server.md).

**With no identifier for the validated path, the connection stays on the
unproven one** (RFC 9000 §9.3.2). When a new path fails its validation,
the text has the endpoint go back to the last address it validated. Here
the return goes under an identifier that path may take: the one it used,
as long as the path in use has not taken it (a Retire Prior To that
leaves the path in use no other hands it over), the one its address was
answered under since, one never used, or, for a NAT rebinding, the one in
use. With none of the four, going back would send one identifier toward
two addresses, which §9.5 forbids. The server then stays on the path it
has, still unproven and under the amplification limit — no more than
three times the bytes received from that address (§8.1) —, asks the peer
for a replacement identifier, and validates the path again at the peer's
next packet. It does not close: §9.3.2 ends a connection only when no
validated address is known.

What the peer sees: a server that goes on sending, within that limit, on
the path that failed instead of the one validated before; a peer that
stays silent is ended by the idle timeout. To revisit if a conformant
peer is seen to leave the replacement unissued. Code:
`Conn.revertToValidatedLocked` and `Conn.returnCIDLocked`
(`migration.go`), and [ADR 0015](../design/adr/0015-quic-server.md).

**A Retire Prior To that leaves no unused identifier puts the path in
use on one already used** (RFC 9000 §5.1.2, §9.5). A NEW_CONNECTION_ID
frame can ask for the earlier identifiers back through its Retire Prior
To field, and §5.1.2 then has the endpoint stop using them. When that
retires the identifier the path in use sends under, the connection takes
one never used; when the peer has left none, it takes one already used
on another path, as a rule toward another address: the reuse §9.5
forbids. What the peer sees: one identifier toward two of its addresses,
which lets an observer link the two paths.

When nothing at all is left — the frame repeats an identifier this end
has itself retired, and its Retire Prior To takes the rest of the pool —
the connection keeps sending under the identifier in use and holds that
one retirement back: §19.16 forbids a RETIRE_CONNECTION_ID in a packet
sent under the identifier it retires. Every other identifier below the
threshold is retired at once, and the first identifier the peer issues
next takes over, the old one retired then. What the peer sees: packets
still under an identifier it asked back, until its next
NEW_CONNECTION_ID arrives.

Why: keeping the retired identifier breaks §5.1.2's MUST, so a used one
is taken while there is one, and one of the two paths is left or given
up at that moment. With none, sending under the retired identifier is
all that still reaches the peer, its acknowledgements and retirements
included.

A conformant peer does not get there with the first delivery of its
frames: the one that retires an identifier brings a new one. It takes a
repeated frame — the same sequence number, with a Retire Prior To raised
since its first delivery — at a time when its identifier and every other
one left have already been used: still held by another path, or kept in
the pool because this end caps the retirements waiting to be sent, and
that cap refused theirs; and, for nothing to be left, at a time when
this end has retired its identifier. To revisit if a conformant peer is
seen reaching it. Code: `Conn.retirePeerCIDsBeforeLocked`,
`Conn.switchToFreshPeerCIDLocked` and `Conn.pickPeerCIDLocked`
(`migration.go`), and [ADR 0015](../design/adr/0015-quic-server.md).

**A new address on the preferred socket is a migration** (RFC 9000
§9.6.2, §9.6.3). Until two things hold — a non-probing packet from
the client at the preferred address, and its own validation of that path
— §9.6.2 has the server "send non-probing packets from its original
address". §9.6.3 covers a packet that reaches the preferred address from
an address the handshake did not see: the server "MUST protect against
potential attacks" as for any migration (§9.3.1, §9.3.2). Here a
non-probing packet, the highest numbered yet, that reaches the preferred
socket from an address other than the client's current one is a
migration: with a spare identifier, the server follows it and sends from
that socket at once, under the amplification limit and with a
PATH_CHALLENGE toward the new address. What the peer sees: packets from
the preferred address before the validation §9.6.2 waits for. Why:
holding them back would leave the client unanswered at the address it
chose, and the amplification limit bounds what a forged source draws. To
revisit if a conformant client is seen refusing them. Code:
`Conn.maybeMigrate` and `Conn.migrateLocked` (`migration.go`).

**A stream's out-of-order bytes are bounded in fragments too** (RFC 9000
§2.2). The text has an endpoint deliver each stream as an ordered byte
stream, and so keep whatever arrives out of order up to the flow-control
limit it granted. Here those bytes are kept, and the disjoint fragments
they form are bounded as well: at most `max(held / 64, 256)`, `held`
being the bytes parked behind a gap, and 16,384 at the ceiling. Past it
the connection closes with INTERNAL_ERROR, the code RFC 9000 §20.1 gives
an endpoint that cannot continue, with no reason phrase: only this end's
`Conn.Err` names the bound. Why: a fragment takes a 64-byte slot of this
end's table, so the table costs no more than the bytes parked, and a peer
sending one byte per frame does not set this end's bookkeeping cost. What
the peer sees: a conformant sender can be closed — one with a stream
window past a mebibyte, the ceiling's worth, on a path that leaves more
than 16,384 holes, or one whose fragments average under 64 bytes past 256
holes. To revisit if a conformant peer is seen closed by it. Code:
`reassembly.chunkLimit` and `reassembly.add` (`reassembly.go`); the
measure is in the [QUIC reference](quic.md#limits-it-keeps).

In plain words: these thirteen departures are choices, not oversights.
Five avoid a cost — a send toward a doubtful address, one more datagram,
a double count — and a peer that follows the protocol never meets them;
one reaches the text's result another way. The other seven put something
else first — a readable error, one identifier never sent toward two
addresses, no path opened to the machine's own loopback, a client
followed to the address it chose, a bound on the challenges a peer can
draw and on the fragments a stream keeps — and a peer that follows the
protocol can see them, in the one case each names. A peer found to fail
on one of them is the reason to revisit it.

## TLS, in detail

The handshake is `crypto/tls`'s, from the Go release
`go.mod` names as the floor, run through `tls.QUICClient` and
`tls.QUICServer`. None of the cryptography is invented here. The key
schedule is HKDF from `crypto/hkdf` with the labels RFC 9001 §5.1
publishes, the packet protection is the AEAD of the negotiated suite —
AES-GCM from `crypto/cipher`, or ChaCha20-Poly1305 from
`golang.org/x/crypto`, the only module outside the standard library
`net/quic` imports ([ADR 0002](../design/adr/0002-dependency-graph.md)) — and
the header protection is one block of the same suite's cipher over a
sample, as RFC 9001 §5.4 specifies. What `net/quic` contributes is the
plumbing, and the plumbing is pinned two ways: RFC 9001 Appendix A.1's
published derivation vectors, and seal/open round trips for what the
vectors do not reach.

What `crypto/tls` refuses, `net/quic` reports as `crypto/tls` says it: a
TLS alert leaves in a CONNECTION_CLOSE with code 0x0100 plus the alert
(RFC 9001 §4.8), which is also how the codes that RFC mandates — 0x0178
for no application protocol (§8.1), 0x016d for missing transport
parameters (§8.2) — reach the wire.

Two refusals RFC 9001 names PROTOCOL_VIOLATION (0x0a) go out under their
alert's code instead: CRYPTO data of a level already finished, past the
end received (§4.1.3, internal_error); data of a level left unconsumed
when the next level's keys arrive (§4.1.3, unexpected_message). Bytes
`net/quic` holds itself, received past a gap and never handed to
`crypto/tls`, close the connection with PROTOCOL_VIOLATION, the code
the text asks: when the next level's keys arrive, or as they arrive
once those keys are in (§4.1.3).

After the handshake, `crypto/tls` gives no alert at all: its
post-handshake path sends the alert on a record layer QUIC does not
have and returns an error without it. Four messages then close as
internal_error, 0x0150: a KeyUpdate (§6, which wants 0x010a); an
EndOfEarlyData reaching a client — the message that ends early data in
TLS over TCP, which QUIC does not use (§8.3) and which RFC 9846 §4.6
has a client refuse with unexpected_message, as `crypto/tls` does while
the handshake runs —; a CertificateRequest on a client (§4.4,
PROTOCOL_VIOLATION); and a NewSessionTicket — the message that hands
the client a ticket, which lets it resume a later connection without a
full handshake — whose early_data is not 0xffffffff (§4.6.1,
PROTOCOL_VIOLATION), one of 0 excepted.

That last check is made only on a ticket `crypto/tls` means to keep. A
client without a `tls.ClientSessionCache`, or with
`SessionTicketsDisabled` set, has every ticket dropped unread; a ticket
of lifetime 0 is dropped too; and an early_data of 0 passes, read as
the extension left out. §4.6.1 asks for the close whatever the case;
in these four it is not made, and no early data is ever sent under
such a ticket.

In these six refusals the connection closes all the same; only the
code differs. The error is all `net/quic` sees, and the same alert
serves other causes — an internal_error is also a real one — so no
translation is made. To revisit when `crypto/tls` states the cause of
an alert, or surfaces the one it records after the handshake.

The ClientHello's X25519 key share repeats the key inside the hybrid
X25519MLKEM768 share, the group RFC 10024 defines. RFC 9846 §4.3.8 asks
for key shares generated independently, and RFC 9954 §3.2, which RFC 10024
builds on, relaxes that for the same algorithm reused within one
ClientHello. RFC 9954 is Informational and updates nothing: the repetition
departs from the letter of RFC 9846 in the way RFC 9954 describes.

Eleven of its positions depart from RFC 9846 and are inherited as they
are; none is visible to a conformant peer, which never sends what they
judge.

Refused, but under another alert than the text's — the handshake stops,
and only the CRYPTO_ERROR code the peer sees differs:

- a ServerHello whose `legacy_version` is not 0x0303: illegal_parameter
  rather than protocol_version (§4.2.3, Appendix E.5);
- a ServerHello whose `legacy_compression_method` is not 0: decode_error
  rather than illegal_parameter (§4.2.3);
- a `pre_shared_key` extension out of last place, or a version never
  offered: decode_error or protocol_version rather than illegal_parameter
  (§4.3.11, §4.3.1);
- a ClientHello with neither `supported_groups` nor a PSK:
  handshake_failure rather than missing_extension (§9.2).

Accepted where the text asks for a refusal:

- a ClientHello whose `legacy_version` is not 0x0303, when
  `supported_versions` is present: the field is not read (§4.2.2,
  Appendix E.5);
- a `legacy_session_id` of 33 to 255 bytes, which the server echoes at
  the same length, past the bound of 32 (§3.4);
- an extension known but forbidden in the message carrying it: ignored
  (§4.3, §4.4.1);
- an empty SNI acknowledgement in EncryptedExtensions when no SNI was
  sent: not refused (§4.3);
- `early_data` in EncryptedExtensions with no PSK selected: not refused,
  and the client takes its 0-RTT — the data a resuming client sends in
  its first flight, before the handshake ends — as accepted: only the
  faulty server suffers for it (§4.3.11);
- `supported_groups` without `key_share`, or the reverse: the ClientHello
  is accepted (§9.2);
- a `pre_shared_key` without `psk_key_exchange_modes`: the handshake
  continues without the PSK (§4.3.9).

Three SHOULDs of RFC 9846 are not applied by default, and a conformant peer
meets them. A server does not read the client's `certificate_authorities`
(§4.3.4): `crypto/tls` skips the extension in the ClientHello and
`ClientHelloInfo` does not carry it, so a server with several chains picks
one by the SNI and the signature algorithms alone. A server's
EncryptedExtensions has no `supported_groups` (§4.3.7), so a client never
learns which group the server would rather it offered next time.
`crypto/tls` has no setting for either.

The third is the order of the key exchange groups (§4.3.8). The server
ranks them itself — a post-quantum hybrid both ends support, then a group
the client already sent a key share for, then `crypto/tls`'s own fixed
order (`CurvePreferences` chooses the groups, never their order) — and
not by the client's preference. The ranking costs a round trip only when
a shared hybrid outranks a usable share the client sent and the client
sent none for the hybrid: a client that sends X25519MLKEM768 and X25519
shares gets the hybrid at once, and one that sends X25519 alone while
listing the hybrid receives a HelloRetryRequest. A server can apply the
SHOULD itself: a `GetConfigForClient` that narrows `CurvePreferences` to
the first group of `ClientHelloInfo.SupportedCurves` it supports, a list
in the client's order, has the client's choice, and `NewListener` hands
the handshake the Config that callback returns, raising only a
`MinVersion` or a `MaxVersion` below TLS 1.3.

This end's own certificate chain is checked before a packet leaves, in
`Dial`, `DialEarly` and `NewListener`: a leaf with a Key Usage that lacks
digitalSignature, or a member signed with SHA-1, is refused (§4.5.1.2,
§4.3.3); a self-issued anchor above the leaf is excepted, whose signature
no client verifies. Three cases stay with the caller, as the godoc of `Dial` and
`NewListener` says: a chain that `GetCertificate`, `GetConfigForClient` or
`GetClientCertificate` returns during the handshake, which the package
never sees; with several chains configured, the choice of one signed
with an algorithm the peer's `signature_algorithms_cert` lists, which
`crypto/tls` does not compare (§4.5.1.2); and the place of the leaf in a
chain built by hand: its first entry must be the certificate of the
private key (§4.5.1). `tls.X509KeyPair` checks that when it builds the
chain and nothing checks it afterwards. A chain whose first entry is
another certificate fails every full handshake: the peer refuses the
chain or, accepting it, checks the handshake signature against the key of
the first entry. A resumed handshake sends no chain and is not affected.

**A client authenticates the server unless its `tls.Config` says not
to** (RFC 9001 §4.4). The text has a client authenticate the server,
without exception. Here `crypto/tls` verifies the server's chain and name
by default, and `Dial` and `DialEarly` hand it the caller's `tls.Config`
as it is: with `InsecureSkipVerify` — the `crypto/tls` setting that turns
certificate verification off, meant for tests — the handshake completes
with whoever answers. Authenticating the server is then the caller's, in
`VerifyConnection`, which `crypto/tls` calls on every handshake. It does
not call `VerifyPeerCertificate` on a resumed one (a second connection
that reuses the session of a first, which a `ClientSessionCache` allows).
Why: the setting is the host's explicit configuration, and a refusal would
be lifted by a callback that checks nothing, guaranteeing nothing more.
What the peer sees: nothing; the client is the one that gives up knowing
whom it talks to. To revisit if an integrator leaves the setting on in
production unawares.
Code: `Dial` (`dial.go`).

The TLS 1.3 compatibility mode is neither asked for by this
client nor policed by this server: `crypto/tls` sends no
`legacy_session_id` in QUIC and echoes one it receives without the
change_cipher_spec RFC 9846 Appendix E.4 would want — RFC 9001 §8.4
removes that record from QUIC — and the ClientHello field is not
exposed to the server, so the PROTOCOL_VIOLATION §8.4 asks of a server
waits on `crypto/tls`.

A server issues one ticket per connection:
`crypto/tls` refuses a second `SendSessionTicket` on a QUIC connection. A
client presents a ticket once — RFC 9846 Appendix C.4 asks it not to reuse
one, and the cache `Dial` wraps drops it at its first resumption. Of six
connections opened at once from one ticket, the first resumes and the other
five run a full handshake — one round trip more, the certificate checked
again, and no 0-RTT — until each resumed connection has handed back a ticket
of its own; the same appendix recommends that a server offer as many
tickets as a client might open connections.

**A ticket's age is counted from its issue** (RFC 9846 §4.3.10). The
text has the server check the age the client declares for the ticket
(`obfuscated_ticket_age`) against the time since it issued the ticket,
within a small tolerance, and refuse the 0-RTT past it. Here the server
writes the time of issue into the ticket, which `crypto/tls` encrypts
and authenticates, and accepts 0-RTT only while the ticket is younger
than `EarlyDataWindow`, ten minutes by default, by its own clock; the
declared age is never read. Why: `crypto/tls` does not hand the client's
figure over, and the window bounds the same thing, more loosely. What
the peer sees: a ClientHello held back on the way, or one whose declared
age disagrees with the server's clock, has its 0-RTT accepted while the
ticket is young enough; a replay is still refused, each ticket's 0-RTT
being accepted once. To revisit when `crypto/tls` exposes the declared
age. Code: `earlyGate.ticketExtra` and `earlyGate.eligible`
(`earlydata.go`), and [ADR 0019](../design/adr/0019-quic-early-data.md).

A `DialEarly` client that offers 0-RTT does not survive a
HelloRetryRequest (RFC 9846 §4.2.2, §4.3.11.2) from a server that knows
the ticket — the answer of a server that wants a key share the
ClientHello did not carry: `crypto/tls` computes the PSK binders of its
second ClientHello before it drops `early_data` from it, and the server
closes with decrypt_error. A
server that does not know the ticket — restarted, with other ticket
keys — checks no binder: the handshake completes in full, its 0-RTT
refused, and the connection carries on in 1-RTT.

To avoid the retry, the ticket keeps the key exchange group the server
chose, and `DialEarly` offers that group alone — it narrows the
ClientHello to it — when `crypto/tls` resumes the ticket with 0-RTT:
a server that makes the same choice from one connection to the next —
a server set to P-256 alone, facing a client with the default groups —
has no reason left to ask for another. `crypto/tls` decides whether it
resumes a ticket, and with 0-RTT, only once the ClientHello is built,
so `DialEarly` builds that ClientHello first, in memory, and asks:
a ticket past its lifetime, or one whose ALPN (the TLS extension that
names the application protocol) the client no longer offers, leaves
the client's groups as `Dial` would offer them.

What remains is a ticket stored before this version, which names no
group, or a client whose `CurvePreferences` leave the ticket's group
out: `DialEarly` then offers the client's own groups, and a server
that knows the ticket and asks for a retry ends the connection,
not only its 0-RTT; its error wraps `ErrEarlyDataRejected` and
names the HelloRetryRequest, and `Dial`, which offers no 0-RTT,
resumes through a HelloRetryRequest unharmed.

The group then holds from one `DialEarly` to the next: the ticket a
narrowed connection receives names the group it offered alone, and
`crypto/tls` reads no `supported_groups` from the EncryptedExtensions
— a `crypto/tls` server sends none, another server's goes unread —
so nothing tells the client the server would rather have another. A
server that comes to prefer another group — a post-quantum hybrid
it added — is offered it by a `Dial`, which offers the client's
groups and leaves a ticket naming the server's new choice, or by
a full handshake once no ticket is left. Recording no group after
a narrowed connection would leave the next `DialEarly` to offer the
client's groups with 0-RTT, and lose the connection, at a server that
knows the ticket and asks for a retry.

A server that no longer takes the ticket's group cannot ask for a
retry of a ClientHello that offers that group alone: it refuses it
with handshake_failure (CRYPTO_ERROR 0x0128), as `crypto/tls` does,
or with insufficient_security (0x0147), the other alert RFC 9846
§4.2.1 allows. That connection is lost as well; its error wraps
`ErrEarlyDataRejected` and says the ticket's group was refused,
whichever of the two the server sent. The ticket goes with the failure,
so the next `DialEarly` runs a full handshake and succeeds wherever
`Dial` would. Another `Dial` on the same session cache can also take the
ticket before the handshake, which then runs in full, without 0-RTT,
over the one group: `DialEarly` itself returns that refusal, whose
error matches `ErrEarlyDataRejected` and says that no 0-RTT was sent.

The label, the part of the error that says the ticket's group was
refused, rests on the alert alone, and the alert's code does not say why
the server sent it: a narrowed ClientHello refused with the same alert
for another cause — no cipher suite or signature algorithm in common —
is reported as a refused group too. Telling the causes apart would take
the server's reasoning, which neither the alert nor `crypto/tls` hands
over. The ticket is lost all the same, with the failure: the next
`DialEarly` runs a full handshake and returns the server's real
refusal, this time without the label.

When this end's own settings no longer offer the group — GODEBUG
or FIPS 140-3 mode took it out of `crypto/tls`'s groups after the
ticket was stored — `DialEarly` does not narrow to it and resumes
as `Dial` does, without 0-RTT.

Rewriting the TLS stack is out of the question (ADR 0002:
the standard library owns the sensitive ground); these follow the Go
release, and a peer refused over one of them is the signal to revisit.
In plain words: the lock on the door is the one Go ships, quirks
included, and it is kept rather than copied.
