# ADR 0015 — The QUIC server: transport machinery, a real listener, a moving client

- **Created:** 2026-08-22
- **Revised:** 2026-12-26 (the return does not go under an identifier the path in use has taken; a Retire Prior To that leaves no unused identifier falls back on a used one; with none left at all, the one in use is kept until the next arrives); 27 earlier, from 2026-10-03, in its `git log`
- **Theme:** quic

## Problem

A QUIC package that runs a real TLS 1.3 handshake and real packet
protection, and nothing else, works on a loopback and nowhere else: no
loss recovery, no congestion control, no flow control, one connection per
socket, every stray datagram fatal. A server also has obligations the RFC
makes non-optional — demultiplexing by connection identifier, address
validation against amplification, and surviving a client whose NAT rebinds
its port, which from the server's side is indistinguishable from
deliberate migration.

## Decision

### The connection

**One connection is a read loop, a timer loop, and synchronous writers.**
The read loop owns decryption, frame dispatch, ACK bookkeeping and the idle
clock; the timer loop owns every deadline; writers block on a condition
variable when credit runs out. The read loop never waits for credit,
because it is what delivers it. Unauthenticated input never ends a
connection: it is counted (`Stats`) and dropped; fatality is reserved for
what an authenticated packet proves the peer did. Recovery is RFC 9002's —
packet- and time-threshold loss detection, probe timeouts — and congestion
control is the controller the caller picks (`quic.Config.Congestion`):
NewReno by default (RFC 9002 §7), `CongestionCubic` (RFC 9438) and
`CongestionBBR` (draft-ietf-ccwg-bbr-07), the last two experimental.

Persistent congestion is the one §7.6 defines: two ack-eliciting losses
further apart than three probe intervals, with nothing acknowledged between
them; only an ACK establishes it, never a probe timeout. Flow control waits
instead of refusing, grants follow consumption, retired streams give their
slots back with `MAX_STREAMS` (the frame that lets the peer open more
streams). The batch seam, `OnStreamFrames`, delivers each packet's newly
contiguous bytes per stream, so the layer above never sees an offset.

### The listener

**A `Listener` owns the socket; connections are fed, not readers.** One
goroutine runs the only `ReadFrom` loop and routes each datagram by
destination connection identifier; a managed `Conn` reads from a channel.
Each handshake runs on its own goroutine, bounded by `MaxPendingConns` and
by `HandshakeTimeout` (how long one may hold its slot, its closing period
coming on top when it fails; the client's default when unset; once the
client's first Handshake packet authenticates, which validates its address
under RFC 9000 §8.1, the deadline moves once to the handshake's start plus
the connection's idle timeout, when that is later);
what the listener carries in total, accepted connections included, is
bounded by `MaxConns` and per source address by `MaxConnsPerIP`, both unset
by default. Past any of the three, a new Initial is refused with a
stateless `CONNECTION_REFUSED`, the close code of a server taking no more.

`MaxPendingConns` counts the handshakes in progress and the completed ones
waiting for room in a full accept queue: with the queue's own
`MaxPendingConns` places, what waits for `Accept` stays within twice that
figure. A connection that ends before the accept queue keeps its place until
its closing period is over, ten seconds at most, since the listener still
carries it; so does one handed out in 0-RTT whose handshake then fails.
Handshakes that fail at once, which cost their sender one forged datagram
each, then meet the Retry and the refusal like those that stall.

A handshake admitted without a Retry has not proved its address until it
completes, and counts against `MaxConnsPerIP` only once it has: an address
at its bound through such handshakes alone gets a Retry, and the client that
comes back with a valid token is admitted over them, so a forged source does
not hold an address's slots against the client really there.

`MaxConnsPerIP` counts an address by its prefix — /32 for IPv4 and /64 for
IPv6 by default, set by `IPv4PrefixBits` and `IPv6PrefixBits` — because
every IPv6 host has at least a /64 of its own (RFC 4291 §2.5.4) and a bound
on the full 128 bits is one it steps around by changing address. A site
usually holds more (RFC 6177 recommends significantly more than one /64):
the /64 default bounds a host, not a site, and `IPv6PrefixBits` at 56 or 48
bounds the site, at the price of counting its hosts together.
`httpstream.Config` counts the same way, through the same function. The stateless reset budget stays per
whole address: it bounds what a forged source reflects to one victim, and a
victim is an address. In plain words: two machines on one home IPv6 network
share a count — the price of a bound one host cannot multiply; an operator
serving many clients behind one /64 lengthens `IPv6PrefixBits`.

The amplification limit is always on — sends past three times receipts are
dropped until a Handshake-level packet decrypts; `AlwaysRetry` adds
stateless Retry with an HMAC token for deployments under attack. Within a
connection, a stream's out-of-order bytes are bounded in fragments as well
as in bytes — `max(held / 64, 256)` disjoint runs, 16,384 at most — and
the connection closes with INTERNAL_ERROR past it, the one code RFC 9000
§20.1 gives an endpoint that cannot continue; the bound and its measure are
in the QUIC reference's [limits](../../reference/quic.md#limits-it-keeps).

`Close` ends pending and parked connections and follows `net.Listener`'s
line around accepted ones. On Linux a listener bound to the unspecified
address answers from the address each datagram reached. Unroutable
short-header datagrams get a stateless reset whose token derives from a
listener key, rate-limited per source IP.

### Keys shared between instances

That key, `StatelessResetKey`, and the one that authenticates Retry tokens,
`RetryTokenKey`, are drawn at random per listener when the caller gives none;
given, they survive a restart and are shared by the instances behind one
address (RFC 9000 §10.3.2): the client of a dead process receives a reset
it recognises and stops at once instead of waiting out its idle timeout.

The two keys are a `SecretKey`, not a `[32]byte`, for what a log line can
reach. A configuration kept by value in an unexported field of the caller's
struct is printed by `fmt` field by field, with no method called, and
`encoding/json` writes exported fields: the methods that hid the keys
(`String`, `Format`, `LogValue`) never ran, and thirty-two bytes of each key
went to the log. A `SecretKey` has one unexported field, a function that
returns the bytes, which reflection cannot open and prints as an address at
most; a pointer to an array would print its contents under `%s`, `%q` and
`%t`.

The zero value, and `NewSecretKey` of 32 zero bytes, still mean "draw
one per listener". The configuration types keep their printing methods: they
name the fields and keep a printer from following `PreferredSocket` into the
socket the caller put there, which they cannot do for a configuration in an
unexported field, nor for `json.Marshal`. The cost is that a configuration is
no longer comparable with `==`, that `reflect.DeepEqual` tells two equal keys
apart, and that a key cannot be read back from it, nor from text:
`UnmarshalText` accepts the zero value alone, so that a text is never taken
for a key. It still clears a key that was set when it reads `<unset>` or the
empty text over it; `null` and an absent field leave it.

`%w` and `%p` stay outside what a method can answer: `fmt` never calls one
for them, so only a type that holds nothing readable is safe under them.

Sharing is conditioned by §21.11: the instances MUST be arranged so that
every packet of a connection identifier reaches the instance holding the
connection while it is active — routing by connection identifier, not by
address and port. The listener resets any unknown short-header identifier
and cannot tell a connection it never had from one alive next door; behind
a four-tuple load balancer, a client whose address changes is reset with
its real token by the instance it lands on, and an attacker who steers the
routing resets connections at will.

In plain words: one key for all instances only when the balancer routes by
connection identifier; otherwise one key per instance, whose resets then
cover the connections it held itself — enough for a restart. The listener's
tuning is set the way its bounds are: `ConnQueueLen` (64), `RetryTokenTTL`
(10 s), `MaxSpentRetryTokens` (16,384), zero for the default, negative
refused (ADR 0018). The number of identifiers a connection issues for itself
is the minimum of the peer's limit and its own `ActiveConnIDLimit`: each
identifier is an entry in the listener's table, and the figure a deployment
chooses for the peer's is the one it pays for its own.

### Identifiers, and a client that moves

**Identifiers rotate and the server survives a moving client.** A
listener-managed connection issues additional identifiers via
`NEW_CONNECTION_ID` (the frame that hands the peer a fresh identifier) and
honours the peer's, enforcing `active_connection_id_limit`. An
authenticated, highest-numbered, non-probing 1-RTT packet from a new address
moves the send path, and pays migration's full bill at once: the new path is
amplification-limited, a `PATH_CHALLENGE` (a probe the peer must echo from
the new path) sized to the budget probes it, congestion and RTT state reset,
the destination identifier rotates.

The old path is challenged too; a legitimate peer answering there, then
writing there, moves the connection straight back — the answer proves the
path, the peer's own packets on it move the connection — which defeats a
migration forged from copied packets. A path that never validates is
abandoned and the last validated one restored (§9.3.2); if no path was ever
validated, the connection closes silently.

The validated path a move leaves is challenged too (§9.3.3), three times per
probe timeout at most, resends aside. Each is 1200 bytes that no budget holds
back, for a packet of any size, so a peer alternating between two paths would
choose how much the server sends. Past the third, §9.3.3's MUST is not met:
the server follows the move and sends no challenge. Refusing the move instead
would keep to the letter, but holds a client away from its own address once
someone replaying copied packets has spent the three.

The server's own probe from the preferred socket, when the client's data
calls for it (§9.6.2), is drawn the same way and counts among the three; past
them it waits for the next probe timeout.

What is lost is a prompt to a silent client. Its next packet from the path
left still brings the connection back, as does a new path that never
validates; on one that a forwarder had validated, the connection stays until
the client sends.

The return goes under the identifier that path used, unless the path in use
has taken it since (a Retire Prior To from the peer that left it no other);
failing that, the one its address has been answered under since, one never
used, or, for a NAT rebinding, the one in use. With none of the four, the
connection stays on the unproven path,
asks the peer for a replacement and validates that path again at the peer's
next packet; a silent peer is ended by the idle timeout.

The client has `Conn.Rebind` (a new socket, a fatal probe), and moves to a
server's preferred address on its own after the handshake. Once there, it
still reads what comes from the address of the handshake, because the server
sends from it until it has validated the new path and received a packet
there that is not a probe (§9.6.2). It sends nothing there of its own; it
only answers a PATH_CHALLENGE received from there, on the path it was
received on (§8.2.2).

The server half is `ListenerConfig.Advanced.PreferredSocket`, a second
socket the listener reads and announces: it is public because the feature is
otherwise unreachable, and the parameter's whole point (§9.6) is a server behind a shared address —
a deployment, not a test. The preferred address is announced by
`PreferredIPv4` and `PreferredIPv6`, one `netip.Addr` each: the transport
parameter carries one address per family (§18.2), and the type enforces it
instead of a list being checked.

Without a spare identifier — none of the peer's never used on any path —
nothing is sent toward a new path, by one rule (`mayFollowLocked`): a
PATH_CHALLENGE from a new address, or one that reached the preferred-address
socket, goes unanswered — except a challenge repeated on a path of the
preferred socket already validated, which has its identifier — and a peer
that moves to a new address is not followed; the connection keeps its path
until the peer issues an identifier and its next packet moves it.

§19.17's "MUST generate a PATH_RESPONSE" and
§9.3's "MUST send subsequent packets to the new peer address" meet §9.5's
"MUST NOT reuse a connection ID when sending from more than one local
address" and "to more than one destination address", and the second wins,
as §9.5 itself has it ("cannot … respond to probes or attempts by its peer
to migrate") and §9.3 ("will not be able to send anything on the new path
until the peer provides one"): an answer under an identifier already used
would tie the two paths for any observer, which is the harm §9.5 names.

The one exception is the section's: a packet from a new address that
names the identifier of this end the path already uses, on the socket in
use — a NAT rebinding — is followed under the current identifier. A peer
that wants to move issues a spare identifier first (§5.1.1); a real one
found moving without any is the signal to revisit.

One reuse is accepted against §9.5. When a Retire Prior To retires the
identifier the path in use sends under and the peer has left none never
used, the path takes one already used on another path: §5.1.2's "MUST stop
using" wins, because keeping the retired identifier would break it and
nothing else is left. A used identifier no other path holds comes before
one that is held, and what held the latter is given up. A conformant peer
does not get there with the first delivery of its frames: the one that
retires an identifier brings a new one. When not even a used one is left —
a repeated frame for an identifier this end has retired, whose Retire Prior
To takes the rest — the path keeps the identifier in use, its retirement
held back (§19.16 forbids the frame in a packet sent under it), until the
peer's next identifier arrives.

The silence costs the peer only a failed validation, on the path it keeps. A
client that called `Conn.Rebind` keeps none: from the second resend of its
challenge, about three seconds in, it joins new identifiers to the challenge
itself, which let the server follow it (§9.5), and repeats them with each
resend. They ask for every earlier one back without waiting for the
retirements already asked for, against a SHOULD NOT of §5.1.2: those lost
were on their way to the address left, and waiting for them would leave the
server with no identifier. Two sets at most stay to come back, the bound the
same section asks the peer to allow.

Sent earlier, they could cross the answer of a server that had an identifier
left. A server that goes on sending on that path under the one asked back, as
lsquic does (4.13.0), loses the connection: it retires the identifier in a
packet that names it, which §19.16 lets this end close on, and has no valid one
there afterwards. A round trip of more than two seconds stays exposed to it:
only the answer to the latest challenge counts, and the one before the new
identifiers leaves a second in.

## Rationale

### Each tier when the deployment needed it

Each tier is the RFC's own obligation, taken when the deployment model
stopped tolerating its absence: a server behind one UDP port, a client
behind a NAT. Two cipher suites come from the standard library and the
third, ChaCha20-Poly1305, from `golang.org/x/crypto` (ADR 0002).
Costs: a timer goroutine per connection, a dispatch goroutine per listener,
one copy per inbound datagram at the demux point, and one address
comparison on the packet hot path. Sharing `RetryTokenKey` between instances
does not share the record of tokens already spent: a token replayed at a
second instance within `RetryTokenTTL` opens a second connection there,
and the TTL is then the whole bound (§8.1.4 says "prevented or limited").
In plain words: a given key is a deployment secret; whoever holds it can
end any connection (`StatelessResetKey`) or forge a token that validates
an address (`RetryTokenKey`).

### The handshake deadline

A fixed handshake deadline closes handshakes that are alive. Under 30 %
loss a client's Finished goes missing, its next probe is due 12 s in, and a
server that closed at 10 s answers it with INTERNAL_ERROR (the runner's
handshakeloss case against ngtcp2 and quinn). quic-go holds the same 10 s
(twice `HandshakeIdleTimeout`, counted from the connection's creation).

What moving the deadline costs: a client that validates its address and then stalls
keeps its pending slot up to the idle timeout (30 s by default) rather than
`HandshakeTimeout`. Only a client that answered from its own address with
the handshake keys gets that far, and it could as well complete the
handshake and hold a connection that long under `MaxConns`; a client that
never validates stays bounded by `HandshakeTimeout`. An idle timeout with
no ceiling was set aside, because a client sending an occasional Handshake
PING would keep its slot forever. Extending on 1-RTT packets the server
cannot read yet was set aside too, because nothing authenticates them
before the 1-RTT keys. In plain words: a client proven as well as an
established peer is given the time an idle established connection would
have.

### Interoperation

Interoperation against foreign implementations carries the proof the
harness cannot: the harness drops, reorders and forges datagrams, but only
a peer sharing no code catches a shared wrong assumption. `interop/` plays
quic-go on every push, the QUIC Interop Runner every implementation it
lists each week, and `interop/expected-results.json` records the expected
result of each case with its cause.

### Known residuals

Known residuals, stated rather than hidden: key update (RFC 9001 §6) rotates in both
directions, but the only rotation this end initiates is
the one the AEAD limit forces, and the §6.2 refusal of a double rotation
is applied strictly where the RFC says MAY; RTT samples from an abandoned
path can inflate the probe timeout after a migration, in the conservative
direction only; session tickets are issued on request
(`ListenerConfig.SessionTickets`), and 0-RTT, decided in
[ADR 0019](0019-quic-early-data.md), is served on request
(`ListenerConfig.EarlyData`) and sent by `DialEarly`.
