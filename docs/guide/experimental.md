# Experimental

Two packages carry the **experimental** label, in the first sentence of
their documentation: `net/quic` and its helper `net/quic/udp`. This page
first says what the word means here, then what each one does and what not
to expect from it. The packages that left the label have [their own guide](httpstream.md); the deployments have
[theirs](deployments.md).

Symbols of stable packages carry the same label, in an "Experimental:"
paragraph of their documentation: HTTP/3's entry points, which run over
`net/quic` — `httpstream.ServeH3Conn`, `Server.ServeQUIC`,
`Config.QUICConfig`, `stream.ServeH3`, `stream.ServeTLSAndH3`, and the
`stream.H3` type that tunes the last two — and
`gateway.Partitions`. The word means the same for
them: outside the compatibility promise
([ADR 0020](../design/adr/0020-compatibility.md)) until their
[condition](../reference/exit-conditions.md#experimental-symbols-of-stable-packages)
is met.

## What "experimental" means

**What is promised.** The code exists. It is tested with Go's data race
detector (`-race`). It is measured by the same benchmarks as the rest. And
what it claims holds end to end: `example/vertical` takes a real request
from the received byte all the way to PostgreSQL and back, counting its own
round trips.

**What is not promised.** That names and signatures stay the same from one
version to the next. Production use. For QUIC, **interoperability** beyond
the runner's peers: everything is checked against itself, against the
examples published in the standard (RFC 9001), against a test harness that
loses, shuffles and forges packets, and against the implementations written
by someone else that the QUIC Interop Runner crosses every Sunday
([where its passes stand](../reference/protocol-positions.md#the-interop-runner-in-detail)) — which is serious,
but a test bench is not a real network, nor its peers every peer. A
review by security specialists. Fuzzing
(sending masses of random inputs to find flaws) against a public corpus.

> **In plain words: then why do these packages exist?** A **parser** (the
> code that reads bytes from the network and makes something of them) is
> the most dangerous place in a server: it is where hostile input can do
> damage. The library's thesis — "the batch is the unit of transport, from
> the byte to the answer" — can only be *verified* if reading the bytes is
> itself a stream stage, so it carries its own: `net/httpstream`, which
> reads HTTP/1.1, /2 and /3, is supported and under the compatibility
> promise. `net/quic` and `net/quic/udp` are the transport under its
> HTTP/3, the newest and least proven layer; until they meet their exit
> conditions, put them behind something you trust, or do not expose them.

## `net/quic` — a recent transport, reimplemented

**QUIC** is the protocol HTTP/3 runs on. Unlike TCP, it runs over **UDP**
(**datagrams**: independent packets with no prior connection) and does
itself what TCP used to do: establish a connection, encrypt (with TLS 1.3,
built in), acknowledge receipt, retransmit what was lost, regulate the
rate, and carry **several streams** at once without one lost packet
blocking the others. Go does not provide QUIC in its standard library;
`net/quic` is an implementation of it.

Why it is here: a QUIC datagram carries pieces of several streams at once.
One read on the socket is therefore **a batch by construction**, without
asking anything of anyone — the library's thesis, verified at the transport
level.

```go
client, err := quic.Dial(ctx, pc, addr, tlsConfig, quic.DefaultConfig())               // client side
ln, err := quic.NewListener(pc, tlsConfig, quic.DefaultConfig(), quic.ListenerConfig{}) // server side
server, err := ln.Accept()
stats := server.Stats() // counters, RTT, congestion window, bytes in flight, losses
```

The **transport parameters** are the limits each end announces to the
other (how much data, how many streams, what idle timeout). Start from
`DefaultConfig()`; the zero value is refused, because it would announce
a connection with no credit at all, unable to send anything. What a server
must do beyond the handshake — route datagrams by connection ID, validate
addresses against amplification, follow a client whose NAT rebinds — is
[ADR 0015](../design/adr/0015-quic-server.md).

> **In plain words: the dependency QUIC needs.** QUIC's encryption needs an
> algorithm (ChaCha20-Poly1305) that `crypto/tls` uses but does not expose.
> It is for this that the project depends on `golang.org/x/crypto`, the only
> module outside the standard library that QUIC uses.

`net/quic/udp` is its helper, experimental with it: it opens the UDP socket
with the options a QUIC endpoint needs (no IP fragmentation and, on Linux,
one IPv6 flow label per path) and, on Linux, macOS and Windows, lets a
server on a host with several addresses answer from the address a datagram
reached.

**Key update** (RFC 9001 §6, changing the encryption keys mid-connection)
is handled both ways: a peer's rotation is followed, and this end rotates
its own keys before the cipher's packet budget runs out: a long
connection does not die of its packet count. `Stats().KeyUpdates`
counts the rotations.

### `net/quic` settings

`DefaultConfig()` fills in every default. The transport parameters it
embeds are announced to the peer; `Congestion`, `HoldClosing` and
`MaxDatagramSize` are `quic.Config`'s own and never go on the wire. The
settings, their defaults and bounds:
[reference](../reference/quic.md#netquic-settings).

### Listener settings

`ListenerConfig` holds the server side's own bounds and policies, none of
them on the wire: pending and open connections, Retry, stateless resets,
tickets and 0-RTT. Its settings, and the advanced ones under
`ListenerConfig.Advanced`, with their zero values and bounds:
[reference](../reference/quic.md#listener-settings).

### Choosing a congestion controller

An advanced setting: it asks you to know your network path — round trip,
loss, how deep the routers' buffers are — and to measure with your own
traffic. Without that, leave it at zero.

> **In plain words.** **Congestion control** decides how fast this end
> sends: too slow and the line stays half empty; too fast and the routers'
> buffers fill, latency climbs and packets are lost. The choice is local:
> it is never announced to the peer, which sends with its own (RFC 9002
> §7).

Three controllers, chosen by `quic.Config.Congestion`:

```go
p := quic.DefaultConfig()
p.Congestion = quic.CongestionConfig{Algorithm: quic.CongestionCubic} // or quic.CongestionBBR
```

- **NewReno** (RFC 9002 §7), the zero value and the default: the window
  grows by one datagram per round trip and halves on each loss episode.
  Outside the comparisons below, the package's measurements (throughput,
  interop) are made with it, and it stays the default until another has
  been measured against a real client.
- **CUBIC** (RFC 9438, `CongestionCubic`): after a loss the window drops
  to seven tenths rather than half, and grows back along a cubic curve. It
  wins on paths that lose: 1.24 times faster than NewReno with 1% loss, and
  1.21 to 1.23 times on the emulated 80 ms path with a shallow buffer, the
  two compared transfer by transfer; it is within 2.5% of NewReno on the
  bottleneck profile, and it fills a deep buffer as NewReno does, because
  loss is all it reads. Two fine settings: `SlowStart` (HyStart++
  by default for CUBIC, RFC 9406 — the initial slow start ends on the
  round trip rising, with fewer losses and a somewhat fuller queue on a
  deep buffer) and `DisableFastConvergence`, for a flow alone on its path.
- **BBR** (draft-ietf-ccwg-bbr-07, what Linux ships as BBRv3,
  `CongestionBBR`): a model of the path — the highest delivery rate and the
  lowest round trip seen recently — in which loss is evidence of how much
  the path holds. 16 times NewReno with 1% loss, about 3 times with burst
  loss; on a deep buffer the queue stays at 1.8 times the path's round
  trip, against 5.9 under NewReno, at the same goodput. Against a NewReno
  flow it takes 0.56 of the line. Its startup has its own exit and ignores
  `SlowStart`.

The last two are measured on this repository's emulated paths only
([QUIC, on an emulated path](../benchmarks.md#quic-on-an-emulated-path),
with the command that replays the comparison), which is why NewReno stays
the default. To judge on yours,
`Conn.Stats()` gives the controller in use (`Algorithm`), its window
(`CongestionWindow`), the losses (`LostPackets`) and the round trip
(`SmoothedRTT` against `MinRTT`: the gap is the queue the flow keeps).

`CongestionConfig`, in `quic.Config.Congestion`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Algorithm` | NewReno | unknown values run the default | the controller |
| `SlowStart` | the algorithm's default: HyStart++ for CUBIC, standard for NewReno | | how a loss-based controller ends its initial slow start |
| `DisableFastConvergence` | on | | turns off CUBIC's fast convergence, for a flow alone on its path |

**Where QUIC's own texts decide.** When a general text and QUIC's
disagree, QUIC's wins: the three controllers follow RFC 9002. A PTO expiry is not read as a loss
(RFC 9002 §6.2): the conservative cut RFC 8085 §3.1.1 asks for is
persistent congestion's, the window down to its minimum. The window does
not go below two datagrams, and persistent ECN marks add no back-off timer
(RFC 9002 §7.2, against RFC 9438 §4.6). CUBIC leaves slow start once the
window equals the threshold ("below", RFC 9002 §7.3.1, against "no more
than", RFC 9438 §4.10). The PTO stops doubling at the eleventh PTO in a
row, so that a duration cannot overflow (RFC 9002 §6.2.1). A PMTU probe is
declared lost by QUIC's loss detection, without RFC 8899 §5.1.1's
one-second PROBE_TIMER (RFC 9000 §14.3).

BBR has no minimum RTT of its own for the whole connection, the draft's
`C.min_rtt`: it reads RFC 9002's `min_rtt`, which restarts after
persistent congestion (RFC 9002 §5.2) and on a new path (RFC 9000 §9.4), because a minimum kept
across a path change describes the old path. BBR keeps neither
`pending_transmissions`, `lost_out` nor `retrans_out`: an application-limited
sample is read from an empty retransmission queue and a send batch flushed
before the window is waited for.

BBR does not answer congestion marks (ECN) in Startup, its first phase,
where the rate doubles every round trip: Startup ends when the rate stops
growing, or on losses. The draft's §3.7 wants every mark treated as
congestion and gives no response to apply; the responses tried here slowed
transfers down on a network that marks early
([measurements](../benchmarks.md)). After Startup, marks count as losses do.

The draft is not the only text this departs from. RFC 9002, QUIC's text on
congestion, describes one controller, and its §7 holds any other to RFC
8085, the IETF's rules for protocols built on UDP. RFC 8085 §3.1.7 is about
senders whose packets a router may mark instead of dropping, as BBR's are:
they must react to the marks. After Startup, BBR treats a mark as it treats
a loss; during Startup, it does not react. This is a known departure, and
one of the reasons BBR stays experimental.

## Deployments

Which deployments the network packages are written for — HTTP/1.1 exposed
directly, behind nginx or Envoy, TLS in front, QUIC behind a mobile NAT,
0-RTT — and what to set for each is on a page of its own:
[Deployments](deployments.md).

## You can now

- tell what the experimental label promises, and what it does not;
- choose a congestion controller, and judge it on your own path with
  `Conn.Stats()`;
- find what would lift the label:
  [Exit conditions](../reference/exit-conditions.md).
