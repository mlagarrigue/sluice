# Exit conditions

What each experimental package, and each experimental symbol of a stable
package, must prove to leave the label, and where it stands.
[Limits](../guide/limits.md) says what is missing; this page says what
would make the label go.

## Experimental: the exit conditions

These packages leave the label only by meeting these conditions; they stay
in the module ([ADR 0021](../design/adr/0021-net-quic-stays.md)). One
bullet per package, each condition in it checkable:

- **`net/quic/udp`**: it leaves with `net/quic`, not before. Its options
  are the socket half of the transport and are judged by the same passes;
  the `test-udp` job already runs it on Windows, macOS and Linux ARM.
  Checked by: `net/quic`'s conditions met, and `test-udp` green on the
  commit that lifts the label.
- **`net/quic`**: three conditions, each checked on its own.
  - *Interop*: the *QUIC Interop Runner*'s weekly workflow green, not a
    pass started by hand, with `interop/expected-results.json` unchanged:
    every case against quic-go and ngtcp2, each direction, passing or
    failing for its written cause. Where the weekly passes stand:
    [the interop runner in detail](protocol-positions.md#the-interop-runner-in-detail).
  - *Review*: an external review of the handshake and key handling,
    linked from `SECURITY.md`. Not done.
  - *Measurement*: throughput and latency against a real third-party
    client, over a network between two machines, in
    [Benchmarks](../benchmarks.md#http2-and-http3-from-a-real-client)
    with date and machines. Missing: see
    [Measurements: what is missing](../guide/limits.md#measurements-what-is-missing).

What `net/quic` does today, and within which bounds — the limits it keeps
whichever way the conditions go — is in the QUIC reference,
[Limits it keeps](quic.md#limits-it-keeps).

## Experimental symbols of stable packages

These symbols carry the label alone, in a package that does not
([ADR 0020](../design/adr/0020-compatibility.md)). One bullet per group:

- **HTTP/3's entry points** — `httpstream.ServeH3Conn`,
  `httpstream.Server.ServeQUIC` and `httpstream.Config.QUICConfig`,
  `stream.ServeH3`, `stream.ServeTLSAndH3` and `stream.H3`: they leave with
  `net/quic`, not before, since they run over it.
  Checked by: `net/quic`'s conditions met.
- **`gateway.Partitions`**: one condition.
  - *Measurement*: when it pays, in [Benchmarks](../benchmarks.md) with
    date and machine. That is, against a PostgreSQL server, the latency of
    a batch served with one query per distinct key, as `Partitions` groups
    it, beside that of the same calls served one by one, for several numbers
    of distinct keys in the batch: the table says up to how many the
    grouping wins. Missing: only its own cost is measured
    ([partitioning by principal](../benchmarks.md#partitioning-by-principal)).
