# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Report it privately through
[GitHub Security Advisories](https://github.com/mlagarrigue/sluice/security/advisories/new).
That channel is private until an advisory is published, so a fix can be prepared
before the problem is known.

Please include what the issue is, how to reproduce it, and what an attacker
could achieve with it. A failing test or a short program is worth more than a
description.

You should get an acknowledgement within a week. If a report is accepted, you
will be credited in the advisory unless you ask otherwise.

## Supported versions

**Today, in v0:** the latest tagged minor is supported, and a fix ships as a
patch of it. A v0 minor may break the API; the
[migration guide](docs/migration.md) says what to write instead.

**From v1.0.0:**

- the latest minor receives every fix, as a patch;
- the previous minor receives security fixes for three months after its
  successor ships, as patches too; after that, the answer to a security
  problem is to move to the latest minor, which broke nothing
  ([ADR 0020](docs/design/adr/0020-compatibility.md));
- the Go versions covered are the ones CI builds: the floor in `go.mod` and
  the latest stable release. A fix does not raise the floor; raising it is
  a commit of its own, announced in the CHANGELOG;
- the experimental packages (`net/quic` and `net/quic/udp` today) are fixed
  in the latest minor only, and a fix there may change their API, announced
  with a `!` like any break of those packages. The same holds for the
  experimental symbols of stable packages — HTTP/3's entry points in
  `net/httpstream` and `web/stream`, and `gateway.Partitions` —, listed with
  what would lift the label in the
  [exit conditions](docs/reference/exit-conditions.md#experimental-symbols-of-stable-packages).

A version published by mistake, or made dangerous by a defect, is withdrawn
with the `retract` directive in `go.mod`.

## What counts as a vulnerability here

Sluice is a library, not a service, so the threat model is what a caller
can be made to suffer by data it does not control. The architecture states
fourteen security guarantees as testable properties, each naming the test
that checks it
([Security — verifiable properties](docs/design/architecture.md#security--verifiable-properties)). A
reproducible breach of any of them is a vulnerability, in particular:

- **unbounded allocation** driven by input, where the specification promises a
  bound — memory exhaustion from a stream the caller did not size
- **a panic crossing a public boundary**, which turns a data problem into a
  process crash — excepting the documented sentinel panics (`ErrUnsorted`,
  `ErrOverflow` under `Fail`, the two `Split` sentinels and
  `parallel.ErrState`), which are the stated
  contract and are what `Try` exists to catch at the boundary, and the two
  programming errors `database/postgres` documents, which `Try` lets
  through: `ErrRowRetained`, a row read after its batch, and `IndexError`, a
  value read outside the rows or the columns
- **goroutine leaks**, or an `iter.Pull` whose `stop` is never reached
- **internal detail leaking to a client** through an error path
- **silently wrong results** — a join or filter that drops or duplicates data
  without raising anything

That last one matters as much as the others. A wrong answer nobody notices is
worse than a crash.

## Scope

Out of scope: the devcontainer, CI workflows, and anything under
`internal/bench` or `internal/dgram` (an in-memory packet pair imported only by
tests). These are development tooling and never reach a user's binary.

## Dependencies

Every production dependency is a recorded decision (ADR 0002). Today there
are two direct ones, both maintained by the Go team, and one the first brings
with it. `golang.org/x/crypto` is used for
the ChaCha20-Poly1305 packet protection the QUIC transport needs
(`crypto/tls` negotiates the suite but does not export the cipher); it
brings `golang.org/x/sys/cpu` with it for CPU feature detection.
`golang.org/x/text/unicode/norm` normalises a PostgreSQL password (SASLprep,
RFC 4013), imported by `database/postgres` alone. All are pinned in
`go.sum`, scanned by `govulncheck` in CI and tracked by Dependabot. CI fails
if a module outside the recorded list appears in the graph, so the supply
chain to audit is that list and the standard library.

## The EU Cyber Resilience Act

The Cyber Resilience Act (Regulation (EU) 2024/2847, the "CRA") sets security
requirements for software sold or supplied in the European Union in the course
of a commercial activity. Sluice is free software, published by an individual,
with no price, no paid support and no service: it is supplied outside any
commercial activity, so the CRA does not treat it as a product placed on the
market, and its publisher is neither its manufacturer nor its steward
(Article 3, recital 18).

A manufacturer that builds sluice into a product it places on the market
answers for that component under the CRA. What this page describes helps it
do so: a private reporting channel, an acknowledgement within a week, fixes
shipped as patch releases, a written support period, `govulncheck` in CI and
a dependency graph held to a decided list. Should sluice ever be supplied in
the course of a commercial activity, this section changes first.
