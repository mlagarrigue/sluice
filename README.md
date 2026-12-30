<!-- Badges -->
[![Go Reference](https://pkg.go.dev/badge/github.com/mlagarrigue/sluice.svg)](https://pkg.go.dev/github.com/mlagarrigue/sluice)
[![Go](https://img.shields.io/github/go-mod/go-version/mlagarrigue/sluice)](go.mod)
[![CI](https://github.com/mlagarrigue/sluice/actions/workflows/ci.yml/badge.svg)](https://github.com/mlagarrigue/sluice/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/mlagarrigue/sluice/badges/coverage.json)](https://github.com/mlagarrigue/sluice/actions/workflows/ci.yml)
[![govulncheck](https://github.com/mlagarrigue/sluice/actions/workflows/govulncheck.yml/badge.svg)](https://github.com/mlagarrigue/sluice/actions/workflows/govulncheck.yml)
[![Release](https://img.shields.io/github/v/release/mlagarrigue/sluice)](https://github.com/mlagarrigue/sluice/releases)
![Status](https://img.shields.io/badge/status-unstable%20API-orange)

# Sluice

**A Go library for writing an application as what it really is: data that
flows.** Bytes arrive from the network, become a request, then a question
asked of the database, then rows, then an answer that leaves. Sluice
gives that whole journey one model — the `Stream`, a flow — and one set of
tools to process it. It depends on nothing beyond Go's standard library
and a few of the Go project's own modules, named below.

> **v0 — not used in production yet.** Everything described here exists,
> is tested and measured; but function names may still change before
> version 1. See [Status and limits](#status-and-limits).

The guides describe the `main` branch, which carries the additions grouped
for the next minor release; the last one published, v0.5.1, lacks some of
the functions cited here. Until that release, install `main`:

```sh
go get github.com/mlagarrigue/sluice@main
```

```go
s := sluice.Of(orders, sluice.DefaultBatchSize)                 // a stream from a slice
s = sluice.Filter(s, func(o Order) bool { return o.Total > 0 }) // keep only…
s = sluice.Map(s, applyDiscount)                                // transform each element

for b := range s {              // the reader sets the pace:
    for _, o := range b.Items { // the source produces only what is asked of it
        // ...
    }
}
```

## Motivation

**Go made a rare bet: stay simple without giving up speed.** Rust goes
further in speed and guarantees, but at the price of a complexity most
services do not need. Sluice starts from Go's bet and refuses to undo it
with a heavy abstraction layer on top.

**We have lost sight of what our applications do.** A web application, in
the vast majority of cases, is a simple chain: bytes become a request, the
request becomes an SQL query, rows become objects, objects become bytes
again. An *ETL* (a job that extracts data, transforms it and loads it
somewhere else) is the same thing without a browser at the end. Yet each
step usually lives in a different tool — a web framework, an ORM (a layer
that turns objects into SQL), a database driver, an ETL tool — each with
its own model and its own callbacks, and boundaries between them where
throughput is lost and memory overflows.

| Domain | Read as a flow |
|---|---|
| Web | `bytes → Frame → Request → … → Response → bytes` |
| Database | `bytes → Row → Entity` |
| ETL | source → transformations → destination |

**Going one layer down has become reasonable again.** Frameworks get stacked
to avoid writing the code underneath. That code is now far cheaper to write,
read and maintain: tooling has moved the trade-off. What stays expensive is
not knowing what your own stack does when it slows down or falls over.

**A library, not a framework.** The difference: a library is something you
call; a framework calls your code and owns the main loop. Here your program
keeps its `main`, its goroutines (Go's lightweight threads), its sockets and
its lifecycle. No global registry, no mandatory initialisation, no function
to register somewhere. What Sluice provides combines with the standard
library (`net`, `crypto/tls`, `io`, `iter`), never replaces it.

**What it covers today**: serving HTTP (over `net/http`, and natively in
HTTP/1.1, /2 and /3), reading and writing PostgreSQL (by speaking its
protocol directly, with COPY — its bulk transfer command — for bulk loads), Redis,
the message queues of NATS JetStream, CSV and JSON Lines files, grouping simultaneous calls
into one query, transforming, joining, windowing and deduplicating
streams for ETL, and resuming a job of several hours where its process
died — with the same operators everywhere.

**Where it wants to go.** The intent is that an ordinary web application or
ETL pipeline finds here everything from the socket to the database: the
common protocols, databases and message queues, the orchestration of long
jobs. [Status and limits](#status-and-limits) says what is there and what
is missing; every addition follows the same rule: a package on top of the
core, never inside it.

**Modular.** The core knows none of its extensions. The web, HTTP/1.1, /2,
/3, QUIC, PostgreSQL, Redis, NATS and the file formats are packages built
on top; other connectors will follow the same model without touching the
core.

## How it works

### Two types, and that is the whole core

```go
type Stream[T any] iter.Seq[Batch[T]]   // a sequence of batches, which the reader pulls
type Batch[T any]  struct { Items []T } // a batch: a slice of values
```

A `Stream` is a standard Go iterator: you walk it with `for range`, you
stop it with `break`, and the stop reaches the source, which releases its
resources immediately. The `[T any]` means `T` is the type of your
elements, whichever you like.

> **In plain words: why batches?** Handling elements one by one costs a
> small fixed price per element at every stage. Handling them a thousand at
> a time amortises that price: it is paid once per thousand elements. And a
> function that can handle a thousand elements can handle one; the converse
> is false. That is the central idea, and it is measured: about twice as
> fast from two stages on, and far more for the operators that read several
> streams at once.

Everything that happens in an application — reading the network, routing,
authenticating, applying a business rule, querying the database, building
the objects, serialising — is a stage of that same model: an operator over
the stream, or, on the web path, a function over one batch: it takes a
batch of requests and returns a batch of responses. Nothing in the middle
is of another nature.

### The packages

The terms below — source, pane, demand, principal, grant, pull consumer —
are defined in the [glossary](docs/glossary.md). Every package is supported but the last
group's, which are experimental.

#### The core and its operators

| Package | Role |
|---|---|
| `sluice` | the core: `Stream`, `Batch`, `Source`, and the operators that keep nothing beyond one batch in memory between two batches |
| `sluice/join` | joins (pairing two streams by a key): they keep one side in memory |
| `sluice/window` | time windows and regrouping with a delay: they keep time |
| `sluice/parallel` | work spread over several goroutines, and the decoupling of two stages |
| `sluice/distinct` | bounded deduplication: it keeps keys |

#### Building an application

| Package | Role |
|---|---|
| `sluice/diagnostics` | errors, warnings and remedies that travel with the data without stopping the stream |
| `sluice/web` | an HTTP request's path over `net/http`: bounded reading, authentication, authorisation, clean shutdown |
| `sluice/gateway` | simultaneous calls grouped into one batch |
| `sluice/probe` | counters between stages: how many elements each let through, and, across a `parallel.Async`, which side is the slower |
| `sluice/pushdown` | the reader tells the source what it no longer needs; the PostgreSQL connector listens |
| `sluice/phase` | a job of several hours resumed where its process died: phases recorded, re-verified, one process at a time |

#### Reading and writing files

| Package | Role |
|---|---|
| `sluice/encoding/csvstream` | CSV in batches of records, over `encoding/csv`, each record bounded |
| `sluice/encoding/jsonl` | JSON Lines in batches of values, over `encoding/json`, each line bounded |

#### Talking to servers and to HTTP clients

| Package | Role |
|---|---|
| `sluice/database/postgres` | PostgreSQL by speaking its protocol: `= ANY($1)` (one query for N keys), COPY |
| `sluice/database/postgres/pgtype` | the binary codecs: a Go value to PostgreSQL's representation and back, no connection needed |
| `sluice/database/redis` | Redis and Valkey, its open-source fork, over RESP2, the protocol both speak: a batch of commands in one round trip |
| `sluice/messaging/nats` | JetStream, the part of the NATS messaging server that keeps messages: a pull consumer read in batches, each message acknowledged by the code that handled it |
| `cmd/sluicegen` | generates the code that turns rows into structs |
| `sluice/net/httpstream` | HTTP/1.1, /2, /3 as stream stages |
| `sluice/web/stream` | the request path for the native transport |

#### Experimental

| Package | Role |
|---|---|
| `sluice/net/quic` · `net/quic/udp` | QUIC version 1 (RFC 9000/9001/9002) and its UDP socket |

> **In plain words: "experimental".** The code exists, is tested and
> measured, but nothing promises it will keep this shape. It is crossed
> every Sunday with other implementations on a test bench, never yet on a
> real network with real clients. The
> [Experimental](docs/guide/experimental.md) guide says exactly what is
> promised and what is not.

## What it does well

Three common situations, what usually happens, and what Sluice changes.

### 1. Many requests, few connections

Each HTTP request that needs a row from the database usually makes its own
SQL query. Under load that is as many *round trips* (a question asked of the
database and its answer, one network journey) as requests, and the
*connection pool* (the reserve of open connections to the database)
saturates.

```mermaid
flowchart LR
    subgraph H["Usually"]
        direction LR
        R1[request 1] --> Q1[SQL 1] --> D1[(Postgres)]
        R2[request 2] --> Q2[SQL 2] --> D1
        R3[request …64] --> Q3[SQL …64] --> D1
    end
    subgraph S["With Sluice"]
        direction LR
        T1[request 1] --> G[gateway<br/>one batch]
        T2[request 2] --> G
        T3[request …64] --> G
        G --> Q[1 SQL<br/>= ANY] --> D2[(Postgres)]
    end
```

Requests that arrive together leave together, as one query whose parameter
holds every key (`WHERE id = ANY($1)`). The code that handles one
request does not change. **64 requests, 1 connection, <!-- figure: BenchmarkWebDBSluiceOneConn -->898 µs<!-- /figure -->** — against
<!-- figure: BenchmarkWebDBPgxOneConn -->12.9 ms<!-- /figure --> for pgx (the reference PostgreSQL driver in Go) on one connection,
and <!-- figure: BenchmarkWebDBPgxPool64 -->1.28 ms<!-- /figure --> for pgx on a pool of 64 connections, one per request
([measured](docs/benchmarks.md#the-gateway-with-a-database-behind-it) on one laptop under WSL2, session of 2026-08-21).
→ [`example/orders`](example/orders), run by
`go test ./example/orders -run TestIntegration -v` against the PostgreSQL the
[`SLUICE_PG` variables](docs/guide/postgres.md#running-the-examples-against-a-server)
name (the test skips without one).

### 2. A large result, constant memory

Usually the whole result is loaded, then sent: memory grows with the size of
the response, and the client waits for the read to finish before receiving
the first byte.

```mermaid
flowchart LR
    DB[(Postgres)] -- one batch --> P[pipeline] -- one batch --> C[client]
    C -. "ready for more" .-> P -. "next batch" .-> DB
```

With Sluice the result flows batch by batch, and the client pulls: the
database is read at the pace the client consumes, memory stays the size of
one batch, and if the client leaves, the read stops. *(Native streamed
responses too, over `net/httpstream`.)*

### 3. A stream that never ends

A continuous job — events, logs, ingestion — usually dies of an *OOM* ("out
of memory": the system kills the process that exhausted memory) the day a
deduplication or a window keeps more state than planned.

With Sluice every stage that keeps something in memory takes its
**bound** (its limit) as a required parameter, and says what to do when it
is reached: drop the oldest, drop the newest, or fail loudly. Unbounded
state cannot be written.

## Philosophy

**If I can handle N elements, I can handle 1.** The converse is false. Every
function receives a batch, never a lone element. It costs a little shape up
front and pays everywhere after: merging two streams batch by batch costs a
fraction of a nanosecond per element where an element-wise merge costs
tens, and a single request can join a batch of 64 without the function that
handles it changing.

The other rules follow:

- **Bounded memory** — an operator that retains something takes its bound
  as a parameter, with no default; a transport setting has a default its
  documentation states, and zero picks it.
- **Loud failure** — a silently wrong answer is worse than a crash; an
  overflow raises a diagnostic and a visible counter, never an OOM.
- **Immediate release** — a `break` frees the source at once; it is a tested
  invariant, not a convention.
- **Dependencies by decision** — today the standard library plus
  `golang.org/x/crypto`, for an encryption algorithm `crypto/tls` uses without
  exposing it, the `golang.org/x/sys` it brings, and `golang.org/x/text`, for
  the Unicode normalisation of a PostgreSQL password. Continuous integration
  refuses any module that no recorded decision admitted.
- **Measured, not asserted** — every performance figure has a benchmark and a
  denominator. And never a global "X% faster": a comparison says what it
  compares, in which situation, and where it loses.

**Leaving.** What you would rewrite to stop using it is small, and named. A
`Stream[T]` is an `iter.Seq[Batch[T]]`: an ordinary range-over-func, which
a `for range` reads and a loop over `b.Items` flattens. A `Source` is a
stream and the error to check after it (`NewSource(stream, errFn)`), the
`(iter.Seq, func() error)` pair of any standard iterator. The PostgreSQL
connector speaks the wire protocol without `database/sql`: the queries stay
SQL that `database/sql` or pgx take as they are, and only the grouping into
batches is yours to rewrite. The HTTP and QUIC transports serve behind a
`net.Listener` or a `net.PacketConn`, like any other server.

## Comparison

Against what Go developers already use, measured on the same machine:

| Compared… | Result |
|---|---|
| serving one HTTP request, against `net/http`, `gin`, `echo`, `chi` | **parity** |
| one PostgreSQL read, against `pgx` | **parity** |
| 64 concurrent requests to PostgreSQL | **same speed with 1 connection instead of 64** |

Sluice is not faster per request: it does the same work with far fewer
connections. Detail and method: [measurements](docs/benchmarks.md). The
comparisons against other libraries come from a separate module,
`benchmarks/`, nested in this repository: it depends on this one and never
the reverse, so none of them enters this module's dependencies.

**No comparison with other languages or approaches is published**; the
apparatus that would produce one is in `comparison/`.

## Status and limits

- **Nothing has run in production**, and the v0 API will change.
- **net/httpstream is supported — outside the experimental label and
  under the compatibility promise — and fuzzed in CI without
  a public corpus; it has neither run in production nor had an outside
  security review.**
- **Three servers and two file formats**: PostgreSQL — SCRAM-SHA-256 (password
  authentication that never sends the password), cleartext and trust
  authentication; codecs for the common types, their arrays, ranges and
  composites — Redis or Valkey over RESP2, NATS JetStream; CSV and JSON Lines.
  Other systems have no connector yet.
- **QUIC is experimental**: crossed every Sunday with the other
  implementations of the QUIC Interop Runner, each case judged against a
  written record ([the detail](docs/reference/protocol-positions.md#the-interop-runner-in-detail)),
  with no external cryptographic review; HTTP/3 runs over it.
- **A long job resumes by phase, not by element**: `phase` restarts it at
  the first phase not finished, and skips a finished one only when its
  `Verify`, the check you give it, passes; a phase cut in its middle starts
  again from its beginning ([long jobs](docs/guide/long-jobs.md)).
- **Developed with AI coding assistants.** The maintainer directs and
  reviews every change, and each one passes the same tests, CI and
  benchmark gate as code written by hand. This statement is voluntary: no
  rule requires it, and no contributor has to use such tools.

The detail: [limits](docs/guide/limits.md).

## Repository layout

```
sluice/                 the core: Stream, Batch, Source, stateless operators
├── join/ window/       operators grouped by what they keep in memory
│   parallel/ distinct/
├── diagnostics/        diagnostics carried by the stream
├── web/                request path over net/http · web/stream: native
├── gateway/            simultaneous calls grouped
├── phase/              long jobs resumed where their process died
├── database/           connectors: postgres/ · redis/ (Redis and Valkey)
├── messaging/nats/     NATS JetStream connector
├── encoding/           files in batches: csvstream/ (CSV) · jsonl/ (JSON Lines)
├── net/httpstream/     native HTTP/1.1, /2, /3
├── net/quic/           QUIC v1 (experimental)
├── pushdown/ probe/    upstream demand · instrumentation
├── cmd/sluicegen/      generator of hydration code
├── example/            orders (supported path) · vertical (native path) · csvcopy · settings
├── internal/           shared machinery, measurement harness, wire protocol
├── interop/            confrontation with other implementations (own module)
├── benchmarks/         measurements against other libraries (own module)
├── comparison/         the comparison study's apparatus
├── audit/              what a host, an image or a binary is set to (own module)
├── scripts/            checks, interop runs, PostgreSQL test setups
└── docs/               guides, architecture, decisions, measurements
```

## Documentation

Everything starts at [docs/README.md](docs/README.md), organised by what
you want to do: getting started, building, understanding the choices,
contributing. If you are new, start with
[Getting started](docs/guide/getting-started.md): twenty minutes, no
prerequisite beyond Go. The API reference is the godoc, on
[pkg.go.dev](https://pkg.go.dev/github.com/mlagarrigue/sluice), with a
runnable example per operator. The complete examples:

- [`example/orders`](example/orders): the supported vertical against a real
  PostgreSQL (`go test ./example/orders -run TestIntegration -v`);
- [`example/vertical`](example/vertical): the same over the native transport
  (`go test ./example/vertical -run TestVerticalEndToEnd -v`);
- [`example/csvcopy`](example/csvcopy): a CSV file loaded into PostgreSQL by
  COPY, whole or not at all (`go test ./example/csvcopy -v`);
- [`example/settings`](example/settings): a deployment's settings read from
  its environment, a bad value refused before a socket is opened.

The first three take their PostgreSQL from the
[`SLUICE_PG` variables](docs/guide/postgres.md#running-the-examples-against-a-server)
and skip without one.

Inspired by the Volcano model, MonetDB/X100, Akka Streams, Flink, and the
FHIR and SARIF diagnostic models — sources cited in the architecture.

Licensed under [Apache 2.0](LICENSE).

## Links

- [Documentation](docs/README.md)
- [Benchmarks](docs/benchmarks.md)
- [Migration guide](docs/migration.md)
- [Changelog](CHANGELOG.md)
