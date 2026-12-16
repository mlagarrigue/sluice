# Measurements

What the library costs, measured: the ceiling every operator is held to and
what each one spends against it, then the HTTP servers from a real client,
the QUIC transport on an emulated path, and the PostgreSQL connector against
pgx. Every performance figure in the repository has a benchmark here and a
denominator, and the page says why a figure taken alone is worth nothing on
the machine that produced it.

How the page is kept: `internal/bench/scripts/consolidate.sh` regenerates
the tables between `consolidate` markers, under [Measured in one
session](#measured-in-one-session), and rewrites nothing else; every other
line is edited by hand, and a measurement above that section carries its own
date. The figures the README quotes are copied from those
tables by `internal/bench/scripts/readme-figures.sh`, and a test refuses a
README figure that differs, to the character, from the median of its row.

## Contents

- [Reading the tables](#reading-the-tables)
- [The ceiling and the budget](#the-ceiling-and-the-budget)
- [The architecture's figures](#the-architectures-figures)
  - [The designs turned down](#the-designs-turned-down)
- [Measuring on a laptop](#measuring-on-a-laptop)
- [Not yet measured](#not-yet-measured)
- [HTTP/2 and HTTP/3, from a real client](#http2-and-http3-from-a-real-client)
  - [The cost of a batch](#the-cost-of-a-batch)
  - [A request over HTTP/2 rather than
    HTTP/1.1](#a-request-over-http2-rather-than-http11)
  - [Why `bulk` is slower over HTTP/3](#why-bulk-is-slower-over-http3)
  - [Batching the datagrams](#batching-the-datagrams)
  - [The same batching on Windows](#the-same-batching-on-windows)
  - [Where the rest goes](#where-the-rest-goes)
  - [The system call, out of the connection's
    lock](#the-system-call-out-of-the-connections-lock)
  - [One datagram per exchange](#one-datagram-per-exchange)
  - [First and last byte](#first-and-last-byte)
  - [What a batch size decides](#what-a-batch-size-decides)
- [Web pipeline, from a real client](#web-pipeline-from-a-real-client)
- [Request bodies, whole or streamed](#request-bodies-whole-or-streamed)
- [Authentication, in a request](#authentication-in-a-request)
- [Arrays, one way to write them](#arrays-one-way-to-write-them)
- [Two changes read as noise, paired](#two-changes-read-as-noise-paired)
- [A streamed HTTP/2 response on a goroutine of its own](#a-streamed-http2-response-on-a-goroutine-of-its-own)
- [A net/http handler on the native transport](#a-nethttp-handler-on-the-native-transport)
- [HTTP/3 without a socket](#http3-without-a-socket)
- [HTTP/1.1, watching for a client that leaves](#http11-watching-for-a-client-that-leaves)
- [HTTP/1.1, a batch larger than the buffer kept](#http11-a-batch-larger-than-the-buffer-kept)
- [QUIC, on an emulated path](#quic-on-an-emulated-path)
  - [NewReno, the default](#newreno-the-default)
  - [CUBIC](#cubic)
  - [HyStart++](#hystart)
  - [BBR](#bbr)
  - [BBR with ECN](#bbr-with-ecn)
  - [The gates, one per controller](#the-gates-one-per-controller)
- [A QUIC socket in a burst](#a-quic-socket-in-a-burst)
- [Stream deadlines that mature one by one](#stream-deadlines-that-mature-one-by-one)
- [Credit a byte at a time](#credit-a-byte-at-a-time)
- [A pool lend, looking at the idle connection](#a-pool-lend-looking-at-the-idle-connection)
- [Redis, a batch against one command at a time](#redis-a-batch-against-one-command-at-a-time)
- [Joins and hydration, in isolation](#joins-and-hydration-in-isolation)
- [Measured in one session](#measured-in-one-session)
  - [Conditions](#conditions)
  - [Connector, against pgx / lib/pq / database/sql](#connector-against-pgx--libpq--databasesql)
  - [Remote reads](#remote-reads)
  - [Codec, in isolation](#codec-in-isolation)
  - [Web pipeline, in process](#web-pipeline-in-process)
  - [Web pipeline, over a socket](#web-pipeline-over-a-socket)
  - [The gateway, with a database behind it](#the-gateway-with-a-database-behind-it)
  - [Partitioning by principal](#partitioning-by-principal)
  - [Statement cache](#statement-cache)
  - [Paired verdicts](#paired-verdicts)

## Reading the tables

- **The columns.** One *op* is one run of what the benchmark measures, named
  in the text beside the table. `B/op` is the memory allocated on the heap
  per op, in bytes, and `allocs/op` the number of allocations it took: zero
  means the garbage collector has nothing to do.
- **×N is a ratio**: the row's time over its reference's, the ceiling below
  unless the text names another. A cost of ×2 is twice the time; a gain of
  ×2, or "×2 faster", is half of it.
- **Read ratios, not absolutes.** Nanoseconds do not transfer between
  sessions or machines; ratios within a session do.
- **The spread** says how far apart a row's runs fall, in one of two forms
  its column shows: two figures (`8,063–8,395`), the fastest and the slowest
  run; or a ±. In the tables of [QUIC, on an emulated
  path](#quic-on-an-emulated-path), ±5% means that the run farthest from the
  median is 5% away from it; in every other table, that the slowest and the
  fastest are 5% of the median apart, as `consolidate.sh` computes it. A ±
  **above 15% is flagged `**`**, and the row must not be quoted; two figures
  carry no flag, the range speaks for itself.
- **Prefer the paired verdicts** at the end of the document to any single
  row above them: a row is an order that invites ranking; the sign test (how
  often one side wins when the two run in turn) says
  which differences survive interleaving.
- **A figure without its row is not quoted.** The README quotes only figures
  present here, and a test checks it.

## The ceiling and the budget

**A native `for range` loop over `[]int64`: 0.219 ns per element, zero
allocations** ([measured](#the-architectures-figures)). That is the ceiling;
every measurement of the core is expressed as a multiple of it. A core
operator has a budget of **about 1.5 ns per stage per element**;
`TestStageBudget` in `internal/bench` guards it in CI, with a tolerance.

The batch is what makes that budget reachable. Measured: a batched pipeline
is ~2× faster than an element-wise one for the same useful work from two
stages on, and the gap reaches ×180 for the operators that must pull from
several streams at once, because `iter.Pull` costs 53.3 ns per value pulled
— a coroutine and a context switch — and at batch grain that cost is paid
once per thousand elements. The batch-size plateau starts at 8 elements and
stays flat up to a million; 1024 by default is safe, not critical.

## The architecture's figures

The figures [the architecture](design/architecture.md) quotes for its
decisions, each from the benchmark named beside it. Six runs of one second,
median, 2026-10-23, go1.26.9, 15 cores, under WSL2, not pinned. Each table
counts in the unit its header names; its [spread](#reading-the-tables) is
the fastest and slowest of the six runs.

Per element, over 1,048,576 `int64` (`internal/bench`). `BaselineLoop` is
the ceiling, a native `for range`; `SeqStages/stages=0` is the same traversal
pushed through an `iter.Seq`; the two `MergeTwoStreams` rows merge two halves
by `iter.Pull`, one value or one batch of 1024 at a time.

| benchmark | ns per element | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkBaselineLoop` | 0.219 | 0.215–0.222 | 0 | 0 |
| `BenchmarkSeqStages/stages=0` | 1.05 | 1.03–1.05 | 72 | 3 |
| `BenchmarkPullPerElement` | 53.3 | 52.9–58.9 | 267 | 7 |
| `BenchmarkPullPerBatch` | 0.299 | 0.293–0.300 | 272 | 7 |
| `BenchmarkMergeTwoStreams/element` | 53.2 | 53.0–53.7 | 559 | 14 |
| `BenchmarkMergeTwoStreams/batch1024` | 0.295 | 0.291–0.300 | 544 | 14 |
| `BenchmarkMergeOperator` | 0.305 | 0.300–0.327 | 568 | 16 |
| `BenchmarkMergeOperatorEight` | 0.349 | 0.319–0.392 | 2,305 | 57 |
| `BenchmarkWindowWide` | 5.43 | 5.32–5.67 | 8,413,960 | 1,038 |

Pulling one value at a time costs ×243 the ceiling (53.3 against 0.219 ns per
element); pulling a batch of 1024, ×1.4.

The operators' own documentation quotes the figures below, from one more set
of runs by the same method: six runs of one second, median, 2026-11-03,
go1.26.9, under WSL2, pinned to one core. `BaselineLoop`, run beside them,
came within 4% of the table above. `Fragmented` feeds batches of 8 elements;
`WindowNarrow` closes a window every 8 elements.

| benchmark | ns per element | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkBaselineLoop` | 0.226 | 0.222–0.236 | 0 | 0 |
| `BenchmarkCoalescePassThrough` | 0.238 | 0.236–0.251 | 0 | 0 |
| `BenchmarkCoalesceFragmented` | 0.640 | 0.632–0.659 | 8,192 | 1 |
| `BenchmarkCoalesceWithinPassThrough` | 0.727 | 0.709–0.733 | 25,664 | 21 |
| `BenchmarkCoalesceWithinFragmented` | 36.9 | 36.7–39.8 | 9,408 | 21 |
| `BenchmarkSplitPartition` | 0.196 | 0.191–0.219 | 8,752 | 1,039 |
| `BenchmarkSplitBroadcast` | 0.671 | 0.656–0.674 | 17,344 | 1,047 |
| `BenchmarkZipLongest` | 2.20 | 2.18–2.34 | 25,304 | 20 |
| `BenchmarkWindowNarrow` | 8.93 | 8.79–9.33 | 8,388,813 | 131,076 |

`BenchmarkPathHasPrefix` (`diagnostics`, `internal/bench`): 3.01 ns per call,
2.99–3.11, no allocation.

The joins, the interval join among them, are in
[Joins and hydration, in isolation](#joins-and-hydration-in-isolation), measured in one set
of runs.

Per row, six columns decoded into a struct (`database/postgres`), over a
batch of 1,024 rows or of one.

| benchmark | ns per row | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkHydrateRowMajor` | 29.6 | 29.1–30.5 | 15,584 | 1,024 |
| `BenchmarkHydrateReflect` | 56.7 | 56.2–59.3 | 15,608 | 1,025 |
| `BenchmarkHydrateReflectBoxed` | 187.5 | 185.4–190.5 | 163,764 | 8,192 |
| `BenchmarkHydrateColumnar` | 36.7 | 36.1–36.9 | 15,589 | 1,024 |
| `BenchmarkHydrateRowMajorBatchOne` | 26.1 | 25.9–26.4 | 8 | 1 |
| `BenchmarkHydrateColumnarBatchOne` | 40.5 | 39.8–42.0 | 8 | 1 |

Reflection costs ×1.9 the hydration written by hand (56.7 against 29.6 ns per
row), and ×6.3 when every field is boxed through `reflect.Value.Interface`
(187.5).

Per call: one request through the six steps of the
[request path](design/architecture.md#the-request-path), written by hand,
through a pipeline built per request, or through one built once
(`internal/bench`); the first `Add` to a diagnostics collector, and an `Add`
past its ceiling.

| benchmark | ns per call | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkWebHandwritten` | 1.98 | 1.95–2.02 | 0 | 0 |
| `BenchmarkWebBatchOne` | 280 | 277–288 | 368 | 13 |
| `BenchmarkWebBatchOneReused` | 142 | 140–147 | 128 | 6 |
| `BenchmarkDiagnosticsFirstAdd` | 553 | 512–584 | 2,048 | 1 |
| `BenchmarkDiagnosticsOverCeiling` | 1.24 | 1.24–1.25 | 0 | 0 |

A pipeline built per request costs ×141 the same six steps written by hand
(280 against 1.98 ns per call).

Per run of a whole pipeline. The four `Scan` rows read a simulated table
through [`pushdown`](design/architecture.md#enriched-stop-signal--pushdown) with no demand, with one
that never changes, and with a consumer that skips ahead, publishing its
position or not (`pushdown`). The four `Parallel` rows run 65,536 elements
through `parallel.Ordered` with one worker or four, on an `f` that does
about 34 µs of work per batch or only passes its batch through
(`internal/bench`).

| benchmark | µs per run | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkScanNoDemand` | 1,908 | 1,868–1,947 | 8,192 | 1 |
| `BenchmarkScanQuietDemand` | 1,868 | 1,854–1,936 | 8,192 | 1 |
| `BenchmarkScanSkipAheadControl` | 445 | 441–452 | 8,192 | 1 |
| `BenchmarkScanSkipAhead` | 64.4 | 63.2–66.9 | 9,344 | 138 |
| `BenchmarkParallelSerialBaseline` | 2,160 | 2,131–2,229 | 524,430 | 69 |
| `BenchmarkParallelHeavyWork` | 2,051 | 2,003–2,172 | 558,552 | 92 |
| `BenchmarkParallelTrivialSerial` | 16.0 | 15.9–16.1 | 136 | 5 |
| `BenchmarkParallelTrivialWork` | 56.6 | 55.4–58.0 | 34,247 | 28 |

A consumer that skips ahead runs the scan ×6.9 faster than the same consumer
decoding what it discards (64.4 against 445 µs).

`parallel.Async` between a producer and a consumer doing equal work overlaps
them: 3,673 µs per run against 6,766 for the serial chain, ×1.84 of an ideal
×2 (`BenchmarkAsyncOverlap` against `BenchmarkAsyncOverlapSerial`,
`internal/bench`, six runs of one second, medians, 2026-10-28).

Where four workers start to pay: `BenchmarkParallelWorkSize` (2026-10-23,
`07a1d3b`) runs the same 65,536 elements with the work per element doubled
from one row to the next, one worker against `parallel.Ordered` and
`parallel.Unordered` on four (`internal/bench`, six runs of one second,
medians). The work per batch is the serial run divided by its 64 batches; a
gain is the serial run divided by the parallel one.

| rounds | work per batch, µs | serial, µs per run | `Ordered` ×4, µs per run | `Unordered` ×4, µs per run | `Ordered` gain | `Unordered` gain |
|---|---|---|---|---|---|---|
| 64 | 34 | 2,148 | 2,063 | 1,356 | ×1.04 | ×1.58 |
| 128 | 83 | 5,328 | 3,131 | 2,275 | ×1.70 | ×2.34 |
| 256 | 192 | 12,307 | 5,139 | 4,432 | ×2.39 | ×2.78 |
| 512 | 404 | 25,868 | 9,693 | 8,473 | ×2.67 | ×3.05 |
| 1024 | 850 | 54,390 | 18,487 | 17,076 | ×2.94 | ×3.19 |

Skewed work, and the state a worker keeps. The three `Skewed` rows run work
whose cost varies 8× from one batch to the next through one worker, then
through `parallel.Ordered` and `parallel.Unordered` on four.
`ParallelFreshScratch` allocates a workspace for every batch;
`ParallelInitReusedScratch` keeps one per worker, as
`parallel.OrderedWithState` does (`internal/bench`). Six runs of one second,
median, 2026-11-03, go1.26.9, 15 cores, under WSL2, not pinned, on mains
power with a background load of about two cores.

| benchmark | µs per run | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkParallelSkewedSerial` | 8,302 | 8,232–9,307 | 1,048,725 | 70 |
| `BenchmarkParallelSkewed` | 8,223 | 8,063–8,395 | 1,082,940 | 93 |
| `BenchmarkParallelUnorderedSkewed` | 3,465 | 3,400–3,595 | 1,124,223 | 98 |
| `BenchmarkParallelFreshScratch` | 667 | 647–683 | 1,082,902 | 156 |
| `BenchmarkParallelInitReusedScratch` | 440 | 428–468 | 591,596 | 104 |

On skewed work, ordered fan-out gains ×1.01 over serial and unordered
×2.40. A workspace kept per worker costs 34% less time and 45% less memory
than one allocated per batch.

A filter that keeps one element in 100, followed by a map, over 1,048,576
`int64` (`BenchmarkSelectiveFilter`, same runs): 2.03 ns per element element
by element (1.97–2.18), 0.513 by batches of 1024 left sparse, without
`Coalesce` (0.508–0.545), neither allocating per element — the batch ×3.95
faster.

### The designs turned down

Five decisions of the architecture compare the shape kept with one it
turned down. Each benchmark mirrors the rejected shape in a few lines beside
the kept one, so the comparison can be run again without the library
carrying it. Six runs of one second, median, 2026-10-28, go1.26.9, 15
cores, under WSL2, not pinned.

Per element. `BatchContext` runs four map stages over 1,048,576 `int64` in
batches of 1024: the batch as it is (`items`), with a `context.Context`
carried in it (`ctx`, 24 bytes to 40), and with that context checked by each
stage on each batch (`ctx-checked`). `JoinTableShape` builds a table of
65,536 distinct keys and probes each once, as a flat value slice with an
`int32` chain (`chain`, the shape `join` keeps) and as a `map[K][]B`
(`slice-per-key`). `ParallelInputCopy` is the copy `parallel` makes of each
input batch, alone, into one reused buffer (`internal/bench`).

| benchmark | ns per element | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkBatchContext/items` | 4.55 | 4.43–4.61 | 328 | 11 |
| `BenchmarkBatchContext/ctx` | 4.50 | 4.45–4.62 | 472 | 11 |
| `BenchmarkBatchContext/ctx-checked` | 4.52 | 4.48–4.59 | 472 | 11 |
| `BenchmarkJoinTableShape/chain` | 86.8 | 82.1–108.1 | 8,415,152 | 583 |
| `BenchmarkJoinTableShape/slice-per-key` | 128.1 | 121.6–133.7 | 11,016,472 | 66,066 |
| `BenchmarkParallelInputCopy` | 0.0512 | 0.0509–0.0514 | 0 | 0 |

A context in the batch costs nothing measurable, checked or not: the three
rows are within 1% of each other and inside each other's spread. A slice per
key costs ×1.48 the time and ×113 the allocations of the chain. The input
copy of `parallel` is 3% of the ~1.5 ns per-stage budget.

Per call. `DiagnosticReceiver` builds the example of `NewDiagnostic`'s
documentation from a template — a message, then an origin — through the
`With` methods, which take and return the struct by value (`value`), and
through setters on a pointer to one copy of the template (`pointer`).

| benchmark | ns per call | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkDiagnosticReceiver/value` | 7.70 | 7.65–8.48 | 0 | 0 |
| `BenchmarkDiagnosticReceiver/pointer` | 4.68 | 4.66–4.79 | 0 | 0 |

The value receiver costs ×1.65 the pointer one: 3 ns per diagnostic built,
neither allocating.

Per run. `ScanTake` is the core `sluice.Take` of 2,048 rows over the
[`pushdown`](design/architecture.md#enriched-stop-signal--pushdown)
benchmarks' scan; `ScanTakePublished` is the same count taken by a `Take`
that publishes what it still wants to a `Demand` after each batch, over a
scan that reads it (`pushdown`).

| benchmark | µs per run | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkScanTake` | 9.80 | 9.56–10.29 | 8,192 | 1 |
| `BenchmarkScanTakePublished` | 10.27 | 9.81–11.06 | 8,256 | 2 |

Publishing the count saves nothing: the scan decodes the same two pages
either way, and the publishing `Take` came out 5% slower, inside the two
rows' spreads.

## Measuring on a laptop

The figures are taken on a laptop under WSL2, in a devcontainer. That is not
the machine a benchmark wants, and the protocol exists because of it.

**The noise is larger than most changes worth making.** The decisive test
is the null experiment: run the *same binary* on both sides of an A/B
comparison. Any difference it reports is fabricated. Under a sequential
median-of-medians, the same binary "compared" to itself at −14%, +13%, +21%
depending on the benchmark. **A single-run comparison resolves nothing below
~15%.**

**The usual fixes do not work here.** `cpufreq` does not exist under WSL2:
Windows owns the clock, the `performance` governor is out of reach. A longer
`benchtime` makes it worse: at 3 s per iteration the pinned core heats and
drops back. `GOMAXPROCS=1` alone doubles the spread; it helps only with
pinning, where it brings the spread to 25%. The remaining floor, pinned to
one core with a warm clock, is about 40% between the fastest and the slowest
of twenty consecutive runs. That is the machine, not the code.

**What works: pair the rounds, then count wins.**
`internal/bench/scripts/compare.sh` runs both binaries back to back *within
each round*, on one pinned core, and takes the ratio *inside* the round.
Drift that moves both sides together — a clock ramp, a Windows background
task, throttling — cancels out of a ratio instead of landing on whichever
side ran first. The verdict is a **sign test** over the paired rounds: did
"after" win enough rounds that chance is no longer a credible explanation?
It assumes nothing about the noise's distribution, and one wild round cannot
swing it. Two things pairing does not cancel are alternated instead: the
order inside a round, and the path each binary starts from. The same bytes
of `BenchmarkHPACKDecode` measured 292 ns from one file name and 230 ns from
another, so each side runs from two copies under names of different
lengths, swapped every other round; an effect of one name then lands in
half the rounds, which the sign test reads as noise. Validated in both directions: the same binary on both sides reads
`noise` where raw medians showed up to +21%; a real change reads
`faster -52.7%`, 10 wins out of 10; an untouched benchmark reads `noise`.

```bash
internal/bench/scripts/compare.sh 'BenchmarkFlatMap$' 15 HEAD
```

Two limits to know. Below eleven paired rounds the test produces false
positives — an untouched `Peek` came out "faster −8.1%" at n=8 — so the
script refuses to rule under ten rounds and takes fifteen by default. And a
real gain under ~10% may still read `noise`: the test is honest about what
it does not know; raise the rounds, or accept that the finding is not
established on this hardware.

**The CI gate** (`internal/bench/scripts/gate.sh`) applies the same protocol
to every pull request against its merge base, and additionally requires a 3%
effect: the sign test controls the error rate of *one* comparison, and a
suite of twenty produces a spurious verdict about two times in three. A
benchmark lives in `internal/bench`, or it cannot be paired; an operator
added is added to the gated set, or nobody watches its regressions. It
measures only the benchmarks whose code changed: a benchmark is kept when the
diff touches a package its code reaches — its body and the helpers it calls,
read by `internal/bench/cmd/benchdeps` — or a dependency of one. Read by
file instead, a benchmark whose stages are helpers of its own file was
measured on a diff to `database/postgres` alone, and declared slower.

The test binary links every package `internal/bench` imports, so a change to
`net/quic` moves the code of all the others within the binary, and that move
alone has declared an untouched benchmark 4 to 19% slower, always in the same
direction, which the sign test takes for a regression. Both binaries are
therefore linked with every function aligned on 64 bytes
(`-ldflags=-funcalign=64`, measured 2026-10-23 on an AMD EPYC 7763 runner):
on a change that moves code and nothing else, seven benchmarks called
SLOWER by 3 to 32% became one at 4%, the same in two passes of one job, and a
15% slowdown injected into `Scan` was still SLOWER. The alignment is that of
a function's entry, not of the loops inside it, which is what the remaining
case shows. A diff that only moves one function within `database/postgres`
left the four benchmarks that depend on it at noise in two passes of one job
(2026-10-23, two different runners), and the gate measured no other.

Aligned entries still leave every address moving with the code before it:
`d4a8182`, whose diff touched `Split` alone, read `JoinTail` 5.9% slower on
the runner, the sign test unanimous, where the same pair read 3.5% faster
on a laptop. So a benchmark the gate calls SLOWER is measured again with
both binaries rebuilt at another alignment (`-funcalign=128`, which moves
every address), and fails the gate only if it is SLOWER there too: a
regression costs the same work under either layout. A slowdown injected
into `Scan` stays SLOWER under both (+50% and +50%, +19% and +15%, on a
laptop, 2026-10-28). The second pass runs only on the names the first
called SLOWER.

**Host settings that raise the floor**, none of them required: disabling
Core Performance Boost in the BIOS, which removes the clock ramp at the cost
of about 15% absolute speed; `powercfg` with `PROCTHROTTLEMIN 100` on
Windows; `autoMemoryReclaim=disabled` and `pageReporting=false` in
`.wslconfig`.

## Not yet measured

- Cache-driven sizing with several batches alive at once: the existing
  measurements cover a single `int64` stream.
- The cost of diagnostics carried per element — probably the model's
  biggest regression risk.
- `distinct.By`'s map, 90% of a saturated window: only another data
  structure moves it.
- An end-to-end round trip with a real remote client: this document's
  network figures are over loopback, and [Remote reads](#remote-reads)
  emulates the latency alone.
- The comparison with ecosystems other than Go, framed separately and
  published with its scenarios and method.

## HTTP/2 and HTTP/3, from a real client

This measures `net/httpstream` end to end over HTTP/2 and HTTP/3. The
package's micro-benchmarks measure each layer without a socket; here it is the whole
path, seen by a client that shares no code with sluice: the standard
library's HTTP/2 client (`net/http`, ALPN `h2` over TLS 1.3) and quic-go's
HTTP/3 client (`quic-go/http3`). Server and client run on the same machine,
over loopback, with one connection and requests in sequence. ns/op is the
round trip as the client sees it, from the request to the last byte of the
body; MB/s counts the bytes of the body.

There are four bodies. `plain` is a response rendered whole by the handler
(20 bytes). `stream` is three one-line batches pulled one at a time
(24 bytes). `bulk` is sixteen 4 KiB batches pulled one at a time (64 KiB),
several times the data a sender puts in flight before its first
acknowledgements come back (the congestion window), though it stays well
inside the flow-control windows (the limit the receiver announces on how
much data the sender may have in flight). `paced` is the same body as
`bulk` from a producer that pauses one millisecond before every batch after
the first, as a database reading the next rows would.

```
cd interop && go test -run xxx -bench 'H2|H3' -benchtime 3s -count 3
```

Median of three passes on 2026-10-10, on the same machine as the rest of
this document (laptop, WSL2, not pinned: a socket bench cannot be pinned),
with the batches of a streamed response gathered into one write (commit
`1ed3551`). Absolute times move from one session to the next on this machine —
`plain` over HTTP/2 read 118 µs in an earlier session, 196 µs in this one — so
only the ratios within a column compare. The column "one write per batch"
gives that earlier session, where each batch was written alone.

| benchmark | median | spread | B/op | allocs/op | one write per batch |
|---|---|---|---|---|---|
| `BenchmarkH2FromNetHTTP/plain` | 196 µs | ±9% | 5.8 KB | 56 | 118 µs |
| `BenchmarkH2FromNetHTTP/stream` | 309 µs | ±2% | 5.4 KB | 59 | 334 µs (2.8 × plain) |
| `BenchmarkH2FromNetHTTP/bulk` | 516 µs · 127 MB/s | ±2% | 5.4 KB | 78 | 1184 µs · 55 MB/s |
| `BenchmarkH3FromQuicGo/plain` | 378 µs | ±3% | 11 KB | 163 | 345 µs |
| `BenchmarkH3FromQuicGo/stream` | 406 µs | ±2% | 12 KB | 208 | 348 µs |
| `BenchmarkH3FromQuicGo/bulk` | 1179 µs · 56 MB/s | ±2% | 120 KB | 860 | 1053 µs · 62 MB/s |

B/op and allocs/op count both sides, the third-party client included: read
them as an order of magnitude, not as the cost of the server.

### The cost of a batch

Three batches cost 1.6 times the plain response, about 38 µs per batch, and
`bulk` runs at 127 MB/s, twice the throughput of HTTP/3 over loopback. The
producer does not wait for its bytes to be on the wire: it appends them to
the job still in the writer's queue (`h2Streamer.body`), and waits only if
that job holds one round's budget (`MaxWriteBufferBytes`) of unframed bytes;
END_STREAM rides on the last DATA frame.

The column "one write per batch" is the price of waiting for the wire at each
batch: one TLS write, two hand-overs between goroutines and one TCP segment
per batch, plus an empty DATA frame for END_STREAM. That is about 70 µs per batch pulled, whatever its size, and nearly three times
the plain response for three batches.

What remains is a cost of rhythm, not of code: the first batch leaves as soon
as it arrives — holding it back would be delay added to a response that
streams — and those that arrive while it is being written leave together on
the next pass, so at most one write per round of the writer instead of one per
batch; on the client side, each DATA frame received wakes up the body reader.
HTTP/3 does not know this step for three batches of eight bytes because its
first packet waits for its turn in the send loop.

### A request over HTTP/2 rather than HTTP/1.1

Measured 2026-12-16 with the [comparison study](../comparison/README.md),
the part of the repository that puts sluice and other servers, in Go and in
other languages, under one load generator. With 64 connections kept busy,
its `static` scenario, client included, completes a request every 13.7 µs
over HTTP/2 and every 10.7 µs over HTTP/1.1 (medians of five passes): about
a quarter more. Over HTTP/2 a request crosses four goroutines — the one that
reads the connection, the handler's, the one that prepares the responses and
the one that writes them — where over HTTP/1.1 a single one does it all. On
a server with little to do, each hand-over also wakes an idle processor, and
the gap widens. No figure is given for it: at 2,000 requests a second, six
passes of the same binary put the CPU of one HTTP/1.1 request anywhere
between 22 and 139 µs on this machine, a spread wider than the gap looked
for.

### Why `bulk` is slower over HTTP/3

Measured 2026-10-11. Not the QUIC windows. Server side, `Config.QUICConfig`
scaled by 1, 4 and 16 leaves `bulk` at 47–56, 51–59 and 40–50 MB/s: the
spread of one setting is wider than the gap between settings. Client side,
quic-go's receive windows at 512 KiB (its default), 4 MiB and 16 MiB give
48, 50–54 and 53–55 MB/s; only 64 KiB, the size of the whole body, is slower
(41–43 MB/s). The body fits in the default windows, so none of them is ever
the limit. The CPU profile of the server during the transfer points
elsewhere: a fifth of the samples sit in `sendto`, once per packet, called
from `Stream.Write` itself (`writePacketLocked`), and a quarter in the
scheduler parking and waking goroutines. 64 KiB is some fifty packets, each
its own system call in that measurement; the next section measures them
batched. That is the observed shape, not a proven split of the 1179 µs.

### Batching the datagrams

Measured 2026-10-13. The packets one `Stream.Write` builds are sealed back
to back and leave in one `sendmsg` carrying `UDP_SEGMENT` (UDP segmentation
offload, Linux 4.18): the kernel cuts the buffer into the same datagrams a
write per packet gave, so the peer sees no difference, and a 4 KiB batch
costs one system call instead of four. The standard library is enough
(`WriteMsgUDPAddrPort` with a control message); no module was added. Paired
A/B against one write per datagram, eight rounds alternated back to back,
`-benchtime 2s`, medians:

| benchmark | before | after | rounds won |
|---|---|---|---|
| `BenchmarkH3FromQuicGo/plain` | 454 µs | 464 µs | ~ (p=0.80) |
| `BenchmarkH3FromQuicGo/stream` | 464 µs | 470 µs | ~ (p=0.51) |
| `BenchmarkH3FromQuicGo/bulk` | 1447 µs · 45 MB/s | 1128 µs · 58 MB/s | 8 of 8 |

`bulk` also loses 27 allocations per request (867 to 840). The session ran
slower than the one of the table above (`bulk` at 45 MB/s before the change
against 56): in the same session, `BenchmarkH2FromNetHTTP/bulk` measured
97 MB/s, so HTTP/3 went from under half of HTTP/2 to six tenths. macOS
keeps one write per datagram — it offers no public interface for
segmentation —, as does a system that refuses the option (the first refusal
turns batching into a loop of writes for the connection).

### The same batching on Windows

Measured 2026-10-19. The one call carries `UDP_SEND_MSG_SIZE`, the Windows
counterpart of `UDP_SEGMENT` (UDP segmentation offload: the system cuts the
buffer into datagrams of the given size). Before the first send, sluice asks
the system, once per process, whether it knows the option (`getsockopt`, as
msquic does); if it does not, each datagram stays its own write. A laptop
under Linux cannot measure this path: the figure comes from a GitHub
`windows-latest` runner (4 cores, Go 1.27.2), through the hand-started `ab`
workflow, with the protocol of the local A/B runs (`ab.sh`, two binary
names, alternated order, sign test). `BenchmarkStreamWriteBurst` is one 16
KiB `Stream.Write` on a loopback socket, fourteen datagrams; twelve rounds
of 2 s, medians:

| benchmark | before | after | rounds won |
|---|---|---|---|
| `BenchmarkStreamWriteBurst` (Windows) | 169 µs · 97 MB/s | 97 µs · 169 MB/s | 11 of 11 |

The benchmark measures the cost of sending one flight, not an HTTP/3
exchange: the benchmarks against a third-party client
(`BenchmarkH3FromQuicGo`) run under Linux only.

### Where the rest goes

Measured 2026-10-13. Two causes, neither of them the QUIC protocol.

- *Dropped datagrams under load.* A `Listener` reads every connection's
  datagrams off one socket and queues them per connection; when a queue is
  full it drops the datagram rather than stall every other connection. The
  queue holds 64 datagrams. With 8, the burst a 64 KiB response draws back —
  the client's acknowledgements and its next request — overran it on a busy
  machine, where the connection's read loop drains it slowly: 55 datagrams
  dropped in 1,200 requests, each loss stalling its request for the client's
  loss timer (about 27 ms), nearly half the time between sending and
  receiving; 32 already dropped nothing. Paired A/B of 64 against 8, eight
  rounds, `-benchtime 2s`: neutral on a quiet machine (83 against 84 MB/s, 5
  rounds of 8) and on two cores (4 of 8); with fifteen CPU-bound processes
  running beside it, 25.7 against 23.8 MB/s (7 of 8). The longer queue buys
  steadiness under load, not throughput at rest. `BenchmarkH3FromQuicGo`
  reports `discarded`, the datagrams the `Listener`'s front door refused:
  zero on all four routes on 2026-10-18, and a single refusal during `bulk`
  fails the benchmark.
- *The Go scheduler.* With every core available (`-cpu 15`), `bulk` reaches
  81 MB/s against 143 over HTTP/2; on two (`-cpu 2`), 167 against 157:
  HTTP/3 catches up with HTTP/2, and both run faster. A request crosses
  several goroutines (the stream writer, the connection's read loop, its
  timer loop, and quic-go's on the client side), and each hand-off wakes a
  goroutine, often on another core. The mutex profile names who makes the
  others wait on the connection's lock: `Stream.Write` for 54% of the
  waiting, the read loop for 12%, the timer loop for 9%.

With the batched send and the queue of 64, `bulk` reached 118 MB/s over
HTTP/3 against 213 over HTTP/2 on 2026-10-18 (three passes of
`-benchtime 3s`, every core, one session): a little over half.

### The system call, out of the connection's lock

`Stream.Write` builds and seals its packets under the connection's lock
(`mu`, a *mutex*: one goroutine at a time holds it). The sealed batch then
goes into an ordered queue, which one goroutine at a time hands to the
kernel in one `sendmsg` with the lock released, the others queuing behind it
so that datagrams leave in the order of their packet numbers. That system
call weighs 13% of the process's CPU samples during `bulk`, about two thirds
of the time spent in `Stream.Write` (2026-10-18); made under the lock, it
keeps the read loop from processing the acknowledgements that open the
window for the next batch. What the queue is worth depends on how many
goroutines write at once.

- *One writer per connection: nothing* (`bulk`, measured 2026-10-19). The
  process's total wait on `sync.Mutex` falls from 1.02 s to 0.26 s over one
  pass of `-benchtime 3s`, and `Stream.Write`'s share of it from 49% to 16%.
  Throughput does not follow: in a paired A/B
  (`internal/bench/scripts/ab.sh`, ten rounds of `-benchtime 2s`, every
  core), 2.2% slower in geometric mean, nine rounds of ten. The waiting
  moves to the runtime's internal locks (352 ms → 623 ms), and `sendmsg`
  keeps its share of the CPU: that day's profiles read 20% under the lock
  and 22% out of it. With requests sent one at a time, what bounds the
  throughput is the round trip between goroutines, not mutual exclusion.
- *Several writers: 14% to 25% less time* (measured 2026-11-18). In the
  comparison study's HTTP/3 scenarios (`static-h3`, `list1000-h3`, 64
  requests at once over one connection), `Stream.Write` under the lock was
  40% (static) and 72% (list) of the wait on `mu`, and the process used 4.7
  cores where HTTP/1.1 used 8. Paired A/B (`ab.sh`, twelve rounds, every
  core) of `comparison/sluice`'s h3 variant: `BenchmarkStatic` −24.9%,
  `BenchmarkList1000` −13.8%, eleven rounds of eleven each;
  `BenchmarkH3FromQuicGo` (`plain`, `bulk`, one core and every core) stays
  in the noise.

Two rules keep the queue from costing memory: 320 KB allocated per request
on `list1000-h3`, against 322 without it. A batch's buffer is taken at the
size the write announces; grown packet by packet, together with the buffers
going round the queue, it took 476 KB. And the buffers kept for the next
batches go back to one only once the connection is idle (nothing in flight,
no writer, the queue empty).

> **In plain words.** When several responses leave on one connection, one
> goroutine hands their packets to the kernel while the others prepare the
> next ones, instead of each waiting for the one before to finish: 14% to 25%
> less time per request when 64 requests share a connection, no gain when
> there is only one.

### One datagram per exchange

Measured 2026-10-23. A small HTTP/3 exchange costs the server one datagram
rather than several, by three commits: the response's data and the end of
its stream (FIN) leave in one frame (`feat(quic): WriteClose sends data and
FIN together`), the acknowledgements and the MAX_STREAMS credit ride the
packets that carry data instead of leaving on their own (`fix(quic): ACKs
ride data, MAX_STREAMS by eighths`), and a response rendered whole is
written in one call (`perf(httpstream): one write for a buffered h3
response`). The tests `TestASmallExchangeCostsTheServerOneDatagram` and
`TestH3SmallResponseIsOneDatagram` hold the count; this is what it is worth
in time. Paired A/B of the commit before the first (bbf4745) against the
last (ab5665f), `internal/bench/scripts/ab.sh`, twelve rounds of `-benchtime
2s` alternated back to back, every core, the first round discarded as
warm-up, medians:

| benchmark | before | after | rounds won |
|---|---|---|---|
| `BenchmarkH3FromQuicGo/plain` | 294 µs | 274 µs (−10%) | 11 of 11 |
| `BenchmarkH3FromQuicGo/stream` | 325 µs | 301 µs (−8%) | 10 of 11 |
| `BenchmarkH3FromQuicGo/bulk` | 766 µs · 86 MB/s | 739 µs · 89 MB/s | 8 of 11, noise |

The gain is where the datagrams went: a response of one or a few packets
had one or two more to send, and `bulk`, some fifty packets, had the same
one or two. This session ran faster than the one of the first table (`plain`
at 294 µs before the change against 378): compare the ratios, not the
figures.

### First and last byte

Measured 2026-10-13. ns/op is a mean, and it only counts the last byte. The
benchmark also records, request by request, two delays counted from the
moment the request is sent: the first byte of the body (TTFB, *time to first
byte*: the client sees the response start) and the last (TTLB, *time to last
byte*: it has all of it). It reports them as a distribution — p50, p90, p99,
p99.9, the delay under which 50%, 90%, 99% and 99.9% of the requests fall —
because a mean hides the slow requests. Median of three passes, `-benchtime
3s`, quiet machine, in µs:

| benchmark | TTFB p50 | p90 | p99 | p99.9 | TTLB p50 | p90 | p99 | p99.9 |
|---|---|---|---|---|---|---|---|---|
| `BenchmarkH2FromNetHTTP/plain` | 138 | 186 | 354 | 610 | 138 | 186 | 357 | 614 |
| `BenchmarkH2FromNetHTTP/stream` | 208 | 256 | 432 | 670 | 209 | 257 | 435 | 671 |
| `BenchmarkH2FromNetHTTP/bulk` | 226 | 327 | 510 | 824 | 283 | 433 | 621 | 938 |
| `BenchmarkH2FromNetHTTP/paced` | 279 | 501 | 658 | 740 | 18,918 | 19,546 | 20,640 | 20,940 |
| `BenchmarkH3FromQuicGo/plain` | 211 | 331 | 563 | 1,030 | 214 | 337 | 575 | 1,051 |
| `BenchmarkH3FromQuicGo/stream` | 222 | 349 | 590 | 1,099 | 231 | 367 | 611 | 1,146 |
| `BenchmarkH3FromQuicGo/bulk` | 312 | 627 | 1,113 | 1,578 | 543 | 1,022 | 1,597 | 1,999 |
| `BenchmarkH3FromQuicGo/paced` | 304 | 615 | 987 | 1,008 | 18,609 | 19,227 | 19,810 | 20,395 |

On `paced`, the first byte arrives after 0.3 ms and the last after 19 ms,
over HTTP/2 as over HTTP/3: the first batch leaves as soon as it is ready,
and the coalescing of batches does not hold it back. That is the README's
promise — the client receives the start while the server produces the
rest — put in figures. On `plain` and `stream`, the two delays merge: the
body fits in one write. On `bulk`, the gap between first and last byte is
57 µs over HTTP/2 and 231 µs over HTTP/3: that is HTTP/3's lower throughput
seen above, not a late start. HTTP/3's tails (p99.9 around a millisecond
from `plain` on) are nearly twice those of HTTP/2. A pass of `paced` counts
only about 160 requests: its p99.9 is the slowest of them.

### What a batch size decides

The cost per batch is explained and what remains is owned:
`docs/guide/httpstream.md` says it in one sentence for whoever sizes their
batches. A bigger batch still divides the cost by as much.

## Web pipeline, from a real client

These are the third-party figures `docs/guide/httpstream.md` cites for
`web/stream`, which left its label with a first real consumer. A client that shares no
code with sluice — `net/http` over HTTP/1.1 and HTTP/2, quic-go over
HTTP/3 — requests one order (`GET /orders/42`, with a bearer token) from two
handlers that answer the same bytes:

- `stages` is the handler the package documentation sketches, filled in:
  routing (`Router`), authentication (`Authenticate`), authorization
  (`Authorize`), the path parameter (`PathInt`), the JSON render (`Render`);
- `bare` is a plain `httpstream` handler doing the same work by hand: a
  prefix cut for the route, a byte comparison for the token, the body
  appended byte by byte.

The gap between the two is what the stages cost on a real round trip;
everything else — TLS, framing, the client — is common to both. The verifier
compares the token with a constant: the stages are measured, not a signature
check, which a real verifier would add to both sides. Before measuring, each
benchmark reads the response once and compares status, `Content-Type` and
body byte for byte: two handlers that answered differently would compare
nothing.

> **In plain words.** A round trip over loopback costs about 160 to 235 µs.
> The `web/stream` stages cost 0.28 µs of it. They do not show over the
> network, so they are read from a second benchmark, with no network, that
> calls both handlers directly.

```
cd interop && go test -run '^$' -bench 'WebStream' -count 6
```

On 2026-10-19, on the same machine as the rest of this document (laptop, AMD
Ryzen AI 9 465, WSL2, `GOMAXPROCS` 15, not pinned: a socket bench cannot be
pinned), six passes of `-benchtime 1s`, one connection, requests in
sequence. Median and [spread](#reading-the-tables), from the slowest to the
fastest pass, are computed as in `internal/bench/scripts/consolidate.sh`.
`bare` and `stages` run back to back on each protocol, so that a machine
drifting during the series moves both figures of a pair together.

| benchmark | median | spread | p99 (TTLB) | B/op | allocs/op |
|---|---|---|---|---|---|
| `BenchmarkWebStream/h1/bare` | 165 µs | ±8% | 328 µs | 5.4 KB | 68 |
| `BenchmarkWebStream/h1/stages` | 162 µs | ±4% | 338 µs | 5.8 KB | 71 |
| `BenchmarkWebStream/h2/bare` | 170 µs | ±4% | 355 µs | 6.5 KB | 62 |
| `BenchmarkWebStream/h2/stages` | 163 µs | ±6% | 376 µs | 6.9 KB | 65 |
| `BenchmarkWebStream/h3/bare` | 227 µs | ±4% | 512 µs | 11 KB | 151 |
| `BenchmarkWebStream/h3/stages` | 235 µs | ±3% | 515 µs | 12 KB | 154 |
| `BenchmarkWebStreamHandler/bare` | 84 ns | ±4% | — | 136 B | 4 |
| `BenchmarkWebStreamHandler/stages` | 363 ns | ±2% | — | 568 B | 7 |

B/op and allocs/op of the socket benchmarks count both sides, the
third-party client included: read them as an order of magnitude, not as the
cost of the server. Their difference, though, is the server's alone, since
the client does the same thing in both cases.

**What the figures say.** Over a socket, the gap between `bare` and `stages`
is smaller than the gap from one pass to the next, on all three protocols:
`stages` is even faster over HTTP/1.1 and HTTP/2, which is only noise. The
difference that does not move is the allocations: three more and 430 to 470
bytes per request, on all three protocols. With no network, the stages cost
279 ns, 432 bytes and three allocations more than the bare handler. Against
the shortest round trip measured here (162 µs), that is 0.17%. Nothing to
optimise at this point: the cost of a request is the transport's, not the
stages'.

**What this measurement holds.** The compatibility promise of these stages
rests on two facts. One is this measurement; the other is a first real
consumer, an application outside this repository that serves its requests
through them ([the httpstream guide](guide/httpstream.md)).

## Request bodies, whole or streamed

`Config.BodyDelivery` streams a request body by default and delivers it
whole in `Request.Body` under `BodyWhole`. A
body already whole in the read that brought its headers stays in
`Request.Body` and stays batched with its neighbours either way
([ADR 0009](design/adr/0009-request-contract.md), article 4), so what this
A/B measures is what the setting costs the traffic that never streams — a
256-byte request, the bulk of an API's.

Measured 2026-10-24. The two sides are sub-benchmarks of one binary over
the same frames; `internal/bench/scripts/versus.sh` runs them back to back,
fifteen rounds of `-benchtime 300ms` on core 3, the ratio taken inside the
round and the verdict from the sign test. Each benchmark checks that the
bodies arrived whole and that every request was handed over, so a side that
took the streaming path fails rather than passing for the other.

| benchmark | whole | streamed | rounds won | verdict |
|---|---|---|---|---|
| `BenchmarkReadSmallBody/depth=1` (HTTP/1.1) | 219 ns | 219 ns | 9 of 14 | noise |
| `BenchmarkReadSmallBody/depth=8` | 158 ns | 158 ns | 9 of 14 | noise |
| `BenchmarkH2ConsumeBody/depth=1` (HTTP/2) | 749 ns | 711 ns | 8 of 14 | noise |
| `BenchmarkH2ConsumeBody/depth=8` | 743 ns | 734 ns | 8 of 14 | noise |
| `BenchmarkH3AssembleBody/depth=1` (HTTP/3) | 708 ns | 721 ns | 5 of 14 | noise |
| `BenchmarkH3AssembleBody/depth=8` | 684 ns | 690 ns | 5 of 14 | noise |

Per request, medians; twelve rounds of fourteen are needed for a verdict.
The allocations are identical on both sides, byte for byte: 12 and 21 per
batch of 4,096 requests over HTTP/1.1 (depths 1 and 8), 10 and 71 over
HTTP/2, 8 and 64 over HTTP/3.

What this does not say is what streaming itself costs — a body that does
not fit in one read. That is paid when it is asked for, and the default
does not move it.

## Authentication, in a request

What `HMACVerifier.Verify` costs a request, read against the request it is
paid in rather than against an assumed one. `BenchmarkVerify` is the check
alone: the byte scan, three base64url decodes, the header and the claims
parsed as JSON, one HMAC-SHA256. `BenchmarkVerifyRoundTrip` is one GET over
a loopback connection kept alive, to a `net/http` server whose handler
answers 204, without authentication (`open`) and through `web.Authenticate`
(`authenticated`). Six runs of one second, median, 2026-10-28, go1.26.9,
15 cores, under WSL2, not pinned (`web`).

| benchmark | ns per request | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkVerify` | 3,272 | 3,167–3,598 | 2,073 | 49 |
| `BenchmarkVerifyRoundTrip/open` | 170,538 | 157,662–188,568 | 4,997 | 56 |
| `BenchmarkVerifyRoundTrip/authenticated` | 153,804 | 143,346–172,918 | 7,166 | 105 |

The check is 2% of the request it guards (3.27 µs of about 160 µs), less
than the round trip's own spread from one run to the next: the two
round-trip rows cannot be told apart, and the authenticated one even came
out faster. A request that crosses a real network or reaches a database
makes the share smaller still. The 49 allocations are the JSON decoding of
the claims; they are where a cheaper check would start, and nothing above
asks for one.

## Arrays, one way to write them

`AppendArray` and `DecodeArray` (`pgtype`) write and read an array of any
element type, given its codec. The question is what that generality costs
against a function written for one type, as the 52 named ones they replace
were (`AppendInt4Array`…, [the migration
guide](migration.md#from-v040-to-v050)). Paired by
`internal/bench/scripts/ab.sh`: a copy of
`database/postgres/pgtype/array_types_bench_test.go` whose every benchmark
calls the named function, made by script on the same tree, against the file
as it is. Twelve rounds of `-benchtime 300ms` on one core under
`GOMAXPROCS=1`, a thousand elements and no NULL, the ratio taken inside each
round, the verdict from the sign test, which needs 10 rounds of 11 to call a
side faster. Measured 2026-11-12, go1.26.10.

| benchmark | named, ns per op | generic, ns per op | rounds won by generic | verdict |
|---|---|---|---|---|
| `BenchmarkArrayAppendBool1000` | 1,732 | 573 | 11 of 11 | faster −66.8% |
| `BenchmarkArrayAppendInt21000` | 1,613 | 493 | 11 of 11 | faster −69.4% |
| `BenchmarkArrayAppendInt41000` | 504 | 510 | 4 of 10 | noise |
| `BenchmarkArrayAppendInt81000` | 513 | 510 | 6 of 11 | noise |
| `BenchmarkArrayAppendFloat41000` | 1,635 | 598 | 11 of 11 | faster −63.2% |
| `BenchmarkArrayAppendFloat81000` | 1,609 | 663 | 11 of 11 | faster −58.7% |
| `BenchmarkArrayAppendUUID1000` | 872 | 517 | 11 of 11 | faster −40.4% |
| `BenchmarkArrayAppendText1000` | 2,075 | 1,789 | 11 of 11 | faster −13.5% |
| `BenchmarkArrayAppendBytea1000` | 2,968 | 1,636 | 11 of 11 | faster −44.9% |
| `BenchmarkArrayAppendNumeric1000` | 3,631 | 3,369 | 11 of 11 | faster −7.9% |
| `BenchmarkArrayAppendTimestampTZ1000` | 6,041 | 5,093 | 11 of 11 | faster −16.5% |
| `BenchmarkArrayAppendTimestamp1000` | 32,433 | 32,411 | 6 of 11 | noise |
| `BenchmarkArrayAppendDate1000` | 22,588 | 22,278 | 8 of 11 | noise |
| `BenchmarkArrayDecodeBool1000` | 3,260 | 1,973 | 11 of 11 | faster −39.3% |
| `BenchmarkArrayDecodeInt21000` | 3,201 | 936 | 11 of 11 | faster −71.1% |
| `BenchmarkArrayDecodeInt41000` | 858 | 735 | 11 of 11 | faster −14.4% |
| `BenchmarkArrayDecodeInt81000` | 887 | 727 | 10 of 11 | faster −18.1% |
| `BenchmarkArrayDecodeFloat41000` | 3,125 | 1,931 | 11 of 11 | faster −37.9% |
| `BenchmarkArrayDecodeFloat81000` | 3,241 | 1,950 | 11 of 11 | faster −39.8% |
| `BenchmarkArrayDecodeUUID1000` | 902 | 825 | 11 of 11 | faster −8.8% |
| `BenchmarkArrayDecodeText1000` | 13,227 | 13,112 | 6 of 11 | noise |
| `BenchmarkArrayDecodeBytea1000` | 9,012 | 7,095 | 11 of 11 | faster −21.2% |
| `BenchmarkArrayDecodeNumeric1000` | 11,935 | 12,100 | 5 of 11 | noise |
| `BenchmarkArrayDecodeTimestampTZ1000` | 6,606 | 6,770 | 3 of 11 | noise |
| `BenchmarkArrayDecodeTimestamp1000` | 6,511 | 6,678 | 3 of 11 | noise |
| `BenchmarkArrayDecodeDate1000` | 20,826 | 20,787 | 6 of 11 | noise |

Medians of the rounds. No benchmark is slower; 17 are faster, up to 71%;
9 read as noise, among them the decoding of the two timestamps (+2.5%,
won in 3 rounds of 11), where both sides run the same loop.

The loops of the two- and eight-byte types write each element's length and
value in one append. With two, each checking the capacity, the CI runner's
regression gate read `AppendArray` over `Int8Codec()` 34% slower than
`AppendInt8Array` under two code layouts, although both ran the same loop.
One append against two, same protocol, 2026-11-12:

| benchmark | two appends, ns per op | one append, ns per op | rounds won by one append | verdict |
|---|---|---|---|---|
| `BenchmarkArrayAppendInt21000` | 503 | 365 | 11 of 11 | faster −28.2% |
| `BenchmarkArrayAppendInt81000` | 521 | 329 | 11 of 11 | faster −37.2% |
| `BenchmarkArrayAppendFloat81000` | 675 | 385 | 11 of 11 | faster −43.0% |

The four-byte types keep two appends: one made `int4` 13.9% and `float4`
9.4% slower (0 rounds of 11). Writing in place after one reservation made
`int8` 64% slower.

**With NULLs.** The `…1000Nulls` benchmarks hold the same thousand values
with one element in ten NULL. The mask (`Nulls`) costs nothing past noise
against a slice of `Null[T]` (`56769bf`, the same benchmark written for it):
medians of the paired ratio 1.10 for decoding `int4`, 1.04 `int8`, 1.06
`text`, and 0.77, 0.94, 1.06 for appending. What counts is that a type's
loop resumes after each NULL, which `DecodeArray` and `AppendArray` handle
themselves: stopping at the first one and leaving the rest to the general
path made decoding `int4` with a NULL in ten five times the array without.
Paired by `ab.sh`, eleven rounds, 2026-11-12, mains power:

| benchmark | stopping at the first NULL, ns per op | resuming, ns per op | ratio |
|---|---|---|---|
| `BenchmarkArrayDecodeInt41000Nulls` | 3804 | 1052 | 0.28 |
| `BenchmarkArrayDecodeInt81000Nulls` | 3723 | 1093 | 0.29 |
| `BenchmarkArrayDecodeText1000Nulls` | 15383 | 13894 | 0.90 |
| `BenchmarkArrayAppendInt41000Nulls` | 1638 | 1126 | 0.69 |
| `BenchmarkArrayAppendInt81000Nulls` | 1789 | 772 | 0.43 |
| `BenchmarkArrayAppendText1000Nulls` | 3094 | 2200 | 0.71 |

The arrays without NULL read the same either way (ratios 0.99 to 1.01).

## Two changes read as noise, paired

Two changes to `net/httpstream` were first judged on unpaired runs: the
burst's buffers given back when a connection goes idle (`bd2c9fd`), after
which `BenchmarkH2StreamBody/chunks=64` read 44% slower, and the capacity
HTTP/3 assembly retains bounded (`9f3a581`), after which
`BenchmarkH3Assemble` read 1 to 2% slower in five to seven rounds of eight.
Each is measured here against its parent commit by
`internal/bench/scripts/ab.sh`: twenty rounds of `-benchtime 300ms` on one
core under `GOMAXPROCS=1`, the first round dropped, the ratio taken inside
each round, the verdict from the sign test, which needs 15 rounds of 19 to
call a side faster. Measured 2026-10-28, go1.26.9.

| benchmark | commit | before, ns per op | after, ns per op | rounds won by after | verdict |
|---|---|---|---|---|---|
| `BenchmarkH2StreamBody/chunks=64` | `bd2c9fd` | 58,764 | 55,622 | 11 of 19 | noise |
| `BenchmarkH3Assemble/depth=1` | `9f3a581` | 461 | 468 | 8 of 19 | noise |
| `BenchmarkH3Assemble/depth=8` | `9f3a581` | 3,517 | 3,468 | 13 of 19 | noise |
| `BenchmarkH3Assemble/depth=64` | `9f3a581` | 26,789 | 26,337 | 13 of 19 | noise |

Medians of the rounds. Neither change costs what its first reading said.
`H2StreamBody/chunks=64` ranges from 50 to 73 µs on either side, a spread
wider than the 44% that was read into it: the benchmark hands each frame to
the writer's goroutine, and the scheduler's timing is most of what it
measures. It does not run the loop `bd2c9fd` changed at all.

## A streamed HTTP/2 response on a goroutine of its own

Each streamed HTTP/2 response is pulled on a goroutine of its own rather
than on the connection's responder, so that it holds no other response ([ADR
0008](design/adr/0008-multiplexed-connection.md)). Measured against the
commit before that choice by `internal/bench/scripts/ab.sh`: fifteen rounds
of `-benchtime 300ms` on one core under `GOMAXPROCS=1`, the first round
dropped, the verdict from the sign test, which needs 12 rounds of 14 to call
a side faster or slower. Medians of the rounds, 2026-11-12, go1.26.10.

| benchmark | before, ns per op | after, ns per op | rounds won by after | verdict |
|---|---|---|---|---|
| `BenchmarkH2StreamBody/chunks=1` | 585 | 938 | 0 of 14 | slower, +59% |
| `BenchmarkH2StreamBody/chunks=8` | 717 | 1,080 | 0 of 14 | slower, +52% |
| `BenchmarkH2StreamBody/chunks=64` | 1,699 | 2,063 | 0 of 14 | slower, +21% |
| `BenchmarkH2FromNetHTTP/plain` | 23,438 | 23,340 | 7 of 14 | noise |
| `BenchmarkH2FromNetHTTP/stream` | 32,986 | 33,360 | 6 of 14 | noise |
| `BenchmarkH2FromNetHTTP/bulk` | 117,210 | 116,855 | 6 of 14 | noise |
| `BenchmarkH2FromNetHTTP/paced` | 17,157,228 | 17,156,202 | 7 of 14 | noise |
| `BenchmarkH2Consume/depth=1` | 744 | 758 | 8 of 14 | noise |
| `BenchmarkH2Consume/depth=8` | 5,916 | 5,997 | 7 of 14 | noise |
| `BenchmarkH2Consume/depth=64` | 47,345 | 47,693 | 5 of 14 | noise |

`BenchmarkH2StreamBody` measures one streamed response's write side
without a socket, and it pays the hand-off in full: about 350 ns, two
goroutine switches more per streamed response, and no allocation more (3
per response on either side). Seen from the standard library's client over
TLS (`BenchmarkH2FromNetHTTP`, in `interop/`), every route is within the
noise, and the buffered path (`BenchmarkH2Consume`) is neutral.

The goroutine is kept with its streamer between two answers, parked on a
channel. One started per response reads 2,686 ns on `chunks=1` against 1,418
on the responder, +88%, most of the difference in the runtime
growing each new goroutine's stack to what the pull needs. Those two figures
do not compare with the table: the benchmark's connection kept every byte it
was given in that run, where it drops them in the table's.

## A net/http handler on the native transport

`stream.FromHTTP` serves a `net/http` handler on `net/httpstream`, which is
how `stream.ServeH3` answers HTTP/3 with the `ServeMux` a program already
has. It gives each request a goroutine and an `*http.Request`, which the
batch stages of `web/stream` do not. `BenchmarkUnitRead` (in `web/stream`)
answers a batch of unit reads without a socket both ways: the same route
and JSON document, on the stages and through `FromHTTP`. Ten runs of
`-benchtime 300ms` on one core under `GOMAXPROCS=1`, medians, 2026-11-16,
go1.26.10.

| benchmark | ns per request | allocations per request | × the stages |
|---|---|---|---|
| `BenchmarkUnitRead/stages/batch=1` | 322 | 7 | — |
| `BenchmarkUnitRead/stages/batch=8` | 375 | 6 | — |
| `BenchmarkUnitRead/fromhttp/batch=1` | 3,585 | 44 | ×11 |
| `BenchmarkUnitRead/fromhttp/batch=8` | 3,280 | 41 | ×8.7 |

About 3.3 µs per request more, ×11 the stages in a batch of one and ×8.7
in a batch of eight. A CPU profile puts most of it in what a goroutine per
request costs — starting it, growing its stack to what the handler needs,
waking it — and the rest in building the `*http.Request` and its header
map. Unpinned, on a machine otherwise idle, the figure is about 8 µs,
the difference being the runtime waking an idle thread for each
goroutine, which a loaded server does not pay. That is the price of the
convenience path, small beside an HTTP/3 request's transport and a
database round trip; the stages remain the throughput path.

## HTTP/3 without a socket

`BenchmarkServeH3` runs `ServeH3Conn`'s whole path over an in-memory
datagram pair: a QUIC client opens one request stream, or eight at once,
and reads every response to its end (`net/httpstream`); 32 and 100 at once
are in the last table of this section. Client and server
share the machine's cores, so a figure here is the two ends together.
Medians of the 19 paired rounds below, `-benchtime 300ms`, unpinned,
2026-10-28, go1.26.9.

| benchmark | ns per op | ns per request | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkServeH3/depth=1` | 35,235 | 35,235 | 4,902 | 61 |
| `BenchmarkServeH3/depth=8` | 214,825 | 26,853 | 43,019 | 555 |

The assembler belongs to one lock, taken on each delivery of a packet's
stream frames, because the timer that expires slow requests reaches it too.
A CPU profile of `depth=8` never samples that lock, and the paired A/B
against a build without it (`ab.sh`, twenty rounds, unpinned, the first
dropped) reads noise: 11 rounds of 19 won by the build without it at both
depths, 35.2 against 34.3 µs and 215 against 227 µs.

In the same profile the server's whole HTTP/3 delivery, assembly included,
is about a tenth of its CPU, and the part paid once per delivery whatever
it carries — starting the batch's goroutine, registering it for
cancellation, copying its slices — about 4.5%. That is the most that
grouping several datagrams into one delivery could save at eight requests
in flight.

What a burst leaves behind. An HTTP/3 connection keeps the goroutines that
served its requests for one second, so that the next request finds a stack
already grown: without them `BenchmarkServeH3` is 17 to 47% slower,
depending on the depth and on whether it is pinned to one core. It keeps 32
at most. `TestH3BurstLeavesBoundedIdleGoroutines` reads what that holds
after a hundred responses in progress at once on a connection: 32 goroutines
for that second and 20 KB of heap of their own, where a bound of 256 holds
101 and 59 KB (medians of nine runs, 2026-12-12). Just after the burst the
stacks have fallen by only a quarter, from 0.81 to 0.60 MB: the runtime
takes back those of the goroutines that ended at its next collection. Past
the second the connection keeps none, under either bound.

The bound of 32 against the bound of 256, in time (`ab.sh`, twenty-one
rounds, the first dropped, 2026-12-12, go1.26.10):

| requests at once | one core | unpinned |
|---|---|---|
| 1 | noise | noise |
| 8 | noise | noise |
| 32 | +3.1% | −3.6% |
| 100 | noise | noise |

A bound of 16 cost 12% on one core and 5% unpinned at 32 requests at once.

## HTTP/1.1, watching for a client that leaves

A handler that asks `ctx.Done` on HTTP/1.1 starts a read of the connection
that watches for the client leaving, for the batch's duration
([ADR 0008](design/adr/0008-multiplexed-connection.md#rationale)).
`BenchmarkServeH1RoundTrip` sends one request at a time on one connection
(`serial`) or on four per core (`parallel`), over loopback, to a handler
that does not ask (`plain`) or does (`watched`). The rejected alternative
is a reader kept for the connection's life, the serving goroutine taking
its bytes through a channel; it was built for this A/B only. Paired by
`internal/bench/scripts/ab.sh`, sixteen rounds of `-benchtime 300ms`,
unpinned, the first dropped, 2026-10-28, go1.26.9, under WSL2.

| benchmark | per-batch watch, ns per op | kept reader, ns per op | rounds won by the kept reader | verdict |
|---|---|---|---|---|
| `BenchmarkServeH1RoundTrip/serial/plain` | 15,486 | 98,410 | 0 of 15 | slower, +542% |
| `BenchmarkServeH1RoundTrip/parallel/plain` | 2,822 | 2,985 | 4 of 15 | noise |

One unpaired run of the per-batch watch beside it:
`BenchmarkServeH1RoundTrip/serial/watched` 100,501 ns per op and
`parallel/watched` 4,059 ns per op. A kept reader makes every request pay,
one at a time, what the watch costs only the handlers that ask.

## HTTP/1.1, a batch larger than the buffer kept

An HTTP/1.1 connection writes the buffered answers of a batch — the requests
the client sent without waiting for the answers — through one buffer, and
keeps 64 KiB of it at most between two batches: a larger one, kept, would
stay with the connection until it closed. A batch whose answers come to more
than 64 KiB borrows a buffer of its size from a pool the whole process
shares, which the garbage collector empties, and gives it back once written.
`BenchmarkServeH1LargeBatch` plays one batch per round trip over loopback, on
both sides of the bound. Before: the buffer left to the collector, and grown
again by doubling for each batch. The time after over the time before;
`ab.sh`, twenty-one rounds, the first dropped, 2026-12-12, go1.26.10.

| batch | one core | unpinned | verdict |
|---|---|---|---|
| 8 answers of 4 KiB (under the bound) | 0.97 | 1.01 | noise |
| 8 answers of 16 KiB | 0.46 | 0.19 | faster, 20 rounds of 20 |
| 64 answers of 4 KiB | 0.38 | 0.17 | faster, 20 rounds of 20 |
| 8 answers of 128 KiB | 0.26 | 0.13 | faster, 20 rounds of 20 |

Against a buffer the connection keeps for life, the pool is within noise on
one core; unpinned it costs 10 to 11% on the batches of 128 and 256 KiB and
is within noise on the one of 1 MiB, which is the price of retaining nothing.
A buffer over 4 MiB does not go to the pool.

## QUIC, on an emulated path

> **In plain words: what these benchmarks measure.** A **congestion
> controller** is the part of a transport that decides how much to send
> before an acknowledgement comes back; what is in flight is its **window**.
> Every connection begins in **slow start**, doubling the window each round
> trip until a loss or a rising delay ends it (**HyStart++** ends it early,
> on the delay). Then **Reno** — **NewReno** in QUIC's text, the package's
> default — grows the window by one datagram per round trip and halves it
> on a loss; **CUBIC** cuts it less and grows it back along a curve; **BBR**
> measures the path's rate and delay instead of waiting for losses. A router
> practising **AQM** (active queue management) drops or marks packets before
> its queue is full. The terms are also in the [glossary](glossary.md).

`net/quic`'s path benchmarks (`net/quic/netem_bench_test.go`) move one
stream — two, on the fairness profile — through an in-process middlebox
that charges every datagram a one-way delay and, per profile, draws a loss
(independent or in bursts), holds it back so that it arrives after its
successors, or queues it behind a bottleneck that the flows share. They
measure the congestion controller, not the CPU: a transfer takes as long as
the path lets it, so the figure is goodput — bytes the receiver got per
second of wall clock — and the machine's load barely moves it. What moves
it is how fast the window grows (`Clean`), how loss is detected and growth
resumed (`Loss1pct`, and `BurstLoss` for the same loss rate in runs of four),
whether a late datagram is mistaken for a lost one (`Reorder`, which has no
loss at all), whether bursts overrun a shallow buffer (`Bottleneck`, whose
line rate is 6.25 MB/s), how much of a deep one the controller fills
(`DeepBuffer`, read through `rtt_x`), how two copies of it split a line
(`TwoFlows`, read through `share`) and how it grows a window back on a long
round trip (`RTT40`, `RTT80`).

Each benchmark also prints `rtt_x`, the
sender's final smoothed RTT over the smallest it sampled: one when the
controller keeps the queue empty, eleven when it keeps `DeepBuffer`'s
200 ms of buffer full (ten round trips of its 20 ms path); a 4 MiB
transfer ends near six, before the queue is full.
Each benchmark also prints `retx_B` and `lost`: the bytes the sender put
back in its queue for the losses it declared, and the packets it declared
lost. On a path that loses nothing, they count only spurious losses: a
datagram that arrives late and that the sender took for lost.

### NewReno, the default

| Benchmark | Path | Transfer | Median | Goodput | Spread |
|---|---|---|---|---|---|
| `BenchmarkTransferClean` | 20 ms RTT, no loss | 8 MiB | 255.8 ms | 32.8 MB/s | ±6% |
| `BenchmarkTransferLoss1pct` | 20 ms RTT, 1% loss each way | 4 MiB | 4.40 s | 0.95 MB/s | ±4% |
| `BenchmarkTransferBurstLoss` | 20 ms RTT, 1% loss in bursts of 4 | 4 MiB | 755 ms | 5.55 MB/s | ±1%, one round at +42% |
| `BenchmarkTransferReorder` | 20 ms RTT, 2% of datagrams up to 2 ms late | 4 MiB | 4.89 s | 0.86 MB/s | ±12%, not gated |
| `BenchmarkTransferBottleneck` | 20 ms RTT, 50 Mbit/s, 5 ms of buffer | 4 MiB | 840 ms | 4.99 MB/s | −3% to +2% over 80 transfers |
| `BenchmarkTransferBottleneck16MiB` | the `Bottleneck` link | 16 MiB | 3.33 s | 5.04 MB/s | −1% to +3%, not gated |
| `BenchmarkTransferDeepBuffer` | 20 ms RTT, 50 Mbit/s, 200 ms of buffer | 4 MiB | 788 ms | 5.33 MB/s, `rtt_x` 5.9 | ±0.2% |
| `BenchmarkTransferTwoFlows` | 20 ms RTT, 50 Mbit/s, 20 ms of buffer, two flows | 2 × 4 MiB | 1.49 s | 5.63 MB/s, `share` 0.47–0.60 | ±1%, one round at +17% |
| `BenchmarkTransferTwoFlowsVsReno` | the `TwoFlows` link, the second flow on Reno | 2 × 4 MiB | 1.49 s | 5.63 MB/s, `share` 0.42–0.54 | ±5%, not gated |
| `BenchmarkTransferRTT40` | 40 ms RTT, 100 Mbit/s, 20 ms of buffer | 8 MiB | 971 ms | 8.64 MB/s | ±1% |
| `BenchmarkTransferRTT80` | 80 ms RTT, 100 Mbit/s, 20 ms of buffer | 8 MiB | 1.35 s | 6.21 MB/s | ±2% |
| `BenchmarkTransferRTT80Shallow` | 80 ms RTT, 100 Mbit/s, 5 ms of buffer | 32 MiB | 8.80 s | 3.81 MB/s | ±2%, not gated |

```
go test -run=XXX -bench='BenchmarkTransfer' -benchtime=1x -count=8 ./net/quic/
```

The command replays the table; to compare two trees, `gate-path.sh`
([the gates](#the-gates-one-per-controller)) alternates their transfers.

The rows are ceilings. Eight rounds on 2026-10-14, medians, go1.26.9, the
same laptop as the rest of this document, not pinned: an emulation that
sleeps on timers in several goroutines must not be. The
[spread](#reading-the-tables) is the farthest round from the median; where
one round of eight sits far above it, the row says so, and that is why the
statistic is the median. A change to `net/quic` that makes a gated median
more than **6%** slower than the tree before it, 10% on the few rows [the
gates](#the-gates-one-per-controller) name, is a regression until it is
explained; one that makes it faster replaces the row.

`RTT80Shallow` is the congestion-avoidance benchmark: the 8 MiB of `RTT80`
are gone before avoidance matters (the handshake and a slow start doubling
from 12 kB floor it near 1.2 s whatever the controller, and its 20 ms
buffer leaves a halved window at 0.78 of the path), while 32 MiB behind
5 ms of buffer leave Reno at half of the path after each loss, a datagram
per round trip from full. It is not gated: its figure moves with where the
slow start's exit loss lands (CUBIC's eight rounds spread ±25%).

`BenchmarkTransferBottleneckAfterSmall` is the 4 MiB of `Bottleneck`
written after 5 MiB of small messages on the same connection: a connection
that has served requests, then a download. It asks two questions. Did the
messages leave the window larger than they needed? `cwnd_x`, the window at
the start of the transfer over the largest flight the messages reached,
is 2.00 to 2.02: one doubling of a slow start not yet ended, the
bound the benchmark sets. Does the transfer then lose more than
`Bottleneck` alone? No: 47 to 58 packets lost, against 51 to 61. HyStart++
(`SLUICE_QUIC_SS`) changes neither figure. Not gated: the figure comes
behind two seconds of messages.

The seven profiles below `Loss1pct`, plus `RTT80Shallow`, are the ones
another controller of the palette — those `quic.Config.Congestion` chooses
among — has to prove itself on, and the Reno rows are the starting ceiling,
not a target. Reno fills a 200 ms buffer to the brim, declares loss on the
reordering profile that the path never had, and on the shallow 80 ms path
reaches three tenths of the line — those are the margins a new controller is
measured against. Reno stays the default until one has been measured against
a real client.

### CUBIC

CUBIC is RFC 9438, `CongestionCubic` in `quic.Config.Congestion`, beside
Reno:

| Benchmark | Reno, same pass | CUBIC | Reno / CUBIC | CUBIC goodput | Spread |
|---|---|---|---|---|---|
| `BenchmarkTransferClean` | 284 ms | 288 ms | 0.98 | 29.1 MB/s | ±17% ** |
| `BenchmarkTransferLoss1pct` | 4.47 s | 3.60 s | 1.24 | 1.17 MB/s | ±2% |
| `BenchmarkTransferBurstLoss` | 766 ms | 483 ms | 1.59 | 8.68 MB/s | ±21% ** |
| `BenchmarkTransferReorder` | 4.42 s | 3.72 s | 1.19 | 1.13 MB/s | ±31% **, not gated |
| `BenchmarkTransferBottleneck` | 883 ms | 905 ms | 0.98 | 4.63 MB/s | ±3% |
| `BenchmarkTransferDeepBuffer` | 788 ms | 789 ms | 1.00 | 5.32 MB/s, `rtt_x` 8.1 (6.0 before HyStart++) | ±1% |
| `BenchmarkTransferTwoFlows` | 1.51 s | 1.50 s | 1.01 | 5.59 MB/s, `share` 0.46–0.56 | ±13% |
| `BenchmarkTransferRTT40` | 980 ms | 964 ms | 1.02 | 8.70 MB/s | ±22% ** |
| `BenchmarkTransferRTT80` | 1.38 s | 1.33 s | 1.04 | 6.30 MB/s | ±1% |
| `BenchmarkTransferRTT80Shallow` | 8.80 s | 5.04 s | 1.7 or 2.3 (two modes) | 6.66 MB/s | ±25% **, not gated |

Eight rounds on 2026-10-14, interleaved — one Reno transfer, one CUBIC
transfer, eight times, the same test binary with `SLUICE_QUIC_CC=cubic`
set on the CUBIC side — medians, go1.26.9, the same laptop (`rtt_x` and
`share` for CUBIC: three rounds). The `rtt_x` of `DeepBuffer` comes from a
pass on 2026-10-16, after the loss-detection fixes: median 8.1 (7.6–9.2),
9.3 on 2026-10-14. The Reno column is the interleaved pass's own Reno,
which is what CUBIC is compared with; the rows above are the ceilings the
gate watches, and the two agree within their spread except `Clean`, which
is the one profile the machine's load moves (its 284 ms here against
256 ms above).

```
for r in 1 2 3 4 5 6 7 8; do for cc in reno cubic; do
  SLUICE_QUIC_CC=$cc go test -run=XXX -bench='BenchmarkTransfer' -benchtime=1x -count=1 ./net/quic/ \
    | sed "s/^/$cc /" >> ab.txt
done; done
```

What CUBIC proved is its window curve: a loss costs it three tenths of the
window instead of half, and the curve refills in seconds what Reno refills a
datagram per round trip. It shows on `Loss1pct`, 1.24× faster, and on the
shallow 80 ms path, whose row above is too dispersed to quote and which the
[controller gate](#the-gates-one-per-controller) therefore reads in pairs.
On the bottleneck profile it sits within 2.5% of Reno, which is the
Reno-friendly region (RFC 9438 §4.3) doing its job. On the deep buffer it
fills the queue as Reno does (`rtt_x` 6.0 against 5.9) without HyStart++, and
leaves it fuller with it (8.1, see below): CUBIC reads loss and nothing else,
and a buffer that does not drop is a buffer it fills. `RTT80` itself moves
4%: an 8 MiB transfer is slow start and the handshake, not avoidance.

### HyStart++

HyStart++ (RFC 9406) ends CUBIC's initial slow start on the round
trip rising instead of on loss. Measured the same way, CUBIC against
CUBIC without it, eight rounds on 2026-10-14: the eight gated medians
within ±4%, `RTT80Shallow` unchanged (bimodal on both sides, 3.8 s or
5.2 s depending on where the exit loss lands). What it changes is the
loss count: on `DeepBuffer` the loss-based exit lost 779 kB in 171
batches and HyStart++ loses nothing; on `TwoFlows` half as much (181 kB
against 366 kB). The price is on `DeepBuffer` too: the five rounds of
Conservative Slow Start at a quarter growth triple the window after the
exit, and the queue ends fuller than β would have left it (`rtt_x` 9.3
against 6.0 that day; 8.1 since the loss fixes of 2026-10-16, from 7.6 to
9.2). On the 20 ms and 5 ms buffers of the other profiles it
never fires: the detector compares one round's minimum with the previous
round's, so it reads a queue one round after it starts, and a doubling
slow start overflows a buffer no deeper than the bandwidth-delay product
within that round — the loss comes first, and the exit is the loss as
before.

### BBR

BBR (draft-ietf-ccwg-bbr-07, the version Linux ships as BBRv3,
`CongestionBBR`) keeps a model of the path, the rate and the round trip it
measures, instead of waiting for loss, and reads loss as evidence about how
much the path holds: a round that loses more than 2% while probing bounds
the volume in flight, with 15% of that bound left free while cruising; a
loss between probes cuts the rate and the volume to 0.7 of what they were
until the next probe, two to three seconds later or as soon as a Reno flow
of the same window would have grown back; Startup ends on six loss events in
a round as well as on a plateau.

BBR version 1, an earlier draft, is not in the palette: beside a Reno flow it
took 0.60 to 0.69 of the line where this one takes 0.56. Its median with 1%
loss was 376 ms against 277 here, two separate runs and not a paired
measure; on `DeepBuffer` and `TwoFlows` the two are within 1%. Its full table
is in the history of this page (`git show f209b83:docs/benchmarks.md`).

BBR is measured the same way as CUBIC, eight rounds on 2026-10-14, interleaved
with the same binary and `SLUICE_QUIC_CC=bbr`, on five of the profiles above
and on `BenchmarkTransferTwoFlowsVsReno` — the `TwoFlows` link with the second
flow on Reno whatever the variable says, `share` the first flow's:

| Benchmark | Reno, same pass | BBR | Reno / BBR | BBR goodput | Spread |
|---|---|---|---|---|---|
| `BenchmarkTransferLoss1pct` | 4.45 s | 277 ms | 16.1 | 15.2 MB/s | 266–440 ms |
| `BenchmarkTransferBurstLoss` | 757 ms | 256 ms | 2.96 | 16.4 MB/s | 253–324 ms |
| `BenchmarkTransferBottleneck` | 876 ms | 797 ms | 1.10 | 5.26 MB/s (0.84 of the line), `rtt_x` 1.22 | 795–824 ms (Reno 854–1031) |
| `BenchmarkTransferDeepBuffer` | 790 ms | 787 ms | 1.00 | 5.33 MB/s, `rtt_x` 1.77 (Reno 5.9) | `rtt_x` 1.19–2.09 |
| `BenchmarkTransferTwoFlows` | 1.49 s | 1.53 s | 0.97 | 5.48 MB/s, `share` 0.45–0.55 | ±5% |
| `BenchmarkTransferTwoFlowsVsReno` | 1.49 s | 1.62 s | 0.92 | 5.18 MB/s, `share` 0.56 (0.46–0.61) | ±8% |

`Loss1pct` runs at 16× Reno, and `BurstLoss` in 256 ms against 757: a loss
between probes costs a round at 0.7 of the rate and the volume, not a halved
window. `Bottleneck` moves 4 MiB in 797 ms against 876, in a 4% band where
Reno spreads over 21%: Startup leaves on the first round that loses (one
round of overshoot, 126 kB), and the short-term bound then holds the flight
at the product plus the buffer. On `DeepBuffer` the queue ends at 1.8× the
path's round trip against Reno's 5.9, at the same goodput. Against a Reno
flow BBR takes 0.56 of the line (0.46 to 0.61 across the rounds), under the
0.70 it is held to: the loss-rate bound and the headroom are what the draft
has for this.

Two targets set before the measurement are missed, by the draft rather than
by this reading of it. The first is 0.85 of the line on `Bottleneck`: 797 ms
is 0.84, and the ceiling of the measurement is there — 671 ms of line time,
80 to 90 ms of fixed cost (a 64 kB transfer takes 91 to 104 ms on this
profile, 25 ms of handshake included) and about 50 ms of ramp (four rounds
under the line rate: 12, 24, 48, 96 kB against 125 kB a round) make 800 to
810 ms, 0.83 to 0.84. On a 16 MiB transfer
(`BenchmarkTransferBottleneck16MiB`, eight rounds on 2026-10-16 interleaved
with Reno), out of that ceiling, BBR delivers 0.93 of the line (2.88 s
median, 2.870 to 2.886 s) against Reno's 0.81 (3.33 s, 3.29 to 3.43 s).

The second is a smoothed round trip within 1.5× of the path's on
`DeepBuffer`: 1.77 here, and 2.25 as the median over a 16 MiB transfer. With
no loss and no ECN (the mark a router sets on a packet when its queue
builds, before it drops any) the draft bounds the queue by the window's gain
alone (§5.3.1.1: (gain − 1) × the estimated product, plus `extra_acked`),
and the estimate carries +5.6%: the emulated path's delivery-rate samples
are noisy by ±3% either way (median 0.99 of the line, 1.01 at the ninetieth
percentile, 1.04 at most in a round) and the max filter keeps the highest
over two ProbeBW cycles, so the cruise paces at 0.99 × 1.056 of the line and
adds 4% of a product to the queue every round, with nothing to drain it
before the next probe (two to three seconds, or 63 rounds) or ProbeRTT (every
five seconds in this measurement; draft -07 makes it ten). That
figure is not a property of the draft on a path without a signal; it asks
for ECN (§3.7: measured below) or an estimator that does not keep upward
noise. Nothing in the controller is tuned toward either figure. Reno stays
the default: nothing here is a measurement against a real client.

### BBR with ECN

With ECN, a sender marks its packets "ECT" to say it understands the signal,
and a router whose queue builds turns that mark into "CE", congestion
experienced. draft-ietf-ccwg-bbr-07 §3.7 specifies no response to CE marks,
only that a connection that marks its packets ECT MUST treat them as
congestion. The
response here reads a mark as a loss without the retransmission: a round
that saw one between probes cuts the short-term model to 0.7, and while
probing the marks count with the losses against the 2% that bounds
`inflight_longterm`. Reno and CUBIC hear the same signal as RFC 9002 §7.3.2
and B.7 have it, a congestion event dated by the newest tracked packet the
frame acknowledges, or by the frame's arrival when it acknowledges none: the
window halves (Reno) or takes β (CUBIC), once per recovery period.

`BenchmarkTransferDeepBufferECN` is `DeepBuffer` behind an AQM that marks
a datagram CE once it waits more than 5 ms for the line — the depth of
`Bottleneck`'s buffer — and still drops at 200 ms. It runs over four UDP
sockets on the loopback interface rather than in-memory pairs, the only
transport here that carries the ECN field, and its server is a
`Listener`, which reads each datagram's ECN field with its bytes. Eight
rounds per controller on 2026-10-14, one binary,
`SLUICE_QUIC_CC` the variable; `rtt_x` is the figure to read, the times
are not `DeepBuffer`'s to the millisecond:

| Controller | Transfer, median | Spread | `rtt_x`, median | Spread | Same controller on `DeepBuffer` |
|---|---|---|---|---|---|
| BBR | 791 ms, 5.3 MB/s | 789–795 ms | 1.09 | 1.07–1.21 | 784 ms, `rtt_x` 1.71 (1.64–2.00) |
| Reno | 1.18 s, 3.5 MB/s | 0.86–1.36 s | 1.09 | 1.06–1.18 | 790 ms, `rtt_x` 5.9 |
| CUBIC | 883 ms, 4.7 MB/s | 0.84–1.09 s | 1.09 | 1.08–1.10 | `rtt_x` 8.1 (HyStart++ row above) |

The queue BBR lets build falls from 1.7× the path's round trip to 1.1×
at the same goodput: the marked rounds cut `inflight_shortterm` to 0.7
of the window, the queue drains under the marking threshold, and the
next probe finds the threshold again and goes DOWN on it. This is the
`rtt_x` ≤ 1.5 asked of `DeepBuffer` above, met with the
signal the draft names and not without it. Reno and CUBIC hold the same
queue and pay in goodput, as a loss-driven controller does on a shallow
buffer: every marked round is a window cut, and a 5 ms threshold on a
20 ms path is a quarter of a product. Nothing here is a measurement
against a real client, and the marking AQM is the emulator's: a step at
a threshold, not CoDel's or PIE's.

Marks do not end BBR's Startup, the first phase, where the rate doubles
every round trip: the end of the growth does, or losses. The table gives what
ending it on marks would do, measured on 2026-12-15: Startup ends after a
round with at least six marked packets and more than 2% of its volume marked,
with lower floors for the cut a marked round makes afterwards. Twenty-four
transfers per version and path, the versions alternated; the path is
50 Mbit/s with a 20 ms round trip and a mark at 5 ms of queue, except for
what each row names. The round trip is the transfer's mean, over the
smallest one seen:

| Path | Transfer | Mean time, marks ignored in Startup | Marks end Startup | Mean round trip |
|---|---|---|---|---|
| as above | 4 MiB | 840 ms | 824 ms | 1.33 → 1.18 |
| mark at 1 ms | 4 MiB | 794 ms | **2662 ms** | 1.37 → 1.07 |
| 10 Mbit/s | 768 KiB | 747 ms | 849 ms | 1.46 → 1.13 |
| 200 Mbit/s | 16 MiB | 884 ms | 909 ms | 1.28 → 1.16 |
| round trip of 5 ms | 4 MiB | 733 ms | 763 ms | 1.75 → 1.54 |

Where the network marks early, the first rounds' bursts are marked while
BBR's estimate is still an eighth to two fifths of the line's rate; Startup
ends there, and the slow probes of the next phase have to find the rest.
Two later exits were tried, a marked round that also stopped growing and
Linux's rule of two rounds in a row with half their packets marked: both
avoid that collapse, and both, with the same lower floors, cost about 7%
on that path and 4% on the first one. The price of ignoring marks is a
longer queue, in the last column.

### The gates, one per controller

`gate-path.sh` runs once per controller: CI sets `SLUICE_QUIC_CC` to reno,
cubic and bbr in three parallel jobs, and both sides of the A/B run the same
controller. A controller nobody measures is one whose regressions pass
green. On an identical tree (2026-10-16, eight rounds each) the eight rows
hold within 0.978–1.012 for Reno, 0.991–1.011 for CUBIC and 0.990–1.013 for
BBR.

Under CUBIC, two rows still turned the job red on CI on commits that touched
no Go code: `Bottleneck` (1.076) and `TwoFlows` (1.083). Eighty interleaved
rounds on an identical tree, on four cores, cut into ten passes of eight
(2026-10-19), show why: `Bottleneck` holds within 0.948–1.059, one transfer
landing anywhere between 797 and 954 ms; `TwoFlows` holds within 0.992–1.015
but is bimodal — four transfers in five near 1.46 s, the rest at 1.53–1.64 s
— and the median of eight changes mode when four land high. Resampled from
those 160 transfers, the chance that one pass reads more than 6% slower is
3.9% for `Bottleneck` and 1.1% for `TwoFlows`; at 10%, 0.03% and 0.01%.
Those two rows are therefore judged at 10% under CUBIC, the others stay at
6%. Under BBR, `TwoFlows` alone is judged at 10%: it has the same two modes
there, and one pass in a hundred and twenty would read more than 6% slower
(0.84%, 80 rounds on 2026-10-24). Sixteen rounds at 6% would have left 1.2%
and doubled the job. The initial window halved still turns the cubic job
red, on rows that keep 6% (`Clean` 1.140, `RTT80` 1.077, `BurstLoss` 1.069);
under CUBIC it moves neither `Bottleneck` (0.957) nor `TwoFlows` (1.038).

Under Reno every row keeps 6%, `Bottleneck` included, because Reno paces its
slow start at twice the window per round trip (`newReno.pacingRate`). Every
transfer there has one congestion event, in slow start. At 2.5 times the
window it halved a window of about 160 kB or about 230 kB, depending on
which round overflowed the five-millisecond buffer: 86 transfers of 160
between 824 and 875 ms, 74 between 950 and 1,026 ms, and passes of eight
from 0.927 to 1.159 on an identical tree (2026-10-28, fifteen cores). At
twice the window the early overflow is gone: 80 transfers of 80
within 816–856 ms, median 840 ms, so no two medians of eight can differ
by more than 4.8%. `RTT80Shallow` gains too, 4.6 s against 5.4 s. CUBIC
keeps 2.5: at twice it loses 15% on `RTT80Shallow` (3.8 s to 4.4 s) and
gains nothing on `Bottleneck` (0.991 in its path gate).

A second script, `gate-cc.sh`, holds the two controllers other than
Reno to their own criteria, on one tree and without a base: the median of
`share` on `TwoFlowsVsReno` is 0.70 at most for both (measured: CUBIC
0.51, BBR 0.50); the median round of `RTT80Shallow` is at
least 1.15 times faster on CUBIC than on Reno in the same round (measured:
1.21 to 1.23, median 1.22, 2026-10-28); every round of `DeepBufferECN`
keeps `rtt_x` at 1.5 at most on BBR (measured: 1.05 to 1.09). Both sides of
`RTT80Shallow` have been bimodal, by where the slow start's exit loss lands —
CUBIC 3.7 s or 5.1 s, Reno 5.3 s or 8.6 s on 2026-10-21 — so the median
round is judged, not the worst. The bound of 1.15 sits between the measured
gain and the injection below.

`gate-path.sh` sees a controller that gets worse from one commit to the
next; `gate-cc.sh` sees one that never met its criterion, or drifts from it
by less than 6% a commit. CUBIC's β brought from 0.7 to 0.5 turns the cubic
job red in both scripts — `BurstLoss` 1.566 and `Loss1pct` 1.255 in
`gate-path.sh`, every round of `RTT80Shallow` within 1.06–1.09 in
`gate-cc.sh` (2026-10-28) — and leaves the reno job green (0.991 to 1.007).

`gate-path.sh` watches the rows of its `GATED` list, run by its own CI job
beside `gate.sh`'s on every pull request and every push to `main`. It
differs from `gate.sh` in the three ways these rows require: it builds
`net/quic`'s test binary rather than `internal/bench`'s; it runs the two
binaries unpinned, with the runtime's own `GOMAXPROCS`, since the emulation
sleeps on timers in several goroutines; and it rules on the median of eight
transfers a side, interleaved before/after so drift cancels, red when the
median after is more than 6% above the median before (10% for the rows named
above) rather than on a 3% effect by sign test. Ten passes on an identical
tree kept every ratio within 0.970–1.015; an initial window halved put four
rows 11–24% above. One transfer per round (`-benchtime=1x`): the figure is a
transfer's wall clock, not a rate the harness scales.

`Reorder` stays out of the gate:
on an identical tree its median moved 7% between the two sides (the eight
gated profiles, under 2.1%), because a spurious loss is declared or not by
a few microseconds of scheduling. Its `lost` is no steadier: 21 to 55
spurious losses over 24 transfers: a packet threshold lowered from three
to two moves its median from 34 to 40.5, inside that spread, so a gate on
the count would not see it either. To run the gate by
hand against the tree before a change:

```
internal/bench/scripts/gate-path.sh main
```

## A QUIC socket in a burst

What a UDP socket drops when a burst lands faster than its reader takes it
(`BenchmarkUDPReceiveBurst`, `internal/bench`, Linux only). A sender writes
datagrams of 1,200 bytes as fast as the loopback takes them; a reader drains
the socket at the same time, one read per datagram followed by nothing
(`work=0s`) or by 2µs of busy work — about what one datagram costs through
`net/quic`'s receive path: 1.8µs for `BenchmarkConnReceivePacket` (header,
Open, frames, delivery), four runs on the same machine. The unit is
datagrams lost per burst — sent minus received — and the kernel agrees to
the datagram: `RcvbufErrors` of `/proc/net/snmp` moved by exactly as much in
every round. Counts, not times, so no pairing is needed; six rounds of
twenty bursts each, measured 2026-11-10 in the devcontainer
(`net.core.rmem_default` 212,992 bytes, `rmem_max` 4 MiB, so 7 MiB asked is
8 MiB granted, the kernel doubling the request within the cap).

| reader | burst | default buffer (208 KiB): lost per burst, six rounds | 7 MiB asked (8 MiB granted) |
|---|---|---|---|
| reads only | 1,024 | 0, 0, 2.5, 0, 24.0, 0 | 0 in every round |
| reads only | 8,192 | 0, 1.9, 0, 3.9, 9.8, 5.2 | 0 in every round |
| 2µs per datagram | 1,024 | 3.9, 1.1, 0.3, 4.8, 2.2, 0 | 0 in every round |
| 2µs per datagram | 8,192 | 10.4, 25.0, 23.2, 26.4, 12.2, 29.0 | 0 in every round |

The default buffer lost datagrams in 17 rounds of 24, the 7 MiB one in none.
A lost datagram is a lost packet to the connection, which its congestion
controller answers by sending less; `udp.Listen` therefore asks for
`udp.ReceiveBuffer`, 7 MiB. On a host whose `net.core.rmem_max` is lower —
208 KiB is the common kernel default — the request is capped there without
an error; the `udp-rmem` check of `audit` says so and names the sysctl. To
measure again:

```
go test -run '^$' -bench BenchmarkUDPReceiveBurst -benchtime=20x -count=6 ./internal/bench/
```

## Stream deadlines that mature one by one

What it costs `net/quic` to keep and wake n stream deadlines
(`BenchmarkStreamDeadlinesMature`, `net/quic`). The HTTP/3 server sets a
fresh write deadline on a stream before each write, so n streams a peer
starves of credit carry n deadlines that mature one after another. One op
is that round — n `SetWriteDeadline` calls, then the timer loop's n
wake-ups, the benchmark playing the loop — and the figure is the op divided
by n. The deadlines are in a heap: 0.23 µs, 0.31 µs and 0.36 µs per stream
at 100, 1,024 and 8,192 streams, a log n per set and per maturity. Walking
every stream under the connection's lock for each matured deadline costs
1.6 µs, 15.9 µs and 147 µs, the n². Paired by `ab.sh`, eleven
rounds, the medians of the walk/heap ratio are ×6.9, ×51 and ×410;
measured 2026-11-12 in the devcontainer, on mains power.

```
BINDIR=<dir> internal/bench/scripts/ab.sh StreamDeadlinesMature 11
```

**Writers parked on their stream's credit.** A peer can starve n streams of
credit and still acknowledge what the connection sends. Each stream's credit
is waited on apart, and only its own MAX_STREAM_DATA, deadline, reset or the
connection's end wakes its writer. On one shared condition, every
acknowledgement that acknowledged something wakes every parked writer, to
take the connection's lock and park again
(`BenchmarkAckWithWritersParkedOnStreamCredit`, `net/quic`: one op is one
ACK through `handleAck`, with n real writers parked). The cost is the
scheduler's, so the pairing ran unpinned (`CORE=`); eleven rounds,
2026-11-12, medians per ACK, shared then apart: 279 and 282 ns with no
writer, 1,579 and 287 ns with 64, 50,257 and 293 ns with 1,024. Pinned to
one core the two read alike: the woken writers run only when the benchmark
is preempted, and their cost spreads over thousands of ACKs.

```
CORE= BINDIR=<dir> internal/bench/scripts/ab.sh AckWithWritersParked 11
```

## Credit a byte at a time

What one MAX_DATA frame costs when it raises a spent connection window by a
single byte while N writers are parked on it (`BenchmarkCreditTrickle`,
`net/quic`): a peer granting its credit a byte at a time. The writers out of
the connection's credit form a queue, each waiting on its own stream's
condition, and a MAX_DATA wakes the first, which passes the turn on when it
leaves credit behind.

The measurement behind that choice compares one condition every frame wakes
whole — one writer takes the byte, the others park again — with a condition
of the connection's credit alone, woken one writer at a time. Paired A/B,
twelve alternated rounds, same machine, 2026-11-12 (`3e80149`), mean per
frame and rounds won by the second:

| N | all woken | one at a time | won |
|---|---|---|---|
| 1 | 287 ns | 289 ns | 3/12, noise |
| 64 | 1811 ns | 288 ns | 12/12 |
| 1024 | 78698 ns | 434 ns | 12/12 |

The cost does not grow with N: a peer does not buy N wake-ups with
three bytes.

The queue adds what a shared condition cannot do: a write deadline, a reset
or a STOP_SENDING wakes the one writer it ends, not all of them
(`BenchmarkStreamDeadlineBesideParkedWriters`, several cores: 137, 141 and
143 ns per deadline with 1, 64 and 1024 writers parked, against 140 ns, 555
ns and 20 µs on the shared condition). It costs a few nanoseconds per frame
here (2026-11-18, `f05f744`): paired A/B, twelve rounds, 288 → 297, 306 →
317 and 303 → 325 ns at 1, 64 and 1024, rounds won 5, 4 and 4 of 12.

## A pool lend, looking at the idle connection

`postgres.Pool` looks at an idle connection's socket before it lends it, so
that one the server ended while it waited is replaced rather than handed to
a caller (ADR 0022). `BenchmarkPoolLendIdle` (`database/postgres`) lends and
gives back one idle connection over a loopback socket nobody writes to:
62 ns before the look, 560 ns with it, ×9.1 at the median of fifteen rounds
paired by `internal/bench/scripts/ab.sh` (8.96 to 9.37, `CORE=6`,
`GOMAXPROCS=1`, 2026-11-19). The look is one `recv` with
`MSG_PEEK|MSG_DONTWAIT`. A read with a deadline 10 µs ahead, tried first,
read 547 µs per lend: the timer's wake-up, not the read.

## Redis, a batch against one command at a time

A thousand GETs of keys that exist, against Valkey 8.1 in a container on
the same machine, reached over the container network
(`BenchmarkGetPipelined` and `BenchmarkGetOneByOne`, `database/redis`,
`SLUICE_REDIS` set). In one `Pipeline` call — one write, one round trip —
559 ns per key; one `Pipeline` per key, a round trip each, 147,739 ns per
key: the round trip is the cost, and the batch pays it once. Medians of
three runs, 2026-11-12, one core, mains power; 18 allocations per thousand
keys pipelined (the replies and their arena), 6 per key one by one.

```
SLUICE_REDIS=<host:port> go test -run '^$' -bench 'Get(Pipelined|OneByOne)' -count 3 -cpu 1 ./database/redis/
```

## Joins and hydration, in isolation

The figures the guides and the architecture quote for choosing a join, and
for the generated hydration.

The four joins are measured in the same runs, so they compare with each
other: 65,536 rows a side, sorted, joined one to one through `join.MergeJoin`,
through the hash table, and through the interval join on a zero-width and on
a ±2 s window (`internal/bench`). Six runs of one second, median,
2026-10-28, go1.26.9, 15 cores, under WSL2, not pinned.

| benchmark | ns per element | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkJoinMerge` | 19.0 | 18.8–19.5 | 25,464 | 20 |
| `BenchmarkJoinHash` | 93.2 | 83.8–118.4 | 8,421,987 | 599 |
| `BenchmarkIntervalJoinNarrow` (zero-width window) | 82.8 | 81.9–83.8 | 24,252 | 56 |
| `BenchmarkIntervalJoinWide` (±2 s window) | 140 | 139–146 | 92,541 | 105 |

The hash join's spread is the widest of the four on every run of this
machine: its 8.4 MB table is rebuilt on each run, and the collector's pace
moves with it. Read the merge join's gap to it as a factor of four to five.

`GeneratedHydrate` decodes 1,024 rows of six columns into a struct through
the code `sluicegen` writes, a nullable `*string` and a copied string
included (`database/postgres/internal/entity`). Six runs of one second,
median, 2026-10-23, same machine.

| benchmark | ns per row | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkGeneratedHydrate` | 53.8 | 52.8–55.7 | 21,846 | 2,048 |

---

## Measured in one session

The tables between `consolidate` markers, which
`internal/bench/scripts/consolidate.sh` writes, on one machine. Run whole,
the script measures them in one session, because absolute figures do not
transfer from one session to the next: those with no date of their own come
from the session whose conditions follow. A table measured again since, and
what the text adds to a table, gives its own date and conditions: compare
the rows of one table, not two tables.

### Conditions

<!-- consolidate: conditions -->
| | |
|---|---|
| Date | 2026-08-21 12:05 UTC |
| Go | go1.26.6 |
| CPU | AMD Ryzen AI 9 465 w/ Radeon 880M |
| Cores | 15 |
| Kernel | Linux 6.18.33.2-microsoft-standard-WSL2 |
| PostgreSQL | 15.19 |
| Server | 127.0.0.1:5433 (loopback) |
| benchtime | 1s × 3, median reported, spread = (max-min)/median |
| Pinned | core 14, GOMAXPROCS=1, except where concurrency is the point |
<!-- /consolidate -->

**This is a laptop under WSL2, not a measurement rig.** Linux neither sees nor
controls the host clock here; two sequential runs of the same binary differ by
up to 14%, and the network-bound rows are worse than that at a short benchtime.
Read ratios rather than absolutes, and prefer the paired verdicts at the end
over any single row above them.

A **spread** over 15% is flagged with `**`. Those rows should not be quoted:
the run-to-run variation is larger than most of the differences the table is
being read for. Raise `BENCHTIME` and re-run before believing them — a point
read measured 127 µs in one run and 318 µs in another at `BENCHTIME=300ms`,
and settled at 285-298 µs across five runs of 1s.

### Connector, against pgx / lib/pq / database/sql

One connection each, `postgres.Pool` aside: the comparison measures the
protocol and the codecs, and one across pools would measure pooling.

**Measured on 2026-10-19, outside the session above.** The conditions differ
from the "Conditions" table: Go 1.26.9, kernel
6.18.54.1-microsoft-standard-WSL2, the same CPU (AMD Ryzen AI 9 465),
PostgreSQL 17.11 in the devcontainer's `postgres` container (a Docker
bridge, not loopback; data on a 512 MB tmpfs, `fsync` off). Same protocol: 1
s × 3, median, core 14, `GOMAXPROCS=1`. The absolute values in this table do
not compare with the other sections of this file; the ratios within it do.
`bench_copy` is `UNLOGGED` and emptied after every COPY, outside the timer:
the two COPY rows leave out the server writing the WAL, which is the same
work for both clients. The tables are loaded by `go run
./internal/bench/cmd/pgfixtures`, which reads `SLUICE_PG*`.

<!-- consolidate: connector -->
| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkPGAnyPgxSQL` | 326525 ns | ±3% | 96169 B | 3486 |
| `BenchmarkPGAnyPgx` | 362928 ns | ±8% | 114321 B | 2770 |
| `BenchmarkPGAnySluiceFetchAll` | 347519 ns | ±2% | 471 B | 12 |
| `BenchmarkPGAnySluiceCached` | 345199 ns | ±1% | 471 B | 12 |
| `BenchmarkPGAnySluice` | 348790 ns | ±1% | 473 B | 12 |
| `BenchmarkPGCopyPgx` | 8344756 ns | ±3% | 3492470 B | 99800 |
| `BenchmarkPGCopySluice` | 7322436 ns | ±1% | 2367172 B | 14 |
| `BenchmarkPGPointLibPQ` | 302271 ns | ±1% | 944 B | 26 |
| `BenchmarkPGPointPgxSQL` | 146520 ns | ±5% | 872 B | 19 |
| `BenchmarkPGPointPgx` | 141672 ns | ±4% | 664 B | 10 |
| `BenchmarkPGPointSluiceFetchAll` | 146497 ns | ±11% | 424 B | 12 |
| `BenchmarkPGPointSluiceCached` | 155305 ns | ±5% | 424 B | 12 |
| `BenchmarkPGPointSluice` | 154913 ns | ±1% | 424 B | 12 |
| `BenchmarkPGWideLibPQ` | 14126229 ns | ±1% | 5819629 B | 478505 |
| `BenchmarkPGWidePgxSQL` | 12990871 ns | ±2% | 5819996 B | 478513 |
| `BenchmarkPGWidePgx` | 9382291 ns | ±2% | 6740578 B | 280008 |
| `BenchmarkPGWideSluiceFetchAll` | 9777159 ns | ±3% | 6394 B | 23 |
| `BenchmarkPGWideSluice` | 10178372 ns | ±3% | 6711 B | 23 |
<!-- /consolidate -->

#### A point read with no option

Measured 2026-10-13. A connection keeps its prepared statements by default
(up to 512) and asks for the whole result of a statement whose last
execution fit in one batch (`FetchAuto`). `BenchmarkPGPointSluice`, which
sets nothing, therefore pays a single round trip from its second execution
on: one write and one read per query (`writes/op` = 1, `reads/op` = 1 with
`SLUICE_PG_COUNT=1`), as pgx does.

- Against pgx, in the same binary, 15 alternating rounds (plus one
  discarded), 2 s each, core 6, `GOMAXPROCS=1`: medians 196 µs against
  197 µs, sluice slower in 7 rounds of 15. No detectable difference (sign
  test, p = 1).
- Against the same read in two round trips, paired over 8 rounds:
  184 µs against 367 µs (−50%), faster in 8 rounds of 8.

Server: the `postgres` container (PostgreSQL 17.11, Docker bridge). The
table above, measured on 2026-10-19 against the same server, has the same
default (155 µs against 142 for pgx in that unpaired run; the paired
verdict above is the one to read).

#### First and last batch of a wide read

Measured 2026-10-13. The table above gives a mean per complete read. The
wide read (`bench_wide`, 20,000 rows of eleven columns, about 2.5 MB on the
wire) also records, query by query, two delays counted from the call: the
first batch in the caller's hands (TTFB, *time to first batch*) and the end
of the result (TTLB, *time to last batch*). pgx hands over one row at a
time: its first batch is its first row. sluice hands over batches of 1,024
rows. `BenchmarkPGWideSluiceFetchAll` is the same read with `FetchAll`: one
`Execute` for the whole result, the server sends every row while the client
decodes, and the caller receives the same batches of 1,024 rows.

Fifteen paired rounds (the first one dropped), the three benchmarks back to
back in one process each round, `-benchtime 2s`, core 6, `GOMAXPROCS=1`.
Server: PostgreSQL 17.11 in the container next to the development container
(a Docker bridge, as for the table above, on another day). Median of the
rounds, in µs; a round counts 150 to 200 reads, so its p99.9 is the slowest
one:

| benchmark | ns/op | TTFB p50 | p90 | p99 | p99.9 | TTLB p50 | p90 | p99 | p99.9 |
|---|---|---|---|---|---|---|---|---|---|
| `BenchmarkPGWidePgx` | 9.97 ms | 255 | 419 | 730 | 1,033 | 9,927 | 11,058 | 13,202 | 14,087 |
| `BenchmarkPGWideSluice` | 13.45 ms | 711 | 818 | 1,331 | 1,428 | 13,275 | 14,335 | 18,132 | 19,474 |
| `BenchmarkPGWideSluiceFetchAll` | 10.42 ms | 724 | 846 | 1,408 | 1,723 | 10,334 | 10,931 | 13,821 | 16,616 |

Sign-test verdicts, 14 rounds:

- `FetchAll` against the default: −22.5% in ns/op, 14 rounds of 14; TTLB p50
  −22.4%, 14 of 14; TTFB unchanged (noise). The 3.5 ms gap with pgx is
  therefore first the round trip per batch: in this measurement the default
  read asked for one batch at a time, after delivering the previous one, and
  the server waited while the client decoded. Twenty batches, twenty waits:
  3.0 ms of the 3.5. Asking ahead, in the next section, removes them.
- `FetchAll` against pgx: +4.2% in ns/op (13 rounds of 14), TTLB p50 +4.1%
  (12 of 14). 0.4 ms remain. It is not decoding: on a CPU profile, the
  sluice client spends 31% of the read idle, waiting on the socket, and
  decoding is a quarter of its busy time; pgx is busy throughout, mostly
  allocating (`mallocgc` 43%). Nor is it the number of reads: sluice makes
  about 300 `read` calls per query, 8 KiB each, pgx about 540. The
  remainder is named in the next section: an idle client is slow to wake.
- sluice's TTFB (711 µs against 255) is the batch size, not a delay: 1,024
  rows at pgx's pace take about 510 µs, plus its first byte. A smaller batch
  arrives sooner; that is what `BatchRows` sets.

```
cd benchmarks && go test -run '^$' -bench 'PGWide(Sluice|SluiceFetchAll|Pgx)$' -benchtime 2s
```

#### Two batches asked for ahead

Measured 2026-10-13. The default read sends the `Execute` for the next two
batches, more where the round trip is long
([below](#asking-ahead-by-the-shortest-batch)), as soon as the portal
suspends, before the batch in hand reaches the consumer: the server produces
batch k+1 while the consumer works through batch k, and finds the request
for k+2 waiting. Same protocol as above, fifteen paired rounds, a binary
that asks for one batch at a time (before) and one that asks ahead (after)
back to back in each round. The machine was slower than for the table above,
so the absolute figures do not compare with it; the ratios within a round
do:

| benchmark | ns/op | TTFB p50 | p90 | p99 | p99.9 | TTLB p50 | p90 | p99 | p99.9 |
|---|---|---|---|---|---|---|---|---|---|
| `BenchmarkPGWidePgx` | 13.11 ms | 359 | 545 | 951 | 1,236 | 12,764 | 14,953 | 20,811 | 23,249 |
| `BenchmarkPGWideSluice`, before | 18.53 ms | 973 | 1,288 | 1,836 | 1,965 | 17,914 | 21,431 | 27,440 | 28,609 |
| `BenchmarkPGWideSluice`, after | 14.64 ms | 1,044 | 1,437 | 1,904 | 2,001 | 14,192 | 16,698 | 21,153 | 23,748 |
| `BenchmarkPGWideSluiceFetchAll` | 13.85 ms | 1,009 | 1,299 | 1,946 | 2,171 | 13,380 | 15,195 | 22,990 | 24,138 |

- After against before: −22.9% in ns/op, 15 rounds of 15; TTLB p50
  −21.9%, 15 of 15. The round trip per batch is gone.
- The first batch pays for it: TTFB p50 +5.6% (worse in 14 rounds of 15),
  about 70 µs, the write of the two `Execute` messages, which goes out
  before the first batch is handed over.
- After against `FetchAll`: +6.1% in ns/op (worse in 13 of 15). The cause is
  the write once per batch, where `FetchAll` writes once per query. Counted
  on the socket (a `net.Conn` that reads and writes through
  `syscall.RawConn` and counts every call and every `EAGAIN`, the "not
  ready, wait" answer of a non-blocking socket): the default makes 21
  writes per query and spends 365 µs inside them, `FetchAll` one write and
  41 µs; a write costs about 16 µs on this machine (a Docker bridge under
  WSL2). Everything else is equal: 157 parked reads per query on both
  sides, 7.5 ms waiting for the server on both, so the server is no slower
  to resume a suspended portal than to continue one. With a consumer that
  works (300 µs of CPU per batch, next point), the gap is 1.7% (median of
  six rounds), within the 3% the writes cost. Asking for batches two at a
  time would halve the writes (about 160 µs, 1.5%) and lengthen an early
  stop's drain to three batches; not done.
- `FetchAll` against pgx: sluice waits for the server, pgx does not. sluice
  decodes faster than the server sends, empties the socket and parks its
  read 157 times per query (7.5 ms waiting, 5.3 ms of system CPU); pgx,
  busy allocating, parks 15 times (0.95 ms). Each park puts the core to
  sleep and the next segment has to wake it. A consumer that works shows
  it: 300 µs of CPU per batch, 6 ms per query, makes the read *faster*,
  10.75 ms to 9.88 ms (median of three rounds), 16 parks per query, below
  pgx's 10.6 ms the same session. The 0.4 ms are the cost of waking an
  idle client on this machine, paid only by a consumer that does nothing
  with its rows; the connector has nothing to fix there.
- Two variants measured and rejected: one batch asked for ahead (−4.7%, 9
  rounds of 15, not significant: the server still waits for batch k+1 to
  be read before it hears of k+2), and two batches kept asked for but
  topped up after delivery (−13.6%, 15 of 15, TTFB unchanged: the server
  idles while the consumer works).
- An early stop drains the batches asked for ahead, two here, where asking
  one at a time drains none (`QueryConfig.BatchRows`). A `Demand` whose
  bound moves keeps one request per batch, because the request depends on
  what the consumer says ([below](#under-a-demand-that-holds)).

`SLUICE_PG_COUNT=1` adds the socket counts to the output of the wide reads,
`SLUICE_PG_SPIN=300us` the consumer's work per batch.

### Remote reads

**Measured on 2026-10-19**, in the conditions of the "Connector" re-measure
above (the same PostgreSQL 17.11 container, core 14, `GOMAXPROCS=1`), with a
round trip — the time a message takes to reach the server and come back —
added by a proxy. The proxy is `TestPGDelayProxy`
(`benchmarks/pgdelay_test.go`): a process of its own, pinned to cores 0-5,
that holds every segment half the round trip in each direction. It emulates
latency alone; the bandwidth stays loopback's.

Wide read (`bench_wide`, 20,000 rows of eleven columns, batches of 1,024),
paired A/B by `ab.sh`, 14 rounds of 1 s, medians in ms. Before: the
adaptive ask-ahead depth alone; after: the end-of-read `ReadyForQuery` also
read behind the next query. `FetchAll` and pgx do not run the changed code:
they are the controls.

| benchmark | loopback | 1 ms | 10 ms |
|---|---|---|---|
| `PGWideSluice` (default) | 10.21 → 10.06 | 15.24 → 14.90 (−2.5%, 11/13) | 34.04 → 22.97 (−32.2%, 13/13) |
| `PGWideSluiceFetchAll` | 10.13 → 9.86 | 14.22 → 14.21 (noise) | 21.83 → 21.75 (noise) |
| `PGWidePgx` | 10.09 → 10.04 (noise) | 13.63 → 13.66 (noise) | 21.22 → 21.24 (noise) |
| `PGWideSluiceDemand` | 13.90 → 14.10 (noise) | 38.07 → 36.70 (−3.2%, 12/13) | 230.96 → 221.04 (−4.4%, 13/13) |

- On loopback, the default and `FetchAll` both gain 2.6 to 2.7% (12/13).
  `FetchAll` does not run the changed code, so that is a bias the two
  binaries share, not a gain; a second pass puts the default at noise
  (7/13). `Demand` read `SLOWER` +2.3% (1/13) on the first pass and noise
  on the second (+1.4%, 8/13); the table gives the second.
- At a distance, the default's gap to `FetchAll` goes from 7.2% to 4.8% at
  1 ms and from 56% to 5.6% at 10 ms. No structural round trip is left
  between the two: the closing `Sync` leaves without being waited for, and
  a statement already seen sends its Executes ahead with the query. The
  1.2 ms left at 10 ms came from the depth: see "Asking ahead by the
  shortest batch" below.
- `Demand` still kept one request per batch here, after delivery: twenty
  round trips per read, ten times `FetchAll` at 10 ms. The next section
  measures the fix.
- What the change lets through: a SELECT, VALUES or TABLE read outside a
  transaction block is reported complete at its last row, before its
  commit, and a commit that fails then — a function it calls that writes,
  a deferred constraint — is logged, not returned. A read inside a block
  and a statement that may write still wait for their `ReadyForQuery`.

#### Under a demand that holds

**Measured on 2026-10-19**, same conditions, same proxy. Before: a demand
asked one batch at a time; after: a demand whose bound does not move and
that has no limit asks ahead like a query without one. The default does not run the
changed code: it is each series' control.

| benchmark | loopback | 1 ms | 10 ms |
|---|---|---|---|
| `PGWideSluiceDemand` | 13.68 → 10.81 (−20.8%, 13/13) | 38.92 → 16.01 (−58.6%, 13/13) | 220.87 → 24.60 (−88.8%, 13/13) |
| `PGWideSluice` (default, control) | 10.68 → 10.65 (noise) | 16.29 → 16.36 (noise) | 23.99 → 24.81 (noise) |

- The demand is now within 2% of the default at all three distances. The
  1 ms and 10 ms series are slower than the table above for both
  benchmarks (the default at 24.81 against 22.97): that is the machine's
  state on the day, which the control carries too.
- The top-up leaves before the batch is delivered, as without a demand.
  Sent after delivery, it stays 15% behind the default on
  loopback with as many Executes in flight; sent before, there is no gap.
- What the demand pays: a bound that moves while batches are asked ahead
  makes them worthless (they continue the old portal), so they are read
  and dropped up to the re-bind's `BindComplete` — about one round trip of
  the server's work. After a move nothing is asked ahead until the bound
  holds for a batch: `AdvanceBy`, which moves on every batch, pays that
  once per read. A limit asks for one batch at a time, sized to it.

#### Asking ahead by the shortest batch

**Measured on 2026-10-19**, same conditions, same proxy. Before: the depth
came from the statement's latest first batch; after: a statement's depth (⌈RTT / T₁⌉ + 1, the number of
batches asked ahead) comes from the shortest first batch the statement has
timed rather than from its latest. T₁ is the time of the first batch, from
the `BindComplete` to the `PortalSuspended`: the server's work plus
whatever delayed this side, and only the second varies. Timed on its latest
read alone, the same statement was given depths from 11 to 31 at 10 ms for
one result of 20 batches.

The long read (`PGLongSluice`) is the wide read five times over: 100,000
rows, 98 batches, more than one depth covers at 10 ms; the 20-batch read
fits whole in one depth and hides the steady state. `PGStopSluiceBatched`
stops at the first batch of the long read: the batches asked ahead are read
and dropped, then the closing `Sync`'s `ReadyForQuery`; that is what the
depth costs a consumer that stops. `FetchAll` and pgx are the controls.

| benchmark | loopback | 1 ms | 10 ms |
|---|---|---|---|
| `PGWideSluice` (default) | 10.66 → 10.65 (noise) | 14.90 → 14.23 (−5.5%, 13/13) | 23.55 → 22.68 (−3.0%, 13/13) |
| `PGWideSluiceFetchAll` | 10.50 → 10.62 (+1.3%, 0/13) | 14.57 → 14.31 (noise) | 21.89 → 21.84 (noise) |
| `PGWidePgx` | — | 13.71 → 13.73 (noise) | 21.40 → 21.53 (noise) |
| `PGLongSluice` | 60.34 → 61.54 (noise) | 73.60 → 71.76 (noise) | 91.55 → 82.34 (−9.3%, 11/11) |
| `PGLongSluiceFetchAll` | — | 75.24 → 75.38 (noise) | 81.75 → 81.65 (noise) |
| `PGStopSluiceBatched` | 2.36 → 2.36 (noise) | 5.07 → 6.46 (+27.6%, 0/13) | 28.08 → 33.29 (+19.6%, 0/13) |

- The default's gap to `FetchAll` on the wide read goes from 7.6% to 3.9%
  at 10 ms, and from 2.3% to none at 1 ms. On the long read at 10 ms, from
  12% to 0.8%: with the previous depth, the server waited for part of every
  round trip. At 1 ms the batched long read is already ahead of `FetchAll`.
- The long read on loopback and at 10 ms ran under the `PGTmpLong…` names
  of a temporary file with the same code; the 10 ms series has 12 rounds
  (11 pairs judged), the others 14. At 10 ms each row comes from its own
  series, paired within itself. `FetchAll`'s +1.3% on
  loopback is a bias the two binaries share: it does not run the changed
  code.
- What the change costs: a consumer that stops at the first batch waits
  1.4 ms longer at 1 ms and 5.2 ms longer at 10 ms, the extra batches it
  drains. That is the round trip of the server's work a stop was meant to
  cost (see `depth` in `database/postgres`); the previous depth undercut
  it. On loopback nothing moves.
- A margin on the formula (×1.5 or ×2 on ⌈RTT / T₁⌉) was measured first:
  ×2 brought the wide read to 4.0% of `FetchAll` at 10 ms, as close as the
  shortest batch, but by asking for two round trips of the server's work,
  which every stop would drain, instead of correcting the estimate.

### Codec, in isolation

<!-- consolidate: codec -->
| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkPGDecodeInt8ArrayPgxFlat` | 5204 ns | ±2% | 8256 B | 4 |
| `BenchmarkPGDecodeInt8ArrayPgx` | 5330 ns | ±3% | 8272 B | 5 |
| `BenchmarkPGDecodeInt8ArraySluice` | 687 ns | ±0% | 0 B | 0 |
| `BenchmarkPGEncodeInt8ArrayPgxFlat` | 13933 ns | ±0% | 7736 B | 965 |
| `BenchmarkPGEncodeInt8ArrayPgx` | 14484 ns | ±1% | 7760 B | 966 |
| `BenchmarkPGEncodeInt8ArraySluice` | 492 ns | ±4% | 0 B | 0 |
<!-- /consolidate -->

### Web pipeline, in process

No socket, no kernel. See the socket table below before drawing anything from
the ordering here.

<!-- consolidate: web -->
Measured apart from the session above, by the same method: 2026-11-12 09:42 UTC, go1.26.10, load 1.72.

| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkWebChi` | 2015 ns | ±4% | 2584 B | 23 |
| `BenchmarkWebEcho` | 1669 ns | ±6% | 1152 B | 18 |
| `BenchmarkWebGin` | 1688 ns | ±2% | 1864 B | 19 |
| `BenchmarkWebNetHTTP` | 1724 ns | ±4% | 1928 B | 21 |
| `BenchmarkWebSluice` | 2002 ns | ±2% | 2032 B | 25 |
<!-- /consolidate -->

### Web pipeline, over a socket

Not pinned: a socket benchmark needs a client and a server at once, and pinning
both to one core measures their contention.

<!-- consolidate: socket -->
Measured apart from the session above, by the same method: 2026-11-12 09:43 UTC, go1.26.10, load 1.44.

| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkSocketChi` | 197049 ns | ±3% | 10854 B | 113 |
| `BenchmarkSocketConcurrentFiberFasthttp` | 1265271 ns | ±1% | 213205 B | 2676 |
| `BenchmarkSocketConcurrentNetHTTP` | 1457714 ns | ±4% | 345410 B | 3616 |
| `BenchmarkSocketConcurrentSluice` | 1427958 ns | ±6% | 348634 B | 3806 |
| `BenchmarkSocketEcho` | 196407 ns | ±3% | 9337 B | 108 |
| `BenchmarkSocketFiberFasthttp` | 203073 ns | ±4% | 6655 B | 82 |
| `BenchmarkSocketGin` | 188412 ns | ±11% | 10131 B | 109 |
| `BenchmarkSocketNetHTTP` | 196824 ns | ±12% | 10073 B | 111 |
| `BenchmarkSocketSluice` | 198264 ns | ±3% | 10325 B | 117 |
<!-- /consolidate -->

#### What `nosniff` costs (2026-11-12)

The table above gives 117 allocations per request to `BenchmarkSocketSluice`
and 111 to `BenchmarkSocketNetHTTP`. `web.WriteJSON` sends
`X-Content-Type-Options: nosniff` with every JSON document; on the
benchmark's client, `net/textproto` allocates that header's key, which is
not in its table of common headers, and the other contenders do not send it.
On the server, `WriteJSON` sets its three or four header values in one slice
per response rather than one per `Header.Set`: 115 instead of the table's
117 (`BenchmarkWebSluice` 23 instead of 25), time at noise (paired A/B, 7
rounds of 11).

#### The connection budget and the batch bound (2026-10-14)

`net/httpstream` closes an HTTP/1.1 connection after
`Config.MaxRequestsPerConn` requests (1024 by default), and a client that
does not pipeline — `net/http`'s own client, most load generators — dials
again: a TCP handshake and a full TLS 1.3 handshake that `net/http`'s server
never asks for. `BenchmarkConnLimitTLS*`
(`internal/bench/connlimit_test.go`) prices it on this machine (Ryzen AI 9
465 under WSL2, loopback, eight clients with one connection each, no session
resumption, client and server on the same CPU), 15 paired rounds by
`versus.sh`: 1024 against unbounded, **+3.7% per request** (the budget won 0
of 14 rounds); 16 against unbounded, +224%, which gives the handshake
itself: (115.1 − 34.9) µs × 16 ≈ 1.3 ms for both halves, and 1.3 ms ÷ 1024 ≈
1.25 µs predicts +3.6% of a 35 µs round trip. The measured gap is the
handshake and nothing else. On a deployment only the server's half lands on
its CPU. The default stays. What this does not measure is the tail: over a
20 ms network each reconnection holds one request in 1024 for two extra
round trips, which is what the p99.9 of the [comparison
study](../comparison/README.md) is there to show.

`Config.Advanced.MaxRequestsPerBatch` only binds for a client that pipelines.
`BenchmarkBatchLimitTLS*`, one connection with 256 requests written before
any answer is read: 8 against 64, +83% per request (0 of 14); 256 against
64, −16% (12 of 14), one response write per batch instead of four. The
default stays at 64, the bound on what one burst may allocate; a consumer
measured pipelining more than 64 deep is the condition to revisit it.

### The gateway, with a database behind it

Sixty-four concurrent requests, each needing one row. Not pinned, for the same
reason.

<!-- consolidate: gateway-db -->
| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkWebDBLibPQOneConn` | 24689962 ns | ±2% | 483135 B | 3264 |
| `BenchmarkWebDBPgxOneConn` | 12926242 ns | ±3% | 457682 B | 2150 |
| `BenchmarkWebDBPgxPool16` | 1915795 ns | ±3% | 455170 B | 2094 |
| `BenchmarkWebDBPgxPool64` | 1279128 ns | ±8% | 449370 B | 1962 |
| `BenchmarkWebDBSluiceOneConn` | 898204 ns | ±6% | 470318 B | 2251 |
<!-- /consolidate -->

#### The gateway, against a bounded backend

The benchmarks of `gateway/`, outside the paired gate: they measure the
scheduler as much as the code. A resource serves 16 queries at once and each
sleeps 100 µs; 256 callers. Under WSL2 that sleep lasts close to a
millisecond, the same rounding that hits `Within`, so the ratios below are
those of a query of about 1 ms. Three runs of 2 s, median, 2026-10-22,
15 cores.

| benchmark | ns per call | throughput ratio |
|---|---|---|
| `BenchmarkPerCallRoundTrip` | 63,988 | 1 |
| `BenchmarkBatchedRoundTrip` | 5,389 | 11.9 |
| `BenchmarkBatchedParallelRoundTrip` | 4,142 | 15.4 |
| `BenchmarkBatchedNothingBehind` | 3,688 | — |
| `BenchmarkLoneCall` | 1,110,493 | — |

`BatchedNothingBehind` is the gateway's own price, with nothing to
amortise. `LoneCall` is one caller under a `Within` of 500 µs: it waits for
the clock, not for company. The bound on the resource is what makes the
comparison one: the benchmark's comment tells why.

### Partitioning by principal

<!-- consolidate: partitioning -->
| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkPartitionAllDistinct` | 1243 ns | ±2% | 0 B | 0 |
| `BenchmarkPartitionSingleTenant` | 454 ns | ±3% | 0 B | 0 |
<!-- /consolidate -->

### Statement cache

This table is measured apart from the rest of the page, by the same method
on the same machine (core 14 pinned, `GOMAXPROCS=1`, 1 s × 3, median); the
dated line inside its markers says when. `PGPrepareOff` runs with the cache
off, and pays the parse on every query: 14% over the hit (648 against 568
ns). `PGPrepareMissUnbounded` grows its table while it is measured, and its
spread stays wide from one run to the next (±19% and ±22% in the last two).

<!-- consolidate: statement-cache -->
Measured apart from the session above, by the same method: 2026-10-30 08:00 UTC, go1.26.9, load 0.54.

| benchmark | median | spread | B/op | allocs/op |
|---|---|---|---|---|
| `BenchmarkPGPrepareHit` | 568 ns | ±1% | 80 B | 5 |
| `BenchmarkPGPrepareMissUnbounded` | 1852 ns | ±22% ** | 1127 B | 9 |
| `BenchmarkPGPrepareOff` | 648 ns | ±0% | 80 B | 5 |
| `BenchmarkStmtCacheChurn` | 125 ns | ±1% | 55 B | 3 |
| `BenchmarkStmtCacheHit` | 15 ns | ±2% | 0 B | 0 |
<!-- /consolidate -->

### Paired verdicts

A single run of each contender produces numbers in an order, which invites
ranking. The sign test says which of those differences survive interleaving.

<!-- consolidate: verdicts -->
| pair | first | second | verdict | sign test |
|---|---|---|---|---|
| `BenchmarkSocketNetHTTP` vs `BenchmarkSocketSluice` | 183857 ns | 183752 ns | noise | 5/12 wins, 10 needed |
| `BenchmarkSocketGin` vs `BenchmarkSocketSluice` | 177060 ns | 177126 ns | noise | 8/12 wins, 10 needed |
| `BenchmarkSocketNetHTTP` vs `BenchmarkSocketFiberFasthttp` | 175211 ns | 191202 ns | SLOWER +8.8% | 0/12 wins, 10 needed |
<!-- /consolidate -->
