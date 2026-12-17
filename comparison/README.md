# comparison — the study's own apparatus

This directory holds what the comparison study runs, starting with the
Sluice.go server it measures. It is **not** a result: nothing measured on a
developer's machine is published here, not even a ratio. The figures of the
study come from the campaign the study's protocol
([PROTOCOL.md](PROTOCOL.md)) describes, on the machines it names, and go to
`docs/COMPARISON.md` when they exist. A "§3.5" in this directory, in prose
or in code, is a section of that protocol.

## `sluice/` — the server of the internal study

One binary serves the four scenarios of level 1 in the reference
configuration **R** — `web` over `net/http`, HTTP/1.1 with TLS,
`database/postgres`, a `gateway` of 64 keys or 2 ms, buffered responses, no
compression — and every axis of the internal study is a flag:

| Axis | Flag | Today |
|---|---|---|
| A — transport | `-transport nethttp-h1` (R), `nethttp-h2`, `httpstream-h1`, `httpstream-h2`, `httpstream-h3` | all five; `httpstream-h3` listens on UDP (`net/quic`), TLS always |
| B — driver | `-driver sluice` (R), `pgx` | both, under the same gateway and connection budget |
| C — grouping | `-gateway-size 64 -gateway-within 2ms`, `-gateway-eager` | any positive values; eager: no window, batches form while the pipeline works |
| D — transport batch | `-max-requests-per-batch`, `-max-requests-per-conn` (`-1` unbounded) | httpstream transports only |
| E — response | `-response buffered` (R), `stream` | the list is written as the store delivers it, one flush per batch of rows, no `Content-Length`; with `-compression`, the encoder is flushed per batch too; the other scenarios stay buffered |
| F — compression | `-compression none` (R), `gzip1`, `gzip6`, `deflate6`, `gzip1-kp`, `gzip6-kp`, `zstd`, `br` | the body encoded when the client accepts it, `Vary: Accept-Encoding`: the first three by the standard library (`deflate` in its zlib wrapper, RFC 9110 §8.4.1.2); `-kp` by klauspost/compress's drop-in gzip at the same levels; `zstd` by klauspost/compress at its default level, one goroutine per encoder; `br` by andybalholm/brotli at quality 4 (never 11, which is for static files). The last four are this module's dependencies, never the root's (ADR 0002) |
| — JSON encoder (§2.4, optimised version) | `-json std` (R), `append` | the list document written by hand (`strconv.AppendInt`, the same escaping as `encoding/json`), buffered or streamed, compressed like the others; the other scenarios stay under `encoding/json` |

A variant the code does not implement is refused before the server listens,
with the axis that will add it. Nothing falls back to R silently: a flag
that did would publish R's figure under another name.

The scenarios, and the response contract every dynamic answer honours —
the key asked for is in the body, so a load generator can check every
response under load:

| Scenario | Request | Key in the answer |
|---|---|---|
| static small | `GET /static` | — (a fixed ~1 KB document) |
| unit read | `GET /orders/{id}` | `id` |
| list | `GET /orders?from=K&limit=1000` | `from`; `items` strictly increasing above it |
| write | `POST /orders` with `{"key":K,"total":T}` | `key` |

Beside it, `sluice/reference/` is the configuration R and nothing else,
written as the guides teach it: the program whose lines the writing cost
counts (§1.1), since the server's own lines count every axis. HTTP/1.1
and HTTP/2 go through `net/http`, a `ServeMux` with method patterns, the
`web` helpers and `web.ServeTLS`; HTTP/3 through `stream.ServeH3`, which
serves the same mux over `net/httpstream` and a QUIC listener; `database/postgres`
with one connection for the gateway and a `postgres.Pool` of `STUDY_DB_POOL`
for lists and writes; gzip at level 1 under `STUDY_COMPRESSION=gzip`.
It reads the contract's variables alone (`STUDY_*`, `PG*`) and answers
as R does, error documents included: `comparison/chain/conform.sh
sluice-reference:local <h1|h2|h3> gzip` is conformant on all three, the image
built with `--target reference` from the server's Dockerfile. One
difference does not show in an answer: `web.ServeTLS` sets its read,
write and idle timeouts (30 s, 1 min, 2 min), where the server sets the
header timeout alone. The contract — variables, TLS, static document,
write table, metrics point — is `sluice/internal/contract`, shared by
the two programs, as `go-nethttp/internal/contract` is by the Go
contenders.

### The TLS every contender runs under

What a TLS handshake costs weighs more than the framework once a tenth of
the connections are fresh (§3.6), so it is fixed, and published, for every
contender alike (§4 "TLS fixed"):

- TLS 1.3 only, on an ECDSA P-256 certificate (`-cert`/`-key`, or one
  generated at startup for a local run). TLS 1.3's cipher suites are the
  stack's own, which Go's `crypto/tls` does not let a configuration set;
  the generator publishes the one negotiated (`tls_suite`), and a
  contender that negotiates another is compared knowing it.
- ALPN names the one protocol of the run: `http/1.1`, `h2` or `h3`.
- Session resumption off in R: a fresh connection is a new visitor, who
  holds no ticket. `-tls-resume` on the server issues tickets (Go's
  `crypto/tls` issues them by default; R turns that off), and
  `-tls-resume` on the generator keeps the session cache that uses them;
  `resumed` counts the handshakes that did.
- In clear (level 2, "TLS off"): HTTP/1.1 only, `-tls=false` on the server
  and an `http://` URL for the generator; h2c is no configuration of the
  study, and QUIC is always TLS.

The server writes this at startup, `sluice-study: nethttp-h1 on
127.0.0.1:8443 (TLS 1.3+, ECDSA P-256 certificate, ALPN http/1.1,
resumption off)`; the generator writes what it negotiated on every stage
line.

The mixed scenario (80 % unit, 15 % list, 5 % write) is the generator's
business. Unit reads go through the gateway and leave as one `= ANY($1)`
per batch; under `httpstream` the requests of one transport batch are
submitted to the gateway together. Lists and writes take a connection from
a small pool (`-db-conns`). Writes land in `comparison_writes`, a table no
read ever touches, created at startup with autovacuum off; a campaign
truncates it between repetitions.

### Running it

It is its own Go module, like `benchmarks/`: it replaces the root with the working tree, so a run measures the commit it
is run from, and the root's `go test ./...` never sees it.

```
export SLUICE_PG=host:5432 SLUICE_PG_USER=sluice SLUICE_PG_DB=sluice SLUICE_PG_PASSWORD=…
go run ./internal/bench/cmd/pgfixtures        # bench_orders, 100 000 rows
go run -C comparison/sluice . -h              # every flag, R as the default
go run -C comparison/sluice . -listen 127.0.0.1:8443
curl -k https://127.0.0.1:8443/orders/42
```

Without `-cert`/`-key` the server generates a self-signed ECDSA P-256
certificate at startup; the campaign passes a fixed one.

### In a container

```
docker build -f comparison/sluice/Dockerfile --target opt -t sluice-study:opt .   # from the repository root
docker build -f comparison/sluice/Dockerfile --target doc -t sluice-study:doc .
docker build -f comparison/loadgen/Dockerfile -t sluice-loadgen:local .
docker run -d --name sluice-tst-study --network <net> -e PGHOST=… -e PGUSER=… -e PGPASSWORD -e PGDATABASE=… sluice-study:opt
docker run --rm --network <net> sluice-loadgen:local -no-verify -conformance https://<reference>:8443 -url https://sluice-tst-study:8443
```

**How the images are named.** A `Dockerfile` with several *stages* (each
`FROM … AS <name>` opens one) builds several images, and `--target` picks
one. A stage that gives a measured image is named `<variant>-<mode>`,
where the mode says where the image comes from: `doc`, the image the
framework's documentation writes, `opt`, the optimised image
(`standard-doc`, `optimised-opt`, `dataloader-doc`, `gin-optimised-opt`).
A stage that compiles is named `build`, or `build-` followed by what it
compiles for (`build-opt`, `build-gin-opt`, `build-native`); the other
stages are named after what they make (`cert`, `jar`, `jre`). A
contender's image is tagged with its stage's name, after the project's
prefix: `docker build --target optimised-opt -t
sluice-rust-axum:optimised-opt`. Two
exceptions, on purpose: the study's server has one variant, so its stages
are `doc` and `opt` and its image `sluice-study`; the `builder` stage of
`java-spring/` keeps the name the Spring Boot reference page gives it,
which `standard-doc` reproduces. The local chain's containers and networks
are `sluice-tst-chain-<role>` (`CHAIN` changes the prefix), the image
`image.sh` measures is `sluice-measured:<stage>`, and the tools' images are
tagged `local` (`sluice-loadgen:local`).

Two versions of the server's image (§1.4, §2.4): `doc` is what Docker's
guide for Go writes, one stage on the Go image (1.6 GB); `opt` is the
static binary alone on a distroless image, run as a user with no rights
(34 MB). Both are configured by the contract's variables alone and listen
on `0.0.0.0:8443`, TCP and UDP; the generator's image is the static
binary on the same base. Every base is pinned by digest, as
`interop/Dockerfile`'s, and Dependabot moves the pins. Both server images
answer like `go run` does: `-conformance` against it, 300 requests under
gzip, conformant.

A short container's output can be lost on the way back from `docker run`
on some engines; `docker run -d`, `docker wait`, then `docker logs` reads
it whole.

What a developer's machine under WSL2 offers the local chain (§0),
probed on a 6.18 kernel with Docker 29: `--cpuset-cpus` holds (a container
on core 2 sees one CPU, `cpuset.cpus.effective` 2); `netem` works from a
container started with `--cap-add NET_ADMIN` as root (a 20 ms delay on
`eth0` reads +20 ms on a TCP connect); so do the `ingress` qdisc, `u32`,
`mirred` and an `ifb` device carrying `netem` loss, which the inbound
direction needs; a sibling container on the same Docker network is
reachable by name. The kernel loads these modules on first use.

### The local chain

```
comparison/chain/run.sh                                  # unit, h1, 1 000 req/s, 10 s
SCENARIO=mixed PROTO=h2 RATE=500 comparison/chain/run.sh
```

The study's three roles (§0) — db, web, tester — as containers on one
machine, to validate the chain before the campaign runs it on three VMs;
what it measures is never published, not even a ratio. It reads the
physical cores from `lscpu`, keeps hyperthread siblings together, leaves
core 0 to the system, and gives a third to each role (the tester the
rest, since it will also carry netem's softirq). Two Docker networks keep
the tester from reaching the database: db and web on one, web and tester
on the other. PostgreSQL is tuned so that nothing fires during a stage
(§2.2): `bench_orders` loaded, frozen (`VACUUM FREEZE`) and left out of
autovacuum, which its load's statistics would otherwise fire a minute
later, mid-stage; `shared_buffers` sized from `ROWS` to hold the table
and its primary key (91 bytes a row, a quarter more, never under 256 MB)
and the two read into it by `pg_prewarm`; the load checked, the table
ending at the key it should; checkpoints by time only (`checkpoint_timeout` 1 h,
`max_wal_size` 8 GB), `max_connections` above any pool, and before the
stage the write table emptied, vacuumed and a checkpoint taken. Web and
tester get the same `nofile`; web a memory limit; the tester a wide port range and
`tcp_tw_reuse` (§3.6). The script plays one stage with the generator's
image against the server's (`WEB_IMAGE`, `TESTER_IMAGE`; `SCENARIO`,
`PROTO`, `RATE`, `DURATION`…), writes `chain.json` — the cores of each
role, the limits, the images, the cache hit rate of the stage's reads
(`cache_hit_pct`: the blocks of `bench_orders` and its index found in
`shared_buffers`, from `pg_statio_user_tables` across the stage, null for
a stage that read none) and whether a checkpoint or an autovacuum ran
during the stage (`db_steady`) — and the stage's line, and fails unless
every answer was valid. A cache hit rate under 99.9 % invalidates the
stage (§2.1). Everything it created is
removed on exit, error or not. On a developer's machine it holds under
h1, h2 and h3, the mixed scenario included, with the cache at 99.9 % and
the database steady.

`run.sh` is four verbs of `comparison/chain/chain.sh` in a row, which a
campaign calls itself: `up` (the networks, the database loaded, the
injected network), `web` (a fresh server, the previous one removed: a
repetition starts there, §7.1), `stage` (one stage on that server, as
many times as the repetition has stages), `down`. Every verb reads the
same environment, so `stage` reads back the network `up` shaped. A
campaign's stage exits 0 for a measurement, held or broken, since a ramp
breaks by design past the capacity; `run.sh` alone also fails on any
answer not ok. The generator's connection budget is the C = 2 R (RTT + X)
of §3.5 at the stage's rate (`-conns 0`), as in a ramp. `CORES="db web
tester"` counts the physical cores of each role otherwise than by thirds.

```
RTT=20ms SCENARIO=static RATE=200 comparison/chain/run.sh       # latency felt (§3.4)
LOSS=1% LINK=100mbit RTT=20ms comparison/chain/run.sh           # §8.4's lossy link
```

The network of §3.4 is injected with `netem`, never on web: the whole
client round trip on the tester's egress (`RTT`, 0 by default, the
capacity condition), the whole web↔db one on the database's (`DB_RTT`,
1 ms by default); `LINK` caps the rate web → tester and `LOSS` drops in
both directions, the inbound one on an `ifb` device at the tester's
entrance. Every queue is `limit 1000000` (§0). `tc` runs from a small
Alpine image of its own (`iproute2`), in the network namespace of the
container it shapes, so neither the server's image nor the generator's
carries it; the tester's namespace is held by a container of its own,
shaped before the generator starts, so that its first request already
crosses the injected network, and the generator is told the round trip
(`-rtt`). After the stage, `netem`'s counters decide (`chain.json`,
`netem`): with no loss injected, one drop invalidates the stage; with
loss, each direction's rate must sit within 10 % of the one injected, or
within three standard deviations of the binomial draw when that is wider
(over 20 000 packets, 10 % of 1 % is 1.4 of them: a correct setting would
fail one stage in six); the largest queue, sampled every second, must stay
under its limit. Measured here: a 20 ms RTT moves the static p50 from
0.37 ms to 20.39 ms; a 1 % loss reads 1.08 % and 1.07 % on the two
directions over 14 000 packets each, the queue at most 22 packets.

At the end of the stage the script writes `stage-merged.jsonl`: the
generator's line, and what the three roles did while it ran (§1.2), every
counter the difference across the stage. web is read from inside its own
namespaces by the tools image (its server is PID 1 there): CPU seconds,
RSS mean, max and peak, bytes written, established connections and the
listen queue at most, the interface's bytes and packets, the accept
queue's kernel counters (`ListenOverflows`, `ListenDrops`,
`SyncookiesSent`), its PID, restarts and OOM; the database: connections
and the oldest unfrozen transaction; the tester: its cores' busy share as
the host counts it, softirq included, and the generator's own share of
it (`generator_pct`, from the CPU the generator reports for the stage,
`generator_cpu_s`) — a busy core the generator does not account for is
netem's softirq or another process the host put there, which the
invalidation names; and the contract's metrics point
at the start and the end, read by the generator itself (`loadgen
-metrics`, in the stage's protocol). Then the controls of §4, all on the
apparatus, never the contender: the injected network, the tester's cores
past 70 %, a checkpoint or an autovacuum during the stage, a connection
the tester could not open. `valid` and `invalid` (the causes) are on the
line; the exit status is 0 for a valid stage, 2 for an invalid one, 1 for
an answer that was wrong. A crash of web is the contender's (§1.2): it is
recorded (`crash`), never an invalidation. `FORCE=checkpoint` and
`FORCE=tester-cpu` invalidate a stage on purpose, a checkpoint requested
halfway or the tester's cores taken by a burner; both come out invalid
with their cause, the generator's own line still reading `held`. Not
collected on this kernel: `write_bytes`, which needs per-task I/O
accounting (`/proc/<pid>/io`), absent from WSL2's (`null`).

### A campaign on the chain

```
CORES="2 1 4" go run -C comparison/loadgen ./campaign -matrix ../chain/trial.json -out /tmp/trial
go run -C comparison/loadgen . -verdicts /tmp/trial/rounds.jsonl -compare R:httpstream-h1
```

`loadgen/campaign` plays a matrix on the chain (§3.3, §6, §7.1, §7.2,
§7.6). The matrix is a JSON file: the contenders (an image, the flags
that make a variant of the study's server, and the line of
`chain/cost.sh` it is, `contender/version`), the families they meet in (a
scenario × a protocol, the survey's first rate, the scenario's absolute
fixed points), and the protocol's numbers, each defaulting to the
protocol's value — 21 rounds, 40 at most, 5 more at a time, 7 full rounds,
a minute of warm-up, stages of 30 s with their first 5 s not counted,
fixed points of 90 s, 5 s of drain, capacity at 0 ms and fixed points at
20 ms of client round trip, 1 ms to the database. Per family, in this
order:

- **survey** (§3.3): per contender, in an order drawn, a repetition of
  its own from the first rate up by ×1.25 until a stage breaks, which
  gives the last stage held, L, and the first broken, H. One broken at its
  first stage starts again four times lower;
- **capacity** (§7.6): rounds, each in an order drawn at random; in each,
  every contender plays one repetition — a fresh server (`chain.sh web`),
  its warm-up at the first stage's rate, then the common grid
  `100 × 1.05^k` from its largest point at or below 0.9 L to its smallest
  at or above 1.1 H, stopped at the first broken stage. The capacity is
  the stage before it; no broken stage is replayed. A ramp broken at its
  first stage, or held to its last, is censored: a new survey widens the
  window and the repetition is played again;
- **fixed points** (§7.1, §7.6), on a chain rebuilt at the points' round
  trip: a contender is measured at the points at most 0.8 × the low bound
  of its capacity's interval (§3.2), and the designated point is the
  highest one eligible for all. The full rounds are drawn among the rounds
  after the first and written down; in those, every eligible point, in
  one process, ascending; in the others, the designated point alone.

A stage the apparatus invalidates (exit 2 of `chain.sh stage`, §4)
replays its whole repetition, a fresh server again, never the stage; five
invalidated in a row stop the campaign, which is then the chain's to fix.
A wrong answer stops it at once. A stage is lengthened until it counts
the requests its percentile needs (§7.3: 1 000 for a capacity stage,
10 000 for a fixed point, whose p99.9 is published only from those that
did), and refused if the keyspace (`rows`) cannot hold it without a
repeated key (§2.1); a warm-up is cut into stages the keyspace holds. A
static stage draws no key and is never refused. The keyspace is checked
as soon as a survey bounds a capacity, for the family's largest stages —
the top of its ramp, and the highest fixed point at most 0.8 × the rate
the survey broke at — so that a keyspace too small stops the campaign
there, with the rows it needs, not at the fixed points hours later. The
default, 20 million rows, holds 95 C keys for C = 8 × 26 036 req/s: eight
web cores at the rate the study's server held on one in the rehearsal
below, a fixed point at up to 1.25 C × 0.8 for 90 s and its 5 s warm-up.
The
adaptive stop (§7.2) runs on the width of the intervals, never on a
test's result: past the minimum, while the 95 % interval of one
contender's median covers more than one step on either side (capacity)
or reaches past ±5 % (the designated point's p99), everyone plays five
rounds more, up to the maximum, where the one still wide is published
unstable. The generator's draw is the same for every contender of a
round.

It writes `matrix.json` (the matrix as played, defaults filled in),
`plan.jsonl` (every draw: survey order, each round's order, the full
rounds, from the matrix's `seed`), `raw.jsonl` (every stage's merged
line, with its family, measure, round, contender, attempt and kind),
`rounds.jsonl` (what `-verdicts` reads) and `summary.json` (windows,
medians and intervals, the unstable, the points eligible, the designated
one, the descriptive points with their median and the interval from
their lowest to their highest value, 98 % at 7 rounds). A matrix with
fewer rounds than a verdict needs must say `"trial": true`: its rounds
carry the mark, its summary says it is not publishable, and `-verdicts`
refuses them for want of rounds.

`trial.json` is the brief's reduced matrix: R against `httpstream-h1`
on the 1 000-row list under h1, three rounds, short stages. Played on a
developer's machine with web on one core (`CORES="2 1 4"`: with a third
each, the tester's cores pass 70 % before web breaks), it runs end to end
in 23 minutes, 81 stages, none invalidated, and nothing it measures is a
figure.

`rehearsal.json` is the dress rehearsal of levels 1 and 2: every
image of every contender played at least once, in three families — the
unit read under h1 (R, `sluice-reference`, Go standard and `dataloader`,
Node standard and `dataloader`, Rust, Python, Java), the mixed scenario
under h2 (R, Go optimised, Gin, Fastify, .NET multiplexing), the list
under h3 (R, `sluice-reference`, Go optimised, .NET standard) — two
rounds, short stages, a keyspace of a million rows: with a hundred
thousand, the survey of a Sluice.go server on one core needs more keys
than the keyspace holds, and the campaign stops, as §2.1 wants. The h3
family comes first, the unit read's last, so that the shortest families
fail early; the unit read's fixed points are 250, 500 and 1 000 req/s. It needs the
machine to itself: the tester's cores are not isolated from the host,
and another load on them invalidates every stage it touches — a first
pass met another project's eight busy cores at the unit read's 500 req/s
and stopped there. Alone, the generator costs 15 to 23 % of the tester's
four cores from 500 to 2 000 unit reads/s, at 0 ms as at 20 ms.
Played on a developer's machine on 2026-11-14 (`CORES="2 1 4"`), it runs
end to end in 4 h 20, 796 stages, 4 invalidated and replayed, and the
report is written from it; nothing it measures is a figure.

```
CORES="2 1 4" go run -C comparison/loadgen ./campaign -matrix ../chain/rehearsal.json -out /tmp/rehearsal
comparison/chain/cost.sh > /tmp/cost.tsv
go run -C comparison/loadgen ./report -campaign /tmp/rehearsal -cost /tmp/cost.tsv -out /tmp/rehearsal/report
```

### An image, built and started

```
comparison/chain/image.sh comparison/sluice/Dockerfile opt
SCENARIO=unit RATE=1000 TOUCH=main.go comparison/chain/image.sh comparison/sluice/Dockerfile doc
```

The containerisation of one image (§1.4), one JSON line. The build
context is the committed tree (`git archive HEAD`) in a directory of its
own, so the working tree is never touched and the build is the one a CI
would run; the image is tagged `sluice-measured:<target>`. It reports:

- **size**: the image's bytes as Docker counts them, the gzip of `docker
  save` (no registry here; the size a registry stores is of that order),
  and its layers;
- **build**: from nothing (`--no-cache`, the bases already pulled), then
  after one line of code added to `TOUCH` (under the Dockerfile's
  directory, `main.go` by default), the cache of the first build warm;
- **cold start**, by `chain.sh boot` on the chain `up` built: from the
  instant before `docker create` — the server then gets both networks and
  starts — to its **first answer ok**, never its first log line. The
  generator's `-ready` polls from the tester's side every 10 ms, a fresh
  connection each time, with the scenario's requests, their keys checked;
  a name not resolved yet or a port not listening is one more attempt.
  `chain.sh web` waits for a server the same way, whatever the contender
  writes in its logs;
- **RSS at rest**, read in the server's namespaces right after that
  answer;
- **time to steady state**: a plateau at `RATE` (unit, 1 000 req/s by
  default) read in 5 s windows (`WINDOW`), steady from the first of three
  windows whose p99 hold within ±15 % of one another, at most 5 min
  (`SETTLE`), `never` past it. It is counted from the start of the load:
  the generator's own start in between (`load_after_ready_ms`, the same
  for every contender) is idle and warms nothing. Its resolution is one
  window.

### The report of a campaign

```
comparison/chain/cost.sh > /tmp/cost.tsv
go run -C comparison/loadgen ./report -campaign /tmp/trial -cost /tmp/cost.tsv -out /tmp/trial/report
```

The publication of §5, written by a program rather than by hand: one
document and its charts, from `matrix.json`, `summary.json`, `raw.jsonl`
and the verdicts `loadgen -verdicts` wrote. A figure and the sentence
beside it then move together, and re-running the campaign re-runs the
report.

The nine points of §5 are each present, or say why they are not. One is
left to a person and marked in the output: the three sentences that read
the gap — the mechanism, where Sluice.go loses, what is arithmetic rather
than framework. The two columns of the writing cost, lines of code and
dependencies, come from `-cost`, the table `cost.sh` prints, for every
contender whose matrix entry names its line; a line the table lacks is
refused, and without `-cost` the columns stay marked as unfilled. A
trial needs no verdicts file — `loadgen -verdicts` refuses its rounds —
and its document opens on "Not publishable"; any other campaign without
one is refused.
Everything else is rendered: the diagram of the three
roles, the two curves (latency p50 and p99, then the server's memory,
one chart of each per measure, capacity and fixed point, and one colour
per contender in all of them; both against the rate on a logarithmic
scale, because the grid is
geometric), the short table with each capacity and its interval, the
verdicts of the two primary metrics with the scope of Holm beside them,
the batch sizes the contract's counters report, and the four counters §5
publishes **even at zero**: wrong answers, the server's closures and the
accept queue's overflows per rate, the errors by nature, and the crashes
with their cause.

The charts are SVG written with the standard library: an open standard a
browser, a document and a diff all read, and no dependency. Counters of
rare events are published as totals with the number of stages they cover,
never as a median — the median of a rare event is zero in every stage but
the one that mattered.

The output directory is a working one. Nothing measured here is published:
what reaches `docs/COMPARISON.md` comes from a campaign on the machines
the protocol names.

### The cross-check against two independent clients

```
docker build -f comparison/crosscheck/Dockerfile -t sluice-crosscheck:local .
comparison/chain/crosscheck.sh
PAIRS="h3:h2load" RATE=2000 comparison/chain/crosscheck.sh
```

A bias in the generator shows up in nothing the generator measures: an
A/A comparison carries it on both sides and reads as agreement. So one
point of the chain is played twice, by the generator and by a client that
shares no code with it, and the two are printed side by side — one JSON
line per protocol, with the tool's gap at the p50 and at the p99.

The two clients are built in `comparison/crosscheck/Dockerfile`, every
piece pinned by checksum: **oha** for HTTP/1.1 and HTTP/2, which imposes
the rate and counts each request from the instant it was due, as the
generator does; and **h2load** from nghttp2 built against ngtcp2 for
HTTP/3 — a QUIC stack the generator and the server do not share, so a bug
symmetric between them cannot hide. Alpine's own h2load shows the HTTP/3
options but is built without ngtcp2, hence the build here.

How to read a gap. The protocols both clients speak are the control: where
oha and the generator agree, a gap left on h2load is h2load's — it times
from the instant a request was sent rather than from the instant it was
due, and its QUIC client needs threads of its own before it stops being
the bottleneck (`THREADS`, five by default). What the cross-check can show
is the generator reading differently from a tool that times the same way;
that is the signal, and it is why oha carries HTTP/1.1 and HTTP/2.

Both clients get the connections the generator would use for the same
rate, C = 2 R (RTT + X), and the same keys drawn without repetition. The
figures are a run's own output: a laptop's belong to that laptop.

### Validating it

```
go test -C comparison/sluice ./...
```

needs the PostgreSQL the variables name and skips without it. It runs R and
every implemented variant in-process, sends the same sample of keys drawn
without repetition (one seed), 64 requests in flight, and checks for each
answer that the key is the one asked for, that the normalised JSON — parsed
and re-encoded, so key order and whitespace cannot fail it — matches R's
with the same status and content type, and that every write landed. A
variant that answers differently from R is a bug to fix before it is
measured, never a figure.

The benchmarks in the same file are a load for a CPU profile, not a
measurement: client and server share the process and the machine.

```
go test -C comparison/sluice -run '^$' -bench . -cpuprofile cpu.out
go tool pprof -top cpu.out
```

## The contract every contender honours

Every server the study measures, Sluice.go and the others alike, keeps the
same outside: whatever it is built with, the campaign starts it, loads it
and reads it the same way. What it must honour:

- **Routes and documents**: the four of the table above, with the
  response contract (the key asked for is in the body), JSON as R writes
  it: `/orders/{id}` answers `{"id":…,"total":…,"label":…}`, a list
  `{"from":…,"limit":…,"items":[…]}`, a write `{"key":…}`, the static
  document R's own. An unknown order is a 404 with a JSON body. Key order,
  spaces and the way a number is written are free; values are not.
- **Environment**: it reads these variables, and nothing else decides how
  it runs.

  | Variable | Meaning |
  |---|---|
  | `STUDY_LISTEN` | address to listen on, `host:port` |
  | `STUDY_PROTOCOL` | `h1`, `h2` or `h3` |
  | `STUDY_TLS` | `on` (default) or `off`, HTTP/1.1 in clear (level 2) |
  | `STUDY_TLS_CERT`, `STUDY_TLS_KEY` | PEM files of the certificate (ECDSA P-256) and its key |
  | `STUDY_TLS_RESUME` | `off` (default) or `on`: issue session tickets |
  | `STUDY_COMPRESSION` | `off` (default), `gzip` (level 1), `deflate`, `br`, `zstd`, as far as the contender offers them |
  | `STUDY_DB_POOL` | size of the PostgreSQL pool |
  | `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE` | the database, under libpq's names, which every driver knows |

  The study's server maps them onto its flags, which still win:
  `STUDY_PROTOCOL` picks R's transport for the protocol (`nethttp-h1`,
  `nethttp-h2`, `httpstream-h3`), `-transport` the study's other variants.
- **Logs, declared** (§4): its log level and whether it writes an access
  log are published with its figures. The standard version keeps its
  framework's default, the optimised one may cut it as a listed
  optimisation. The study's server writes one startup line and its errors
  to stderr, no access log.
- **A metrics point**, `GET /study/metrics`, JSON, read at the start and
  the end of every stage (the campaign takes the difference): it explains
  a p99, it is never a verdict (§1.3).

  ```
  {
    "runtime": "go1.26.0",
    "cpu_seconds": 812.4,                      // the process's CPU so far
    "gc": {                                    // null for a runtime with no GC
      "cpu_seconds": 21.7,                     // CPU the collector took so far
      "pauses": {"count": 5310, "seconds": 0.41,
                 "buckets": [{"le": 0.0001, "count": 4800}, …]}
    },
    "batches": {                               // null for a variant without grouping
      "count": 120400, "keys": 2891000,        // SQL batches of unit reads, keys in them
      "sizes": [{"le": 1, "count": 300}, {"le": 2, "count": 900}, …]
    }
  }
  ```

  Every number is cumulative since the server started; a bucket counts
  what is at most `le` and above the bucket before, and only the buckets
  that counted something are written. The study's server reads its part
  from `runtime/metrics`: `cpu_seconds` is the runtime's own estimate
  (`/cpu/classes/total` minus `idle`), so that the collector's share
  (`/cpu/classes/gc/total`) is a ratio in one unit, the pauses are
  `/sched/pauses/total/gc:seconds` and their total the pause CPU over
  `GOMAXPROCS`; `batches` counts the SQL queries of the unit reads, one
  per gateway batch, by size in powers of two.

### Checking a contender against R

```
go run -C comparison/loadgen . -no-verify -conformance https://127.0.0.1:8443 -url https://127.0.0.1:9443 -checks 300
```

Before a series, every contender answers the requests a seed draws — unit
reads, lists and writes in the mixed scenario's proportions, a static
request every twentieth — one at a time, and so does the reference named
by `-conformance`; then eight fixed requests no draw carries: a key, a
`from` and a `limit` that do not parse or pass a bigint
(`9223372036854775808`), a write whose key does, and a write whose body
goes on after its value (`{"key":5,"total":1}x`), all of which R refuses
with a 400 and its error document. The two answers are compared as §4 asks: the status, the
`Content-Type` (media type and parameters, `charset=utf-8` counting as
JSON's own), and the JSON after parsing — keys in any order, numbers by
their exact value (`7`, `7.0` and `7e0` are one number; `0.1` and
`0.10000000000000001` are two), spaces ignored. It stops at the first
difference and writes it on its JSON line, with the request and the place
in the document (`$.items[3].label`); the exit status is then 1. Under
`-encoding`, both are asked for that coding and decoded first. What a
write does in the database is not seen from here: the campaign checks it
on the database's side.

On a developer's machine with PostgreSQL, R against R, against
`-transport httpstream-h1`, `-json append` and `-compression gzip1`, 300
requests each under `-encoding gzip`: conformant; the trivial server
against R parts at the first static request (`$.service`), as it should,
and agrees on everything else it was asked.

A contender's image is checked the same way from a container by
`comparison/chain/conform.sh <image> <h1|h2|h3> [gzip]`: the image runs on
the Docker network of the repository's database (`NETWORK`,
`sluice-dev-default`), R and the generator are built from this tree and run
beside it, and the generator's report is the one line it prints.

### The writing cost of each contender

`comparison/chain/cost.sh` prints the table of §1.1, one tab-separated
line per version: the lines written by hand for it, the lines of the
contract code its contender shares, the dependencies linked into what it
ships (direct, then all), and the concepts one must know to write it.

- **Lines** are counted by one tool for every language,
  [scc](https://github.com/boyter/scc) at a fixed version, built into an
  image of its own (`chain/scc/Dockerfile`) and run with no network on a
  copy of the files it counts: code lines only, no blank line, no
  comment, no test, no build configuration. A variant "with" grouping
  counts what it adds or changes against the version it starts from: its
  own files when it inherits (Java's `dataloader` package, .NET's
  `Dataloader.cs`), the added lines of a diff when it copies (Go, Node,
  Rust, Python).
- **Dependencies** follow the command of each ecosystem, run in the
  stack's own pinned image: `go version -m` on each Go binary;
  `cargo tree -e normal,no-proc-macro` (a procedural macro runs at build
  time and is not linked); `npm ls --omit=dev --all`; the packages of the
  Python image, of which `# direct` in `requirements.txt` marks the
  chosen ones; the jars inside the Spring Boot jar; `dotnet list package
  --include-transitive`. Go's count is per binary. The others ship one set
  of packages for every version, so their versions share one count.
- **Concepts** are written by hand, in `chain/concepts.tsv`.

Sluice.go's line is `sluice/reference/` (see [`sluice/`](#sluice--the-server-of-the-internal-study)),
its contract lines `sluice/internal/contract`, and its dependencies those
`go version -m` reads in its binary, the framework counted as one of
them. On 2026-11-16: 265 lines, the most of the table, against 233 for
the optimised Go contender, which serves the same three protocols. They
were 440 that morning: the HTTP/3 path wrote every route a second time on
`web/stream`, and now serves the same `ServeMux` through `stream.ServeH3`,
as the Go contender hands it to quic-go's `http3`; the rows are hydrated
by a function `sluicegen` generates rather than decoded column by column
by hand; the gateway's pipeline is written by `gateway.Lookup`, the
parameters by `postgres.ParamOf`, and the channel of connections is a
`postgres.Pool`, which replaces a broken one. The rest of the gap is the
gateway itself, which the Go contender has none of: Sluice.go groups its
unit reads. One
direct dependency, four in all: the framework, `x/crypto`, `x/sys`,
`x/text`.

Run twice, the script prints the same table: it depends on the tree, not
on the machine.

## `go-nethttp/` — the Go contenders

Go's standard HTTP server and `pgx`, without grouping: the barest Go
stack, on the same runtime as Sluice.go (study §2.5); its variant "with" a
DataLoader; and Gin, the most used Go framework (level 2). A module of its
own: it does not require the root module — a contender owes Sluice.go
nothing — and takes `pgx` and `quic-go` at the versions of `sluice/`, so
that all of them measure the same driver and the same HTTP/3 stack.

Five programs, so that the study counts their lines apart (§1.1):

| Version | Serves | Refuses at startup |
|---|---|---|
| `standard/` | h1 and h2 over TLS, h1 in clear | h3 (`net/http` has none), any compression (`net/http` offers none): published "not supported" |
| `optimised/` | h1, h2, h3; gzip at level 1 | deflate, br, zstd |
| `dataloader/` | as `standard/`: the variant "with" grouping | as `standard/` |
| `gin-standard/`, `gin-optimised/` | h1, h2, h3 (Gin documents HTTP/3 through `quic-go`, `RunQUIC`) | any compression (Gin's is a module of its own, `gin-contrib/gzip`) |

What they share without being measured on it lives in `internal/contract`:
the contract's environment, every contender's TLS, the static document,
the write table, the metrics point (`batches` is `null`, except for the
DataLoader variant).

**The variant "with" (`dataloader/`)** is the standard version whose unit
reads go through a DataLoader of `vikstrous/dataloadgen`: the keys loaded
within its window leave as one `= ANY($1)` query, and every batch is counted
in `batches`. Its settings are the loader's defaults: a 16 ms window, no
bound on a batch. One deviation from the documentation, declared (§2.1):
`dataloadgen`'s examples build a loader per request, which with one key per
HTTP request groups nothing; this one is shared by the process, and its
memoisation cache is off (`WithoutCache`) — every key differs, so the cache
would never serve and would only grow. `dataloadgen` brings OpenTelemetry
(`otel`, `otel/trace`) into the module's graph.

Run it with the contract's variables (`pgx` reads the `PG*` itself):

```
STUDY_TLS_CERT=cert.pem STUDY_TLS_KEY=key.pem STUDY_PROTOCOL=h2 go run -C comparison/go-nethttp ./standard
```

**Deviations from the documentation (standard version)**, each because the
contract demands it: the pool's size comes from `STUDY_DB_POOL`
(`MaxConns`); the TLS is everyone's (TLS 1.3, ALPN naming the run's one
protocol through `http.Server.Protocols`, no tickets); the static document,
the error documents and the write table are R's; the metrics point; and
R's `ReadHeaderTimeout` of 10 s, which the examples leave unset and a
server in production cannot (§2.4: both versions must be acceptable in
production). The
rest follows the examples of `net/http` (patterns such as
`GET /orders/{id}`, `json.NewEncoder(w)`) and of `pgx` (`pgxpool`,
`QueryRow().Scan`, `pgx.CollectRows` with `RowToStructByName`). No access
log (`net/http` has none); database errors go to the standard `log`.

**Optimisations (optimised version)**, each with its source:

1. HTTP/3 through `quic-go`'s `http3` — a different server, listed as
   `httpstream` is for Sluice.go. Source: `quic-go`'s documentation of its
   HTTP/3 server.
2. Every answer encoded into a buffer from a `sync.Pool` and written in one
   go with its `Content-Length`. Source: `http.ResponseWriter.Write` (past
   a small buffer, an answer without a length goes chunked on HTTP/1.1) and
   `sync.Pool`.
3. gzip at level 1 by `compress/gzip`, the writer reset (`Writer.Reset`)
   and reused. Source: the documentation of `Reset`.
4. The list scanned by position into a slice sized to the limit, instead of
   `RowToStructByName`, which matches columns to fields by name on every
   row. Source: `Rows.Scan` in `pgx`'s documentation; what the matching
   costs is read in `pgx`'s code, not measured here.

Nothing else: no GC setting, no `GOMAXPROCS`, no cache. What each
optimisation is worth is the campaign's to say.

**Gin (`gin-standard/`, `gin-optimised/`).** The standard version
follows Gin's quick start: `gin.Default()` (the `Logger` and `Recovery`
middleware), `c.JSON`, `ShouldBindJSON`, the default (debug) mode. It
writes **one access log line per request** to stdout, published with its
figures (§4, declared logs). The server is an `http.Server` around the
router, the form Gin's documentation gives for a configuration of one's own
("Custom HTTP configuration"), so that the contract's TLS applies; HTTP/3
is `quic-go`'s `http3` around the same router, which Gin documents as
`RunQUIC`. Deviations from the documentation: those of the `net/http`
standard version above. Optimisations, all from Gin's documentation but the
last:

1. `gin.New()` with `Recovery` alone: no access log ("Blank Gin without
   middleware by default"; §4 allows cutting it as a listed optimisation).
2. Release mode, which Gin's debug mode asks for in production.
3. `SetTrustedProxies(nil)`: no proxy in front, so Gin computes no client
   address from headers ("Don't trust all proxies").
4. `goccy/go-json` as Gin's JSON codec, set at runtime through
   `codec/json.API` ("Custom json codec at runtime"; the codec of the
   `go_json` build tag). It decodes a number past `int64` into an `int64`
   field without an error, overflowed: a write's numbers are taken as
   written (`json.Number`) and parsed as R parses them, which the check's
   fixed requests verify.
5. The list scanned by position, as in the `net/http` optimised version.

**Checked**: `TestConformsToR` builds the five programs, R and the
generator, and passes `loadgen -conformance` against R for each program and
each protocol it serves, gzip included (CI's postgres job);
`TestDataLoaderGroups` sends the variant 64 concurrent reads and reads
fewer batches than keys in `batches`; `TestRefusesWhatItDoesNotServe`
checks the refusals.

**The images** (§1.4): two per contender, as for the code — the
documentation's image for the standard version and its variant "with", an
optimised image for the optimised version. `comparison/go-nethttp/Dockerfile`,
built from the repository's root, has one target per program:
`standard-doc`, `dataloader-doc`, `gin-standard-doc` (Docker's guide for
Go: one stage on the Go image); `optimised-opt`, `gin-optimised-opt` (the
program static, on `distroless`, run as a user with no rights). The bases
are `comparison/sluice/Dockerfile`'s, pinned by digest. The campaign's certificate
comes in as files (`STUDY_TLS_CERT`, `STUDY_TLS_KEY`): a mount, or
`docker cp` before `docker start`; with none named, the contender makes an
ECDSA P-256 one at startup, as the study's server does (the local chain
relies on it).

```
docker build -f comparison/go-nethttp/Dockerfile --target optimised-opt -t sluice-go-nethttp:optimised-opt .
comparison/chain/image.sh comparison/go-nethttp/Dockerfile optimised-opt
```

`image.sh`'s `TOUCH` then names the program's file
(`TOUCH=optimised/main.go`).

## `node-express/` — the Node contender

Express 5 and node-postgres (`pg`), without grouping: the Node contender
of level 1 (study §2.5). Node is not in the devcontainer; everything is
built and run in containers (`node:24-alpine`, pinned). The packages
(`express`, `pg`, `compression`) are frozen by `package-lock.json`;
Dependabot opens security updates only.

| Version | Serves | Refuses at startup |
|---|---|---|
| `standard/` | h1 over TLS, h1 in clear; gzip | h2 (Express does not run on `node:http2`), h3 (Node serves none): published "not supported"; deflate, br, zstd |
| `optimised/` | the same | the same |
| `dataloader/` | as `standard/`: the variant "with" grouping | as `standard/` |
| `dataloader-optimised/` | as `optimised/`: the optimised variant "with" | as `optimised/` |

What they share without being measured on it lives in `contract.js`: the
contract's environment, the TLS, the static document, the write table, the
metrics point (`batches` is `null`, except for the DataLoader variants).

**The variant "with" (`dataloader/`)** is the standard version whose unit
reads go through a DataLoader (the `dataloader` package): the keys loaded
in one turn of the event loop leave as one `= ANY($1)` query, each batch
counted in `batches`. One deviation from the documentation, declared
(§2.1): its README builds a loader per request, which with one key per HTTP
request groups nothing; this one is shared by the process, its cache off
(`cache: false`). Its settings are the defaults: a batch leaves on
`process.nextTick`, which on HTTP/1.1 — one socket callback per request —
leaves batches of one key. Read under 64 concurrent requests over h1: 192
keys in 192 batches. That is the default's result, published with the size
observed, not an error to correct here.

**The optimised variant "with" (`dataloader-optimised/`)** is the optimised
version — cluster, named queries — whose unit reads go through the same
DataLoader, with one change listed with its source: a batch leaves on a
time window (`batchScheduleFn: callback => setTimeout(callback, 2)`,
DataLoader's README, "Batch Scheduling") instead of `process.nextTick`, at
most 64 keys (`maxBatchSize`): R's window and bound (the study server's
`gateway`), so that the mechanism is compared at equal settings. Read under
64 concurrent requests over h1, 4 processes: 192 keys in 139 batches (94 of
one key, 39 of two, 6 of three or four).

**Deviations from the documentation (standard version)**, each because the
contract demands it: the pool's size comes from `STUDY_DB_POOL`; the TLS is
everyone's (TLS 1.3, ALPN `http/1.1`, tickets off through
`SSL_OP_NO_TICKET`); gzip at level 1 (`compression({ level: 1 })`, the
contract's level; the package's default threshold of 1 KB is kept, so a
smaller answer goes uncompressed); `bigint` columns written as numbers
(`pg` returns them as strings); R's static document, error documents and
write table; the metrics point. Node has no API to make a certificate at
startup: the images carry one for a local run, made when they are built; a
campaign names its own.

**The metrics point** reads V8's collector through `perf_hooks`: each
collection with its duration on the main thread, which stands for both the
pauses and the collector's CPU. The work V8's helper threads do alongside
is not in it: declared with the figures (§1.3).

**Optimisations (optimised version)**, each with its source:

1. A cluster of processes, one per usable CPU and at most one per pooled
   connection; the pool's total is the contract's, split between the
   processes (§2.6). Source: Express, "Production best practices:
   performance and reliability", "Run your app in a cluster". The metrics
   point adds up every process: the one that gets the request hands it to
   the primary, which gathers each one's share.
2. `NODE_ENV=production`. Source: the same page, "Set NODE_ENV to
   production". The documentation's image sets it already (Docker's guide
   for Node): the optimisation only changes a run outside the image.
3. Named queries, which node-postgres prepares once per connection. Source:
   node-postgres, "Queries", "Prepared Statements".

**The images**: `standard-doc` is Docker's guide for Node (the alpine
image, `npm ci --omit=dev`, `NODE_ENV=production`, the `node` user);
`optimised-opt` is the optimised version on the distroless Node image of
the same Node release (24.22.3), run as a user with no rights.

**Checked** from a container by `comparison/chain/conform.sh`, against R,
300 requests: `standard-doc` and `optimised-opt` over h1, with and without
gzip, and `dataloader-doc` over h1 (the documentation's image running the
variant), and `dataloader-optimised-opt` over h1, conformant.

```
docker build -f comparison/node-express/Dockerfile --target optimised-opt -t sluice-node-express:optimised-opt .
comparison/chain/conform.sh sluice-node-express:optimised-opt h1 gzip
```

### Fastify (`fastify-standard/`, `fastify-optimised/`)

The performance-minded Node framework (level 2), in the same folder: the
same packages, the same `contract.js`, the same base images (targets
`fastify-standard-doc`, `fastify-optimised-opt`). It serves **HTTP/2** over
TLS, as its "HTTP2" page writes it (`http2: true`, `https`): h1 and h2
served, h3 "not supported". Compression by `@fastify/compress`, gzip only,
level 1.

The standard version follows "Getting Started": `fastify({ logger: true })`,
routes that return their document. **It writes two JSON lines per
request** to stdout (received, completed): the guide's access log, published
with its figures (§4). Deviations from the documentation: those of the
Express standard version.

Optimisations, each with its source:

1. Response schemas, which Fastify compiles into a serializer ("Getting
   Started", "Serialize your data"; "Recommendations", "Common Causes Of
   Performance Degradation").
2. No logger: Fastify's default, "for performance reasons" ("Logging");
   errors still go to stderr.
3. Several instances in the container, one per two usable CPUs, at most one
   per pooled connection, by `node:cluster` ("Recommendations", "Capacity
   Planning For Production": 2 vCPU per instance for the lowest latency);
   the contract's pool split (§2.6).
4. Named queries, as for Express.

**Checked** by `conform.sh`, 300 requests: both images over h1 and h2, with
and without gzip, conformant.

## `rust-axum/` — the Rust contender

axum and `sqlx`, without grouping: the Rust contender of level 1 (study
§2.5). Rust is not in the devcontainer; everything is built in containers
(`rust:1-slim`, pinned: Rust 1.100 on 2026-11-13). The crates are frozen by
`Cargo.lock`; Dependabot opens security updates only.

One server, `src/main.rs`, written as the examples of axum and `sqlx` teach
it: a `Router` of functions returning `Json`, a `PgPool`, one query per call
(`query_as` into a `FromRow` struct), TLS by `axum-server` and `rustls`,
HTTP/1.1 or HTTP/2 by ALPN, compression by `tower-http`'s
`CompressionLayer`, gzip only at the contract's level 1. h3 "not supported"
(`axum-server` serves none). What the server shares with every contender
without being measured on it lives in `src/lib.rs` (the contract).

**Deviations from the documentation**: those the contract demands — the
pool's size (`STUDY_DB_POOL`), everyone's TLS (TLS 1.3 only, ALPN naming the
run's one protocol, no tickets: `send_tls13_tickets = 0`), gzip at level 1,
R's documents, the metrics point. `rustls` enters the graph to set the ALPN,
which `axum-server` does not set on its own.

**The metrics point**: Rust has no garbage collector, `gc` is `null`;
`cpu_seconds` is the process's user and system time read from
`/proc/self/stat`, in ticks of 1/100 s.

**Optimisation (optimised version)**, one, with its source: the same code
built under the `optimised` profile — link-time optimisation across every
crate (`lto = "fat"`) and one code generation unit (`codegen-units = 1`).
Source: The Rust Performance Book, "Build Configuration". No
`panic = "abort"`: a handler that panics would stop the server, where tokio
stops only the task (§2.4: acceptable in production). No other allocator:
that would be one more crate.

**The images**: `standard-doc` is Docker's guide for Rust as it writes it
(built in the Rust Alpine image with its build packages and its caches
mounted, run from Alpine as a user with no rights); `optimised-opt` is the
`optimised` profile built in the Debian Rust image, on distroless
`cc-debian13`, as a user with no rights. A local certificate made when the
image is built, as for Node.

**Checked** by `conform.sh`, 300 requests: both images over h1 and h2, with
and without gzip, conformant. Sizes: 29 MB for the documentation's image
(musl, Alpine), 55 MB for the optimised one (glibc, distroless) — the
documentation's image is the smaller, a result of §1.4 published as it is.

**The variant "with" (`src/bin/dataloader.rs`)** is `src/main.rs`
whose unit reads go through `async-graphql`'s `DataLoader`, used on its own,
without GraphQL (§2.5: it takes a batch function and a Tokio spawner). One
deviation from the documentation, declared (§2.1): `async-graphql` builds
its loaders per GraphQL request; this one is shared by the process, without
a cache (`DataLoader::new`). Default settings: a batch leaves 1 ms after its
first key, at most 1 000 keys. `async-graphql` without its default features
still brings its parser — about 44 crates, counted in the contender's
dependencies (§1.1). Image `dataloader-doc`; conformant over h1 and h2;
under 64 concurrent requests, 192 keys in 82 batches (up to 16 keys).

```
docker build -f comparison/rust-axum/Dockerfile --target optimised-opt -t sluice-rust-axum:optimised-opt .
comparison/chain/conform.sh sluice-rust-axum:optimised-opt h2 gzip
```

## `python-fastapi/` — the Python contender

FastAPI, without grouping and, in its optimised version, with: the Python
contender of level 2 (study §2.5,
§2.6). Python runs in containers (`python:3.14-slim`, pinned: 3.14.10). The
packages are frozen by `requirements.txt` (`pip freeze`), where `# direct`
marks the ones the contender chooses, the rest being what they pull in
(`uvicorn[standard]` and `psycopg[binary]` count as `uvicorn` and
`psycopg`); Dependabot opens
security updates only, and keeps the image on 3.14.

| Version | Serves | Refuses at startup |
|---|---|---|
| `standard/` | h1 over TLS, h1 in clear; gzip | h2 (uvicorn speaks no HTTP/2), h3: published "not supported"; deflate, br, zstd |
| `optimised/` | h1 and h2 (Granian); gzip | h3; deflate, br, zstd |
| `dataloader-optimised/` | as `optimised/`: the optimised variant "with" grouping | as `optimised/` |

What the versions share without being measured on it lives in
`contract.py` (`batches` is `null`, except for the DataLoader variant).

**Standard version**: FastAPI's documentation with SQLModel — synchronous
path operations (FastAPI runs them in its thread pool), a session per
request through a dependency, `session.get` and `select`, psycopg, one
process; `GZipMiddleware` at the contract's level 1. Served by uvicorn, the
server `fastapi run` starts, but started from code (`uvicorn.Server`): the
contract's TLS — TLS 1.3 only, ALPN naming the one protocol, no tickets
(`num_tickets = 0`) — needs an `SSLContext` that neither command line
takes. That is the deviation from the documentation, with the contract's
own (the pool's size, R's documents, the metrics point).

**The metrics point**: `gc.callbacks` reports each collection of CPython,
its start and its stop; the time between is a pause of the collecting
thread and the collector's CPU. `cpu_seconds` is `time.process_time()`.

**Optimisations (optimised version)**, each with its source:

1. `async` path operations on `asyncpg` instead of SQLModel on synchronous
   psycopg (FastAPI, "Concurrency and async / await"; study §2.6).
2. Granian as the server, which speaks HTTP/2, one worker per usable CPU and
   at most one per pooled connection, the contract's pool split (study
   §2.6, the optimised column). Granian does not set session tickets: TLS
   resumption is Granian's default, declared.
3. Answers returned as a `JSONResponse` directly, without a response model
   to validate them against (FastAPI, "Return a Response Directly").

Granian's workers are processes with no channel between them: each writes
its share of the metrics point to a file every half second, and the one that
answers adds them up — a document at most half a second old.

**The optimised variant "with" (`dataloader-optimised/`)** is the optimised
version whose unit reads go through a DataLoader (`aiodataloader`, the port
Graphene and Strawberry use): the keys loaded in one turn of the asyncio
loop leave as one `= ANY($1)` query, each batch counted in `batches` and
added up over the workers like the rest of the point. One deviation from the
documentation, declared (§2.1): its README builds a loader per request,
which with one key per HTTP request groups nothing; this one is shared by
the worker, its cache off (`cache=False`). Default settings: a batch leaves
on `loop.call_soon`, with no bound on its size. A key past `bigint` is
refused ("bad key") before the loader, as R's 64-bit parse refuses it:
`asyncpg` would refuse the whole array, and with it the other requests'
keys in the batch. No standard variant "with": the standard version is
synchronous, and `aiodataloader` is async only. Image
`dataloader-optimised-opt`; conformant over h1 and h2, with and without
gzip; under 64 concurrent requests over h1, four workers: 192 keys in 162
batches (137 of one key, 21 of two, 4 of three or four).

**The images**: `standard-doc` is the "FastAPI in Containers" page (the
official Python image, `pip install -r`, the code copied, one process);
`optimised-opt` builds a virtual environment in a first stage and copies it
onto the same base, run as a user with no rights — no distroless image
carries Python 3.14. A local certificate made when the image is built
(PKCS#8, which Granian requires).

**Checked** by `conform.sh`, 300 requests: the standard version over h1,
with and without gzip; the optimised over h1 and h2, with and without gzip —
conformant. The optimised metrics point adds up its four workers under
`--cpuset-cpus 0-3`.

## `java-spring/` — the Java contender

Spring Boot, without grouping and with: the Java contender of level 2
(study §2.5, §2.6). Java 25 in containers; Spring Boot 4.1.2 (Spring MVC,
Tomcat 11, Jackson 3), `JdbcTemplate` on HikariCP, PostgreSQL's JDBC
driver. The `pom.xml` is start.spring.io's (dependencies `web`, `jdbc`,
`postgresql`), the versions those the Spring Boot parent fixes, plus
`java-dataloader` 6.0.0 for the variant "with", which the parent does not
manage; Dependabot opens security updates only.

| Image | Serves | Refuses at startup |
|---|---|---|
| `standard-doc` | h1 and h2 over TLS, h1 in clear; gzip | h3 (Tomcat has none): published "not supported"; deflate, br, zstd |
| `optimised-opt` | the same | the same |
| `dataloader-doc` | as `standard-doc`: the variant "with" grouping | as `standard-doc` |
| `native` | the same; containerisation only, never under load | the same |

`standard-doc` and `optimised-opt` run the same code, as for Rust: what the
optimised one changes is the runtime's settings. What the versions share without being measured
on it lives in `study.contract` (the contract's environment, the TLS, the
static document, the write table, the metrics point); the contender's own
code is `study.Orders`.

**Standard version**: Spring's guide "Accessing Relational Data using JDBC"
— SQL written by hand, a `RowMapper` per row, the tables made by a
`CommandLineRunner` at startup — behind a `@RestController`, gzip through
`server.compression.enabled`. Deviations from the documentation, each
because the contract demands it: the contract's variables mapped onto
Spring Boot's properties at startup (the JDBC driver does not read libpq's
variables); everyone's TLS (TLS 1.3 only; ALPN naming h2 alone on an h2
run, nothing on an h1 run; no tickets, through
`jdk.tls.server.newSessionTicketCount=0`); R's documents and the metrics
point. Two deviations from the contract, declared: Spring Boot exposes no
gzip level, so Tomcat compresses at `java.util.zip`'s default (6) rather
than 1, and not below 2 KB (Spring Boot's default threshold); on an h2 run,
a client that negotiates nothing through ALPN is served HTTP/1.1.

**The metrics point**: `cpu_seconds` is the process's CPU
(`OperatingSystemMXBean`). The JVM publishes no figure for its collector's
CPU: `gc.cpu_seconds` is the CPU of the collector's own threads, read from
`/proc/self/task` (G1's and ZGC's); the work a collector makes the
application's threads do — barriers, slow allocations — is in their CPU,
not here. The pauses are JFR's `jdk.GCPhasePause` events, streamed in the
process, one per stop-the-world pause of either collector, to the
nanosecond; JFR hands them over about once a second, so a document lags the
last second's pauses.

**Optimisations (optimised image)**, each with its source:

1. Virtual threads: `spring.threads.virtual.enabled=true` (Spring Boot
   reference, "Virtual Threads"; study §2.6).
2. ZGC (`-XX:+UseZGC`, generational, JDK 25's only mode): the JVM's
   documented lever on the p99 (study §2.6).
3. `-XX:MaxRAMPercentage=75` instead of the default 25 % (study §2.6, "the
   default heap").
4. A JRE cut by `jlink` to the modules the jar uses, on a distroless base
   (`cc-debian13`), run as a user with no rights.
5. The JDK's ahead-of-time cache (JEP 514, 515), made by a training run when
   the image is built (`spring.context.exit=onRefresh`), for the startup
   §1.4 measures. Under ZGC, JDK 25 puts the loaded
   classes in it but not their ahead-of-time linking, which goes through
   the archived heap ZGC only takes from JDK 26.

The pool's size, a candidate of §2.6, is fixed by the contract
(`STUDY_DB_POOL`): no optimisation here.

**The images**: `standard-doc` is the Spring Boot reference's
"Dockerfiles" page (the jar extracted in layers onto the JRE image it
names, Liberica with CDS, `java -jar`). The reference's other way,
`spring-boot:build-image` (Buildpacks), cannot carry the certificate a
local run needs without a binding: a declared deviation. A local
certificate made when the image is built; a campaign names its own.

**Checked** by `conform.sh`, 300 requests: both images over h1 and h2,
with and without gzip — conformant; h3 refused at startup; h1 in clear
served. No session ticket issued without `STUDY_TLS_RESUME=on`, one with it
(the probe's control). Sizes: 549 MB for the documentation's image, 280 MB
for the optimised one.

**The variant "with" (`dataloader`, image `dataloader-doc`)** is
`study.Orders` whose unit read goes through a DataLoader of
`java-dataloader` 6.0.0 (graphql-java's): the keys loaded within one tick of
its registry leave as one `= ANY(?)` query, each batch counted in
`batches`. The class extends `study.Orders` and redefines only the unit
read and the metrics point. One deviation from the documentation, declared
(§2.1): graphql-java builds its loaders per GraphQL request, which with one
key per HTTP request groups nothing; this one is shared by the process, its
cache off. Default settings — a tick every 10 ms, no bound on a batch — but
one: the registry's ticker mode. Without it a batch leaves only on an
explicit `dispatch()`, which graphql-java's engine makes and a controller
does not; and the ticker starts only at the first `dispatchAll()`, called
once when the loader is built (without that call no unit read is ever
answered, as the conformance check showed). The batch function is the
README's: `CompletableFuture.supplyAsync` on the common pool. The
documentation's image, started on `dataloader.Application`; conformant over
h1 and h2, with and without gzip; under 64 concurrent requests over h1, 192
keys in 23 batches (up to 64 keys).

**The native image** (`native`; study §2.6, "Pitfalls": another compiler,
no JIT, another collector — measured for containerisation only, never under
load) is the Spring Boot reference's `mvn -Pnative native:compile` on
GraalVM Community 25, on a distroless base. What a condition reads from a
property is fixed when it is built. The handlers' records are named for
binding (`@RegisterReflectionForBinding`), which the JVM images do not need.
Its size is 174 MB, against 549 MB and 280 MB for the JVM images; its
startup and its memory at rest are the campaign's to measure (§1.4), on its
machines, not this tree's. Conformant over h1 and h2 with gzip, like the
others.

```
docker build -f comparison/java-spring/Dockerfile --target optimised-opt -t sluice-java-spring:optimised-opt .
comparison/chain/conform.sh sluice-java-spring:optimised-opt h2 gzip
```

## `dotnet-minimal/` — the .NET contender

ASP.NET Core Minimal APIs and Dapper on Npgsql, without grouping and with:
the .NET contender of level 2 (study §2.5, §2.6). .NET 10 in containers.
The project is `dotnet new web`'s, with `Dapper`, `Npgsql` and `GreenDonut`
added and frozen by `packages.lock.json` (restored in `--locked-mode`);
Dependabot opens security updates only.

| Image | Serves | Refuses at startup |
|---|---|---|
| `standard-doc` | h1, h2 and h3 over TLS, h1 in clear; gzip, br | deflate, zstd (`ResponseCompression` offers neither) |
| `optimised-opt` | the same | the same |
| `dataloader-doc` | as `standard-doc`: the variant "with" grouping (GreenDonut) | the same |
| `multiplexing-opt` | as `optimised-opt`, Npgsql's multiplexing on | the same |

The only contender outside Go that serves HTTP/3: Kestrel on msquic. The
images run the same code, an argument picking a variant; `Contract.cs`
holds what the contract demands, `Program.cs` the contender's own code (the
routes, their queries), `Dataloader.cs` the variant "with".

**Standard version**: the routes as the Minimal APIs tutorial writes them,
the SQL written by hand as Dapper's README does. Deviations from the
documentation, each because the contract demands it: the contract's
variables mapped onto Kestrel's configuration (one endpoint, one protocol;
HTTP/3 alone listens on UDP only); everyone's TLS (TLS 1.3 only, ALPN naming
the one protocol); `ResponseCompression` over TLS too (`EnableForHttps`,
which the documentation leaves off by default because of CRIME and BREACH),
gzip at level 1 (`Fastest`), br at .NET's `Optimal`, which the runtime
turns into brotli quality 4, R's (`BrotliUtils` in `dotnet/runtime`
10.0, cited in `Contract.cs`), no size threshold; no
GSS encryption for Npgsql (it tries it first on every connection, the
images carry no Kerberos library, and no other contender's driver tries
it); R's documents and the metrics point. msquic is not in the runtime
images: `libmsquic` 2.6.4 from packages.microsoft.com, pinned, copied with
the `libnuma` it links.

**TLS resumption, declared**: over h1 and h2, without `STUDY_TLS_RESUME`, a
second connection does not resume (`AllowTlsResume = false`, checked: "New"),
although OpenSSL still sends its two TLS 1.3 tickets, which serve nothing;
with it, the connection resumes ("Reused"). Over h3, Kestrel refuses the
callback that carries the setting: resumption there is .NET's default.

**The metrics point**: `cpu_seconds` is the process's CPU. The runtime
publishes no figure for its collector's CPU: `gc.cpu_seconds` is the CPU of
its threads (`.NET Server GC`, one per heap, and the background collector's,
which appears at its first collection), read from `/proc/self/task`. The
pauses are the runtime's own events read in the process (an
`EventListener`): from `GCSuspendEEBegin` to `GCRestartEEEnd` for a
suspension made for a GC, one pause each. Server GC, ASP.NET Core's default.

**Optimisations (optimised image)**, each with its source:

1. ReadyToRun (.NET documentation, "ReadyToRun compilation"): the code
   compiled ahead of time, at the cost of larger assemblies; the JIT still
   recompiles the hot methods.
2. ASP.NET Core's chiseled image (.NET documentation, "chiseled
   containers"): no shell, no package manager, a user with no rights;
   without ICU, hence invariant globalisation (the code reads the invariant
   culture only).
3. DATAS off (`DOTNET_GCDynamicAdaptationMode=0`, .NET documentation,
   "Dynamic adaptation to application sizes"): on by default with Server GC
   since .NET 9, it fits the number of heaps to the load to save memory; the
   documentation says how to turn it off when throughput matters more.

Left aside: native AOT (Dapper emits code at run time, which AOT forbids;
Dapper.AOT is another package); JSON serialisation generated at compile
time (it would change the code both images share).

**The images**: `standard-doc` is the ASP.NET Core documentation's
Dockerfile (the SDK to restore and publish, ASP.NET Core's runtime image,
its non-root user); `optimised-opt` publishes ReadyToRun onto the chiseled
image. A local certificate made when the image is built.

**Checked** by `conform.sh`, 300 requests: both images over h1, h2 and h3,
with and without gzip, and br over h2 — fourteen cases conformant; deflate
and zstd refused; h1 in clear served. Sizes: 355 MB for the documentation's
image, 199 MB for the optimised one.

**The variant "with" (`Dataloader.cs`, image `dataloader-doc`)** is the
standard version whose unit read goes through a DataLoader of GreenDonut,
.NET's port and the one Hot Chocolate uses: the keys a batch gathers leave
as one `= ANY(@ids)` query, each batch counted in `batches`. One deviation
from the documentation, declared (§2.1): Hot Chocolate builds its loaders
per GraphQL request, which with one key per HTTP request groups nothing;
this one is shared by the process. Default settings: no cache (GreenDonut
caches only when given one), at most 1 024 keys a batch, batches dispatched
by `AutoBatchScheduler`, its default scheduler.
Under 64 concurrent requests over h1: 192 keys in 176 batches (166 of one
key) — the default's result, published with the size observed, as for
Node's. Conformant over h1, h2 (gzip) and h3.

**Multiplexing (`multiplexing-opt`)**: the study left open whether .NET's
"with" is GreenDonut or Npgsql's multiplexing (§2.1). They are not one
mechanism: GreenDonut merges concurrent keys into one `= ANY` query, as the
other columns "with" do, and is the variant "with"; multiplexing
(`Multiplexing=true`, Npgsql's documentation for high concurrency) pipelines
the independent commands of concurrent requests on fewer connections, and
is a variant of the optimised image — the same code, the pool's option on —
so that the campaign measures it rather than this page deciding it.
Conformant over h1, h2 (gzip) and h3.

```
docker build -f comparison/dotnet-minimal/Dockerfile --target optimised-opt -t sluice-dotnet-minimal:optimised-opt .
comparison/chain/conform.sh sluice-dotnet-minimal:optimised-opt h3 gzip
```

## `loadgen/` — the load generator

The study's own client (§3 and §4 of its protocol; "home-made" is a
recorded decision: no tool on the market checks the key in the body of
every answer). It sends requests at a **constant interval** and clocks each
one from the instant it was *due*, not the instant it left: a request that
waited because every connection was busy carries that wait as latency.
That is the correction of the coordinated omission, and what makes a
closed-loop generator's figures too good. Everything it prints is a JSON
line per stage, never a result of the study. It shares no code with
Sluice.go: a bug symmetric between client and server would mask itself.

What one stage does, over TLS (or HTTP/1.1 in clear for an `http://`
URL) under `-proto h1` (HTTP/1.1, the default),
`h2` or `h3`:

- opens its connection budget before the clock starts (the TLS handshakes
  never fall inside the measurement): one virtual client is one connection
  whatever the protocol, with one request in flight on it under HTTP/1.1
  and at most 8 streams under HTTP/2 and HTTP/3 (§3.5). Each connection is
  a transport of its own, so that `net/http` and `quic-go`, which both
  share one connection per host, never coalesce two virtual clients;
  `-warmup` seconds are then sent at the stage's rate and never counted;
- draws one key per request from a permutation of `1..-keyspace` under
  `-seed`, so no key repeats within a stage and every contender of a round
  sees the same sequence; a stage longer than its keyspace is refused;
- checks **every** answer: body complete (`Content-Length`), JSON parsed to
  the end, key served = key asked (`id`, `from`, `key` by scenario), a
  list's ids strictly increasing above its bound; and on 1 % of them,
  drawn by `(seed, index)`, the whole document against what the fixtures
  predict (`total = 7·id`, `label = "order-<id>"`, a write answers its key);
- gives every request `deadline_ms` from its due instant to be answered to
  the end, `10 × X + 4 × RTT` (§1.2: four round trips cover a fresh
  connection's TCP and TLS 1.3 handshakes, the request and a margin);
- publishes TTFB and TTLB apart (p50, p90, p99, p99.9, max, in ms, over the
  answers that passed every check) and what became of every other
  request, one class each, `sent = ok + bad_key + timed_out + errors +
  tester`: `bad_key`, a wrong answer (the contract broken: one fails the
  stage), never counted as an error; `timed_out`, no complete answer by
  the deadline; `errors`, the contender's, by nature — `status_4xx`,
  `status_5xx`, `refused` (`ECONNREFUSED`), `reset` (the connection ended
  under a request already sent: `ECONNRESET`, EOF, a stream reset),
  `connect_timeout` (the deadline passed while the connection was
  opening), `other` (a failed handshake, any other status); `tester`, a
  connection the tester could not open for want of a local port or a
  descriptor (`EADDRNOTAVAIL`, `EMFILE`, §4: one invalidates the stage).
  Beside them, what the server did to the budget's connections: `closed`,
  the ones it ended (`Connection: close` under HTTP/1.1, `GOAWAY` under
  HTTP/2, a FIN or a reset on an idle one, the end of the QUIC connection
  under HTTP/3), and `reconnects`, the ones the generator opened again,
  after a closure or after giving up on a request under HTTP/1.1, which
  closes its connection; past zero, the stage no longer holds "0 % fresh
  connections" (§3.6). Then the internal queue: `queue_max`, the most
  requests due at once with no connection free, `queued`, how many were
  due while another still waited, and `wait_ms`, the queue seen from one request. `late_ms` is the
  dispatcher's own lateness after its due instant, the generator's noise
  floor on the median: it sleeps until 2 ms before, then spins;
- gives its verdict under the scenario's SLO (§3.2: `p99 ≤ X + RTT` and
  errors and timeouts under 0.1 %; X is `-slo`, by default static 10 ms,
  unit and write 25 ms, list 100 ms, mixed 50 ms, fixed net of the round
  trip `-rtt` injects): `held`, or `cause` by precedence
  — `key` (the contract broken, a bug of the server), `tester` (a
  connection the tester could not open, §4; a refusal or a silence of the
  server is the contender's, and counts against the SLO), `queue` (the
  generator's queue was not empty while p99 sat under X: the generator
  limits, §3.5), `slo`;
- with `-encoding gzip` or `deflate` (`identity` by default, nothing
  asked), sends that one coding in `Accept-Encoding` and decodes every
  answer before checking it: a body is complete once the decoder reaches
  its end (a gzip member's trailer, a zlib stream's checksum), with or
  without a `Content-Length`, so an answer streamed in batches is read
  the same way. HTTP's `deflate` is a deflate stream in the zlib format
  (RFC 9110 §8.4.1.2); a raw one, which some servers send and browsers
  accept, is decoded and counted in `deflate_raw`. An answer in clear is
  no fault (§2.3 bis): `compressed_pct` says how many came in the coding
  asked for. A body that does not decode, or in a coding not asked for,
  is a wrong answer (`bad_key`). `wire_bytes` is the body's size on the
  wire per answer, `ratio` the decoded size over it, over the compressed
  answers. `br` and `zstd` are refused until their decoders are in
  `loadgen/go.mod`;
- publishes the TLS it negotiated, `tls_version`, `tls_suite`, `alpn`
  (`none` in clear; two values joined by ` | ` would mean the connections
  did not all agree), and `tls_resume`, whether it kept a session cache;
- with `-new-conns 10`, a tenth of the requests, drawn by `(seed, index)`,
  open a fresh connection whose handshake falls inside their own delays and
  close it, so that `TIME_WAIT` lands on the tester (§3.6); `handshakes`
  counts them, with the reconnections' own, and `resumed` those that
  resumed a session (`-tls-resume`).

```
go run -C comparison/loadgen . -no-verify -url https://127.0.0.1:8443 -scenario list -rate 200 -duration 5s
go run -C comparison/loadgen . -no-verify -url https://127.0.0.1:8443 -scenario list -rate 200 -encoding gzip
go run -C comparison/loadgen . -no-verify -url https://127.0.0.1:8443 -scenario unit -proto h3 -rates 1000,4000 -duration 3s
go run -C comparison/loadgen . -h       # every flag; -ca names the CA, -no-verify accepts a certificate made at startup
```

The exit status is 1 when the stage is not a measurement: any request
that is not ok. The mixed scenario is 80 % unit, 15 % list, 5 % write by
position in the sequence, exact whatever the seed. HTTP/1.1 and HTTP/2 are
`net/http`'s client; HTTP/3 is `quic-go`'s, required in `loadgen/go.mod`
only, the version `interop/` and `sluice/` pin: the root module's graph
is untouched (ADR 0002), and the generator never measures Sluice.go against
itself.

### The ramp

```
go run -C comparison/loadgen . -url https://127.0.0.1:8443 -scenario unit -ramp -rate 4000 -duration 30s
go run -C comparison/loadgen . -url https://127.0.0.1:8443 -scenario unit -rates 500,2000,8000
```

`-ramp` walks the study's common grid `100 × 1.05^k` from `-rate` up
(§3.3, §7.6), `-rates` a list of its own; both stop at the first stage
that breaks, with its cause on that stage's line, or before a stage the
keyspace could not hold. Between two stages every request of the first is
answered, then `-drain` passes. Each stage gets the budget
`C = 2 × R × (RTT + X)` of §3.5 (`-rtt` is the round trip injected on the
wire, 0 on a loopback; the budget depends on the scenario and the rate
only, the same for every contender), capped by `-max-conns` when the
tester has a ceiling; the connections it lacks are opened before its
clock starts, the ones a smaller stage leaves idle never age out. The exit
status is 0 when every stage is a measurement and the last broke on the
SLO alone, or none broke.

### Plateau, peak, and the browser's shape

```
go run -C comparison/loadgen . -url https://127.0.0.1:8443 -scenario unit -profile plateau -rate 3000 -duration 10m -window 30s
go run -C comparison/loadgen . -url https://127.0.0.1:8443 -scenario unit -profile peak -rate 1000 -duration 60s -peak-for 30s
go run -C comparison/loadgen . -url https://127.0.0.1:8443 -scenario unit -proto h2 -shape browser -rate 2000
```

`-window` cuts a run into lines of that length, written before the run's
own line: each carries `window` (its index), its counts and quantiles, and
`start`, the wall-clock instant it began, which a record taken on the
server's side (RSS, CPU, §1.2) joins on, since the generator does not see
the server's memory. `-profile plateau` is one rate held long (§3.3: about
70 % of the contender's capacity, 10 minutes) to read the drift of p99
and memory, window by window (10 s unless `-window` says otherwise).
`-profile peak` holds `-rate` for `-duration`, `-peak-factor` (5) times it
for `-peak-for` (30 s), then `-rate` again for `-duration`: absorption and
recovery, each window tagged `base`, `peak` or `back` with its own `rate`.
Its budget C is the peak's, `2 × 5R × (RTT + X)` (§3.5), opened before the
clock, unless `-conns` is given. A window never straddles two phases:
`-window` must divide `-duration` and `-peak-for`. Both run longer than a
table holds keys: for reads only (static, unit, list), the draw walks the
keyspace again, each pass in an order of its own, and `keyspace_passes`
says how many; a write never repeats its key, so a plateau of writes is
bounded by the keyspace like any stage.

`-shape browser` (§8.4) keeps the requests in flight the API shape has and
groups them as a browser does: six connections to a virtual client under
HTTP/1.1, and under HTTP/2 and HTTP/3 the `8 × C` streams on connections
that carry up to 50 each — fewer connections, more streams on each, where
HTTP/2's head-of-line blocking shows. `conns` and `clients` are published.

### Calibrating it

```
go test -C comparison/loadgen -race ./...
```

runs the calibration the protocol demands: against a server of the test
that sleeps exactly 5 ms, p50 must read 5 ms above what the same server
sleeping 0 ms costs (the apparatus' own floor, under a millisecond), and
under 5.5 ms absolute; p99 and p99.9 are printed, not asserted, since they
belong to the machine. A second stage asks 2 000 req/s of 4 connections
that carry 800: the queue climbs, the delays climb with it, and the
achieved rate says what the budget carried. A third answers two requests
with another key and the stage fails with `bad_key` 2. A ramp of three
stages under a ceiling of 4 connections holds the first two and stops at
the third with the cause `queue`; a stage with a tenth of fresh
connections counts their handshakes apart and fails no connect. A 404, a
503 and a key never answered land in `status_4xx`, `status_5xx` and
`timed_out`, under each protocol; a server that ends every connection
after 10 requests, by `Connection: close` under HTTP/1.1 and the `GOAWAY`
it becomes under HTTP/2, shows 10 `closed` and 10 `reconnects` and loses
no request; a port nothing listens on is `refused` over TCP and a
`connect_timeout` over QUIC. A plateau of 2 s in four windows of 500 ms that walks its keyspace
twice writes four lines of 500 requests each, half a second apart; a peak
writes its six windows at 100, 500 and 100 req/s on the peak's budget,
and no other connection opens; the browser shape is seen from the server
as 12 connections under HTTP/1.1, and 2 connections carrying 50 requests
at once under HTTP/2 and HTTP/3. Under each protocol and each coding, buffered
and streamed, a server that answers one key in clear, cuts one body, uses
an unasked coding for another and raw deflate for a fourth sees two wrong
answers and the rest decoded.

### Not the bottleneck

```
comparison/loadgen/selftest.sh                                   # 4 scenarios × h1 h2 h3
ENCODINGS="identity gzip deflate" SCENARIOS=list comparison/loadgen/selftest.sh   # per coding
go run -C comparison/loadgen . -trivial 127.0.0.1:8444 -keyspace 300000   # the server alone
```

A capacity measured against a contender means nothing unless the generator
could have gone much further (§4): the campaign opens with a ramp per
scenario against a **trivial server**, which answers the four routes with
documents of the scenario's shape and size — ~1 KB for `/static`, one row
for `/orders/{id}`, 1 000 rows and ~50 KB for `/orders?from=&limit=`, the
key echoed for `POST /orders` — serialised once at startup (the table's
rows are one byte array, a list is a slice of it between two offsets), the
generator's validation at 100 % on. It is the same binary under `-trivial`,
run as a process of its own so that its goroutines never share the
generator's scheduler, serving HTTP/1.1 and HTTP/2 on TCP and HTTP/3 on UDP
at the same port, under a certificate generated at startup (`-no-verify`
accepts it). Asked for gzip, deflate, br or zstd, it compresses every 200
on the fly — gzip and deflate at level 1, the level the study compares at
(§2.3 bis), br at quality 4 and zstd at its library's default level, R's
settings — with encoders reused from a pool: ~90 µs for a list page in
gzip, a third of what the generator spends decoding and checking it. A
page cannot be compressed once at
startup, since every list starts at another key. `selftest.sh` builds it,
starts it, runs one ramp per scenario, protocol and coding on a coarse
`×1.25` grid from 4 000 req/s (`RATES`, `DURATION`, `SCENARIOS`, `PROTOS`,
`ENCODINGS` override it; the coding is `identity` by default) and prints,
per cell, the last stage held, its p99, the stage that broke and its
cause, with a CPU profile of the generator per cell (`-cpuprofile`) for
when a ceiling needs explaining, and the trivial server's own in
`trivial.prof`, written when the script stops it: the generator, not the
server, must be what limits.
The study asks for a ceiling of at least twice the fastest contender's
capacity in that scenario; otherwise the tester gets more cores before
anything else is measured.

Under h3 the list is the costly cell. With the roles on cores of their
own as on the chain — the generator on four (`taskset -c 6-13`), the
trivial server on others — the generator holds 5 000 to 6 000 pages a
second (2026-11-15), using two thirds of its cores, with no UDP buffer
lost: 2.7 times R's h3 list on its one core of the chain (1 868), enough
for the local chain, not yet a measure of a level 1 tester. Of the
generator's CPU on a page, a fifth was `json.Valid` proving the body
parses to the end; `validJSON` (`jsonvalid.go`) says the same on every
input — `FuzzValidJSON` holds it to `json.Valid` — at a third of the
cost, which took the generator's CPU over a stage at 4 000 pages a
second from 4.2 to 3.7 ms a page, opening of the budget included, in
three alternated pairs.

Per coding, the list's last stage held on the same `×1.25` grid
(2026-11-15, 3 s stages; the generator on four cores, the trivial server
on six threads, R on one core against the repository's PostgreSQL) —
every cell at least twice R's:

| list, pages/s | identity | gzip | deflate | br | zstd |
|---|---|---|---|---|---|
| h1: generator / R | ≥ 11 370 / 2 980 | 7 280 / 2 380 | 7 280 / 1 220 | 4 660 / 1 530 | ≥ 11 370 / 2 380 |
| h2: generator / R | ≥ 11 370 / 2 380 | 7 280 / 1 910 | 7 280 / 1 220 | 4 660 / 1 530 | 9 100 / 2 380 |
| h3: generator / R | 5 820 / 2 380 | 5 820 / 1 910 | 5 820 / 1 220 | 3 730 / 1 530 | 9 100 / 2 380 |

The narrowest are h3 in clear and br, at 2.4 times; deflate is R's at
level 6, the trivial server's at 1, hence its width. Under h3 a coding
that writes fewer bytes raises the generator's ceiling: the page's
packets, not its decoding, are what it pays for.

Not yet here: the `oha` cross-check.

### From rounds to verdicts

```
go run -C comparison/loadgen . -verdicts rounds.jsonl -compare sluice-std:go-std,sluice-opt:go-opt
```

A verdict comes out of a program, never out of a reading (§7.4). The
campaign writes one JSON line per contender per round,
`{"scenario":"unit","proto":"h1","contender":"sluice-std","round":3,"capacity_rps":8000,"p99_ms":11.2}`;
`-verdicts` reads them, and for every comparison declared with `-compare`
(A against B, fixed before the campaign) writes one line per primary
metric. A family is a scenario × a protocol over both metrics, and every
comparison in it is judged together:

- **paired by round**: the first round is dropped (it absorbs the
  machine's own ramp), and a comparison needs 21 rounds (§7.2: below that,
  the sign test cannot pass Holm's first threshold in a family of 46).
  A declared pair with no round in common, or in no family, is an error.
  A metric no contender of the family took (no p99 where no fixed point is
  eligible) is not judged there.
- **the gap**: for capacity, the difference in whole steps of the grid
  `100 × 1.05^k` per round (a rate off the grid is refused, no float
  decides a verdict), shown as a percentage; for p99, the median of the
  per-round ratios A/B, never the ratio of the medians; both with their
  95 % interval by ranks;
- **the test**: the exact two-sided sign test over the untied rounds, its
  p-value published, then Holm's correction over the family (the smallest
  p must pass 0.05/n, the next 0.05/(n−1)…);
- **the verdict**, in that order: `faster` or `slower` when the test
  passes Holm and the gap reaches the floor (one step, 3 % of p99, raised
  by `-floor-steps` and `-floor-p99` once the A/A tests have measured the
  noise, §7.5); `equivalent` when the interval lies inside the margin (the
  floor, at least ±5 % for p99, one step either way for capacity);
  `inconclusive` otherwise.

Holm holds the risk of a false `faster` to 5 % per family, not to zero:
on 400 synthetic A/A families under a laptop's noise, 4 read a difference,
and none past its floor by more than a step. That is the rate §7.5 expects
of its A/A tests, and the reason the floors are raised by them.
