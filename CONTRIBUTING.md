# Contributing to Sluice

The project is at v0: the API is not stable and will change before v1. The
most useful contributions today are **arguments about the design**,
measurements, and adversarial tests — not only patches.

A question about using it, or feedback after trying it: open a "Question or
feedback" issue. Everyone here follows the
[code of conduct](CODE_OF_CONDUCT.md).

## Your first change

```bash
git clone https://github.com/mlagarrigue/sluice && cd sluice
git switch -c my-change     # never on the default branch
scripts/check.sh            # vet, format, lint, tests: green before you start
```

Go 1.26 or newer is all the core needs; `scripts/check.sh` also wants the
`gofumpt` and `golangci-lint` the [development container](#the-development-container)
pins, with PostgreSQL and the rest. Change the code, add the test that
fails without it, run `scripts/check.sh` again, and commit in the
[format below](#commits-and-review): one line,
`<type>(<scope>): <subject>`. Then open a pull request; the
[rules](#the-rules-that-are-not-negotiable) say what review will ask.

## Before you write code

Read the [architecture](docs/design/architecture.md) and the
[decisions](docs/design/adr/). They cite their sources, including the ones
that argue against the choices made here. If you disagree with a decision,
that is where the reasoning lives and where a counter-argument belongs: open
a "design argument" issue before a substantial change. A pull request that
contradicts a recorded decision without addressing its reasoning is hard to
review, however good the code.

## The rules that are not negotiable

They define what the project *is*. A change that breaks one must argue
against the design, not work around it.

1. **Every dependency is a recorded decision.** Today the graph holds the
   standard library plus `golang.org/x/crypto`, for the ChaCha20-Poly1305
   cipher that `crypto/tls` negotiates in TLS 1.3 without exporting it, the
   `golang.org/x/sys` it brings, and `golang.org/x/text`, for SASLprep's NFKC
   in `database/postgres` alone. CI fails on any module outside the current
   list; a new one enters through an ADR that states its reason and its
   transitive graph, never through a `go get` on the side. The criterion is
   the least useless code, not a count: a maintained compressor beats a
   home-made one. Tests that compare against other libraries (`pgx`, `gin`…)
   live in a separate module, `benchmarks/`, nested beside the root one, so
   that nothing reaches a user's `go.mod`.
2. **The batch is the unit of transport.** Not the element. A function that
   handles N elements handles 1 without effort; the converse is false.
3. **No unbounded allocation.** Every operator that retains state takes its
   bound as a required parameter, with no default: `Overflow`,
   `join.BuildLimit`, `window.Tumbling`'s `n`, `parallel.Async`'s `depth`,
   `CopyConfig.RowsPerTx`. A policy nobody chose is a policy nobody owns.
4. **No silent failure.** A wrong answer with no signal is worse than a
   crash. NULL is never the empty value. In a `gateway` pipeline a call is
   never dropped: it receives a rejection as its reply.
5. **The core stays small.** Before adding anything to it, apply the
   dependency test: *if this type were removed, would the rest stop
   compiling?* If not, it belongs outside. The root package imports nothing
   of the module beyond `internal/`, and a test checks it.
6. **A batch is valid for the call that receives it.** An operator that
   retains a batch beyond that copies it first: upstream operators reuse
   their output buffers. Test the property with `X(Convert(...))`: an
   operator in front of X is what it meets in a program, and `Convert`
   writes every batch into one buffer. Make the stream longer than one
   batch, or nothing is overwritten and the defect stays hidden.

## Where things go

| What you add | Where |
|---|---|
| an operator that retains nothing beyond one batch between two batches | the root package |
| an operator that retains one side, time, goroutines, keys | `join/`, `window/`, `parallel/`, `distinct/` |
| a connector to an external system | `database/<system>` (a database: PostgreSQL, Redis), `messaging/<system>` (a message queue: NATS), `encoding/<format>` (a file format: CSV, JSON Lines), `net/<protocol>` |
| a unit of work that outlives the process | `phase/`, its stores beside the connector they write to (`postgres.PhaseStore`) |
| shared machinery with no value to a caller | `internal/` |
| a cross-cutting extension (diagnostics, instrumentation) | a root-level package, beside `diagnostics` |

A package is experimental as long as its documentation says so in its first
sentence. Experimental means: no compatibility promise, and not yet
confronted with other implementations. It does not live in a separate
directory.

## Checking

Before every commit, all of this; the first three print nothing when the
tree is clean, and `go test` prints one `ok` line per package:

```bash
go vet ./...
gofumpt -l .
golangci-lint run ./...
go test -race -shuffle=on ./...
go generate ./...        # generated files are committed; drift fails a test
```

`scripts/check.sh` runs vet — for this system, then for Windows and macOS —,
the format, the lint and the tests,
and stops at the first failure, then vets and lints the nested modules
(`interop`, `benchmarks`, `comparison/*`, `audit`) and runs the tests of
all but `benchmarks`, then `scripts/check-hygiene.sh`,
which refuses personal tool
configuration and attributions in tracked files and commits. CI runs the
same scripts, plus `scripts/check-api.sh`, which compares the exported API
of each commit with its parent's and refuses a break whose commit subject
carries no `!`.

The PostgreSQL integration tests run whenever `SLUICE_PG` is set and skip
otherwise. In the devcontainer ([below](#the-development-container)) the `postgres` server is there and the
variables are set: `go test ./database/postgres/` runs them. Outside it,
`eval "$(internal/bench/scripts/pgdev.sh start)"` starts a throwaway cluster
with a role that is **not a superuser** — row-level security does not apply
to one, so a suite run as `postgres` passes without proving anything. A
failed start is loud: a suite that skips its tests reads exactly like one
that passes.

The Redis and NATS integration tests follow the same rule: they run when
`SLUICE_REDIS` or `SLUICE_NATS` is set and skip otherwise. The devcontainer
carries the two servers CI runs (Valkey 8.1, and NATS 2.15 with JetStream on)
and sets both variables: `go test ./database/redis/ ./messaging/nats/` runs
them.

What still skips in the devcontainer, and where it runs:

| What skips | Why | Where it runs |
|---|---|---|
| Two NATS tests over TLS (`SLUICE_NATS_TLS`) | they need a second server and a certificate made for it | the CI `nats` job |
| The PostgreSQL tests over TLS (`SLUICE_PG_TLS_CA`) and those of the `pg_hba.conf` methods (`SLUICE_PG_HBA`) | `scripts/pg-tls.sh` and `scripts/pg-hba.sh` reconfigure the server, which the devcontainer does not do | the CI `postgres` jobs |
| `scripts/interop-http.sh` stops at `h2load` | the public image installs no package, and `h2load` comes from the `nghttp2-client` package | the CI `interop-http` job; locally, add the package to your own image ([the local overlay](#adding-your-tools-the-local-overlay)) |

> **In plain words** — a test that skips does not say it passes: only CI
> runs these three rows, on every push. Read its result before you take a
> change in those areas as verified.

CI additionally runs `go vet` for Windows and macOS (`net/quic/udp` has
per-OS files a Linux build never compiles) and runs the integration tests
against PostgreSQL 15 to 19 with the same
`init.sql` as the devcontainer. Test order is shuffled: a failure that
depends on order prints its seed, and `-shuffle=<seed>` reproduces it.

### Going further

Verify commits one by one, not only the tip:

```bash
git worktree add -q --detach /tmp/verify HEAD
for sha in $(git rev-list --reverse main..HEAD); do
  git -C /tmp/verify checkout -q "$sha"
  (cd /tmp/verify && scripts/check.sh) >/dev/null 2>&1 \
    && echo "OK   $sha" || echo "FAIL $sha"
done
git worktree remove --force /tmp/verify
```

After any scripted edit (`sed`, `python`), run the suite again: a
substitution "from this marker to the end of the file" takes everything after
it along.

**Fuzzing and mutation testing.** A **fuzz target** is a test function,
`FuzzXxx(f *testing.F)`, that Go calls with generated inputs
(`go test -fuzz`) to find one that makes a parser crash or loop. CI runs
every fuzz target each night, five minutes a target on Sundays; a failing
input is uploaded as an artifact, and committing it under the package's
`testdata/fuzz/` makes it a regression test.

Both are heavy, and each runs one way only, locally as in CI:
`scripts/fuzz.sh` with `scripts/fuzz.yaml`, and `scripts/mutation.sh` with
`scripts/mutation.yaml`. The scripts wait until nothing else builds or
tests, run one at a time, use no more workers than the memory left can
hold, and cap the memory of every process. Run them locally first, on a
machine doing nothing else; CI repeats them (fuzzing each night, mutation
on Saturdays). A test refuses any file of the repository that would start
either of them another way.

A mutation tool (gremlins) changes the code one small piece at a time — a
comparison inverted, a `+` turned into a `-` — and runs the package's tests
again: if they still pass, the mutant "survives", and that is behaviour no
test checks. The script mutates one file at a time in a copy of `HEAD` and
reuses a file's result while its package and what its tests build are
unchanged.

> **In plain words.** A surviving mutant is not a bug: it is a line whose
> change would go unnoticed. Each survivor is read, and gets either the test
> that kills it or the reason it does not deserve one.

```
scripts/fuzz.sh ./join                                  # a package's fuzz targets
scripts/mutation.sh --out /tmp/mutation join            # a package
scripts/mutation.sh --out /tmp/mutation net/quic/ack.go # a file
```

## Commits and review

[Conventional Commits](https://www.conventionalcommits.org):

```
<type>(<scope>): <subject>
```

- **Types**: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`,
  `ci`, `chore`. A `!` after the scope marks an API break.
- **Scopes**, a closed list checked by a test: `core`, `join`, `window`,
  `parallel`, `distinct`, `postgres`, `encoding`, `redis`, `nats`,
  `quic`, `httpstream`, `web`, `gateway`, `diagnostics`, `phase`, `bench`, `docs`,
  `ci`, `devcontainer`, `audit`.
  The scope is omitted when the change crosses all of them.
- **Subject**: one line, imperative, no capital after the colon unless the
  word is a name (`README`, `PostgreSQL`), no trailing period, 50 characters
  aimed for, 72 at most. A test checks the whole history. A body only when the why is
  not in the diff. Never a `Co-Authored-By` trailer.
- **One commit per reason to exist**, but never a commit that fails CI:
  deleting a dead function the linter found belongs *with* the lint fix,
  otherwise the commit alone leaves the linter red and breaks bisection.
- **An AI assistant is allowed, never required.** The maintainer uses one;
  that choice is yours. The change stays yours: you have read it, you can
  explain it in review, and it passes the same checks. It names no tool,
  neither in the code nor in the commit. An assistant is a tool, never an
  author: no right in sluice or in a contribution passes to it or to its
  provider. Submit only what you may license under Apache 2.0 (section 5):
  check that your tool's terms assign its output to you, as the main
  providers' terms do.
- **Never on the default branch.** A work branch is named after the work,
  not the tool.

In review, comments follow
[Conventional Comments](https://conventionalcomments.org): `suggestion:`,
`issue:`, `question:`, `nitpick:`, with `(blocking)` where it applies.

## The development container

`.devcontainer/` describes a *devcontainer*: a development environment that
VS Code (or the `devcontainer` CLI) builds in a Docker container and opens
as if it were local. It holds what `scripts/check.sh` needs and nothing
else: Go, gcc for the race detector, `gofumpt` and `golangci-lint` at the
versions CI runs, and the PostgreSQL, Redis (Valkey) and NATS servers of the
integration tests. That
is deliberate, for two reasons:

- **A minimal surface.** No extra package, no third-party apt repository, no
  `sudo`, every tool pinned to a version. What is not installed can neither
  break nor be compromised, and two builds a month apart give the same
  tooling.
- **Nothing personal in the repository.** Editor tools, credentials (a
  token, a signing key), mounts from your machine: they differ from one
  contributor to the next. Putting them here would impose them on everyone,
  and expose the author's.

> **In plain words** — the public image is the smallest environment where
> the checks pass. What you add for your own comfort goes in an overlay of
> your own, which git ignores.

### Adding your tools: the local overlay

`.devcontainer/local/` is ignored by git. A `devcontainer.json` placed there
shows up as a second configuration when VS Code reopens the folder in a
container. Three files are enough. Two services of the overlay build the
image you work in, beside the test servers:

```text
.devcontainer/Dockerfile        ──build──▶  dev-public   built, never started
                                                 │  FROM public
.devcontainer/local/Dockerfile  ──build──▶  dev          your container
                                            postgres, valkey, nats
                                                         the test servers
```

`.devcontainer/local/devcontainer.json` takes the public service and adds a
Compose file:

```jsonc
{
  "name": "sluice (local)",
  "dockerComposeFile": ["../compose.yml", "compose.local.yml"],
  "service": "dev",
  "runServices": ["dev"],
  "workspaceFolder": "/workspaces/sluice",
  "remoteUser": "dev"
}
```

`.devcontainer/local/compose.local.yml` is a *Compose override*: Compose
merges it over `compose.yml`, and its relative paths start from the first
file's folder, `.devcontainer/`.

```yaml
services:
  dev-public:            # the public image, built as is
    build:
      context: .
      dockerfile: Dockerfile
    command: "true"
  dev:                   # your layers on top
    extends:             # its mount, variables, command and servers
      file: compose.yml
      service: devcontainer
    image: sluice-devcontainer:local
    build:
      context: local
      dockerfile: Dockerfile
      additional_contexts:
        public: service:dev-public
```

`.devcontainer/local/Dockerfile` starts from the public image and adds what
you want. An *image* is the frozen file system a container starts from;
each instruction of a Dockerfile adds a *layer* to it.

```dockerfile
FROM public
USER root
RUN apt-get update && apt-get install -y --no-install-recommends ripgrep sudo \
    && rm -rf /var/lib/apt/lists/*
USER dev
```

Then open the VS Code command palette, run "Dev Containers: Rebuild
Container", and pick "sluice (local)".

Why this arrangement rather than a copy of the public configuration:

- **`FROM public` follows the public image.** At every rebuild, your layers
  land on the public image of the day: when it moves to a new Go or linter
  version, your overlay follows without copying anything.
  `additional_contexts` with `service:` is what hands that image to your
  Dockerfile; it needs a recent Docker Compose.
- **`extends` takes the rest of the public service.** The repository's
  mount, the `SLUICE_*` variables of the integration tests, the command that
  keeps the container alive and the servers it depends on come from
  `devcontainer`; only the image is yours, under a tag of its own.
- **`runServices` keeps `dev-public` and `devcontainer` off.** The first
  exists only to be built, the second is the container yours replaces;
  without the line, Compose would start them too. The test servers start
  because `dev` depends on them.
- **Mounts go in `compose.local.yml`.** To mount a folder from your machine
  (credentials, say), declare it under `dev.volumes` with `:ro` (read-only).
  In a Compose configuration, the devcontainer CLI ignores `readonly` in
  `devcontainer.json`'s `mounts` key; Compose honours `:ro`.

## Measuring

Performance is a stated goal, so it is measured, never asserted. The
[measurements](docs/benchmarks.md) give the method, the ceiling — a native
loop at 0.219 ns per element — and the budget of a core operator: **about
1.5 ns per stage per element**.

If your change touches a hot path, include a benchmark. If it makes
something slower, say so and say why it is worth it.

**Never compare two single runs.** On a laptop, and especially under WSL2
where Linux neither sees nor controls the clock, two runs of the *same
binary* differ by up to 14%. What works is pairing: both trees are built as
frozen binaries, alternated round by round on one pinned core; the ratio is
taken *within* each round so drift cancels out; the rounds are judged by a
sign test.

```bash
internal/bench/scripts/compare.sh 'BenchmarkYourThing$' 12 HEAD # twelve rounds, the working tree against HEAD
```

Three habits go with it:

- **An untouched benchmark as a control.** A verdict on one benchmark is only
  believable next to a flat control: a real run once reported "faster −4.9%"
  on a path nothing had touched, from binary layout alone.
- **Read a small verdict sceptically.** The sign test controls the error
  rate of *one* comparison; a suite of twenty produces a spurious verdict
  about two times in three. The CI gate therefore also requires a 3% effect
  (`MINEFFECT`, read from the environment): `MINEFFECT=0` lifts it for an
  investigation, never for a gate.
- **Measure before believing your own mechanism**, including the one that
  was right last time. And check the inliner before assuming a helper is
  free: `go build -gcflags=-m`, look for "can inline". A helper that cannot
  be is a call, and on a per-element loop the call is the cost.

**A benchmark lives in `internal/bench`**: `compare.sh` builds only that
package, so a benchmark anywhere else cannot be paired against a git ref and
therefore cannot be gated. **Adding an operator means adding it to the gated
set of `internal/bench/scripts/gate.sh`**: an operator missing from it is one
whose regressions nobody watches. The script fails when a gated name matches
no benchmark, or produced no line: a comparison that never happened reads
exactly like one that found nothing wrong. An operator that fails its own
gate does not ship.

A pull request is compared to its merge base by `gate.sh`, which fails on any
benchmark the sign test declares slower past 3%. Only the benchmarks that
measure a package the pull request changed, or one it depends on, are
measured; a change to `internal/bench`, `go.mod` or `go.sum` measures them
all. Absolute figures do not transfer between sessions; only ratios within a
session carry.

The one exception is `net/quic`'s emulated-path benchmarks, which measure
the congestion controller rather than the CPU: `gate-path.sh`, run by its
own CI job once per controller, builds that package on both sides, runs
the benchmarks its `GATED` list names unpinned and fails when a median
transfer is more than 6% slower;
`gate-cc.sh` holds the controllers other than the default to their own
bounds (`docs/benchmarks.md`, "QUIC, on an emulated path").

## Adding a peer or a benchmark

Three places, depending on what the peer or the benchmark needs:

- **A peer that is a Go library** (quic-go, say) goes in
  [`interop/`](interop/README.md), a second Go module: it depends on the
  framework and the framework does not depend on it, so the peer never
  enters the dependency graph CI checks. One test per direction — the peer
  as client, the peer as server. Its README lists what runs, what is
  pinned, and how the public QUIC Interop Runner is played.
- **A peer that is a program** (curl, h2load, h2spec, nginx, Envoy) is
  driven by a script in `scripts/` (`interop-http.sh`, `interop-http3.sh`,
  `interop-proxy.sh`). A case of a conformance suite (h2spec, h3spec)
  expected to fail is written, with its reason, in that suite's exclusion
  list (`net/httpstream/testdata/*-exclusions.txt`), never skipped in
  silence.
- **A benchmark** against this code lives in `internal/bench`, paired by
  `compare.sh` as above. Against another library (pgx, gin, echo…) it goes
  in [`benchmarks/`](benchmarks/README.md), a second module for the same
  reason, with `versus.sh` to pair the two inside one binary.
  [`comparison/`](comparison/README.md) holds the comparison study's
  apparatus, not results.

## Style and conventions

- **Everything in the repository is in English**: code, comments, tests,
  documentation, commit messages. Discussion may happen in any language; the
  repository does not.
- **A constructor panics on a programming error and returns an `error` on
  an environment error — unless it can fail on its environment at all:
  then every refusal is an `error`, programming errors included.** The test
  is where the bad value comes from. A
  value written in the program — a nil function, a non-positive size, a
  route pattern — cannot be wrong in production without being wrong in the
  first test, so the constructor panics, naming the argument, as
  `regexp.MustCompile` and `http.ServeMux` do: `gateway.New` on a zero
  `Within`, `stream.NewRouter` on a pattern it cannot read. A value that
  reaches the program at run time — a socket, a secret, a certificate, a
  server's reply — can be wrong on one machine and right on the next, so the
  constructor returns an `error` for the caller to report: `quic.NewListener`,
  `web.NewHMACVerifier` on a short secret.

  The exception gives the caller of `quic.NewListener` one path to handle
  rather than two. The reason for the panic is rule 4: an `error` a caller may
  ignore (`rt, _ :=`) on a value the program itself wrote is a silent failure
  waiting for its first request, while a panic at startup is a crash with a
  name. A configuration the program reads at deployment is checked first with
  its type's `Validate` (`gateway.Config`, `httpstream.Config`,
  `postgres.Config`, `redis.Config`, `nats.Config`, `quic.ListenerConfig`,
  `quic.Config`), which returns the same refusals as the constructor, from the
  same code. A type the program writes in its own code (`postgres.QueryConfig`,
  `CopyConfig`) has none: its constructor's refusal is what the program's first
  test meets.
- **The godoc of every exported symbol starts with its name**, says what it
  retains and what it costs where that matters, and links to the
  architecture's named anchors, never to section numbers.
- **When a document and the code disagree, the code wins**, and the document
  is corrected in the same commit. A stale document is worse than a missing
  one: it reads as authoritative.
- Formatting: `gofumpt`. Linting: `golangci-lint` (its configuration is in
  the repository). Go **1.26 or newer** is required.
- **Docker names are `sluice-<env>-<component>`.** An *image* is the
  package built from a `Dockerfile`; a *container* is an image started.
  `<env>` says where the object lives: `dev` for the development container
  and its services (`sluice-dev-devcontainer-1`, `sluice-dev-postgres-1`),
  `tst` for what the benchmark, the interop scripts and CI start
  (`sluice-tst-chain-web`, `sluice-tst-interop-nginx`, `sluice-tst-nats`).
  Names hold lower-case letters, digits and `-`, and 63 characters at most:
  past that, a name is created but no longer resolves on the network.

  - Compose files set no `container_name:`: the name Compose generates,
    `<project>-<service>-1`, already follows the rule, and `repo_test.go`
    checks it. The devcontainer's Compose project is `sluice-dev`, and its
    network `sluice-dev-default`.

  - An image built locally is named `sluice-<component>:<tag>`, without an
    environment, and its tag is always written, never `latest`: the variant
    (`sluice-study:opt`), the toolchain (`sluice-devcontainer:go1.26`) or
    `local` (`sluice-loadgen:local`). The images of the study's contenders
    take the prefix too: `sluice-rust-axum:optimised-opt`. The published
    image is `ghcr.io/mlagarrigue/sluice-interop:<version>`, the version
    without its `v`.

  - A script that starts a container for one run adds to its name what
    tells two runs apart (`sluice-tst-conform-<host>-<pid>`). A container
    that publishes a fixed port keeps a fixed name, and its script refuses
    to start when that name already exists, instead of removing a
    neighbouring run's object.

  A file is named `Dockerfile` in the folder of what it builds, or
  `<name>.Dockerfile` when the folder holds several
  (`scripts/interop-http3.Dockerfile`). Every base image is pinned by
  digest, which `repo_test.go` checks on every tracked `Dockerfile`. The
  study's stages and tags follow the rule of `comparison/README.md`.
- Windows: use WSL; the scripts need `bash`.

## Releases and versions

- Versions follow SemVer, carried by `vX.Y.Z` tags with the `v`. In v0 the
  API may change at every minor; v1.0.0 commits.
- [release-please](https://github.com/googleapis/release-please) reads the
  conventional commits, opens the release pull request and writes the
  CHANGELOG. The CHANGELOG is edited by hand on two points only: the header
  note that links the migration guide
  (`TestChangelogPointsToTheMigrationGuide`), and what the tool would leave
  out, put back and made impossible to leave out again. The tool reads 500
  commits by default, fewer than a release spans (0.3.0 spanned 762):
  `commit-search-depth` in `release-please-config.json` raises it to 2000,
  and `TestEveryBreakingCommitIsInTheChangelog` counts the release's
  breaking lines against the `!` commits of its range. In v0 a `feat!`
  bumps the minor, not the major.
- `scripts/check-api.sh` compares, with
  [apidiff](https://pkg.go.dev/golang.org/x/exp/cmd/apidiff), the exported
  API of each commit with its parent's, on every pull request and every push
  to `main`; a commit that breaks the API without a `!` in its own subject
  blocks. Once a `v1.*` tag exists, a break of a stable package blocks with
  or without `!`: what v1 freezes, and what it leaves free, is
  [ADR 0020](docs/design/adr/0020-compatibility.md).
- A commit with a `!` adds its entry to [docs/migration.md](docs/migration.md):
  what changed and what to write instead, under its package in the "Since
  <last tag>" section, quoting the commit's subject (its hash is not known
  yet). A test checks every `!`
  commit since the last tag.
- Deprecating: `// Deprecated: use X instead.` on the symbol. In v0 it is
  kept at least one minor before removal; from v1 it stays until v2.
- A published tag never moves: the module proxy has frozen it. A version
  published by mistake is withdrawn with the `retract` directive in `go.mod`.
- Go versions: the `go` line of `go.mod` is the floor, Go 1.26 today, and
  CI builds every pull request on that floor and on the latest stable
  release. Nothing in between is tested; it is interpolation. Raising the
  floor is a deliberate `build` commit that moves `go.mod`, the CI matrix
  and this line together; a test (`TestGoModVersionMatchesTheOldestCIBuild`)
  fails when one of them moves alone, which is how a dependency bump that
  silently needs a newer Go gets caught.

## What is genuinely useful right now

- **Arguments against a decision**, with the reasoning or a benchmark.
- **Measurements of what is not yet measured**: the open list is
  [Not yet measured](docs/benchmarks.md#not-yet-measured), in the
  measurements.
- **Running the connector against a real PostgreSQL**, with types and
  versions the suite does not cover: everything else is tested against a
  scripted server, which cannot disagree with the implementation about what
  the protocol means, since the same reading of the specification wrote
  both.
- **Comparing two libraries, not two commits**: `versus.sh` pairs two
  benchmarks inside one binary, which is what a cross-library claim needs.
  Null-test the harness against itself before quoting a verdict from it: a
  harness that cannot say "these are the same" will say anything.
- **Adversarial tests** on the core invariants: immediate release, early-stop
  propagation, absence of unbounded buffers.
- **One more interop peer**: a QUIC, HTTP/2 or HTTP/3 implementation that
  shares no code with this one. Each peer reads the RFCs its own way, and
  the disagreement is what is being looked for; where it goes is in
  [Adding a peer or a benchmark](#adding-a-peer-or-a-benchmark).

## Security

Report a vulnerability privately: see [SECURITY](SECURITY.md).

## License

Contributions are accepted under the [Apache 2.0](LICENSE) license.
