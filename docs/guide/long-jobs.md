# Long jobs: resuming where the process died

A word you do not know is likely in the [glossary](../glossary.md).

## What this is about

An ETL job (extract, transform, load) that runs for hours and whose
process dies — a machine restarted, a deployment, memory run out — starts
over from the beginning. The package `phase` cuts the job into **phases**,
records each one when it finishes, and on the next run skips the phases
done, once each has passed its check (a function you write, `Verify`), and
resumes at the first one that is not.

> **In plain words: a phase is a unit of restart.** Nothing resumes in the
> middle of a phase: it starts again from its beginning. So a phase must be
> able to run again — empty its working table before filling it.

## A job

Two phases: `extract` fills a working table, `load` copies it to its
destination.

```go
job := phase.Job{
	Name:         "orders-nightly",
	Input:        phase.Input{"day": "2026-11-15"},
	LogicVersion: 1,
	Store:        phase.Dir("/var/lib/etl"),
	Phases: []phase.Phase{
		{Name: "extract", Run: extract, Verify: checkStaging},
		{Name: "load", Run: load},
	},
}
report, err := job.Run(ctx)
```

`Run` does the work and returns named counts (`phase.Counts{"rows":
1000}`); `Verify` reads back what the phase left and compares it with the
counts recorded when it finished. The `report` says, phase by phase,
whether it was skipped or ran, and why.

## What is skipped, and why

A phase recorded as done is skipped only when its `Verify` passes. Without
a `Verify`, it runs again every time. A `Verify` that fails runs that
phase again, and every phase after it, since each reads what the earlier
ones wrote.

> **In plain words: why the record is not trusted.** An `UNLOGGED` table
> (one PostgreSQL does not journal, faster to fill) is emptied by a crash,
> while the record still says "done". `Verify` is what notices.

## The same input, or from zero

`Input` is what the output depends on — the day processed, the source;
`LogicVersion` is a number you raise when the code changes what it produces. If
either changed since the record was written, or if a phase was added, removed,
renamed or moved, the job starts from zero and `report.RestartReason` says
what changed: `day was "2026-11-14", is "2026-11-15"`, `LogicVersion 1 → 2`,
`phases were [extract load], are [extract check load]`. The number of workers
or the log level do not go in `Input`: they do not change the output, and a
run that resumes applies its own to the phases that remain. `Job.Fresh`
starts from zero with the same input.

## One process at a time

A second run of the same job while a first one is running fails at once
with `phase.ErrBusy`, naming the process that holds it. The store
`phase.Dir` keeps a **lease** — a file the running process renews every
ten seconds; if the process dies, the lease expires after thirty seconds
(`DirStore.LeaseTTL`) and the next run takes it over. A process that lost its
lease — frozen for longer than the lease — has the context of its running
phase cancelled as soon as its renewal sees the loss, and `Run` returns
`phase.ErrLeaseLost`: a phase that honours its context stops instead of
writing beside its successor. With `postgres.PhaseStore`, the same happens
when the lock's connection is found gone.

## Where the state lives

In the directory given to `phase.Dir`: `<job>.json`, the record, and
`<job>.lease`, the lease. Or in a table of your own PostgreSQL schema, with
`postgres.PhaseStore`:

```go
store := &postgres.PhaseStore{Dial: postgres.DialTCP(addr), Config: cfg, Table: "etl.phases"}
```

The table is created on first use, which takes the right to create in its
schema; once it is there, the job's role needs only `USAGE` on the schema
and `SELECT`, `INSERT` and `UPDATE` on the table. Its lock is the server's: an
**advisory lock** — a lock the application names itself — taken on a
connection of the job's own; a process that dies releases it at once, with
its connection, without waiting for a lease to run out. The library keeps
nothing of its own either way; the decision is
[ADR 0027](../design/adr/0027-phase-runner.md).

> **In plain words** — the lock belongs to a server session, not to your
> process. A connection pooler in between (PgBouncer in transaction mode)
> hands that session to other clients between two transactions, and the
> lock with it. For `PhaseStore`, `Dial` goes to the server, or to a pooler
> in session mode.

## Settings

`phase.Job`, what `Run` refuses a job without:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Name` | — (required) | letters, digits, `.`, `_`, `-` | the job's name in its store; two runs of one name exclude each other |
| `Store` | — (required) | | where the record and the lock live |
| `Phases` | — (required) | one at least, each with a `Run` and a name of its own | the phases, in order; a phase added, removed, renamed or moved starts over |

and what makes it start from zero:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Input` | no input | | what the output depends on; a change starts over |
| `LogicVersion` | 0 | | the version of what the code produces; a change starts over |
| `Fresh` | false | | starting from zero with the same input |

`phase.DirStore`, the store `phase.Dir` returns:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Path` | the current directory | an existing directory | where the record and the lease are written |
| `LeaseTTL` | 30 s | ≥ 3 ns; 0 or less is the default | how long a lease holds without being renewed, so how long a dead process keeps its job locked |

`postgres.PhaseStore`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Dial` | — (required) | | how to reach the server, as for `postgres.Connect` |
| `Config` | — (its `User` is required) | | the connection's settings ([reference](../reference/postgres.md#connection-settings)); `CancelTimeout` also sets how soon a lost lock is seen |
| `Table` | — (required) | `table` or `schema.table`, each a letter or `_`, then letters, digits and `_` | the table of the records |

## You can now

- cut a job into phases that can run again, and give each a check;
- run it again after its process died and see it skip the phases done;
- keep its state in a directory or in a table of your PostgreSQL schema;
- rely on one process at a time holding it, by a lease or a lock.

The package's examples compile and run as tests:

```sh
go test -run Example -v ./phase/
```
