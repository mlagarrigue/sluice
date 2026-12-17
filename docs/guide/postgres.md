# PostgreSQL

A word you do not know is likely in the [glossary](../glossary.md).

## What this is about

PostgreSQL is a server: your program talks to it over a network
connection, following a **protocol** — an agreement on the shape of the
messages exchanged. In Go, one usually goes through `database/sql` and a
**driver** (the library that speaks the protocol for you). But
`database/sql` hands rows back **one at a time**, which is exactly the
shape Sluice.go is trying to avoid.

`database/postgres` therefore speaks the protocol directly, on Go's
standard library and one module of the Go project's, `golang.org/x/text`,
which puts a password in the form the server expects (*SASLprep*). What
that buys:

- querying a thousand identifiers in **one round trip** (a question to the
  server and its answer: one network journey, often the slowest thing in
  your whole program);
- loading millions of rows with **COPY**, PostgreSQL's bulk-load mechanism,
  a batch at a time;
- receiving results as a **stream** you read at your own pace, which the
  server produces at that pace.

## Connecting

You give Sluice.go a **connection recipe** — how to reach the server — and
it handles everything after, including **authentication** (proving to the
server who you are). Here the recipe is `DialTLS`, an encrypted connection
to the address it names:

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // past that, give up
defer cancel()

conn, err := postgres.Connect(ctx, postgres.DialTLS("db.internal:5432", nil), postgres.Config{
    User:     "orders",
    Database: "orders",
    Password: os.Getenv("PGPASSWORD"),
    Params:   map[string]string{"application_name": "orders-etl"},
})
if err != nil { return err }
defer conn.Close()
```

`DialTLS` encrypts the connection ([Encrypting the connection](#encrypting-the-connection));
`DialTCP` opens a plain socket, for a loopback or a network that is already
encrypted. The context bounds the dial and the handshake, nothing else:
once `Connect` has returned, nothing of it stays on the connection, and a
query run an hour later is bounded by its own context alone.

> **In plain words: the recipe.** `Connect` does not take a socket but a
> function that knows how to open one. That is because it needs one more
> than once: cancelling a running query goes through a second connection to
> the same server, opened the same way.

A context that expires while the server is running a statement cancels it
on the server, through that second connection:
[Cancelling a running query](#cancelling-a-running-query) says why this
matters and what the package does for you.

By default, authentication uses SCRAM-SHA-256: the password never travels
as is. Sending it in cleartext is possible but must be asked for explicitly
(`AllowCleartextPassword`), because only you know whether the network your
recipe reaches may carry a secret.

Demanding more of the server — that it ask for a password, that the proof
be bound to its certificate — is set further down, in
[Demanding more of authentication](#demanding-more-of-authentication).

> **In plain words: a small pool, kept apart.** A *pool* is a reserve of
> open connections shared by everyone. Batching calls (`gateway`, see
> [Web](web.md)) does with **one** connection what a pool does with
> sixty-four for reads by key; for independent queries that must run at
> the same time, `postgres.NewPool(n, connect)` lends one connection per
> call and replaces a broken one. How many to open stays your decision.
> A pool carries no transaction: a call that leaves one open (a `BEGIN`
> sent as a statement) has its connection closed when it comes back, which
> rolls the block back, rather than lent to the next caller; a transaction
> is `Conn.Begin`'s, on a connection of its own. Nor does it clear session
> state between two calls: after a `SET` or a `SET ROLE` sent as a
> statement, the setting stays on the connection and applies to the next
> caller. A setting for one unit of work goes through `tx.SetLocal`.

A wrong password arrives as a server error whose SQLSTATE — the
standardised five-character code every server error carries — is `28P01`; an
authentication method the package refuses (`md5`, deprecated) arrives as
`ErrAuthUnsupported`. Two different errors because they are fixed
differently.

Each field of `Config` left at zero takes a default, and what `Connect`
refuses it refuses before anything is sent, naming the field. The sixteen
settings, their zero values and their bounds:
[reference](../reference/postgres.md#connection-settings).

`QueryConfig` and `CopyConfig` are set per query, in the code beside it;
their fields are in the package documentation.

### Running the examples against a server

> **In plain words: the `SLUICE_PG` variables.** The examples and the
> integration tests that talk to a real PostgreSQL find it through four
> environment variables, and skip without the first: `SLUICE_PG`, the
> server's `host:port` (`127.0.0.1:5432`); `SLUICE_PG_USER`, the role;
> `SLUICE_PG_DB`, the database; `SLUICE_PG_PASSWORD`, the role's password.
> Any PostgreSQL from 15 to 19 serves: one
> in a container, or the throwaway cluster
> `internal/bench/scripts/pgdev.sh start` sets up and exports the variables
> for ([Contributing](../../CONTRIBUTING.md)).
>
> ```sh
> SLUICE_PG=127.0.0.1:5432 SLUICE_PG_USER=sluice SLUICE_PG_DB=sluice \
>   SLUICE_PG_PASSWORD=secret go test ./example/orders/ -run TestIntegration
> ```

## Reading

A query returns a `Source[Row]`: a stream of batches of rows, and the error
to consult afterwards (see [Getting started](getting-started.md) for
`Source`).

```go
keys := []int64{1, 2, 3 /* … a thousand */}
src := conn.Query(ctx,
    "SELECT id, total FROM orders WHERE id = ANY($1)",
    []postgres.Param{postgres.ArrayParamOf(pgtype.Int8Codec(), keys)}, // the parameter: a bigint[] array
    postgres.QueryConfig{BatchRows: 1024, Columns: 2}, // Columns: how many the loop reads
)
for b := range src.Stream() {
    for _, row := range b.Items {
        idBytes, isNull := row.Value(0)       // column 0, as bytes, and "is it NULL?"
        id, err := pgtype.DecodeInt8(idBytes)
        // …
    }
}
if err := src.Err(); err != nil { return err }
```

Three ideas in this code.

**Values never go into the query text.** The `$1` is a **parameter**: a
slot the server fills with the value sent separately, in binary. That is
what makes **SQL injection** (slipping SQL into a value to hijack the
query) impossible by construction, not by vigilance. Each parameter is a
`postgres.Param`: its value encoded in binary, and its type as an **OID**
(the number PostgreSQL gives each type, here `OIDInt8Array` for
`bigint[]`). An OID of zero lets the server infer the type from where the
parameter appears; name it when the inference could guess wrong.
`postgres.ArrayParamOf(pgtype.Int8Codec(), keys)` builds it from the type's
**codec** (what knows how to write and read the type in binary): the
array's OID and its encoding come from one place and cannot disagree;
`postgres.ParamOf` does the same for a single value.

**`= ANY($1)` rather than `IN (…)`.** With `IN`, a thousand values make a
thousand slots and a different query shape for every number of values,
which the server must prepare each time. With `= ANY`, the whole array is
**one** parameter: one shape, one plan, whatever the number of keys. That
is the shape to remember.

**`BatchRows` is the back-pressure.** The server sends that many rows, then
waits for you to ask for more. If you stop reading, it stops sending. Your
program's memory is bounded by the size of the batch, not of the result:
that is what makes a ten-million-row result readable. The price: one round
trip per batch.

> **In plain words: one round trip for a small read.** A read that fits in
> one batch (a row by its identifier) costs a single round trip from its
> second execution on, with nothing to set. The connection keeps the
> queries it has seen (up to 512, prepared on the server;
> `Config.StatementCacheSize` changes the bound, and a negative value turns
> the cache off) and remembers how
> many rows the last execution returned: if they fit in one batch, the
> query asks for everything at once. The first execution, or a query that
> returned more than a batch, is read batch by batch.
>
> What this gives up, once: a query that is usually small but, for this particular parameter,
> returns millions of rows, and that you stop reading midway. The server
> was told to produce everything; on a connection opened by `Connect`,
> outside a transaction, a query that starts with `SELECT`, `VALUES` or
> `TABLE` is then **cancelled** (the same cancellation as when a context
> ends, above) once two batches past the stop have been read. Any other
> query (`WITH`, `INSERT ... RETURNING`, or any query inside a transaction)
> is read to the end before the connection can be used again, because
> cancelling it would undo what it wrote, or the whole transaction. A
> `SELECT` that calls a function which writes loses those writes on the
> stop: read it with `FetchBatches`.
>
> `QueryConfig.Fetch` forces the choice: `FetchAll` asks for everything from the first
> execution, `FetchBatches` always reads batch by batch.

> **A round-trip trap.** If you expect one row and ask for `BatchRows: 1`,
> the server sends the row then waits, because it cannot know there is no
> other; your program asks again, and pays a round trip to learn there is
> nothing. Ask for one more than you expect.

`QueryConfig`, the last argument of `Query`, sets the batch bounds, how the
rows are fetched, the demand pushed down, where the command tag goes and how
many columns you read:
[reference](../reference/postgres.md#query-settings).

## Decoding

A `Row` is a view into its batch, valid for the call, and a copy of it,
`slices.Clone(b.Items)` included, is the same view: what you keep is the
decoded values (rule 1 of
[Getting started](getting-started.md)). `row.Value(col)` returns a column's
bytes and a boolean "is it NULL?". **NULL is never the empty value**: an
absent string and an empty string are two things, and the protocol tells
them apart.

**Say how many columns you read.** `row.Value(1)` reads by position, and it
is the server that says how many columns an answer has, not the text of
your query. `QueryConfig.Columns` is the number your code counts on: an
answer of another width, even without a row, ends the query with an error
(`postgres.ErrProtocol`) before the first batch, and the connection is to
be closed. Without it, reading a column the answer does not have panics with
`postgres.IndexError`, like an index past the end of a slice. Name the
columns in the query: the width of a `SELECT *` changes the day its table
gains one. The code `sluicegen` generates, below, finds its columns by name
and does not need the setting.

The codec lives in its own package, `database/postgres/pgtype`, which needs
no connection. Its `Decode*` functions turn bytes into a Go value:
`DecodeInt8` for a `bigint`, `DecodeText` for a `text`, `DecodeTimestampTZ`
for a date with a time zone, `DecodeNumeric` for an exact amount. Three
only lend, and say so: `BorrowBytea`, `BorrowJSON` and `BorrowJSONB`
return the batch's own bytes, valid until the next batch, where their
codecs (`ByteaCodec()` and its siblings) copy. The `Scan*` functions of
`postgres` do the same for **a whole column** of a batch in one pass
(`ScanInt8(dst, rows, col)`) — the shape that produces the next array of
keys to send as `= ANY`. Their `rows` is the batch's storage, reached by
`b.Items[0].Block()`: it holds every row the query read for that batch,
those a `Take`, a `Drop` or a `Filter` left out included. Behind one of
these, read the column row by row, with `row.Value(col)`.

**Decode first, retain after.** Some operators keep elements from one batch
to the next: `Coalesce`, `Split`, `Collect`, `First`, and those of `join`,
`window` and `parallel`. On rows, they would keep views into a batch that is
gone. So the stage that decodes comes before them:

```go
rows := sluice.Filter(src.Stream(), wanted)   // keeps nothing: on rows, fine
orders := sluice.Convert(rows, decodeOrder)   // func(postgres.Row) Order: the values are copied
full := sluice.Coalesce(orders, 1024)         // keeps orders, which are yours
```

Placed before `Convert`, `Coalesce` would hand over rows whose batch has
passed: reading one panics with `postgres.ErrRowRetained` rather than
return the values of another row. Do not count on that panic behind
`parallel` or `window.CoalesceWithin`: there, one goroutine refills the batch
while another reads it, which is a data race.

## Hydrating: from rows to structs, without reflection

**Hydrating** a struct means filling its fields from a row. Doing it field
by field, with **reflection** (Go's ability to inspect a type at run time),
costs on every field of every row — the cost the batch exists to avoid.
`cmd/sluicegen` therefore generates, for each of your structs, the code
that hydrates a **whole batch** in one loop:

```go
//go:generate go run github.com/mlagarrigue/sluice/cmd/sluicegen -type Order -in order.go

type Order struct {
    ID        int64                  `db:"id"`
    Total     float64                `db:"total_amount"`
    Label     string                 // no tag: the column is named label, by convention
    CreatedAt time.Time              `db:"created_at"`
    Note      *string                `db:"note"`   // nullable: a pointer is one way to say "may be NULL"
    Weight    pgtype.Null[float64] `db:"weight"` // nullable: the other way, without a pointer
    Computed  int64                  `db:"-"`      // not a column
}
```

`go generate ./...` produces a file beside it, with three functions. The
shortest to call gathers the whole result:

```go
orders, err := entity.CollectOrder(orders[:0], src) // the whole result, bound once
```

To work batch by batch without keeping everything, the other two do the
same in two steps: `BindOrder` binds once, `HydrateOrder` fills a slice per
batch.

```go
var plan entity.OrderPlan
var bound bool
for b := range src.Stream() {
    if !bound {
        plan, err = entity.BindOrder(b.Items[0].Fields()) // once per result
        bound = true
    }
    orders, err = entity.HydrateOrder(orders[:0], b.Items, plan)
    // …
}
```

`BindOrder` matches the result's columns to the fields **by name**, not by
position, and checks the **types**: if a migration changed a column from
`int4` to `bigint`, or a `SELECT` reordered two columns, the error comes
when the result opens, not in the middle of a batch as plausible, wrong
values. `HydrateOrder` then fills a slice from the rows it is given, the
batch's `Items`: behind a `sluice.Take` or a `sluice.Filter`, the rows left
out stay out. A binding
refused, a value that will not decode, or a NULL a field cannot express
returns an error that wraps `pgtype.ErrCodec`: `errors.Is(err,
pgtype.ErrCodec)` tells them from a failure of the server or the
connection. For an unexported type (`order` in a `package main`), the
functions are unexported too: `bindOrder`, `hydrateOrder`, `collectOrder`.

> **In plain words.** The generated file is committed with your code, and a
> test regenerates it and compares: if someone changes the struct without
> rerunning the generator, the build fails instead of leaving a silent
> difference. Measured: 54 ns per row for six columns
> ([the row](../benchmarks.md#joins-and-hydration-in-isolation), 2026-10-23, one laptop under WSL2). A `*T` field costs
> one allocation per row (the pointer); a `pgtype.Null[T]` field costs
> none, which is why it is the form to prefer when rows are many.

## Writing

### In bulk: COPY

To load many rows, PostgreSQL has a dedicated mode, COPY, far faster than
repeated `INSERT`s. Sluice.go uses it in binary, a batch at a time:

```go
cp, err := conn.CopyFrom(ctx,
    "COPY orders (id, label) FROM STDIN WITH (FORMAT BINARY)",
    postgres.CopyConfig{RowsPerTx: 100_000})
if err != nil { return err }
defer cp.Abort("load interrupted") // a no-op after a Close that succeeded

var buf []byte
for _, o := range orders {
    buf = buf[:0]
    buf = postgres.AppendTupleHeader(buf, 2)                             // a row of two columns
    buf = postgres.AppendField(buf, pgtype.AppendInt8(nil, o.ID))
    buf = postgres.AppendField(buf, pgtype.AppendText(nil, o.Label))
    if err := cp.WriteTuples(buf, 1); err != nil { return err }
}
if err := cp.Close(ctx); err != nil { return err }
```

`Close(ctx)` commits the last batch as `Tx.Commit(ctx)` commits a
transaction: the context bounds the commit. `Abort` takes none, like
`Tx.Rollback`: it is bounded by `CancelTimeout`, and the `defer` makes it
safe on every path.

`RowsPerTx` is **required**. A **transaction** is a group of writes the
database commits or discards as a block; putting a whole eight-hour load in
one transaction is everyone's reflex, and it is a defect, for three
reasons: nothing is saved until the end (one network blip and everything is
lost), restart is all or nothing, and a long transaction stops PostgreSQL
from cleaning up in the **whole** database while it lasts — your other
applications slow down without knowing why. By writing `RowsPerTx:
100_000`, you say every how many rows the database commits.

> **In plain words: at-least-once.** If the load is interrupted after its
> third transaction, the first three are in the database and nothing says
> where it stopped. It is up to you to make reloading harmless (with a
> unique key, for instance). And index the table **after** the COPY, not
> during: about twice as fast.

`CopyConfig`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `RowsPerTx` | — (required) | > 0 | rows per transaction, at least (a floor, not a cap) |
| `ChunkBytes` | 64 KiB | ≥ 0 | bytes gathered into one CopyData message |

### Retail: transactions

```go
tx, err := conn.Begin(ctx, postgres.TxConfig{})
if err != nil { return err }
defer tx.Rollback() // a no-op if Commit succeeded: the safety net

if err := tx.SetLocal(ctx, "app.tenant_id", tenant); err != nil { return err } // visible to row-level security
tag, err := tx.ExecParams(ctx, "UPDATE orders SET shipped = true WHERE customer = $1",
    []postgres.Param{postgres.ParamOf(pgtype.TextCodec(), customer)})
if err != nil { return err }
n, _ := tag.RowsAffected() // how many rows changed, by the server's count
return tx.Commit(ctx)
```

`ExecParams` sends the values as **bound parameters** (`$1`, `$2`…): they
travel apart from the SQL text and cannot be read as SQL. It returns the
**tag** the server sends when the statement completes (`UPDATE 3`,
`INSERT 0 1`); `RowsAffected` reads its count, and answers "no count" for a
statement that has none, such as `SET`. To read the rows **and** the tag —
an `UPDATE … RETURNING` whose changed rows you want — go through `Query`
with `QueryConfig{Tag: &tag}`: the tag is written there once the stream is
read to the end, and its count covers the whole result, even read in
batches. `Exec` takes no values at all: it is
for statements without parameters (creating a table, `SET`…).

`Rollback` takes no context, on purpose: it runs from a `defer`, often
after the request's context has expired, and a block left open on a reused
connection is the worst outcome. A stream obtained from `tx.Query` is read
**before** the `Commit`; afterwards it refuses to run rather than running
outside the transaction under nobody's identity.

A **savepoint** is a mark inside a transaction to return to: a step that
may fail — an optional insert, a retry — goes after `tx.Savepoint(ctx,
name)`; `tx.RollbackTo(ctx, name)` undoes it and the transaction carries
on, `tx.Release(ctx, name)` keeps it and drops the mark. `tx.Savepoints`
sets several in one round trip. `tx.SetLocalStatementTimeout(ctx, d)` bounds the
statements that follow, until the transaction ends. `ExampleTx_Savepoint`
in `database/postgres` puts the four together.

`TxConfig`, the argument of `Begin`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Isolation` | the server's default (`IsolationDefault`) | `IsolationReadCommitted`, `IsolationRepeatableRead`, `IsolationSerializable` | the isolation level |
| `ReadOnly` | read-write | | opens the transaction READ ONLY |
| `StatementTimeout` | the server's own | > 0 to bound; 0 or less sets none | statement_timeout for the transaction's lifetime |

## Types, one codec at a time

What follows is for the day a column is not of a common type: the table
of codecs, the containers, the types an extension creates, and those not
covered. The path above needs nothing of it beyond `DecodeInt8` and its
neighbours.

### The codecs

A type the codec covers has a pair in `pgtype`, `AppendX`/`DecodeX`,
named after the PostgreSQL type, and its codec, `XCodec()`, which opens the
containers ([below](#containers-arrays-ranges-composites)). `bytea`, `json`
and `jsonb` are read by `BorrowX` instead, as said above; the table gives the
few other names that depart from the rule, with every type's Go type, arrays
and column scanner:
[reference](../reference/postgres.md#the-codecs). What is
missing is listed in [Limits](limits.md), not discovered at use.

Each type's OID — the number the server names it by — is `OIDX` in `pgtype`,
`OIDXArray` for its array and `XCodec()` for its codec, after the same X;
the types that share an X have one each — `OIDVarchar`, `OIDBPChar`
(char(n)) and `OIDName` beside `OIDText`, `OIDBit` and `OIDVarbit` for
`Bits`, `OIDRegclass` and the other `reg*` beside `OIDOID`, so
`VarcharCodec()` or `RegclassCodec()`.

A few values are special. A timestamp, timestamptz or date of `infinity` or `-infinity`
decodes to `pgtype.InfinityTime()` or `NegInfinityTime()`, and those two
encode back to it; compare them with `Equal`. A `money` is a count of the
currency's smallest unit: its scale is the server's `lc_monetary` setting
(two digits under `C`, so 1234 is 12.34), which the binary form does not
carry and this package does not read — the scale is yours, and
`money::numeric` in the query gives a `Numeric` where it must not depend on
a setting. A `box` arrives upper-right corner first (`High`), whatever order
it was given in.

An enum value is its label, as text, under the OID its database gave the
type: `ScanText` reads it (it takes any type a database created), and it is
written as text with OID 0 where the query names the type (`$1::mood`).
A `tsvector` is its lexemes in the server's order, each with its
`TSPosition`s (`Pos`, `Weight`); a `tsquery` is its nodes in prefix order,
the operators `TSNot`, `TSAnd`, `TSOr` and `TSPhrase` (at `Distance`). A `Numeric` carries a
`NumericSign`: `NumericPositive`, `NumericNegative`, or one of the
non-numbers `NumericNaN`, `NumericPosInf`, `NumericNegInf`. `TimeOfDayFrom`
builds a `TimeOfDay` from a `time.Time`, dropping the date and the zone and
truncating to the server's microsecond. And `JSONBVersion` is the version
byte a binary `jsonb` starts with; any other is refused.

**NULL has one form in the connector: `pgtype.Null[T]`** — the value beside a
`Valid` bit, no pointer, so no allocation. An array keeps its NULLs in a
mask beside its values (`Array[T].Nulls`) rather than one `Null[T]` per
element, and a generated hydrator (next section) fills a
`pgtype.Null[T]` field. A `Scan*` refuses a NULL rather than writing a
zero; `ScanNulls` gives the mask of a column that may hold one. In your own
structs, `*T` is accepted too, because the struct is yours; it costs the
allocation `Null[T]` does not.

> **In plain words: `numeric`.** A `numeric(12,2)` column is chosen
> precisely when a floating-point number would lose something (cents).
> Sluice.go keeps those values **exact**, and every lossy conversion is
> named: `n.Float64()` says what it does; `n.String()` renders `10.00`, not
> `10`, because that is what an invoice prints.

### Containers: arrays, ranges, composites

An array, a range of values (`[1,10)`, a period), a multirange (several
disjoint ranges, since PostgreSQL 14) and a composite (a row of a
`CREATE TYPE … AS` type, or the `ROW(…)` of a query) wrap values of other
types. `pgtype` writes each of them once, over the **codec** of what it
wraps: `Codec[T]` carries the type's OID, its array's, and its
`Append`/`Decode` pair. Every type in the table has its own.

```go
arr, err := pgtype.DecodeArray(arr, raw, pgtype.Int4Codec()) // an int4[] of any shape
r, err := pgtype.DecodeRange(raw, pgtype.DateCodec())         // a daterange
```

- `Array[T]`: `Dims` — for each dimension, `Len` and `Lower`, the index of
  the first element (1 unless stated otherwise) — `Elems`, the values, row
  after row, and `Nulls`, the mask of the NULL elements, empty when there
  is none. `Array[T]{Elems: values}` without `Dims` is the one-dimensional
  array, and takes your slice as it is. An array of any type in the table, up to six
  dimensions, goes through `AppendArray`/`DecodeArray`; its parameter OID
  is `OIDXArray`.
- `Range[T]`: two `RangeBound[T]` (`Value`, `Inclusive`, and `Unbounded`
  for the absent bound of `(,5]`, which is not an `infinity` value) and
  `Empty`. The server returns the canonical form: an `int4range` written
  `[1,5]` comes back `[1,6)`.
- `Multirange[T]`: its ranges, merged and in order, as the server returns
  them.
- `Record`: the fields as they arrive, each a `RecordField` (OID and bytes);
  `DecodeRecordField(rec[i], pgtype.Int8Codec())` decodes one field and
  refuses a field of another type. As a parameter, the server reads only a
  named composite (`$1::my_type`, OID 0); the anonymous `record` is read
  and cannot be sent.

The six built-in ranges and their multiranges have their codecs and OIDs,
arrays included: [reference](../reference/postgres.md#ranges-and-multiranges).

A range's codec puts a range in a container: an `int4range[]` is
`DecodeArray` over `Int4RangeCodec()`. A range type a database created
(`CREATE TYPE … AS RANGE`) is read the same way with
`RangeCodec(Float8Codec(), oids)` — and `MultirangeCodec` for its
multirange —, `oids` the `pgtype.TypeOIDs` returned by `conn.LookupType`
(next section); build it once and keep it.

Over the thirteen types of the table, `AppendArray` and `DecodeArray` run
as fast as loops written for each type, or faster: the codec of each of
those types carries its own element loop, which the two take when the
array has no NULL. A codec built outside the package — an extension's, a
range's — goes through its `Decode` for each element: an indirect call per
element, the price of code written once for every type.

> **In plain words: a codec.** It is a type's record card: its number at
> PostgreSQL, and how to write and read it as bytes. A container knows
> nothing of what it holds; it is handed the card of its contents.

### Types an extension creates

`hstore`, `citext`, `ltree` and pgvector's `vector` have no fixed OID: each
database that runs `CREATE EXTENSION` gives them the next free one.
`conn.LookupType(ctx, name)` returns the type's OID and its array's, as one
`pgtype.TypeOIDs` — two numbers that cannot be swapped by mistake —,
resolved as a cast would be (the search path, or `schema.type`), and
`ErrUnknownType` when the database does not know it. The codec is built on
those OIDs, once per database:

```go
oids, err := conn.LookupType(ctx, "hstore")
hstore := pgtype.HstoreCodec(oids)
param := postgres.Param{OID: hstore.OID, Value: hstore.Append(nil, pgtype.Hstore{
	"color": {Value: "red", Valid: true},
})}
```

| Extension | Type | Go | Codec |
|---|---|---|---|
| citext | `citext` | `string` | `CitextCodec` |
| hstore | `hstore` | `Hstore` (`map[string]Null[string]`) | `HstoreCodec` (`AppendHstore`, `DecodeHstore`) |
| ltree | `ltree`, `lquery`, `ltxtquery` | `string` | `LtreeCodec`, `LqueryCodec`, `LtxtqueryCodec` (`AppendLtree`, `DecodeLtree`) |
| pgvector | `vector` | `[]float32` | `VectorCodec` (`AppendVector`, `DecodeVector`) |

PostGIS's types (`geometry`, `geography`) stay bytes: their binary form is
EWKB, a geometry format that a geometry library decodes, not a connector.
`Row.Value` returns it as it is, or `ST_AsText` and `ST_AsGeoJSON` convert
it in the query. pgvector's `halfvec` and `sparsevec` have no codec: cast
them with `::vector` in the query.

### The types not covered

Every other built-in type of PostgreSQL 15 to 19, by family. A column of
one of them still arrives: `Row.Value` gives its raw binary bytes, for
you to decode, or the query casts it to `text`.

| Family | Types |
|---|---|
| Extensions | PostGIS's types (EWKB, [above](#types-an-extension-creates)), pgvector's `halfvec` and `sparsevec`, any other extension's |
| Internal | `pg_node_tree`, `pg_ndistinct`, `pg_dependencies`, `pg_mcv_list`, the BRIN summaries: the planner's and the statistics' own |

`aclitem` and `gtsvector` have no binary form at all: the server refuses to
send them to a driver that asks for binary results, as this one does for
every column. Cast them to `text` in the query.

An error returned by the server is a `*postgres.Error` whose `Code` is its
SQLSTATE ([above](#connecting)), the only part stable across versions and
languages, and which names the constraint concerned:
`e.Code == "23505"` means "duplicate key" whatever the server's language.

## Securing and controlling the connection

What follows is for the day you need it: a server that must prove more than
the defaults ask, a connection that crosses a network you do not trust, a
query that must stop before it ends. The first `Connect` above needs none of
it beyond `DialTLS` and its defaults.

### Demanding more of authentication

> **In plain words: channel binding.** With SCRAM alone, the server proves
> it knows your password and you prove you know it too, but neither side
> proves *which* connection the proof was made on. An attacker who
> terminates TLS between you and the server can relay the exchange. Channel
> binding mixes a fingerprint of the server's certificate into the proof: a
> relay holding another certificate fails. The server offers it when it has
> a certificate (`ssl = on`); `ChannelBindingRequire` makes its absence an
> error instead of a silent fallback, `ChannelBindingDisable` turns it off
> openly.

Two options make the client demand what the server only offers by default.
`RequireAuth` refuses a server that declares the connection authenticated
without asking for anything: that is what a role configured for `trust`
gets, and also what an impostor sends, since the message proves nothing
about who sent it. `ChannelBinding` set to `ChannelBindingRequire` refuses
every exchange that is not SCRAM-SHA-256-PLUS, the variant bound to the
server's certificate: a recipe that does not return a `*tls.Conn`, a server
that does not offer the variant, a password asked for in cleartext. Both
refusals arrive as `ErrAuth`, before any credential has left the client,
and the message names the option. The third value, `ChannelBindingDisable`,
goes the other way: the exchange is never bound, and the client says so
(libpq's `channel_binding=disable`). It exists for one server: the one
whose certificate is signed by an algorithm with no hash, Ed25519, for
which the binding is undefined (RFC 5929 §4.1). The default refuses that
server rather than fall back without saying so.

### Encrypting the connection

A PostgreSQL server does not begin with a TLS handshake the way an HTTPS
server does. The client opens a plain socket and sends an **SSLRequest** —
eight bytes, a code in place of a protocol version — and the server answers
with a single byte, `S` to accept or `N` to refuse. Only then does the TLS
handshake start. A `tls.Dial` aimed straight at port 5432 therefore fails,
with an error that looks like a certificate problem rather than a protocol
mismatch. `DialTLS` performs that negotiation:

```go
roots, err := x509.SystemCertPool()
if err != nil { return err }
dial := postgres.DialTLS("db.internal:5432", &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
conn, err := postgres.Connect(ctx, dial, postgres.Config{ /* … */ })
```

Three things are done for you there. It reads **exactly one byte** before
handing the socket to TLS: bytes read ahead would have been slipped in by a
third party before encryption, and would be treated as coming from the
server. On `N`, it **refuses** rather than carry on in plaintext, which is
exactly what an attacker able to strip one byte is hoping for; on an error
message, it refuses without repeating it, since nothing has authenticated
the server yet. And when `ServerName` is empty, it fills in the host of the
address, so the certificate is checked against the name you dialled. Which
certificates to trust stays yours (`RootCAs`), never `InsecureSkipVerify`:
an encrypted connection to anyone at all protects against nothing. The
complete, commented example is in
[`example_tls_test.go`](../../database/postgres/example_tls_test.go).

Since PostgreSQL 17, the client may also skip the SSLRequest and open TLS
directly (`sslnegotiation=direct` in libpq): one round trip fewer, and not a
single byte in clear. The protocol then requires the client to announce
**ALPN** `postgresql`, and the server refuses the handshake without it.
That is the `DialTLSDirect` recipe, which takes the same arguments as
`DialTLS`:

```go
conn, err := postgres.Connect(ctx,
    postgres.DialTLSDirect("db.internal:5432", &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}),
    postgres.Config{ /* … */ })
```

It announces `postgresql` in place of whatever your `tls.Config` held in
`NextProtos`, and refuses a server that completes the handshake without
having chosen it, as libpq does: that server has not said it speaks
PostgreSQL. A server at 16 or older does not understand this form and fails
the handshake: it only fits when you know which server is on the other
side; otherwise, `DialTLS`.

> **In plain words: ALPN.** A label the client slips into the TLS handshake
> to say which protocol it will speak next (`h2` for HTTP/2, `postgresql`
> here). Without it, a server that accepts TLS directly could be fooled by a
> client that believes it is talking to something else; the label closes
> that confusion.

### Cancelling a running query

A statement running on the server does not stop because your program no
longer wants its answer. As long as it runs, three things stay taken:

- its **locks**: the reservations a statement places on rows or tables so
  that nobody changes them underneath it. A long `UPDATE` blocks every other
  `UPDATE` on the same rows;
- the server's processor, memory and disks, which every other query shares;
- the connection itself: the protocol lets nothing else through until the
  statement has finished.

The classic case is a slow query behind an HTTP deadline: the visitor left
long ago, the database is still working for them, and the following queries
wait on its locks.

The context passed to a query is not enough to stop it. It is checked
between two batches, which stops the client pulling; but while the server
is computing and has not sent its first row, the client is waiting for it,
and the server knows nothing about the context. The protocol has a separate
message for this, the **CancelRequest**: a small packet that carries the
**cancellation key** the server gave to the session (its process number and
a secret), and that travels on a **second connection** to the same server,
because the first one is busy with the running statement and its bytes are
taken.

On a connection opened by `Connect`, you have nothing to write. As soon as
a context ends while the connection is waiting for the server (in `Query`,
`Exec`, `ExecParams`, `Copier.WriteTuples` or `Tx.Pipeline`) the package:

1. reopens a connection with the recipe given to `Connect`;
2. writes the CancelRequest on it;
3. waits for the server to close that second connection. This is the
   **confirmation**: the server notifies the statement before closing, and
   nothing is sent on the main connection before that close, so a
   cancellation still on its way cannot land on the next statement.

The three steps, with the two connections:

```mermaid
sequenceDiagram
    participant A as your call
    participant M as main connection
    participant X as second connection
    participant P as PostgreSQL
    A->>M: Query, Exec…
    M->>P: the statement
    Note over A: the context ends
    A->>X: 1. the recipe opens it
    X->>P: 2. CancelRequest (process number, secret)
    P-->>X: 3. closes it, the confirmation
    P-->>M: error 57014 (query_canceled)
    M-->>A: the context's error, the connection stays usable
```

The server then abandons the statement with code `57014`
(`query_canceled`). The call returns the context's error, wrapped (the
server's error stays reachable through `errors.As`), and the connection
stays usable:

```go
ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
defer cancel()
err := conn.Exec(ctx, "UPDATE orders SET status = 'late' WHERE due < now()")
if errors.Is(err, context.DeadlineExceeded) {
    // the server abandoned the UPDATE and released its locks; conn is still good
}
```

For COPY and the pipeline, the same cancellation has the effects of their
shape. A `WriteTuples` that was waiting for the server's answer returns the
context's error, the transaction rolled back; a context that expires **between**
two batches leaves the transaction open, and it is up to you to choose
between `Abort` and `Close`, under a fresh context
([In bulk: COPY](#in-bulk-copy)). In a pipeline,
the part in progress fails, the following ones do not run, and `Pipeline`
returns the context's error next to `ErrPipelineAborted`, the transaction
aborted as after any failure of a part.

#### When nothing confirms

`Config.CancelTimeout` (5 seconds by default)
bounds the three steps together. If the recipe fails, or if the server does
not close in time, the package no longer knows where the request is: lost,
or still on its way to the server, where it would cancel the statement
after this one. So it closes the main connection, which is also what frees
your call, blocked on a read the server might never serve. The call returns
the context's error with `ErrConnBroken`: the connection is no longer good,
open another. `Config.Logger` (`slog.Default()` if nil) receives a warning
that says why.

That error does not say what became of the statement. Outside a
transaction, an `INSERT` may have been committed before the connection
closed: read the data back before you send it again, or write it so that
running it twice changes nothing (`ON CONFLICT DO NOTHING`). Inside a
transaction whose `COMMIT` was not sent, the server rolls it back.

Some servers and proxies give no cancellation key when the connection
opens. There is then no request to send, so the package closes the main
connection as soon as the context ends, with the same error and the same
warning.

#### When the confirmation is not enough

The close of the second
connection says the signal reached the server, not that the statement is
over: the server interrupts it at its next check, then answers on the main
connection. If it never answers — a server that goes silent after
confirming — nothing bounded your call any more. So the statement still
has `CancelTimeout` after the confirmation to end; past that, the main
connection is closed and the call returns what it does above: the
context's error with `ErrConnBroken`, and the warning.

One case stands apart: the statement finished just before the close
reached it. The call then returns its real result (`nil`, the rows
delivered) and it is the next call that finds `ErrConnBroken`. The warning,
with `statement_completed=true`, is the only trace of the failed
cancellation. The reason: an `INSERT` reported as failed after being
committed would be replayed by the caller, and the row would exist twice.

#### The recipe does the cancelling

Since cancellation goes through the
recipe, it has the recipe's properties. With `DialTCP`, the cancellation
secret crosses the network in cleartext; anyone who reads it can cancel
this session's queries until it closes. That is harmless on a loopback:

```go
conn, err := postgres.Connect(ctx, postgres.DialTCP("127.0.0.1:5432"), cfg)
```

With `DialTLS`, each cancellation negotiates TLS like the main connection,
with the same configuration; the server accepts a CancelRequest inside TLS:

```go
conn, err := postgres.Connect(ctx, postgres.DialTLS("db.internal:5432", &tls.Config{RootCAs: roots}), cfg)
```

A **recipe of your own** (a UNIX socket, a tunnel, a proxy) is any function
of the shape `DialFunc`. For example, the UNIX socket of a server on the
same machine (here at the path used by the Debian and Ubuntu packages):

```go
unix := func(ctx context.Context) (io.ReadWriteCloser, error) {
    var d net.Dialer
    return d.DialContext(ctx, "unix", "/var/run/postgresql/.s.PGSQL.5432")
}
conn, err := postgres.Connect(ctx, unix, cfg)
```

It must keep three promises, and any `net.Conn` opened inside the function
keeps them: return a **new** connection on every call, respect the context
it receives (otherwise the cancellation overruns `CancelTimeout`), and
accept a `Close` while a `Read` is blocked.

The trap is the first promise. A recipe that opens the socket once and
returns it on every call gets through `Connect` without trouble, and then
the first cancellation receives the very connection it was meant to cancel:

```go
nc, err := net.Dial("tcp", "db.internal:5432")
dial := func(context.Context) (io.ReadWriteCloser, error) { return nc, nil } // wrong: always the same socket
```

The package recognises this case and refuses it (written on the main
connection, the packet would be read as a message of the conversation in
progress), which means an unconfirmed cancellation: connection closed,
`ErrConnBroken`. A different wrapper around the same socket, however, is not
recognised. The rule is therefore simple: open **inside** the function,
never before.

A `Conn` built by `NewConn` has no recipe, so no automatic cancellation:
it is up to you to open the second connection and call `CancelRequest` with
`conn.CancelKey()`.

> **In plain words: an advisory cancellation.** The CancelRequest is a
> request, not an order. The server looks at it at moments of its choosing
> (checkpoints scattered through its code, between two rows read for
> instance) and a statement that was finishing finishes: the answer may then
> arrive with its result rather than with `57014`. Cancelling is not undoing
> either: what a transaction has already committed stays committed. And a
> cancellation only leaves if your program is there to send it; to bound the
> server's work even when the client has vanished, add a limit on the server
> side, `statement_timeout` in `Params`.

## Following changes: logical replication

A query reads what a table holds now. **Logical replication** reads what
happens to it afterwards: every insert, update and delete, in the order the
server committed them — what is called *change data capture*. The server
keeps the changes in a **slot** until the reader says it has processed them,
and a **publication** names the tables the slot follows. Both are created
once, in SQL, by the database's owner; the role that reads needs the
`REPLICATION` attribute, and the server `wal_level = logical`.

```go
// Once: CREATE PUBLICATION orders_pub FOR TABLE orders;
//       SELECT pg_create_logical_replication_slot('orders_slot', 'pgoutput');
repl, err := postgres.Replicate(ctx, postgres.DialTLS(addr, tlsConfig), cfg,
    postgres.ReplicationConfig{Slot: "orders_slot", Publications: []string{"orders_pub"}})
if err != nil {
    return err
}
defer repl.Close()
src := repl.Changes(ctx)
for b := range src.Stream() {
    for _, c := range b.Items {
        switch c.Kind {
        case postgres.ChangeInsert:
            id, err := pgtype.DecodeInt8(c.New[0].Data) // columns in c.Relation.Columns order
            // …
        case postgres.ChangeCommit:
            repl.Ack(c.EndLSN) // processed: the server may let these changes go
        }
    }
}
return src.Err()
```

> **In plain words: acknowledging.** The server keeps every change until you
> call `Ack` with a position past it. Acknowledge after the work is done, not
> before: a reader that stops in between gets the unacknowledged changes again
> when it starts over, which is safe; a reader that acknowledged first would
> have lost them. The flip side is that a slot nobody reads keeps the server's
> log growing, so drop a slot you no longer use
> (`SELECT pg_drop_replication_slot('orders_slot')`).

The values of a change (`c.New`, `c.Old`) are bytes of its batch. Decode them
before an operator that keeps elements, as [for rows](#decoding); here no
panic would tell you, and the values read would be those of a later change.

A position is an `LSN`; `postgres.ParseLSN` reads one as PostgreSQL writes
it (`0/16B3748`, the `confirmed_flush_lsn` column of `pg_replication_slots`),
for a `ReplicationConfig.Start` taken from somewhere else than the slot.

A transaction arrives as a `Begin`, its row changes and a `Commit`, and
nothing of it before the server has committed it. The values are binary and
decode with `pgtype`, like a query's; a `NULL` has `Status` `ValueNull`. The
design is in [ADR 0023](../design/adr/0023-logical-replication.md).

`ReplicationConfig`, the argument of `Replicate`, sets the slot,
the publications, where to start, the batch bounds, how often the position is
reported and how many tables the stream keeps described (`MaxRelations`):
[reference](../reference/postgres.md#logical-replication-settings).

### Signals: LISTEN and NOTIFY

`NOTIFY` is PostgreSQL's built-in publish and subscribe: one session says
`NOTIFY orders, '42'`, and every session that ran `LISTEN orders` receives
the channel, the text (the *payload*) and the sender's process number, as
soon as the sending transaction commits. `Listen` opens a connection that
does only that:

```go
l, err := postgres.Listen(ctx, postgres.DialTLS(addr, tlsConfig), cfg,
    postgres.ListenConfig{Channels: []string{"orders"}})
if err != nil {
    return err
}
defer l.Close()
src := l.Notifications(ctx)
for b := range src.Stream() {
    for _, n := range b.Items {
        // n.Channel, n.Payload, n.PID
    }
}
return src.Err()
```

> **In plain words: a signal, not a log.** A notification sent while nobody
> listens is gone, and nothing is replayed after a restart: use it to say
> "look at the table", and read what changed from the table (or from
> logical replication, above). And keep reading: the server queues what
> listeners have not taken yet, for the whole instance, and when that queue
> is full it is the *senders'* transactions that fail.

The design is in [ADR 0024](../design/adr/0024-listen-notify.md).

`ListenConfig`, the argument of `Listen`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Channels` | — (required) | ≤ 63 bytes each | the channels listened to, case included |
| `BatchNotifications` | `sluice.DefaultBatchSize` | ≥ 0 | notifications per batch |

## What is not there

- **No pool settings**: `postgres.Pool` holds at most the number of
  connections you give it; there is no idle timeout and no maximum lifetime.
- **No automatic resumption of an interrupted load**: delivery is
  at-least-once, and the resumption point lives in your schema.
- **No `COPY ... TO STDOUT`**.
- **`md5` authentication is refused.**
- **Types**: the table above, its containers and four extensions'
  types, nothing else ([the full list](#the-types-not-covered)); column
  scanners for its first thirteen types only.

The detail: [Limits](limits.md).

## Measured

Against pgx, the reference driver, on one connection each: parity on a
point read, with no option (196 µs against 197 on another
server), 348 µs against 363 for a thousand keys in `= ANY` with
`FetchAll`, a wide scan 4% slower (9.8 ms against 9.4) but in 23
allocations against 280,008, and a faster COPY (7.3 ms against 8.3). The
last three figures are those of the table re-measured on 2026-10-19; the
rows and the method:
[Measurements](../benchmarks.md#connector-against-pgx--libpq--databasesql).

## You can now

- open a connection through a recipe and read a table in batches;
- send a thousand keys in one round trip with `= ANY($1)`;
- load rows with COPY, and run a transaction;
- cancel a running statement by ending its context.

The package's examples compile and run as tests; the integration test runs
against the PostgreSQL the `SLUICE_PG` variables name, and skips without
them:

```sh
go test -run Example -v ./database/postgres/
go test ./example/orders -run TestIntegration -v
```

A variant to try, against that server: give the context of the
cancellation example a millisecond on a `SELECT pg_sleep(1)`. The call
returns `context.DeadlineExceeded`, and the connection stays usable.
