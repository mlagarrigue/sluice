# PostgreSQL reference

The settings of `database/postgres`, each with what its zero value means and
what is refused, and the types its codec reads and writes. The
[PostgreSQL guide](../guide/postgres.md) says when to reach for them.

## Contents

- [Connection settings](#connection-settings)
- [Query settings](#query-settings)
- [Logical replication settings](#logical-replication-settings)
- [Copy, transaction and listen settings](#copy-transaction-and-listen-settings)
- [The codecs](#the-codecs)
- [Ranges and multiranges](#ranges-and-multiranges)

## Connection settings

Each field left at zero takes the value of the "Zero" column; what
`Connect` refuses, it refuses before anything is sent, naming the field.

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `User` | — (required) | | the role |
| `Database` | the database named like `User` | | the database |
| `Password` | none | | sent only if the server asks for one |
| `AllowCleartextPassword` | refused | | answering a cleartext password request; only over verified TLS or a local socket |
| `RequireAuth` | not required | | refusing a server that asked for no credential |
| `ChannelBinding` | `ChannelBindingPrefer` | Prefer, Require, Disable | binding SCRAM to the server's certificate |
| `MinSCRAMIterations` | 4096 | ≥ 0, ≤ Max | PBKDF2 iterations below which the server is refused |
| `MaxSCRAMIterations` | 1,048,576 | ≥ Min | above which it is refused |
| `MinSCRAMSaltLen` | 16 bytes | ≥ 0 | a shorter salt is refused |
| `Params` | none | not `user`, `database`, `replication` | runtime parameters sent at startup |
| `MaxMessageBytes` | 64 MiB | 64 KiB to 1 GiB | the largest message accepted from the server |
| `MaxProtocol` | `Protocol32` | versions this package speaks | the version asked for |
| `MinProtocol` | any known version | ≤ `MaxProtocol` | the version below which the connection is refused |
| `StatementCacheSize` | 512 | negative: no cache | statements kept prepared on the server; their texts together are held to 16 MiB, and a longer text is not cached |
| `CancelTimeout` | 5 s | 0 (the default) or ≥ 3 ns | how long a cancellation the connection sends may take, and the read of a response a batched read left owed (at a `Pool` lend, in `Parameter`); a `PhaseStore` also looks at its job's session every third of it |
| `Logger` | `slog.Default` | | warnings with no error to return through |

## Query settings

`QueryConfig`, the last argument of `Query`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `BatchRows` | `sluice.DefaultBatchSize` | ≥ 0 | rows per batch, and rows asked of the server at a time |
| `BatchBytes` | 64 MiB | 0 to 1 GiB | bytes of values per batch; a wider row travels alone |
| `Fetch` | `FetchAuto` | | everything at once when the statement fits one batch, in batches otherwise |
| `Demand` | none | exclusive of `FetchAll` | what the consumer no longer needs (a limit, a lower bound) |
| `KeyParam` | the bound is not pushed down | 1-based | the parameter the demand's lower bound replaces |
| `Tag` | nothing copied | | receives the command tag, read once the source is consumed |
| `Columns` | any width accepted | ≥ 0 | the columns the program reads by position; an answer of another width breaks the connection with `ErrProtocol` before its first batch |

`Tx.Pipeline` reads `BatchRows` and `BatchBytes` alone. It refuses `Columns`,
since each part has a width of its own there (`Part.Columns`, with the same
meaning), and ignores the others.

A `Row` is valid until the call that received its batch returns; read later,
it panics with `ErrRowRetained`, or is a data race when goroutines are
involved. An operator that keeps elements between two
batches goes after the stage that decodes or hydrates the rows
([Decoding](../guide/postgres.md#decoding)).

## Logical replication settings

`ReplicationConfig`, the argument of `Replicate`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Slot` | — (required) | ≤ 63 bytes | the logical slot, created with pgoutput |
| `Publications` | — (required) | ≤ 63 bytes each | the publications whose tables are streamed |
| `Start` | the slot's `confirmed_flush_lsn` | | the position to stream from |
| `BatchChanges` | `sluice.DefaultBatchSize` | ≥ 0 | changes per batch |
| `BatchBytes` | 64 MiB | 0 to 1 GiB | bytes of messages per batch |
| `StatusInterval` | 10 s | ≥ 0 | how often, at most, the acknowledged position is reported |
| `MaxRelations` | 16,384 | 0 to 1,048,576 | distinct relations the stream keeps described; the table's byte budget is 4 KiB each |

## Copy, transaction and listen settings

`CopyConfig`, the last argument of `Conn.CopyFrom`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `RowsPerTx` | — (required) | > 0 | the rows one transaction carries at least before it commits; a floor, never splitting a batch |
| `ChunkBytes` | 64 KiB | ≥ 0 | bytes gathered into one CopyData message before it is sent |

`TxConfig`, the argument of `Conn.Begin`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Isolation` | `IsolationDefault`: the server's | a named level | the isolation the transaction opens at |
| `ReadOnly` | off | | READ ONLY: the server refuses a write |
| `StatementTimeout` | the server's own `statement_timeout` | > 0 to bound; 0 or less sets none | each statement's bound on the server, for the transaction's lifetime |

`ListenConfig`, the last argument of `Listen`:

| Field | Zero | Bounds | What it sets |
|---|---|---|---|
| `Channels` | — (required) | ≤ 63 bytes each, none empty | the channels to LISTEN on, case kept |
| `BatchNotifications` | `sluice.DefaultBatchSize` | ≥ 0 | notifications per batch; a batch ends when the next is not already received |

## The codecs

Every type below has the same pair in `pgtype`, `AppendX`/`DecodeX`, X being
the column of that name, and its codec, `XCodec()`, which opens the
containers (arrays, ranges, composites:
[in the guide](../guide/postgres.md#containers-arrays-ranges-composites)):
its arrays, of any shape and NULLs included, are written by `AppendArray`
and read by `DecodeArray` over that codec, and both take a fast element loop
on their own for the first thirteen types, which also have a column scanner
(`ScanX`). Where a name departs from that
rule, the row gives it in brackets. A `BorrowX` stands in place of `DecodeX`
for the three types whose value is a view of the batch's bytes and not a
copy: it is valid as long as the batch, while the codec of the same type
copies. What is missing is listed in [Limits](../guide/limits.md), not
discovered at use.

The types fall in three groups: the thirteen with a scanner,
the other everyday types, and the system catalogue's own.

**With a column scanner.**

| PostgreSQL | Go | X | Scan |
|---|---|---|---|
| `bool` | `bool` | `Bool` | yes |
| `int2` | `int16` | `Int2` | yes |
| `int4` | `int32` | `Int4` | yes |
| `int8` | `int64` | `Int8` | yes |
| `float4` | `float32` | `Float4` | yes |
| `float8` | `float64` | `Float8` | yes |
| `text`, `varchar`, `char(n)`, `name` | `string` | `Text` (and `VarcharCodec`, `BPCharCodec`, `NameCodec`) | yes |
| `bytea` | `[]byte` | `Bytea` (`BorrowBytea`) | yes |
| `uuid` | `[16]byte` | `UUID` | yes |
| `timestamptz` | `time.Time` (UTC) | `TimestampTZ` | yes |
| `timestamp` | `time.Time` (no zone) | `Timestamp` | yes |
| `date` | `time.Time` (midnight UTC) | `Date` | yes |
| `numeric` | `Numeric` (exact) | `Numeric` | yes |

**Other everyday types: the pair and the codec.**

| PostgreSQL | Go | X | Scan |
|---|---|---|---|
| `json` | `[]byte` | `JSON` (`BorrowJSON`) | as text |
| `jsonb` | `[]byte` | `JSONB` (`BorrowJSONB`) | — |
| `inet`, `cidr` | `netip.Prefix` | `Inet`, `CIDR` (`DecodeInet` reads both) | — |
| `interval` | `Interval` | `Interval` | — |
| `time` | `TimeOfDay` | `Time` | — |
| `timetz` | `TimeTZ` | `TimeTZ` | — |
| `macaddr`, `macaddr8` | `[6]byte`, `[8]byte` | `Macaddr`, `Macaddr8` | — |
| `bit`, `varbit` | `Bits` | `Bits` (`BitCodec`, `VarbitCodec`) | — |
| `point`, `line`, `lseg`, `box`, `circle` | `Point`, `Line`, `LSeg`, `Box`, `Circle` | `Point`, `Line`, `LSeg`, `Box`, `Circle` | — |
| `path`, `polygon` | `Path`, `[]Point` | `Path`, `Polygon` | — |
| `money` | `int64` (units) | `Money` | — |
| `xml`, `refcursor` | `string` | `Text` (`XMLCodec`, `RefcursorCodec`) | as text |
| `jsonpath` | `string` | `JSONPath` | — |
| `tsvector` | `[]Lexeme` | `TSVector` | — |
| `tsquery` | `[]TSQueryItem` | `TSQuery` | — |

A `TimeTZ` holds its offset as the wire does, in seconds west of UTC
(`SecondsWest`: UTC+2 is -7200, the opposite of `time.Time.Zone`): build one
from a `time.Time` with `pgtype.TimeTZOf`, and read the offset the Go way
with its `Zone` method.

**The system catalogue's types: the pair and the codec.**

| PostgreSQL | Go | X | Scan |
|---|---|---|---|
| `oid` and the `reg*` aliases (`regclass`, `regtype`…, `regdatabase` in 19) | `uint32` | `OID` (an alias has its own codec: `RegclassCodec`, `RegtypeCodec`…) | — |
| `oid8` (19), `xid8` | `uint64` | `OID8`, `XID8` | — |
| `xid`, `cid` | `uint32` | `XID`, `CID` | — |
| `tid` | `TID` | `TID` | — |
| `pg_lsn` | `uint64` (`postgres.LSN(v)`) | `PGLSN` | — |
| `pg_snapshot`, `txid_snapshot` | `Snapshot` | `Snapshot` (`PGSnapshotCodec`, `TxidSnapshotCodec`) | — |
| `int2vector`, `oidvector` | `[]int16`, `[]uint32` | `Int2Vector`, `OIDVector` | — |
| `char`, the quoted `"char"` (not `char(n)`) | `byte` | `Char` | — |

## Ranges and multiranges

The six built-in ranges and their multiranges have their codecs and
OIDs, arrays included (`OIDInt4RangeArray`…):

| PostgreSQL | Go | Codec | OID |
|---|---|---|---|
| `int4range`, `int4multirange` | `Range[int32]`, `Multirange[int32]` | `Int4RangeCodec()`, `Int4MultirangeCodec()` | `OIDInt4Range`, `OIDInt4Multirange` |
| `int8range`, `int8multirange` | `Range[int64]`, `Multirange[int64]` | `Int8RangeCodec()`, `Int8MultirangeCodec()` | `OIDInt8Range`, `OIDInt8Multirange` |
| `numrange`, `nummultirange` | `Range[Numeric]`, `Multirange[Numeric]` | `NumRangeCodec()`, `NumMultirangeCodec()` | `OIDNumRange`, `OIDNumMultirange` |
| `tsrange`, `tsmultirange` | `Range[time.Time]`, `Multirange[time.Time]` | `TSRangeCodec()`, `TSMultirangeCodec()` | `OIDTSRange`, `OIDTSMultirange` |
| `tstzrange`, `tstzmultirange` | `Range[time.Time]`, `Multirange[time.Time]` | `TSTZRangeCodec()`, `TSTZMultirangeCodec()` | `OIDTSTZRange`, `OIDTSTZMultirange` |
| `daterange`, `datemultirange` | `Range[time.Time]`, `Multirange[time.Time]` | `DateRangeCodec()`, `DateMultirangeCodec()` | `OIDDateRange`, `OIDDateMultirange` |

