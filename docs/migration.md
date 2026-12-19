# Migrating between versions

In v0, a minor version may break what the previous one offered; `main` groups
the breaking changes for the next one, in a "Since v0.5.1" section once there
are any. The page goes from the newest version to the oldest. Code written
against v0.5.1, the last version published, reads the first section; code
written against an older version starts at the section that leaves its own
version and reads up the page from there to the first, in the order the changes
were made. The guide starts at v0.2.2; the breaks of the versions before it are
listed in the CHANGELOG only.

Each entry names the commit that made the change by its short hash
(`c54b341`), says what changed, and what to write instead. An entry
written in the breaking commit itself, which cannot know its own hash,
quotes the commit's subject until the hash replaces it. The packages come
in the order a reader meets them; within a package, the changes of
behavior that keep the signatures — a value now refused — come last.

## Since v0.5.1

### The core: `sluice`

- **`Of` copies, so `Map` leaves the caller's slice intact** (`6c7cb84`):
  the batches of `Of` are no longer the caller's slice but a buffer of its own, reused from one batch
  to the next. Code that read `xs` after `Map(Of(xs, n), f)` to find the transformed values takes them
  from the pipeline's output (`Collect`) instead; code that kept a batch of `Of` past the call that
  received it — which the rule of batches already forbids — copies it.

### Diagnostics: `diagnostics`

- **The severities carry their type's name** (`4f077f8`):
  `Info`, `Warning`, `Error` and `Critical` are renamed `SeverityInfo`, `SeverityWarning`,
  `SeverityError` and `SeverityCritical`, as `OriginSQL` names its `Origin`; a bare
  `diagnostics.Error`, now gone, read as the `error` type. Rename the constants; their values, their order and what `String` prints are
  unchanged.

### Instrumentation: `probe`

- **`Probe` is renamed `Count`** (`64f24ac`): `probe.Probe(s, &c)`
  stuttered; write `probe.Count(s, &c)`. The `Counter`, its methods and the cost are unchanged.

### Joins: `join`

- **`StreamTable` becomes `HashJoin`, `Interval` becomes `IntervalJoin`, `IntervalSpec.Merge` becomes
  `Combine`** (`c3870c0`): the three joins now
  carry the word in their names, and "merge" is left to `sluice.Merge`, which interleaves streams, and to
  `MergeJoin`, which walks two sorted ones. Replace `join.StreamTable(` with `join.HashJoin(` and
  `join.Interval(` with `join.IntervalJoin(`, and the field `Merge:` of an `IntervalSpec` with
  `Combine:`; the arguments, their order and the limits are unchanged, and the panics fire in the
  same cases.

### Database: `postgres`

- **`Rows` is renamed `RowBlock`, and `Row.Rows` becomes `Row.Block`**
  (`4490fc0`): `Rows` read as the cursor of `database/sql`.
  Rename the type and the calls, and regenerate the hydration functions with `sluicegen`.
- **A generated `Hydrate<T>` takes the batch's rows, not its block**
  (`df4c116`):
  `rows` becomes a `[]postgres.Row` in place of a `*postgres.RowBlock`. The block holds every row the
  query read for it, so behind a `sluice.Take`, `Drop` or `Filter` the hydration, and `Collect<T>` with it,
  returned the rows the operator had left out. Run `go generate` again and write
  `HydrateOrder(dst, b.Items, plan)` for `HydrateOrder(dst, b.Items[0].Block(), plan)`. A file v0.5.1
  generated (`(format 2)` in its header) no longer compiles, `Rows` being renamed; one generated from
  `main` since (`(format 3)`) still compiles, and still has the defect. The new header says `(format 4)`.
- **`pgtype.DecodeBytea`, `DecodeJSON` and `DecodeJSONB` are renamed `BorrowBytea`, `BorrowJSON`
  and `BorrowJSONB`** (`afb8849`):
  they borrow the batch's storage, where `ByteaCodec`, `JSONCodec` and `JSONBCodec` copy. Rename the
  calls; a slice kept past its batch is copied, as before.
- **The codecs of created types take a `pgtype.TypeOIDs`** (`e48b40c`): `Conn.LookupType` returns
  `(pgtype.TypeOIDs, error)` instead of two `uint32`, and `CitextCodec`, `HstoreCodec`, `LtreeCodec`,
  `LqueryCodec`, `LtxtqueryCodec`, `VectorCodec`, `RangeCodec` and `MultirangeCodec` take it where they
  took `oid, arrayOID`. Write `oids, err := conn.LookupType(ctx, "hstore")` then
  `pgtype.HstoreCodec(oids)`; OIDs known otherwise go in `pgtype.TypeOIDs{OID: …, ArrayOID: …}`.
- **`pgtype.Codec`'s `Append` and `Decode` are methods, and `pgtype.NewCodec` builds a Codec**
  (`35ec498`): a copy of `Int4Codec()` whose
  `Decode` was replaced kept int4's own array loop, and the new function was never called for an
  array element. Calls such as `c.Decode(b)` and `c.Append(dst, v)` are unchanged. Replace a literal
  `pgtype.Codec[T]{OID: o, ArrayOID: a, Append: f, Decode: g}` with
  `pgtype.NewCodec(pgtype.TypeOIDs{OID: o, ArrayOID: a}, f, g)`; to change how a built-in type
  reads, wrap its methods: `pgtype.NewCodec(oids, int4.Append, func(b []byte) (int32, error) { … int4.Decode(b) … })`.
- **`pgtype.TimeTZ.OffsetSeconds` becomes `SecondsWest`** (`8ef447d`):
  the value and its sign are unchanged — seconds west of UTC, the wire's convention, so UTC+2 is
  -7200. Rename the field; a value filled as Go states offsets (+7200 for UTC+2) was four hours out,
  and `pgtype.TimeTZOf(t)` now builds one from a `time.Time` instead.
- **A `PhaseStore`'s lock follows the table, not the spelling of its name**
  (`8c3042a`): `phases` and `etl.phases`
  took two locks for one table, and two runs of one job could hold them together. The key is now the
  hash of `schema.table` as the server resolves it. A `Table` written with its schema keeps its key,
  unless its schema or its table has a name of more than 63 bytes: the server cuts it there, and the
  key is now that of the cut name. That one, and a `Table` written without its schema, get a new key:
  during a deployment, a run of the old version and one of the new do not exclude each other, so let
  the old runs end before you start the new version. An unqualified name now also reaches an existing
  table further down the search path, where it used to create another in the first schema.
- **A `Row` is refused once its batch has passed, not only once its query has**
  (`1dc9181`): a `Row` kept from one batch to the next, by your
  code or by `sluice.Coalesce`, read the values of another row without an error. Reading it, its
  `Fields` included, now panics with `ErrRowRetained`, after the last batch too. Decode or hydrate
  the rows before the operator that keeps elements, and read `Fields` while the batch is there.

### Messaging: `nats`

- **`Message` becomes `Outbound`** (`271b56d`): what `Publish`
  and `PublishAcked` take and what is received (`Msg`) differed by one vowel. The fields are the same,
  `Subject` and `Data`: replace `nats.Message{` with `nats.Outbound{` and `[]nats.Message` with
  `[]nats.Outbound`.
- **`PublishAcked` returns the outcomes it knows beside the error** (`d6bd26f`): when the server had
  refused one of its messages, or what an earlier `Publish` sent, it returned a nil slice and the
  `*nats.Error` itself.
  With a slice, now, read each `PubAck.Err`, whatever the error: publish again only the messages where
  it is set. A refused message has its `*nats.Error` there, and the returned error wraps the first
  failure alone.
  With a nil slice, as before, nothing was sent or nothing is known.
  In both cases, replace `err.(*nats.Error)` by two tests, in this order: `errors.Is(err, nats.ErrConnBroken)`,
  the connection is lost, which a complete slice can come with too; then `errors.As(err, &refused)`,
  the server refused something and the connection is kept.
- **`Request` can return its reply beside an error** (`d6bd26f`): when the server had refused what an
  earlier `Publish` sent, it returned an empty `Msg` and that `*nats.Error`.
  When the `Subject` of the `Msg` is set, the reply stands, whatever the error: an earlier call's
  refusal, or a connection lost once the reply was read. Replace `err.(*nats.StatusError)` by
  `errors.As`, since the 503 of a subject no one answers on can be joined to either of these; test the
  rest as for `PublishAcked`, in the same order.

### Long jobs: `phase`

- **`Job.Logic` becomes `LogicVersion`, `Report.Restarted` becomes `RestartReason`,
  `DirStore.Lease` becomes `LeaseTTL`** (`333729d`):
  `Record.Logic` follows `Job`. Rename the fields; a record stored before keeps its JSON key `logic`
  and its fingerprint, so a job resumes where it was.
- **`Lease` gains `Lost() <-chan struct{}`** (`8e23183`): a
  `Store` of your own returns a lease that closes the channel once it finds its lock lost — expired,
  taken over, its connection gone — and never on `Release`. A store that cannot tell returns a nil
  channel, which never closes, and keeps the old behavior. `Job.Run` now cancels the running phase's
  context when the channel closes, its cause `phase.ErrLeaseLost`.

### HTTP: `net/httpstream`

- **The expert settings move under `Config.Advanced`** (`5a3fc66`):
  `MaxRequestsPerBatch`, `ReadProgressBytes`, `WriteProgressBytes`, `IPv4PrefixBits`, `IPv6PrefixBits`,
  `LingerTimeout`, `MaxFrameSize`, `MaxFramesPerBatch`, `MaxContinuationFrames`, `InitialWindowSize`,
  `MaxPendingControlBytes`, `MaxWriteBufferBytes` and `QPACKStatic` are fields of the new
  `AdvancedConfig`, which `Config` holds as `Advanced`, so that `go doc` shows a deployment's settings
  first. Write `Advanced: httpstream.AdvancedConfig{InitialWindowSize: 1 << 20}` in a literal and
  `cfg.Advanced.InitialWindowSize` elsewhere; the defaults, the bounds and what each field does are
  unchanged, and an error now names the field `Config.Advanced.InitialWindowSize`.
- **A grace that cuts no request is no longer a forced stop** (`f8fe680`):
  `Serve` and `ServeH2Conn` returned `ErrShutdownForced`, and warned, whenever `ShutdownGrace`
  passed before the drain ended, an HTTP/2 peer that never acknowledged the PING included. They now
  return `nil` and stay silent when no request was in flight, as `ServeH3Conn` does, and
  `ServeH3Conn` returns the error when the grace cuts a request whose handler obeys its context.
  Code that treated `ErrShutdownForced` as "the process was stopped by the grace" now reads it as
  "a request was cut". `Server.Close` counts the same way: an idle HTTP/3 connection is no longer
  among the connections its warning says it cut.

### Web: `web`, `web/stream` and `gateway`

- **`web.Server` becomes `web.Drainer`, and the closers are `Drainer`s** (`c317c88`): the closers
  of `web.Shutdown`, `web.Serve`, `web.ServeTLS` and `stream.ServeH3` are stopped by `Shutdown(ctx)`
  under the grace. A gateway goes in as it is; a resource with `Close` alone is wrapped,
  `web.CloseFunc(pool.Close)`.
- **`gateway.Gateway` has no `Close`** (`c317c88`): `Close` is the forced stop elsewhere in the
  library, and a gateway has none. Write `gw.Shutdown(ctx)` with a deadline, or
  `gw.Shutdown(context.Background())` to wait without a bound as `Close` did.
- **`stream.RenderOpen` hands `serve` an `Open`** (`faf7103`):
  `serve func(i, open int)` becomes `serve func(o stream.Open)`, whose `Index` is the exchange's
  position in the batch and `Rank` its position among the open ones. Write `o.Index` for `i` and
  `o.Rank` for `open`; `Renderer.RenderOpen` changes the same way.
- **`web.PublicKeyConfig` binds each key to its algorithm** (`fix(web)!: bind each public key to one algorithm`):
  the public-key verifier, new since v0.5.1 (`dc55289`), took its keys and the algorithms it accepts
  apart; each key now carries the one algorithm it signs with, `Keys` being a
  `map[string]web.PublicKey`, and the separate list is gone. Write
  `Keys: map[string]web.PublicKey{"2026-11": {Key: pub, Algorithm: "RS256"}}`; an RSA key that
  verified both RS256 and PS256 is bound to the one its issuer signs with (RFC 8725 §3.1). Code
  written against v0.5.1 has nothing to change.
- **A compressed body is refused under a code of its own and answered 415** (`330b818`): for a body
  whose `Content-Encoding` is not `identity` (`gzip`, for instance), the diagnostic `DecodeJSON`
  (`web` and `web/stream`) returns carries `web.CodeUnsupportedContentEncoding`
  (`Transport.Request.UnsupportedContentEncoding`) instead of `web.CodeMalformedBody`. `web/stream`
  answers 415 instead of 400, with `Accept-Encoding: identity`; with `web`,
  `web.TransportStatus(d)` gives the 415 and the handler adds the header. A client or a test that
  expected 400, or the old code, expects 415 and the new one. Such a body was not decoded before
  either.
- **A route method that is not a token is refused** (`fix(web): refuse a route method that is not a token`):
  `stream.NewRouter` panics at startup on a `Route` whose `Method` is not an HTTP token (RFC 9110
  §5.6.2): a list such as `"GET,POST"`, a letter outside ASCII or a line break. Such a row
  matched no request before. Write one route per method, `{Method: "GET", ...}` and
  `{Method: "POST", ...}`, with the same pattern and handler.

### QUIC: `net/quic`

- **The listener's two keys are a `SecretKey`** (`6c7a929`):
  `AdvancedListenerConfig.StatelessResetKey` and `RetryTokenKey` are no longer `[32]byte` but the new
  `quic.SecretKey`, built by `quic.NewSecretKey(key)`: write `RetryTokenKey: quic.NewSecretKey(key)`
  where you wrote `RetryTokenKey: key`. The zero value and a key of 32 zero bytes both still mean
  "draw one per listener". A `SecretKey` holds the bytes where `fmt`, `encoding/json` and `slog` cannot
  read them, so a configuration kept by value in a field of your own struct no longer prints its keys:
  in an exported field a key prints as `<redacted>` when set and `<unset>` when not, in an unexported
  field `fmt` shows the address of a function (`<nil>` for a key never set), and `encoding/json` writes nothing. `ListenerConfig` and
  `AdvancedListenerConfig` keep their printing methods: they name the fields and keep a printer from
  following `PreferredSocket` into the socket you put there, which they cannot do for a configuration
  kept by value in an unexported field, nor for `json.Marshal` (see `ListenerConfig.String`).
  The compiler reports that a key can no longer be read back from the configuration, and that a
  `ListenerConfig` is no longer comparable with `==`. It does not report the rest. Read from JSON, a
  configuration with no key round-trips (`<unset>` and an empty text are the zero value, and clear a
  key that was set; `null` and an absent field leave it), but any other text, `<redacted>` included, is
  refused with an error that names `NewSecretKey`, and an object, an array, a number or a boolean is
  refused by `encoding/json` with its own message: where a `[32]byte` was read from a file as numbers,
  read the bytes yourself and call `NewSecretKey`. `encoding/gob` cannot encode a `SecretKey`, and
  `reflect.DeepEqual` tells two configurations holding the same key apart, since it compares the function.
- **The expert listener settings move under `ListenerConfig.Advanced`** (`6fc119e`):
  `IPv4PrefixBits`, `IPv6PrefixBits`, `PreferredSocket`, `PreferredIPv4`, `PreferredIPv6`,
  `ConnQueueLen`, `RetryTokenTTL`, `MaxSpentRetryTokens`, `StatelessResetsPerSecond`,
  `StatelessResetsPerAddress`, `StatelessResetKey`, `RetryTokenKey`, `EarlyDataWindow` and
  `MaxEarlyDataTickets` are fields of the new `AdvancedListenerConfig`, which `ListenerConfig` holds
  as `Advanced`. Write `Advanced: quic.AdvancedListenerConfig{RetryTokenKey: quic.NewSecretKey(key)}` in a literal and
  `lc.Advanced.RetryTokenKey` elsewhere; the defaults, the bounds and what each field does are
  unchanged, the keys are still hidden when the configuration is printed, and an error now names
  the field `ListenerConfig.Advanced.RetryTokenKey`.
- **Names that read as what they hold** (`b5806e3`):
  `Credit` is renamed `CreditPolicy` (a policy, not an amount; `CreditOnDelivery` and
  `CreditOnRelease` keep theirs), `ListenerConfig.PreferredAddress` is renamed `PreferredSocket`
  (it is a socket), `ListenerConfig.TokenKey` is renamed `RetryTokenKey`, and `Conn.Stream` becomes
  `Conn.OpenStreamsTo`, since it opens every lower-numbered stream of its kind. Rename the uses.
- **A socket must be comparable** (`8530bc0`): `Dial`, `DialEarly`, `NewListener` (for the socket
  and for `Advanced.PreferredSocket`) and `Conn.Rebind` refuse a `net.PacketConn` that `==` cannot
  compare, such as a struct value holding a slice, with an error matching `ErrQUIC`; it used to be
  accepted and to crash the process later, in a goroutine. Pass a pointer to the struct instead.
  `NewListener` also refuses a `PreferredSocket` that is the listener's own socket (`617a061`).
- **`FrameStream` is gone from the exported names**
  (`b5806e3`): test a frame with `Frame.IsStream`, which also
  covers the seven other STREAM types.

## From v0.4.0 to v0.5.0

### Joins: `join`

- **`Merge` becomes `MergeJoin`** (`c54b341`): replace `join.Merge(` with `join.MergeJoin(`; the arguments,
  the `EitherOrBoth` rows and the panics are unchanged. `sluice.Merge`, which
  interleaves streams, keeps its name: the two no longer share one.

### Database: `postgres`

- **`Array[T]` holds its values in a `[]T`, its NULLs in `Nulls`**
  (`feat(postgres)!: Array holds its values as a slice of T`):
  `Elems` is a `[]T` where it was a `[]Null[T]`, and `Nulls []bool` marks
  the NULL elements, empty when there is none.
  `Array[T]{Elems: []Null[T]{{Value: v, Valid: true}}}` becomes
  `Array[T]{Elems: []T{v}}`; an element read as `e.Value, e.Valid` is read
  as `a.Elems[i]`, NULL when `i < len(a.Nulls) && a.Nulls[i]`. An array
  with no NULL is then a plain slice, written and read as fast as the
  named functions (`AppendInt4Array` and the others, removed since: next
  entry) write and read it.
- **The named array functions are gone: `AppendArray` and `DecodeArray`
  write and read every array**
  (`feat(postgres)!: one way to write an array, AppendArray`): the 52
  `Append[Nullable]<T>Array` and `Decode[Nullable]<T>Array` are removed.
  `pgtype.AppendInt8Array(dst, v)` becomes
  `pgtype.AppendArray(dst, pgtype.Array[int64]{Elems: v}, pgtype.Int8Codec())`;
  `vals, err := pgtype.DecodeInt8Array(vals[:0], b)` becomes
  `a, err := pgtype.DecodeArray(pgtype.Array[int64]{Elems: vals}, b, pgtype.Int8Codec())`,
  the values in `a.Elems`. The `Nullable` forms go through `Array.Nulls`
  (the entry above). The same holds for every type, with its codec
  (`BoolCodec()`, `TextCodec()`…). They run as fast as the removed
  functions or faster:
  [benchmarks](benchmarks.md#arrays-one-way-to-write-them).
- **`DecodeArray` returns what the named decoders refused**
  (`feat(postgres)!: one way to write an array, AppendArray`): a NULL
  element, marked in `Nulls` with the zero value in `Elems`; an array of
  more than one dimension, or numbered from anything but 1, with its shape
  in `Dims`. Code that relied on the refusal checks `len(a.Nulls) == 0`,
  and `a.Dims` where it expects one dimension numbered from 1. A dimension
  of length zero, which the server never sends (the empty array has no
  dimension), is refused.
- **`Copier.Close` takes a context**
  (`a534fe5`): `cp.Close(ctx)`.
  It bounds the commit of the last
  batch as `Tx.Commit(ctx)` bounds a transaction's — a server that stops
  answering is sent a cancellation when ctx ends, and the transaction is
  rolled back; a ctx already done sends nothing and leaves the copy open
  for `Abort`. Where `cp.Close()` ran after the copy's own ctx was
  cancelled, to commit what got through, pass a fresh one
  (`context.WithoutCancel(ctx)` with a timeout of your choosing).
  `Copier.Abort` keeps its signature and is now bounded by
  `Config.CancelTimeout`, as `Tx.Rollback` is: `defer cp.Abort(reason)`
  beside the `Close` is the copy's `defer tx.Rollback()`.
- **`IndexOutOfRange` is `IndexError`**
  (`ca713ec`): the value
  `Rows.Value` panics with, named as Go names an error type; its fields and
  its message are unchanged. Rename it where a recovered value is asserted.
- **`TxConfig.Timeout` is `StatementTimeout`, `Tx.SetLocalTimeout` is `SetLocalStatementTimeout`**
  (`61d6cf4`): the old
  names promised a bound on the transaction, and the code sets
  statement_timeout, which bounds each statement — ten statements of 4s
  each ran to the end under a five-second timeout. Behaviour and values
  are unchanged: `TxConfig{Timeout: d}` is renamed `TxConfig{StatementTimeout: d}`,
  and `tx.SetLocalTimeout(ctx, d)` is renamed `tx.SetLocalStatementTimeout(ctx, d)`.
  The whole transaction is bounded,
  on this side, by the context its calls are given.
- **`Config.MaxMessage` is `MaxMessageBytes`**
  (`a69e05f`, ADR 0018): the
  field is a size in bytes, read beside counts (`BatchRows`,
  `StatementCacheSize`), and now says so as `QueryConfig.BatchBytes` and
  `CopyConfig.ChunkBytes` do. Default, range and refusals are unchanged;
  rename it where a `Config` is written, and where an error message is
  matched on the field's name.
- **`Rows.Fields` is `NumFields`**
  (`fed953a`): it returns the
  number of columns, while `Row.Fields` returns the columns themselves, and
  `for i := range rows.Fields()` compiled with either. `rows.Fields()` is
  renamed `rows.NumFields()`; the value is unchanged.

### Web: `web` and `web/stream`

- **A body refused for its `Content-Type` carries a code of its own and is
  answered 415** (`62d3712`): the
  diagnostic `DecodeJSON` (`web` and `web/stream`) returns for a type that
  is not JSON, or for none, now has the code `web.CodeUnsupportedMediaType`
  (`Transport.Request.UnsupportedMediaType`) instead of
  `web.CodeMalformedBody`; `web/stream` answers it 415 instead of 400, with
  an `Accept-Patch: application/merge-patch+json` header on a PATCH. A
  client or a test that expected 400, or that code, for a wrong type
  expects 415 and the new code. With `web`, a handler that wrote
  `http.StatusBadRequest` for every `DecodeJSON` failure writes
  `web.TransportStatus(d)`: 415, 413 or 400, as `web/stream` does.
  `IsTransport` recognises the new code. `application/json` is still
  accepted on a PATCH; the type that states the semantics of a PATCH that
  sets members is `application/merge-patch+json` (RFC 7396).

### QUIC: `net/quic`

- **`AckDelayExponent` and `MaxAckDelay` are gone from `TransportParameters`**
  (`fix(quic)!: drop the two ACK delay fields never announced`): this
  end never announced them, so setting them on a `Config` changed nothing;
  they were the peer's values, read during the handshake, and stay so
  inside the package. Remove the assignments: this end writes its ACK
  delays at the exponent 3 and sits on an acknowledgement 25 ms at most,
  RFC 9000 §18.2's defaults, as it always did.
- **A stream identifier is a `quic.StreamID`**
  (`8309ca3`):
  `Conn.Stream`, `Conn.ReleaseStreamBytes`, `Conn.ReleaseStreamCredit`,
  `Stream.ID` and `Frame.StreamID` take or return a `StreamID` where they
  took a `uint64`, so that an identifier and a byte count passed in the
  wrong order, `ReleaseStreamBytes(n, id)`, no longer compile. A variable
  taken from `Stream.ID` or `Frame.StreamID`, and a literal constant, need
  nothing; a `uint64` from elsewhere is written `quic.StreamID(x)`.
- **`Dial`, `DialEarly` and `NewListener` take a `quic.Config`**
  (`fbea267`): it embeds
  `TransportParameters`, what is announced to the peer, beside the three
  settings that stay on this side — `Congestion`, `HoldClosing` and
  `MaxDatagramSize`, which leave `TransportParameters`. Replace
  `quic.DefaultParameters()` with `quic.DefaultConfig()`; a field set on it
  (`p.MaxIdleTimeout = …`, `p.Congestion = …`) reads as before. A
  `quic.TransportParameters{…}` literal passed to `Dial` becomes
  `quic.Config{TransportParameters: …}`, and `Validate` moves to `Config`.
  In `net/httpstream`, `Config.TransportParameters()` becomes
  `Config.QUICConfig()` and returns a `quic.Config` and an error.
- **`Conn.Migrations` is `Stats.Migrations`**
  (`a884f05`): the number of
  path changes is read beside the connection's other counters, in the
  same consistent snapshot. `conn.Migrations()` becomes
  `conn.Stats().Migrations`; the count is unchanged.
- **`ActiveConnIDLimit` past 1024 is refused** (`2f3fe1b`):
  `Config.Validate`, and so `Dial` and `NewListener`, refuse
  it, where the value was taken as given. A configuration that asked for
  more asks for 1024 or less.
- **A Retry token binds the client's address by its digest** (`2f3fe1b`):
  a token a
  server issued before the upgrade does not verify after it, and its client
  is sent a new Retry, within `RetryTokenTTL` of the restart.
- **`MaxIdleTimeout` at zero is refused**
  (`d67546b`, ADR 0018):
  `Config.Validate`, and so `Dial`, accept and `NewListener`,
  refuse it as they refused a negative value. Zero announced no idle
  timeout, and against a peer announcing none a connection whose peer
  vanished was held until the application closed it. A configuration that
  wanted connections to live long sets a long duration (`24 * time.Hour`).
- **`DiscardedPackets` no longer counts failed socket reads**
  (`f469c26`):
  `Listener.DiscardedPackets` and `Stats.DiscardedPackets` count datagrams
  and packets only; a failed read of the socket goes to the new
  `Listener.ReadErrors` and `Stats.ReadErrors`. A monitor that watched
  `DiscardedPackets` for a broken socket watches `ReadErrors` too.
- **A stream count past 65,536 is refused**
  (`fix(quic): stream counts past 65,536 are refused`): `Dial`, `DialEarly`
  and `NewListener` refuse `InitialMaxStreamsBidi` or `InitialMaxStreamsUni`
  above 65,536, where they accepted up to 2^60. One STREAM frame on a high
  identifier makes this end open every stream below it; a figure past
  65,536 was memory no peer should be able to claim with a few bytes.

## From v0.3.0 to v0.4.0

### Fan-out: `parallel`

- **Every panic raised on a worker or a producer comes back wrapped**
  (`02a5cc9`): `Ordered`,
  `OrderedWithState`, `Unordered`, `Async`, and `window.CoalesceWithin`
  raise it again in a `*sluice.PanicError` that carries the stack it was
  raised on — any value, no longer a runtime error alone. An error is still
  found by `errors.Is` and `errors.As`; a direct assertion
  (`r.(runtime.Error)`, `r == ErrX`) or a comparison of another value
  (`r == "boom"`) on the recovered value no longer matches: read
  `r.(*sluice.PanicError).Value`. `sluice.Try` still recognises a sentinel
  raised on a worker.

### Time windows: `window`

- **`Tumbling` takes a late-element policy** (`86a1325`):
  `Tumbling(s, ts, size, maxPerWindow, policy, late)`. Pass `window.LateFail` to keep what the operator did
  before — a panic with `sluice.ErrUnsorted` — or `window.LateDrop` to step
  over an element whose window had already closed. There is no zero value,
  like `sluice.Overflow`: say which.

  The ordering requirement is also narrower than it was. Only an element
  older than the **open window's start** is late now; reordering inside the
  open window is accepted and changes nothing, since a `Pane` holds its
  elements in arrival order and never claimed they were sorted. A pipeline
  that relied on `ErrUnsorted` firing on any decrease — two elements of the
  same window swapped — no longer sees it. Nothing else changes: the panes,
  their bounds and their contents are what they were for an input that was
  already non-decreasing.

### Instrumentation: `probe`

- **`Counter.Elems` is `Counter.Elements`** (`6dc1bc1`, listed under the
  CHANGELOG's `diagnostics` scope, which covers `probe`): the same count, its name spelled out as everywhere else in the
  API. Rename the call; `Counter.Batches` and `probe.Probe` keep theirs.

### PostgreSQL: `database/postgres`

- **`NewConn` takes a `Config`** (`ef256c7`):
  `postgres.NewConn(rw)` becomes `postgres.NewConn(rw, postgres.Config{})`,
  which keeps what it did. The `Config` is read for what applies once the
  startup is past — `StatementCacheSize`, `MaxMessage`, `Logger` — so a
  transport authenticated outside the package can turn its statement cache
  off or size it, as `Connect` can.

### HTTP: `net/httpstream`

- **`Request.Trailers` is a method, for both body modes** (`d174429`):
  the field `Request.Trailers` and the method
  `Request.StreamTrailers()` become one method, `Request.Trailers()`. Write
  `r.Trailers()` where you read `r.Trailers` or `r.StreamTrailers()`. It is
  nil until the body has ended without error — before the handler runs for
  a whole body, once `Stream` has ended for a streamed one — so a handler
  reads the trailers the same way whichever mode its server was given. A
  test that built a `Request{Trailers: …}` by hand has no field to set any
  more; it drives the handler through a server, as the package's own tests
  do.

## From v0.2.2 to v0.3.0

In v0.3.0, a negative size, count, bound or timeout is refused across
the library: the core and the operators panic with a message that names
the argument, and a configuration returns an error that names the field.
Zero keeps its documented meaning — usually "the default" — so a program
that never passed a negative value has nothing to change there.

### The core: `sluice`

- **`FlatMap` appends into the output batch** (`632eeb9`). The function is
  handed the slice to fill: `func(a A) []B` becomes `func(dst []B, a A) []B`
  — append to `dst` and return it:
  `func(dst []Line, o Order) []Line { return append(dst, o.Lines...) }`.
- **`Overflow` and `Completion` have no zero value** (`2a9a2ab`).
  `DropOldest` and `WhenAll` are no longer zero, and a zero `Overflow` or
  `Completion` is invalid. Name the policy wherever a field or a variable
  was left at zero.
- **A `Split` route outside the branches panics** (`d4a8182`). An index
  outside `[0, n)` was ignored, silently dropping the batch; it now panics,
  naming the index.
- **A negative size or count panics** (`372329f`): `Of`, `Take`,
  `Coalesce`, `window.CoalesceWithin` and the other operators that take one.

### Joins: `join`

- **`Interval` takes an `IntervalSpec`** (`948ecc3`). The positional key,
  time and merge functions move into the fields of `join.IntervalSpec`
  (`KeyL`, `KeyR`, `TimeL`, `TimeR`, `Lower`, `Upper`, `Merge`).
- **The storage seam is gone** (`948ecc3`): `BuildTable` and
  `StreamTableWith` no longer exist; use `StreamTable`, whose table is in
  memory.

### Fan-out: `parallel`

- **`WithState` is `OrderedWithState`** (`336817d`), and `ErrState` names
  it in its message.
- **A negative depth or worker count panics** (`cd7dce7`); zero or one
  means no concurrency, as before.
- **A runtime error raised on a worker or a producer comes back wrapped**
  (`94858d0`): `Ordered`, `OrderedWithState`, `Unordered`, `Async`, and
  `window.CoalesceWithin`, raise it again in an error that carries the
  stack it was raised on. `errors.As` with a `runtime.Error` target still
  finds it; a direct assertion `r.(runtime.Error)` on the recovered value
  no longer does. Any other value comes back as raised.

### Deduplication: `distinct`

- **A negative window panics** (`3cf7f66`). `distinct.By` took a negative
  window as zero; pass zero for "remember nothing", which still passes
  every element through. Nothing to change for a window of zero or more.

### Demand: `pushdown`

- **`Demand` carries no column set** (`60c9544`): the `Columns` field and
  `NeedColumns` are gone; nothing read them.

### The web path: `web` and `web/stream`

- **`web.Shutdown` drains any server** (`a42f4d6`). It takes a
  `web.Server` — anything with `Shutdown(context.Context) error`, which
  `*http.Server` already has, so existing calls compile — and drains it
  before the closers. `web.Servers` drains several at once; `web.Start`
  runs a `Serve(ctx)` and returns its handle.
- **The Bearer challenge names its realm** (`46efad5`):
  `web.BearerChallenge(realm, d)` and, in `web/stream`,
  `Authenticate(exchanges, v, realm)`; `web.ValidRealm` checks a realm.
- **`web/stream` stages take the batch first** (`d30311a`):
  `Authenticate(exchanges, v)` and `Authorize(exchanges, a)` instead of the
  verifier or authorizer first; `DecodeJSON` takes an `int64` limit; the
  `Exchange` field `Route` is `RouteIndex`.
- **A zero shutdown grace is five seconds** (`66a4787`,
  `web.DefaultShutdownGrace`), not "no grace".
- **A negative `MaxTokenBytes` is refused** (`dae2743`). It meant the
  default, 8 KiB, as zero does: write zero. Nothing to change otherwise.
- **`HMACVerifier` refuses what RFC 7519 and RFC 8725 refuse**
  (`88cc5ba`). A token that
  carries an `aud` claim is refused when `HMACConfig.Audience` is empty:
  set `Audience` to the value your issuer puts in `aud`. A token is refused
  at the second its `exp` names, not one second later; a header or payload
  that is not UTF-8 is refused; header names are compared exactly, so
  `"ALG"` is no longer read as `alg`. A `typ` of `application/jwt` is now
  accepted, like `JWT`.

### PostgreSQL: `database/postgres`

- **`Connect` replaces `Startup`** (`0ddc63b`).
  `postgres.Startup(rw, postgres.StartupConfig{…})` becomes
  `postgres.Connect(ctx, postgres.DialTLS(addr, nil), postgres.Config{…})`
  (or `DialTCP` on a loopback): `Connect` takes a recipe that opens a
  connection, not an open one, because cancelling a query opens a second.
  `StartupConfig` is `Config`, and the recipe serves cancellation.
- **Parameters are `[]postgres.Param`** (`aa67ba7`). `Query`, `Exec` and
  their kin take `[]postgres.Param{{OID: …, Value: …}}` instead of
  `[][]byte` beside `QueryConfig.ParamOIDs`; the statement cache is sized
  by `Config.StatementCacheSize`.
- **`QueryConfig.AllRows` is `QueryConfig.Fetch`** (`dd787ed`):
  `AllRows: true` becomes `Fetch: postgres.FetchAll`; the default,
  `FetchAuto`, reads a known small result in one round trip;
  `FetchBatches` always asks for `BatchRows` rows at a time.
- **The codecs live in `pgtype`** (`1608e0c`):
  `database/postgres/pgtype` holds `Numeric`, `Null`, `ErrCodec` and the
  encoders and decoders; `postgres.ScanNumeric` returns `[]pgtype.Numeric`.
- **Five internals are unexported** (`30e0381`, ADR 0022):
  `MaxServerParameters`, `MaxServerParameterBytes`, `ReadBufferSize` are gone,
  and `ParseError` and `ParseRowDescription` are gone. Nothing outside the package
  needed them; an error arrives as a `*postgres.Error` from the calls that
  run statements.
- **Channel binding is chosen, not just required** (`f831ae9`):
  `Config.RequireChannelBinding: true` becomes
  `Config.ChannelBinding: postgres.ChannelBindingRequire`;
  `ChannelBindingPrefer` is the default, `ChannelBindingDisable` turns it
  off.
- **The protocol version is named** (`27236c3`, `cf4e082`). `Config.MaxProtocol`
  takes `postgres.Protocol30` or `Protocol32` (version 3.2, whose
  cancellation keys are longer); a server that speaks none of them is
  refused with `ErrProtocolVersion`. `CancelKey.Secret` is a `string`, no
  longer a `uint32`.
- **A COPY chunk is `CopyConfig.ChunkBytes`** (`32d8386`), formerly
  `MaxMessage`; `NewRows` is gone (a `Rows` comes from a query) and
  `Rows.SetMaxBytes` is gone. A batch that reaches its byte bound now ends there and the next
  one carries on, where it used to fail.
- **The remembered server parameters share one budget** (`e920182`):
  `MaxServerParameterBytes` is gone — an exported constant, 16 KiB for one
  parameter — and the names and values of every parameter share a 16 MiB
  budget the package keeps to itself. Code that named the constant drops
  it; nothing else to change.
- **An out-of-range batch bound or a negative statement cache bound is
  refused** (`a3b3f23`, `655ba3b`). A negative `QueryConfig` row or byte
  bound fell back to the default; write zero for the default, and keep a
  byte bound under the maximum its documentation names. The cache's bound
  moved: `PrepareStatements` is gone, replaced by `Config.StatementCacheSize`
  (above, with the parameters).

### HTTP: `net/httpstream`

- **`Handler` takes a context** (`4f1e365`):
  `func(ctx context.Context, b sluice.Batch[Request]) sluice.Batch[Response]`.
  The context carries the server's values and is cancelled only by the
  forced stop. `Server` serves with a normal stop (`Shutdown`) and a forced
  one (`Close`); `ErrShutdownForced` says a grace passed with requests in
  flight; `Config.Logger` receives the warnings.
- **`H2Config` is merged into `Config`** (`e8847f8`): its fields
  (`MaxFrameSize`, `MaxFramesPerBatch`, `MaxContinuationFrames`…) are
  fields of `Config`, and `MaxHeaderBlockBytes` is merged into `MaxHeaderBytes`,
  one bound for the header section on every protocol.
- **`ServeH2` and `ServeH3` are `ServeH2Conn` and `ServeH3Conn`**
  (`6131d90`): they serve one connection the caller accepted.
- **`WriteBatch` takes the `Config`** (`9a24bf1`):
  `WriteBatch(dst, cfg, requests, responses)`, so a kept connection
  announces its keep-alive.
- **An out-of-range `Config` value is refused** (`f8478ea`): `Serve`,
  `Server`, `ServeH2Conn` and `ServeH3Conn` return an error naming the
  field, and `Config.TransportParameters` returns
  `(quic.TransportParameters, error)`.
- **`ServeH2Conn` drains on cancellation** (`735873e`) instead of cutting
  the connection: see [ADR 0017](design/adr/0017-graceful-shutdown.md).
- **Request bodies stream by default**
  (`b2b76e2`): the zero `Config` now
  hands a handler a body through `Request.Stream` as it arrives, with
  `Request.Body` nil, unless the body was already whole in the read that
  brought the request's headers. A handler written against the old
  contract reads `Request.Body` and finds nothing; `Request.ReadAll(dst,
  limit)` returns either form whole and is the one-line change. A handler
  that never reads the body no longer makes the server assemble it: the
  body is stopped after the response, and a client waiting for `100
  Continue` is never invited.

  To keep the old contract, set `Config.BodyDelivery: httpstream.BodyWhole`.
  `Config.MaxStreamedBodyBytes` is now the bound of a streamed body and
  nothing else — it no longer turns streaming on — and its zero is
  `MaxBodyBytes`, so what a server accepts is unchanged either way. A
  configuration that set it to a positive value keeps that value and that
  meaning; one that left it at zero to mean "whole" says `BodyWhole`
  instead. See [ADR 0009](design/adr/0009-request-contract.md), article 4.

### QUIC: `net/quic`

- **One `Dial`, with a context** (`bc762a9`): `Dial(ctx, pc, addr, cfg,
  params)` replaces both `Dial` without a context and `DialContext`.
  `Stream.WriteClose` is `WriteFinal`; `Conn.SetManualCredit` and
  `Conn.SetClosingPeriod` are gone — a stream's credit is returned through
  `OnStreamFrames`.
- **`Accept` is gone** (`bc762a9`): a server takes its connections from a
  `Listener` — `quic.NewListener(pc, cfg, params, quic.ListenerConfig{…})`
  and `Listener.Accept` — instead of handing each first datagram to `Accept` itself.
- **`OpenStream` and `AcceptStream` take a context** (`01548d2`,
  `2738054`); `OpenStream` waits for stream credit instead of failing.
- **`Conn.Stream(id)` returns an error** (`0f440d6`), `ErrStreamLimit` for
  an identifier past the limit.
- **Why a connection ended is an error value** (`b913611`, `7613a95`):
  `Conn.PeerClosed` is gone; `Err` returns `ErrIdleTimeout`,
  `ErrStatelessReset`, `ErrVersionNegotiation` or a `*quic.ConnectionError`
  (`Code`, `Application`, `Reason`). `SetKeepAlive` returns an error and
  `KeepAlive` reads the period back.
- **The listener's preferred address is one per family** (`6b43d2c`):
  `ListenerConfig.PreferredIPs []net.IP` becomes `PreferredIPv4` and
  `PreferredIPv6` (`netip.Addr`); the listener's tuning (`ConnQueueLen`,
  `RetryTokenTTL`, `MaxSpentRetryTokens`) and its keys
  (`StatelessResetKey`, `TokenKey`) are fields.
- **`MaxConnsPerIP` counts an address by its prefix** (`a4178a7`): /32 for
  IPv4 and /64 for IPv6 unless `IPv4PrefixBits` or `IPv6PrefixBits` say
  otherwise; clients that shared a /64 now share a count.
- **The varints are internal** (`3df8222`): `quic.Varint`,
  `quic.AppendVarint` and `quic.MaxVarint` are gone.
- **A negative listener bound is refused** (`72c4625`).
