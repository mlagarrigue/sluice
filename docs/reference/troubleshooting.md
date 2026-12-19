# Something is wrong: errors, causes, remedies

This page starts from what you see — an error, a status code, a panic — and
says when it happens, why, and what to do. Every error the library exports
is here, one table per package, in the order a newcomer meets them.

Three habits first:

- **Match with `errors.Is`, never on the message.** The messages explain;
  the sentinels (`ErrOverflow`, `ErrConnBroken`…) are what stays stable.
- **A panic from the core is an error in disguise.** An `iter.Seq` has no
  error to return, so the core's bounded operators panic with a sentinel;
  `sluice.Try` turns it back into an error, and re-raises any other panic.
- **A broken connection is closed, not retried.** When an error says the
  protocol position is lost (PostgreSQL, HTTP), the only safe move is to
  close that connection and open another.

> **In plain words: a sentinel.** A sentinel is an exported error value,
> always the same one (`ErrOverflow`), that code compares against rather
> than reading its message. `errors.Is(err, sluice.ErrOverflow)` finds it
> even wrapped inside another error that adds context; comparing the text
> breaks the day the message changes a word.

To see where elements stop in a pipeline — a stage that filters or
accumulates — or which side of a `parallel.Async` waits for the other, see
the `probe` package. Which stage costs the time on a single goroutine is a
question for a CPU profile: no counter can answer it.

## By what you see

| You see | Look at |
|---|---|
| A 401, with `WWW-Authenticate: Bearer` | `web.ErrCredentialsMissing` and the token errors that follow it, in [Web and gateway](#web-and-gateway-web-gateway) |
| A 403 | `web.ErrForbidden`, in [Web and gateway](#web-and-gateway-web-gateway) |
| A 400, 413 or 415 from a `web` handler decoding a body | `web.TransportStatus`: a document that does not parse (400), one too large (413), or one under the wrong `Content-Type` (415), in the [Web guide](../guide/web.md#diagnostics-and-remedies-refusing-cleanly) |
| A 421 | Never from the transport: a handler refusing a host its certificate does not cover, in [Limits](../guide/limits.md#what-the-http-layer-leaves-out) |
| A 422 | `web.Status`: the request was understood and at least one diagnostic is an error; the body lists them, in the [Web guide](../guide/web.md#diagnostics-and-remedies-refusing-cleanly) |
| A 425 Too Early | `web.EarlyData`: a request received in early data that its predicate does not accept; the client sends it again once its handshake is through, in the [Web guide](../guide/web.md#over-tls-http2-and-early-data) |
| A 500 from a `web` handler | `web.Recover` caught a panic in the handler; the value went to the `observe` function it was given, in the [Web guide](../guide/web.md#starting-and-stopping-cleanly) |
| A 501 from the native server | A CONNECT request: this is an origin server, not a proxy, in [Limits](../guide/limits.md#what-the-http-layer-leaves-out) |
| A 502 from nginx or Envoy in front | The proxy reused a connection this server was closing: its upstream idle timeout must be shorter than `IdleTimeout`, in [Deployments](../guide/deployments.md#behind-nginx-or-envoy) |
| A 413, 414 or 431 from the native server | `httpstream.ErrTooLarge`, in [HTTP](#http-nethttpstream) |
| An error status, then the connection closed, from the native server | `httpstream.ErrMalformed`, in [HTTP](#http-nethttpstream) |
| Gateway calls refused while the service stops | `gateway.ErrClosed`, in [Web and gateway](#web-and-gateway-web-gateway) |
| Every call of one gateway batch failing together | `gateway.ErrPipelinePanicked`, `gateway.ErrNoReply`, in [Web and gateway](#web-and-gateway-web-gateway) |
| A panic carrying a sentinel, from the core | `sluice.ErrOverflow`, `ErrUnsorted`, `ErrSplitStalled`, `ErrSplitDrained`, `parallel.ErrState`, in [The core](#the-core-sluice-parallel); `sluice.Try` turns them into errors |
| A panic whose message holds another goroutine's stack | `sluice.PanicError`, in [The core](#the-core-sluice-parallel) |
| A panic reading a PostgreSQL row | `postgres.ErrRowRetained`, in [PostgreSQL](#postgresql-databasepostgres-pgtype) |
| A PostgreSQL connection that refuses every further query | `postgres.ErrConnBroken`, in [PostgreSQL](#postgresql-databasepostgres-pgtype) |
| A 503 or a 409 status reading NATS JetStream | `nats.StatusError`: no such consumer, or no JetStream, in [NATS](#nats-messagingnats) |
| A QUIC connection that ends on its own | `quic.ErrIdleTimeout`, `quic.ErrStatelessReset`, `quic.ConnectionError`, in [QUIC](#quic-netquic-experimental) |

## The core: `sluice`, `parallel`

| Error | When | What to do |
|---|---|---|
| `sluice.ErrOverflow` | A bounded operator reached its bound under the `Fail` policy. Panicked; `Try` returns it. | Raise the bound, or choose a policy that drops (`DropOldest`, `DropNewest`) knowingly. |
| `sluice.ErrSplitStalled` | A `Split` branch cannot advance because a sibling holds a batch it has not drained. A wiring mistake. | Read the branches in turn, on the same goroutine (`iter.Pull` on each, then a `next` on one, a `next` on the other); two goroutines make a data race. See the operators guide, "Split". |
| `sluice.ErrSplitDrained` | A `Split` branch was read after a sibling had drained the source, which is read once. | Attach every branch before reading any. |
| `sluice.ErrUnsorted` | An operator that needs ordered input saw its key go backwards (`join.MergeJoin`, `join.IntervalJoin`), or `window.Tumbling` under `LateFail` saw an element older than its open window. | Sort the input, or use an operator that does not need order (`join.HashJoin`); for a window, pass `window.LateDrop` to step over a late element instead. |
| `parallel.ErrState` | The state factory of `OrderedWithState` failed. Panicked, like `ErrOverflow`. | Fix what the factory needs (a connection, a file); `Try` gives you its error. |
| `sluice.PanicError` (a type) | A panic on one of an operator's goroutines — a worker of `parallel.Ordered`, the producer of `parallel.Async` or `window.CoalesceWithin` — raised again on yours, with the stack it happened on. | Read the stack in its message: the faulty line is there. `errors.Is` and `errors.As` see through it to an error value; any other value is in its `Value` field. |

## PostgreSQL: `database/postgres`, `pgtype`

| Error | When | What to do |
|---|---|---|
| `*postgres.Error` (a type) | The server refused something — a statement, a connection, a wrong password — and says why: `Code` is the SQLSTATE, its five-character error code (`23505`, a unique violation). | `errors.As` it and compare `Code`, never the message, which follows the server's language; `Detail` and `Hint` say more when the server sent them. |
| `postgres.ErrAuth` | This client refused the authentication exchange, and the message says why. Either the server's answer is not acceptable: a signature that does not verify, a nonce or an iteration count out of bounds. Or it asks for what your `Config` refuses or lacks: see `AllowCleartextPassword`, `Password`, `RequireAuth` and `ChannelBinding`. A wrong password is not this error: the server reports it as a `*postgres.Error`. | Check the server's identity and TLS; the message names the step or the setting. For an empty password, set `Config.Password`. For a cleartext request, use SCRAM-SHA-256 for the role, or set `AllowCleartextPassword` over verified TLS or a local socket. |
| `postgres.ErrAuthUnsupported` | The server asked for a method this package does not implement (md5, for one). The error names it. | Use SCRAM-SHA-256 for the role; for md5, the message says how. |
| `postgres.ErrProtocolVersion` | The server settled on a protocol version below `Config.MinProtocol`. | Lower `MinProtocol`, or upgrade the server. |
| `postgres.ErrProtocol` | A backend message could not be parsed, arrived where none of its kind belongs, announced an answer of another width than `QueryConfig.Columns` (or `Part.Columns`), described more tables to a replication stream than `ReplicationConfig.MaxRelations`, or, before the answer to LISTEN, came with more notifications than are kept. Or, under `DialTLSDirect`, the server did not select PostgreSQL's protocol in the TLS handshake (ALPN, the part of it where the two sides name the protocol they will speak). The connection is finished. | Close and reconnect. If the message gives two numbers of columns, compare `Columns` with the query's column list; if it names `MaxRelations`, raise it; if it names ALPN, use `DialTLS`, which a server older than PostgreSQL 17 needs; otherwise, if it repeats, report it with the server version. |
| `postgres.ErrMessageTooLarge` | A message exceeded `Config.MaxMessageBytes`. The connection is finished. | Raise `Config.MaxMessageBytes` if the value is legitimate (a large `bytea`, a long text). |
| `postgres.ErrMalformedMessage` | A message length field cannot be right. The connection is finished. | Close and reconnect; check what sits between you and the server. |
| `postgres.ErrOutgoingTooLarge` | A message this end would send is past what a server accepts (1 GiB less two bytes) — typically a query parameter that large. Refused before a byte leaves; the connection stays usable. | Split the value: PostgreSQL could not store it whole anyway. No setting moves the bound. |
| `postgres.ErrConnBroken` | The connection's position in the protocol is no longer known: a malformed message, a failed write, a read stopped mid-message — or the server closed it after saying why ("connection closed by the server"; `errors.As` finds its `*postgres.Error`: 57P01 terminated, 57P05 idle session, 25P03 idle in transaction). | Close it and open another; nothing more can be sent on it. If the server closed it on a timeout, raise that timeout or keep the session busy. |
| `postgres.ErrPoolClosed` | A call reached a `postgres.Pool` after its `Close`. | Stop calling it once the program is shutting down; close the pool after the server has drained, as the gateway is closed. |
| `postgres.ErrConnBusy` | A query started while another is still being consumed on the same connection — typically from inside a consumer's own callback. | Finish (or stop) the first result before starting the next, or use a second connection. |
| `postgres.ErrRowRetained` | A `Row` was read after its batch, which was valid only during the call: kept by your code, or by an operator that retains elements (`Coalesce`, `Split`, `Collect`, `First`, those of `join`, `window`, `parallel`). Panicked. | Decode or hydrate the rows before that operator; in a callback, copy the values you keep (`slices.Clone`, a string conversion), not the `Row`. |
| `postgres.IndexError` | `Row.Value` or `RowBlock.Value` was asked for a row or a column the batch does not hold. Panicked, like a slice index out of range: a programming error, or an answer narrower than the query. | Index under `RowBlock.Len` and `RowBlock.NumFields`, and set `QueryConfig.Columns` to the number of columns you read: an answer of another width is then an error. A generated hydrator that panics so binds columns of another query. |
| `postgres.ErrTooManyRows` | A result was larger than the batch bound you set. | Raise the bound, or read in batches instead of all at once. |
| `postgres.ErrStalePlan` | A prepared statement was refused because the schema changed under it (SQLSTATE 0A000). | Run the statement again: the cache drops the stale plan. Expect it after a migration. |
| `postgres.ErrPipelineAborted` | The parts of a pipeline the server never ran, after an earlier part failed. | Look at the first error of the pipeline; the aborted parts did nothing. |
| `postgres.ErrTxOpen` | `Begin` on a connection that already has a transaction. | Commit or roll back the first; use savepoints for nesting. |
| `postgres.ErrTxDone` | An operation on a transaction already committed or rolled back. | Keep the work inside the transaction's lifetime. |
| `postgres.ErrTxCommitRollback` | `Commit` on a transaction in an aborted state: the server rolled back, and nothing was persisted. | Find the statement that failed earlier in the transaction; the commit did not happen. |
| `postgres.ErrCopyRefused` | The server answered a `COPY` with something other than "go ahead": a statement without `WITH (FORMAT BINARY)`, which puts the server in text mode this copier does not write, or a missing table or a column mismatch, wrapped here. | Add `WITH (FORMAT BINARY)` to the statement; otherwise read the wrapped server error and check the table and the column list. |
| `postgres.ErrNullValue` | A `Scan*` met a NULL in a column scanned as not-null. Wraps `pgtype.ErrCodec`. | Scan into `pgtype.Null[T]`, or `COALESCE` in the query. |
| `postgres.ErrUnknownType` | A type name the database does not resolve: no such type on the search path, or an extension not created in this database. | Check the name and the `search_path`; `CREATE EXTENSION` in this database for an extension's type. |
| `pgtype.ErrCodec` | A value's bytes do not match the type they were read as. The stream and its description disagree. | Check the column type against the decoder you used (`DecodeInt8` on an `int4` column, for one). |

## Redis: `database/redis`

| Error | When | What to do |
|---|---|---|
| `redis.ErrConnBroken` | The connection lost its place in the protocol: the context ended mid-call, a write or a read failed, a reply could not be parsed or was too large. The replies still owed are gone. | Close the connection and open another; the error wraps the cause. |
| `redis.ErrReplyTooLarge` | A reply passed `Config.MaxReplyBytes` (64 MiB by default). It breaks the connection. | Ask for less per command (`SCAN` rather than `KEYS`, a range rather than a whole list), or raise `MaxReplyBytes`. |
| `redis.ErrProtocol` | The server sent bytes that are not RESP2 — a proxy speaking something else, or a server switched to RESP3. It breaks the connection. | Check what listens on the address. |
| `*redis.Error` (a type) | The server refused one command: `Prefix` is its kind (`ERR`, `WRONGTYPE`, `NOAUTH`, `DENIED`…). From `Reply.Err`, the connection goes on; from `Connect`, the AUTH, SELECT or PING was refused. | Read the message: it is the server's. |

## NATS: `messaging/nats`

| Error | When | What to do |
|---|---|---|
| `nats.ErrConnBroken` | The connection lost its place in the protocol: the context ended mid-call, a write or a read failed, the server sent what this package cannot parse or will not hold, or an `-ERR` the server closes the connection after. | Close it and open another; the error wraps the cause. |
| `nats.ErrTooLarge` | A received message passed `Config.MaxPayloadBytes` (8 MiB by default), or a control line passed 64 KiB: it breaks the connection. Or a message to send passed the server's `max_payload` (1 MiB by default): refused before anything is sent, the connection kept. Or a message is larger than a whole pull may carry: the server does not send it, `Consumer.Messages` ends, and the error is also a `*nats.StatusError` (409), the connection kept. | Raise `MaxPayloadBytes` if the messages received are meant to be that large, or remove the message from the stream; cut what you send, or raise the server's `max_payload`. |
| `nats.ErrProtocol` | The server sent bytes that are not a NATS operation — something else listens on the address. It breaks the connection. | Check what listens there. |
| `*nats.Error` (a type) | The server's `-ERR`: an authorization violation at `Connect`, a permissions violation or an invalid subject later (those two leave the connection open). In a `PubAck.Err`, that message was refused; "what an earlier call sent" means a `Publish` made before. | Read the message: it is the server's, and names the subject to allow. |
| `nats: the server requires TLS and Config.TLS is nil` | The server's INFO says `tls_required`. | Set `Config.TLS`, with `ServerName` naming the server. |
| `nats: Config.TLS is set and the server does not offer TLS` | The server has no certificate configured; the connection would go on in clear. | Configure TLS on the server, or leave `Config.TLS` nil on a network you trust. |
| `nats: TLS handshake: …` | The certificate is not signed by a root you trust (`x509: certificate signed by unknown authority`), does not hold `ServerName`, or the server asks for a client certificate you did not give. | Put the signing root in `RootCAs`, set `ServerName` to a name the certificate holds, or give `Certificates`. |
| `*nats.APIError` (a type) | In a `PubAck.Err`: the stream refused that message — `ErrCode` 10077 for its message limit reached with `discard: new`. The others in the batch may be stored. | Read `Description`; raise the stream's limit, or let it discard old messages. |
| `*nats.StatusError` (a type) | A status the server sent instead of a message: 503 for a request no one answers (no JetStream, or no such consumer) or, in a `PubAck.Err`, a message no stream listens on, 409 for a consumer deleted or push-based. | Create the stream and the durable pull consumer, with explicit acknowledgement, before reading. |

## Files: `encoding/csvstream`, `encoding/jsonl`

| Error | When | What to do |
|---|---|---|
| `csvstream.ErrRecordTooLong` | A CSV record took more than `ReadConfig.MaxRecordBytes` of the input, quotes and line ends included — often a quote left open, which swallows the lines after it. The read stopped; the records before it were delivered. The message gives the record's number and byte offset. | Look at the input at that offset; if the record is legitimate, raise `MaxRecordBytes`. |
| `jsonl.ErrRecordTooLong` | A JSON Lines line passed `ReadConfig.MaxRecordBytes`. The read stopped; the values before it were delivered. The message names the line. | Check that the file is JSON Lines and not one JSON document spread over lines; if the line is legitimate, raise `MaxRecordBytes`. |
| `*csv.ParseError` (from `csvstream.Read`) | A record that `encoding/csv` cannot parse: a stray quote, or a field count that differs from `FieldsPerRecord`. It carries the line and the column. | Fix the input, or set `LazyQuotes` for stray quotes and `FieldsPerRecord` to a negative value for ragged rows. |

## Long jobs: `phase`

| Error | When | What to do |
|---|---|---|
| `phase.ErrBusy` | Another process holds the job: its lease is live (`phase.Dir`; the message names the process, the host and when the lease runs out), or another session holds its advisory lock (`postgres.PhaseStore`). | Let the other run finish. If its process is dead, the next run takes the job over: after the lease expires (30 seconds by default) in a directory, at once in PostgreSQL. |
| `phase.ErrLeaseLost` | The job's lease was lost while it ran: the process was frozen longer than the lease, another process took it over, the lease file was removed, or — in PostgreSQL — the job's connection broke, and its lock with it. The running phase's context was cancelled when the loss was seen, and nothing more was written to the record. | Run the job again: it resumes at the phase that was running. If it happens without a freeze, raise `DirStore.LeaseTTL`. |

## Web and gateway: `web`, `gateway`

| Error | When | What to do |
|---|---|---|
| `web.ErrCredentialsMissing` | The request carries no bearer token a verifier could use: no `Authorization` field, two of them, another scheme, or a malformed value. Answered 401. | Send `Authorization: Bearer <token>`, once. |
| `web.ErrTokenMalformed` | The token is not a well-formed JWT. Answered 401. | Obtain a new token. |
| `web.ErrTokenSignature` | The signature does not verify — deliberately indistinguishable from a wrong key. Answered 401. | Check the issuer's key and the verifier's; obtain a new token. |
| `web.ErrTokenAlgorithm` | The token's algorithm is not the one the verifier was built for (`none` included). Answered 401. | Issue tokens with the verifier's algorithm. |
| `web.ErrTokenExpired` | The token is past its `exp`, or not yet valid by its `nbf`. Answered 401 with a challenge. | Renew the token and ask again; check the clocks. |
| `web.ErrTokenClaims` | Required claims are missing or wrong: audience, issuer, expiry. Answered 401. | Issue tokens with the claims the verifier requires. |
| `web.ErrForbidden` | The principal is known and has no grant for what it asked. Answered 403. | Grant it, or ask for something it is allowed; retrying with the same credentials changes nothing. |
| `gateway.ErrClosed` | A call was submitted to a gateway that is shut down or shutting down. | Answer as a service shutting down answers (503), and stop submitting. |
| `gateway.ErrNoReply` | The pipeline consumed a call without answering — it was filtered out, or stopped mid-batch. A wiring mistake. | Never filter a call out of a gateway's pipeline; answer every one, refusals included. |
| `gateway.ErrPipelinePanicked` | The pipeline panicked. Every caller of the batch gets this same error, without the panic value (callers may be different tenants). The value and the stack are in the log of `gateway.Config.Logger` (`slog.Default()` by default); the gateway does not restart, build a new one. | Find the panic in your logs; fix the stage that raised it. |

## HTTP: `net/httpstream`

| Error | When | What to do |
|---|---|---|
| `httpstream.ErrMalformed` | A request this package will not parse: the server answers with a status and closes. Or a response it will not write, whatever the protocol: a field (a value with a space at either end, or holding a control byte other than CR, LF and tab, for one), a status or trailers no response may carry, or a head larger than the client accepts. A final response is then replaced by a 500, or cut short when its body has already left, as for the trailers of a streamed one; neither is logged. `Request.Interim` and `WriteBatch` return it. | For a request, fix the client: one whose framing is in doubt cannot be resynchronised. For a response, fix what your handler builds; the text names the field. |
| `httpstream.ErrTooLarge` | A request past one of `Config`'s bounds. The server answers it (413, or 414 for the request line, 431 for headers) before any handler runs, except for a body that streams (`BodyStreamed`) without announcing its length: its stream then ends with this error in your handler, which answers. `Request.ReadAll` returns it too, for a body past the bound you pass. | Raise the matching `Config` field if the size is legitimate; for large uploads, raise `Config.MaxStreamedBodyBytes`, which bounds a body that streams. |
| `httpstream.ErrHeaderInjection` | The value of a response header or trailer carries CR or LF, which would let it add a header of its own; it is not written. | Remove them from the value your handler sets. |
| `httpstream.ErrHPACK` | An HTTP/2 header block this package will not decode. The connection ends. | Fix the client's HTTP/2 encoder. |
| `httpstream.ErrH2Protocol` | An HTTP/2 frame sequence this package will not accept. The connection ends. | Fix the client's HTTP/2 framing. |
| `httpstream.ErrH3Protocol` | An HTTP/3 frame or request this package will not accept. | Fix the client's HTTP/3 framing. |
| `httpstream.ErrNoInterim` | `Request.Interim` cannot send on this request: its batch has returned, it is an HTTP/1.1 request behind another in the same batch, the client speaks HTTP/1.0, or the request was built by hand. | Send the interim response before the batch returns; over HTTP/1.1 only the first request of a batch can have one. A net/http handler under `stream.FromHTTP` loses the 1xx silently, as net/http drops what it cannot write. |
| `httpstream.ErrShutdownForced` | `Config.ShutdownGrace` passed before the requests in flight were answered (a grace that passes over connections with no request in flight is not an error); returned by `Serve`, `ServeH2Conn`, `ServeH3Conn`. | Raise `ShutdownGrace`, or make handlers honour their context. |

## QUIC: `net/quic` (experimental)

| Error | When | What to do |
|---|---|---|
| `quic.ErrQUIC` | Marks every error about QUIC itself: bytes it will not parse, a connection or stream used in a state that does not allow it. | `errors.Is(err, quic.ErrQUIC)` tells them from a context's or the socket's own errors. A call on a closed connection also matches `net.ErrClosed`, and a handshake past the deadline this package sets (`quic.DefaultHandshakeTimeout`, or a listener's `HandshakeTimeout`) `os.ErrDeadlineExceeded`, but past its context's deadline the context's cause instead. Past this package's deadline, a handshake whose socket refused a send or a read, with nothing heard from the peer beyond a listener's first Initial, ends with the socket's own error, without `quic.ErrQUIC`. `Conn.Err` says why a connection ended. |
| `quic.ErrTruncated` | The peer sent a frame that ends inside what it was describing: the cause this end closed the connection for, returned by `Dial` during the handshake and by `Conn.Err` after it. | The connection is closed, so there is nothing to wait for; reconnect, and fix the peer if it happens again. |
| `quic.ErrIdleTimeout` | Nothing arrived from the peer for the idle period: the idle timeout both ends agreed on (the smaller of the two, or the only one when an end announced none), or three probe timeouts when those are longer, as on a slow path or with a peer that announced a long `max_ack_delay`. This end may have kept sending all along: only the first packet it sends after the peer's last one restarts the clock, and what follows into the same silence does not extend it. The peer is presumed gone. | Reconnect; keep the connection alive with traffic if it must stay idle longer. |
| `quic.ErrStatelessReset` | The peer answered with a stateless reset: it no longer holds this connection, as after a restart. | Reconnect. |
| `quic.ErrVersionNegotiation` | The server's version list does not include version 1, the only one this package speaks. | Use a server that speaks QUIC version 1. |
| `quic.ErrEarlyDataRejected` | The server refused 0-RTT; nothing written on the early stream reached it. As the error of the connection itself (`Conn.Err`, or the error `DialEarly` returns), the refusal ended the connection: the server answered the 0-RTT offer with a HelloRetryRequest, or refused the ticket's key exchange group. | On a stream: send again on a stream opened after the handshake. On the connection: it is lost; call `DialEarly` again, or `Dial` when the error names the HelloRetryRequest. |
| `quic.ErrStreamLimit` | A stream identifier past the limit of its kind (the peer's `MAX_STREAMS`, or this end's). | Wait for streams to close, or raise the limit this end grants. |
| `quic.ErrMigrationDisabled` | `Conn.Rebind` while the server announced `disable_active_migration`. | Keep the address the handshake used, or reconnect from the new one. |
| `quic.ErrNoFreshConnectionID` | `Conn.Rebind` with no connection identifier left that was never used from another address. | Wait for the server to issue more, or reconnect. |
| `quic.ErrZeroParameters` | A zero `TransportParameters`: no limit of any kind announced. | Start from `quic.DefaultConfig()` and change what you need. |
| `quic.ConnectionError` (a type) | The peer closed the connection (`CONNECTION_CLOSE`): a transport error, a handshake it refused (`Code` 0x0100 to 0x01ff, a TLS alert plus 0x0100), an application code, or no error at all. Read from `Conn.Err`. | `errors.As` it and read `Code`, `Application` and `Reason`; 0x0178 is no common ALPN. A handshake this end's own TLS refused is a `tls.AlertError` instead. |
