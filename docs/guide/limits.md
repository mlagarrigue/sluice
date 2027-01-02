# Limits

This page says what Sluice **does not do**, module by module, and why.
Three reasons come up, and the difference matters:

- **On purpose**: a design choice, with its reason, that will not change
  without a new argument.
- **Not yet**: a known gap, waiting for work.
- **Experimental**: code that exists but leaves that status only under
  precise conditions, stated here.

**In short.** Nothing has run in production yet, and the API changes before
version 1 ([the project](#the-project-as-a-whole)). One process, and no
sort or buffer stage ([the core](#the-core)). PostgreSQL with a fixed pool,
Redis and NATS JetStream on one connection each; PostgreSQL read in binary
([PostgreSQL](#postgresql), [Redis and NATS](#redis-and-nats)). No router, no
compression, no CONNECT tunnel ([web and gateway](#web-and-gateway)). QUIC
is experimental, under [written conditions](#experimental-packages).
The figures are a laptop's ([measurements](#measurements-what-is-missing)).

## The project as a whole

- **Nothing has run in production.** Everything is tested and measured;
  nobody has yet run it under real load for weeks. A first real use is
  being built on top of it, and its frictions will land here.
- **The API will change before version 1.** In v0, a minor version
  (0.1 → 0.2) may rename or remove a function. Changes are announced in the
  release notes. What v1 will freeze — the stable packages, the sentinel
  errors, the diagnostic codes — and what it leaves free, the experimental
  packages, is in [ADR 0020](../design/adr/0020-compatibility.md), which
  `scripts/check-api.sh` applies.
- **One machine per process.** sluice does not distribute a pipeline:
  placing processes on machines and restarting them is the orchestrator's
  job (Kubernetes, systemd), sharing the work among them the message
  broker's — several processes reading one Redis consumer group or one
  JetStream consumer. A long job resumes on another machine when its state
  is in PostgreSQL (`postgres.PhaseStore`). The decision is
  [ADR 0028](../design/adr/0028-distribution.md).
- **Resumption by phase, not by element.** A job cut into phases by the
  package `phase` restarts, after its process died, at the first phase not
  finished, skipping a finished one only when its `Verify` passes
  ([long jobs](long-jobs.md)); its state lives in a store you
  choose, never in the library: a directory, or a table of your own
  PostgreSQL schema ([ADR 0027](../design/adr/0027-phase-runner.md)). A
  phase cut in its middle starts again from its beginning, so it must be
  able to run twice; resuming inside a phase, from the last element done,
  is not provided.
- **Dependencies are decided case by case.** Today, the standard library
  plus `golang.org/x/crypto`, with the `golang.org/x/sys` it brings, and
  `golang.org/x/text`, and nothing enters without a written decision that
  says why and what it brings along. The criterion is the least useless
  code, not a count: a maintained compressor (zstd, brotli) beats a
  home-made one, and it will enter when the measurement says it pays. What
  is excluded is the dependency that arrives without a decision.
- **Platforms: Linux first.** The whole suite runs on Linux amd64; the
  network transport (`net/quic`, `net/quic/udp`, `net/httpstream`) also
  runs on Windows, macOS and Linux arm64; the rest of the code is only
  compiled and vetted there. Supported means: CI runs it on every push,
  and a failure on that platform is a defect to fix. Elsewhere (the BSDs)
  the code builds with no guarantee, and QUIC datagrams stay at 1200 bytes
  for want of a "Don't Fragment" option. The table:
  [Platforms, in detail](../reference/protocol-positions.md#platforms-in-detail).
- **macOS 12 to 14: a socket serving both IPv4 and IPv6 may fragment
  towards an IPv4 peer.** A UDP socket opened on network `"udp"` with no
  IPv4 address (`":0"`) serves both families. On these versions the
  kernel accepts the "Don't Fragment" option but does not apply it to what
  such a socket sends to an IPv4 peer: a datagram too large is cut into
  pieces instead of being refused, and QUIC's search for a larger datagram
  can settle on a size the path does not carry whole. macOS 15 fixes the
  kernel. Until then, open one `"udp4"` and one `"udp6"` socket with a
  listener on each, or set `quic.Config.MaxDatagramSize` to 1200, which
  turns the search off. Read in the kernel's sources, not measured: CI has
  no macOS that old.

## The core

- **No `Sort`, `GroupBy` or `Materialize`** — on purpose. Each needs to see
  every value; you write `Collect` then the standard function, so that
  "everything is loaded" can be read in the code.
- **No `Buffer`** — on purpose. A buffer between two stages decouples
  nothing in a synchronous pull; `parallel.Async` is the operator that
  decouples, and it costs a goroutine, which is said.
- **A batch is valid only for the duration of the call.** That is not a
  limit, it is the rule that makes everything fast; it is repeated here
  because it is trap number one (see [Getting started](getting-started.md),
  rule 1).
- **Deduplication is local.** `distinct.By(n)` remembers only the last `n`
  keys — on purpose, because a global set over an infinite stream does not
  fit in memory.

## PostgreSQL

### What it connects to

- **Three servers.** PostgreSQL, Redis (or Valkey) and NATS JetStream have
  a connector; files are read as CSV and JSON Lines (`encoding/`). Other
  systems (MySQL, SQLite, Kafka, S3, Parquet…) have none: the
  next ones will be picked by demand, by what the batch model brings to
  each, and by whether they can be written without a dependency.
- **A fixed pool, without settings** — on purpose. `postgres.Pool` holds
  at most N connections, replaces a broken one and looks at an idle one
  before lending it; there is no idle timeout or lifetime, which are a
  deployment's tuning (ADR 0022). Batching still does with one connection what a pool does
  with many for reads by key.

### Authentication, types and certificates

- **Authentication**: SCRAM-SHA-256 (with channel binding over TLS, required
  or disabled by `Config.ChannelBinding`), cleartext password on explicit
  request, and `trust`. **`md5` is refused** — on purpose: the hash stored
  server-side is as good as the password, and PostgreSQL has deprecated it;
  the error message says what to change on the server. **GSSAPI, SSPI and
  Kerberos are not supported**: the connection closes with
  `ErrAuthUnsupported`. SCRAM-SHA-1 is not implemented (no PostgreSQL server
  offers it). The PBKDF2 iteration count and the salt length are bounded,
  adjustable through `Config.MinSCRAMIterations`, `MaxSCRAMIterations` and
  `MinSCRAMSaltLen`.
  Where this departs from RFC 5802 and RFC 4013, and why:
  [Authentication, in detail](../reference/protocol-positions.md#authentication-in-detail).
- **Types**: the [PostgreSQL reference's tables](../reference/postgres.md#the-codecs)
  says which has what; [the types not covered](postgres.md#the-types-not-covered)
  names every other built-in type, by family. Arrays of any shape, ranges,
  multiranges and composites go through the
  [generic containers](postgres.md#containers-arrays-ranges-composites).
  `hstore`, `citext`, `ltree` and `vector` go through their resolved OID
  ([`LookupType`](postgres.md#types-an-extension-creates)). **Missing**:
  PostGIS's types, left as EWKB bytes (a geometry library decodes them),
  pgvector's `halfvec` and `sparsevec`, and other extensions' types. Such
  a column arrives as raw binary bytes through `Row.Value`, or cast to
  `text` in the query; `aclitem` and `gtsvector`, which have no binary form,
  must be cast.
- **Certificates are yours.** The connector opens the connection with
  the recipe you give it: `DialTCP`, `DialTLS` (which performs the
  SSLRequest peculiar to PostgreSQL), `DialTLSDirect` (direct TLS, since
  PostgreSQL 17), or your own (a UNIX socket, a proxy). Which certificates to trust stays your decision,
  in the `tls.Config` you pass: see the
  [PostgreSQL guide](postgres.md#encrypting-the-connection).
- **An RSA-PSS signature whose salt is not the hash length is not
  verified** by `crypto/x509`, Go's standard library; libpq verifies it.
  It is OpenSSL's default when signing with PSS. A server certificate
  placed itself in `RootCAs` (self-signed, trusted as it stands) passes,
  and SCRAM-SHA-256-PLUS binding works: its signature is not checked. But
  if an authority signed the server's certificate or an intermediate that
  way, the TLS handshake fails before any authentication: re-sign with
  `-sigopt rsa_pss_saltlen:digest`.

### What it reads and writes

- **Notifications on a connection of their own, no notices.** `Listen`
  opens a connection that only listens and streams its notifications
  ([ADR 0024](../design/adr/0024-listen-notify.md)); a `LISTEN` run through
  `Exec` on an ordinary connection still has its notifications discarded.
  The server's notices (`RAISE NOTICE`, warnings) are discarded too.
- **No COPY TO STDOUT.** Only loading (`COPY ... FROM STDIN`) has an API;
  a `COPY ... TO STDOUT` fails with an error that says so. To read in bulk,
  `Query` on a `SELECT` already delivers batches.
- **Everything is read in binary, with no per-column text fallback.** A
  type with no binary send function (some extension types) fails the whole
  query; the workaround is in SQL: `column::text`.
- **Logical replication only, through `Replicate`.** `Params["replication"]`
  is refused before anything is sent, because `Query` and `Exec` cannot drive
  a replication connection; `Replicate` opens one and streams a slot's
  changes ([ADR 0023](../design/adr/0023-logical-replication.md)). Physical
  replication is not spoken, transactions arrive only once committed (no
  `streaming`), and the slot and publication are the caller's to create.
- **No automatic resumption of an interrupted COPY.** Delivery is
  at-least-once and idempotence is yours; a resumption watermark should
  live in your schema, not in the library.

### Bounds, and what is pushed down

- **A replication stream keeps at most 16,384 relations and 64 MiB of
  their description** — the table of the relations the server describes,
  their names and columns. Past either, `Replicate` returns `ErrProtocol`.
  A thousand tables of a hundred columns cost under 6 MiB. A publication of
  partitioned tables counts one relation a partition:
  `ReplicationConfig.MaxRelations` raises the count, up to 1,048,576, and
  the byte budget with it, 4 KiB a relation
  ([ADR 0023](../design/adr/0023-logical-replication.md)).
- **A message from the server is bounded at 64 MiB** — a row with all its
  values, a COPY chunk. Over it, the message is refused unread and the
  connection is broken (`ErrMessageTooLarge`, then `ErrConnBroken`).
  `Config.MaxMessageBytes` raises the bound, up to the 1 GiB PostgreSQL
  itself allows per field; the handshake keeps its own 64 KiB bound.
- **An outgoing message is bounded at 1 GiB less two bytes** — PostgreSQL's
  allocation limit, which nothing moves: in practice, a query parameter
  that large, or a SQL text. It is refused before a byte leaves
  (`ErrOutgoingTooLarge`), for a query, a `Tx.Pipeline` part or a
  statement alike, and the connection serves the next query. A larger
  value is split: PostgreSQL stores no field over 1 GiB anyway. A COPY
  batch larger than that leaves as several CopyData messages, which the
  protocol lets a client divide freely: nothing is refused.
- **A batch is bounded at 64 MiB of values** as well as at `BatchRows` rows.
  A batch whose values reach it is delivered with the row that crossed it,
  and the next row opens the next batch: nothing fails, the consumer sees
  more and smaller batches, and `Config.Logger` gets one warning per result.
  `QueryConfig.BatchBytes` sets it, up to 1 GiB; past it, or below zero, the
  query is refused. A single row wider than the bound travels alone, so
  memory per batch is the bound plus one row.
- **`pushdown` pushes the limit and the key bound, not a column set**:
  the SQL is the caller's, and its select list already says which columns
  travel. A column demand would come back with a source that can skip
  decoding a column on its own.

## Redis and NATS

- **One connection, no pool**, unlike PostgreSQL's `Pool`; Redis is spoken in
  RESP2. The guides have the rest: [Redis](redis.md), [NATS](nats.md).
- **No Redis Pub/Sub**: a connection pairs each command with one reply, so
  the commands that end that pairing — `SUBSCRIBE` and its pattern and
  shard forms, `MONITOR`, `HELLO 3`, `CLIENT REPLY OFF` — are refused
  before anything is sent. Streams read by a consumer group
  (`Conn.ReadGroup`) are the way this package receives what others write.
- **Every reply is bounded**: `MaxReplyBytes` (Redis, 64 MiB by default)
  and `MaxPayloadBytes` (NATS, 8 MiB by default); past it the connection is
  broken, the stream being in the middle of a reply. The Redis bound counts
  the bytes **on the wire**, not memory: once read, an array element takes a
  64-byte `Reply`, however short it was. The `$-1` of an `MGET` of absent
  keys (five bytes) so holds about thirteen times its size on the wire, the
  one-byte value of an `LRANGE` (seven) about nine times, and the shortest
  element there is, an empty simple string (three), about twenty-one times;
  a little more while the array grows. To bound a reply's memory, count
  twenty-five times the bound.
- **A batch is bounded** by `BatchEntries` (Redis, a consumer group) and
  `BatchMessages` (NATS); `Block` and `Expires` (one second by default) say
  how long a read waits, and so how long the stream takes to see its
  context end. On NATS the batch is bounded in messages **and** in bytes:
  each request tells the server how many bytes it may send, 64 MiB, or one
  message of `MaxPayloadBytes` with its subjects if that is more. A batch
  stops at whichever bound comes first, and a single message the connection
  would accept always fits; a larger one ends the stream with
  `nats.ErrTooLarge`. One exception: a consumer whose own configuration caps
  the bytes of a request (`max_bytes`) under the size of such a message is
  read without a bound in bytes, as the server allows, and its batch then
  holds up to `BatchMessages` times `MaxPayloadBytes`.
- **The rest of the wait** is bounded by the caller's context, as with
  PostgreSQL. That includes the wait for a connection another call holds:
  a call that gives up there has sent nothing, and the connection stays
  usable. A stream whose server stops answering in the middle of a read ends
  30 seconds after `Block` or `Expires`, the connection broken.

## Web and gateway

### Serving and authenticating

- **On the `net/http` path, no router and no adapter** — on purpose.
  `http.ServeMux` routes since Go 1.22; the handler stays short enough to read
  at a glance; an adapter would hide the status code and the encoding. Two
  wrappers exist, and neither picks the status or the encoding of an
  ordinary response: `web.Recover` turns a panic into an observed 500, and
  `web.TryHandler` a sentinel panic into the answer the caller writes. The
  `web/stream` path has its own router (`stream.NewRouter`), because
  `http.ServeMux` does not see a batch.
- **`net/httpstream` streams request bodies by default.** A body that did
  not arrive whole with its headers reaches the handler through
  `Request.Stream` as it comes, on the three protocols — on HTTP/3 when
  the QUIC windows cover a request's head, which those of
  `Config.QUICConfig` do; on smaller windows bodies arrive whole.
  `Config.BodyDelivery: BodyWhole` asks for the other contract, every body
  complete before its handler runs, bounded by `Config.MaxBodyBytes`
  (1 MiB). What is accepted is the same either way
  ([ADR 0009](../design/adr/0009-request-contract.md), article 4). A body a
  handler leaves unread costs the HTTP/1.1 connection, a `RST_STREAM` with
  `NO_ERROR` after the response on HTTP/2, a `STOP_SENDING` with
  `H3_NO_ERROR` on HTTP/3.
- **A streaming connection is bounded by its windows, not `MaxBodyBytes`**:
  `MaxConcurrentStreams` times `InitialWindowSize` on HTTP/2, times
  `InitialMaxStreamDataBidiRemote` on HTTP/3 — the figure to multiply by
  the connections a server accepts.
- **A streamed HTTP/2 response is bounded by `MaxWriteBufferBytes` and by
  the size of the producer's batches together.** The producer of a
  `Response.Stream` waits once `Advanced.MaxWriteBufferBytes` (64 KiB) of
  its bytes wait to be framed, cut into HTTP/2 frames, but the batch that
  crosses that line is taken whole. While the response lasts, its stream
  holds two buffers that take turns, each up to about twice the setting
  plus one batch. When it ends, the buffers larger than the setting or
  4 KiB, whichever is more, are let go; when the connection idles, those
  over 4 KiB. A producer that yields 10 MiB in one batch makes its stream
  hold about 20 MiB until its response ends: yield smaller batches.
- **Oversized headers do not always get a 431.** `MaxHeaderBytes`
  (32 KiB) applies twice on HTTP/2 and HTTP/3, where headers travel
  compressed: to the block as it arrives, then to the list once decoded. A
  decoded list over the bound gets a 431 on its stream, and the other
  requests go on. A block already over it before decoding is not decoded,
  and gets no 431: on HTTP/2 the connection closes, with every request it
  carries, because skipping a block would leave the two sides with
  different compression tables; on HTTP/3 the stream alone is cancelled
  (`H3_EXCESSIVE_LOAD`). The server announces the bound when the connection
  opens, so a client that honours it does not meet this case in practice. If
  legitimate requests do, raise `MaxHeaderBytes`.
- **Behind `stream.FromHTTP`, a read deadline does not interrupt a read
  already waiting.** `SetReadDeadline`, from `http.ResponseController`,
  fails the reads of the body begun after the deadline; a read already
  waiting for the client returns at the next bytes, or at the transport's
  `ReadTimeout` (10 s by default), which bounds every wait for a body.
  `net/http` interrupts the read. A handler that counts on a shorter bound
  needs a shorter `Config.ReadTimeout`, which holds for the whole server.
- **Two token verifiers provided**: HMAC (a symmetric signature with a
  shared secret) and public key (RSA, ECDSA, Ed25519) against keys the
  configuration holds. A provider's key document (JWKS) is not fetched:
  the keys are copied into `PublicKeyConfig.Keys`, and a rotation is a
  configuration change. The `Verifier` interface stays the extension point
  for anything else.
- **`ClaimAuthorizer` trusts the token.** It builds the permission from
  what the token says about itself; that is correct only if the issuer is
  your service. For an external identity provider, implement `Authorizer`
  against whatever knows the policy.

### The gateway

- **The gateway only amortises round trips.** Without a database or a
  remote service behind it, it costs more than it saves
  ([measured](../benchmarks.md#the-gateway-against-a-bounded-backend): one
  call every 3.7 µs at best, for nothing; 2026-10-22, one laptop). And under WSL2, a `Within` of
  500 µs is worth 1.11 ms.
- **`gateway.Partitions` is experimental**: the mechanism (grouping a batch
  by key) works and is tested, and its own cost is measured
  (`BenchmarkPartition*`, [benchmarks](../benchmarks.md)), but no measurement
  yet says when the round trips it saves pay for it.

### What the HTTP layer leaves out

- **No HTTP compression** (`Content-Encoding: gzip`…) — not yet, on either
  path. gzip and deflate will come from the standard library, zstd and
  brotli from a maintained module, once the measurement says what each
  brings.
- **Request trailers arrive apart from the headers** — identically over
  HTTP/1.1, 2 and 3: parsed, held to the same bounds as the headers
  (`MaxHeaders`, `MaxHeaderBytes`), refused when malformed, then handed to
  the handler through `Request.Trailers()` once the body has ended —
  before the handler is called for a whole body, once it has been read to
  its end for a streamed one — never merged into `Request.Headers`.
  A trailer is a field that arrived after the body (a checksum, a
  signature); RFC 9110 §6.5 keeps it apart because the request was
  already framed and routed by then, so nothing in the package reads it.
- **Preconditions, ranges and validators are the handler's.** Neither the
  transport nor `web/stream` reads the `If-*` fields (RFC 9110 §13.1),
  `Range` or `Content-Range` (§14); `RenderOpen` sets neither `ETag` nor
  `Last-Modified`; an `Expect` other than `100-continue` reaches the
  handler, with no 417 (§10.1.1, a MAY). The fields arrive untouched in
  `Request.Headers`, for the handler, which alone holds the representation.
  So a conditional GET gets a 200 instead of a 304, and a PUT carrying
  `Content-Range` that a handler ignores replaces the whole resource, where
  §14.5 says 400. In plain words: the transport delivers the letter, reading
  it is yours; with a state, set `ETag` or `Last-Modified` and answer the
  `If-*` fields; without one, refuse with 400 a PUT carrying `Content-Range`.
- **No CONNECT tunnel.** A CONNECT request is answered 501 by the transport
  on HTTP/1.1, 2 and 3 (RFC 9110 §9.3.6, §15.6.2) and never reaches the
  handler: this is an origin server, not a proxy, and the request has no
  shape a handler could serve — its target is a host and port, not a path.
  On HTTP/2 and HTTP/3 a CONNECT that carries `:scheme` or `:path`, or
  omits `:authority`, is malformed (RFC 9113 §8.5, RFC 9114 §4.4) and its
  stream is reset as such. On HTTP/1.1 the connection closes with the 501
  and nothing that follows the CONNECT is read (RFC 9931 §8): a client that
  already sent the tunnel's bytes does not see them read as a request. In
  plain words: a client that asks this server
  to open a connection to somewhere else is told, with a status, that the
  server does not do that; it is not told its request was wrong.
- **Misdirected requests are the handler's to answer.** An `https` request
  on a connection whose certificate does not cover its host must be refused
  (RFC 9110 §7.4), with a 421 when a client reused a connection for another
  name. The transport does not check it: it never sees the certificate
  (the caller sets up TLS, [ADR 0014](../design/adr/0014-tls-stays-in-front.md)),
  and clear text may come from a trusted gateway that ended TLS upstream,
  the case §7.4 sets apart. A handler can: `Request.TLS` holds the
  handshake's `ServerName` (nil in clear text), and a 421 goes out as it
  is. In plain words: if you serve several names on one address, compare
  `Host` with what your certificate covers and answer 421 to the rest.
- **The never-indexed bit is not carried.** An HTTP/2 or HTTP/3 client may
  mark a field as never to be indexed (RFC 7541 §6.2.3, RFC 9204 §4.5.4);
  `Header` keeps the name and the value only, and the bit is lost at
  decoding. The response encoders set it by name alone (`Set-Cookie`,
  `Authorization`, `Proxy-Authorization`) and never index anything: a
  response is safe to send, but a program that relays a field it received
  under another name cannot preserve the bit, which RFC 9204 §7.1.3 asks of
  an intermediary; the bit is to be carried when a relay is built on this
  origin server. In plain words: if you copy the headers you received toward another HTTP/2
  or HTTP/3 server, a secret the client had marked "do not compress" may
  leave compressed.
- **Unknown HTTP/3 elements are skipped, not counted.** A frame, a setting
  or a stream of an unknown type is ignored as RFC 9114 §9 requires, with
  no counter and no cap on their number (§10.5 asks to track their use).
  Measured (`TestH3UnknownControlFramesCostNothingHere`): a control stream fed GREASE frames, empty or a kilobyte each, leaves
  nothing in the carry buffer and allocates nothing per frame — they are
  skipped by counter, never buffered. A peer that sends them without end
  pays its own bandwidth, and the transport's flow control bounds it: credit
  is given back only as this side reads. What does cost something — field
  sections, request streams, cancellations — has a bound of its own
  (`MaxHeaderBytes`, the per-stream cap, the cancellation allowance); to
  revisit if a frame is measured to cost the processor disproportionately.
- **A QUIC server belongs behind ingress filtering.** A client that spoofs
  its source address can have a QUIC server send packets to an address of
  its choosing (request forgery, RFC 9000 §21.5). The server bounds what it
  sends before an address is validated, but the RFC asks that no QUIC
  server be deployed in a network without ingress filtering (BCP 38:
  dropping a packet whose source address cannot come from where it enters)
  that also holds poorly secured UDP services. That is the network's to
  provide, not the library's. In plain words: have your network drop
  spoofed source addresses before they reach the server.
- **A QUIC cancellation that arrives after everything was sent does not
  stop the resends** — on purpose. A peer that no longer wants a stream
  sends STOP_SENDING; once data still in flight is lost, RFC 9000 §3.5 says
  an endpoint SHOULD answer with RESET_STREAM rather than send that data
  again. Sluice does so while it holds the stream. Once the response has
  been sent to its end and the request read, the stream is forgotten: the
  cancellation is ignored, and what the network loses is sent again. The
  cost is bandwidth, at most what was in flight; the peer receives nothing
  wrong. Answering would take a record per closed stream, or a scan of the
  packets in flight at each cancellation, which a hostile peer could repeat
  at will; to revisit if a real peer shows these resends. In plain words:
  cancelling a download that has already left in full saves nothing.

## Experimental packages

The packages marked experimental leave the label only by meeting written
conditions, checkable one by one; they stay in the module
([ADR 0021](../design/adr/0021-net-quic-stays.md)). The conditions, and
where each package stands:
[Exit conditions](../reference/exit-conditions.md).
Symbols of stable packages carry the label too — HTTP/3's entry points
and `gateway.Partitions` — outside the compatibility promise until
their condition, on the same page, is met; [Experimental](experimental.md)
names them.

## Measurements: what is missing

- **No end-to-end measurement with a real remote client is published**:
  the network figures are on loopback, and the ETL bench simulates its I/O.
  The client exists — `comparison/loadgen`, in a process of its own,
  HTTP/1.1, HTTP/2 and HTTP/3 over TLS, every answer checked — but it has
  run on loopback only, and none of its figures is published.
- **No comparison with other languages**: it is framed and specified, but
  nothing is measured; its results will be published with their method,
  not before.
- **The figures are a laptop's under WSL2**, not a dedicated rig: read
  ratios, never absolutes ([Benchmarks](../benchmarks.md)).
- **The interop runner's two measurements, goodput and crosstraffic, are
  not run**: the weekly pass plays the cases, whose verdict gates the
  job, on a shared CI runner, whose throughput would be what those two
  measured rather than the server's. They wait for the dedicated machine
  the end-to-end measurement above waits for.

## What comes next

In this order: the end-to-end bench, the comparative study, streaming
compression, and the exit from experimental of what meets its conditions. The end-to-end bench and the comparative
study have their apparatus in `comparison/` (the study's server, one flag
per axis, and its load generator); what they lack is the campaign on the
machines the protocol names, and its results. `pushdown`,
`net/httpstream` and `web/stream` are out of the label; for the rest, each item needs a
written decision first.

## In detail

The longest limits are argued in full — how each was measured, and where the
library departs from a specification — in
[Protocol positions](../reference/protocol-positions.md): the platforms,
authentication, the PostgreSQL protocol, the interop runner, the datagram
size, the QUIC transport and TLS.
