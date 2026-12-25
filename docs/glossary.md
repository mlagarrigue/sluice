# Glossary

The terms that recur throughout the documents, one sentence each, grouped by
what they belong to; inside a group, in the order a newcomer meets them. A
term explained where it is used is not repeated here; a term used in several
places is.

## Streams and batches

- **Stream** — a sequence of batches of values, produced only when someone
  reads it. Two other senses meet it in the documents: in HTTP/2, HTTP/3
  and QUIC, one independent flow of bytes inside a connection, in HTTP
  most often one request and its response; in JetStream and in Redis, a
  named log of messages (entries, in Redis) the server keeps.
- **Batch** — a slice of values processed together; the unit of transport
  of the whole library.
- **Element** — one value of a stream; a batch carries several, and the
  library moves and hands over whole batches, never a lone element — even
  when the function given to `Map` or `Filter` looks at one at a time.
- **Borrowed** — said of a value that points into storage it does not own,
  most often its batch's (a `postgres.Row`, a message body), valid only
  until that storage is reused; an operator retains a copy of an element,
  not of what it borrows.
- **Operator** — a function that takes a stream and returns another
  (`Filter`, `Map`, a join).
- **Stage** — one step of a pipeline, written one of two ways: as an
  operator, over the whole stream, or as a function from one batch to the
  next, called once per batch — the native path's shape
  (`httpstream.Handler`, the `web/stream` stages).
- **Pipeline** — a chain of stages read as one: a stream and the operators
  applied to it, from a source to the terminal that makes it flow, or, on
  the native path, the stages called in turn on each batch of requests the
  server reads. Not Pipelining, further down, nor the `Pipeline` methods
  of `database/postgres` and `database/redis`, which send several queries
  or commands that way.
- **Pull / push** — in pull, the reader asks for the next batch; in push,
  the source sends it when it has it. Sluice is pull-based.
- **Back-pressure** — what slows a source down when the reader cannot keep
  up; in pull, it follows from the very shape of the type.
- **Terminal** — a function that consumes a stream rather than returning
  another (`Collect`, `Count`, `First`); it is what makes the stream flow,
  to its end or until it has enough.
- **Source, sink, provider, consumer** — two pairs for one picture: what a
  stream comes from is its source, what reads it to the end its sink, at a
  pipeline's ends as at a connector's; a connector is a provider when it
  produces batches and a consumer when it receives them (the JetStream
  consumer, further down, is something else). `Source`, the type,
  is a stream paired with the errors that cannot travel inside it (the
  connection refused, the final flush short), read with `Err` once the
  stream is consumed.
- **Replayable source** — a source that can be read again from its start
  and gives the same elements (a slice, a query run again); a socket
  cannot, and a stream over one is read once.

## The core and the packages around it

- **Coalesce** — the core operator that regroups small batches into full
  ones; it holds at most one batch.
- **Sparse batch** — a batch left nearly empty by a selective stage (a
  `Filter` that keeps one element in a hundred): the stages after it pay
  their fixed cost for few elements, which is what `Coalesce` repairs.
- **Split** — the core operator that routes each batch to one or more of
  several branches, as the function it is given chooses from the batch:
  to partition, to balance, or to broadcast.
- **Core** — the root package, `sluice`: `Stream`, `Batch`, and the
  functions that build, transform and consume a stream; it retains nothing
  beyond one batch between two batches, and everything else (joins,
  connectors, HTTP) is built on top of it without it knowing.
- **Periphery** — the packages that speak to an external system, grouped
  by that system as the standard library's are (`database/postgres`,
  `net/httpstream`, `web`); the core knows none of them.
- **Cross-cutting extension** — a package at the root of the module,
  neither the core nor an operator package (`join`, `window`, `parallel`,
  `distinct`), that serves pipelines whatever external system they speak
  to, and belongs to none (`diagnostics`, `gateway`, `probe`, `pushdown`,
  `phase`).

## Go, for a newcomer

- **Iterator** — in Go, a function that `for range` can walk; `iter.Seq` is
  its standard type.
- **yield** — the function an iterator calls to hand over a value; it
  returns false when the reader has stopped, and the iterator then stops
  too.
- **Coroutine** — a function that can pause and resume where it stopped;
  `iter.Pull` runs a stream as one, so a reader takes its batches one at a
  time.
- **Goroutine** — one of Go's lightweight threads; several run at once on
  the available cores.
- **Channel** — Go's typed pipe between goroutines (`chan T`): one sends a
  value, another receives it, and a channel of depth n holds up to n
  values before a sender has to wait.
- **Context** — Go's `context.Context`: what a call receives, first among
  its arguments, to learn that it should stop (cancelled by its caller, or
  past its deadline), and passes on to the calls it makes; it can also
  carry values that belong to one request (a user, a tenant).
- **Data race** — two goroutines touching the same memory at once, one of
  them writing, with nothing ordering them; Go's `-race` detector finds one
  when a test makes it happen.
- **Allocation** — reserving memory for a new value; expensive to repeat
  per element, which is what buffer reuse avoids.
- **`defer`** — Go's statement that runs a call when the surrounding
  function returns, whichever way it returns.
- **panic** — Go's way of stopping on an error that cannot be returned: the
  goroutine unwinds its calls, running each `defer`, and the program ends
  unless a deferred `recover` stops it.
- **Zero value** — what a Go variable or field holds when nothing was put in
  it: `0`, `""`, `false`, `nil`. The settings tables say, under "Zero", what
  a setting left that way means, most often a default.
- **Reflection** — a program reading the types and fields of its own values
  while it runs (Go's `reflect` package): one piece of code for every type,
  slower than code written for one.

## Bounds, errors and diagnostics

- **Bound** — the stated limit on what a piece of code may hold or accept
  (elements, bytes, streams); an operator that retains state must receive
  its bound as a parameter, for without one memory can grow without end.
- **Overflow policy (`Overflow`)** — what an operator does when its bound
  is reached: drop the oldest, the newest, or fail.
- **Sentinel** — an exported error value, always the same one
  (`ErrOverflow`, `postgres.ErrAuth`), that code finds with `errors.Is`
  rather than by reading a message. The core's and `parallel`'s are also
  raised by panic, for lack of another channel in an iterator, and `Try`
  converts them back.
- **Diagnostic** — what can be said about a value without stopping the
  stream: an error, a warning, where, for what reason.
- **Affordance** — the remedy attached at the same place as a diagnostic:
  what the client can do to fix it.
- **Probe** — a pair of counters set at a point of a pipeline (the `probe`
  package): how many batches and elements that point has let through, and,
  across a `parallel.Async`, which side is the slower. Not the *probe* side
  of a join, which is the other side from the build side. Nor QUIC's
  probe, a packet sent to learn something: whether what was sent arrived
  (the PTO's, further down), whether it reaches the peer, or how large a
  datagram it carries. Nor the probe of BBR, further down, a stretch in
  which the sender raises its rate to learn whether the path holds more.
- **Profile** — a record, sampled while a program runs, of where it
  spends something: a CPU profile names the functions that took the time,
  a mutex profile the code that held a lock others waited for. In the
  path benchmarks, a profile is also one emulated network path: a named
  set of the path's conditions, among them delay, loss, reordering, link
  rate and queue.
- **S1 … S14** — the fourteen verifiable security guarantees listed in the
  [Security section](design/architecture.md#security--verifiable-properties)
  of the architecture, which refers to them by number.

## Joins, windows and demand

- **Join** — pairing the elements of two streams that share a key.
- **Hash join** — the join that loads one side into a table in memory, by
  key, and looks each element of the other side up in it
  (`join.HashJoin`); the guides also call it the table join.
- **Build side** — in a table join, the side loaded entirely into memory;
  the other is the *probe* side.
- **Merge join** — the join that walks two streams sorted on the key side
  by side, advancing whichever is behind (`join.MergeJoin`); it keeps
  only the current run of equal keys.
- **Window** — a group of elements from one slice of time. In a transport
  the word means something else: how many bytes may be in flight before an
  acknowledgement or a credit lets more go.
- **Pane** — what a time window hands over: its elements, with the start and
  end of the slice of time they belong to.
- **Late element** — an element that arrives after the window it belongs
  to was handed over; the window's `Late` policy says whether it is
  stepped over or stops the stream.
- **Demand** — what a reader tells its source through `pushdown`: how much it
  still wants, and below which key nothing is wanted any more.
- **Gateway** — the package that groups simultaneous calls (one per HTTP
  request, say) into one batch, so that a pipeline answers them together.

## Time and long jobs

- **Event time** — the time an element says it happened, carried in the
  element, as opposed to the time it is processed; time windows group by
  it.
- **Watermark** — a mark of how far a stream has got: in event time, the
  point below which no more elements are expected; for a job, the position
  it records to resume from.
- **Idempotence** — the property of an operation that has the same effect
  done twice as done once; what makes a delivery that may repeat safe.
- **At-least-once** — a delivery guarantee: everything arrives, and after
  an interruption some of it may arrive twice, since what cannot be shown
  to have arrived is sent again; idempotence is what makes the repeat
  harmless.
- **Phase** — one step of a long job, whose state (running, done, failed)
  is kept in a store (the `phase` package); a job run again skips a
  finished phase only when its `Verify` check passes, and runs the rest.
- **Lease** — a long job's lock, held while it runs (`phase.Lease`): the
  job's record is read and written through it, so that a process that lost
  the lock (expired, taken over, its connection gone) cannot write.
- **Fingerprint** — a hash of what defines a long job's run (its name, its
  input, its logic version, the names of its phases), kept in the job's
  record: a run whose fingerprint differs from the record starts from
  zero instead of resuming. Not the fingerprint of a server's certificate
  that SCRAM's channel binding mixes into its proof.

## Databases

- **Connector** — the code that speaks an external system's protocol
  (PostgreSQL) to read it as a stream, or to write a stream into it.
- **Recipe (connection recipe)** — the function a connector's `Connect`
  takes in place of a socket, and that opens one (`DialTCP`, `DialTLS`
  or `DialTLSDirect` where the connector has one, or the caller's own);
  the PostgreSQL connector calls it again to cancel a statement, on a
  connection of its own.
- **Wire protocol** — the exact shape of the bytes exchanged with a server.
- **Driver** — the library that speaks a database server's wire protocol on
  a program's behalf, so that the program sends queries and reads results
  without writing the bytes itself.
- **Hydration** — filling a Go struct from a result row.
- **Transaction** — statements a database applies together or not at all:
  committed, all their changes stay; rolled back, none does. In
  PostgreSQL, a statement that fails inside one leaves it aborted: every
  later statement is refused until it ends or rolls back to a savepoint,
  the next entry, and committing it while aborted rolls it back.
- **Savepoint** — a mark inside a transaction to return to: rolling back to
  it undoes what followed, and the transaction carries on
  (`tx.Savepoint`, `tx.RollbackTo`).
- **Isolation level** — how much a transaction sees of the others running
  beside it: *read committed* (PostgreSQL's default: each statement sees
  what was committed before it began), *repeatable read*, *serializable*.
  `TxConfig.Isolation` chooses it.
- **Pool** — a bounded number of connections to a database, opened as
  calls need them and lent to the calls that need several at once
  (`postgres.Pool`); a connection that comes back broken or inside a
  transaction is closed, not lent again.
- **Pipelining** — sending several requests or protocol messages before
  waiting for any answer: `database/postgres` sends a batch's queries that
  way, `database/redis` a batch of commands in one write, and an HTTP/1.1
  client may send requests ahead on its connection.
- **ETL** — a job that extracts data from a source, transforms it and loads
  it elsewhere; the same chain of operators as a web request.
- **TVP** — table-valued parameter: SQL Server's way of passing a whole
  table as one query parameter.

## PostgreSQL

- **PostgreSQL** — the open-source relational database server that
  `database/postgres` speaks to directly, over its wire protocol, with
  neither `database/sql` nor a third-party driver in between.
- **OID** — the number PostgreSQL gives each type (and every other catalog
  object); a result describes its columns' types by OID.
- **Codec** — how one PostgreSQL type travels in binary (`pgtype.Codec`):
  its OID, the OID of its array, and the pair of functions that write and
  read one value.
- **SQLSTATE** — PostgreSQL's standard five-character error code
  (`23505`, a unique violation): what code compares, never the message.
- **Prepared statement** — a query PostgreSQL has parsed once and runs
  again with new parameters; the **plan** is how the server decides to read
  the tables, made anew at the first runs, then reused once a generic plan
  proves about as cheap.
- **Statement cache** — the prepared statements a connection keeps on the
  server, with their SQL text, so that a query run again is not parsed
  again; bounded once, when the connection is built
  (`Config.StatementCacheSize`), the least recently used closed past it.
- **COPY** — PostgreSQL's bulk transfer command: rows streamed in one
  operation rather than one statement each; `Conn.CopyFrom` returns a
  `Copier`, which opens one in binary per transaction and takes a batch
  at a time.
- **Advisory lock** — a lock the application names itself (a number),
  held by the PostgreSQL server for a session; it locks no row or table.
- **WAL** — PostgreSQL's write-ahead log: every change, written before the
  data files; logical replication reads it as a stream of changes.
- **LSN** — log sequence number: a position in the WAL, written like
  `0/16B3748`; logical replication resumes from one.
- **Logical replication** — PostgreSQL's stream of the committed changes of
  chosen tables (every insert, update, delete and truncate, in commit
  order), encoded by the `pgoutput` plugin, PostgreSQL's built-in output
  format, and read through a **replication slot**, the server object that
  remembers how far its reader has got and keeps the WAL until then;
  `postgres.Replication` reads it and tells the server what has been
  processed.
- **Publication** — the PostgreSQL object, made by `CREATE PUBLICATION`,
  that names the tables logical replication sends; like the slot, the
  caller creates it in SQL, and it outlives any connection.

## PostgreSQL's protocol

- **libpq** — PostgreSQL's own client library, written in C; what it does,
  and the names of its connection settings (`channel_binding`), are the
  reference other clients are described against. Not lib/pq, a Go driver.
- **SSLRequest** — the message by which a PostgreSQL client, on a plain
  socket, asks the server to switch to TLS; the server accepts or refuses,
  and only then does the TLS handshake begin (`DialTLS`).
- **Command tag** — the short word a PostgreSQL server returns when a
  statement completes (`UPDATE 3`), with the row count for the commands
  that have one.
- **ReadyForQuery** — the message by which a PostgreSQL server ends its
  answer to a query, or to several sent together: it is ready for the
  next, and says whether a transaction is open.
- **Sync** — the message that ends a run of requests sent together; the
  server answers it with ReadyForQuery, and after an error skips
  everything up to it.
- **NULL** — SQL's mark for no value: not any value, the empty one
  included; `-1` as a length on the wire.
- **CopyData** — the PostgreSQL message that carries the bytes of a COPY:
  a chunk of the rows, cut wherever its sender chose, not row by row.
- **LISTEN / NOTIFY** — PostgreSQL's built-in publish and subscribe: a
  session that runs `NOTIFY` sends a short text to every session that ran
  `LISTEN` on the same channel, once its transaction commits
  (`postgres.Listen` opens a connection that does only that); a *channel*
  there is a name the application chooses (`orders`), not a Go channel.

## Redis and NATS

- **Redis** — the in-memory key-value server that `database/redis` speaks
  to over one connection, sending a batch of commands in one write.
- **RESP2** — version 2 of the protocol Redis speaks: commands and replies
  written as short lines and strings preceded by their length.
- **Valkey** — the open-source fork of Redis; it speaks the same protocol,
  so `database/redis` connects to both.
- **NATS** — the messaging server whose client protocol `messaging/nats`
  speaks, over one connection.
- **Subject** — in NATS, the name a message is published on (`ORDERS.new`):
  a subscriber, or a JetStream stream, receives the messages whose subject
  matches the one it asked for.
- **JetStream** — the part of the NATS messaging server that keeps messages
  in *streams* and delivers one again until it is acknowledged.
- **Consumer, pull consumer** — in JetStream, the named object, kept by
  the server, through which one program or several read a stream: it
  remembers what was delivered and what was acknowledged (`nats.Consumer`
  reads through one). A pull consumer hands messages over only when a
  program asks for a batch of them, and the name also goes to the program
  that asks. In Redis, a **consumer group** plays the JetStream consumer's
  part, sharing a stream among several named readers, its consumers: each
  entry goes to one of them and stays pending with it until acknowledged.
  In the general sense, a consumer is whatever code reads a stream, and so
  sets its pace (a connector that receives batches is one, under Source);
  reading a JetStream consumer, a Redis group or a replication stream, it
  is also the code that acknowledges what it handled. In the design
  records, the guides and the benchmarks, a consumer is also an
  application or a module built on Sluice, outside this repository.
- **Acknowledgement** — what a receiver sends back about what it got; what
  it vouches for depends on who speaks. A transport's (QUIC's ACK): the
  bytes arrived, whatever becomes of them. A JetStream stream's, to a
  publisher: the message is stored. That of the code that handled a
  JetStream message, a Redis entry or a replicated change: it is
  processed and need not come again; until then the server keeps it
  pending and may deliver it again.

## Web and network

- **Round trip** — a question sent to a server and its answer; one network
  journey, often the dominant cost.
- **TCP** — the internet's connection transport: a stream of bytes
  delivered in order, what was lost sent again; HTTP/1.1, HTTP/2 and
  PostgreSQL run over it. A **TCP reset** is the segment (RST) by which
  one end aborts a TCP connection at once: the other end's next read or
  write fails, and what it had received but not yet read may be lost.
- **TLS** — the encryption layer HTTPS and QUIC run under; the handshake is
  where the two ends agree on keys and check certificates.
- **ALPN** — the TLS extension by which the two ends agree, during the
  handshake, on the protocol they will speak (`h2`, `http/1.1`, `h3`).
- **HelloRetryRequest** — the answer of a TLS server whose client's first
  message, the ClientHello, carries no **key share** (the client's half of
  a key exchange, sent with the ClientHello) for the key exchange group
  (the kind of exchange) it wants: the client starts again with a second
  ClientHello, one round trip later.
- **PSK** — pre-shared key: in TLS, a key both ends hold before the
  handshake begins; the one a session ticket, further down, leaves a
  client is what a later connection resumes with. The **binder** is the
  proof, in the ClientHello, that the client holds the PSK it offers.
- **HTTP** — the web's protocol of requests and responses, in three versions
  that Sluice serves natively: **HTTP/1.1** (RFC 9112), text over a TCP
  connection, its requests answered in turn; **HTTP/2** (RFC 9113), binary
  frames carrying many requests at once on one TCP connection; **HTTP/3**
  (RFC 9114), the same over QUIC.
- **Preface** — the fixed string an HTTP/2 client sends before anything
  else (RFC 9113 §3.4, `httpstream.Preface`), chosen to be invalid
  HTTP/1.1, so that a server that speaks both cannot mistake one for the
  other. A client that sends it on a connection where no ALPN chose the
  protocol speaks HTTP/2 by **prior knowledge**.
- **Keep-alive** — keeping an HTTP connection open after a response, so
  that the next request reuses it instead of opening another. Not the
  keepalive of a transport or of a replication stream, a message sent
  only so that a silent connection is not taken for dead.
- **Envoy, nginx** — two reverse proxies: servers that take the clients'
  connections and pass their requests on to the service behind them, often
  ending TLS on the way.
- **File descriptor** — the number the operating system gives an open file
  or socket; a process has a limited supply.
- **CDN** — content delivery network: servers in front of a service that
  answer from a copy near the client.

## Requests and handlers

- **Handler** — the code that answers requests, in two shapes: a `net/http`
  handler answers one request; an `httpstream.Handler` answers a batch of
  requests with a batch of responses, the nth answering the nth.
- **Request path** — one of Sluice's two ways to serve HTTP: the
  **`net/http` path**, behind Go's `net/http` server, through `web` and
  `gateway`; or the **native path**, with `net/httpstream`, which serves
  HTTP itself and hands each batch of requests to an
  `httpstream.Handler`.
- **Router** — what matches a request against a table of routes, by its
  method and its path, to find the code that answers it (`stream.Router`).
  Not a network router, the machine that passes packets from one link to
  the next.
- **Wildcard** — a segment of a route pattern written `{order}`, which
  matches one non-empty segment of the path at that place; `PathInt64`
  reads it.
- **Producer** — the code that produces a stream's batches, as against the
  consumer that reads them; for a streamed response, the function that
  supplies the body's batches as the transport asks for them.
- **Parser** — the code that reads bytes from the network and makes
  something of them (a request, a packet); where hostile input does its
  damage, so it is written once and bounded everywhere.
- **origin-form, absolute-form** — two of the four shapes of an HTTP/1.1
  request's target (RFC 9112 §3.2): origin-form is the path alone
  (`GET /path`), what a client sends a server; absolute-form the whole URL
  (`GET http://host/path`), what a client sends a proxy.
- **Percent-decoding** — turning the `%XX` escapes of a URL back into the
  bytes they stand for (`%2F` into `/`).
- **Realm** — the name a 401 gives the protected space in its
  `WWW-Authenticate` field (`realm="orders"`), so that a client knows which
  credentials to send.

## HTTP/2, HTTP/3 and QUIC

- **QUIC** — the transport over UDP that HTTP/3 runs on (RFC 9000):
  encrypted, with several independent streams per connection.
- **Multiplexing** — carrying several requests or streams on one connection
  at once, their frames interleaved, so that none waits for the one
  before; HTTP/2, HTTP/3 and QUIC multiplex, where HTTP/1.1 at most
  pipelines.
- **Frame** — the unit HTTP/2, HTTP/3 and QUIC cut their bytes into, each
  with a type (DATA, HEADERS, ACK). In HTTP/2, `END_STREAM` is the flag by
  which a sender ends its side of a stream, and `CONTINUATION` the frame
  that carries the rest of a header block too large for one.
- **Pseudo-header** — one of the fields, their names beginning with a
  colon, in which HTTP/2 and HTTP/3 carry what HTTP/1.1 writes on its
  first line, in its `Host` field or leaves to the connection: `:method`,
  `:scheme`, `:authority` and `:path` for a request, `:status` for a
  response.
- **Control stream** — in HTTP/3, the stream each end opens for the
  connection itself rather than for a request: its SETTINGS and its
  GOAWAY travel there.
- **Transport parameters** — the settings each QUIC endpoint announces in
  its handshake (RFC 9000 §18): the credit it grants, how many streams the
  peer may open, how long an idle connection lives.
- **HPACK** — HTTP/2's header compression (RFC 7541): each side keeps a
  table of the fields already sent, and later sends an index in place of
  the field; a static table of common fields is there from the start, and
  a Huffman code shortens the text sent in full.
- **QPACK** — HTTP/3's header compression (RFC 9204): HPACK redone for
  streams that may arrive out of order.
- **AEAD** — authenticated encryption with associated data: a cipher that
  encrypts a message and proves that neither it nor the clear bytes sent
  beside it were changed (AES-GCM, ChaCha20-Poly1305); TLS 1.3 and QUIC
  protect every record or packet with one.
- **Key update** — changing a QUIC connection's encryption keys in the
  middle of the connection (RFC 9001 §6); either end may start one, and an
  end must before its cipher's packet budget runs out.
- **Stateless reset** — what a QUIC endpoint sends for a connection it no
  longer knows (RFC 9000 §10.3): a packet carrying a token the peer learnt
  earlier, so that the peer closes at once instead of waiting for its
  timeout.
- **GREASE** — values a protocol reserves to be sent at random, so that a
  peer that chokes on unknown values is found before a real extension
  needs them.

## The life of a connection

- **Peer** — the other end of a connection, seen from the end being
  described: a server's peer is its client, a client's its server. Also
  said of another implementation Sluice is tested against (quic-go, curl),
  which plays that other end.
- **Handshake** — the opening exchange of a connection, before it carries
  any application data: the two ends agree on how they will speak, and
  most often check who the other is. TLS's agrees on keys and checks
  certificates, and QUIC's carries it; PostgreSQL's is the startup
  message and the authentication that follows.
- **Connection ID (connection identifier)** — the label a QUIC packet
  carries to name its connection: each end chooses the ones its peer must
  put on the packets it sends, and a server finds a datagram's connection
  by that label, not by the address it came from — which is what lets a
  connection outlive a change of address.
- **Retry** — the QUIC packet a server may answer a client's first packet
  with, before any handshake, to make the client prove its address: it
  carries a token, and the client starts again with that token in its
  first packet, one round trip later (`ListenerConfig.AlwaysRetry` asks
  it of every client).
- **Address validation** — a QUIC server's check that a client really
  receives at the address its packets come from, made by the handshake or
  by a Retry. Until it holds, the server sends no more than a fixed
  multiple of what it received, the **amplification limit**, so that a
  forged address cannot turn it against a victim. **Path validation** is
  the same check on a new path, by a PATH_CHALLENGE the peer must echo.
- **Session ticket** — what a TLS server hands a client after a handshake,
  so that a later connection resumes the session instead of starting
  anew; 0-RTT needs one.
- **0-RTT** — early data: on a resumed connection, a client may send its
  first request with its first packet, before the handshake ends; a third
  party can replay it, so only a request a duplicate does not hurt should
  be acted on before the handshake ends; `httpstream.Config.EarlyData`
  says which, and the others wait for it.
- **1-RTT** — the keys a QUIC handshake ends with, and the packets they
  protect: all that follows the handshake travels in them. The name says
  when a client can first use them, one round trip after its first packet;
  a connection whose 0-RTT data is refused most often carries on in
  1-RTT, where what was sent early has to be sent again.
- **Short header** — the compact header of QUIC's 1-RTT packets: a
  connection ID, a packet number, and neither version nor length. The
  packets of the handshake carry the long one.
- **Preferred address** — another address a QUIC server announces in its
  transport parameters, for the client to move the connection to once the
  handshake is over (RFC 9000 §9.6).
- **Drain** — to finish what is already there and take nothing new: a
  server that shuts down drains its connections, taking no new request
  and letting those in flight finish (the **normal stop**, `Shutdown`),
  and cutting what remains only when the wait it was given runs out (the
  **forced stop**, `Close`). To drain a source, a result or a body is to
  read what is left of it to the end, often only to discard it. Not QUIC's
  *draining* state, where a connection its peer has closed sends nothing
  more and only waits for late packets to pass.
- **Closing period** — the time a closed QUIC connection still lasts
  (RFC 9000 §10.2): in the closing state it answers late packets with its
  CONNECTION_CLOSE again; in the draining state, its peer having closed,
  it sends nothing.

## Frames

- **HEADERS, DATA** — the two HTTP/2 and HTTP/3 frames a request or a
  response is made of: HEADERS carries its header block, compressed by
  HPACK or QPACK (a request's method and path, a response's status, and
  their fields); DATA the bytes of its body.
- **Trailers** — the fields a request or a response sends after its body
  (a checksum, a final status): in HTTP/2 and HTTP/3 a second HEADERS
  frame, after the last DATA; in HTTP/1.1 the lines after the last chunk.
- **SETTINGS** — the HTTP/2 and HTTP/3 frame each end sends first (in
  HTTP/3, first on its control stream), to announce its own limits for
  the connection (how large a header list; in HTTP/2, how many streams at
  once); they describe their sender, and nothing in them is negotiated.
- **RST_STREAM** — the HTTP/2 frame that ends one stream, and only it,
  without closing the connection; HTTP/3 has no such frame and uses
  QUIC's RESET_STREAM, by which the sending end abandons a stream, and
  STOP_SENDING, by which the receiving end asks it to.
- **GOAWAY** — the HTTP/2 and HTTP/3 frame that says the connection takes
  no new request; those in flight finish.
- **PING** — the HTTP/2 and QUIC frame that only makes the peer answer (in
  HTTP/2 with a PING echoing its eight bytes, in QUIC by acknowledging its
  packet): its sender learns that the connection still lives, and how long
  a round trip takes. Not the `PING` command of Redis, nor the `PING` a
  NATS client sends to make the server answer `PONG`.
- **Flow control** — a receiver's limit on how much its peer may send
  (bytes on the connection or on one stream, or streams opened), raised by
  granting **credit**: in Sluice's HTTP servers, a stream's as its body is
  consumed, the connection's as data arrives.

## QUIC frames

- **ACK** — the QUIC frame by which a receiver acknowledges the packets it
  has received, by ranges of packet numbers; data whose packet is not
  acknowledged in time is sent again. It also carries the **ACK delay**,
  how long the receiver held back the acknowledgement of the
  highest-numbered of those packets, which the sender takes out of its
  measure of the round trip; the transport parameter `max_ack_delay` is
  the longest an endpoint means to hold one back.
- **CRYPTO** — the QUIC frame that carries the TLS handshake's messages, in
  an ordered flow of its own, outside any stream.
- **PADDING** — the QUIC frame that carries nothing and only makes its
  packet larger.
- **MAX_DATA** — the QUIC frame that raises the connection's credit: how
  many bytes the peer may send, all streams together.
- **MAX_STREAM_DATA** — the QUIC frame that raises one stream's credit: how
  many bytes the peer may send on it.
- **MAX_STREAMS** — the QUIC frame that raises how many streams the peer may
  open.
- **STOP_SENDING** — the QUIC frame by which a receiver asks the peer to
  stop sending on one stream; the peer answers with RESET_STREAM.
- **NEW_CONNECTION_ID** — the QUIC frame that hands the peer a fresh
  connection ID to keep in reserve: the peer puts it on its packets in
  place of the current one when the connection migrates, for instance.
- **PATH_CHALLENGE, PATH_RESPONSE** — the QUIC frame that checks a path
  reaches the peer, and the peer's answer echoing its data.
- **CONNECTION_CLOSE** — the QUIC frame that closes the whole connection
  at once, with an error code and a reason.

## The network path

- **RTT** — round-trip time: how long a packet takes to reach the peer and
  its answer to come back.
- **Loopback** — the network interface by which a machine talks to itself
  (`127.0.0.1`, `::1`): its packets never reach a wire, so a benchmark over
  it measures the software and none of the network.
- **UDP** — the internet's datagram transport (RFC 768): each packet
  travels alone, with no connection, order or retransmission; QUIC builds
  those on top of it.
- **Datagram** — one UDP packet, sent and received whole; a QUIC endpoint
  puts one or more QUIC packets in each.
- **MTU** — the largest packet a link carries in one piece; a datagram
  larger than the path's MTU is fragmented or dropped.
- **Don't Fragment (DF)** — the IPv4 header bit, set through a socket
  option, that forbids routers to fragment a packet: one larger than the
  path's MTU is dropped instead, which lets a sender search that MTU.
- **DPLPMTUD** — Datagram Packetization Layer Path MTU Discovery
  (RFC 8899): a sender's own search for the path's MTU, by probe packets
  larger than what it knows the path to carry, a size being adopted once
  its probe is acknowledged.
- **NAT** — network address translation: a router that rewrites the
  address and port of outgoing packets; a mobile network's changes them
  without warning. QUIC follows such a change, or a client's own move to
  another address, as a **connection migration**: the connection carries
  on from the new address while it checks that path.
- **AQM** — active queue management: a router that marks or drops packets
  before its queue is full, so that senders slow down early.
- **ECN** — Explicit Congestion Notification: a router marks a packet
  instead of dropping it when its queue grows, and the receiver reports
  the marks back.
- **Goodput** — the bytes a receiver got per second of a transfer: what
  was delivered, not what was put on the wire, where a byte sent twice
  counts twice.

## Loss and congestion

- **Loss recovery** — the part of a transport that decides a packet is
  lost, from the acknowledgement of packets sent after it or from the
  time gone by, and sends its data again (for QUIC, RFC 9002).
- **Ack-eliciting** — said of a QUIC packet its receiver must acknowledge:
  one that carries any frame other than ACK, PADDING and
  CONNECTION_CLOSE.
- **PTO (probe timeout)** — the timer QUIC's loss recovery arms while
  something it sent awaits its acknowledgement: when it expires, the
  sender sends a probe to draw one, and counts nothing as lost yet.
- **Congestion controller** — the part of a transport that decides how much
  to send before an acknowledgement comes back, from what the path lets
  through. NewReno and CUBIC read losses; BBR measures rate and delay.
- **Slow start** — the beginning of a connection's sending, where the
  congestion controller doubles its window every round trip until a loss or
  a sign of queueing ends it.
- **HyStart++** — a way to leave slow start early (RFC 9406), when the
  round trip starts to grow, before losses would have ended it.
- **Reno, NewReno** — the classic congestion controller: the window grows by
  one datagram per round trip and halves on each loss episode; NewReno
  (RFC 9002 §7) is the form QUIC describes, and `net/quic`'s default.
- **CUBIC** — a congestion controller (RFC 9438): after a loss its window
  shrinks less than Reno's, then grows back along a cubic curve, flat near
  the size the loss happened at and steep away from it.
- **BBR** — a congestion controller that keeps a model of the path, the
  highest delivery rate and the lowest round trip seen recently, and sends
  at that pace, reading a loss as a sign of how much the path holds rather
  than as the signal to back off.
- **Persistent congestion** — what a QUIC sender concludes when all it
  sent over a long enough stretch was lost (RFC 9002 §7.6): the
  congestion controller brings its window down to the minimum.

## Identity and credentials

- **Principal** — who a request is, as authentication established it.
- **Grant** — what a principal may see, as authorisation established it:
  the tenant, which becomes part of the key requests are batched by, and
  any other dimension that bounds the request.
- **JWT** — JSON Web Token: a signed token carrying claims, sent as a
  bearer credential; `web` verifies those signed with HMAC or a public key.
- **Claims** — the statements a token makes about its holder: who (`sub`),
  for which service (`aud`), until when (`exp`), and any the issuer adds.
- **Identity provider** — a service outside yours that authenticates users
  and issues their tokens (an OpenID Connect service), signing them with
  a private key only it holds. It publishes the public keys that verify
  them, often as a JSON document called a **JWKS** (JSON Web Key Set).
- **Dimension** — an axis on which a grant permits values (`region`), set
  by the `Authorizer`, from a claim or elsewhere;
  `grant.Allows("region", "eu")` asks one.
- **HMAC** — a signature computed with a secret key both sides hold; a
  verifier with the key checks that a token was signed with it.
- **PBKDF2** — a function that derives a key from a password slowly, by
  hashing it many times over; SCRAM uses it, and the iteration count is
  what makes guessing costly.
- **Tenant** — one customer of a service shared by several, whose data must
  stay apart from the others'.
- **Row-level security** — PostgreSQL's policies that decide which rows a
  session may see, from that session's settings (`SET LOCAL app.tenant_id`).
- **SCRAM** — the password authentication PostgreSQL asks for by default
  (SCRAM-SHA-256): the password never crosses the network, and with
  *channel binding* the exchange is tied to the TLS connection it runs in.
- **SASLprep** — the normalisation a password goes through before SCRAM
  hashes it (RFC 4013): Unicode's NFKC form, so that two spellings of one
  Unicode character give the same key, then a check for the characters
  the RFC prohibits.

## Modules, versions and compatibility

- **Module** — in Go, a tree of packages versioned together under one
  `go.mod` file, which names its import path and the modules it requires.
- **Nested module** — a module in a subdirectory of the repository, with a
  `go.mod` of its own: the root module never depends on it, and it is not
  published (`benchmarks/`, `interop/`).
- **godoc** — the documentation Go builds from the comment written above a
  package or an exported identifier, read on pkg.go.dev or with `go doc`;
  "the godoc of `Dial`" is that comment. It is Sluice's API reference.
- **SemVer** — semantic versioning: major.minor.patch, where a major
  version may break what the previous offered; in v0, a minor one may.
- **Compatibility promise** — what Sluice commits to from v1 until v2
  (ADR 0020): every exported identifier of a stable package, but those
  its documentation marks experimental, keeps its name, its shape and the
  behavior its documentation describes, and the strings a client compares
  (diagnostic codes, message identifiers, the JSON field names of
  `Report`, `Problem` and `Remedy`) do not change.
- **Stable package** — a package of the root module under the
  compatibility promise: one that is neither experimental, nor `internal`,
  nor under `example/`.
- **Experimental** — said of a package or a symbol whose documentation
  carries the label: outside the compatibility promise: its code is
  tested and measured, but nothing promises it keeps its shape; its
  **exit conditions**, checkable one by one, are what it must prove to
  enter the promise.
- **Supported** — said of a package: it is a stable package, the opposite
  of experimental. Said of anything else, the word keeps its everyday
  sense.

## The project's own words

- **Nanoseconds per element (ns/element)** — the unit of the core's
  measurements: every figure is given as a multiple of the ceiling, what
  a native `for range` loop costs, and a core operator's per-stage budget
  is stated in it.
- **Throughput** — how much work passes per unit of time, in bytes or
  requests per second, as against the latency of one.
- **Hot path** — the code that runs once per unit of work (an element, a
  packet, a request), so that its cost is multiplied by their number.
- **Sign test** — the statistical test behind a benchmark's verdict: over
  paired rounds that run the two sides in turn (the code before a change
  and the code after it, or two libraries), did one side win enough
  rounds that chance no longer explains it? It assumes nothing about the
  noise.
- **p50, p99** — percentiles of a measured delay: the delay under which
  50% or 99% of the requests fall. The p50 is the median; the p99 shows
  the slow requests a mean hides.
- **Comparison study** — the measured confrontation of Sluice with other
  server stacks, each serving the same scenarios; what it runs lives
  under `comparison/`.
- **0dep** — "zero dependencies": the standard library and the modules
  recorded in ADR 0002 (today all from `golang.org/x`); nothing enters
  unrecorded.
- **ADR** — Architecture Decision Record: one structural decision, its
  problem, the decision and why, in [design/adr](design/adr/).
- **Responder** — in a multiplexed connection, the part between the reader
  of the socket and its writer that frames, in order, the responses the
  calls return; HTTP/3 has none.
- **JSON Lines** — a text format with one JSON value per line, read and
  written a value at a time.
- **Fuzzing** — feeding code, a parser most often, masses of generated
  inputs, mutated from a corpus, the sample inputs it starts from, to find
  one that makes it crash, loop or answer wrongly; Go runs it with
  `go test -fuzz`, and CI runs it each night.
- **CVE** — the public identifier of a known vulnerability
  (CVE-2023-44487, HTTP/2's "rapid reset"); a bound cited with its CVE says
  which attack it stops.

## Tools and other implementations

- **h2spec** — a public test suite that sends an HTTP/2 server the cases of
  the HTTP/2 specification and checks each answer.
- **h3spec** — a public test suite that sends an HTTP/3 and QUIC server
  the cases of their RFCs and checks each answer.
- **Interop runner (QUIC Interop Runner)** — the public test suite that
  pairs QUIC implementations two by two, one as the client and the other
  as the server, across a simulated network, and judges each test case (a
  handshake, a transfer, a migration) succeeded, failed or unsupported.
- **quic-go** — another implementation of QUIC and HTTP/3 written in Go,
  which shares no code with Sluice: the interoperability tests play the
  two against each other, and the HTTP/3 benchmarks drive Sluice's server
  with its client.
- **curl** — the command-line HTTP client; the interoperability tests drive
  Sluice's HTTP/1.1, HTTP/2 and HTTP/3 servers with it.
- **pgx** — a widely used PostgreSQL driver written in Go, with its own
  connection pool; Sluice does not build on it: it is the reference
  Sluice's benchmarks measure the connector against (lib/pq, and pgx behind
  `database/sql`, appear on a few rows).
- **WSL** — Windows Subsystem for Linux: the part of Windows that runs
  Linux programs beside it, on a real Linux kernel since its version 2
  (WSL2). On Windows the scripts need it, and several published figures
  were measured under it.
- **CI** — continuous integration: what a service runs on its own (the
  build, the tests, the checks) when code is pushed or proposed, or at
  set times, on a machine that is not its author's; the machine that runs
  a job is its runner.
- **Dependabot** — GitHub's service that watches a repository's
  dependencies and opens a pull request to update one: a security update
  when an advisory names it, a version update when a newer version
  appears.
- **govulncheck** — the Go team's tool that checks a module's code against
  the public Go vulnerability database and fails only on a vulnerability
  the code reaches; one it never reaches, in a package it imports or a
  module it requires, is mentioned without failing the check.
