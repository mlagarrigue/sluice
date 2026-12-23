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
  of the whole library, a thousand by default.
- **Element** — one value of a stream; a batch carries several, and the
  library moves and hands over whole batches, never a lone element — even
  when the function given to `Map` or `Filter` looks at one at a time.
- **Operator** — a function that takes a stream and returns another
  (`Filter`, `Map`, a join).
- **Stage** — one step of a pipeline, written one of two ways: as an
  operator, over the whole stream, or as a function from one batch to the
  next, called once per batch — the web path's shape (`httpstream.Handler`,
  the `web/stream` stages).
- **Pull / push** — in pull, the reader asks for the next batch; in push,
  the source sends it when it has it. Sluice is pull-based.
- **Back-pressure** — what slows a source down when the reader cannot keep
  up; in pull, it follows from the very shape of the type.
- **Terminal** — a function that reads a stream to its end and returns a
  result (`Collect`, `Count`); it is what makes the stream flow.
- **Source, sink, provider, consumer** — two pairs for one picture: what a
  stream comes from is its source, what reads it to the end its sink, at a
  pipeline's ends as at a connector's; a connector is a provider when it
  produces batches and a consumer when it receives them (the JetStream
  consumer, further down, is something else). `Source`, the type,
  is a stream paired with the errors that cannot travel inside it (the
  connection refused, the final flush short), read with `Err` once the
  stream is consumed.
- **Coalesce** — the core operator that regroups small batches into full
  ones; it holds at most one batch.
- **Split** — the core operator that routes each batch to one or more of
  several branches, as the function it is given chooses from the batch:
  to partition, to balance, or to broadcast.
- **Core** — the root package, `sluice`: `Stream`, `Batch`, and the
  functions that build, transform and consume a stream; it retains nothing
  beyond one batch between two batches, and everything else (joins,
  connectors, HTTP) is built on top of it without it knowing.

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
  past its deadline), and passes on to the calls it makes.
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
  rather than by reading a message. The core's are also raised by panic,
  for lack of another channel in an iterator, and `Try` converts them back.
- **Diagnostic** — what can be said about a value without stopping the
  stream: an error, a warning, where, for what reason.
- **Affordance** — the remedy attached at the same place as a diagnostic:
  what the client can do to fix it.
- **Probe** — a pair of counters set at a point of a pipeline (the `probe`
  package): how many batches and elements that point has let through, and,
  across a `parallel.Async`, which side is the slower. Not the *probe* side
  of a join, which is the other side from the build side.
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
- **Build side** — in a table join, the side loaded entirely into memory;
  the other is the *probe* side.
- **Window** — a group of elements from one slice of time. In a transport
  the word means something else: how many bytes may be in flight before an
  acknowledgement or a credit lets more go.
- **Pane** — what a time window hands over: its elements, with the start and
  end of the slice of time they belong to.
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
- **Phase** — one step of a long job, recorded in a store once it finishes
  (the `phase` package); a job run again skips a finished phase only when
  its `Verify` check passes, and runs the rest.
- **Lease** — a long job's lock, held while it runs (`phase.Lease`): the
  job's record is read and written through it, so that a process that lost
  the lock (expired, taken over, its connection gone) cannot write.

## Databases

- **Connector** — the code that speaks an external system's protocol
  (PostgreSQL) to read it as a stream, or to write a stream into it.
- **Wire protocol** — the exact shape of the bytes exchanged with a server.
- **Hydration** — filling a Go struct from a result row.
- **Transaction** — statements a database applies together or not at all:
  committed, all their changes stay; rolled back, none does.
- **Savepoint** — a mark inside a transaction to return to: rolling back to
  it undoes what followed, and the transaction carries on
  (`tx.Savepoint`, `tx.RollbackTo`).
- **Isolation level** — how much a transaction sees of the others running
  beside it: *read committed* (PostgreSQL's default: each statement sees
  what was committed before it began), *repeatable read*, *serializable*.
  `TxConfig.Isolation` chooses it.
- **Pool** — a fixed number of open connections to a database, lent to the
  calls that need several at once (`postgres.Pool`); a connection that
  comes back inside a transaction is closed, not lent again.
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
  `database/postgres` speaks to directly, over its wire protocol: it is
  its own driver, with neither `database/sql` nor a third-party driver in
  between.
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
  operation rather than one statement each; `Conn.CopyFrom` sends a batch
  at a time, in binary.
- **Advisory lock** — a lock the application names itself (a number),
  held by the PostgreSQL server for a session; it locks no row or table.
- **WAL** — PostgreSQL's write-ahead log: every change, written before the
  data files; logical replication reads it as a stream of changes.
- **LSN** — log sequence number: a position in the WAL, written like
  `0/16B3748`; logical replication resumes from one.
- **Logical replication** — PostgreSQL's stream of the committed changes of
  chosen tables (every insert, update, delete and truncate, in commit
  order), read through a **replication slot**, the server object that
  remembers how far its reader has got and keeps the WAL until then;
  `postgres.Replication` reads it and tells the server what has been
  processed.
- **Publication** — the PostgreSQL object, made by `CREATE PUBLICATION`,
  that names the tables logical replication sends; like the slot, the
  caller creates it in SQL, and it outlives any connection.

## Redis and NATS

- **Redis** — the in-memory key-value server that `database/redis` speaks
  to over one connection, sending a batch of commands in one write.
- **RESP2** — version 2 of the protocol Redis speaks: commands and replies
  written as short lines and strings preceded by their length.
- **Valkey** — the open-source fork of Redis; it speaks the same protocol,
  so `database/redis` connects to both.
- **NATS** — the messaging server whose client protocol `messaging/nats`
  speaks, over one connection.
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
  records and the benchmarks, a consumer is also an application or a
  module built on Sluice, outside this repository.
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
- **TLS** — the encryption layer HTTPS and QUIC run under; the handshake is
  where the two ends agree on keys and check certificates.
- **ALPN** — the TLS extension by which the two ends agree, during the
  handshake, on the protocol they will speak (`h2`, `http/1.1`, `h3`).
- **HTTP** — the web's protocol of requests and responses, in three versions
  that Sluice serves natively: **HTTP/1.1** (RFC 9112), text over a TCP
  connection, its requests answered in turn; **HTTP/2** (RFC 9113), binary
  frames carrying many requests at once on one TCP connection; **HTTP/3**
  (RFC 9114), the same over QUIC.
- **Handler** — the code that answers requests, in two shapes: a `net/http`
  handler answers one request; an `httpstream.Handler` answers a batch of
  requests with a batch of responses, the nth answering the nth.
- **Parser** — the code that reads bytes from the network and makes
  something of them (a request, a packet); where hostile input does its
  damage, so it is written once and bounded everywhere.
- **origin-form, absolute-form** — two of the four shapes of an HTTP/1.1
  request's target (RFC 9112 §3.2): origin-form is the path alone
  (`GET /path`), what a client sends a server; absolute-form the whole URL
  (`GET http://host/path`), what a client sends a proxy.
- **Realm** — the name a 401 gives the protected space in its
  `WWW-Authenticate` field (`realm="orders"`), so that a client knows which
  credentials to send.
- **Wildcard** — a segment of a route pattern written `{order}`, which
  matches any value of the path at that place; `PathInt64` reads it.
- **Envoy, nginx** — two reverse proxies: servers that take the clients'
  connections and pass their requests on to the service behind them, often
  ending TLS on the way.
- **File descriptor** — the number the operating system gives an open file
  or socket; a process has a limited supply.
- **CDN** — content delivery network: servers in front of a service that
  answer from a copy near the client.

## HTTP/2, HTTP/3 and QUIC

- **QUIC** — the transport over UDP that HTTP/3 runs on (RFC 9000):
  encrypted, with several independent streams per connection.
- **UDP** — the internet's datagram transport (RFC 768): each packet
  travels alone, with no connection, order or retransmission; QUIC builds
  those on top of it.
- **Datagram** — one UDP packet, sent and received whole; a QUIC endpoint
  puts one or more QUIC packets in each.
- **Frame** — the unit HTTP/2, HTTP/3 and QUIC cut their bytes into, each
  with a type (DATA, HEADERS, ACK). In HTTP/2, `END_STREAM` is the flag by
  which a sender ends its side of a stream, and `CONTINUATION` the frame
  that carries the rest of a header block too large for one.
- **Transport parameters** — the settings each QUIC endpoint announces in
  its handshake (RFC 9000 §18): the credit it grants, how many streams the
  peer may open, how long an idle connection lives.
- **HPACK** — HTTP/2's header compression (RFC 7541): each side keeps a
  table of the fields already sent, and later sends an index in place of
  the field.
- **QPACK** — HTTP/3's header compression (RFC 9204): HPACK redone for
  streams that may arrive out of order.
- **0-RTT** — early data: on a resumed connection, a client may send its
  first request with its first packet, before the handshake ends; a third
  party can replay it, so only a request a duplicate does not hurt should
  be accepted.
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
- **1-RTT** — the keys a QUIC handshake ends with, and the packets they
  protect: all that follows the handshake travels in them. The name says
  when a client can first use them, one round trip after its first packet;
  a connection whose 0-RTT data is refused carries on in 1-RTT, where
  what was sent early has to be sent again.
- **Drain** — to finish what is already there and take nothing new: a
  server that shuts down drains its connections, taking no new request,
  letting those in flight finish, and cutting what remains only when the
  wait it was given runs out. To drain a source, a result or a body is to
  read what is left of it to the end, often only to discard it. Not QUIC's
  *draining* state, where a connection its peer has closed sends nothing
  more and only waits for late packets to pass.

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
  a round trip takes. Not the `PING` command of Redis.
- **Flow control** — a receiver's limit on how much its peer may send
  (bytes on the connection or on one stream, or streams opened), raised by
  granting **credit** as the receiver consumes what came.

## QUIC frames

- **ACK** — the QUIC frame by which a receiver acknowledges the packets it
  has received, by ranges of packet numbers; data whose packet is not
  acknowledged in time is sent again.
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
- **MTU** — the largest packet a link carries in one piece; a datagram
  larger than the path's MTU is fragmented or dropped.
- **NAT** — network address translation: a router that rewrites the
  address and port of outgoing packets; a mobile network's changes them
  without warning. QUIC follows such a change, or a client's own move to
  another address, as a **connection migration**: the connection carries
  on from the new address while it checks that path.
- **AQM** — active queue management: a router that marks or drops packets
  before its queue is full, so that senders slow down early.
- **Congestion controller** — the part of a transport that decides how much
  to send before an acknowledgement comes back, from what the path lets
  through. NewReno and CUBIC read losses; BBR measures rate and delay.
- **Slow start** — the beginning of a connection's sending, where the
  congestion controller doubles its window every round trip until a loss or
  a sign of queueing ends it.
- **ECN** — Explicit Congestion Notification: a router marks a packet
  instead of dropping it when its queue grows, and the receiver reports
  the marks back.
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

## Identity and credentials

- **Principal** — who a request is, as authentication established it.
- **Grant** — what a principal may see, as authorisation established it:
  the principal itself, which becomes part of the key requests are batched
  by, and any other dimension that bounds the request.
- **JWT** — JSON Web Token: a signed token carrying claims, sent as a
  bearer credential; `web` verifies those signed with HMAC or a public key.
- **Claims** — the statements a token makes about its holder: who (`sub`),
  for which service (`aud`), until when (`exp`), and any the issuer adds.
- **Dimension** — an axis on which a grant permits values (`region`,
  `tenant`), read from a claim; `grant.Allows("region", "eu")` asks one.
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
  hashes it (RFC 4013), so that two spellings of one Unicode character give
  the same key.

## The project's own words

- **Nanoseconds per element (ns/element)** — the unit of the core's
  measurements: every figure is given as a multiple of the ceiling, what
  a native `for range` loop costs (0.219 ns), and a core operator's
  budget is about 1.5 ns per stage.
- **Throughput** — how much work passes per unit of time, in bytes or
  requests per second, as against the latency of one.
- **Hot path** — the code that runs once per unit of work (an element, a
  packet, a request), so that its cost is multiplied by their number.
- **Sign test** — the statistical test behind a benchmark's verdict: over
  paired rounds that run the two sides in turn (the code before a change
  and the code after it, or two libraries), did one side win enough
  rounds that chance no longer explains it? It assumes nothing about the
  noise.
- **0dep** — "zero dependencies": the standard library and the recorded
  `golang.org/x` modules only (ADR 0002), nothing else.
- **ADR** — Architecture Decision Record: one structural decision, its
  problem, the decision and why, in [design/adr](design/adr/).
- **Experimental** — said of a package or a symbol outside the
  compatibility promise: its code is tested and measured, but nothing
  promises it keeps its shape.
- **Responder** — in a multiplexed connection, the part between the reader
  of the socket and its writer that frames, in order, the responses the
  calls return; HTTP/3 has none.
- **JSON Lines** — a text format with one JSON value per line, read and
  written a value at a time.
- **Fuzzing** — feeding a parser masses of generated inputs, mutated from a
  corpus, to find one that makes it crash or loop; Go runs it with
  `go test -fuzz`, and CI plays it on the parsers.
- **CVE** — the public identifier of a known vulnerability
  (CVE-2023-44487, HTTP/2's "rapid reset"); a bound cited with its CVE says
  which attack it stops.
- **SemVer** — semantic versioning: major.minor.patch, where a major
  version may break what the previous offered; in v0, a minor one may.

## Tools and other implementations

- **h2spec** — a public test suite that sends an HTTP/2 server the cases of
  RFC 9113 and checks each answer.
- **h3spec** — a public test suite that sends an HTTP/3 and QUIC server
  the cases of their RFCs and checks each answer.
- **Interop runner (QUIC Interop Runner)** — the public test suite that
  pairs QUIC implementations two by two, one as the client and the other
  as the server, across a simulated network, and judges each test case (a
  handshake, a transfer, a migration) passed or failed.
- **quic-go** — another implementation of QUIC and HTTP/3 written in Go,
  which shares no code with Sluice: the interoperability tests play the
  two against each other, and the HTTP/3 benchmarks drive Sluice's server
  with its client.
- **pgx** — a widely used PostgreSQL driver written in Go, with its own
  connection pool; not Sluice's driver, but the reference its benchmarks
  measure the connector against (lib/pq, and pgx behind `database/sql`,
  appear on a few rows).
- **WSL** — Windows Subsystem for Linux: the part of Windows that runs
  Linux programs beside it, on a real Linux kernel since its version 2
  (WSL2). On Windows the scripts need it, and several published figures
  were measured under it.
- **CI** — continuous integration: what a service runs on its own (the
  build, the tests, the checks) when code is pushed or proposed, or at
  set times, on a machine that is not its author's; the project's runs on
  GitHub, on each push to `main` and each pull request, and, for some
  runs, on a timer.
- **Dependabot** — GitHub's service that watches a repository's
  dependencies and opens a pull request to update one: a security update
  when an advisory names it, a version update when a newer version
  appears.
- **govulncheck** — the Go team's tool that checks a module's code against
  the public Go vulnerability database and fails only on a vulnerability
  the code reaches; one it never reaches, in a package it imports or a
  module it requires, is mentioned without failing the check.
