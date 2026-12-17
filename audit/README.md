# audit — what this machine, this image and this binary were set to

This module reads settings and says what each one costs. It **changes
nothing**, ever: there is no apply, no fix, no write. Every recommendation
carries five things — the value found, the value proposed, the goal it
serves, the reason in plain words, and a link to the documentation that
reason comes from. A rule without that link does not start: a test refuses
it, because a reason nobody can check against a published document is an
opinion with a command-line flag.

It is a module of its own, on the standard library alone. It audits builds
and hosts, so it must not depend on what it audits, and it never widens
the dependency graph the root module records in its decision log.

```
go run -C audit ./cmd/audit -axes
go run -C audit ./cmd/audit -binary ./interop-endpoint
go run -C audit ./cmd/audit -module . -goals security -cve yes -sources tools
go run -C audit ./cmd/audit -dockerfile ../interop/Dockerfile
go run -C audit ./cmd/audit -binary ./x -sbom -output json
go run -C audit ./cmd/audit -container web -sources config,tools
go run -C audit ./cmd/audit -root / -kernel-log dmesg.txt -profile comparative
go run -C audit ./cmd/audit -pg-settings settings.csv -pg-hba pg_hba.conf -pg-log postgresql.log -answer pools=60
go run -C audit ./cmd/audit -pg-settings settings.csv -pg-roles roles.csv -firewall ruleset.txt -cve yes
go run -C audit ./cmd/audit -proxy-config nginx.conf -proxy-version "$(nginx -v 2>&1)"
go run -C audit ./cmd/audit -app-args start.txt -pg-settings settings.csv -profile comparative
go run -C audit ./cmd/audit -root / -netstat-before before.txt -netstat-after after.txt -sources logs,config
go run -C audit ./cmd/audit -root / -stat-before stat0.txt -stat-after stat1.txt -imds imds.json -profile comparative
```

## Axes, not modes

Every parameter is an axis, and axes are independent and multi-valued: a
run names the components it cares about, the goals it pursues, the profile
it reports under, whether advisories are judged, the sources it may read
and the output it wants. **Any combination is valid**, and an axis left
out means all of its values. "Security only, no advisories, on this
binary" is a selection like any other — not a mode, not a branch in the
program.

A rule declares the axis values it needs and runs only when the selection
covers them. So a selection that does not allow the `tools` source calls
no external tool, and one that asks for `performance` alone reports no
security finding. An axis named with no value, and a value the axes do not
know, are both refused: those are the two ways to ask for nothing by
accident, and a report that found nothing because it ran nothing is the
worst one there is.

One axis no rule declares: `referentials`, the published benchmarks a rule
answers for. Every rule is classified once in `references.go`, with the
items it checks — CIS Docker Benchmark v1.9.0, CIS PostgreSQL 17 Benchmark
v1.1.0, and the ANSSI's GNU/Linux configuration guide (ANSSI-BP-028 v2.0),
Docker technical sheet (ANSSI-FT-082 v1.0) and TLS recommendations
(SDE-NT-35 v1.2), by number, a `refs:` line
under the finding — or with none: a rule is put on an item only when the
item checks the same setting in the same direction. `-referentials cis`
keeps the findings a CIS item carries, `-referentials anssi` those an
ANSSI recommendation carries, `-referentials none` the others. Most
performance and reliability rules carry none, the benchmarks being
hardening guides; one goes the other way on purpose, `container/network`,
whose `--network host` for a comparison is what CIS Docker 5.10 and
ANSSI-FT-082 R4 advise against in production.

Two questions have no answer in anything readable — what the machine does,
and whether it is reachable from the internet. Each has a default, so a
run in CI answers nothing and still gets a report; `-answer role=build`
sets one. An answer its question does not admit ends the run with the
choices: a rule would read a typo as the other one.

## What it reads today

| family | source | what it reads |
|---|---|---|
| `gobuild/*` | the binary | what the build fixed: `-trimpath`, `CGO_ENABLED`, `GOAMD64`, the profile, the toolchain, the revision stamped |
| `deps/*` | the module, and `govulncheck` | the requirements, their sums, and every advisory with its verdict |
| `deps/license` | the binary, and the module cache (`-modcache`, `go env GOMODCACHE` by default) | the licence each linked module ships, named by its SPDX identifier from its clauses, against `-answer licenses=` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC by default); a module with no licence file, or no cache at all, said unread — the `compliance` goal |
| `docker/image-signature`, `docker/image-provenance` | an image's registry (`-image ref`, the `network` source) | a signature beside the image — cosign's `.sig` tag, an OCI 1.1 referrer (cosign, Notation, a Sigstore bundle), every page of the list followed, the referrers tag schema on a registry that answers the API with 404, 400 or 406 — and an attestation whose predicate type is a SLSA provenance, `https://slsa.dev/provenance/…` (in BuildKit's attestation manifest, an in-toto or DSSE referrer, a Sigstore bundle, cosign's `.att` tag): an SBOM's is named and is none, one that cannot be read is *undetermined*; the manifest's digest computed, never taken from the registry; whether a signature verifies is the reader's policy, not read; any other failure of the registry ends the run rather than reading as "no signature" |
| `docker/*` | the Dockerfile's text | stages, the bases and their digests, the runtime image, `USER`, secrets in layers, `.dockerignore` (or the one named for the Dockerfile, `app.Dockerfile.dockerignore`); a variable in a `FROM` or a `USER` read by the default its `ARG` or `ENV` gives it, *undetermined* when the file gives none, and so is a file not understood whole — a line that is no instruction, a here-document that nothing ends |
| `linux/*` | `/proc` and `/sys` under `-root` | the listen and device queues, the UDP buffers, the ephemeral ports, connection tracking, swap, hugepages, the CPU governor, and the process's own `nofile` under `-pid` |
| `container/*` | `docker inspect`, or its saved output | what a container was run with: `nofile`, pinned cores, a memory bound, the network, the log driver, capabilities, `no-new-privileges`, seccomp, AppArmor, a read-only root, the user, the Docker socket |
| `linux/listen-overflows` | two copies of `/proc/net/netstat`, or of `nstat -az`, taken before and after a load | connections the kernel dropped because an accept queue was full, put on the queue and its `somaxconn` — and nothing put on it for the retransmissions and timeouts a load also moves |
| `linux/reconnections` | two copies of `/proc/net/snmp`, which holds `TcpPassiveOpens` where `netstat` does not, or of `nstat -az`, which prints both — and `-answer requests=N`, the requests the step served (or the generator's line, `-load-line`, whose fresh connections are taken out of both) | fewer than 32 requests per new connection, put on what closes them: the server's `-max-requests-per-conn`, the proxy's keep-alive, else the clients — *undetermined* when the proxy's configuration includes files not read |
| `app/requests-per-connection` | the study load generator's line for a stage, saved (`-load-line`: its `stage.jsonl`, or the chain's merged line) | a server that ends the connections the generator keeps every N requests, N up to 1,250 — the p99.9 sees it — bounded from `closed`, `conns` and `sent` (the fresh connections of `new_conns_pct` are the generator's own, never counted), and put on the defaults that give it: Tomcat's `max-keep-alive-requests` and Apache's `MaxKeepAliveRequests` at 100, nginx's `keepalive_requests` at 100 before 1.19.10 and 1,000 after, httpstream's 1,024; the proxy or the server read says which when two fit — silent when `app/idle-timeout` explains the closures, *undetermined* when the idle timeout is an expression the audit does not evaluate |
| `app/idle-timeout` | the generator's line (`-load-line`), and the contender's configuration files (`-stack-config`) when they were saved | a budget of connections too large for the rate: each connection idles `conns` / `rate` seconds between two requests, and past the server's idle timeout the server ends nearly every one — put on that timeout: Node's `keepAliveTimeout` (5 s), uvicorn's `--timeout-keep-alive` (5 s), Tomcat's `keep-alive-timeout` or the `connection-timeout` it follows (60 s), Kestrel's `KeepAliveTimeout` (130 s), the value read or the default; without a stack read, every default the gap passes, Apache's 5 s, nginx's 75 s and httpstream's 2 minutes among them |
| `app/read-timeouts` | a contender's configuration files (`-stack-config`) | a timeout on a request still arriving, or on the wait for the next one, set to no limit: Node's `headersTimeout`, `requestTimeout` or `keepAliveTimeout` at 0 (and `headersTimeout` left out beside a `requestTimeout` of 0 given to `createServer`, whose minimum it takes), Tomcat's `connection-timeout` or `keep-alive-timeout` at -1, Kestrel's `RequestHeadersTimeout` or `KeepAliveTimeout` infinite; a load of whole requests never shows it, so the setting is the finding; a timeout set to an expression is said unread, *undetermined* |
| `app/tomcat-threads`, `app/uvicorn-defaults`, `app/node-defaults`, `app/npgsql-pool` | a contender's configuration files (`-stack-config`, comma-separated), each known by its content: Spring Boot's `application.properties` or the `SPRING_`/`SERVER_` variables of its environment, the command line that starts uvicorn, a Node server's source, an `appsettings.json` (by its name, or its `Kestrel` or `ConnectionStrings` section) | the ceilings a stack keeps by default: Tomcat's 200 threads with virtual threads off, its 8,192 connections under a load that keeps more (`-load-line`), HikariCP's pool of 10; uvicorn's 5-second keep-alive, its access log, its one worker; Node's 5-second `keepAliveTimeout`, node-postgres's pool of 10; Npgsql's `Maximum Pool Size` of 100 against `max_connections` — a setting made in code, not in these files, is not read; a pool given a variable, or virtual threads set by a `${…}` placeholder, is *undetermined*. A connection string is put on Npgsql by its keys: one with a key Npgsql refuses, with port 3306, or with `Server` beside `Uid` or `Integrated Security` and nothing that says PostgreSQL (`Host`, `Username`, port 5432), is another driver's; one SQL Server's or MySQL's client would take as well is *undetermined*. Every file given is judged: those of one ASP.NET Core application are one configuration, as are those of one Spring Boot application, each over the ones given before it — two objects of one name merged, the last value in effect, the finding naming its file; each Node source and each uvicorn command line is a server. An `appsettings.json` is read as .NET reads it, comments and a UTF-8 mark included, and one that gives a value of these sections twice, the case aside, is refused as .NET refuses it |
| `app/gc-share`, `app/batch-size` | two answers of the comparison server's `GET /study/metrics`, at the start and the end of a load | the collector above a tenth of the CPU, with `GOGC` and `GOMEMLIMIT` as started; gateway batches of fewer than two keys, with `-gateway-size` and `-gateway-within` |
| `linux/time-wait` | what `ss -tan` printed during a load, with `ip_local_port_range` under `-root` | TIME-WAIT sockets holding half the ephemeral ports or more |
| `postgres/connections-saturated`, `postgres/idle-in-transaction` | `pg_stat_activity` saved as CSV during a load, several readings appended, with `pg_settings` | every client slot taken at the peak; sessions idle in a transaction holding their connections |
| `host/*` | two copies of `/proc/stat`; `/sys/devices/system/cpu` under `-root`; Azure's instance metadata, saved | CPU time stolen by the hypervisor during a load, SMT on a machine of a comparison; the provider, the size, the region, the zone, the CPUs, cores and sockets in the system table |
| `linux/conntrack-full`, `linux/oom-kill` | the kernel's log, saved to a file | a connection tracking table that filled, a process the OOM killer took |
| `app/out-of-descriptors` | the application's log during a load, saved to a file (`-app-log`) | a server out of descriptors: EMFILE ("too many open files"), put on the process's `nofile` limit; ENFILE ("… in system"), on `fs.file-max` — found by the errno's text or its name, whatever the stack |
| `app/access-log` | the same log (`-app-log`) | an access log on: a line per request, in uvicorn's shape (`INFO:     addr - "GET /x HTTP/1.1" 200 OK`, put on `access_log=False` or `--no-access-log`) or the Common Log Format's (put on turning it off or sampling it) |
| `app/pool-exhausted` | the same log (`-app-log`) | a request that waited for a database connection past the pool's timeout, in the words each driver writes (HikariCP, Npgsql, node-postgres, sqlx, SQLAlchemy's `QueuePool`), put on the pool's size against `max_connections` or its timeout; pgx and asyncpg write none of their own, and `postgres/connections-saturated` reads them |
| `app/statement-cancelled` | the same log (`-app-log`) | a statement PostgreSQL cancelled or a session it ended on a bound, in the server's own words (`ProcessInterrupts`), which every driver copies: `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, `transaction_timeout`, `idle_session_timeout`, or the client's own deadline ("due to user request") |
| `tls/*` | the certificate chain a server serves, saved to a file (`-tls-chain`): what `openssl s_client -showcerts` printed, or its PEM file | a leaf or an intermediate that expires within 30 days, has expired or is not valid yet, or whose key is under RSA 2048 or P-256 — an expired intermediate is *undetermined* when a client may have a path without it: the last certificate sent, a root after it aside (often a cross-certificate), one that signs none of the others, or one a valid copy stands beside; a root sent along is the client's own to trust and is not judged; a chain whose certificates do not sign one another in order, *undetermined* where the signature is SHA-1 or MD5, which the audit does not check |
| `tls/legacy-version`, `tls/version-in-comparison`, `tls/weak-cipher`, `tls/resumption-off`, `tls/resumption-in-comparison` | what `openssl s_client` printed, saved, one file per run, comma-separated (`-tls-handshake`): a run forced to one version (`-tls1_2`, `-tls1_1`), a `-reconnect` run | a version under TLS 1.2 accepted; TLS 1.2 accepted in a comparison, which fixes TLS 1.3; a suite without AEAD or forward secrecy, RC4, DES, MD5, NULL, export or anonymous (RFC 9325 §4.2); in production, a `-reconnect` run where no connection resumed; in a comparison, one that did — a refused handshake (`Cipher is (NONE)`) negotiates nothing; a version tells of itself alone, so the rules on the older ones are listed as not read until a run is forced to one; the audit never dials |
| `postgres/*` | `pg_settings` saved as CSV, `pg_hba.conf`, the server's log | connections against the clients' pools, `shared_buffers`, autovacuum, `password_encryption`, `ssl`, `trust`, `md5` and `password` rules; checkpoints forced by the WAL, clients refused for lack of slots |
| `postgres/superusers`, `postgres/cve` | `pg_roles` saved as CSV; `server_version` and `pg_hba.conf` | more than one superuser that logs in; each PostgreSQL advisory the audit knows, judged on the release and on the configuration it needs |
| `proxy/*` | `nginx.conf`, what `nginx -T 2>/dev/null` printed (every include read in its place) or `haproxy.cfg`, saved; Caddy's JSON (`caddy adapt`) or Envoy's bootstrap in JSON; the release `nginx -v` printed | connections to the application not kept alive, nginx buffering a streamed response, HAProxy waits left infinite, Envoy's 15-second route timeout cutting a stream, TLS older than 1.2, `X-Forwarded-For` not set: for nginx, by the `proxy_set_header` of each `proxy_pass`; for HAProxy, by the `option forwardfor` of the backend, or an `http-request` rule that sets or adds the field, or by those of every frontend or `listen` that may send it requests (`default_backend` with the defaults it names by `from`, `use_backend`, one resolved at run time reaching any backend whose name starts as it does), a condition on the rule or a later deletion not read; nginx advisories judged on the release and the directive that reaches them — what an nginx configuration lacks is *undetermined*, with the files named, when a file not read may hold it (an include of a `stream` block or of a `map` holds nothing of the `http` block, one of the main context no second `http` block); what nginx does when a directive is not set is judged on the release, since 1.29.7 keeps the connections to an upstream block and 1.27.3 drops TLS 1.0 and 1.1 without being told: without it, a rule judges what the file sets and is listed as lacking the release; *undetermined* is the keep-alive of a `proxy_pass` to a variable, or with a `Connection` header of one, a WebSocket's aside; a `stream` block is judged on its TLS alone |
| `app/*` | how the comparison's Sluice.go server was started, saved: its `NAME=value` environment and its command line, each value read as the server's flags read it and refused where they refuse it | a connection closed every few requests, a remote database reached in clear and unauthenticated, more connections than the database's slots, TLS off on the internet, session resumption in a comparison; the server's flags in the system table |
| `firewall/postgres-exposed` | `nft list ruleset`, or `iptables-save` followed by `ip6tables-save`, saved in one file | PostgreSQL's port reachable from another machine, over IPv4 or IPv6, through every interface or the ones named: accepted on its way to the host, or sent on by a DNAT or a redirection (Docker's `-p`, which never crosses INPUT); *undetermined* when a rule not read whole, a condition whose outcome is not in the ruleset, or an interface let in whole could turn the answer round |
| `go/*` | the cgroup, the module's `go` directive, the environment | whether the runtime will read the CPU quota, or use every core of the machine; a `GODEBUG` that restores an older behaviour |
| `-sbom` | the binary | the bill of materials: the main module, the toolchain, every dependency linked, each with its licence when the module cache is there |

**The build is read in the binary, not in the files that built it.** A
Dockerfile says what it meant to do; `debug/buildinfo` says what was done.
The gap between the two is exactly what an audit exists to find.

**Advisories are read by calling `govulncheck`, never by reimplementing
it.** The database, the call-graph analysis and the advisory format are the
Go team's and move daily; a second implementation here would be a second
thing to be wrong, and wrong quietly. Each advisory gets one of three
verdicts and no other — **applies** when a call path to the vulnerable
function was proved, **undetermined** when the package is linked but no
path was, **does not apply** when the module is only required — and each
verdict says what decided it. A machine without the tool produces a
finding that says so, because a report silent about vulnerabilities reads
as a report that found none.

**With no network, from a copy.** `-vulndb <directory>` names a copy of
the Go vulnerability database — `vuln.go.dev/vulndb.zip`, unzipped — and
`govulncheck` reads it through `file://`: the verdicts then need no
network, and the system table gives the copy and the date its
`index/db.json` records, so a reader knows how old the judgment is. The
audit never fetches or refreshes the copy.

**PostgreSQL's advisories are judged on the configuration, not on the
release alone.** A flaw present in a release is not a flaw reachable: each
advisory the audit knows is read from its page on postgresql.org, its
affected configurations included, and is judged on what was saved —
**applies** when the release is affected and the configuration reaches the
flaw, **does not apply** when nothing in it does (the upgrade stays due),
**undetermined** when the part it needs was not given. A fixed release
says nothing. Today the list holds one, CVE-2021-23214, reached through
`cert` authentication or `trust` with `clientcert`. A distribution's package
follows PostgreSQL's minor releases, so the release says what is fixed.

**nginx's advisories are one finding, and never said to apply.** A
distribution carries a fix under the number its package had — Debian 12
ships a corrected 1.22.1 — and `nginx -v` does not tell it: the finding is
**undetermined**, and says where to look the advisories up. It gathers those
the release `-proxy-version` gives is in the range of, and for each the
directives that reach the flaw, in effect together: CVE-2026-32647 needs
`mp4`, CVE-2026-42926 `proxy_http_version 2` and `proxy_set_body`. One whose
flaw needs more than a configuration says — a 32-bit platform, the captures
of a `rewrite` — comes with what it needs. The list is nginx.org's as of
2026-12-13, its flaws of nginx on Windows aside. Those the configuration
does not reach are one line of the report. In JSON, `advisories` names the
ones gathered, with `reached` true when the configuration holds all the flaw
needs.

**The firewall is asked one question, the kernel's way.** Would a new TCP
connection from another machine reach the server's port, and its answer
leave: the packet is taken from hook to hook, through the chains of each in
the order of their priorities, the jumps into chains of your own followed —
ufw and firewalld keep every acceptance there, under a drop policy — then
each chain's policy. A DNAT or a redirection is followed where prerouting
leads to it, and what it sends to another machine is judged by the chains of
what is forwarded.

**What is read is a closed list.** The tables at the top of
`firewall_iptables.go` and `firewall_nft_rule.go` hold every match, target
and statement the audit knows, which are the ones ufw, firewalld, Docker and
Debian's own example write. A rule with one word outside of them is a rule
that may do anything. So is a condition the ruleset does not settle — a
mark, a rate, the content of an ipset — and a refusal among the
translations or next to the device, where not every packet passes.
Wherever such a rule could turn the answer round, the finding is
*undetermined* and names the line: never a port called open, nor a silence
that would read as closed. A name of an interface longer than the fifteen bytes
a kernel gives one leaves its line not read, and the whole answer with it. A
source restricted to some addresses closes the
port to the others, up to a network of 2^24 IPv4 addresses; a wider one is
*undetermined*. So is an address of a network that the host translates, which
may be its own, as a gateway's is: only a rule that excepts an interface
other than `lo`, Docker's `! -o docker0`, says that the network is behind the
host. A gateway that translates its own network with `! -o eth1`, that
network's interface, writes the same rule as Docker, and is read as Docker: a
port it accepts at its address there alone is not reported.

**One answer for each family, and for each interface.** IPv4 and IPv6 are
asked apart, and named when they do not answer the same. A port is open "from
any address" when every interface the rules name lets it in, and one they do
not name; otherwise the finding says which do, and a second one what is not
known of the others. An interface let in whole (`-i tailscale0 -j ACCEPT`,
firewalld's trusted zone) is *undetermined*, the ruleset not telling which
network is behind it. `iptables-save` prints IPv4 alone: until
`ip6tables-save` is given with it, one line says that IPv6 was not read,
marked `unread` in JSON, which trips no gate. A server whose
`listen_addresses` is the loopback alone is not asked about.

Every reason says where the value shows up under load, because that is
what makes it actionable: a listen queue too short is `ListenOverflows` in
`nstat`, not an abstraction. And a knob the kernel does not have is not a
knob set to zero — a host that tracks no connection has no
`nf_conntrack_max`, and the rule stays silent rather than filling the
report with settings nobody set. A file that exists and cannot be read — a
permission, a directory in its place — is not a knob the kernel lacks: its
rule says it could not read it, with the path and the error, as an
*undetermined* finding marked `unread` in JSON, and the system table says
`unreadable` where it says `absent` for a file that is not there (a path
whose parent is no directory counts as not there). A `go.mod`, a `go.sum`
or a `.dockerignore` that cannot be read is told the same way.

**A rule that was not given all it judges on is listed, not silent.** Every
rule names its input, down to the line of `pg_settings`, the counter, the
stack or the answer it needs (`inputs.go`), and the report ends on the
inputs the run did not give: one line each, the flag that gives it, the
first rules it silences and how many others. The `not_read` field of the
JSON report names every rule with what it needed. One that lacks a part
alone, nginx's release for what the file leaves to it, judges the rest; the
others raise no finding, their silence is no clean bill, and no gate trips
on them. `-components` and `-sources` shorten the list to what the run is
about.

The host is read under `-root`, which is `/` on the machine itself and a
seeded directory in the tests. That is deliberate: the settings worth
reporting are the ones nobody would apply to their own machine to see the
report, so they are tried against a root written for the purpose.

**A container is read through `docker inspect`, never through the daemon's
socket.** The client follows `DOCKER_HOST`, contexts, a rootless daemon and
TLS; a second client here would be a second thing to get wrong. It is a
tool, so `-container` needs the `tools` source; the same record saved to a
file (`docker inspect web > web.json`) is read by `-container-json` with no
tool at all. The kernel's log is read from a file too — reading the ring
buffer takes a privilege the audit must not need.

**A PostgreSQL server is read from what it printed, never by connecting.**
The audit cannot borrow the connector it would be auditing, so the
settings come from `psql -X --csv -c 'SELECT name, setting, unit FROM
pg_settings' > settings.csv`, with `pg_hba.conf` and the log as they are.
The records of `pg_hba.conf` are read in order, and one that an earlier
record always decides first is not judged. A file it includes is given after
it, `-pg-hba pg_hba.conf,conf.d` (the directory, for an `include_dir`);
until then each rule on the records says `undetermined` and names the include,
beside the records it found.
What the clients' pools open together is read nowhere: `-answer pools=N`
gives it, and until then the rule that compares it with `max_connections`
is listed as not read.

**The comparative profile publishes a table.** A comparison does not ask
whether a value is good but whether every machine has the same one, so
under `-profile comparative` the report opens with the values read — the
kernel's queues, ports, buffers and huge pages, the process's `nofile`,
the PostgreSQL server's settings, the container's limits, network and log driver — and in JSON they are the
`system` part next to `findings`. Two machines of a comparison must print
the same table.

## In CI: two reports, and a gate

A report in JSON (`-output json`) is kept; the next run names it with
`-compare` and says what **appeared**, what **changed** — the same finding
with another value, `somaxconn = 128` become `512` — what was **resolved**,
what is **not read any more**, and which lines of the system table moved. A
finding gone is resolved when its rule read its input again and no longer
found it; when the input was not given this time, could not be read or left
the rule *undetermined*, or when the selection left the rule out — the `rules`
field of the JSON report names those it ran — the finding may still stand, and
the comparison says so. A rule that lacks an input resolves nothing, even one
it lacked before: without nginx's release, a setting taken out of the file is
left to that release. Where one rule judges several inputs, several files of
one kind, or an input or an answer it can do without, the `fed` field counts
those it had of each, and a finding is resolved when it had as many again: a
report written without that field leaves them all possible. What a rule could
not conclude is a finding of its own, beside what it is sure of: one corrected
leaves the other as it was. A line of the system table that one report lacks
is "not in the report", never "absent", which is a value looked for and not
found.

**A finding is known by what it declares, not by its sentence.** Fields of the
JSON report say it: `case`, which of the rule's defects this is, in words
that never change, and `names`, what it is about — a role, an interface with
IPv4 or IPv6, an image without its tag, a record of `pg_hba.conf` for one
database, one user and one transport, a server by its first name with its
location, a module, an include or a line that was not read, without its number.
With the rule, its documentation and the advisories it cites, they make the
finding; the text, which holds paths, lines and dates, is only shown. So a port
closed on `eth1` and opened on `eth0` is new for `eth0`, and a user taken out
of a record, an alias added to a server, a log under another date, a comment
added above a line, or roles listed in another order are not.

A name says what is let in, so that less of it is a name fewer: a record is
named over each of TCP in clear, TLS and GSSAPI that its type admits and no
earlier record decides, and a minimum of TLS 1.0 by 1.0 and by 1.1. A family of
interfaces, `br-*`, is named with its members that the rules answer another way,
"br-* other than br-1": one refused no more is new, one refused more is not. What an
improvement renames, a record for `all` become one for `alice` or a narrower
address, is new once under its new name, and resolved under the old one. A
record that a wider one of the same method makes redundant, before it as after
it, has no name: it is new when the wider one goes.

A word of `pg_hba.conf` is named without its quotes, `"bob"` as `bob`, but where
PostgreSQL reads it otherwise with them: a keyword of its field, `"all"`, a
`"+group"` among the users, an `"@file"`. A word that holds a space, a comma, a
`#` or a quote is named in quotes, however it is written.

A third field, `except`, says what a name covers and the finding is not about.
PostgreSQL stops at the first record that matches a connection, so a record
takes some of them from a wider one written after it:

```
host  all  postgres  all  reject
host  all  all       all  md5
```

The second line lets every user in by `md5`, but not `postgres`, whom the first
one refuses. That is an **exception** to the second, written "all all all md5 in
clear except all postgres all", and as much over TLS and over GSSAPI. Exceptions
are read the other way round from names:

- One that goes is new: here `postgres` comes in by `md5`. The line says "no
  longer excepted". One more is not new.
- An exception that gives way to a wider one reads as gone, so as new.
- A record that takes nothing from the wider one is no exception, nor is one
  that a wider exception holds.
- A record whose words the audit cannot compare, a `+group`, an `@file`, a
  regular expression, is taken for an exception.

Two things other than an earlier record make an exception:

- **An include not read.** Its file may refuse what the records after it let in,
  so each of them excepts "what include deny.conf decides", the file named from
  the directory of `pg_hba.conf`, or by its absolute path when it is written so.
  The directive taken out, or put after the record, is new. Its file given is
  not: the `fed` field then says that the include was read, and its records say
  what they change. Two moves are not said: an include not read put above a
  `reject` it stood below, and one put after the record in the very run that is
  given its file. Give the file first, then compare.
- **A client certificate.** A `hostssl` record with `clientcert=verify-full`
  excepts "clients without a verified certificate" and "a certificate that names
  another user"; with `clientcert=verify-ca`, the first alone. The option taken
  out, or made weaker, is new. The other options of a record, `clientname` or
  `map`, are not compared: a change to them alone is not said.

Too many exceptions are said as one, and any change to them is new. There are
too many past:

- a hundred for one name;
- twenty-five in a file whose records, taken one database and one user at a
  time, are more than a thousand;
- ten thousand in a finding.

A finding is paired with the same one, then with one of the same names, then
with one that shares a name, the nearest text first. Two defects of one name
are two, the second written `x (2)`: one `new Pool()` more in a file is new.
Two files of one role, `s1/server.js` and `s2/server.js`, have no name to tell
them apart, nor have two nginx servers of one `server_name` on two ports: one
corrected while the same defect appears in the other reads as "changed". A line
of a Dockerfile or of `pg_hba.conf` whose first word the audit does not know is
counted and never quoted, as it may hold a password: one more is new, one for
another is not told. The first comparison with a report written without these
fields gives every finding as new, once.

`-fail-on` turns the run into a gate: `new` trips on any finding that
appeared, `cve` on an advisory that appeared with the verdict *applies* —
or whose verdict became *applies* — and `security` on a new finding of
that goal. A finding that names one thing more than before, a second role or
another interface, is new for what it gained, and the line says which; a name
fewer trips nothing. An advisory more in a finding that gathers several is new
as a finding is, and trips `cve` when the configuration reaches it. A finding
that counts events (processes killed for memory, connections refused, lines
of a log) carries their number in `count`, and is new again when it grew. So
does one about the user of an image whose last stage starts from one of several,
`FROM app-$TARGETARCH`: its `count` is how many of them run as that user. A
`USER $U` whose variable comes from one of them through a stage in between is
said not known, whatever it holds: a change of it alone is not said. No
other number that moved is new, nor a count the earlier report did not write.
The run then exits with **2**, one line per
cause, where a run that could not read what it was given exits with 1.
Without `-compare`, every finding of the report counts as new. A file that
could not be read trips none of them: run by a user other than root, the
audit may not read another's `/proc/<pid>/environ`, which says nothing of
the program. A run asked for advisories and that judged none, `govulncheck`
missing, does trip `security`.

```
go run -C audit ./cmd/audit -module . -cve yes -sources tools -output json > before.json
go run -C audit ./cmd/audit -module . -cve yes -sources tools -compare before.json -fail-on cve
```

## Fixes, written and never applied

`-propose <directory>` writes the fixes whose value is sure without
asking: `99-sluice-audit.conf` for the kernel's bounds, a `sysctl.d` file,
and `sluice-audit.sql` for PostgreSQL's settings, `ALTER SYSTEM`
statements that every installation accepts whichever file its
configuration lives in. Each file starts with the command that applies it,
each line with the rule that asked for it and its documentation. The audit
runs neither command, and does not write over a file that is there. A fix
that needs a judgment — a certificate for `ssl`, the machine's memory for
`shared_buffers` — is not written; the finding says what to decide. Once a
file is applied, the next report no longer has the finding, which is how a
fix is checked.

## What it does not do

It proposes; a person decides. A finding is not a failure: the interop
image runs as root on a simulator's base image on purpose, and the rules
that say so are right to say it — the answer is the deployer's.
