package audit

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestARuleGivenItsInputIsNotListed: of the rules a run selects, those not
// listed are the ones it gave all they judge on, no more and no fewer; and
// a rule listed raises no finding.
func TestARuleGivenItsInputIsNotListed(t *testing.T) {
	all := Selection{CVEs: {"yes"}}
	files := healthyRoot()
	files["proc/42/environ"] = "HOME=/\x00"
	root := seedRoot(t, files)
	const three = "name,setting,unit\nserver_version,17.2,\nssl,off,\nmax_connections,100,\n"
	saved := func(rows string) string { return seedFile(t, "pg_saved.csv", rows) }
	hba := seedFile(t, "pg_hba.conf", "host all all 0.0.0.0/0 trust\n")
	const netstat = "TcpExt: ListenOverflows ListenDrops\nTcpExt: 0 0\n"
	queues := Spec{NetstatBefore: seedFile(t, "netstat0", netstat), NetstatAfter: seedFile(t, "netstat1", netstat)}
	const opened = "TcpPassiveOpens 5 0.0\n"
	opens := Spec{NetstatBefore: seedFile(t, "nstat0", opened), NetstatAfter: seedFile(t, "nstat1", opened)}
	load := seedFile(t, "stage.jsonl", stageLine(100_000, 100, 0, 0))
	activity := seedFile(t, "activity.csv", "state,backend_type\nactive,client backend\n")
	sockets := seedFile(t, "ss.txt", "State Recv-Q\n")
	_, chain := issue(t, "localhost", 365, p256(t), nil, nil)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	shake := func(sessions ...string) Spec {
		return Spec{TLSHandshake: seedFile(t, "s_client.txt", sClient(sessions...))}
	}
	const tls13 = "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256"
	const tls12 = "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256"
	const tls11 = "New, TLSv1.1, Cipher is AES128-SHA"
	metrics := func(batches int) Spec {
		return Spec{
			MetricsBefore: seedFile(t, "m0", studyDocument(1, 0, 0, 0)),
			MetricsAfter:  seedFile(t, "m1", studyDocument(9, 0, batches, 9*batches)),
		}
	}
	stack := func(name, text string) Spec { return Spec{StackConfig: seedFile(t, name, text)} }
	proxy := []string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/timeouts", "proxy/tls-protocols", "proxy/forwarded-for"}
	docker := []string{
		"docker/pinned-base", "docker/multi-stage", "docker/minimal-runtime", "docker/user", "docker/no-secret", "docker/dockerignore",
	}
	server := []string{"app/max-requests-per-conn", "app/db-in-clear", "app/tls-off", "app/tls-resume"}
	hostRead := []string{
		"host/smt", "linux/somaxconn", "linux/syn-backlog", "linux/netdev-backlog", "linux/udp-rmem", "linux/udp-wmem",
		"linux/conntrack", "linux/ephemeral-ports", "linux/swap", "linux/transparent-hugepages", "linux/cpu-governor",
	}
	with := func(rules []string, more ...string) []string { return append(slices.Clone(rules), more...) }
	for _, c := range []struct {
		name string
		spec Spec
		ans  Answers
		read []string
	}{
		{"nothing", Spec{}, nil, nil},
		{"a binary", Spec{Binary: binary}, nil, []string{
			"gobuild/trimpath", "gobuild/cgo", "gobuild/goamd64", "gobuild/pgo", "gobuild/toolchain", "gobuild/vcs", "deps/cve", "deps/license",
		}},
		{"a root", Spec{Root: root}, nil, hostRead},
		{"a root of no kernel", Spec{Root: t.TempDir()}, nil, []string{
			"host/smt", "linux/conntrack", "linux/swap", "linux/transparent-hugepages", "linux/cpu-governor",
		}},
		{"a root and a process", Spec{Root: root, PID: 42}, nil, with(hostRead, "linux/nofile", "go/godebug")},
		{"a process that is gone", Spec{Root: root, PID: 7}, nil, hostRead},
		{"the kernel's log", Spec{KernelLog: seedFile(t, "kern.log", "nothing\n")}, nil, []string{"linux/conntrack-full", "linux/oom-kill"}},
		{"the sockets", Spec{SS: sockets}, nil, nil},
		{"the sockets and a root", Spec{SS: sockets, Root: root}, nil, with(hostRead, "linux/time-wait")},
		{"the queues", queues, nil, []string{"linux/listen-overflows"}},
		{"the queues, and the requests", queues, Answers{"requests": "100"}, []string{"linux/listen-overflows"}},
		{"the connections opened", opens, nil, nil},
		{"the connections opened, and the requests", opens, Answers{"requests": "100"}, []string{"linux/reconnections"}},
		{"the connections opened, and the load", Spec{NetstatBefore: opens.NetstatBefore, NetstatAfter: opens.NetstatAfter, LoadLine: load}, nil, []string{
			"linux/reconnections", "app/requests-per-connection", "app/idle-timeout",
		}},
		{"a load of no rate", Spec{LoadLine: seedFile(t, "stage.jsonl", `{"sent":9,"conns":1,"closed":0}`)}, nil, []string{"app/requests-per-connection"}},
		{"a Dockerfile", Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM alpine\n")}, nil, docker},
		{"an empty Dockerfile", Spec{Dockerfile: seedFile(t, "Dockerfile", "")}, nil, docker},
		{"three lines of pg_settings", Spec{PGSettings: saved(three)}, nil, []string{"postgres/cve"}},
		{"and the pools", Spec{PGSettings: saved(three)}, Answers{"pools": "10"}, []string{"postgres/cve", "postgres/max-connections"}},
		{"and the internet", Spec{PGSettings: saved(three)}, Answers{"exposure": "internet"}, []string{"postgres/cve", "postgres/ssl"}},
		{"and pg_hba.conf", Spec{PGSettings: saved(three), PGHBA: hba}, nil, []string{"postgres/cve", "postgres/ssl", "postgres/hba-trust", "postgres/hba-md5"}},
		{"and the sessions", Spec{PGSettings: saved(three), PGActivity: activity}, nil, []string{
			"postgres/cve", "postgres/connections-saturated", "postgres/idle-in-transaction",
		}},
		{"the other lines", Spec{PGSettings: saved("name,setting,unit\nssl,on,\nshared_buffers,524288,8kB\nautovacuum,on,\npassword_encryption,scram-sha-256,\n")}, nil, []string{
			"postgres/cve", "postgres/ssl", "postgres/shared-buffers", "postgres/autovacuum", "postgres/password-encryption",
		}},
		{"a size without its unit", Spec{PGSettings: saved("name,setting\nshared_buffers,16384\n")}, nil, []string{"postgres/cve"}},
		{"pg_hba.conf", Spec{PGHBA: hba}, nil, []string{"postgres/hba-trust", "postgres/hba-md5"}},
		{"the sessions", Spec{PGActivity: activity}, nil, []string{"postgres/idle-in-transaction"}},
		{"PostgreSQL's log", Spec{PGLog: seedFile(t, "pg.log", "nothing\n")}, nil, []string{"postgres/checkpoints", "postgres/too-many-clients"}},
		{"a packet filter", Spec{Firewall: seedFile(t, "rules", "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")}, nil, []string{"firewall/postgres-exposed"}},
		{"nginx", Spec{ProxyConfig: seedFile(t, "nginx.conf", "events {}\nhttp { sendfile on; }\n")}, nil, with(proxy, "proxy/cve")},
		{"HAProxy", Spec{ProxyConfig: seedFile(t, "haproxy.cfg", "global\n    maxconn 100\n")}, nil, proxy},
		{"the server's command line", Spec{AppArgs: seedFile(t, "start.txt", appR)}, nil, server},
		{"and the database's connections", Spec{AppArgs: seedFile(t, "start.txt", appR), PGSettings: saved(three)}, nil, with(server, "app/db-conns", "postgres/cve")},
		{"the metrics of a few batches", metrics(99), nil, []string{"app/gc-share"}},
		{"the metrics of a hundred", metrics(100), nil, []string{"app/gc-share", "app/batch-size"}},
		{"a Node server", stack("server.js", "http.createServer(f)\n"), nil, []string{"app/node-defaults", "app/read-timeouts"}},
		{"a Spring Boot application", stack("application.properties", "server.port=80\n"), nil, []string{"app/tomcat-threads", "app/read-timeouts"}},
		{"uvicorn", stack("start.sh", "uvicorn main:app\n"), nil, []string{"app/uvicorn-defaults"}},
		{"Npgsql", stack("appsettings.json", `{"ConnectionStrings":{"Db":"Host=db;Database=x"}}`), nil, []string{"app/npgsql-pool", "app/read-timeouts"}},
		{"Kestrel", stack("appsettings.json", `{"Kestrel":{"Limits":{"KeepAliveTimeout":"00:01:00"}}}`), nil, []string{"app/read-timeouts"}},
		{"a certificate", Spec{TLSChain: seedFile(t, "chain.pem", chain)}, nil, []string{"tls/cert-expiry", "tls/cert-key", "tls/cert-chain"}},
		{"a handshake", shake(tls13), nil, nil},
		{"a handshake under TLS 1.2", shake(tls12), nil, []string{"tls/version-in-comparison", "tls/weak-cipher"}},
		{"a handshake under TLS 1.1", shake(tls11), nil, []string{"tls/legacy-version", "tls/weak-cipher"}},
		{"a handshake refused", shake("New, (NONE), Cipher is (NONE)"), nil, []string{"tls/legacy-version", "tls/version-in-comparison", "tls/weak-cipher"}},
		{"two handshakes of one run", shake(tls13, tls13), nil, []string{"tls/resumption-off", "tls/resumption-in-comparison"}},
	} {
		target := hostTarget(t, c.spec)
		listed := map[string]bool{}
		for _, n := range NotRead(all, c.ans, target) {
			listed[n.Rule] = true
		}
		for _, r := range Rules() {
			if !all.Covers(r.Needs) {
				continue
			}
			if given := slices.Contains(c.read, r.Name); given == listed[r.Name] {
				t.Errorf("%s: %s listed as not read: %v", c.name, r.Name, listed[r.Name])
			}
		}
		findings, err := Run(all, c.ans, target)
		if err != nil {
			t.Fatal(err)
		}
		for i := range findings {
			if f := &findings[i]; listed[f.Rule] {
				t.Errorf("%s: %s is listed as not read and raised %q", c.name, f.Rule, f.Current)
			}
		}
	}
}

// TestWhatIsMissingIsNamed: the report says which line, which counter or
// which answer a rule lacks, not the file that was given.
func TestWhatIsMissingIsNamed(t *testing.T) {
	const netstat = "TcpExt: ListenOverflows ListenDrops\nTcpExt: 0 0\n"
	target := hostTarget(t, Spec{
		PGSettings:    seedFile(t, "pg_saved.csv", "name,setting,unit\nssl,off,\nmax_connections,100,\n"),
		NetstatBefore: seedFile(t, "netstat0", netstat), NetstatAfter: seedFile(t, "netstat1", netstat),
		StackConfig: seedFile(t, "server.js", "http.createServer(f)\n"),
		Root:        t.TempDir(),
	})
	needs := map[string]string{}
	for _, n := range NotRead(Selection{}, nil, target) {
		needs[n.Rule] = n.Needs
	}
	for rule, want := range map[string]string{
		"postgres/ssl":                 "pg_hba.conf, -pg-hba",
		"postgres/shared-buffers":      "shared_buffers, with its unit, among PostgreSQL's settings",
		"postgres/autovacuum":          "autovacuum among PostgreSQL's settings",
		"postgres/password-encryption": "password_encryption among PostgreSQL's settings",
		"postgres/max-connections":     "-answer pools=N",
		"linux/reconnections":          "/proc/net/snmp",
		"linux/somaxconn":              "/proc/sys/net/core/somaxconn under -root, which is not there",
		"app/tomcat-threads":           "a Spring Boot application's configuration",
		"app/uvicorn-defaults":         "the command line that starts uvicorn",
		"app/npgsql-pool":              "an Npgsql connection string",
	} {
		if !strings.Contains(needs[rule], want) {
			t.Errorf("%s lacks %q, want it to name %q", rule, needs[rule], want)
		}
	}
	if !strings.Contains(needs["linux/reconnections"], "-answer requests=N") {
		t.Errorf("linux/reconnections lacks %q, want the requests named too", needs["linux/reconnections"])
	}
}

// TestARuleThatJudgedNothingSaysSo: a tool that fails, a cache or a
// release that is not given leave a finding marked so, which resolves no
// earlier one.
func TestARuleThatJudgedNothingSaysSo(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir()) // no tool
	module := t.TempDir()
	seed(t, module, map[string]string{"go.mod": "module example.com/m\n\ngo 1.26\n"})
	for rule, spec := range map[string]Spec{
		"deps/license": {Binary: binary},
		"deps/cve":     {Module: module},
		"postgres/cve": {PGSettings: seedFile(t, "pg_saved.csv", "name,setting,unit\nssl,on,\n")},
	} {
		found, err := Run(Selection{CVEs: {"yes"}}, nil, hostTarget(t, spec))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(found, func(f Finding) bool { return f.Rule == rule })
		if i < 0 || !found[i].Unjudged {
			t.Errorf("%s: %+v, want a finding that says it judged nothing", rule, found)
		}
	}
}
