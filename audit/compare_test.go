package audit

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func finding(rule, current, verdict string) Finding {
	return Finding{Rule: rule, Current: current, Verdict: verdict, Goal: "security", Doc: "https://example.invalid/" + rule}
}

// TestTwoReportsAreCompared: one finding went, one came, one moved its
// value, one stayed; two advisories of one rule stay two findings.
func TestTwoReportsAreCompared(t *testing.T) {
	was := Report{
		Findings: []Finding{
			finding("linux/somaxconn", "proc/sys/net/core/somaxconn = 128 connections", ""),
			finding("postgres/ssl", "ssl = off", ""),
			finding("deps/cve", "GO-2024-0001 in example.com/m v1.0.0", VerdictApplies),
			finding("deps/cve", "GO-2024-0002 in example.com/m v1.0.0", VerdictApplies),
		},
		System: []Setting{{"net.core.somaxconn", "128"}, {"kernel", "6.1"}},
	}
	is := Report{
		Findings: []Finding{
			finding("linux/somaxconn", "proc/sys/net/core/somaxconn = 512 connections", ""),
			finding("deps/cve", "GO-2024-0002 in example.com/m v1.0.0", VerdictApplies),
			finding("postgres/hba-trust", "trust over the network in pg_hba.conf, line 3", ""),
		},
		System: []Setting{{"net.core.somaxconn", "512"}, {"kernel", "6.1"}, {"host smt active", "1"}},
	}
	d := Compare(was, is)
	rules := func(fs []Finding) (out []string) {
		for _, f := range fs {
			out = append(out, f.Rule+" "+f.Current)
		}
		return out
	}
	if got := rules(d.Appeared); len(got) != 1 || !strings.HasPrefix(got[0], "postgres/hba-trust") {
		t.Errorf("appeared %v", got)
	}
	if got := rules(d.Resolved); len(got) != 2 || !slices.Contains(got, "postgres/ssl ssl = off") ||
		!slices.Contains(got, "deps/cve GO-2024-0001 in example.com/m v1.0.0") {
		t.Errorf("resolved %v", got)
	}
	if len(d.Modified) != 1 || !strings.Contains(d.Modified[0].Was.Current, "128") || !strings.Contains(d.Modified[0].Is.Current, "512") {
		t.Errorf("modified %+v", d.Modified)
	}
	if d.Unchanged != 1 {
		t.Errorf("unchanged %d, want the second advisory", d.Unchanged)
	}
	want := []SettingChange{{"net.core.somaxconn", "128", "512"}, {"host smt active", "not in the report", "1"}}
	if !slices.Equal(d.System, want) {
		t.Errorf("system %+v, want %+v", d.System, want)
	}
}

func TestTheGateTripsOnWhatIsNew(t *testing.T) {
	applies := finding("postgres/cve", "CVE-2021-23214 on PostgreSQL 14.0: …", VerdictApplies)
	absent := finding("postgres/cve", "CVE-2021-23214 on PostgreSQL 14.0: …", VerdictAbsent)
	setting := finding("postgres/ssl", "ssl = off", "")
	for _, c := range []struct {
		name    string
		gates   []string
		was, is []Finding
		tripped int
	}{
		{"a new advisory that applies", []string{"cve"}, nil, []Finding{applies}, 1},
		{"the same advisory, already there", []string{"cve"}, []Finding{applies}, []Finding{applies}, 0},
		{"an advisory that does not apply", []string{"cve"}, nil, []Finding{absent}, 0},
		{"an advisory that came to apply", []string{"cve"}, []Finding{absent}, []Finding{applies}, 1},
		{"a new setting under cve", []string{"cve"}, nil, []Finding{setting}, 0},
		{"a new setting under security", []string{"security"}, nil, []Finding{setting}, 1},
		{"anything new under new", []string{"new"}, nil, []Finding{setting, absent}, 2},
	} {
		d := Compare(Report{Findings: c.was}, Report{Findings: c.is})
		got, err := Gate(c.gates, c.is, &d)
		if err != nil || len(got) != c.tripped {
			t.Errorf("%s: %v %v, want %d", c.name, got, err, c.tripped)
		}
	}
	if got, _ := Gate([]string{"cve"}, []Finding{applies, setting}, nil); len(got) != 1 {
		t.Errorf("without a diff, the whole report counts: %v", got)
	}
	if _, err := Gate([]string{"warnings"}, nil, nil); err == nil {
		t.Error("an unknown gate was accepted")
	}
}

// TestTheGateTripsOnACountThatGrew: more events are new events; another
// number of the text that moved, a count that fell, and a report written
// before the counts are not.
func TestTheGateTripsOnACountThatGrew(t *testing.T) {
	killed := func(n, count int64) Finding {
		f := finding("linux/oom-kill", fmt.Sprintf("the OOM killer took %d process(es) in kern.log: app", n), "")
		f.Count = count
		return f
	}
	wal := func(size string) Finding {
		f := finding("postgres/checkpoints", "2 line(s), with max_wal_size = "+size, "")
		f.Count = 2
		return f
	}
	reliability := func(f Finding) Finding { f.Goal = "reliability"; return f }
	for _, c := range []struct {
		name, gate string
		was, is    Finding
		tripped    int
	}{
		{"more", "new", killed(1, 1), killed(9, 9), 1},
		{"fewer", "new", killed(9, 9), killed(1, 1), 0},
		{"as many", "new", killed(9, 9), killed(9, 9), 0},
		{"another number", "new", wal("1024MB"), wal("2048MB"), 0},
		{"an earlier report without counts", "new", killed(1, 0), killed(9, 9), 0},
		{"more, under cve", "cve", killed(1, 1), killed(9, 9), 0},
		{"more, under security", "security", reliability(killed(1, 1)), reliability(killed(9, 9)), 0},
		{"more of a security finding, under security", "security", killed(1, 1), killed(9, 9), 1},
	} {
		d := Compare(Report{Findings: []Finding{c.was}}, Report{Findings: []Finding{c.is}})
		if got, err := Gate([]string{c.gate}, []Finding{c.is}, &d); err != nil || len(got) != c.tripped {
			t.Errorf("%s: %v %v, want %d", c.name, got, err, c.tripped)
		}
	}
}

// TestARuleThatCountsEventsCarriesTheirNumber: one event more in what a
// rule reads trips the gate.
func TestARuleThatCountsEventsCarriesTheirNumber(t *testing.T) {
	log := func(line string, n int) string { return strings.Repeat(line+"\n", n) }
	app := func(line string) func(int) Spec {
		return func(n int) Spec { return Spec{AppLog: seedFile(t, "app.log", log(line, n))} }
	}
	kernel := func(line string) func(int) Spec {
		return func(n int) Spec { return Spec{KernelLog: seedFile(t, "kern.log", log(line, n))} }
	}
	pg := func(line string) func(int) Spec {
		return func(n int) Spec { return Spec{PGLog: seedFile(t, "postgresql.log", log(line, n))} }
	}
	for _, c := range []struct {
		rule string
		spec func(n int) Spec
	}{
		{"linux/oom-kill", kernel("Out of memory: Killed process 42 (app) total-vm:1kB")},
		{"linux/conntrack-full", kernel("nf_conntrack: table full, dropping packet")},
		{"app/out-of-descriptors", app("accept: too many open files in system")},
		{"app/out-of-descriptors", app("accept: too many open files")},
		{"app/pool-exhausted", app(poolDry[0].words)},
		{"app/statement-cancelled", app(pgCancelled[0].words)},
		{"postgres/checkpoints", pg("LOG:  checkpoints are occurring too frequently (9 seconds apart)")},
		{"postgres/too-many-clients", pg("FATAL:  sorry, too many clients already")},
		{"linux/listen-overflows", func(n int) Spec {
			return Spec{
				NetstatBefore: seedFile(t, "before", "TcpExt: ListenOverflows ListenDrops\nTcpExt: 0 0\n"),
				NetstatAfter:  seedFile(t, "after", fmt.Sprintf("TcpExt: ListenOverflows ListenDrops\nTcpExt: 1 %d\n", n)),
			}
		}},
	} {
		report := func(n int) Report {
			target, err := Open(c.spec(n))
			if err != nil {
				t.Fatal(err)
			}
			findings, err := Run(Selection{Sources: {"logs"}}, nil, target)
			if err != nil {
				t.Fatal(err)
			}
			for i := range findings { // the file is another, of the same name
				findings[i].Current = regexp.MustCompile(`/\S+/`).ReplaceAllString(findings[i].Current, "")
			}
			return Report{Findings: findings}
		}
		few, more := report(2), report(3)
		if len(few.Findings) != 1 || few.Findings[0].Rule != c.rule || few.Findings[0].Count != 2 {
			t.Errorf("%s of two events: %+v", c.rule, few.Findings)
			continue
		}
		d := Compare(few, more)
		if got, err := Gate([]string{"new"}, more.Findings, &d); err != nil || len(d.Modified) != 1 || len(got) != 1 {
			t.Errorf("%s, an event more: %v %v, %+v", c.rule, got, err, d)
		}
	}
}

// TestAFileNotReadTripsNoGate: the environment of a process the audit may
// not read is a finding, and no value of -fail-on trips on it; a run asked
// to judge advisories and that judged none still trips the security gate.
func TestAFileNotReadTripsNoGate(t *testing.T) {
	root := unreadableAt(t, healthyRoot(), "proc/42/environ")
	findings, err := Run(Selection{}, nil, hostTarget(t, Spec{Root: root, PID: 42}))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Rule != "go/godebug" || findings[0].Goal != "security" || !findings[0].Unread {
		t.Fatalf("an environment not read: %+v", findings)
	}
	d := Compare(Report{}, Report{Findings: findings})
	for _, gate := range Gates {
		for name, diff := range map[string]*Diff{"the report": nil, "the comparison": &d} {
			if got, err := Gate([]string{gate}, findings, diff); err != nil || len(got) != 0 {
				t.Errorf("-fail-on %s, on %s: %v %v", gate, name, got, err)
			}
		}
	}

	unjudged, err := Run(Selection{Components: {"go"}, CVEs: {"yes"}, Sources: {"tools"}}, nil, &Target{BinaryPath: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Gate([]string{"security"}, unjudged, nil); len(got) != 1 {
		t.Errorf("no advisory was judged and the gate is green: %+v", unjudged)
	}
}

// TestAFindingNotReadAgainIsNotResolved: a finding gone from the second
// report is resolved when its rule read its input and found nothing; not
// when the input was not given, could not be read, or was not judged.
func TestAFindingNotReadAgainIsNotResolved(t *testing.T) {
	report := func(root string, pid int) Report {
		target := hostTarget(t, Spec{Root: root, PID: pid})
		sel := Selection{Components: {"linux"}}
		findings, err := Run(sel, nil, target)
		if err != nil {
			t.Fatal(err)
		}
		return Report{Findings: findings, NotRead: NotRead(sel, nil, target)}
	}
	files := healthyRoot()
	files["proc/sys/net/core/somaxconn"] = "128\n"
	files["proc/42/limits"] = "Max open files            1024                 4096                 files\n"
	was := report(seedRoot(t, files), 42)
	cve := finding("deps/cve", "GO-2024-0001 in example.com/m v1.0.0", VerdictApplies)
	for _, c := range []struct {
		name              string
		was, is           Report
		resolved, notRead []string
	}{
		{"both corrected", was, report(seedRoot(t, healthyRoot()), 42), []string{"linux/somaxconn", "linux/nofile"}, nil},
		{"the process not named", was, report(seedRoot(t, files), 0), nil, []string{"linux/nofile"}},
		{"somaxconn unreadable", was, report(unreadableAt(t, files, "proc/sys/net/core/somaxconn"), 42), nil, []string{"linux/somaxconn"}},
		{"no advisory judged", Report{Findings: []Finding{cve}}, Report{Findings: []Finding{{Rule: "deps/cve", Unjudged: true}}}, nil, []string{"deps/cve"}},
	} {
		d := Compare(c.was, c.is)
		if got := rulesOf(d.Resolved); !slices.Equal(got, c.resolved) {
			t.Errorf("%s: resolved %v, want %v", c.name, got, c.resolved)
		}
		if got := rulesOf(d.NotReadAnyMore); !slices.Equal(got, c.notRead) {
			t.Errorf("%s: not read any more %v, want %v", c.name, got, c.notRead)
		}
	}
}

func rulesOf(findings []Finding) (out []string) {
	for i := range findings {
		out = append(out, findings[i].Rule)
	}
	return out
}

// TestAFindingGoneForWantOfAnAnswerIsNotResolved: each pair of runs on one
// system, the second given less or able to conclude less.
func TestAFindingGoneForWantOfAnAnswerIsNotResolved(t *testing.T) {
	type run struct {
		spec Spec
		sel  Selection
		ans  Answers
	}
	report := func(r run) Report {
		target := hostTarget(t, r.spec)
		findings, err := Run(r.sel, r.ans, target)
		if err != nil {
			t.Fatal(err)
		}
		return Report{Findings: findings, NotRead: NotRead(r.sel, r.ans, target), Rules: Selected(r.sel), Fed: Fed(r.sel, r.ans, target), System: System(target)}
	}
	shook := func(sessions ...string) run {
		var files []string
		for _, s := range sessions {
			files = append(files, seedFile(t, "s_client.txt", sClient(s)))
		}
		return run{Spec{TLSHandshake: strings.Join(files, ",")}, Selection{Goals: {"security"}}, nil}
	}
	const tls13, tls12 = "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256", "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256"
	const tls12Weak, tls11 = "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-SHA", "New, TLSv1.1, Cipher is ECDHE-RSA-AES128-GCM-SHA256"
	const none = "New, (NONE), Cipher is (NONE)"
	node := func(text string) string { return seedFile(t, "server.js", text) }
	const sound, endless = "http.createServer(f);\n", "http.createServer(f); server.requestTimeout = 0;\n"
	spring := seedFile(t, "application.properties", "server.tomcat.connection-timeout=-1\nspring.threads.virtual.enabled=true\n")
	timeouts := func(files ...string) run {
		return run{Spec{StackConfig: strings.Join(files, ",")}, Selection{Goals: {"reliability", "security"}}, nil}
	}
	environ := healthyRoot()
	environ["proc/42/environ"] = "HOME=/\x00"
	process := Spec{Root: seedRoot(t, environ), PID: 42}
	container := func(env string) Spec {
		return Spec{ContainerJSON: seedFile(t, "web.json", `[{"Config":{"Env":["`+env+`"]},"HostConfig":{}}]`), Root: process.Root}
	}
	goOnly := Selection{Components: {"go"}, Goals: {"security"}, Sources: {"config"}}
	cve := Selection{CVEs: {"yes"}}
	file := func(text string) string { return seedFile(t, "saved", text) }
	const rows = "name,setting,unit\nserver_version,14.0,\nssl,off,\nmax_connections,50,\nautovacuum,off,\nshared_buffers,16384,8kB\npassword_encryption,md5,\n"
	settings, hba := file(rows), file("hostssl all all 0.0.0.0/0 cert\nhost all all 0.0.0.0/0 scram-sha-256\n")
	const queues = "TcpExt: ListenOverflows ListenDrops\nTcpExt: 0 0\n"
	counters := func(before, after string) Spec { return Spec{NetstatBefore: file(before), NetstatAfter: file(after)} }
	opened := counters(queues+"Tcp: PassiveOpens\nTcp: 0\n", queues+"Tcp: PassiveOpens\nTcp: 900\n")
	requests := Answers{"requests": "1000"}
	filter := func(rules ...string) Spec { return Spec{Firewall: file(iptablesInput("DROP", rules...))} }
	const accepts = "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT"
	stack := func(name, text string) Spec { return Spec{StackConfig: seedFile(t, name, text)} }
	nginx := func(text string) Spec { return Spec{ProxyConfig: file(text)} }
	const upstream = "http { upstream a { server b:1; } server { listen 1 ssl; location / { proxy_pass http://a; } } }\n"
	passes := func(sets string) string {
		return "http { upstream a { server b:1; } server { listen 80; location / { proxy_pass http://a; " + sets + " } location /b { proxy_pass http://a; } } }\n"
	}
	small, healthy := healthyRoot(), healthyRoot()
	small["proc/sys/net/core/somaxconn"] = "128\n"
	for _, c := range []struct {
		name              string
		was, is           run
		resolved, notRead string
	}{
		{
			"other rules selected",
			run{Spec{PGSettings: settings, PGHBA: hba}, Selection{Components: {"postgres"}, CVEs: {"no"}}, nil},
			run{Spec{PGSettings: settings}, Selection{Components: {"docker"}}, nil},
			"",
			"postgres/shared-buffers postgres/autovacuum postgres/password-encryption postgres/ssl",
		},
		{
			"advisories not asked for",
			run{Spec{PGSettings: settings, PGHBA: hba}, Selection{Components: {"postgres"}, CVEs: {"yes"}}, nil},
			run{Spec{PGSettings: settings, PGHBA: hba}, Selection{Components: {"postgres"}, CVEs: {"no"}}, nil},
			"", "postgres/cve",
		},
		{
			"the release not given",
			run{Spec{PGSettings: settings, PGHBA: hba}, cve, nil},
			run{Spec{PGSettings: file(strings.Replace(rows, "server_version,14.0,\n", "", 1)), PGHBA: hba}, cve, nil},
			"", "postgres/cve",
		},
		{
			"the release fixed",
			run{Spec{PGSettings: settings, PGHBA: hba}, cve, nil},
			run{Spec{PGSettings: file(strings.Replace(rows, "14.0", "14.9", 1)), PGHBA: hba}, cve, nil},
			"postgres/cve", "",
		},
		{
			"pg_hba.conf not given",
			run{Spec{PGSettings: settings, PGHBA: hba}, cve, nil},
			run{Spec{PGSettings: settings}, cve, nil},
			"", "postgres/ssl",
		},
		{
			"lines of pg_settings left out",
			run{Spec{PGSettings: settings, PGHBA: hba}, Selection{CVEs: {"no"}}, nil},
			run{Spec{PGSettings: file("name,setting,unit\nmax_connections,50,\n"), PGHBA: hba}, Selection{CVEs: {"no"}}, nil},
			"",
			"postgres/shared-buffers postgres/autovacuum postgres/password-encryption postgres/ssl",
		},
		{"the pools not answered", run{Spec{PGSettings: settings}, cve, Answers{"pools": "60"}}, run{Spec{PGSettings: settings}, cve, nil}, "", "postgres/max-connections"},
		{"the connections opened not counted", run{opened, cve, requests}, run{counters(queues, queues), cve, requests}, "", "linux/reconnections"},
		{"the requests not answered", run{opened, cve, requests}, run{opened, cve, nil}, "", "linux/reconnections"},
		{"another stack's file", run{stack("application.properties", "server.port=80\n"), cve, nil}, run{stack("server.js", "s.keepAliveTimeout = 75000\n"), cve, nil}, "", "app/tomcat-threads app/tomcat-threads"},
		{"a proxy's file not read", run{nginx("http { ssl_protocols TLSv1; }\n"), cve, nil}, run{nginx("http { include conf.d/*.conf; }\n"), cve, nil}, "", "proxy/tls-protocols"},
		{"a proxy corrected", run{nginx("http { ssl_protocols TLSv1; }\n"), cve, nil}, run{nginx("http { ssl_protocols TLSv1.3; }\n"), cve, nil}, "proxy/tls-protocols", ""},
		{
			"nginx's release not given",
			run{Spec{ProxyConfig: file(upstream), ProxyVersion: "1.26.2"}, Selection{CVEs: {"no"}}, nil},
			run{nginx(upstream), Selection{CVEs: {"no"}}, nil},
			"", "proxy/upstream-keepalive proxy/tls-protocols",
		},
		{
			"nginx's release given neither time, a server corrected",
			run{nginx("http { server { listen 443 ssl; ssl_protocols TLSv1; } server { listen 8443 ssl; } }\n"), Selection{CVEs: {"no"}}, nil},
			run{nginx("http { server { listen 443 ssl; ssl_protocols TLSv1.2; } server { listen 8443 ssl; } }\n"), Selection{CVEs: {"no"}}, nil},
			"", "proxy/tls-protocols",
		},
		{
			"nginx's release given neither time, a server left to it",
			run{nginx("http { server { listen 443 ssl; ssl_protocols TLSv1; } server { listen 8443 ssl; } }\n"), Selection{CVEs: {"no"}}, nil},
			run{nginx("http { server { listen 443 ssl; } server { listen 8443 ssl; } }\n"), Selection{CVEs: {"no"}}, nil},
			"", "proxy/tls-protocols",
		},
		{
			"nginx's release given neither time, a proxy_pass left to it",
			run{nginx(passes("proxy_http_version 1.0;")), Selection{CVEs: {"no"}}, nil},
			run{nginx(passes("")), Selection{CVEs: {"no"}}, nil},
			"", "proxy/upstream-keepalive",
		},
		{"a firewall not known", run{filter(accepts), cve, nil}, run{filter(strings.Replace(accepts, "-j", "-m mark --mark 0x1 -j", 1)), cve, nil}, "", "firewall/postgres-exposed"},
		{"a firewall closed, IPv6 given neither time", run{filter(accepts), cve, nil}, run{filter(), cve, nil}, "firewall/postgres-exposed", ""},
		{
			"a Dockerfile cut short",
			run{Spec{Dockerfile: file("FROM scratch\nUSER root\n")}, cve, nil},
			run{Spec{Dockerfile: file("FROM scratch\nRUN <<EOF\n")}, cve, nil},
			"", "docker/multi-stage docker/user",
		},
		{"TLS 1.1 not tried again", shook(tls11), shook(tls12), "", "tls/legacy-version"},
		{"TLS 1.1 refused", shook(tls11), shook(tls12, none), "tls/legacy-version", ""},
		{"TLS 1.2 not tried again", shook(tls12Weak), shook(tls13), "", "tls/weak-cipher"},
		{"TLS 1.1 and its weak suite not tried again", shook("New, TLSv1.1, Cipher is AES128-SHA"), shook(tls12), "", "tls/legacy-version tls/weak-cipher"},
		{"TLS 1.2 with a sound suite", shook(tls12Weak), shook(tls12), "tls/weak-cipher", ""},
		{"one stack of two not given", timeouts(node(sound), spring), timeouts(node(sound)), "", "app/read-timeouts"},
		{"a stack more", timeouts(node(endless)), timeouts(node(sound), spring), "app/read-timeouts", ""},
		{"the container not given, a process is", run{container("GODEBUG=tls10server=1"), goOnly, nil}, run{process, goOnly, nil}, "", "go/godebug"},
		{"the container corrected", run{container("GODEBUG=tls10server=1"), goOnly, nil}, run{container("A=b"), goOnly, nil}, "go/godebug", ""},
		{"the host not given", run{Spec{Root: seedRoot(t, small)}, cve, nil}, run{Spec{PGSettings: settings}, cve, nil}, "", "linux/somaxconn"},
		{"the host corrected", run{Spec{Root: seedRoot(t, small)}, cve, nil}, run{Spec{Root: seedRoot(t, healthy)}, cve, nil}, "linux/somaxconn", ""},
	} {
		d := Compare(report(c.was), report(c.is))
		if got := strings.Join(rulesOf(d.Resolved), " "); got != c.resolved {
			t.Errorf("%s: resolved %q, want %q", c.name, got, c.resolved)
		}
		if got := strings.Join(rulesOf(d.NotReadAnyMore), " "); got != c.notRead {
			t.Errorf("%s: not read any more %q, want %q", c.name, got, c.notRead)
		}
		for _, s := range d.System {
			if strings.HasPrefix(s.Name, "net.core.") && c.notRead != "" && s.Is != "not in the report" {
				t.Errorf("%s: the system table says %+v", c.name, s)
			}
		}
	}
}

// TestTheNumbersOfATextAreSetAside: what moved in a finding that stands is a
// quantity, a release, a date, a place, the line of a log cited; an advisory's
// identifier and the key make another finding.
func TestTheNumbersOfATextAreSetAside(t *testing.T) {
	for _, c := range []struct {
		was, is string
		same    bool
	}{
		{"CVE-2021-0001 on PostgreSQL 14.0", "CVE-2021-0002 on PostgreSQL 14.0", false},
		{"the server accepts TLSv1 (a.txt)", "the server accepts TLSv1.1 (a.txt)", false},

		{"accepted, rules line 12: --dport 5432 packets 3 bytes 180", "accepted, rules line 14: --dport 5432 packets 9 bytes 540", true},
		{"proc/sys/net/ipv4/tcp_max_syn_backlog = 128 connections", "proc/sys/net/ipv4/tcp_max_syn_backlog = 512 connections", true},
		{"ListenOverflows +12, ListenDrops +3", "ListenOverflows +7, ListenDrops +31", true},
		{"3 gateway batches of 1.5 keys, GOMEMLIMIT 512MiB, -gateway-within 100us", "12 gateway batches of 1.7 keys, GOMEMLIMIT 640MiB, -gateway-within 50us", true},
		{"max_connections = 100, of which 3 reserved", "max_connections = 50, of which 5 reserved", true},
		{"--ulimit nofile=1024:2048", "--ulimit nofile=4096:8192", true},
		{"GO-2024-0001 in example.com/m/v2 v2.1.0", "GO-2024-0001 in example.com/m/v2 v2.1.3", true},
		{"built by go1.24.1", "built by go1.24.2", true},
		{"nginx 1.22.1, in the range of 12 advisories", "nginx 1.24.0, in the range of 8 advisories", true},
		{"process 42 sets GODEBUG=tls10server=1", "process 97 sets GODEBUG=tls10server=1", true},
		{"max-requests-per-conn 100, in /builds/job12/start.txt", "max-requests-per-conn 50, in /builds/job13/start.txt", true},
		{
			`2 line(s) of HikariCP's pool run dry in app.log, the first: "2026-12-01T10:00:00Z [exec-7] HikariPool-1 (conn12)"`,
			`9 line(s) of HikariCP's pool run dry in app.log, the first: "2026-12-02T11:30:09Z [exec-3] HikariPool-1 (conn47)"`, true,
		},
		{
			`1 line(s) naming EMFILE in app.log, the first: "{\"time\":1764583200000,\"reqId\":\"req-a1\"}"`,
			`1 line(s) naming EMFILE in app.log, the first: "{\"time\":1764669600000,\"reqId\":\"req-b7\"}"`, true,
		},
		{"1 connection(s) refused in postgresql-2026-12-12.log", "1 connection(s) refused in postgresql-2026-12-13.log", true},
		{"accepted, rules-20261212.txt line 12", "accepted, rules-20261213.txt line 12", true},
		{"FROM debian:trixie-20261101-slim", "FROM debian:trixie-20261201-slim", true},
	} {
		was, is := finding("x/y", c.was, ""), finding("x/y", c.is, "")
		if got := identity(&was) == identity(&is); got != c.same {
			t.Errorf("%q and %q are one finding: %t, want %t", c.was, c.is, got, c.same)
		}
		is.Key = "eth1"
		if identity(&was) == identity(&is) {
			t.Errorf("%q and %q, of another key, are one finding", c.was, c.is)
		}
	}
}

// TestAPortOpenAnotherWayTripsTheGate: one that was open over a family or by
// an interface, and is now over the other.
func TestAPortOpenAnotherWayTripsTheGate(t *testing.T) {
	open := func(ipv4, ipv6 string) []Finding {
		return firewallFindings(t, "# Generated by iptables-save v1.8.11\n"+iptablesInput("DROP", ipv4)+
			"# Generated by ip6tables-save v1.8.11\n"+iptablesInput("DROP", ipv6), "")
	}
	const accepts = "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT"
	by := func(name string) string { return strings.Replace(accepts, "-p", "-i "+name+" -p", 1) }
	for name, c := range map[string]struct {
		was, is []Finding
		tripped int
	}{
		"another family":    {open(accepts, ""), open("", accepts), 1},
		"another interface": {open(by("eth1"), ""), open(by("eth0"), ""), 1},
		"the same":          {open(accepts, ""), open(accepts, ""), 0},
		"closed":            {open(accepts, ""), open("", ""), 0},
	} {
		d := Compare(Report{Findings: c.was}, Report{Findings: c.is})
		if got, err := Gate([]string{"new", "security"}, c.is, &d); err != nil || len(got) != c.tripped {
			t.Errorf("%s: %v %v, want %d", name, got, err, c.tripped)
		}
	}
}

// TestARuleGivenFewerThanBeforeResolvesNothing: a rule that judges several
// files of one kind, or whose finding hangs on an input it runs without, the
// second run given one fewer; then given as many, and the fault corrected.
func TestARuleGivenFewerThanBeforeResolvesNothing(t *testing.T) {
	stack := func(name string, texts ...string) Spec {
		var files []string
		for _, text := range texts {
			files = append(files, seedFile(t, name, text))
		}
		return Spec{StackConfig: strings.Join(files, ",")}
	}
	const node, spring, dotnet, uvicorn = "server.js", "application.properties", "appsettings.json", "start.sh"
	const tuned, endless = "s.keepAliveTimeout = 75000;\n", "s.keepAliveTimeout = 75000; s.requestTimeout = 0;\n"
	const uvicornTuned = "uvicorn a:a --workers 4 --no-access-log --timeout-keep-alive 75\n"
	const threads = "spring.threads.virtual.enabled=true\nspring.datasource.hikari.maximum-pool-size=9\n"
	const limits = `{"Kestrel":{"Limits":{"KeepAliveTimeout":"%s"}}}`
	minute, forever := fmt.Sprintf(limits, "00:01:00"), fmt.Sprintf(limits, "-00:00:01")
	bare, sized := `{"ConnectionStrings":{"a":"Host=db"}}`, `{"ConnectionStrings":{"b":"Host=db;Maximum Pool Size=9"}}`
	shook := func(saved ...string) Spec {
		var files []string
		for _, s := range saved {
			files = append(files, seedFile(t, "s_client.txt", s))
		}
		return Spec{TLSHandshake: strings.Join(files, ",")}
	}
	const suite12, suite13 = ", TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256", ", TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256"
	weak, sound, refused := sClient("New, TLSv1.2, Cipher is ECDHE-RSA-AES128-SHA"), sClient("New"+suite12), sClient("New, (NONE), Cipher is (NONE)")
	old := sClient("New, TLSv1.1, Cipher is ECDHE-RSA-AES128-GCM-SHA256")
	whole, resumed := sClient("New"+suite13, "New"+suite13), sClient("New"+suite13, "Reused"+suite13)
	loaded := stack(spring, threads)
	loaded.LoadLine = seedFile(t, "stage.jsonl", stageLine(1_000_000, 10_000, 0, 0))
	opened := func(port, settings string) Spec {
		rule := "-A INPUT -p tcp -m tcp --dport " + port + " -j ACCEPT"
		return Spec{Firewall: seedFile(t, "rules", iptablesInput("DROP", rule)), PGSettings: seedFile(t, "s.csv", "name,setting,unit\n"+settings)}
	}
	noSettings := opened("5433", "")
	noSettings.PGSettings = ""

	for _, c := range []struct {
		rule                  string
		was, fewer, corrected Spec
	}{
		{"app/read-timeouts", stack(node, endless, tuned), stack(node, tuned), stack(node, tuned, tuned)},
		{"app/read-timeouts", stack(spring, threads, "server.tomcat.connection-timeout=-1\n"), stack(spring, threads), stack(spring, threads, threads)},
		{"app/read-timeouts", stack(dotnet, minute, forever), stack(dotnet, minute), stack(dotnet, minute, minute)},
		{"app/node-defaults", stack(node, "http.createServer(f);\n", tuned), stack(node, tuned), stack(node, tuned, tuned)},
		{"app/uvicorn-defaults", stack(uvicorn, "uvicorn a:a --workers 4 --no-access-log\n", uvicornTuned), stack(uvicorn, uvicornTuned), stack(uvicorn, uvicornTuned, uvicornTuned)},
		{"app/npgsql-pool", stack(dotnet, bare, sized), stack(dotnet, sized), stack(dotnet, sized, sized)},
		{"app/tomcat-threads", stack(spring, "server.port=80\n", threads+"spring.threads.virtual.enabled=false\n"), stack(spring, threads), stack(spring, threads, threads)},
		{"app/tomcat-threads", loaded, stack(spring, threads), Spec{StackConfig: stack(spring, threads+"server.tomcat.max-connections=20000\n").StackConfig, LoadLine: loaded.LoadLine}},
		{"firewall/postgres-exposed", opened("5433", "port,5433,\n"), noSettings, opened("22", "port,5433,\n")},
		{"firewall/postgres-exposed", opened("5433", "port,5433,\n"), opened("5433", "ssl,on,\n"), opened("22", "port,5433,\n")},
		{"tls/weak-cipher", shook(weak, sound), shook(sound), shook(sound, sound)},
		{"tls/legacy-version", shook(old, refused), shook(refused), shook(refused, refused)},
		{"tls/version-in-comparison", shook(sound, refused), shook(refused), shook(refused, refused)},
		{"tls/resumption-off", shook(whole, resumed), shook(resumed), shook(resumed, resumed)},
		{"tls/resumption-in-comparison", shook(whole, resumed), shook(whole), shook(whole, whole)},
	} {
		report := func(spec Spec) Report {
			target, sel := hostTarget(t, spec), Selection{CVEs: {"no"}}
			findings, err := Run(sel, nil, target)
			if err != nil {
				t.Fatal(err)
			}
			findings = slices.DeleteFunc(findings, func(f Finding) bool { return f.Rule != c.rule })
			return Report{Findings: findings, NotRead: NotRead(sel, nil, target), Rules: Selected(sel), Fed: Fed(sel, nil, target)}
		}
		was := report(c.was)
		if d := Compare(was, report(c.fewer)); len(d.Resolved) != 0 || len(d.NotReadAnyMore) == 0 {
			t.Errorf("%s given fewer: resolved %+v, not read any more %+v", c.rule, d.Resolved, d.NotReadAnyMore)
		}
		if d := Compare(was, report(c.corrected)); len(d.Resolved) == 0 || len(d.NotReadAnyMore) != 0 {
			t.Errorf("%s corrected: resolved %+v, not read any more %+v", c.rule, d.Resolved, d.NotReadAnyMore)
		}
	}
}

// TestAReportWithoutItsInputsResolvesNothingByThem: one written before the
// reports said what fed a rule leaves in doubt which input gave a finding.
func TestAReportWithoutItsInputsResolvesNothingByThem(t *testing.T) {
	was := Report{Findings: []Finding{finding("app/read-timeouts", "server.headersTimeout at 0", "")}}
	one := Report{Fed: map[string]map[string]int{"app/read-timeouts": {"node": 1}}}
	all := Report{Fed: map[string]map[string]int{"app/read-timeouts": {"kestrel": 1, "node": 1, "spring": 1}}}
	if d := Compare(was, one); len(d.Resolved) != 0 || len(d.NotReadAnyMore) != 1 {
		t.Errorf("one input given: %+v", d)
	}
	if d := Compare(was, all); len(d.Resolved) != 1 || len(d.NotReadAnyMore) != 0 {
		t.Errorf("every input given: %+v", d)
	}
	if d := Compare(one, Report{}); len(d.Resolved) != 0 {
		t.Errorf("no finding before: %+v", d)
	}
}

// TestAnAdvisoryNotDeterminedHidesItselfAlone: one that could not be judged
// this time says nothing of another that was fixed.
func TestAnAdvisoryNotDeterminedHidesItselfAlone(t *testing.T) {
	was := Report{Findings: []Finding{
		finding("deps/cve", "GO-2024-0001 in example.com/m v1.0.0", VerdictApplies),
		finding("deps/cve", "GO-2024-0002 in example.com/m v1.0.0", VerdictApplies),
	}}
	is := Report{Findings: []Finding{finding("deps/cve", "GO-2024-0002 in example.com/m v1.0.0, linked", VerdictUndetermined)}}
	d := Compare(was, is)
	if len(d.Resolved) != 1 || !strings.HasPrefix(d.Resolved[0].Current, "GO-2024-0001") ||
		len(d.NotReadAnyMore) != 1 || !strings.HasPrefix(d.NotReadAnyMore[0].Current, "GO-2024-0002") {
		t.Errorf("resolved %+v, not read any more %+v", d.Resolved, d.NotReadAnyMore)
	}
}

// TestTheAdvisoriesOfAFindingAreCompared: a finding that gathers several has
// the same text whichever they are.
func TestTheAdvisoriesOfAFindingAreCompared(t *testing.T) {
	group := func(text string, gathered ...Advisory) Report {
		f := finding("proxy/cve", text, VerdictUndetermined)
		f.Advisories = gathered
		return Report{Findings: []Finding{f}}
	}
	const ranged, unknown = "nginx 1.26.2, in the range of 2 advisories", "nginx release not given"
	one, two, three := Advisory{"CVE-1-1", true}, Advisory{"CVE-1-2", true}, Advisory{"CVE-1-3", true}
	doubted := Advisory{ID: two.ID}
	for _, c := range []struct {
		name                 string
		was, is              Report
		gate                 string
		tripped              int
		unchanged, notReadIt int
	}{
		{"the same two", group(ranged, one, two), group(ranged, one, two), "new", 0, 1, 0},
		{"one for another", group(ranged, one, two), group(ranged, one, three), "cve", 1, 0, 0},
		{"one no longer sure", group(ranged, one, two), group(ranged, one, doubted), "new", 0, 0, 0},
		{"one now sure", group(ranged, one, doubted), group(ranged, one, two), "cve", 1, 0, 0},
		{"in doubt under another text", group(ranged, one, two), group(unknown + ": CVE-1-2"), "cve", 0, 0, 1},
		{"others in doubt", group(ranged, one, two), group(unknown, Advisory{ID: three.ID}), "cve", 0, 0, 0},
	} {
		d := Compare(c.was, c.is)
		if got, err := Gate([]string{c.gate}, c.is.Findings, &d); err != nil || len(got) != c.tripped {
			t.Errorf("%s: the gate %s trips on %q, %v, want %d", c.name, c.gate, got, err, c.tripped)
		}
		if d.Unchanged != c.unchanged || len(d.NotReadAnyMore) != c.notReadIt {
			t.Errorf("%s: %d unchanged, %d not read any more, want %d and %d", c.name, d.Unchanged, len(d.NotReadAnyMore), c.unchanged, c.notReadIt)
		}
	}
}
