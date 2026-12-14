package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// A gestured rule is one whose findings name what they are about, and a way to
// give it a machine with some defects and none other.
type gestured struct {
	rule, what string
	of         func(defects ...string) Report
	one, two   string // two is empty for a rule that has no second, beside the first
	less       string // the first one, better and still a defect
	alone      bool   // the machine has one at most
	alike      bool   // the two bear one name: one for the other is not seen
	doubt      bool   // a file was not read, before and after: what goes is not resolved
}

// asRead is a report as the next run reads it.
func asRead(t *testing.T, r Report) Report {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out Report
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// compared is what the gate "new" and the comparison say of one rule.
func compared(t *testing.T, rule string, was, is Report) (causes []string, d Diff) {
	t.Helper()
	was = asRead(t, was)
	causes = tripped(t, rule, was, is)
	d = Compare(was, is)
	other := func(f Finding) bool { return f.Rule != rule }
	d.Appeared, d.Resolved = slices.DeleteFunc(d.Appeared, other), slices.DeleteFunc(d.Resolved, other)
	d.NotReadAnyMore = slices.DeleteFunc(d.NotReadAnyMore, other)
	d.Modified = slices.DeleteFunc(d.Modified, func(m Modified) bool { return m.Is.Rule != rule })
	return causes, d
}

// TestWhatOneGestureChangesIsWhatIsSaid: on one machine, a defect more, one
// fewer, one for another, one better or worse than it was, and nothing. The gate
// trips on one more, on another and on a worse one alone, and what stands is
// never said resolved.
func TestWhatOneGestureChangesIsWhatIsSaid(t *testing.T) {
	rows := gesturedRules(t)
	for _, c := range rows {
		none, one := c.of(), c.of(c.one)
		check := func(gesture string, was, is Report, trips, gone bool) {
			t.Helper()
			causes, d := compared(t, c.rule, was, is)
			if (len(causes) > 0) != trips {
				t.Errorf("%s, %s, %s: the gate says %q, want it tripped: %t", c.rule, c.what, gesture, causes, trips)
			}
			for _, f := range d.Resolved {
				// As many again of one name, and none of them is gone.
				as := func(r Report) (n int) {
					for _, g := range r.Findings {
						if g.Rule == f.Rule && g.Case == f.Case && g.Doc == f.Doc && slices.ContainsFunc(f.Names, func(n string) bool { return slices.Contains(g.Names, n) }) {
							n++
						}
					}
					return n
				}
				if !gone || c.doubt || as(is) >= as(was) {
					t.Errorf("%s, %s, %s: resolved %s %q", c.rule, c.what, gesture, f.Current, f.Names)
				}
			}
			if !gone && len(d.NotReadAnyMore) > 0 {
				t.Errorf("%s, %s, %s: not read any more: %+v", c.rule, c.what, gesture, d.NotReadAnyMore)
			}
		}
		check("nothing", one, c.of(c.one), false, false)
		check("the first one", none, one, true, false)
		check("the last one gone", one, none, false, true)
		if c.less != "" {
			check("the same, better", one, c.of(c.less), false, false)
			check("the same, worse", c.of(c.less), one, true, false)
		}
		if _, d := compared(t, c.rule, one, none); c.doubt && len(d.NotReadAnyMore)+len(d.Modified) == 0 || !c.doubt && len(d.Resolved) == 0 {
			t.Errorf("%s, %s: the last one gone is said %+v", c.rule, c.what, d)
		}
		if c.two == "" {
			continue
		}
		two := c.of(c.two)
		check("one for another", one, two, !c.alike, !c.alike)
		if c.alone {
			continue
		}
		both := c.of(c.one, c.two)
		check("one more", one, both, true, false)
		check("one fewer", both, one, false, true)
		check("the other one fewer", both, two, false, true)
		check("nothing, of two", both, c.of(c.one, c.two), false, false)
	}
	// Every rule that names something on a whole machine is asked.
	m := newMachine(t)
	for _, f := range reportOf(t, m.saved(t, 12, "Mon", m.iptables(12), nil), machineAnswers).Findings {
		if len(f.Names) > 0 && !slices.ContainsFunc(rows, func(c gestured) bool { return c.rule == f.Rule }) {
			t.Errorf("%s names %q and no gesture is made on it", f.Rule, f.Names)
		}
	}
}

// gesturedRules are the rules that name something, each with its gestures.
func gesturedRules(t *testing.T) []gestured {
	t.Helper()
	open := func(s Spec) Report { return reportOf(t, hostTarget(t, s), nil) }
	// joined is a file that says around, the defects where it has a %s.
	joined := func(sep, around string, defects []string) string {
		return strings.Replace(around, "%s", strings.Join(defects, sep), 1)
	}
	file := func(set func(*Spec, string), name, sep, around string) func(...string) Report {
		return func(defects ...string) Report {
			var s Spec
			set(&s, seedFile(t, name, joined(sep, around, defects)))
			return open(s)
		}
	}
	nginx := func(around string) func(...string) Report {
		return file(func(s *Spec, path string) { s.ProxyConfig, s.ProxyVersion = path, "1.26.2" }, "nginx.conf", "\n", "http { server_tokens off; "+around+" }\n")
	}
	proxy := func(sep, around string) func(...string) Report {
		return file(func(s *Spec, path string) { s.ProxyConfig = path }, "proxy", sep, around)
	}
	docker := func(around string) func(...string) Report {
		return file(func(s *Spec, path string) { s.Dockerfile = path }, "Dockerfile", "\n", around)
	}
	stack := func(name, sep, around string) func(...string) Report {
		return file(func(s *Spec, path string) { s.StackConfig = path }, name, sep, around)
	}
	hba := func(around string) func(...string) Report {
		return file(func(s *Spec, path string) { s.PGHBA = path }, "pg_hba.conf", "\n", around)
	}
	appLog := file(func(s *Spec, path string) { s.AppLog = path }, "app.log", "\n", "started\n%s\n")
	start := file(func(s *Spec, path string) { s.AppArgs = path }, "start.txt", " ", appR+"%s\n")
	container := func(from, around string) func(...string) Report {
		return file(func(s *Spec, path string) { s.ContainerJSON = path }, "web.json", ",", strings.Replace(setContainer, from, around, 1))
	}
	ruleset := func(policy string) func(...string) Report {
		return func(defects ...string) Report {
			return open(Spec{Firewall: seedFile(t, "rules", iptablesInput(policy, append([]string{"-A INPUT -i lo -j ACCEPT"}, defects...)...))})
		}
	}
	image := func(defects ...string) Report {
		target := &Target{Image: &ImageChain{
			Ref: "registry.example/app:v1", Digest: "sha256:0", Signatures: []string{"x"}, Attestations: []Attestation{{Predicate: "https://slsa.dev/provenance/v1"}},
		}}
		for _, name := range defects {
			target.Image = &ImageChain{Ref: "registry.example/" + name, Digest: "sha256:0"}
		}
		return reportOf(t, target, nil)
	}
	licences := func(defects ...string) Report {
		cached := map[string]string{"example.org/ok@v1.0.0|LICENSE": mitText}
		build := &debug.BuildInfo{Main: debug.Module{Path: "example.org/app"}, Deps: []*debug.Module{{Path: "example.org/ok", Version: "v1.0.0"}}}
		for _, path := range defects {
			name, text := "|LICENSE", gplText
			if strings.HasPrefix(path, "none") {
				name, text = "|", ""
			}
			cached[path+"@v1.0.0"+name] = text
			build.Deps = append(build.Deps, &debug.Module{Path: path, Version: "v1.0.0"})
		}
		return reportOf(t, &Target{BinaryPath: "app", ModCache: seedModCache(t, cached), Build: build}, nil)
	}
	advisories := func(defects ...string) Report {
		r := Report{Findings: []Finding{}}
		for _, d := range defects {
			id, module, _ := strings.Cut(d, " ")
			v := vulnFinding{ID: id, Module: module, Version: "v1.0.0", Verdict: VerdictApplies}
			f := v.finding()
			f.Rule = "deps/cve"
			r.Findings = append(r.Findings, f)
		}
		return r
	}
	sound := p256(t)
	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certs := map[string]string{}
	signer := p256(t)
	ca, root := issue(t, "ca", 900, signer, nil, nil)
	_, leaf := issue(t, "leaf", 365, sound, ca, signer)
	chain := func(days int, key crypto.Signer) func(...string) Report {
		return func(defects ...string) Report {
			var served strings.Builder
			for _, name := range defects {
				at := fmt.Sprint(name, days, key == crypto.Signer(weak))
				if certs[at] == "" {
					_, certs[at] = issue(t, name, days, key, ca, signer)
				}
				served.WriteString(certs[at])
			}
			return open(Spec{TLSChain: seedFile(t, "chain.pem", served.String()+leaf+root), Now: now})
		}
	}
	shook := func(defects ...string) Report {
		paths := []string{seedFile(t, "s.txt", sClient("New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256"))}
		for _, session := range append(defects, "(NONE), Cipher is (NONE)", "(NONE), Cipher is (NONE)")[:2] {
			paths = append(paths, seedFile(t, "s.txt", sClient("New, "+session)))
		}
		return open(Spec{TLSHandshake: strings.Join(paths, ",")})
	}
	nodes := func(defects ...string) Report {
		var paths []string
		for _, text := range append(defects, "", "")[:2] {
			paths = append(paths, seedFile(t, "server.js", "http.createServer(f).keepAliveTimeout = 75000; "+text+"\n"))
		}
		return open(Spec{StackConfig: strings.Join(paths, ",")})
	}
	const (
		kept     = "proxy_http_version 1.1; proxy_set_header Connection ''; "
		port     = " -p tcp -m tcp --dport 5432 -j "
		marked   = " -m mark --mark 0x1"
		upstream = "upstream a { server b:1; keepalive 9; } "
		caddy    = `{"apps":{"http":{"servers":{"srv0":{"routes":[%s]}}}}}`
		envoy    = `{"static_resources":{"listeners":[%s]}}`
		dial     = `{"handler":"reverse_proxy","transport":{"keep_alive":{"enabled":false}},"upstreams":[{"dial":"`
		policy   = `{"static_resources":{"listeners":[{"name":"https","filter_chains":[%s]}]}}`
		oldTLS   = `{"tls_params":{"tls_minimum_protocol_version":"TLSv1_0"}}`
		caddyTLS = `{"apps":{"http":{"servers":{"srv0":{"tls_connection_policies":[%s]}}}}}`
		role     = "rolname,rolsuper,rolcanlogin\npostgres,t,t\n%s\n"
	)
	location := func(path, with string) string {
		return "server { listen 80; server_name " + path + "; location / { proxy_pass http://a; " + with + "} }"
	}
	serverTLS := func(name, listen string) string {
		return "server { listen " + listen + " ssl; server_name " + name + "; ssl_protocols TLSv1 TLSv1.2; }"
	}
	route := func(prefix string) string { return `{"match":{"prefix":"` + prefix + `"},"route":{"cluster":"a"}}` }
	backend := func(name, with string) string { return "backend " + name + "\n  mode http\n" + with }
	const waits = "  timeout connect 5s\n"
	// A doubt that was there before and is there after, beside the defects.
	const (
		include = "include conf.d/*.conf; "
		never   = "\ninclude never.conf\n"
		neverOn = "server { listen 80; proxy_buffering on; %s }"
	)
	beside := []gestured{
		{rule: "docker/minimal-runtime", what: "an image beside one not known", of: docker("FROM $X AS s-0\n%s\nFROM s-$TARGETARCH\nUSER 1\n"), one: "FROM debian:12 AS s-1", two: "FROM alpine:3 AS s-2"},
		{rule: portExposed, what: "an interface beside one not known", of: func(defects ...string) Report {
			return ruleset("DROP")(append(defects, "-A INPUT -i eth9"+marked+port+"ACCEPT")...)
		}, one: "-A INPUT -i eth0" + port + "ACCEPT", two: "-A INPUT -i eth1" + port + "ACCEPT"},
		{rule: "postgres/hba-trust", what: "a record beside a file not read", of: hba("local all all peer\n%s" + never), one: "host all a 0.0.0.0/0 trust", two: "host all b 0.0.0.0/0 trust", doubt: true},
		{rule: "postgres/hba-trust", what: "a record of the socket beside a file not read", of: hba("host all all all scram-sha-256\n%s" + never), one: "local all a trust", two: "local all b trust", doubt: true},
		{rule: "postgres/hba-md5", what: "a record beside a file not read", of: hba("local all all peer\n%s" + never), one: "host all a 0.0.0.0/0 md5", two: "host all b 0.0.0.0/0 md5", doubt: true},
		{rule: "proxy/buffering", what: "a location beside a file not read", of: nginx(include + neverOn), one: "location /a { proxy_pass http://a; }", two: "location /b { proxy_pass http://a; }", doubt: true},
		{rule: "proxy/buffering", what: "a location that a file not read may set", of: nginx(include + "%s"), one: location("a", ""), two: location("b", ""), doubt: true},
		{rule: "proxy/forwarded-for", what: "a location that a file not read may set", of: nginx(include + "%s"), one: location("a", ""), two: location("b", ""), doubt: true},
		{rule: "proxy/tls-protocols", what: "a server beside a file not read", of: nginx(include + "%s"), one: serverTLS("a", "443"), two: serverTLS("b", "443"), doubt: true},
		{rule: "proxy/tls-protocols", what: "a server that a file not read may set", of: nginx(include + "%s"), one: "server { listen 443 ssl; server_name a; }", two: "server { listen 443 ssl; server_name b; }", doubt: true},
		{rule: "proxy/upstream-keepalive", what: "a host that a file not read may set", of: nginx(include + "%s"), one: "server { location / { proxy_pass http://app1:80; } }", two: "server { location / { proxy_pass http://app2:80; } }", doubt: true},
		{rule: "proxy/upstream-keepalive", what: "a variable beside a file not read", of: nginx(include + "server { %s }"), one: "location /a { proxy_pass http://$a; " + kept + "}", two: "location /b { proxy_pass http://$b; " + kept + "}", doubt: true},
		{rule: "tls/cert-chain", what: "a certificate followed by no issuer of its own", of: chain(365, sound), one: "a", two: "b"},
	}
	return append(beside, []gestured{
		{rule: "app/db-in-clear", what: "a host", of: start, one: "-db db1:5432", two: "-db db2:5432", alone: true},
		{rule: "app/max-requests-per-conn", what: "a transport", of: start, one: "-transport httpstream-h1 -max-requests-per-conn 9", two: "-transport httpstream-h2 -max-requests-per-conn 9", alone: true},
		{rule: "app/node-defaults", what: "a pool", of: stack("server.js", "\n", "s.keepAliveTimeout = 75000;\n%s\n"), one: "new Pool()", two: "new Pool({})", alike: true},
		{rule: "app/node-defaults", what: "a pool not known", of: stack("server.js", "\n", "s.keepAliveTimeout = 75000;\n%s\n"), one: "new Pool(a)", two: "new Pool(b)", alike: true},
		{rule: "app/npgsql-pool", what: "a connection string", of: stack("appsettings.json", ",", `{"ConnectionStrings":{"db0":"Host=db;Maximum Pool Size=9",%s}}`), one: `"db1":"Host=db"`, two: `"db2":"Host=db"`},
		{rule: "app/pool-exhausted", what: "a pool", of: appLog, one: poolDry[0].words, two: poolDry[1].words},
		{rule: "app/read-timeouts", what: "a timeout", of: stack("server.js", "\n", "http.createServer(f);\n%s\n"), one: "s.keepAliveTimeout = 0;", two: "s.requestTimeout = 0;"},
		{rule: "app/read-timeouts", what: "a timeout not read", of: stack("server.js", "\n", "http.createServer(f);\n%s\n"), one: "s.keepAliveTimeout = t;", two: "s.requestTimeout = t;"},
		{rule: "app/read-timeouts", what: "a file", of: nodes, one: "s.requestTimeout = 0;", two: " s.requestTimeout = 0;", alike: true},
		{rule: "app/statement-cancelled", what: "a bound", of: appLog, one: pgCancelled[0].words, two: pgCancelled[1].words},
		{rule: "container/docker-socket", what: "a mount", of: container(`"Mounts": []`, `"Mounts": [%s]`), one: `{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/a/docker.sock"}`, two: `{"Type":"bind","Source":"/run","Destination":"/b"}`},
		{rule: "container/network", what: "a network", of: func(defects ...string) Report {
			return container(`"NetworkMode": "host"`, `"NetworkMode": "`+strings.Join(append(defects, "host")[:1], "")+`"`)()
		}, one: "bridge", two: "app", alone: true},
		{rule: "go/godebug", what: "a setting", of: container(`"PATH=/usr/bin"`, `"GODEBUG=%s"`), one: "tlsrsakex=1", two: "x509sha1=1"},
		{rule: "deps/license", what: "a module", of: licences, one: "example.org/a", two: "example.org/b"},
		{rule: "deps/license", what: "a module of no licence", of: licences, one: "none.example/a", two: "none.example/b"},
		{rule: "deps/cve", what: "an advisory", of: advisories, one: "GO-1 example.org/a", two: "GO-2 example.org/a"},
		{rule: "deps/cve", what: "a module", of: advisories, one: "GO-1 example.org/a", two: "GO-1 example.org/b"},
		{rule: "docker/image-signature", what: "an image", of: image, one: "a:v1", two: "b:v1", alone: true},
		{rule: "docker/image-provenance", what: "an image", of: image, one: "a:v1", two: "b:v1", alone: true},
		{rule: "docker/minimal-runtime", what: "an image", of: docker("FROM scratch AS s-0\n%s\nFROM s-$TARGETARCH\nUSER 1\n"), one: "FROM debian:12 AS s-1", two: "FROM alpine:3 AS s-2"},
		{rule: "docker/minimal-runtime", what: "an image not known", of: docker("FROM scratch AS s-0\n%s\nFROM s-$TARGETARCH\nUSER 1\n"), one: "FROM $A AS s-1", two: "FROM $B AS s-2"},
		{rule: "docker/no-secret", what: "a variable", of: docker("FROM scratch\n%s\n"), one: "ENV API_KEY1=x", two: "ARG API_KEY2=x"},
		{rule: "docker/no-secret", what: "a variable given twice", of: docker("FROM scratch AS a\n%s\n"), one: "ENV API_KEY=x", two: "FROM scratch\nENV API_KEY=x", alike: true},
		{rule: "docker/pinned-base", what: "an image", of: docker("%s\nFROM scratch\n"), one: "FROM debian:12", two: "FROM alpine:3"},
		{rule: "docker/pinned-base", what: "an image twice", of: docker("%s\nFROM scratch\n"), one: "FROM debian:12 AS a", two: "FROM debian:12 AS b", alike: true},
		{rule: "docker/user", what: "an image", of: docker("FROM scratch AS s-0\nUSER 1\n%s\nFROM s-$TARGETARCH\n"), one: "FROM debian:12 AS s-1", two: "FROM alpine:3 AS s-2"},
		{rule: "firewall/postgres-exposed", what: "an interface", of: ruleset("DROP"), one: "-A INPUT -i eth0" + port + "ACCEPT", two: "-A INPUT -i eth1" + port + "ACCEPT"},
		{rule: "firewall/postgres-exposed", what: "an interface not known", of: ruleset("DROP"), one: "-A INPUT -i eth0" + marked + port + "ACCEPT", two: "-A INPUT -i eth1" + marked + port + "ACCEPT"},
		{rule: portExposed, what: "every interface", of: ruleset("DROP"), one: "-A INPUT" + port + "ACCEPT", less: "-A INPUT -i eth0" + port + "ACCEPT"},
		{rule: portExposed, what: "every interface but one", of: ruleset("DROP"), one: "-A INPUT -i eth1" + port + "DROP\n-A INPUT" + port + "ACCEPT", less: "-A INPUT -i eth0" + port + "ACCEPT"},
		{rule: "linux/oom-kill", what: "a process", of: file(func(s *Spec, path string) { s.KernelLog = path }, "kern.log", "\n", "booted\n%s\n"), one: "Out of memory: Killed process 42 (app) total-vm:1kB", two: "Out of memory: Killed process 43 (java) total-vm:1kB"},
		{rule: "postgres/hba-trust", what: "a record", of: hba("local all all peer\n%s\n"), one: "host all a 0.0.0.0/0 trust", less: "hostssl all a 0.0.0.0/0 trust", two: "host all b 0.0.0.0/0 trust"},
		{rule: "postgres/hba-trust", what: "a record of the socket", of: hba("host all all all scram-sha-256\n%s\n"), one: "local all a trust", two: "local all b trust"},
		{rule: "postgres/hba-md5", what: "a record", of: hba("local all all peer\n%s\n"), one: "host all a 0.0.0.0/0 md5", less: "hostssl all a 0.0.0.0/0 md5", two: "host all b 0.0.0.0/0 password"},
		{rule: "postgres/hba-trust", what: "a record after one that takes TLS from it", of: hba("%s\n"), one: "host all a 0.0.0.0/0 trust", less: "hostssl all all 0.0.0.0/0 scram-sha-256\nhost all a 0.0.0.0/0 trust"},
		{rule: "postgres/hba-trust", what: "a record after one that takes a user from it", of: hba("%s\n"), one: "host all all 10.0.0.0/8 trust", less: "host all postgres 10.0.0.0/8 scram-sha-256\nhost all all 10.0.0.0/8 trust"},
		{rule: "postgres/hba-trust", what: "a record of the socket after one that takes a user from it", of: hba("%s\n"), one: "local all all trust", less: "local all postgres peer\nlocal all all trust"},
		{rule: "postgres/hba-trust", what: "a record that asks for a certificate", of: hba("local all all peer\n%s\n"), one: "hostssl all a 0.0.0.0/0 trust", less: "hostssl all a 0.0.0.0/0 trust clientcert=verify-full"},
		{rule: "postgres/hba-md5", what: "a record after one that refuses a user", of: hba("%s\n"), one: "host all all 0.0.0.0/0 md5", less: "host all postgres 0.0.0.0/0 reject\nhost all all 0.0.0.0/0 md5"},
		{rule: "postgres/superusers", what: "a role", of: file(func(s *Spec, path string) { s.PGRoles = path }, "roles.csv", "\n", role), one: "a,t,t", two: "b,t,t"},
		{rule: "proxy/buffering", what: "a location", of: nginx("server { listen 80; %s }"), one: "location /a { proxy_pass http://a; }", two: "location /b { proxy_pass http://a; }"},
		{rule: "proxy/buffering", what: "a server of one name", of: nginx("%s"), one: location("a", ""), two: location("a", "proxy_redirect off; "), alike: true},
		{rule: "proxy/forwarded-for", what: "a server", of: nginx("%s"), one: location("a", ""), two: location("b", "")},
		{rule: "proxy/forwarded-for", what: "a section", of: proxy("", "defaults\n  timeout client 5s\n%s"), one: backend("a", ""), two: backend("b", "")},
		{rule: "proxy/forwarded-for", what: "a connection manager", of: proxy(",", envoy), one: `{"@type":"HttpConnectionManager","stat_prefix":"a"}`, two: `{"@type":"HttpConnectionManager","stat_prefix":"b"}`},
		{rule: "proxy/forwarded-for", what: "a connection manager of one name", of: proxy(",", envoy), one: `{"@type":"HttpConnectionManager"}`, two: `{"@type":"HttpConnectionManager","x":1}`, alike: true},
		{rule: "proxy/timeouts", what: "a section", of: proxy("", "global\n  daemon\n%s"), one: backend("a", waits), two: backend("b", waits)},
		{rule: "proxy/timeouts", what: "a route", of: proxy(",", envoy), one: route("/a"), two: route("/b")},
		{rule: "proxy/timeouts", what: "a route twice", of: proxy(",", envoy), one: route("/a"), two: `{"x":1,` + route("/a")[1:], alike: true},
		{rule: "proxy/tls-protocols", what: "a server", of: nginx("%s"), one: serverTLS("a", "443"), two: serverTLS("b", "443")},
		{rule: "proxy/tls-protocols", what: "a server of one name", of: nginx("%s"), one: serverTLS("a", "443"), two: serverTLS("a", "8443"), alike: true},
		{rule: "proxy/tls-protocols", what: "a server left to the release", of: nginx("%s"), one: "server { listen 443 ssl; server_name a; }", two: "server { listen 443 ssl; server_name b; }"},
		{rule: "proxy/tls-protocols", what: "a bind", of: proxy("", "frontend a\n  timeout client 5s\n%s"), one: "  bind :443 ssl ssl-min-ver TLSv1.1\n", two: "  bind :8443 ssl ssl-min-ver TLSv1.1\n"},
		{rule: "proxy/tls-protocols", what: "a server's versions", of: nginx("server { server_name a; %s }"), one: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", less: "ssl_protocols TLSv1.1 TLSv1.2;"},
		{rule: "proxy/tls-protocols", what: "a bind's minimum", of: proxy("", "frontend a\n  timeout client 5s\n%s"), one: "  bind :443 ssl ssl-min-ver SSLv3\n", less: "  bind :443 ssl ssl-min-ver TLSv1.0\n"},
		{rule: "proxy/tls-protocols", what: "a bind's maximum", of: proxy("", "frontend a\n  timeout client 5s\n%s"), one: "  bind :443 ssl ssl-min-ver TLSv1.0\n", less: "  bind :443 ssl ssl-min-ver TLSv1.0 ssl-max-ver TLSv1.0\n"},
		{rule: "proxy/tls-protocols", what: "Caddy's policy", of: proxy(",", caddyTLS), one: `{"protocol_min":"tls1.0"}`, less: `{"protocol_min":"tls1.1"}`, two: `{"protocol_min":"tls1.0","x":1}`, alike: true},
		{rule: "proxy/tls-protocols", what: "Envoy's filter chain", of: proxy(",", policy), one: oldTLS, less: strings.Replace(oldTLS, "1_0", "1_1", 1), two: `{"x":1,` + oldTLS[1:], alike: true},
		{rule: "proxy/tls-protocols", what: "Envoy's maximum", of: proxy(",", policy), one: oldTLS, less: strings.Replace(oldTLS, `"}`, `","tls_maximum_protocol_version":"TLSv1_0"}`, 1)},
		{rule: "proxy/upstream-keepalive", what: "a host", of: nginx("%s"), one: "server { location / { proxy_pass http://app1:80; } }", two: "server { location / { proxy_pass http://app2:80; } }"},
		{rule: "proxy/upstream-keepalive", what: "a location to one host", of: nginx("server { %s }"), one: "location /a { proxy_pass http://app:80; " + kept + "}", two: "location /b { proxy_pass http://app:80; " + kept + "}", alike: true},
		{rule: "proxy/upstream-keepalive", what: "a location that closes whatever it passes to", of: nginx("%s"), one: "server { location / { proxy_pass http://app:80; } }", less: "upstream app { server app:80; keepalive 9; } server { location / { proxy_pass http://app; } }"},
		{rule: "proxy/upstream-keepalive", what: "a location that closes whatever its upstream keeps", of: nginx("%s"), one: "upstream a { server b:1; } server { location / { proxy_pass http://a; } }", less: "upstream a { server b:1; keepalive 9; } server { location / { proxy_pass http://a; } }"},
		{rule: "proxy/upstream-keepalive", what: "an upstream that keeps none, and a location", of: nginx("%s"), one: "upstream a { server b:1; keepalive 0; } server { location / { proxy_pass http://a; } }", less: "upstream a { server b:1; keepalive 9; } server { location / { proxy_pass http://a; } }"},
		{rule: "proxy/upstream-keepalive", what: "a location", of: nginx(upstream + "server { %s }"), one: "location /a { proxy_pass http://a; }", two: "location /b { proxy_pass http://a; }"},
		{rule: "proxy/upstream-keepalive", what: "a variable", of: nginx("server { %s }"), one: "location /a { proxy_pass http://$a; " + kept + "}", two: "location /b { proxy_pass http://$b; " + kept + "}"},
		{rule: "proxy/upstream-keepalive", what: "a section", of: proxy("", "defaults\n  mode http\n%s"), one: backend("a", "  option httpclose\n"), two: backend("b", "  option httpclose\n")},
		{rule: "proxy/upstream-keepalive", what: "Caddy's upstream", of: proxy(",", caddy), one: dial + `app1:80"}]}`, two: dial + `app2:80"}]}`},
		{rule: "proxy/upstream-keepalive", what: "Caddy's upstream by its address", of: proxy(",", caddy), one: dial + `10.0.0.1:80"}]}`, two: dial + `10.0.0.1:81"}]}`, alike: true},
		{rule: "proxy/upstream-keepalive", what: "Envoy's cluster", of: proxy(",", `{"static_resources":{"clusters":[%s]}}`), one: `{"name":"a","max_requests_per_connection":9}`, two: `{"name":"b","max_requests_per_connection":9}`},
		{rule: "proxy/upstream-keepalive", what: "Envoy's cluster of no name", of: proxy(",", `{"static_resources":{"clusters":[%s]}}`), one: `{"max_requests_per_connection":9}`, two: `{"max_requests_per_connection":8}`, alike: true},
		{rule: "tls/cert-expiry", what: "a certificate", of: chain(9, sound), one: "a", two: "b"},
		{rule: "tls/cert-key", what: "a certificate", of: chain(365, weak), one: "a", two: "b"},
		{rule: "tls/legacy-version", what: "a version", of: shook, one: "TLSv1.1, Cipher is ECDHE-RSA-AES128-SHA", two: "TLSv1, Cipher is ECDHE-RSA-AES128-SHA"},
		{rule: "tls/weak-cipher", what: "a suite", of: shook, one: "TLSv1.2, Cipher is ECDHE-RSA-AES128-SHA", two: "TLSv1.2, Cipher is ECDHE-RSA-AES256-SHA"},
	}...)
}

// TestWhatIsSaidTwiceIsOneThing: what a rule meets by two ways is named once,
// so that one way fewer or one more is no defect.
func TestWhatIsSaidTwiceIsOneThing(t *testing.T) {
	proxy := func(text string) Spec {
		return Spec{ProxyConfig: seedFile(t, "proxy", text), ProxyVersion: "1.26.2"}
	}
	const around = "http { upstream a { server b:1; keepalive 9; } server { listen 80; location / { proxy_pass http://a; "
	for what, c := range map[string]struct {
		rule string
		spec Spec
		want []string
	}{
		"a location that closes by two settings":                     {"proxy/upstream-keepalive", proxy(around + "proxy_http_version 1.0; proxy_set_header Connection close; } } }\n"), []string{"server 80 location /"}},
		"an upstream that two locations pass to":                     {"proxy/upstream-keepalive", proxy("http { upstream a { server b:1; } proxy_http_version 1.1; proxy_set_header Connection ''; server { location /a { proxy_pass http://a; } location /b { proxy_pass http://a; } } }\n"), []string{"a"}},
		"a section that closes by two options":                       {"proxy/upstream-keepalive", proxy("backend a\n  option httpclose\n  http-reuse never\n"), []string{"backend a"}},
		"a cluster that closes by two settings":                      {"proxy/upstream-keepalive", proxy(`{"static_resources":{"clusters":[{"name":"a","max_requests_per_connection":9,"common_http_protocol_options":{"max_requests_per_connection":9}}]}}`), []string{"a"}},
		"a version given twice":                                      {"proxy/tls-protocols", proxy("http { ssl_protocols TLSv1 TLSv1 TLSv1.2; }\n"), []string{"http TLSv1"}},
		"a base that two stages start from":                          {"docker/minimal-runtime", Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM debian:12 AS s-1\nFROM debian:12 AS s-2\nFROM s-$TARGETARCH\n")}, []string{"debian"}},
		"a base that two stages start from under two tags":           {"docker/minimal-runtime", Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM debian:13 AS s-1\nFROM debian:12 AS s-2\nFROM s-$TARGETARCH\n")}, []string{"debian"}},
		"a base that two stages start from under two tags not known": {"docker/minimal-runtime", Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM debian:$TARGETARCH AS s-1\nFROM debian:$TARGETOS AS s-2\nFROM s-$TARGETARCH\n")}, []string{"debian"}},
		"a setting given twice":                                      {"go/godebug", Spec{ContainerJSON: seedFile(t, "web.json", strings.Replace(seededContainer, "tlsrsakex=1,", "x509sha1=1,", 1))}, []string{"the container x509sha1=1"}},
		"a process killed twice, which is counted":                   {"linux/oom-kill", Spec{KernelLog: seedFile(t, "k.log", strings.Repeat("Killed process 42 (app) total-vm:1kB\n", 2))}, []string{"app"}},
		"a user that two records admit alike":                        {"postgres/hba-trust", Spec{PGHBA: seedFile(t, "hba.conf", "hostssl all a 10.0.0.0/8 trust\nhostssl all b,a 10.0.0.0/8 trust\n")}, []string{"all a 10.0.0.0/8 trust over TLS", "all b 10.0.0.0/8 trust over TLS"}},
	} {
		r := reportOf(t, hostTarget(t, c.spec), nil)
		i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Rule == c.rule })
		if i < 0 || !slices.Equal(r.Findings[i].Names, c.want) {
			t.Errorf("%s: %+v, want %q named", what, r.Findings, c.want)
		}
	}
}

// TestAValueThatIsNoLongerReadResolvesNothing: a defect set right and one left
// to an expression are told apart, whatever else is left to one.
func TestAValueThatIsNoLongerReadResolvesNothing(t *testing.T) {
	const kept = "s.keepAliveTimeout = 75000; "
	for name, c := range map[string]struct {
		rule    string
		was, is []string // what each server's file says
	}{
		"a timeout, another file's being an expression": {"app/read-timeouts", []string{"s.requestTimeout = t;", "s.requestTimeout = 0;"}, []string{"s.requestTimeout = t;", "s.requestTimeout = t;"}},
		"a timeout, another one being an expression":    {"app/read-timeouts", []string{"s.requestTimeout = 0; s.headersTimeout = t;"}, []string{"s.requestTimeout = t; s.headersTimeout = t;"}},
		"a pool, another being given an expression":     {"app/node-defaults", []string{"new Pool(); new Pool(c);"}, []string{"new Pool(c); new Pool(c);"}},
	} {
		given := func(texts []string) Report {
			var paths []string
			for _, text := range texts {
				paths = append(paths, seedFile(t, "server.js", kept+text+"\n"))
			}
			return reportOf(t, hostTarget(t, Spec{StackConfig: strings.Join(paths, ",")}), nil)
		}
		if _, d := compared(t, c.rule, given(c.was), given(c.is)); len(d.Resolved) > 0 || len(d.NotReadAnyMore) == 0 {
			t.Errorf("%s: resolved %+v, not read any more %+v", name, d.Resolved, d.NotReadAnyMore)
		}
	}
	// A port open on eth0, the one of eth9 not known; then a line not read.
	ruleset := func(more string) Report {
		const port = " -p tcp -m tcp --dport 5432 -j ACCEPT"
		rules := iptablesInput("DROP", "-A INPUT -i eth0"+port, "-A INPUT -i eth9 -m mark --mark 0x1"+port) + more
		return reportOf(t, hostTarget(t, Spec{Firewall: seedFile(t, "rules", rules)}), nil)
	}
	if _, d := compared(t, portExposed, ruleset(""), ruleset("a line of another tool\n")); len(d.Resolved) > 0 || len(d.NotReadAnyMore) == 0 {
		t.Errorf("a ruleset not read whole: resolved %+v, not read any more %+v", d.Resolved, d.NotReadAnyMore)
	}
}

// TestWhatIsNotUTF8IsComparedAsItIsWritten: a report in JSON holds no other
// text, and the one of this run says the same of the same machine.
func TestWhatIsNotUTF8IsComparedAsItIsWritten(t *testing.T) {
	root := lowRoot()
	root["proc/sys/kernel/osrelease"] = "6.1-caf\xe9"
	target := hostTarget(t, Spec{
		Root: seedRoot(t, root), PGHBA: seedFile(t, "hba.conf", "host all caf\xe9 0.0.0.0/0 trust\ninclude caf\xe9.conf\n"), ProxyVersion: "1.26.2",
		ProxyConfig: seedFile(t, "nginx.conf", "http { server { listen 80; server_name caf\xe9; location /caf\xe9\xe8 { proxy_pass http://caf\xe9; } } }\n"),
		PGRoles:     seedFile(t, "roles.csv", "rolname,rolsuper,rolcanlogin\npostgres,t,t\ncaf\xe9,t,t\n"),
		AppLog:      seedFile(t, "app.log", "caf\xe9: "+poolDry[0].words+"\n"),
	})
	r := reportOf(t, target, nil)
	r.System = System(target)
	if d := Compare(asRead(t, r), r); d.Unchanged != len(r.Findings) || len(d.System) > 0 {
		t.Errorf("the same report, read back: %+v", d)
	}
}

// TestAListNamesEachOfItsMembers: a defect that lists what it is about is the
// same one when the list is longer or shorter, new for what is more, and never
// resolved while some of it stands.
func TestAListNamesEachOfItsMembers(t *testing.T) {
	nginx := func(text string) Spec {
		return Spec{ProxyConfig: seedFile(t, "nginx.conf", "http { "+text+" }\n"), ProxyVersion: "1.26.2"}
	}
	server := func(names, locations string) Spec {
		return nginx("server { listen 443 ssl; server_name " + names + "; ssl_protocols TLSv1 TLSv1.2; " + locations + " }")
	}
	hba := func(users string) Spec {
		return Spec{PGHBA: seedFile(t, "hba.conf", "host all "+users+" 0.0.0.0/0 trust\n")}
	}
	records := func(lines ...string) Spec {
		return Spec{PGHBA: seedFile(t, "hba.conf", strings.Join(lines, "\n")+"\n")}
	}
	bind := func(addresses string) Spec {
		return Spec{ProxyConfig: seedFile(t, "haproxy.cfg", "frontend a\n  bind "+addresses+" ssl ssl-min-ver TLSv1.1\n")}
	}
	const port = " -p tcp -m tcp --dport 5432 -j "
	ruleset := func(policy string, rules ...string) Spec {
		return Spec{Firewall: seedFile(t, "rules", iptablesInput(policy, append([]string{"-A INPUT -i lo -j ACCEPT"}, rules...)...))}
	}
	refusedOn := func(policy string, interfaces []string, last ...string) Spec {
		var rules []string
		for _, name := range interfaces {
			rules = append(rules, "-A INPUT -i "+name+port+"DROP")
		}
		return ruleset(policy, append(rules, last...)...)
	}
	refused := func(interfaces ...string) Spec { return refusedOn("DROP", interfaces, "-A INPUT"+port+"ACCEPT") }
	// Nothing says which network the policy lets in: a doubt.
	byPolicy := func(interfaces ...string) Spec { return refusedOn("ACCEPT", interfaces) }
	over := func(kind, database string) Spec {
		return Spec{PGHBA: seedFile(t, "hba.conf", kind+" "+database+" all 0.0.0.0/0 trust\n")}
	}
	many := func(n int, more ...string) string {
		for i := range n {
			more = append(more, fmt.Sprintf("app%03d", i))
		}
		return strings.Join(more, ",")
	}
	marked := func(policy string, rules ...string) Spec {
		return ruleset(policy, append(rules, "-A INPUT -i eth9 -m mark --mark 0x1"+port+"DROP")...)
	}
	nft := func(rules ...string) Spec {
		return Spec{Firewall: seedFile(t, "rules", nftInput("drop", append([]string{`iif "lo" accept`}, rules...)...))}
	}
	family := func(rules ...string) Spec { return ruleset("DROP", rules...) }
	const (
		br1, br2, brPart = "-A INPUT -i br-1" + port, "-A INPUT -i br-2" + port, "-A INPUT -i br-1+" + port
		brs, brsMarked   = "-A INPUT -i br-+" + port, "-A INPUT -i br-+ -m mark --mark 0x1" + port
		others           = "-A INPUT" + port + "ACCEPT"
		anyMarked        = "-A INPUT -m mark --mark 0x1" + port + "ACCEPT"
		br1Marked        = "-A INPUT -i br-1 -m mark --mark 0x1" + port + "ACCEPT"
		eth9Marked       = "-A INPUT -i eth9 -m mark --mark 0x1" + port + "ACCEPT"
	)
	stages := func(one, two string) Spec {
		return Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM "+one+" AS s-1\nFROM "+two+" AS s-2\nFROM s-$TARGETARCH\n")}
	}
	const eth0, eth1, accepted = `iifname "eth0" tcp dport 5432 drop`, `iifname "eth1" tcp dport 5432 drop`, "meta nfproto ipv4 tcp dport 5432 accept"
	const buffered, streamed = "location %s { proxy_pass http://a; } ", "location %s { proxy_pass http://a; proxy_buffering off; } "
	deep := strings.Repeat("/a-long-path", 100)
	for _, c := range []struct {
		what, rule string
		was, is    Spec
		more       bool // it is about one thing more
	}{
		{"an alias more", "proxy/tls-protocols", server("a", ""), server("a www.a", ""), false},
		{"an alias fewer", "proxy/tls-protocols", server("a www.a", ""), server("a", ""), false},
		{"an alias more, of a location", "proxy/buffering", server("a", "location / { proxy_pass http://a; }"), server("a www.a", "location / { proxy_pass http://a; }"), false},
		{"another server's alias", "proxy/tls-protocols", server("a www.a", ""), server("b www.a", ""), true},
		{
			"the other of two long locations", "proxy/buffering",
			server("a", fmt.Sprintf(buffered+streamed, deep+"/v1", deep+"/v2")), server("a", fmt.Sprintf(buffered+streamed, deep+"/v2", deep+"/v1")), true,
		},
		{"a user fewer", "postgres/hba-trust", hba("alice,bob"), hba("alice"), false},
		{"a user more", "postgres/hba-trust", hba("alice"), hba("alice,bob"), true},
		{"a user of a hundred fewer", "postgres/hba-trust", hba(many(100)), hba(many(99)), false},
		{"a long list over TLS alone", "postgres/hba-trust", over("host", many(maxHBANames+1)), over("hostssl", many(maxHBANames+1)), false},
		{"TCP over TLS, then in clear too", "postgres/hba-trust", over("hostssl", "all"), over("hostnogssenc", "all"), true},
		{"TCP in clear, then over TLS", "postgres/hba-trust", over("hostnossl", "all"), over("hostnogssenc", "all"), true},
		{"TCP but GSSAPI, then all", "postgres/hba-trust", over("hostnogssenc", "all"), over("host", "all"), true},
		{"all TCP, then GSSAPI alone", "postgres/hba-trust", over("host", "all"), over("hostgssenc", "all"), false},
		{"the users of a long list in another order", "postgres/hba-trust", hba(many(maxHBANames + 1)), hba(many(maxHBANames, fmt.Sprintf("app%03d", maxHBANames))), false},
		{"a user more, whom an earlier record decides", "postgres/hba-trust", records("host all bob all reject", "host all alice all trust"), records("host all bob all reject", "host all alice,bob all trust"), false},
		{"another user of a long list", "postgres/hba-trust", hba(many(300, "alice")), hba(many(300, "bob")), true},
		{"an address fewer", "proxy/tls-protocols", bind(":443,:8443"), bind(":443"), false},
		{"an address more", "proxy/tls-protocols", bind(":443"), bind(":443,:8443"), true},
		{"refused on one interface", portExposed, refused(), refused("eth0"), false},
		{"refused on one interface more", portExposed, refused("eth0"), refused("eth0", "eth1"), false},
		{"refused on one interface fewer", portExposed, refused("eth0", "eth1"), refused("eth0"), true},
		{"refused on another interface", portExposed, refused("eth0"), refused("eth1"), true},
		{"refused nowhere any more", portExposed, refused("eth0"), refused(), true},
		{"refused by default, one interface aside", portExposed, refused(), ruleset("DROP", "-A INPUT -i eth0"+port+"ACCEPT"), false},
		{"accepted by default", portExposed, ruleset("DROP", "-A INPUT -i eth0"+port+"ACCEPT"), refused(), true},
		{"refused on one interface more, the others by the policy", portExposed, byPolicy("eth0"), byPolicy("eth0", "eth1"), false},
		{"refused on one interface fewer, the others by the policy", portExposed, byPolicy("eth0", "eth1"), byPolicy("eth0"), true},
		{"refused on another interface, the others by the policy", portExposed, byPolicy("eth0"), byPolicy("eth1"), true},
		{"accepted on one interface, of all but another", portExposed, refused("eth1"), ruleset("DROP", "-A INPUT -i eth0"+port+"ACCEPT"), false},
		{"accepted on the one interface refused", portExposed, refused("eth1"), ruleset("DROP", "-A INPUT -i eth1"+port+"ACCEPT"), true},
		{"let in whole by a rule as by the policy", portExposed, byPolicy("eth0"), ruleset("ACCEPT", "-A INPUT -i eth0"+port+"DROP", "-A INPUT -i eth1 -j ACCEPT"), false},
		{"refused on one interface fewer, another not known", portExposed, marked("ACCEPT", "-A INPUT -i eth0"+port+"DROP"), marked("ACCEPT"), true},
		{"refused on one interface more, another not known", portExposed, marked("ACCEPT"), marked("ACCEPT", "-A INPUT -i eth0"+port+"DROP"), false},
		{"refused on one interface, then not known on any", portExposed, byPolicy("eth0"), ruleset("DROP", "-A INPUT -m mark --mark 0x1"+port+"ACCEPT"), true},
		{"accepted on a family of interfaces, one of it refused before", portExposed, refused("br-1"), ruleset("DROP", "-A INPUT -i br-+"+port+"ACCEPT"), true},
		{"accepted on one of a family refused before", portExposed, refused("br-+"), ruleset("DROP", "-A INPUT -i br-1"+port+"ACCEPT"), true},
		{"accepted out of a family refused before", portExposed, refused("br-+"), ruleset("DROP", "-A INPUT -i eth0"+port+"ACCEPT"), false},
		{"one of a family refused, accepted", portExposed, refused("br-+"), family(br1+"ACCEPT", brs+"DROP", others), true},
		{"one of a family refused, refused again", portExposed, family(br1+"ACCEPT", brs+"DROP", others), refused("br-+"), false},
		{"one of a family accepted, refused no more", portExposed, family(br1+"DROP", brs+"ACCEPT"), family(brs + "ACCEPT"), true},
		{"one of a family accepted, refused", portExposed, family(brs + "ACCEPT"), family(br1+"DROP", brs+"ACCEPT"), false},
		{"another of a family accepted, refused", portExposed, family(br1+"DROP", brs+"ACCEPT"), family(br2+"DROP", brs+"ACCEPT"), true},
		{"one of a family accepted, accepted by itself", portExposed, family(brs + "ACCEPT"), family(br1+"ACCEPT", brs+"ACCEPT"), false},
		{"a family accepted, then one of it alone", portExposed, family(brs + "ACCEPT"), family(br1 + "ACCEPT"), false},
		{"a family accepted but one, then that one alone", portExposed, family(br1+"DROP", brs+"ACCEPT"), family(br1 + "ACCEPT"), true},
		{"the one of a family that was accepted, alone", portExposed, family(br1+"ACCEPT", brs+"DROP", others), family(br1 + "ACCEPT"), false},
		{"another one of a family than was accepted", portExposed, family(br1+"ACCEPT", brs+"DROP", others), family(br2 + "ACCEPT"), true},
		{"a family refused, where one of it was", portExposed, refused("br-1"), refused("br-+"), false},
		{"a part of a family refused, then one of it alone", portExposed, family(brPart+"DROP", brs+"ACCEPT"), family(br1+"DROP", brs+"ACCEPT"), true},
		{"one of a family refused, then a part of it", portExposed, family(br1+"DROP", brs+"ACCEPT"), family(brPart+"DROP", brs+"ACCEPT"), false},
		{"a part of a family refused, then one of it accepted", portExposed, family(brPart+"DROP", brs+"ACCEPT"), family(br1 + "ACCEPT"), true},
		{"one interface refused, then but it a family accepted alone", portExposed, refused("br-1"), family(br1+"DROP", brs+"ACCEPT"), false},
		{"none but one known, then of a family alone", portExposed, family(br1+"DROP", eth9Marked, anyMarked), family(br1+"DROP", eth9Marked, brsMarked+"ACCEPT"), false},
		{"accepted on one interface, then not known as on the others", portExposed, family("-A INPUT -i eth9"+port+"ACCEPT", anyMarked), family(eth9Marked, anyMarked), true},
		{"accepted on one interface more, the others not known", portExposed, family(br1+"ACCEPT", anyMarked), family(br1+"ACCEPT", br2+"ACCEPT", anyMarked), true},
		{"accepted on one interface, then refused, the others not known", portExposed, family(br1+"ACCEPT", br2+"ACCEPT", anyMarked), family(br1+"ACCEPT", br2+"DROP", anyMarked), false},
		{"one of a family accepted, then not known as the others are", portExposed, family(br1+"ACCEPT", brs+"DROP", anyMarked), family(br1Marked, brs+"DROP", anyMarked), true},
		{"a family not known, then a part of it", portExposed, family(eth9Marked, brsMarked+"ACCEPT"), family(eth9Marked, "-A INPUT -i br-1+ -m mark --mark 0x1"+port+"ACCEPT"), false},
		{"one of a family not known, refused no more", portExposed, family(br1+"DROP", brsMarked+"ACCEPT"), family(brsMarked + "ACCEPT"), true},
		{"one of a family not known, refused", portExposed, family(brsMarked + "ACCEPT"), family(br1+"DROP", brsMarked+"ACCEPT"), false},
		{"one of a family not known, refused no more, the others accepted", portExposed, family(br1+"DROP", brsMarked+"DROP", others), family(brsMarked+"DROP", others), true},
		{"one of a family not known, refused, the others accepted", portExposed, family(brsMarked+"DROP", others), family(br1+"DROP", brsMarked+"DROP", others), false},
		{"another tag for one of two stages, the base", "docker/pinned-base", stages("debian:12", "debian:12"), stages("debian:13", "debian:12"), false},
		{"another tag for one of two stages, the runtime", "docker/minimal-runtime", stages("debian:12", "debian:12"), stages("debian:13", "debian:12"), false},
		{"another tag for one of two stages, the user", "docker/user", stages("debian:12", "debian:12"), stages("debian:13", "debian:12"), false},
		{"another image for one of two stages, the user", "docker/user", stages("debian:12", "debian:12"), stages("alpine:3", "debian:12"), true},
		{"refused on one interface more, over IPv4", portExposed, nft(eth0, accepted), nft(eth0, eth1, accepted), false},
		{"refused on one interface fewer, over IPv4", portExposed, nft(eth0, eth1, accepted), nft(eth0, accepted), true},
	} {
		was, is := reportOf(t, hostTarget(t, c.was), nil), reportOf(t, hostTarget(t, c.is), nil)
		causes, d := compared(t, c.rule, was, is)
		if found := func(f Finding) bool { return f.Rule == c.rule && len(f.Names) > 0 }; !slices.ContainsFunc(was.Findings, found) || !slices.ContainsFunc(is.Findings, found) {
			t.Errorf("%s: nothing named, %+v then %+v", c.what, was.Findings, is.Findings)
		}
		// A record of too many users, or a location, is named as a whole.
		replaced := c.what == "another server's alias" || c.what == "the other of two long locations" || c.what == "another user of a long list"
		if (len(causes) > 0) != c.more || len(d.Resolved) > 0 && !replaced {
			t.Errorf("%s: the gate says %.300q, resolved %+v, want it tripped: %t", c.what, causes, d.Resolved, c.more)
		}
	}
}

// TestAnExceptionThatGoesIsNew: what an earlier record of pg_hba.conf takes
// from a trust record. One that goes leaves it open, one more does not, and one
// that takes nothing from it is none.
func TestAnExceptionThatGoesIsNew(t *testing.T) {
	const all = "host all all 10.0.0.0/8 trust"
	many := func(n int) string {
		users := make([]string, n)
		for i := range users {
			users[i] = fmt.Sprintf("u%03d", i)
		}
		return strings.Join(users, ",")
	}
	rejects := func(n int) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, "host all u%03d all reject\n", i)
		}
		return out.String()
	}
	for _, c := range []struct {
		what, was, is string
		goes, comes   bool // the gate trips from was to is, and back
	}{
		{"one of two", "host all a,b all reject\n" + all, "host all a all reject\n" + all, true, false},
		{"one for another", "host all a all reject\n" + all, "host all b all reject\n" + all, true, true},
		{"over TLS alone", "host all a all reject\n" + all, "hostnossl all a all reject\n" + all, true, false},
		{"a narrower network", "host all all 10.0.0.0/12 reject\n" + all, "host all all 10.0.0.0/16 reject\n" + all, true, true},
		{"of another database", "host web a all reject\nhost app all all trust", "host app all all trust", false, false},
		{"of another network", "host all a 192.168.0.0/16 reject\n" + all, all, false, false},
		{"of another transport", "local all a reject\n" + all, all, false, false},
		{"of replication, which all does not name", "host replication a all reject\n" + all, all, false, false},
		{"of replication", "host replication a all reject\nhost replication all all trust", "host replication all all trust", true, false},
		{"of replication, which a file may name", "host replication a all reject\nhost @dbs all all trust", "host @dbs all all trust", true, false},
		{"of a file, which may name replication", "host @dbs a all reject\nhost replication all all trust", "host replication all all trust", true, false},
		{"of a file, for one of all", "host @dbs a all reject\nhost @dbs all all trust", "host all a all reject\nhost @dbs all all trust", true, true},
		{"of a file, that one of all does not hold", "host @dbs a all reject\nhost all all all reject\nhost @dbs all all trust", "host all all all reject\nhost @dbs all all trust", true, false},
		{"of a file among others, for one of all", "host @dbs a all reject\nhost @dbs,web all all trust", "host all a all reject\nhost @dbs,web all all trust", true, true},
		{"of a file of users, for one of all", "host app @staff all reject\nhost all @staff all trust", "host app all all reject\nhost all @staff all trust", false, false},
		{"of all, which does not name replication", "host all a all reject\nhost replication all all trust", "host replication all all trust", false, false},
		{"that a wider one holds over TLS alone", "hostssl all a all reject\nhost app a all reject\n" + all, "hostssl all a all reject\n" + all, true, false},
		{"one for another, of too many", "host all a all reject\n" + rejects(maxHBANames) + all, "host all b all reject\n" + rejects(maxHBANames) + all, true, true},
		{"by the same method", "host app a all trust\n" + all, all, false, true},
		{"by the same method, no wider", "host app a 10.0.0.0/8 trust\n" + all, all, false, false},
		{"under an option", "hostssl all a all trust clientcert=verify-full\n" + all, all, true, true},
		{"by the same method, for more clients", "hostssl all a all trust\nhostssl all all all trust clientcert=verify-full", "hostssl all all all trust clientcert=verify-full", false, true},
		{"never reached", "host all a all scram-sha-256\nhost app a all reject\n" + all, "host all a all scram-sha-256\n" + all, false, false},
		{"that a wider one holds", "host app a all reject\nhost all a all scram-sha-256\n" + all, "host all a all scram-sha-256\n" + all, false, false},
		{"of what is let in alike before it", "host all a 10.0.0.0/8 trust\nhost all a all reject\n" + all, "host all a 10.0.0.0/8 trust\n" + all, false, true},
		{"as wide as the record, or wider", "host all a all reject\n" + all, "host all a 10.0.0.0/8 reject\n" + all, false, false},
		{"of one record, that another has", "host all a all reject\n" + all + "\nhost all all 192.168.0.0/16 trust", all + "\nhost all a all reject\nhost all all 192.168.0.0/16 trust", true, false},
		{"with the record it is made to", "host all a 10.0.0.0/8 reject\n" + all + "\nhost app b 192.168.0.0/16 trust", "host app b 192.168.0.0/16 trust", false, true},
		{"with a transport of the record", "host all a all reject\n" + all, "host all a all reject\nhostssl all all 10.0.0.0/8 trust", false, true},
		{"of a group", "host all +staff all reject\nhost all a all trust", "host all a all trust", true, false},
		{"of the names of a file", "host all @staff all reject\nhost all a all trust", "host all a all trust", true, false},
		{"of a regular expression", "host all /^a all reject\nhost all a all trust", "host all a all trust", true, false},
		{"of the role's own database", "host samerole all all reject\nhost app all all trust", "host app all all trust", true, false},
		{"of a network not known", "host all all samenet reject\n" + all, all, true, false},
		{"of a user in quotes", "host app \"bob\" all reject\nhost all bob all trust", "host all bob all trust", true, false},
		{"of a user who has the name of a group in quotes", "host app \"+staff\" all reject\nhost all bob all trust", "host all bob all trust", false, false},
		{"of a user whose name holds the word", "host app all all reject\nhost all \"a except b\" all trust", "host all \"a except b\" all trust", true, false},
		{"of one of too many", rejects(maxHBANames+2) + all, rejects(maxHBANames+1) + all, true, true},
		{"of lists too long to be taken apart", "host all " + many(maxHBANames) + " all reject\nhost app all all trust", "host all " + many(maxHBANames-1) + " all reject\nhost app all all trust", true, true},
		{"of lists too long, for another database", "host web " + many(maxHBANames) + " all reject\nhost app all all trust", "host app all all trust", false, false},
	} {
		given := func(text string) Report {
			return reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", text+"\n")}), nil)
		}
		was, is := given(c.was), given(c.is)
		for gesture, g := range map[string]struct {
			was, is Report
			trips   bool
		}{"goes": {was, is, c.goes}, "comes": {is, was, c.comes}} {
			if causes, d := compared(t, "postgres/hba-trust", g.was, g.is); (len(causes) > 0) != g.trips || len(d.Resolved) > 0 {
				t.Errorf("an exception %s %s: the gate says %.500q, resolved %+v, want it tripped: %t", c.what, gesture, causes, d.Resolved, g.trips)
			}
		}
	}
	// What bounds the names bounds the exceptions.
	r := reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", rejects(maxHBANames)+all+"\n")}), nil)
	if except := r.Findings[0].Except; len(except) != 3 || !strings.HasPrefix(except[0], "all all 10.0.0.0/8 trust in clear except more than 100 others, ") {
		t.Errorf("%d exceptions over three transports are said in %d: %.300q", maxHBANames, len(except), except)
	}
	// Sooner in a file of many records, where one fewer is said all the same.
	large := func(n int) Report {
		return reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", strings.Repeat("local all all peer\n", maxHBACells/10)+rejects(n)+all+"\n")}), nil)
	}
	for n, want := range map[int]string{25: "all u000 10.0.0.0/8", 26: "more than 25 others, "} {
		r := large(n)
		if except := r.Findings[0].Except; !strings.HasPrefix(except[0], "all all 10.0.0.0/8 trust in clear except "+want) {
			t.Errorf("%d exceptions among many records are said %.300q, want %q", n, except, want)
		}
	}
	if causes, _ := compared(t, "postgres/hba-trust", large(40), large(39)); len(causes) == 0 {
		t.Error("one exception fewer among many records is not said")
	}
	// And those of a finding are bounded as the records compared are.
	networks := func(n int) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, "host all all 10.%d.0.0/16 reject\n", i)
		}
		return out.String() + "host all " + many(99) + " 10.0.0.0/8 trust\n"
	}
	was := reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", networks(40))}), nil)
	is := reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", networks(39))}), nil)
	if except := was.Findings[0].Except; len(except) != 3*99 {
		t.Errorf("%d exceptions are said in %d: %.300q", 40*3*99, len(except), except)
	}
	if causes, _ := compared(t, "postgres/hba-trust", was, is); len(causes) == 0 {
		t.Error("one exception fewer of too many is not said")
	}
}

// TestAnIncludeNotReadIsAnException: it may refuse what a later record lets in,
// so that the directive taken out, or put after the record, is new; unless its
// file was read since, whose records say what they change.
func TestAnIncludeNotReadIsAnException(t *testing.T) {
	const none = ""
	for directive, name := range map[string]string{"include deny.conf": "deny.conf", "include_if_exists deny.conf": "deny.conf", "include_dir deny.d": "deny.d/a.conf"} {
		for wide, rule := range map[string]string{
			"host all all 10.0.0.0/8 trust": "postgres/hba-trust",
			"local all all trust":           "postgres/hba-trust",
			"host all all 10.0.0.0/8 md5":   "postgres/hba-md5",
		} {
			given := func(conf, included string, names ...string) Report {
				return reportOf(t, hostTarget(t, Spec{PGHBA: hbaGiven(t, map[string]string{"pg_hba.conf": conf, name: included}, names...)}), nil)
			}
			ahead, behind := given(directive+"\n"+wide+"\n", none), given(wide+"\n"+directive+"\n", none)
			const elsewhere, opening = "host all all 192.168.0.0/16 reject\n", "host all all 172.16.0.0/12 "
			file, _, _ := strings.Cut(name, "/")
			older := ahead // a report that does not say what its names leave out
			older.Findings = slices.Clone(older.Findings)
			for i := range older.Findings {
				older.Findings[i].Except = nil
			}
			for _, c := range []struct {
				what    string
				was, is Report
				trips   bool
			}{
				{"taken out", ahead, given(wide+"\n", none), true},
				{"put after", ahead, behind, true},
				{"put before", behind, ahead, false},
				{"taken out from after", behind, given(wide+"\n", none), false},
				{"added before", given(wide+"\n", none), ahead, true}, // the file not read, itself
				{"another in its place", ahead, given(directive+"x\n"+wide+"\n", none), true},
				{"another beside it", ahead, given(directive+"\n"+directive+"x\n"+wide+"\n", none), true},
				{"one of two taken out", given(directive+"\n"+directive+"x\n"+wide+"\n", none), ahead, true},
				{"one of two given", given(directive+"\ninclude x.conf\n"+wide+"\n", none), given(directive+"\ninclude x.conf\n"+wide+"\n", none, file), false},
				{"given, empty", ahead, given(directive+"\n"+wide+"\n", none, file), false},
				{"given, of no effect", ahead, given(directive+"\n"+wide+"\n", elsewhere, file), false},
				{"given, that lets more in", ahead, given(directive+"\n"+wide+"\n", opening+wide[strings.LastIndexByte(wide, ' ')+1:]+"\n", file), true},
				{"read, then taken out", given(directive+"\n"+wide+"\n", elsewhere, file), given(wide+"\n", none), false},
				{"taken out, the first report older", older, given(wide+"\n", none), false},
			} {
				if causes, _ := compared(t, rule, c.was, c.is); (len(causes) > 0) != c.trips {
					t.Errorf("%s before %s, %s: the gate says %.400q, want it tripped: %t", directive, wide, c.what, causes, c.trips)
				}
			}
			i := slices.IndexFunc(ahead.Findings, func(f Finding) bool { return f.Rule == rule && len(f.Except) > 0 })
			if i < 0 || !strings.HasSuffix(ahead.Findings[i].Except[0], " except what "+directive+" decides") {
				t.Errorf("%s before %s: the exception is not named: %+v", directive, wide, ahead.Findings)
			}
		}
	}
}

// TestTwoIncludesOfOneTextAreTwo: each stands for a file of its own directory,
// so that neither hides what becomes of the other.
func TestTwoIncludesOfOneTextAreTwo(t *testing.T) {
	const none, a, b = "", "a/deny.conf", "b/deny.conf"
	for _, directive := range []string{"include deny.conf\n", "include_if_exists deny.conf\n"} {
		given := func(second string, names ...string) Report {
			return reportOf(t, hostTarget(t, Spec{PGHBA: hbaGiven(t, map[string]string{
				"pg_hba.conf": "include a/site.conf\ninclude b/site.conf\nhost all all 10.0.0.0/8 trust\n",
				"a/site.conf": directive, a: "host all bob 10.0.0.0/8 reject\n", "b/site.conf": second, b: "",
			}, append([]string{"a/site.conf", "b/site.conf"}, names...)...)}), nil)
		}
		for _, c := range []struct {
			what    string
			was, is Report
			trips   bool
		}{
			{"one read, the other taken out", given(directive, a), given(none, a), true},
			{"neither read, one taken out", given(directive), given(none), true},
			{"one given as the other is taken out", given(directive), given(none, a), true},
			{"one read, the other given", given(directive, a), given(directive, a, b), false},
			{"neither read, one given", given(directive), given(directive, b), false},
			{"the one read taken out, the other not", given(directive, b), given(none), false},
		} {
			if causes, _ := compared(t, "postgres/hba-trust", c.was, c.is); (len(causes) > 0) != c.trips {
				t.Errorf("%s, %s: the gate says %q, want it tripped: %t", directive, c.what, causes, c.trips)
			}
		}
	}
}

// TestManyIncludesNotReadStayApart: an include named twice is one exception,
// and past a hundred one more still shows, on the records after it alone.
func TestManyIncludesNotReadStayApart(t *testing.T) {
	includes := func(from, to int) string {
		var b strings.Builder
		for i := from; i < to; i++ {
			fmt.Fprintf(&b, "include %d.conf\n", i)
		}
		return b.String()
	}
	given := func(conf string, names ...string) Report {
		return reportOf(t, hostTarget(t, Spec{PGHBA: hbaGiven(t, map[string]string{"pg_hba.conf": conf, "d\xffny.conf": ""}, names...)}), nil)
	}
	const trust, other = "local all all trust\n", "host all all 172.16.0.0/12 trust\n"
	except := func(r Report) []string {
		var out []string
		for _, f := range r.Findings {
			if f.Rule == "postgres/hba-trust" {
				out = append(out, f.Except...)
			}
		}
		return out
	}
	if e := except(given(includes(0, 1) + includes(0, 1) + trust)); len(e) != 1 {
		t.Errorf("an include named twice: %q, want one exception", e)
	}
	if e := except(given(includes(0, 120) + trust)); len(e) != 101 {
		t.Errorf("120 includes: %d exceptions, want 101", len(e))
	}
	for _, c := range []struct {
		what, was, is string
		names         []string
		trips         bool
	}{
		{"the same", includes(0, 120) + trust, includes(0, 120) + trust, nil, false},
		{"the 101st taken out", includes(0, 100) + includes(100, 120) + trust, includes(0, 100) + includes(101, 120) + trust, nil, true},
		{"the 119th taken out", includes(0, 120) + trust, includes(0, 118) + includes(119, 120) + trust, nil, true},
		{"two added after the record", includes(0, 101) + trust + includes(101, 102) + other, includes(0, 101) + trust + includes(101, 103) + other, nil, true},
		{"a name that is not UTF-8, given", "include d\xffny.conf\n" + trust, "include d\xffny.conf\n" + trust, []string{"d\xffny.conf"}, false},
	} {
		was, is := given(c.was), given(c.is, c.names...)
		if causes, _ := compared(t, "postgres/hba-trust", was, is); (len(causes) > 0) != c.trips {
			t.Errorf("%s: the gate says %.400q, want it tripped: %t", c.what, causes, c.trips)
		}
	}
	// The records before an include keep their exceptions as they were.
	var before []string
	for _, e := range except(given(includes(0, 101) + trust + includes(101, 110) + other)) {
		if !strings.Contains(e, "172.16.0.0/12") {
			before = append(before, e)
		}
	}
	if alone := except(given(includes(0, 101) + trust)); !slices.Equal(before, alone) {
		t.Errorf("the includes after a record change its exceptions:\n%q\nalone\n%q", before, alone)
	}
}

// TestACertificateNoLongerAskedForIsNew: what clientcert takes from a record is
// an exception, so that a certificate asked for no more, or checked less, is
// new, and one asked for is not.
func TestACertificateNoLongerAskedForIsNew(t *testing.T) {
	const none, other = "clients without a verified certificate", "a certificate that names another user"
	for _, c := range []struct {
		what, was, is string
		goes          []string // the exceptions lost from was to is, the gate tripped when there are
		comes         bool     // the gate trips from is to was
	}{
		{"verify-full taken out", "hostssl all all all trust clientcert=verify-full", "hostssl all all all trust", []string{other, none}, false},
		{"verify-ca taken out", "hostssl all all all trust clientcert=verify-ca", "hostssl all all all trust", []string{none}, false},
		{"verify-full become verify-ca", "hostssl all all all trust clientcert=verify-full", "hostssl all all all trust clientcert=verify-ca", []string{other}, false},
		{"verify-full taken out, of md5", "hostssl all all all md5 clientcert=verify-full", "hostssl all all all md5", []string{other, none}, false},
		{"1, which is verify-ca until PostgreSQL 13", "hostssl all all all trust clientcert=1", "hostssl all all all trust clientcert=verify-ca", nil, false},
		{"0, which asks for none", "hostssl all all all trust clientcert=0", "hostssl all all all trust", nil, false},
		{"one set twice, the last alone read", "hostssl all all all trust clientcert=verify-full clientcert=verify-ca", "hostssl all all all trust clientcert=verify-ca", nil, false},
		{"one that PostgreSQL refuses without TLS", "host all all all trust clientcert=verify-full", "host all all all trust", nil, false},
		{"one of a record that takes from a wider one", "hostssl all a all trust clientcert=verify-ca\nhostssl all all all trust", "hostssl all all all trust", []string{"all a all"}, true},
	} {
		given := func(text string) Report {
			return reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", text+"\n")}), nil)
		}
		rule := "postgres/hba-trust"
		if strings.Contains(c.was, "md5") {
			rule = "postgres/hba-md5"
		}
		was, is := given(c.was), given(c.is)
		causes, d := compared(t, rule, was, is)
		var lost []string
		for i := range d.Modified {
			lost = append(lost, d.Modified[i].NoLongerExcepted()...)
		}
		same := len(lost) == len(c.goes)
		for i := range min(len(lost), len(c.goes)) {
			same = same && strings.HasSuffix(lost[i], " over TLS except "+c.goes[i])
		}
		if !same || (len(causes) > 0) != (len(c.goes) > 0) {
			t.Errorf("%s: the gate says %q, no longer excepted %q, want %q", c.what, causes, lost, c.goes)
		}
		if causes, _ := compared(t, rule, is, was); (len(causes) > 0) != c.comes {
			t.Errorf("%s, then back: the gate says %q, want it tripped: %t", c.what, causes, c.comes)
		}
	}
}

// TestARecordThatAWiderOneMakesRedundantIsNoNews: ahead of one that admits the
// same by the same method, as behind it, a record changes nothing; unless
// something between the two would take some of it.
func TestARecordThatAWiderOneMakesRedundantIsNoNews(t *testing.T) {
	const wide, narrow = "host all all 10.0.0.0/8 trust", "host all all 10.1.0.0/16 trust"
	const overTLS = "hostssl all all 10.0.0.0/8 trust"
	for _, c := range []struct {
		what    string
		was, is []string
		more    bool
	}{
		{"behind the wider one, then ahead", []string{wide, narrow}, []string{narrow, wide}, false},
		{"ahead of the wider one, then behind", []string{narrow, wide}, []string{wide, narrow}, false},
		{"added ahead of the wider one", []string{wide}, []string{narrow, wide}, false},
		{"twice", []string{wide}, []string{wide, wide}, false},
		{"ahead of a record of another network", []string{wide}, []string{narrow, "host all all 10.2.0.0/16 reject", wide}, false},
		{"ahead of a refusal of some of it", []string{"host all all 10.1.1.0/24 reject", wide}, []string{narrow, "host all all 10.1.1.0/24 reject", wide}, true},
		{"ahead of a refusal of all of it", []string{"host all all 10.0.0.0/12 reject", wide}, []string{narrow, "host all all 10.0.0.0/12 reject", wide}, true},
		{"ahead of a refusal over TLS", []string{"hostssl all all 10.0.0.0/12 reject", wide}, []string{narrow, "hostssl all all 10.0.0.0/12 reject", wide}, true},
		{"in clear too, ahead of a refusal over TLS", []string{"hostssl all all 10.1.0.0/16 trust", "hostssl all all 10.0.0.0/12 reject", wide}, []string{narrow, "hostssl all all 10.0.0.0/12 reject", wide}, false},
		{"ahead of an include not read", []string{"include a.conf", wide}, []string{narrow, "include a.conf", wide}, true},
		{"ahead of a line not read", []string{"host all all", wide}, []string{narrow, "host all all", wide}, true},
		{"ahead of one that asks for a certificate", []string{overTLS + " clientcert=verify-full"}, []string{"hostssl all all 10.1.0.0/16 trust", overTLS + " clientcert=verify-full"}, true},
		{"ahead of one that asks for the same certificate", []string{overTLS + " clientcert=verify-full"}, []string{"hostssl all all 10.1.0.0/16 trust clientcert=verify-full", overTLS + " clientcert=verify-full"}, false},
		{"ahead of one that differs by an option not compared", []string{overTLS + " clientcert=verify-full"}, []string{"hostssl all all 10.1.0.0/16 trust clientcert=verify-full clientname=DN", overTLS + " clientcert=verify-full"}, false},
		{"ahead of one of TLS alone", []string{"hostssl all all 10.0.0.0/8 trust"}, []string{narrow, "hostssl all all 10.0.0.0/8 trust"}, true},
	} {
		given := func(lines []string) Report {
			return reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", strings.Join(lines, "\n")+"\n")}), nil)
		}
		if causes, d := compared(t, "postgres/hba-trust", given(c.was), given(c.is)); (len(causes) > 0) != c.more || len(d.Resolved) > 0 {
			t.Errorf("a record %s: the gate says %.300q, resolved %+v, want it tripped: %t", c.what, causes, d.Resolved, c.more)
		}
	}
}

// TestALongNameIsCutWithItsDigest: two that start alike are two, and neither is
// longer than the bound but for the digest.
func TestALongNameIsCutWithItsDigest(t *testing.T) {
	var long string
	for _, first := range []string{"", "a"} { // one of the two is cut in a character
		long = first + strings.Repeat("é", 1000)
		a, b := bounded(long+"/v1"), bounded(long+"/v2")
		if a == b || len(a) > 1100 || !strings.HasPrefix(long, a[:900]) || asWritten(a) != a {
			t.Errorf("%q and %q", a, b)
		}
	}
	if name := strings.Repeat("a", 500); bounded(name) != name {
		t.Errorf("a name under the bound is cut: %q", bounded(name))
	}
	// What each server of a JSON configuration repeats is bounded too.
	in := ""
	jwalk(map[string]any{"name": long, "servers": map[string]any{"a": map[string]any{"x": true}}}, "", func(_ map[string]any, at string) { in = at })
	if len(in) > 1100 {
		t.Errorf("a place of %d bytes", len(in))
	}
}

// TestAnIncludeNotGivenResolvesNothing: what it held may stand, whatever else
// was not read before.
func TestAnIncludeNotGivenResolvesNothing(t *testing.T) {
	const main = "# configuration file /n/nginx.conf:\nhttp { include /n/never.conf; include /n/b.conf; }\n"
	whole := main + "# configuration file /n/b.conf:\nserver { listen 443 ssl; server_name b; ssl_protocols TLSv1; location / { proxy_pass http://app:1; proxy_buffering on; } }\n"
	given := func(text string) Report {
		return reportOf(t, hostTarget(t, Spec{ProxyConfig: seedFile(t, "n.conf", text), ProxyVersion: "1.26.2"}), nil)
	}
	d := Compare(asRead(t, given(whole)), given(main))
	for _, f := range d.Resolved {
		t.Errorf("resolved %s: %s", f.Rule, f.Current)
	}
	for _, rule := range []string{"proxy/tls-protocols", "proxy/buffering"} {
		if !slices.Contains(rulesOf(d.NotReadAnyMore), rule) {
			t.Errorf("not read any more: %v, want %s", rulesOf(d.NotReadAnyMore), rule)
		}
	}
}

// TestAVariableIsTheSameDoubtOnceTheFileIsRead: the include that was missing,
// given or taken out, leaves the doubt that no file answers as it was.
func TestAVariableIsTheSameDoubtOnceTheFileIsRead(t *testing.T) {
	const (
		rule   = "proxy/upstream-keepalive"
		server = "upstream a { server b:1; keepalive 9; } server { listen 80; location / { proxy_http_version 1.1; proxy_set_header Connection $http_connection; proxy_pass http://a; } }"
	)
	given := func(text string) Report {
		return reportOf(t, hostTarget(t, Spec{ProxyConfig: seedFile(t, "n.conf", text), ProxyVersion: "1.26.2"}), nil)
	}
	was := given("http { include a.conf; " + server + " }\n")
	for name, text := range map[string]string{
		"given":     "# configuration file /n/nginx.conf:\nhttp { include /n/a.conf; " + server + " }\n# configuration file /n/a.conf:\ngzip on;\n",
		"taken out": "http { " + server + " }\n",
	} {
		if causes, d := compared(t, rule, was, given(text)); len(causes) > 0 || len(d.Modified) != 1 {
			t.Errorf("the file %s: the gate says %q, changed %+v", name, causes, d.Modified)
		}
	}
}

// TestADoubtIsSaidBesideWhatIsSure: in a finding of its own from the first
// report, so that it is nothing new once what was sure is set right.
func TestADoubtIsSaidBesideWhatIsSure(t *testing.T) {
	hba := func(text string) string { return seedFile(t, "pg_hba.conf", text+"\ninclude never.conf\n") }
	off := seedFile(t, "settings.csv", "name,setting,unit\nssl,off,\n")
	for what, c := range map[string]struct {
		rule          string
		was, is       Spec
		sure, unknown string
	}{
		"a trust": {"postgres/hba-trust", Spec{PGHBA: hba("host all all 0.0.0.0/0 trust")}, Spec{PGHBA: hba("host all all 0.0.0.0/0 scram-sha-256")}, "line 1", "no other trust record in what was read of"},
		"a md5":   {"postgres/hba-md5", Spec{PGHBA: hba("host all all 0.0.0.0/0 md5")}, Spec{PGHBA: hba("host all all 0.0.0.0/0 scram-sha-256")}, "line 1 (md5)", "no other md5 or password record in what was read of"},
		"a remote record without TLS": {
			"postgres/ssl",
			Spec{PGSettings: off, PGHBA: hba("host all all 0.0.0.0/0 scram-sha-256")},
			Spec{PGSettings: off, PGHBA: hba("local all all peer")},
			"admits other machines (line 1)", "no other record that admits other machines in what was read of",
		},
	} {
		was, is := reportOf(t, hostTarget(t, c.was), nil), reportOf(t, hostTarget(t, c.is), nil)
		var said []Finding
		for _, f := range was.Findings {
			if f.Rule == c.rule {
				said = append(said, f)
			}
		}
		if len(said) != 2 || said[0].Verdict != "" || !strings.Contains(said[0].Current, c.sure) || said[1].Verdict != VerdictUndetermined || !strings.Contains(said[1].Current, c.unknown) ||
			!strings.Contains(said[1].Current, "never.conf") || strings.Contains(said[0].Current, "never.conf") {
			t.Errorf("%s: %+v, want what is sure, then the doubt", what, said)
		}
		if causes, d := compared(t, c.rule, was, is); len(causes)+len(d.Resolved) > 0 {
			t.Errorf("%s set right: the gate says %q, resolved %+v", what, causes, d.Resolved)
		}
	}
}

// TestWhatHasNoNameTakesTheOneAroundIt: a finding is named, and once, where
// what it is about has no name, has one several times, or shares one with
// another.
func TestWhatHasNoNameTakesTheOneAroundIt(t *testing.T) {
	proxy := func(text string) Spec { return Spec{ProxyConfig: seedFile(t, "proxy.json", text)} }
	const handler = `{"handler":"reverse_proxy","dynamic_upstreams":{"source":"srv"},"transport":{"keep_alive":{"enabled":false}}}`
	key := p256(t)
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca, root := certOf(t, "ca", -9, 900, true, x509.SHA1WithRSA, signer, nil, nil)
	_, leaf := certOf(t, "app", -9, 900, false, x509.SHA1WithRSA, key, ca, signer)
	const trust = "host all @admins 10.0.0.0/8 trust\n"
	lists := hbaGiven(t, map[string]string{"pg_hba.conf": "include a/x.conf\ninclude b/y.conf\n", "a/x.conf": strings.Replace(trust, "host", "hostssl", 1), "b/y.conf": strings.Replace(trust, "host", "hostssl", 1)}, "a/x.conf", "b/y.conf")
	for what, c := range map[string]struct {
		rule string
		spec Spec
		want []string
	}{
		"Caddy's upstreams found at each request":            {"proxy/upstream-keepalive", proxy(`{"apps":{"http":{"servers":{"srv0":{"routes":[` + handler + `]}}}}}`), []string{"srv0"}},
		"Caddy's upstreams found at each request, no server": {"proxy/upstream-keepalive", proxy(`{"apps":{"http":[` + handler + `]}}`), []string{"reverse_proxy"}},
		"two lists of one name in two directories":           {"postgres/hba-trust", Spec{PGHBA: lists}, []string{"all @admins 10.0.0.0/8 trust over TLS", "all @admins 10.0.0.0/8 trust over TLS (2)"}},
		"a certificate with a host twice":                    {"tls/cert-expiry", Spec{TLSChain: seedFile(t, "chain.pem", onlyDNSNames(t, key, "b", "a", "b")), Now: now}, []string{"a", "b"}},
		"a certificate whose signature is not checked":       {"tls/cert-chain", Spec{TLSChain: seedFile(t, "chain.pem", leaf+root), Now: now}, []string{"app"}},
	} {
		r := reportOf(t, hostTarget(t, c.spec), nil)
		i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Rule == c.rule })
		if i < 0 || !slices.Equal(r.Findings[i].Names, c.want) {
			t.Errorf("%s: %+v, want %q named", what, r.Findings, c.want)
		}
	}
}

// TestAPartNotReadIsNamed: a file or a line that the audit did not read, beside
// one it did not read before either, is new, wherever it stands and whatever
// counts in it. Its name quotes no word that may be a secret.
func TestAPartNotReadIsNamed(t *testing.T) {
	hba := func(text string) Spec { return Spec{PGHBA: seedFile(t, "pg_hba.conf", text)} }
	nginx := func(text string) Spec {
		return Spec{ProxyConfig: seedFile(t, "nginx.conf", text), ProxyVersion: "1.26.2"}
	}
	docker := func(text string) Spec { return Spec{Dockerfile: seedFile(t, "Dockerfile", text)} }
	ruleset := func(text string) Spec { return Spec{Firewall: seedFile(t, "rules", text)} }
	const (
		records    = "host all all 0.0.0.0/0 scram-sha-256\ninclude a.conf\n"
		servers    = "http { server_tokens off; include a.conf;\nserver { listen 443 ssl; location / { proxy_pass http://app:80; } } %s }\n"
		dockerfile = "FROM app:12\nRUNN a\n"
	)
	hbaRules := []string{"postgres/hba-trust", "postgres/hba-md5"}
	nginxRules := []string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/tls-protocols", "proxy/forwarded-for"}
	dockerRules := []string{"docker/pinned-base", "docker/multi-stage", "docker/minimal-runtime", "docker/user", "docker/no-secret"}
	for what, c := range map[string]struct {
		rules     []string
		of        func(string) Spec
		was, more string
	}{
		"an include of pg_hba.conf":                {hbaRules, hba, records, records + "include b.conf\n"},
		"a directory of pg_hba.conf":               {hbaRules, hba, records, records + "include_dir a.conf\n"},
		"a record of no known type":                {hbaRules, hba, records, records + "hosts all all 0.0.0.0/0 trust ldapbindpasswd=hunter2\n"},
		"a record that is none":                    {hbaRules, hba, records, records + "hunter2 all all 0.0.0.0/0 trust\n"},
		"a record without its mask":                {hbaRules, hba, records, records + "host all all 10.0.0.1 ldap ldapbindpasswd=hunter2\n"},
		"a record without its mask, for another":   {hbaRules, hba, records + "host all a 10.0.0.1 trust\n", records + "host all b 10.0.0.1 trust\n"},
		"a record whose address is in a file":      {hbaRules, hba, records, records + "host all all @hosts trust\n"},
		"a record without its address":             {hbaRules, hba, records, records + "host all all ldapbindpasswd=hunter2\n"},
		"an include of nginx":                      {nginxRules, nginx, fmt.Sprintf(servers, ""), fmt.Sprintf(servers, "include b.conf;")},
		"an include of nginx, in the place of one": {nginxRules, nginx, fmt.Sprintf(servers, "include b.conf;"), fmt.Sprintf(servers, "include c.conf;")},
		"a file of a dump that nothing names": {
			nginxRules, nginx, "# configuration file /n/nginx.conf:\n" + fmt.Sprintf(servers, ""),
			"# configuration file /n/nginx.conf:\n" + fmt.Sprintf(servers, "") + "# configuration file /n/b.conf:\nserver { }\n",
		},
		"a file of a dump that nothing names, in the place of one": {
			nginxRules, nginx, "# configuration file /n/nginx.conf:\n" + fmt.Sprintf(servers, "") + "# configuration file /n/b.conf:\nserver { }\n",
			"# configuration file /n/nginx.conf:\n" + fmt.Sprintf(servers, "") + "# configuration file /n/c.conf:\nserver { }\n",
		},
		"an instruction of a Dockerfile":     {dockerRules, docker, dockerfile, dockerfile + "hunter2 b\n"},
		"a here-document that nothing ends":  {dockerRules, docker, dockerfile, dockerfile + "RUN <<EOF\nhunter2\n"},
		"a Dockerfile without a stage":       {dockerRules, docker, "FROM app:12\nRUNN hunter2\n", "RUNN hunter2\n"},
		"a line of iptables-save":            {[]string{portExposed}, ruleset, iptablesInput("DROP") + ":A B [0:0]\n", iptablesInput("DROP") + ":A B [0:0]\n:C D [0:0]\n"},
		"a line of nft list ruleset":         {[]string{portExposed}, ruleset, nftInput("drop") + "include \"a.nft\"\n", nftInput("drop") + "include \"a.nft\"\ninclude \"b.nft\"\n"},
		"a line of nft, in the place of one": {[]string{portExposed}, ruleset, nftInput("drop") + "include \"a.nft\"\n", nftInput("drop") + "include \"b.nft\"\n"},
	} {
		was, more := reportOf(t, hostTarget(t, c.of(c.was)), nil), reportOf(t, hostTarget(t, c.of(c.more)), nil)
		moved := reportOf(t, hostTarget(t, c.of(strings.ReplaceAll("# kept by hand\n"+c.more, "[0:0]", "[17:1700]"))), nil)
		if strings.HasPrefix(c.more, "# configuration file") {
			moved = more
		}
		for _, rule := range c.rules {
			if causes, _ := compared(t, rule, was, more); len(causes) == 0 {
				t.Errorf("%s: %s says nothing new", what, rule)
			}
			if causes, d := compared(t, rule, more, moved); len(causes)+len(d.Appeared)+len(d.NotReadAnyMore)+len(d.Resolved) > 0 {
				t.Errorf("%s, a line lower: %s says %q, %+v", what, rule, causes, d)
			}
		}
		for _, f := range more.Findings {
			if strings.Contains(fmt.Sprint(f), "hunter2") {
				t.Errorf("%s: %s quotes it: %+v", what, f.Rule, f)
			}
		}
	}
}
