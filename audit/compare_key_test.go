package audit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// reportOf is the report of target under ans, every rule selected.
func reportOf(t *testing.T, target *Target, ans Answers) Report {
	t.Helper()
	sel := Selection{CVEs: {"yes"}}
	findings, err := Run(sel, ans, target)
	if err != nil {
		t.Fatal(err)
	}
	return Report{Findings: findings, NotRead: NotRead(sel, ans, target), Rules: Selected(sel), Fed: Fed(sel, ans, target)}
}

// TestAnotherNameIsAnotherFinding: for each rule whose findings may differ by
// the digits of a name alone, the thing named app1 corrected and app2 found
// at fault is new, and app1 found again is not.
func TestAnotherNameIsAnotherFinding(t *testing.T) {
	open := func(spec Spec) *Target { return hostTarget(t, spec) }
	docker := func(text string) *Target { return open(Spec{Dockerfile: seedFile(t, "Dockerfile", text)}) }
	proxy := func(version, text string) *Target {
		return open(Spec{ProxyConfig: seedFile(t, "proxy", text), ProxyVersion: version})
	}
	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sound := p256(t)
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	chain := func(pems ...string) *Target {
		return open(Spec{TLSChain: seedFile(t, "chain.pem", strings.Join(pems, "")), Now: now})
	}
	modules := func(path, file, licence string) *Target {
		return &Target{BinaryPath: "app", ModCache: seedModCache(t, map[string]string{path + "@v1.0.0|" + file: licence}), Build: &debug.BuildInfo{
			Main: debug.Module{Path: "example.org/app"}, Deps: []*debug.Module{{Path: path, Version: "v1.0.0"}},
		}}
	}
	reconnected := func(text string) *Target {
		return open(Spec{
			NetstatBefore: seedFile(t, "before", snmp(0)), NetstatAfter: seedFile(t, "after", snmp(900)),
			ProxyConfig: seedFile(t, "proxy", text),
		})
	}
	nginxBehind := func(pass string) func(string) *Target {
		return func(n string) *Target { return reconnected("http { server { location / { " + pass + n + "; } } }\n") }
	}
	answers := Answers{"requests": "1000"}
	for _, c := range []struct {
		rule  string
		about func(n string) *Target
	}{
		{"app/db-in-clear", func(n string) *Target {
			return open(Spec{AppArgs: seedFile(t, "start.txt", appR+"-db db"+n+":5432\n")})
		}},
		{"app/max-requests-per-conn", func(n string) *Target {
			return open(Spec{AppArgs: seedFile(t, "start.txt", appR+"-transport httpstream-h"+n+" -max-requests-per-conn 9\n")})
		}},
		{"app/npgsql-pool", func(n string) *Target {
			return open(Spec{StackConfig: seedFile(t, "appsettings.json", `{"ConnectionStrings":{"db`+n+`":"Host=db"}}`)})
		}},
		{"container/network", func(n string) *Target {
			return open(Spec{ContainerJSON: seedFile(t, "web.json", strings.Replace(seededContainer, `"bridge"`, `"app`+n+`"`, 1))})
		}},
		{"deps/license", func(n string) *Target { return modules("example.org/app"+n, "LICENSE", gplText) }},
		{"deps/license", func(n string) *Target { return modules("example.org/app"+n, "", "") }},
		{"docker/image-signature", func(n string) *Target {
			return &Target{Image: &ImageChain{Ref: "registry.example/app" + n + ":v1", Digest: "sha256:0"}}
		}},
		{"docker/image-provenance", func(n string) *Target {
			return &Target{Image: &ImageChain{Ref: "registry.example/app" + n + ":v1", Digest: "sha256:0"}}
		}},
		{"docker/image-signature", func(n string) *Target {
			return &Target{Image: &ImageChain{Ref: "registry.example/app" + n + ":v1", Digest: "sha256:0", Attestations: []Attestation{{Unread: "too big", bundle: true}}}}
		}},
		{"docker/image-provenance", func(n string) *Target {
			return &Target{Image: &ImageChain{Ref: "registry.example/app" + n + ":v1", Digest: "sha256:0", Attestations: []Attestation{{Unread: "too big"}}}}
		}},
		{"docker/minimal-runtime", func(n string) *Target { return docker("ARG TARGETARCH\nFROM app" + n + ":$TARGETARCH\nUSER 1\n") }},
		{"docker/minimal-runtime", func(n string) *Target { return docker("FROM app" + n + ":12\nUSER 1\n") }},
		{"docker/no-secret", func(n string) *Target { return docker("FROM scratch\nENV API_KEY_" + n + "=x\n") }},
		{"docker/pinned-base", func(n string) *Target { return docker("FROM registry.example:5000/app" + n + ":12\n") }},
		{"docker/user", func(n string) *Target { return docker("FROM app:12\nUSER $U" + n + "\n") }},
		{"docker/user", func(n string) *Target { return docker("FROM app" + n + ":12\n") }},
		{"docker/user", func(n string) *Target { return docker("FROM scratch\nARG U" + n + "\nUSER $U" + n + "\n") }},
		{"docker/user", func(n string) *Target { return docker("FROM scratch\nARG U" + n + "=root\nUSER $U" + n + "\n") }},
		{"firewall/postgres-exposed", func(n string) *Target {
			return open(Spec{Firewall: seedFile(t, "rules", iptablesInput("DROP", "-A INPUT -i eth"+n+" -p tcp -m tcp --dport 5432 -j ACCEPT"))})
		}},
		{"firewall/postgres-exposed", func(n string) *Target {
			return open(Spec{Firewall: seedFile(t, "rules", iptablesInput("ACCEPT", "-A INPUT -i eth"+n+" -p tcp -m tcp --dport 5432 -j DROP"))})
		}},
		{"firewall/postgres-exposed", func(n string) *Target {
			return open(Spec{Firewall: seedFile(t, "rules", iptablesInput("DROP", "-A INPUT -i eth"+n+" -j ACCEPT"))})
		}},
		{"firewall/postgres-exposed", func(n string) *Target {
			family := map[string]string{"1": "ip", "2": "ip6"}[n]
			return open(Spec{Firewall: seedFile(t, "rules", nftInput("drop", "meta nfproto "+map[string]string{"ip": "ipv4", "ip6": "ipv6"}[family]+" tcp dport 5432 accept"))})
		}},
		{"linux/oom-kill", func(n string) *Target {
			return open(Spec{KernelLog: seedFile(t, "kern.log", "Out of memory: Killed process 42 (app"+n+") total-vm:1kB\n")})
		}},
		{"linux/reconnections", func(n string) *Target {
			return reconnected("backend app" + n + "\n  option httpclose\n")
		}},
		{"linux/reconnections", nginxBehind("proxy_pass http://$app")},
		{"linux/reconnections", nginxBehind("include conf.d/*.conf; proxy_pass http://$app")},
		{"linux/reconnections", func(n string) *Target {
			return reconnected("http { upstream app" + n + " { server b:1; } server { location / { proxy_pass http://app" + n + "; } } }\n")
		}},
		{"postgres/superusers", func(n string) *Target {
			return open(Spec{PGRoles: seedFile(t, "roles.csv", "rolname,rolsuper,rolcanlogin\npostgres,t,t\napp"+n+",t,t\n")})
		}},
		{"proxy/forwarded-for", func(n string) *Target { return proxy("", "backend app"+n+"\n  mode http\n") }},
		{"proxy/forwarded-for", func(n string) *Target {
			return proxy("", `{"static_resources":{"listeners":[{"@type":"HttpConnectionManager","stat_prefix":"app`+n+`"}]}}`)
		}},
		{"proxy/timeouts", func(n string) *Target { return proxy("", "backend app"+n+"\n  mode http\n") }},
		{"proxy/timeouts", func(n string) *Target {
			return proxy("", `{"static_resources":{"routes":[{"match":{"prefix":"/v`+n+`"},"route":{"cluster":"a"}}]}}`)
		}},
		{"proxy/tls-protocols", func(n string) *Target {
			return proxy("", "frontend app"+n+"\n  bind :443 ssl crt /etc/a.pem ssl-min-ver TLSv1.1\n")
		}},
		{"proxy/tls-protocols", func(n string) *Target {
			return proxy("", "frontend app\n  bind :443 ssl crt /etc/a.pem ssl-min-ver TLSv1."+map[string]string{"1": "1", "2": "0"}[n]+"\n")
		}},
		{"proxy/tls-protocols", func(n string) *Target {
			return proxy("", `{"apps":{"http":{"protocol_min":"tls1.`+map[string]string{"1": "1", "2": "0"}[n]+`"}}}`)
		}},
		{"proxy/upstream-keepalive", func(n string) *Target { return proxy("", "backend app"+n+"\n  option httpclose\n") }},
		{"proxy/upstream-keepalive", func(n string) *Target {
			return proxy("1.26.2", "http { server { location / { proxy_pass http://app"+n+":8080; } } }\n")
		}},
		{"proxy/upstream-keepalive", func(n string) *Target {
			return proxy("1.26.2", "http { upstream app"+n+" { server b:1; } server { location / { proxy_pass http://app"+n+"; } } }\n")
		}},
		{"proxy/upstream-keepalive", func(n string) *Target {
			return proxy("1.26.2", "http { server { location / { proxy_pass http://$app"+n+"; } } }\n")
		}},
		{"proxy/upstream-keepalive", func(n string) *Target {
			return proxy("", `{"apps":{"http":[{"handler":"reverse_proxy","transport":{"keep_alive":{"enabled":false}},"upstreams":[{"dial":"app`+n+`:80"}]}]}}`)
		}},
		{"proxy/upstream-keepalive", func(n string) *Target {
			return proxy("", `{"static_resources":{"clusters":[{"name":"app`+n+`","max_requests_per_connection":9}]}}`)
		}},
		{"tls/cert-expiry", func(n string) *Target {
			_, text := issue(t, "app"+n, 9, sound, nil, nil)
			return chain(text)
		}},
		{"tls/cert-key", func(n string) *Target {
			_, text := issue(t, "app"+n, 365, weak, nil, nil)
			return chain(text)
		}},
		{"tls/cert-chain", func(n string) *Target {
			_, leaf := issue(t, "app"+n, 365, sound, nil, nil)
			_, other := issue(t, "ca", 365, p256(t), nil, nil)
			return chain(leaf, other)
		}},
		{"tls/cert-chain", func(n string) *Target {
			ca, root := certOf(t, "ca", -9, 900, true, x509.SHA1WithRSA, signer, nil, nil)
			_, leaf := certOf(t, "app"+n, -9, 900, false, x509.SHA1WithRSA, sound, ca, signer)
			return chain(leaf, root)
		}},
		{"tls/weak-cipher", func(n string) *Target {
			suite := map[string]string{"1": "128", "2": "256"}[n]
			return open(Spec{TLSHandshake: seedFile(t, "s_client.txt", sClient("New, TLSv1.2, Cipher is ECDHE-RSA-AES"+suite+"-SHA"))})
		}},
	} {
		was, again, is := reportOf(t, c.about("1"), answers), reportOf(t, c.about("1"), answers), reportOf(t, c.about("2"), answers)
		ours := func(fs []Finding) []Finding {
			return slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool { return f.Rule != c.rule })
		}
		if d := Compare(was, again); len(ours(was.Findings)) == 0 || len(d.Appeared) > 0 {
			t.Errorf("%s, the same: %+v, of %d findings", c.rule, d.Appeared, len(was.Findings))
		}
		d := Compare(was, is)
		if got := ours(d.Appeared); len(got) != 1 || got[0].Key == "" {
			t.Errorf("%s, another name: %+v appeared, of %+v", c.rule, got, ours(is.Findings))
		}
	}
}

// TestAnAdvisoryInAnotherModuleIsAnotherFinding: one advisory may be on two
// majors of a module, and on another release of the same it is the same.
func TestAnAdvisoryInAnotherModuleIsAnotherFinding(t *testing.T) {
	in := func(module, version string) string {
		v := vulnFinding{ID: "GO-2024-0001", Module: module, Version: version, Verdict: VerdictApplies}
		f := v.finding()
		return identity(&f)
	}
	if in("example.org/m/v2", "v2.0.0") == in("example.org/m/v3", "v3.0.0") {
		t.Error("another module, the same finding")
	}
	if in("example.org/m/v2", "v2.0.0") != in("example.org/m/v2", "v2.1.0") {
		t.Error("another release, another finding")
	}
}

// TestAMachineThatHasNotChangedShowsNothingNew: everything the audit reads,
// saved on two days under names that bear the date, the counters, the times,
// the process and the requests of each day in the files.
func TestAMachineThatHasNotChangedShowsNothingNew(t *testing.T) {
	key := p256(t)
	_, chain := issue(t, "app1", 20, key, nil, nil)
	modules := seedModCache(t, map[string]string{"example.org/m/v2@v2.0.0|LICENSE": gplText})
	answers := Answers{"pools": "400", "exposure": "internet"}
	ipt := func(day int) string {
		count := func(text string) string {
			return strings.ReplaceAll(text, "[0:0]", fmt.Sprintf("[%d:%d]", day*17, day*1700))
		}
		rules := []string{"-A INPUT -i eth1 -p tcp -m tcp --dport 5432 -j ACCEPT", "-A INPUT -i eth2 -m mark --mark 0x1 -j ACCEPT"}
		return fmt.Sprintf("# Generated by iptables-save v1.8.11 on day %d\n", day) + count(iptablesInput("DROP", rules...)) +
			fmt.Sprintf("# Generated by ip6tables-save v1.8.11 on day %d\n", day) + count(iptablesInput("DROP", rules[1]))
	}
	nft := func(day int) string {
		return nftInput("drop", fmt.Sprintf(`iifname "eth1" tcp dport 5432 counter packets %d bytes %d accept # handle 7`, day, day*60),
			fmt.Sprintf(`iifname "eth2" meta mark 0x1 counter packets %d bytes %d accept # handle 8`, day*3, day*180))
	}
	saved := func(day int, ruleset string) *Target {
		date := time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC)
		file := func(name, text string) string {
			return seedFile(t, strings.Replace(name, "DAY", date.Format([]string{"2006-01-02", "20060102"}[len(name)%2]), 1), text)
		}
		pid := 50 + day
		root := lowRoot()
		root["proc/"+itoa(pid)+"/limits"], root["proc/"+itoa(pid)+"/environ"] = root["proc/42/limits"], "GODEBUG=tls10server=1\x00"
		delete(root, "proc/42/limits")
		root["sys/devices/system/cpu/smt/active"] = "1"
		stamp := func(line string) string {
			return fmt.Sprintf("%sT0%d:00:0%dZ %s", date.Format(time.DateOnly), day%10, day%7, line)
		}
		request := fmt.Sprintf(`"pid":%d,"reqId":"req-%s"`, pid, strconv.FormatInt(int64(day)*7919, 36))
		lines := func(all ...string) string { return strings.Join(all, "\n") + "\n" }
		spec := Spec{
			Root: seedRoot(t, root), PID: pid,
			StatBefore: file("stat0-DAY", stat(itoa(1000*day), itoa(5000*day), itoa(100*day))),
			StatAfter:  file("stat1-DAY", stat(itoa(1000*day+300), itoa(5000*day+620), itoa(100*day+80))),
			KernelLog: file("kern-DAY.log", lines(
				fmt.Sprintf("[%d.5] Out of memory: Killed process %d (app1) total-vm:%dkB", day*1000, pid, day*9999),
				fmt.Sprintf("[%d.7] nf_conntrack: table full, dropping packet", day*1001))),
			AppLog: file("app-DAY.log", lines(
				stamp(`{`+request+`,"msg":"accept: too many open files"}`), stamp(`{`+request+`,"msg":"`+poolDry[0].words+`"}`),
				stamp(`{`+request+`,"msg":"`+pgCancelled[0].words+`"}`))),
			PGLog:      file("postgresql-DAY.log", lines(stamp("LOG:  checkpoints are occurring too frequently (9 seconds apart)"), stamp("FATAL:  sorry, too many clients already"))),
			PGSettings: file("settings-DAY.csv", defaultSettings),
			PGHBA:      file("hba-DAY.conf", "host all all 0.0.0.0/0 trust\nhost all all ::/0 md5\n"),
			PGRoles:    file("roles-DAY.csv", "rolname,rolsuper,rolcanlogin\npostgres,t,t\napp1,t,t\n"),
			PGActivity: file("activity-DAY.csv", activity(97+day%3, 20+day%3, day%4)),
			Firewall:   file("rules-DAY.txt", ruleset),
			ProxyConfig: file("nginx-DAY.conf", "http { upstream app1 { server b:1; } server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2;\n"+
				"location / { proxy_pass http://app1; } } }\n"),
			ProxyVersion:  "1.22.1",
			AppArgs:       file("start-DAY.txt", appR+"-transport httpstream-h1 -max-requests-per-conn 4 -db db1:5432 -db-conns 400\n"),
			NetstatBefore: file("netstat0-DAY", netstat(day*10, day*20, 0, day)+snmp(day*100)),
			NetstatAfter:  file("netstat1-DAY", netstat(day*10+5, day*20+9, 0, day*2)+snmp(day*100+900*day)),
			LoadLine:      file("stage-DAY.jsonl", stageLine(1000*day, 9000, 0, 0)),
			MetricsBefore: file("metrics0-DAY", studyDocument(1, 0, 0, 0)),
			MetricsAfter:  file("metrics1-DAY", studyDocument(float64(100+day), float64(40+day), 1000+day, 1000+2*day)),
			Dockerfile:    file("Dockerfile", fmt.Sprintf("FROM debian:trixie-%s-slim\nENV API_KEY1=x\n", date.Format("20060102"))),
			TLSChain:      file("chain-DAY.pem", chain), Now: now.Add(time.Duration(day-12) * 24 * time.Hour),
			TLSHandshake:  file("s_client-DAY.txt", sClient("New, TLSv1.1, Cipher is ECDHE-RSA-AES128-SHA")),
			ContainerJSON: file("web-DAY.json", seededContainer),
			StackConfig: strings.Join([]string{
				file("server.js", "http.createServer(f); server.requestTimeout = 0; new Pool()\n"), file("application.properties", "server.port=80\n"),
				file("start.sh", "uvicorn main:app\n"), file("appsettings.json", `{"ConnectionStrings":{"db1":"Host=db"}}`),
			}, ","),
		}
		target := hostTarget(t, spec)
		target.ModCache, target.Build = modules, &debug.BuildInfo{
			GoVersion: "go1.26.0", Main: debug.Module{Path: "example.org/app"}, Deps: []*debug.Module{{Path: "example.org/m/v2", Version: "v2.0.0"}},
		}
		return target
	}
	for name, ruleset := range map[string]func(int) string{"iptables": ipt, "nft": nft} {
		was, is := reportOf(t, saved(12, ruleset(12)), answers), reportOf(t, saved(13, ruleset(13)), answers)
		d := Compare(was, is)
		for _, f := range d.Appeared {
			t.Errorf("%s: new: %s: %s (%s)", name, f.Rule, f.Current, f.Key)
		}
		for _, f := range append(d.Resolved, d.NotReadAnyMore...) {
			t.Errorf("%s: gone: %s: %s (%s)", name, f.Rule, f.Current, f.Key)
		}
		if got, err := Gate([]string{"new", "security"}, is.Findings, &d); err != nil || len(got) > 0 {
			t.Errorf("%s: the gate trips: %q %v", name, got, err)
		}
		ran := map[string]bool{}
		for i := range is.Findings {
			ran[is.Findings[i].Rule] = true
		}
		if len(ran) < 60 {
			t.Errorf("%s: %d rules found something, and the rest is not compared: %v", name, len(ran), slices.Sorted(maps.Keys(ran)))
		}
	}
}
