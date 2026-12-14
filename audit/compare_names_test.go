package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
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

// tripped is what the gate "new" says of rule, from was to is.
func tripped(t *testing.T, rule string, was, is Report) []string {
	t.Helper()
	d := Compare(was, is)
	causes, err := Gate([]string{"new"}, is.Findings, &d)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(causes, func(c string) bool { return !strings.HasPrefix(c, "new: "+rule+": ") })
}

// onlyDNSNames is a certificate that names its hosts and has no common name.
func onlyDNSNames(t *testing.T, key crypto.Signer, names ...string) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{}, DNSNames: names,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(9 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestAnotherNameIsAnotherFinding: for each rule whose findings name what they
// are about, two inputs that differ by that name alone. What was named 1 is
// corrected and what is named 2 is at fault: the gate says so, and says nothing
// when 1 is found again.
func TestAnotherNameIsAnotherFinding(t *testing.T) {
	open := func(spec Spec) *Target { return hostTarget(t, spec) }
	either := func(n, one, two string) string { return map[string]string{"1": one, "2": two}[n] }
	docker := func(text string) *Target { return open(Spec{Dockerfile: seedFile(t, "Dockerfile", text)}) }
	proxy := func(version, text string) *Target {
		return open(Spec{ProxyConfig: seedFile(t, "proxy", text), ProxyVersion: version})
	}
	nginx := func(text string) *Target { return proxy("1.26.2", "http { "+text+" }\n") }
	stack := func(name, text string) *Target { return open(Spec{StackConfig: seedFile(t, name, text)}) }
	hba := func(text string) *Target { return open(Spec{PGHBA: seedFile(t, "hba.conf", text+"\n")}) }
	container := func(old, text string) *Target {
		return open(Spec{ContainerJSON: seedFile(t, "web.json", strings.ReplaceAll(seededContainer, old, text))})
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
	image := func(ref string, attestations ...Attestation) *Target {
		return &Target{Image: &ImageChain{Ref: ref, Digest: "sha256:0", Attestations: attestations}}
	}
	iptables := func(policy string, rules ...string) *Target {
		return open(Spec{Firewall: seedFile(t, "rules", iptablesInput(policy, rules...))})
	}
	const port = " -p tcp -m tcp --dport 5432 -j "
	shook := func(session string) *Target {
		return open(Spec{TLSHandshake: seedFile(t, "s_client.txt", sClient(session))})
	}
	const upstream = "upstream a { server b:1; keepalive 9; } "
	for _, c := range []struct {
		rule, what string
		about      func(n string) *Target
	}{
		{"app/db-in-clear", "the host", func(n string) *Target {
			return open(Spec{AppArgs: seedFile(t, "start.txt", appR+"-db db"+n+":5432\n")})
		}},
		{"app/db-in-clear", "the port of a host", func(n string) *Target {
			return open(Spec{AppArgs: seedFile(t, "start.txt", appR+"-db db:543"+n+"\n")})
		}},
		{"app/max-requests-per-conn", "the transport", func(n string) *Target {
			return open(Spec{AppArgs: seedFile(t, "start.txt", appR+"-transport httpstream-h"+n+" -max-requests-per-conn 9\n")})
		}},
		{"app/npgsql-pool", "the connection string", func(n string) *Target {
			return stack("appsettings.json", `{"ConnectionStrings":{"db`+n+`":"Host=db"}}`)
		}},
		{"app/pool-exhausted", "the pool", func(n string) *Target {
			return open(Spec{AppLog: seedFile(t, "app.log", either(n, poolDry[0].words, poolDry[1].words)+"\n")})
		}},
		{"app/read-timeouts", "the timeout", func(n string) *Target {
			return stack("server.js", "s."+either(n, "keepAliveTimeout", "requestTimeout")+" = 0;\n")
		}},
		{"app/read-timeouts", "the timeout not read", func(n string) *Target {
			return stack("server.js", "s."+either(n, "keepAliveTimeout", "requestTimeout")+" = t;\n")
		}},
		{"app/statement-cancelled", "the bound", func(n string) *Target {
			return open(Spec{AppLog: seedFile(t, "app.log", either(n, pgCancelled[0].words, pgCancelled[1].words)+"\n")})
		}},
		{"container/docker-socket", "where the socket is", func(n string) *Target {
			return container(`"Destination": "/var/run/docker.sock"`, `"Destination": "/d`+n+`.sock"`)
		}},
		{"container/network", "the network", func(n string) *Target { return container(`"bridge"`, `"app`+n+`"`) }},
		{"go/godebug", "the setting", func(n string) *Target { return container("tlsrsakex=1,x509sha1=1", "tls"+n+"=1") }},
		{"go/godebug", "one setting more", func(n string) *Target {
			return container("tlsrsakex=1,x509sha1=1", either(n, "tlsrsakex=1", "tlsrsakex=1,x509sha1=1"))
		}},
		{"deps/license", "the module", func(n string) *Target { return modules("example.org/app"+n, "LICENSE", gplText) }},
		{"deps/license", "the module of no licence", func(n string) *Target { return modules("example.org/app"+n, "", "") }},
		{"docker/image-signature", "the image", func(n string) *Target { return image("registry.example/app" + n + ":v1") }},
		{"docker/image-signature", "the image on a registry's port", func(n string) *Target { return image("registry:5000/app" + n) }},
		{"docker/image-provenance", "the image", func(n string) *Target { return image("registry.example/app" + n + ":v1") }},
		{"docker/image-signature", "the image not read", func(n string) *Target {
			return image("registry.example/app"+n+":v1", Attestation{Unread: "too big", bundle: true})
		}},
		{"docker/image-provenance", "the image not read", func(n string) *Target {
			return image("registry.example/app"+n+":v1", Attestation{Unread: "too big"})
		}},
		{"docker/minimal-runtime", "the image of a variable", func(n string) *Target { return docker("ARG TARGETARCH\nFROM app" + n + ":$TARGETARCH\nUSER 1\n") }},
		{"docker/minimal-runtime", "the image", func(n string) *Target { return docker("FROM app" + n + ":12\nUSER 1\n") }},
		{"docker/no-secret", "the variable", func(n string) *Target { return docker("FROM scratch\nENV API_KEY_" + n + "=x\n") }},
		{"docker/pinned-base", "the image", func(n string) *Target { return docker("FROM registry.example:5000/app" + n + ":12\n") }},
		{"docker/pinned-base", "the image of a variable", func(n string) *Target { return docker("FROM registry.example:5000/app" + n + ":$TAG\n") }},
		{"docker/user", "the variable", func(n string) *Target { return docker("FROM app:12\nUSER $U" + n + "\n") }},
		{"docker/user", "the image", func(n string) *Target { return docker("FROM app" + n + ":12\n") }},
		{"docker/user", "the variable of no default", func(n string) *Target { return docker("FROM scratch\nARG U" + n + "\nUSER $U" + n + "\n") }},
		{"docker/user", "the variable, root by default", func(n string) *Target { return docker("FROM scratch\nARG U" + n + "=root\nUSER $U" + n + "\n") }},
		{"firewall/postgres-exposed", "the interface", func(n string) *Target { return iptables("DROP", "-A INPUT -i eth"+n+port+"ACCEPT") }},
		{"firewall/postgres-exposed", "the one refused", func(n string) *Target { return iptables("ACCEPT", "-A INPUT -i eth"+n+port+"DROP") }},
		{"firewall/postgres-exposed", "the one left out", func(n string) *Target { return iptables("DROP", "-A INPUT ! -i eth"+n+port+"ACCEPT") }},
		{"firewall/postgres-exposed", "the one let in whole", func(n string) *Target { return iptables("DROP", "-A INPUT -i eth"+n+" -j ACCEPT") }},
		{"firewall/postgres-exposed", "the family", func(n string) *Target {
			return open(Spec{Firewall: seedFile(t, "rules", nftInput("drop", "meta nfproto "+either(n, "ipv4", "ipv6")+" tcp dport 5432 accept"))})
		}},
		{"firewall/postgres-exposed", "what was not known", func(n string) *Target {
			return iptables("DROP", "-A INPUT -i eth1"+port+"ACCEPT", "-A INPUT -i eth2"+either(n, " -m mark --mark 0x1", "")+port+"ACCEPT")
		}},
		{"firewall/postgres-exposed", "what was not known of the interfaces no rule names", func(n string) *Target {
			return iptables("DROP", "-A INPUT -i eth1 -m mark --mark 0x1"+port+"ACCEPT", "-A INPUT "+either(n, "-i eth1", "")+" -m mark --mark 0x2"+port+"ACCEPT")
		}},
		{"firewall/postgres-exposed", "the interfaces no rule names, beside one not known", func(n string) *Target {
			return iptables(either(n, "DROP", "ACCEPT"), "-A INPUT -i eth1 -m mark --mark 0x1"+port+either(n, "ACCEPT", "DROP"))
		}},
		{"linux/oom-kill", "the process", func(n string) *Target {
			return open(Spec{KernelLog: seedFile(t, "kern.log", "Out of memory: Killed process 42 (app"+n+") total-vm:1kB\n")})
		}},
		{"postgres/hba-trust", "the address", func(n string) *Target {
			return hba("local all all peer\nhost all all " + either(n, "127.0.0.1/32", "0.0.0.0/0") + " trust")
		}},
		{"postgres/hba-trust", "the type", func(n string) *Target { return hba(either(n, "hostssl", "hostnossl") + " all all 0.0.0.0/0 trust") }},
		{"postgres/hba-trust", "the database", func(n string) *Target { return hba("local app" + n + " all trust") }},
		{"postgres/hba-trust", "the user", func(n string) *Target { return hba("local all app" + n + " trust") }},
		{"postgres/hba-trust", "a record more", func(n string) *Target {
			return hba(either(n, "", "host all b ::1/128 trust\n") + "host all a ::1/128 trust")
		}},
		{"postgres/hba-md5", "the address", func(n string) *Target { return hba("host all all 10." + n + ".0.0/16 md5") }},
		{"postgres/hba-md5", "the method", func(n string) *Target { return hba("host all all ::/0 " + either(n, "md5", "password")) }},
		{"postgres/superusers", "the role", func(n string) *Target {
			return open(Spec{PGRoles: seedFile(t, "roles.csv", "rolname,rolsuper,rolcanlogin\npostgres,t,t\napp"+n+",t,t\n")})
		}},
		{"proxy/buffering", "the location", func(n string) *Target {
			return nginx("server { listen 80; location /v" + n + " { proxy_pass http://a; } }")
		}},
		{"proxy/buffering", "the location, what may set it not read", func(n string) *Target {
			return nginx("include conf.d/*.conf; server { listen 80; location /v" + n + " { proxy_pass http://a; } }")
		}},
		{"proxy/forwarded-for", "the section", func(n string) *Target { return proxy("", "backend app"+n+"\n  mode http\n") }},
		{"proxy/forwarded-for", "the server", func(n string) *Target {
			return nginx("server { server_name app" + n + " www; location / { proxy_pass http://a; } }")
		}},
		{"proxy/forwarded-for", "the server, what may set it not read", func(n string) *Target {
			return nginx("include conf.d/*.conf; server { server_name app" + n + "; location / { proxy_pass http://a; } }")
		}},
		{"proxy/forwarded-for", "the connection manager", func(n string) *Target {
			return proxy("", `{"static_resources":{"listeners":[{"@type":"HttpConnectionManager","stat_prefix":"app`+n+`"}]}}`)
		}},
		{"proxy/timeouts", "the section", func(n string) *Target { return proxy("", "backend app"+n+"\n  mode http\n") }},
		{"proxy/timeouts", "the wait", func(n string) *Target {
			return proxy("", "backend app\n  timeout "+either(n, "connect", "server")+" 5s\n")
		}},
		{"proxy/timeouts", "the route", func(n string) *Target {
			return proxy("", `{"static_resources":{"routes":[{"match":{"prefix":"/v`+n+`"},"route":{"cluster":"a"}}]}}`)
		}},
		{"proxy/timeouts", "the route's host", func(n string) *Target {
			return proxy("", `{"static_resources":{"virtual_hosts":[{"name":"app`+n+`","routes":[{"match":{"prefix":"/"},"route":{"cluster":"a"}}]}]}}`)
		}},
		{"proxy/tls-protocols", "the section", func(n string) *Target {
			return proxy("", "frontend app"+n+"\n  bind :443 ssl crt /etc/a.pem ssl-min-ver TLSv1.1\n")
		}},
		{"proxy/tls-protocols", "the bind", func(n string) *Target {
			return proxy("", "frontend app\n  bind :"+n+"443 ssl crt /etc/a.pem ssl-min-ver TLSv1.1\n")
		}},
		{"proxy/tls-protocols", "the version", func(n string) *Target {
			return proxy("", "frontend app\n  bind :443 ssl crt /etc/a.pem ssl-min-ver "+either(n, "TLSv1.1", "TLSv1.0")+"\n")
		}},
		{"proxy/tls-protocols", "nginx's server", func(n string) *Target {
			return nginx("server { listen 443 ssl; server_name a" + n + "; ssl_protocols TLSv1 TLSv1.2; }")
		}},
		{"proxy/tls-protocols", "nginx's server of no name", func(n string) *Target {
			return nginx("server { listen " + n + "443 ssl; server_name _; ssl_protocols TLSv1 TLSv1.2; }")
		}},
		{"proxy/tls-protocols", "one server of two", func(n string) *Target {
			return nginx("server { server_name a; ssl_protocols " + either(n, "TLSv1 ", "") + "TLSv1.2; } server { server_name b; ssl_protocols " + either(n, "", "TLSv1 ") + "TLSv1.2; }")
		}},
		{"proxy/tls-protocols", "nginx's version", func(n string) *Target { return nginx("ssl_protocols " + either(n, "TLSv1.1", "TLSv1") + " TLSv1.2;") }},
		{"proxy/tls-protocols", "the server left to the release", func(n string) *Target { return nginx("server { listen 443 ssl; server_name a" + n + "; }") }},
		{"proxy/tls-protocols", "the port left to the release", func(n string) *Target {
			return nginx("server { listen " + n + "443 ssl; server_name a; }")
		}},
		{"proxy/tls-protocols", "the server left to a file not read", func(n string) *Target {
			return nginx("include conf.d/*.conf; server { listen 443 ssl; server_name a" + n + "; }")
		}},
		{"proxy/tls-protocols", "Caddy's version", func(n string) *Target {
			return proxy("", `{"apps":{"http":{"protocol_min":"tls1.`+either(n, "1", "0")+`"}}}`)
		}},
		{"proxy/tls-protocols", "Caddy's server", func(n string) *Target {
			return proxy("", `{"apps":{"http":{"servers":{"srv`+n+`":{"tls_connection_policies":[{"protocol_min":"tls1.1"}]}}}}}`)
		}},
		{"proxy/tls-protocols", "Envoy's listener", func(n string) *Target {
			return proxy("", `{"static_resources":{"listeners":[{"name":"web`+n+`","tls_params":{"tls_minimum_protocol_version":"TLSv1_0"}}]}}`)
		}},
		{"proxy/upstream-keepalive", "the section", func(n string) *Target { return proxy("", "backend app"+n+"\n  option httpclose\n") }},
		{"proxy/upstream-keepalive", "the section that reuses none", func(n string) *Target { return proxy("", "backend app"+n+"\n  http-reuse never\n") }},
		{"proxy/upstream-keepalive", "the host", func(n string) *Target {
			return nginx("server { location / { proxy_pass http://app" + n + ":8080; } }")
		}},
		{"proxy/upstream-keepalive", "the port of a host", func(n string) *Target {
			return nginx("server { location / { proxy_pass http://localhost:300" + n + "; } }")
		}},
		{"proxy/upstream-keepalive", "the location of an address", func(n string) *Target {
			return nginx("server { location /v" + n + " { proxy_pass http://10.0.0.1; } }")
		}},
		{"proxy/upstream-keepalive", "a server that includes the file of another", func(n string) *Target {
			return proxy("1.26.2", "# configuration file /n/nginx.conf:\nhttp { server { server_name a; include pass.conf; } server { server_name b"+n+"; include pass.conf; } }\n"+
				"# configuration file /n/pass.conf:\nlocation / { proxy_pass http://10.0.0.1; }\n")
		}},
		{"proxy/upstream-keepalive", "the upstream", func(n string) *Target {
			return nginx("upstream app" + n + " { server b:1; } server { location / { proxy_pass http://app" + n + "; } }")
		}},
		{"proxy/upstream-keepalive", "the upstream that keeps none", func(n string) *Target {
			return nginx("upstream app" + n + " { server b:1; keepalive 0; } server { location / { proxy_pass http://app" + n + "; } }")
		}},
		{"proxy/upstream-keepalive", "the upstream, what may set it not read", func(n string) *Target {
			return nginx("include conf.d/*.conf; upstream app" + n + " { server b:1; } server { location / { proxy_pass http://app" + n + "; } }")
		}},
		{"proxy/upstream-keepalive", "the location over HTTP/1.0", func(n string) *Target {
			return nginx(upstream + "server { location /v" + n + " { proxy_pass http://a; proxy_set_header Connection ''; proxy_http_version 1.0; } }")
		}},
		{"proxy/upstream-keepalive", "the location left to HTTP/1.0", func(n string) *Target {
			return nginx(upstream + "server { location /v" + n + " { proxy_pass http://a; proxy_set_header Connection ''; } }")
		}},
		{"proxy/upstream-keepalive", "the location that closes", func(n string) *Target {
			return nginx(upstream + "server { location /v" + n + " { proxy_pass http://a; proxy_http_version 1.1; proxy_set_header Connection close; } }")
		}},
		{"proxy/upstream-keepalive", "the location that closes by default", func(n string) *Target {
			return nginx(upstream + "server { location /v" + n + " { proxy_pass http://a; proxy_http_version 1.1; } }")
		}},
		{"proxy/upstream-keepalive", "the location of a variable header", func(n string) *Target {
			return nginx(upstream + "server { location /v" + n + " { proxy_pass http://a; proxy_http_version 1.1; proxy_set_header Connection $c; } }")
		}},
		{"proxy/upstream-keepalive", "the variable", func(n string) *Target {
			return nginx("server { location / { proxy_pass http://$app" + n + "; } }")
		}},
		{"proxy/upstream-keepalive", "Caddy's upstream", func(n string) *Target {
			return proxy("", `{"apps":{"http":[{"handler":"reverse_proxy","transport":{"keep_alive":{"enabled":false}},"upstreams":[{"dial":"app`+n+`:80"}]}]}}`)
		}},
		{"proxy/upstream-keepalive", "Caddy's server, an address behind it", func(n string) *Target {
			return proxy("", `{"apps":{"http":{"servers":{"srv`+n+`":{"handler":"reverse_proxy","transport":{"keep_alive":{"enabled":false}},"upstreams":[{"dial":"10.0.0.1:80"}]}}}}}`)
		}},
		{"proxy/upstream-keepalive", "Envoy's cluster", func(n string) *Target {
			return proxy("", `{"static_resources":{"clusters":[{"name":"app`+n+`","max_requests_per_connection":9}]}}`)
		}},
		{"tls/cert-expiry", "the certificate", func(n string) *Target {
			_, text := issue(t, "app"+n, 9, sound, nil, nil)
			return chain(text)
		}},
		{"tls/cert-expiry", "the certificate expired", func(n string) *Target {
			_, text := issue(t, "app"+n, -1, sound, nil, nil)
			return chain(text)
		}},
		{"tls/cert-expiry", "the certificate not valid yet", func(n string) *Target {
			_, text := issue(t, "app"+n, 365, sound, nil, nil)
			return open(Spec{TLSChain: seedFile(t, "chain.pem", text), Now: now.AddDate(-9, 0, 0)})
		}},
		{"tls/cert-expiry", "the certificate of no common name", func(n string) *Target { return chain(onlyDNSNames(t, sound, "app"+n)) }},
		{"tls/cert-key", "the certificate", func(n string) *Target {
			_, text := issue(t, "app"+n, 365, weak, nil, nil)
			return chain(text)
		}},
		{"tls/cert-chain", "the certificate", func(n string) *Target {
			_, leaf := issue(t, "app"+n, 365, sound, nil, nil)
			_, other := issue(t, "ca", 365, p256(t), nil, nil)
			return chain(leaf, other)
		}},
		{"tls/cert-chain", "the certificate not checked", func(n string) *Target {
			ca, root := certOf(t, "ca", -9, 900, true, x509.SHA1WithRSA, signer, nil, nil)
			_, leaf := certOf(t, "app"+n, -9, 900, false, x509.SHA1WithRSA, sound, ca, signer)
			return chain(leaf, root)
		}},
		{"tls/legacy-version", "the version", func(n string) *Target {
			return shook("New, " + either(n, "TLSv1.1", "TLSv1") + ", Cipher is ECDHE-RSA-AES128-SHA")
		}},
		{"tls/weak-cipher", "the suite", func(n string) *Target {
			return shook("New, TLSv1.2, Cipher is ECDHE-RSA-AES" + either(n, "128", "256") + "-SHA")
		}},
	} {
		was, again, is := reportOf(t, c.about("1"), nil), reportOf(t, c.about("1"), nil), reportOf(t, c.about("2"), nil)
		if got := tripped(t, c.rule, was, is); len(got) != 1 {
			t.Errorf("%s, another name for %s: the gate says %q", c.rule, c.what, got)
		}
		d := Compare(was, again)
		if causes, err := Gate([]string{"new"}, again.Findings, &d); err != nil || len(causes)+len(d.Appeared)+len(d.Resolved)+len(d.NotReadAnyMore) > 0 {
			t.Errorf("%s, %s found again: %q %v, %+v", c.rule, c.what, causes, err, d)
		}
	}
}

// TestAnAdvisoryInAnotherModuleIsAnotherFinding: one advisory may be on two
// majors of a module, and on another release of the same it is the same.
func TestAnAdvisoryInAnotherModuleIsAnotherFinding(t *testing.T) {
	in := func(module, version string) Report {
		v := vulnFinding{ID: "GO-2024-0001", Module: module, Version: version, Verdict: VerdictApplies}
		f := v.finding()
		f.Rule = "deps/cve"
		return Report{Findings: []Finding{f}}
	}
	if got := tripped(t, "deps/cve", in("example.org/m/v2", "v2.0.0"), in("example.org/m/v3", "v3.0.0")); len(got) != 1 {
		t.Errorf("another module: the gate says %q", got)
	}
	if got := tripped(t, "deps/cve", in("example.org/m/v2", "v2.0.0"), in("example.org/m/v2", "v2.1.0")); len(got) != 0 {
		t.Errorf("another release: the gate says %q", got)
	}
}

// aMachine is all that the audit reads of one machine, saved on a day of
// December 2026. From one day to the next nothing of it changes but what
// moves by itself: the date in the names of the files, in digits or in letters,
// the counters, the times, the process and its requests, the order of what has
// none, the digest of an image built again, the lines that a comment shifts.
type aMachine struct {
	key     crypto.Signer
	chain   string // served, in PEM
	modules string // the module cache
}

func newMachine(t *testing.T) *aMachine {
	t.Helper()
	m := &aMachine{key: p256(t)}
	_, m.chain = issue(t, "app1", 20, m.key, nil, nil)
	m.modules = seedModCache(t, map[string]string{"example.org/m/v2@v2.0.0|LICENSE": gplText})
	return m
}

var machineAnswers = Answers{"pools": "400", "exposure": "internet", "requests": "1000"}

// iptables and nft are its ruleset, as each prints it on a day.
func (*aMachine) iptables(day int) string {
	count := func(text string) string {
		return strings.ReplaceAll(text, "[0:0]", fmt.Sprintf("[%d:%d]", day*17, day*1700))
	}
	rules := []string{"-A INPUT -i eth1 -p tcp -m tcp --dport 5432 -j ACCEPT", "-A INPUT -i eth2 -m mark --mark 0x1 -j ACCEPT"}
	return fmt.Sprintf("# Generated by iptables-save v1.8.11 on day %d\n", day) + count(iptablesInput("DROP", rules...)) +
		fmt.Sprintf("# Generated by ip6tables-save v1.8.11 on day %d\n", day) + count(iptablesInput("DROP", rules[1]))
}

func (*aMachine) nft(day int) string {
	return nftInput("drop", fmt.Sprintf(`iifname "eth1" tcp dport 5432 counter packets %d bytes %d accept # handle 7`, day, day*60),
		fmt.Sprintf(`iifname "eth2" meta mark 0x1 counter packets %d bytes %d accept # handle 8`, day*3, day*180))
}

// saved is the machine on a day, its files under names that bear the date as
// form writes it; change, when there is one, takes something from what is given.
func (m *aMachine) saved(t *testing.T, day int, form, ruleset string, change func(*Spec)) *Target {
	t.Helper()
	date := time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC)
	file := func(name, text string) string {
		return seedFile(t, strings.Replace(name, "DAY", date.Format(form), 1), text)
	}
	// either and each are what comes in any order, and a comment added above.
	turn := day % 2
	lines := func(all ...string) string { return strings.Join(all, "\n") + "\n" }
	each := func(all ...string) string {
		if turn == 1 {
			slices.Reverse(all)
		}
		return lines(all...)
	}
	comment := strings.Repeat("# kept by hand\n", turn)
	digest := strings.Repeat([]string{"aa11", "1b2c"}[turn], 16)
	pid := 50 + day
	root := lowRoot()
	root["proc/"+itoa(pid)+"/limits"], root["proc/"+itoa(pid)+"/environ"] = root["proc/42/limits"], "GODEBUG="+[]string{"tls10server=1,x509sha1=1", "x509sha1=1,tls10server=1"}[turn]+"\x00"
	delete(root, "proc/42/limits")
	root["sys/devices/system/cpu/smt/active"] = "1"
	stamp := func(line string) string {
		return fmt.Sprintf("%sT0%d:00:0%dZ %s", date.Format(time.DateOnly), day%10, day%7, line)
	}
	request := fmt.Sprintf(`"pid":%d,"reqId":"req-%s"`, pid, strconv.FormatInt(int64(day)*7919, 36))
	spec := Spec{
		Root: seedRoot(t, root), PID: pid,
		StatBefore: file("stat0-DAY", stat(itoa(1000*day), itoa(5000*day), itoa(100*day))),
		StatAfter:  file("stat1-DAY", stat(itoa(1000*day+300), itoa(5000*day+620), itoa(100*day+80))),
		KernelLog: file("kern-DAY.log", each(
			fmt.Sprintf("[%d.5] Out of memory: Killed process %d (app1) total-vm:%dkB", day*1000, pid, day*9999),
			fmt.Sprintf("[%d.6] Out of memory: Killed process %d (java) total-vm:%dkB", day*1000, pid+1, day*99),
			fmt.Sprintf("[%d.7] nf_conntrack: table full, dropping packet", day*1001))),
		AppLog: file("app-DAY.log", each(
			stamp(`{`+request+`,"msg":"accept: too many open files"}`), stamp(`{`+request+`,"msg":"`+poolDry[0].words+`"}`),
			stamp(`{`+request+`,"msg":"`+poolDry[1].words+`"}`), stamp(`{`+request+`,"msg":"`+pgCancelled[0].words+`"}`),
			stamp(`10.0.0.`+itoa(day)+` - "GET /`+itoa(day)+` HTTP/1.1" 200`))),
		PGLog:      file("postgresql-DAY.log", lines(stamp("LOG:  checkpoints are occurring too frequently (9 seconds apart)"), stamp("FATAL:  sorry, too many clients already"))),
		PGSettings: file("settings-DAY.csv", defaultSettings),
		PGHBA:      file("hba-DAY.conf", comment+"local a,b all trust\nhost all all 0.0.0.0/0 trust\nhost all all ::/0 md5\n"),
		PGRoles:    file("roles-DAY.csv", "rolname,rolsuper,rolcanlogin\n"+each("postgres,t,t", "app1,t,t", "zoe,t,t")),
		PGActivity: file("activity-DAY.csv", activity(97+day%3, 20+day%3, day%4)),
		Firewall:   file("rules-DAY.txt", ruleset),
		ProxyConfig: file("nginx-DAY.conf", comment+"http { upstream app1 { server b:1; } server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2;\n"+
			"location / { proxy_pass http://app1; } location /b { proxy_pass http://10.0.0."+itoa(day)+"; } } server { listen 8443 ssl; } }\n"),
		ProxyVersion:  "1.22.1",
		AppArgs:       file("start-DAY.txt", appR+"-transport httpstream-h1 -max-requests-per-conn 4 -db db1:5432 -db-conns 400 -tls=false\n"),
		NetstatBefore: file("netstat0-DAY", netstat(day*10, day*20, 0, day)+snmp(day*100)),
		NetstatAfter:  file("netstat1-DAY", netstat(day*10+5, day*20+9, 0, day*2)+snmp(day*100+900)),
		LoadLine:      file("stage-DAY.jsonl", stageLine(1000*day, 9000, 0, 0)),
		MetricsBefore: file("metrics0-DAY", studyDocument(1, 0, 0, 0)),
		MetricsAfter:  file("metrics1-DAY", studyDocument(float64(100+day), float64(40+day), 1000+day, 1000+2*day)),
		Dockerfile: file("Dockerfile", comment+fmt.Sprintf("FROM debian:trixie-%s-slim\nENV API_KEY1=x\nFROM debian:trixie-%[1]s-slim@sha256:%s\n",
			date.Format("20060102"), digest)),
		TLSChain: file("chain-DAY.pem", m.chain), Now: now.Add(time.Duration(day-12) * 24 * time.Hour),
		TLSHandshake:  file("s_client-DAY.txt", sClient("New, TLSv1.1, Cipher is ECDHE-RSA-AES128-SHA")),
		ContainerJSON: file("web-DAY.json", seededContainer),
		StackConfig: strings.Join([]string{
			file("server.js", strings.Repeat("\n", turn)+"http.createServer(f); server.requestTimeout = 0; new Pool()\n"), file("application.properties", "server.port=80\n"),
			file("start.sh", "uvicorn main:app\n"), file("appsettings.json", `{"ConnectionStrings":{"db1":"Host=db"}}`),
		}, ","),
	}
	if change != nil {
		change(&spec)
	}
	target := hostTarget(t, spec)
	target.ModCache, target.Build = m.modules, &debug.BuildInfo{
		GoVersion: "go1.26.0", Main: debug.Module{Path: "example.org/app"}, Deps: []*debug.Module{{Path: "example.org/m/v2", Version: "v2.0.0"}},
	}
	target.Image = &ImageChain{Ref: "registry.example/app1:v1", Digest: "sha256:" + digest}
	return target
}

// TestAMachineThatHasNotChangedShowsNothingNew: a whole report, then the next
// day's, finds nothing new and nothing gone.
func TestAMachineThatHasNotChangedShowsNothingNew(t *testing.T) {
	m := newMachine(t)
	for name, ruleset := range map[string]func(int) string{"iptables": m.iptables, "nft": m.nft} {
		for _, form := range []string{"2006-01-02", "20060102", "Mon", "Monday"} {
			was := reportOf(t, m.saved(t, 12, form, ruleset(12), nil), machineAnswers)
			is := reportOf(t, m.saved(t, 13, form, ruleset(13), nil), machineAnswers)
			d := Compare(was, is)
			for _, f := range d.Appeared {
				t.Errorf("%s, %s: new: %s: %s", name, form, f.Rule, f.Current)
			}
			for _, f := range append(d.Resolved, d.NotReadAnyMore...) {
				t.Errorf("%s, %s: gone: %s: %s", name, form, f.Rule, f.Current)
			}
			if got, err := Gate([]string{"new", "security"}, is.Findings, &d); err != nil || len(got) > 0 {
				t.Errorf("%s, %s: the gate trips: %q %v", name, form, got, err)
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
}

// TestAnInputNotGivenAgainIsNoAnswer: the machine has not changed and the
// second run is given one thing less, or a file that says less. Nothing of it
// is resolved, and nothing is new but what says that it was not read.
func TestAnInputNotGivenAgainIsNoAnswer(t *testing.T) {
	m := newMachine(t)
	without := func(name string, lines ...string) func(*Spec) {
		return func(s *Spec) {
			text := defaultSettings
			for _, line := range lines {
				if !strings.Contains(text, line+"\n") {
					t.Fatalf("%s: no line %q", name, line)
				}
				text = strings.Replace(text, line+"\n", "", 1)
			}
			s.PGSettings = seedFile(t, "settings.csv", text)
		}
	}
	was := reportOf(t, m.saved(t, 12, "20060102", m.iptables(12), nil), machineAnswers)
	for name, change := range map[string]func(*Spec){
		"the root": func(s *Spec) { s.Root, s.PID = "", 0 }, "the process": func(s *Spec) { s.PID = 0 },
		"the CPU's time": func(s *Spec) { s.StatBefore, s.StatAfter = "", "" }, "the kernel's log": func(s *Spec) { s.KernelLog = "" },
		"the application's log": func(s *Spec) { s.AppLog = "" }, "PostgreSQL's log": func(s *Spec) { s.PGLog = "" },
		"its settings": func(s *Spec) { s.PGSettings = "" }, "pg_hba.conf": func(s *Spec) { s.PGHBA = "" },
		"its roles": func(s *Spec) { s.PGRoles = "" }, "its sessions": func(s *Spec) { s.PGActivity = "" },
		"the ruleset": func(s *Spec) { s.Firewall = "" }, "the proxy": func(s *Spec) { s.ProxyConfig, s.ProxyVersion = "", "" },
		"the server's start": func(s *Spec) { s.AppArgs = "" }, "the counters": func(s *Spec) { s.NetstatBefore, s.NetstatAfter = "", "" },
		"the load": func(s *Spec) { s.LoadLine = "" }, "the metrics": func(s *Spec) { s.MetricsBefore, s.MetricsAfter = "", "" },
		"the Dockerfile": func(s *Spec) { s.Dockerfile = "" }, "the certificates": func(s *Spec) { s.TLSChain = "" },
		"the handshake": func(s *Spec) { s.TLSHandshake = "" }, "the container": func(s *Spec) { s.ContainerJSON = "" },
		"the stacks":                   func(s *Spec) { s.StackConfig = "" },
		"one stack":                    func(s *Spec) { _, s.StackConfig, _ = strings.Cut(s.StackConfig, ",") },
		"max_wal_size":                 without("max_wal_size", "max_wal_size,1024,MB"),
		"the limit of the connections": without("max_connections", "max_connections,100,"),
		"the slots reserved":           without("superuser_reserved_connections", "superuser_reserved_connections,3,"),
	} {
		is := reportOf(t, m.saved(t, 13, "20060102", m.iptables(13), change), machineAnswers)
		d := Compare(was, is)
		for _, f := range d.Resolved {
			t.Errorf("without %s: resolved: %s: %s", name, f.Rule, f.Current)
		}
		if got, err := Gate([]string{"new", "security"}, is.Findings, &d); err != nil || len(got) > 0 {
			t.Errorf("without %s: the gate trips: %q %v", name, got, err)
		}
	}
	is := reportOf(t, m.saved(t, 13, "20060102", m.iptables(13), func(s *Spec) { s.ProxyVersion = "" }), machineAnswers)
	d := Compare(was, is)
	if len(d.Resolved) > 0 {
		t.Errorf("without nginx's release: resolved %+v", d.Resolved)
	}
	if len(d.Appeared) != 1 || !strings.Contains(d.Appeared[0].Current, "nginx release not given") {
		t.Errorf("without nginx's release: new %+v", d.Appeared)
	}
	unanswered := reportOf(t, m.saved(t, 13, "20060102", m.iptables(13), nil), Answers{"requests": "1000"})
	d = Compare(was, unanswered)
	if got := rulesOf(d.Resolved); len(got) > 0 || len(d.Appeared) > 0 {
		t.Errorf("without the answers: resolved %v, new %+v", got, d.Appeared)
	}
	if got := rulesOf(d.NotReadAnyMore); !slices.Contains(got, "app/tls-off") {
		t.Errorf("without the answers: not read any more %v, want app/tls-off", got)
	}
}

// TestAFindingThatHungOnWhatIsNotGivenAgainStands: an input that a rule runs
// without, given the first time and not the second, the machine being the same.
// The finding it made may stand still; given again, it is the same one.
func TestAFindingThatHungOnWhatIsNotGivenAgainStands(t *testing.T) {
	saved := func(name, text string) string { return seedFile(t, name, text) }
	settings := func(lines ...string) string {
		return saved("settings.csv", "name,setting,unit\n"+strings.Join(lines, "\n")+"\n")
	}
	const limit, reserved, more = "max_connections,100,", "superuser_reserved_connections,3,", "reserved_connections,3,"
	load := func(conns int) string { return saved("stage.jsonl", stageLine(100_000, conns, 0, 90_000)) }
	node := func(ms string) string { return saved("server.js", "http.createServer(f).keepAliveTimeout = "+ms+";\n") }
	start := saved("start.txt", appR+"-tls=false\n")
	// The records of an included file, beside some of pg_hba.conf itself and
	// another file that neither run is given.
	hba := func(record, included string) (whole, less Spec) {
		main := "pg_hba.conf"
		path := saved(main, record+"\ninclude never.conf\ninclude inc.conf\n")
		return Spec{PGHBA: path + "," + saved("inc.conf", included+"\n")}, Spec{PGHBA: path}
	}
	quota := healthyRoot()
	quota["sys/fs/cgroup/cgroup.controllers"] = "cpu"
	quota["proc/42/cgroup"] = "0::/app\n"
	quota["sys/fs/cgroup/app/cpu.max"] = "200000 100000\n"
	module := t.TempDir()
	seed(t, module, map[string]string{"go.mod": "module example.org/app\n\ngo 1.24\n"})
	root := seedRoot(t, quota)
	trusts, noTrusts := hba("host all all 10.0.0.0/8 trust", "host all all 11.0.0.0/8 trust")
	sockets, noSockets := hba("local a all trust", "local b all trust")
	weak, noWeak := hba("host all all 10.0.0.0/8 md5", "host all all 11.0.0.0/8 md5")
	_, otherWeak := hba("host all all 12.0.0.0/8 md5", "")
	for rule, c := range map[string]struct {
		was, is  Spec
		ans, not Answers
	}{
		"app/db-conns": {
			was: Spec{AppArgs: saved("start.txt", appR+"-db-conns 97\n"), PGSettings: settings(limit, reserved)},
			is:  Spec{AppArgs: saved("start.txt", appR+"-db-conns 97\n"), PGSettings: settings(limit)},
		},
		"app/idle-timeout":               {was: Spec{LoadLine: load(3000), StackConfig: node("1000")}, is: Spec{LoadLine: load(3000)}},
		"app/requests-per-connection":    {was: Spec{LoadLine: load(6000), StackConfig: node("75000")}, is: Spec{LoadLine: load(6000)}},
		"app/tls-off":                    {was: Spec{AppArgs: start}, is: Spec{AppArgs: start}, ans: Answers{"exposure": "internet"}},
		"go/gomaxprocs":                  {was: Spec{Root: root, PID: 42, Module: module}, is: Spec{Root: root, Module: module}},
		"postgres/connections-saturated": {was: Spec{PGActivity: saved("a.csv", activity(97, 0, 0)), PGSettings: settings(limit, reserved)}, is: Spec{PGActivity: saved("a.csv", activity(97, 0, 0)), PGSettings: settings(limit)}},
		"postgres/hba-md5":               {was: weak, is: noWeak},
		"postgres/hba-md5 ":              {was: weak, is: otherWeak},
		"postgres/hba-trust":             {was: trusts, is: noTrusts},
		"postgres/hba-trust ":            {was: sockets, is: noSockets},
		"postgres/max-connections": {
			was: Spec{PGSettings: settings(limit, reserved, more)}, is: Spec{PGSettings: settings(limit, reserved)},
			ans: Answers{"pools": "92"}, not: Answers{"pools": "92"},
		},
		"postgres/ssl": {
			was: Spec{PGSettings: settings("ssl,off,"), PGHBA: saved("hba.conf", "host all all 127.0.0.1/32 md5\n")},
			is:  Spec{PGSettings: settings("ssl,off,"), PGHBA: saved("hba.conf", "host all all 127.0.0.1/32 md5\n")}, ans: Answers{"exposure": "internet"},
		},
	} {
		rule = strings.TrimSpace(rule)
		was, again, is := reportOf(t, hostTarget(t, c.was), c.ans), reportOf(t, hostTarget(t, c.was), c.ans), reportOf(t, hostTarget(t, c.is), c.not)
		ofRule := func(f Finding) bool { return f.Rule == rule }
		for _, r := range []*Report{&was, &again, &is} {
			r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool { return !ofRule(f) })
		}
		if len(was.Findings) == 0 {
			t.Errorf("%s: no finding to begin with", rule)
			continue
		}
		d := Compare(was, is)
		if len(d.Resolved) > 0 || len(d.NotReadAnyMore)+len(d.Modified) == 0 {
			t.Errorf("%s: resolved %+v, not read any more %+v", rule, d.Resolved, d.NotReadAnyMore)
		}
		if d := Compare(was, again); d.Unchanged != len(was.Findings) {
			t.Errorf("%s, given again: %+v", rule, d)
		}
	}
}

// TestARecordOfAFileNotGivenAgainStands: what an included file held is not read
// any more, and not resolved, when the rule finds another record to report.
func TestARecordOfAFileNotGivenAgainStands(t *testing.T) {
	for _, records := range [][2]string{
		{"host all all 10.0.0.0/8 trust", "local all all trust"}, {"local all all trust", "host all all 11.0.0.0/8 trust"},
	} {
		path := seedFile(t, "pg_hba.conf", records[0]+"\ninclude inc.conf\ninclude never.conf\n")
		was := reportOf(t, hostTarget(t, Spec{PGHBA: path + "," + seedFile(t, "inc.conf", records[1]+"\n")}), nil)
		d := Compare(was, reportOf(t, hostTarget(t, Spec{PGHBA: path}), nil))
		if got := rulesOf(d.NotReadAnyMore); len(d.Resolved) > 0 || !slices.Equal(got, []string{"postgres/hba-trust"}) {
			t.Errorf("%q: resolved %+v, not read any more %v", records, d.Resolved, got)
		}
	}
}

// TestALicenceAdmittedByDefaultStandsWithoutTheAnswer: the run that admitted
// fewer found it outside, the one that does not say looks at another list.
func TestALicenceAdmittedByDefaultStandsWithoutTheAnswer(t *testing.T) {
	m := newMachine(t)
	target := &Target{BinaryPath: "app", ModCache: m.modules, Build: &debug.BuildInfo{
		Main: debug.Module{Path: "example.org/app"}, Deps: []*debug.Module{{Path: "example.org/m/v2", Version: "v2.0.0"}},
	}}
	ans := Answers{"licenses": "GPL-3.0,GPL-2.0"}
	is := reportOf(t, target, ans)
	if d := Compare(reportOf(t, target, Answers{"licenses": "MIT"}), is); !slices.Contains(rulesOf(d.Resolved), "deps/license") {
		t.Errorf("admitted: %+v, want it resolved", d)
	}
	is.Fed["deps/license"] = map[string]int{}
	if d := Compare(reportOf(t, target, nil), is); len(d.Resolved) == 0 {
		t.Errorf("answered neither time: %+v, want it resolved", d)
	}
	if d := Compare(reportOf(t, target, Answers{"licenses": "MIT"}), is); slices.Contains(rulesOf(d.Resolved), "deps/license") {
		t.Errorf("not answered: %+v, want it left in doubt", d)
	}
}

// TestWhatClosesTheConnectionsMakesNoOtherFinding: the connections opened are
// one defect, whether what closes them is read or not.
func TestWhatClosesTheConnectionsMakesNoOtherFinding(t *testing.T) {
	const queues = "TcpExt: ListenOverflows ListenDrops\nTcpExt: 0 0\nTcp: PassiveOpens\nTcp: "
	counters := Spec{NetstatBefore: seedFile(t, "n0", queues+"0\n"), NetstatAfter: seedFile(t, "n1", queues+"900\n")}
	behind := counters
	behind.ProxyConfig, behind.ProxyVersion = seedFile(t, "nginx.conf", "http { server { location / { proxy_pass http://app:80; } } }\n"), "1.26.2"
	ans := Answers{"requests": "1000"}
	read, unread := reportOf(t, hostTarget(t, behind), ans), reportOf(t, hostTarget(t, counters), ans)
	for name, d := range map[string]Diff{"not read any more": Compare(read, unread), "read now": Compare(unread, read)} {
		i := slices.IndexFunc(d.Modified, func(m Modified) bool { return m.Is.Rule == "linux/reconnections" })
		if i < 0 || len(d.Resolved) > 0 || slices.Contains(rulesOf(d.Appeared), "linux/reconnections") {
			t.Errorf("the proxy %s: %+v, want the finding changed", name, d)
			continue
		}
		if got, err := Gate([]string{"new"}, nil, &Diff{Modified: d.Modified}); err != nil || len(got) > 0 {
			t.Errorf("the proxy %s: the gate trips: %q %v", name, got, err)
		}
	}
}

// TestTheNamesOfAFindingAreASet: sorted, each once, in whatever order and how
// often what was read gives them.
func TestTheNamesOfAFindingAreASet(t *testing.T) {
	names := func(rule string, spec Spec) []string {
		r := reportOf(t, hostTarget(t, spec), nil)
		i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Rule == rule })
		if i < 0 {
			t.Fatalf("no finding of %s", rule)
		}
		return r.Findings[i].Names
	}
	const header = "rolname,rolsuper,rolcanlogin\n"
	if got := names("postgres/superusers", Spec{PGRoles: seedFile(t, "r.csv", header+"zoe,t,t\napp,t,t\nzoe,t,t\n")}); !slices.Equal(got, []string{"app", "zoe"}) {
		t.Errorf("roles given twice and out of order: %q", got)
	}
	if got := names("docker/user", Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM scratch\nUSER root\n")}); len(got) != 0 {
		t.Errorf("a USER without a variable names %q", got)
	}
	if got := names("postgres/hba-trust", Spec{PGHBA: seedFile(t, "hba.conf", "host b,\"all\",a z,y 10.0.0.5 255.0.0.0 trust\n")}); !slices.Equal(got, []string{
		`"all" y 10.0.0.5/8 trust in clear`, `"all" y 10.0.0.5/8 trust over GSSAPI`, `"all" y 10.0.0.5/8 trust over TLS`,
		`"all" z 10.0.0.5/8 trust in clear`, `"all" z 10.0.0.5/8 trust over GSSAPI`, `"all" z 10.0.0.5/8 trust over TLS`,
		"a y 10.0.0.5/8 trust in clear", "a y 10.0.0.5/8 trust over GSSAPI", "a y 10.0.0.5/8 trust over TLS",
		"a z 10.0.0.5/8 trust in clear", "a z 10.0.0.5/8 trust over GSSAPI", "a z 10.0.0.5/8 trust over TLS",
		"b y 10.0.0.5/8 trust in clear", "b y 10.0.0.5/8 trust over GSSAPI", "b y 10.0.0.5/8 trust over TLS",
		"b z 10.0.0.5/8 trust in clear", "b z 10.0.0.5/8 trust over GSSAPI", "b z 10.0.0.5/8 trust over TLS",
	}) {
		t.Errorf("a record names %q", got)
	}
}

// TestQuotesThatChangeNothingAreNotRead: a word of pg_hba.conf has one name with
// quotes and without where PostgreSQL reads it alike, two where they make a
// keyword a name, and none that another line could have.
func TestQuotesThatChangeNothingAreNotRead(t *testing.T) {
	for _, c := range []struct {
		one, two string
		same     bool
	}{
		{`host all bob all trust`, `host all "bob" all trust`, true},
		{`host all bob all trust`, `host all b"o"b all trust`, true},
		{`host app all all trust`, `host "app" all all trust`, true},
		{`host all a,b all trust`, `host all "b","a" all trust`, true},
		{`host all all all trust`, `host a"ll" a"l"l al"l" trust`, true}, // quotes that do not come first
		{`host all all 10.0.0.0/8 trust`, `"host" all all "10.0.0.0/8" "trust"`, true},
		{`host all all 10.0.0.0 255.0.0.0 trust`, `host all all "10.0.0.0" "255.0.0.0" trust`, true},
		{`hostssl all all all trust clientcert=verify-full`, `hostssl all all all trust "clientcert=verify-full"`, true},
		{`host all /^a all trust`, `host all "/^a" all trust`, true},
		{`host all sameuser,samerole,samegroup,replication all trust`, `host all "sameuser","samerole","samegroup","replication" all trust`, true},
		{`host +a all all trust`, `host "+a" all all trust`, true},
		{`host all all all trust`, `host "all" all all trust`, false},
		{`host all all all trust`, `host all "all" all trust`, false},
		{`host all all all trust`, `host all all "all" trust`, false},
		{`host all all samenet trust`, `host all all "samenet" trust`, false},
		{`host sameuser all all trust`, `host "sameuser" all all trust`, false},
		{`host samerole all all trust`, `host "samerole" all all trust`, false},
		{`host samegroup all all trust`, `host "samegroup" all all trust`, false},
		{`host replication all all trust`, `host "replication" all all trust`, false},
		{`host all +a all trust`, `host all "+a" all trust`, false},
		{`host all @a all trust`, `host all "@a" all trust`, false},
		{`host @a all all trust`, `host "@a" all all trust`, false},
		{`host all a,b all trust`, `host all "a,b" all trust`, false},
		{`host a "b c" all trust`, `host "a b" c all trust`, false},
		{`host all +"a b" all trust`, `host all "+a b" all trust`, false},
		{`host all @"a b" all trust`, `host all "@a b" all trust`, false},
		{`host all a" "b all trust`, `host all "a b" all trust`, true},
		{`host all """a""" all trust`, `host all "a" all trust`, false},
		{`host all "" all trust`, `host all all all trust`, false},
		{`host all "bob"`, `host all bob`, true}, // a line that is no record
		{`host all sameuser`, `host all "sameuser"`, true},
		{`host "all" bob`, `host all bob`, false},
		{`host all a,b`, `host all "a,b"`, false},
		{`host all all all`, `host all all "all"`, false},
		{`host all """all""" all trust`, `host all "all" all trust`, false},
		{`host all @ all trust`, `host all "@" all trust`, true}, // no file
	} {
		report := func(line string) Report {
			return reportOf(t, hostTarget(t, Spec{PGHBA: seedFile(t, "hba.conf", line+"\n")}), nil)
		}
		one, two := report(c.one), report(c.two)
		for gesture, g := range map[string][2]Report{"then": {one, two}, "after": {two, one}} {
			if causes, _ := compared(t, "postgres/hba-trust", g[0], g[1]); (len(causes) == 0) != c.same {
				t.Errorf("%s %s %s: the gate says %q, want one name for both: %t", c.one, gesture, c.two, causes, c.same)
			}
		}
	}
}

// TestAnAddressGivenAnewIsNoOtherFinding: a number is no name of a host, which
// another may have the next day.
func TestAnAddressGivenAnewIsNoOtherFinding(t *testing.T) {
	for _, hosts := range [][2]string{{"10.0.0.5:5432", "10.0.0.6:5432"}, {"[2001:db8::5]:5432", "[2001:db8::6]:5432"}} {
		at := func(db string) Report {
			return reportOf(t, hostTarget(t, Spec{AppArgs: seedFile(t, "start.txt", appR+"-db "+db+"\n")}), nil)
		}
		if got := tripped(t, "app/db-in-clear", at(hosts[0]), at(hosts[1])); len(got) > 0 {
			t.Errorf("%q: the gate says %q", hosts, got)
		}
	}
	for address, want := range map[string]string{
		"app:80": "app:80", "app": "app", "10.0.0.1:80": "", "10.0.0.1": "", "[::1]:80": "", "[::1]": "", "::1": "", "fe80::1%eth0": "",
	} {
		if got := hostName(address); got != want {
			t.Errorf("%s is named %q, want %q", address, got, want)
		}
	}
}
