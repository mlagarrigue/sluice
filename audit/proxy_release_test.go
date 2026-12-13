package audit

import (
	"slices"
	"strings"
	"testing"
)

// releaseAsked says whether the report lists nginx's release among what a
// rule lacks, on a configuration given without it.
func releaseAsked(t *testing.T, config, rule string) bool {
	t.Helper()
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	lacks := ByInput(NotRead(sel, nil, hostTarget(t, Spec{ProxyConfig: seedFile(t, "nginx.conf", config)})))
	if len(lacks) > 1 {
		t.Errorf("%+v, want the release named once", lacks)
	}
	return len(lacks) == 1 && strings.Contains(lacks[0].Needs, "-proxy-version") && slices.Contains(lacks[0].Rules, rule)
}

// TestTheReleaseDecidesWhatIsNotSet: nginx 1.29.7 keeps the connections to
// an upstream block by default, where the releases before it closed each one
// after its request. Every row is what nginx 1.28.3 and 1.29.7 did with four
// requests to a server that logged its connections.
func TestTheReleaseDecidesWhatIsNotSet(t *testing.T) {
	const cached, plain, off = "keepalive 8; ", "", "keepalive 0; "
	sel := Selection{Components: {"proxy"}, Goals: {"performance"}}
	for _, c := range []struct {
		name, upstream, target, set string
		before, since               bool // closed after each request
		left                        bool // something is left to the release
	}{
		{"a server no upstream names", plain, "http://127.0.0.1:9001", "", true, true, true},
		{"a server no upstream names, the rest set", plain, "http://127.0.0.1:9001", `proxy_http_version 1.1; proxy_set_header Connection "";`, true, true, false},
		{"an upstream block", plain, "http://app", "", true, false, true},
		{"keepalive alone", cached, "http://app", "", true, false, true},
		{"keepalive and HTTP/1.1", cached, "http://app", "proxy_http_version 1.1;", true, false, true},
		{"keepalive and no Connection", cached, "http://app", `proxy_set_header Connection "";`, true, false, true},
		{"all three", cached, "http://app", `proxy_http_version 1.1; proxy_set_header Connection "";`, false, false, false},
		{"HTTP/1.0", plain, "http://app", "proxy_http_version 1.0;", true, true, true},
		{"Connection: close", cached, "http://app", "proxy_http_version 1.1; proxy_set_header Connection close;", true, true, false},
		{"keepalive 0", off, "http://app", "", true, true, true},
		{"HTTP/2", cached, "http://app", "proxy_http_version 2;", false, false, false},
	} {
		config := "http { upstream app { server 127.0.0.1:9001; " + c.upstream + "}\n" +
			"server { location / { proxy_buffering off; proxy_pass " + c.target + "; " + c.set + " } } }\n"
		for release, closed := range map[string]bool{"1.28.3": c.before, "1.29.6": c.before, "1.29.7": c.since, "1.30.0": c.since} {
			got := proxyFindings(t, config, "nginx version: nginx/"+release, sel)
			if closed != (len(got) == 1 && got[0].Verdict == "") || !closed && len(got) != 0 {
				t.Errorf("%s, nginx %s: %+v, want it said closed: %v", c.name, release, got, closed)
			}
			load := reconnections(t, 2500, Spec{ProxyConfig: seedFile(t, "nginx.conf", config), ProxyVersion: release}, "10000")
			if len(load) != 1 || closed != strings.Contains(load[0].Current, "the proxy closes its connections") {
				t.Errorf("%s, nginx %s: reconnections %+v, want the proxy closing them: %v", c.name, release, load, closed)
			}
		}
		got := proxyFindings(t, config, "", sel)
		if asked := releaseAsked(t, config, "proxy/upstream-keepalive"); asked != c.left {
			t.Errorf("%s: the release asked for: %v, want %v", c.name, asked, c.left)
		}
		load := reconnections(t, 2500, Spec{ProxyConfig: seedFile(t, "nginx.conf", config)}, "10000")
		switch {
		case c.before != c.since: // the release decides, and the report asks for it
			if len(got) != 0 {
				t.Errorf("%s, no release: %+v, want nothing found", c.name, got)
			}
			if len(load) != 1 || load[0].Verdict != VerdictUndetermined || !strings.Contains(load[0].Current, "if its nginx is older than 1.29.7") {
				t.Errorf("%s, no release: reconnections %+v, want them undetermined", c.name, load)
			}
		case c.before != (len(got) == 1 && got[0].Verdict == "") || !c.before && len(got) != 0:
			t.Errorf("%s, no release: %+v, want it said closed: %v", c.name, got, c.before)
		}
	}
}

// TestTLSLeftToNginxIsJudgedByTheRelease: until 1.27.3, nginx offers TLS
// 1.0 and 1.1 when ssl_protocols is not set.
func TestTLSLeftToNginxIsJudgedByTheRelease(t *testing.T) {
	sel := Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"no"}}
	const unset = "http { server { listen 443 ssl; } server { listen 80; } }\n"
	for name, c := range map[string]struct {
		config, release, want string
	}{
		"1.27.2":                 {unset, "nginx/1.27.2", "listen of line 1"},
		"1.27.3":                 {unset, "nginx/1.27.3", ""},
		"set above":              {"http { ssl_protocols TLSv1.2; server { listen 443 ssl; } }\n", "nginx/1.26.0", ""},
		"a stream":               {"stream { server { listen 5432 ssl; } }\n", "nginx/1.26.0", "listen of line 1"},
		"TLS by ssl on":          {"http { ssl on; server { listen 443; } }\n", "nginx/1.24.0", "listen of line 1"},
		"no TLS":                 {"http { server { listen 80; } }\n", "nginx/1.26.0", ""},
		"a server alone":         {"server { listen 443 ssl; }\n", "nginx/1.26.0", "the file whose http block includes this one"},
		"old ones beside unset":  {"http { server { listen 443 ssl; } server { listen 8443 ssl; ssl_protocols TLSv1; } }\n", "nginx/1.26.0", "listen of line 1"},
		"an include in a server": {"http { server { listen 443 ssl; include tls.conf; } }\n", "nginx/1.26.0", "include tls.conf (line 1)"},
	} {
		got := proxyFindings(t, c.config, c.release, sel)
		i := slices.IndexFunc(got, func(f Finding) bool { return f.Verdict == VerdictUndetermined })
		if c.want == "" && len(got) != 0 || c.want != "" && (i < 0 || !strings.Contains(got[i].Current, c.want)) {
			t.Errorf("%s: %+v, want %q", name, got, c.want)
		}
	}
	// Without the release, what the file sets is judged and the rest asked.
	const old = "http { server { listen 443 ssl; } server { listen 8443 ssl; ssl_protocols TLSv1; } }\n"
	for config, found := range map[string]int{unset: 0, old: 1} {
		got := proxyFindings(t, config, "", sel)
		if len(got) != found || found == 1 && got[0].Verdict != "" || !releaseAsked(t, config, "proxy/tls-protocols") {
			t.Errorf("no release, %s: %+v, want %d found and the release asked for", config, got, found)
		}
	}
	for _, config := range []string{"http { server { listen 443 ssl; ssl_protocols TLSv1.3; } }\n", "http { include a.conf; server { listen 443 ssl; } }\n"} {
		if releaseAsked(t, config, "proxy/tls-protocols") {
			t.Errorf("%s: the release is asked for, and does not decide", config)
		}
	}
}

// TestEachCauseOfAClosedConnectionIsSaidAtOnce: what the file sets wrong hides
// neither what it leaves to the release nor what a file not read may set, so
// that once it is corrected nothing is new.
func TestEachCauseOfAClosedConnectionIsSaidAtOnce(t *testing.T) {
	at := func(upstream, version, connection string) Report {
		text := "http { include never.conf; upstream a { server b:1; " + upstream + "}\nserver { listen 80;\n" +
			"location / { proxy_http_version " + version + "; proxy_set_header Connection '" + connection + "'; proxy_pass http://a; }\n} }\n"
		return reportOf(t, hostTarget(t, Spec{ProxyConfig: seedFile(t, "nginx.conf", text)}), nil)
	}
	const rule = "proxy/upstream-keepalive"
	corrected := at("", "1.1", "")
	for _, c := range []struct{ version, connection, says string }{
		{"1.0", "", "line 3: proxy_pass over HTTP/1.0"}, {"1.1", "close", "line 3: proxy_pass with Connection: close"}, {"1.0", "close", "line 3: proxy_pass over HTTP/1.0"},
	} {
		was := at("", c.version, c.connection)
		var said []string
		for _, f := range was.Findings {
			if f.Rule == rule {
				said = append(said, f.Current)
			}
		}
		if len(said) != 2 || strings.Count(said[0], c.says) != 1 || strings.Count(said[1], "line 1: upstream a without keepalive, as it is before nginx 1.29.7") != 1 {
			t.Errorf("%+v: %q, want what is set, then the upstream in doubt, each once", c, said)
		}
		if causes, d := compared(t, rule, was, corrected); len(causes)+len(d.Appeared)+len(d.Resolved) > 0 {
			t.Errorf("%+v, corrected: the gate says %q, %+v", c, causes, d)
		}
	}
}
