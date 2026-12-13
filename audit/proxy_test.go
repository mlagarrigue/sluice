package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Configurations as an operator saves them: one left on the defaults
// that matter, one set for a streamed, batched application.

const nginxDefaults = `user nginx;
http {
    server {
        listen 443 ssl;
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        location / {
            proxy_pass http://127.0.0.1:8080;   # straight to the app
        }
        location /videos/ { mp4; }
    }
}
`

const nginxTuned = `http {
    upstream app {
        server 127.0.0.1:8080;
        keepalive 32;
    }
    ssl_protocols TLSv1.2 TLSv1.3;
    server {
        listen 443 ssl;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        location / {
            proxy_pass http://app;
            proxy_buffering off;
        }
    }
}
`

const haproxyDefaults = `global
    log stdout format raw local0

defaults
    mode http

frontend web
    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.0
    default_backend app

backend app
    option http-server-close
    server a 127.0.0.1:8080
`

const haproxyTuned = `defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 300s
    option forwardfor

frontend web
    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.2
    default_backend app

backend app
    server a 127.0.0.1:8080
`

func proxyFindings(t *testing.T, config, version string, sel Selection) []Finding {
	t.Helper()
	target, err := Open(Spec{ProxyConfig: seedFile(t, "proxy.conf", config), ProxyVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(sel, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	for i := range findings {
		f := &findings[i]
		if f.Current == "" || f.Proposed == "" || f.Why == "" || f.Doc == "" || f.Goal == "" {
			t.Errorf("a finding of %s is missing one of its five fields: %+v", f.Rule, f)
		}
	}
	return findings
}

func ruleNames(fs []Finding) []string {
	var out []string
	for i := range fs {
		f := &fs[i]
		out = append(out, f.Rule)
	}
	return out
}

func TestAProxyOnItsDefaultsIsReported(t *testing.T) {
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	for name, c := range map[string]struct {
		config string
		want   []string
	}{
		"nginx":   {nginxDefaults, []string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/tls-protocols", "proxy/forwarded-for"}},
		"haproxy": {haproxyDefaults, []string{"proxy/upstream-keepalive", "proxy/timeouts", "proxy/tls-protocols", "proxy/forwarded-for"}},
	} {
		got := ruleNames(proxyFindings(t, c.config, "", sel))
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: %s stayed silent: %v", name, w, got)
			}
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestATunedProxyIsSilent(t *testing.T) {
	for name, config := range map[string]string{"nginx": nginxTuned, "haproxy": haproxyTuned} {
		if got := proxyFindings(t, config, "nginx version: nginx/1.26.2", Selection{Components: {"proxy"}}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestTheFindingsNameTheLines: what the operator has to change is where
// the report says, the timeouts of HAProxy each named with their section.
func TestTheFindingsNameTheLines(t *testing.T) {
	byRule := map[string]string{}
	for _, f := range proxyFindings(t, nginxDefaults, "", Selection{Components: {"proxy"}, CVEs: {"no"}}) {
		byRule[f.Rule] = f.Current
	}
	if !strings.Contains(byRule["proxy/upstream-keepalive"], "line 7: proxy_pass to 127.0.0.1:8080") {
		t.Errorf("nginx keepalive: %q", byRule["proxy/upstream-keepalive"])
	}
	if !strings.Contains(byRule["proxy/tls-protocols"], "line 5") {
		t.Errorf("nginx TLS: %q", byRule["proxy/tls-protocols"])
	}
	for _, f := range proxyFindings(t, haproxyDefaults, "", Selection{Components: {"proxy"}, CVEs: {"no"}}) {
		byRule[f.Rule] = f.Current
	}
	for _, w := range []string{"timeout client in frontend web (line 7)", "timeout connect in backend app (line 11)", "timeout server in backend app"} {
		if !strings.Contains(byRule["proxy/timeouts"], w) {
			t.Errorf("HAProxy timeouts %q does not name %q", byRule["proxy/timeouts"], w)
		}
	}
}

// TestAnUpstreamWithoutHTTP11IsNotKeptAlive: keepalive in the upstream
// block is not enough, nginx speaks HTTP/1.0 to it unless told otherwise.
func TestAnUpstreamWithoutHTTP11IsNotKeptAlive(t *testing.T) {
	config := strings.Replace(nginxTuned, "proxy_http_version 1.1;", "", 1)
	got := proxyFindings(t, config, "", Selection{Components: {"proxy"}, Goals: {"performance"}})
	if len(got) != 1 || !strings.Contains(got[0].Current, "HTTP/1.0") {
		t.Errorf("%+v", got)
	}
}

func TestCVE20247347IsJudgedOnTheReleaseAndTheDirective(t *testing.T) {
	sel := Selection{Components: {"proxy"}, CVEs: {"yes"}, Goals: {"security"}}
	withMP4 := nginxTuned + "\n# videos\nhttp { server { location /v/ { mp4; } } }\n"
	for _, c := range []struct {
		name, config, version, verdict string
	}{
		{"1.26.1 with mp4", withMP4, "nginx version: nginx/1.26.1", VerdictApplies},
		{"1.25.5 with mp4", withMP4, "nginx/1.25.5", VerdictApplies},
		{"1.26.1 without mp4", nginxTuned, "nginx/1.26.1", VerdictAbsent},
		{"no release, mp4", withMP4, "", VerdictUndetermined},
		{"no release, no mp4", nginxTuned, "", ""},
		{"1.26.2, fixed", withMP4, "nginx/1.26.2", ""},
		{"1.27.1, fixed", withMP4, "nginx/1.27.1", ""},
		{"1.28.0, later", withMP4, "nginx/1.28.0", ""},
		{"1.4.7, older than the flaw", withMP4, "nginx/1.4.7", ""},
	} {
		var got []Finding
		for _, f := range proxyFindings(t, c.config, c.version, sel) {
			if f.Rule == "proxy/cve" {
				got = append(got, f)
			}
		}
		switch {
		case c.verdict == "" && len(got) != 0:
			t.Errorf("%s: %+v", c.name, got)
		case c.verdict == "":
		case len(got) != 1 || got[0].Verdict != c.verdict || !strings.Contains(got[0].Current, "CVE-2024-7347"):
			t.Errorf("%s: %+v, want %q", c.name, got, c.verdict)
		}
	}
}

func TestAConfigurationMustBeOneOfTheTwo(t *testing.T) {
	for name, body := range map[string]string{
		"neither":     "just some text\n",
		"unbalanced":  "http { server { listen 80; }\n",
		"stray brace": "http { listen 80; } }\n",
		"open quote":  "add_header X \"never closed;\n",
	} {
		if _, err := Open(Spec{ProxyConfig: seedFile(t, "p.conf", body)}); err == nil {
			t.Errorf("%s: read as a proxy configuration", name)
		}
	}
	if v := proxyVersion("HAProxy version 2.8.5-1 2023/12/09 - https://haproxy.org/"); v != "2.8.5" {
		t.Errorf("HAProxy's version line: %q", v)
	}
}

// TestAnNginxFileIsNotTakenForHAProxy: nginx's "listen 80;" starts a line
// like HAProxy's section keyword does, and ends in a semicolon, which no
// HAProxy line does.
func TestAnNginxFileIsNotTakenForHAProxy(t *testing.T) {
	flat := "worker_processes 1;\nevents { }\nhttp {\nserver {\nlisten 80;\nlocation / { proxy_pass http://127.0.0.1:8080; }\n}\n}\n"
	target, err := Open(Spec{ProxyConfig: seedFile(t, "proxy.conf", flat)})
	if err != nil {
		t.Fatal(err)
	}
	if target.Proxy.Kind != "nginx" {
		t.Errorf("read as %s", target.Proxy.Kind)
	}
}

// TestAnIncludeNotReadIsSaid: an nginx file that includes others holds
// directives the audit has not seen, so a rule that finds nothing in it
// says what it did not read instead of reporting a clean file.
func TestAnIncludeNotReadIsSaid(t *testing.T) {
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	config := strings.Replace(nginxTuned, "http {\n", "http {\n    include /etc/nginx/mime.types;\n    include /etc/nginx/conf.d/*.conf;\n", 1)
	got := proxyFindings(t, config, "nginx version: nginx/1.26.2", sel)
	if len(got) == 0 {
		t.Fatal("an include was neither read nor said")
	}
	for _, f := range got {
		if f.Verdict != VerdictUndetermined || !strings.Contains(f.Current, "include /etc/nginx/conf.d/*.conf (line 3)") ||
			strings.Contains(f.Current, "mime.types") {
			t.Errorf("%s: %+v", f.Rule, f)
		}
	}
	if names := ruleNames(got); slices.Contains(names, "proxy/timeouts") {
		t.Errorf("an HAProxy-only rule spoke of an nginx file: %v", names)
	}
}

// soundDump is what nginx -T prints of a sound installation: each file
// behind its name, main first, with the test's own lines before it.
const soundDump = `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
# configuration file /etc/nginx/nginx.conf:
user www-data;
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 768; }
http {
	include mime.types;
	ssl_protocols TLSv1.2 TLSv1.3;
	proxy_http_version 1.1;
	proxy_set_header Connection "";
	proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
	include /etc/nginx/conf.d/*.conf;
}

# configuration file /etc/nginx/mime.types:
types { text/html html; }

# configuration file /etc/nginx/conf.d/app.conf:
upstream app { server 127.0.0.1:8080; keepalive 32; }
server {
	listen 443 ssl;
	location / {
		proxy_pass http://app;
		include snippets/stream.conf;
	}
}

# configuration file /etc/nginx/snippets/stream.conf:
proxy_buffering off;
`

// TestANginxDumpIsReadWhole: nginx -T prints every file it read, so nothing
// of a dump is unread. Each include is read in its place: the server of
// conf.d inherits what the http block sets, and a directive left out is
// left out for good, on the dump's own line.
func TestANginxDumpIsReadWhole(t *testing.T) {
	sel := Selection{Components: {"proxy"}}
	for name, dump := range map[string]string{
		"as printed": soundDump,
		"CRLF":       strings.ReplaceAll(soundDump, "\n", "\r\n"),
	} {
		if got := proxyFindings(t, dump, "nginx version: nginx/1.28.0", sel); len(got) != 0 {
			t.Errorf("%s: a sound dump: %+v", name, got)
		}
	}
	// 1.22.1 carries CVE-2024-7347, and no file of the dump uses mp4.
	got := proxyFindings(t, soundDump, "nginx version: nginx/1.22.1", sel)
	if len(got) != 1 || got[0].Verdict != VerdictAbsent {
		t.Errorf("a release affected and a dump without mp4: %+v", got)
	}
	got = proxyFindings(t, strings.Replace(soundDump, "\tproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n", "", 1), "", sel)
	if len(got) != 1 || got[0].Rule != "proxy/forwarded-for" || got[0].Verdict != "" || !strings.Contains(got[0].Current, "the proxy_pass of line 23") {
		t.Errorf("no X-Forwarded-For anywhere in the dump: %+v", got)
	}
}

// TestADumpWithAPieceMissingSaysSo: a file named by an include that the
// dump does not hold, and a file of the dump no include names, are not
// read, and are said so.
func TestADumpWithAPieceMissingSaysSo(t *testing.T) {
	head, _, _ := strings.Cut(soundDump, "# configuration file /etc/nginx/snippets/stream.conf:")
	for name, c := range map[string]struct{ dump, want string }{
		"a section cut off":     {head, "include snippets/stream.conf (line 25)"},
		"a section nobody asks": {soundDump + "# configuration file /etc/nginx/old.conf:\nmp4;\n", "/etc/nginx/old.conf (line 31)"},
	} {
		got := proxyFindings(t, c.dump, "nginx version: nginx/1.22.1", Selection{Components: {"proxy"}})
		if len(got) == 0 {
			t.Errorf("%s: silent", name)
		}
		for _, f := range got {
			if f.Verdict != VerdictUndetermined || !strings.Contains(f.Current+f.Why, c.want) {
				t.Errorf("%s: %+v, want undetermined, naming %q", name, f, c.want)
			}
		}
	}
}

// TestADumpIsReadWithinBounds: a file that includes itself, files that
// double at each level and two dumps in one file are refused, by an error
// that says which.
func TestADumpIsReadWithinBounds(t *testing.T) {
	section := func(name, body string) string { return "# configuration file /n/" + name + ":\n" + body + "\n" }
	var doubling strings.Builder
	doubling.WriteString(section("nginx.conf", "events {}\ninclude f0;"))
	for i := range 40 {
		doubling.WriteString(section(fmt.Sprintf("f%d", i), strings.Repeat(fmt.Sprintf("include f%d;\n", i+1), 2)))
	}
	doubling.WriteString(section("f40", "user a;"))
	for name, c := range map[string]struct{ dump, want string }{
		"a loop":       {section("nginx.conf", "events {}\ninclude a;") + section("a", "include b;") + section("b", "include a;"), "/n/a includes itself"},
		"doubling":     {doubling.String(), "bytes once its includes are read"},
		"two machines": {section("nginx.conf", "events {}") + section("nginx.conf", "events {}"), "/n/nginx.conf twice"},
	} {
		if _, err := Open(Spec{ProxyConfig: seedFile(t, "dump.txt", c.dump)}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one saying %q", name, err, c.want)
		}
	}
}

// TestAVariableTargetIsNotSaidWithoutUpstream: proxy_pass to a variable may
// reach an upstream block with keepalive, so its connections are neither
// said closed nor left out; what the location sets is judged all the same.
func TestAVariableTargetIsNotSaidWithoutUpstream(t *testing.T) {
	sel := Selection{Components: {"proxy"}, Goals: {"performance"}}
	for _, target := range []string{"http://$backend", "$scheme://$backend/v1", "$target"} {
		config := strings.Replace(nginxTuned, "proxy_pass http://app;", "proxy_pass "+target+";", 1)
		got := proxyFindings(t, config, "", sel)
		if len(got) != 1 || got[0].Verdict != VerdictUndetermined || !strings.Contains(got[0].Current, "line 13: proxy_pass to $") ||
			strings.Contains(got[0].Current, "did not read") {
			t.Errorf("%s: %+v, want it undetermined", target, got)
		}
		old := strings.Replace(config, "proxy_http_version 1.1;", "", 1)
		got = proxyFindings(t, old, "", sel)
		if len(got) != 2 || got[0].Verdict != "" || !strings.Contains(got[0].Current, "HTTP/1.0") || strings.Contains(got[0].Current, "$") {
			t.Errorf("%s over HTTP/1.0: %+v, want that for sure and the target undetermined", target, got)
		}
		load := reconnections(t, 2500, Spec{ProxyConfig: seedFile(t, "nginx.conf", config)}, "10000")
		if len(load) != 1 || load[0].Verdict != VerdictUndetermined || !strings.Contains(load[0].Current, "proxy_pass to $") {
			t.Errorf("%s: reconnections %+v, want them undetermined", target, load)
		}
	}
}

// TestAnAbsenceBehindAnIncludeIsUndetermined: a directive not seen in a
// file that includes others may be in one of them, so no rule says it is
// missing; what the file does set stays a finding.
func TestAnAbsenceBehindAnIncludeIsUndetermined(t *testing.T) {
	const debian = `user www-data;
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 768; }
http {
	include /etc/nginx/mime.types;
	ssl_protocols TLSv1.2 TLSv1.3;
	include /etc/nginx/conf.d/*.conf;
	include /etc/nginx/sites-enabled/*;
}
`
	const params = `events {}
http {
	include /etc/nginx/upstreams.conf;
	server {
		location / {
			proxy_pass http://app;
			include proxy_params;
		}
	}
}
`
	for name, c := range map[string]struct {
		config, version, include string
		rules                    []string
	}{
		"Debian's nginx.conf": {
			debian, "nginx version: nginx/1.22.1", "include /etc/nginx/conf.d/*.conf (line 7)",
			[]string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/tls-protocols", "proxy/forwarded-for", "proxy/cve"},
		},
		"Debian's nginx.conf, no release": {
			debian, "", "include /etc/nginx/conf.d/*.conf (line 7)",
			[]string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/tls-protocols", "proxy/forwarded-for", "proxy/cve"},
		},
		"proxy_params": {
			params, "nginx version: nginx/1.28.0", "include proxy_params (line 7)",
			[]string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/tls-protocols", "proxy/forwarded-for"},
		},
	} {
		got := proxyFindings(t, c.config, c.version, Selection{Components: {"proxy"}})
		if names := ruleNames(got); !slices.Equal(names, c.rules) {
			t.Errorf("%s: %v, want %v", name, names, c.rules)
		}
		for _, f := range got {
			if f.Verdict != VerdictUndetermined || !strings.Contains(f.Current+f.Why, c.include) {
				t.Errorf("%s: %s: %+v, want undetermined, naming %q", name, f.Rule, f, c.include)
			}
		}
	}

	// Set in the location itself, where no include can take it back.
	set := strings.Replace(params, "include proxy_params;",
		"include proxy_params;\n\t\t\tproxy_buffering on;\n\t\t\tproxy_http_version 1.0;\n\t\t\tproxy_set_header Connection close;\n\t\t\tmp4;", 1)
	set = strings.Replace(set, "include /etc/nginx/upstreams.conf;", "upstream app { server 127.0.0.1:1; keepalive 8; }", 1)
	firm := map[string]bool{}
	for _, f := range proxyFindings(t, set, "nginx version: nginx/1.22.1", Selection{Components: {"proxy"}}) {
		firm[f.Rule] = firm[f.Rule] || f.Verdict != VerdictUndetermined
	}
	for rule, want := range map[string]bool{"proxy/upstream-keepalive": true, "proxy/buffering": true, "proxy/cve": true, "proxy/forwarded-for": false} {
		if firm[rule] != want {
			t.Errorf("set in the location: %s firm = %v, want %v", rule, firm[rule], want)
		}
	}
	// Set above an include that may set it otherwise.
	above := strings.Replace(params, "\tserver {\n", "\tproxy_buffering on;\n\tserver {\n", 1)
	for _, f := range proxyFindings(t, above, "", Selection{Components: {"proxy"}, Goals: {"performance"}}) {
		if f.Verdict != VerdictUndetermined {
			t.Errorf("set above an include not read: %+v", f)
		}
	}
}
