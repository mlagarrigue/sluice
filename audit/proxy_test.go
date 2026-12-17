package audit

import (
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strconv"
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
		if got := proxyFindings(t, config, "nginx version: nginx/1.30.9", Selection{Components: {"proxy"}}); len(got) != 0 {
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
	got := proxyFindings(t, config, "nginx/1.28.0", Selection{Components: {"proxy"}, Goals: {"performance"}})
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
		{"1.26.1 with mp4", withMP4, "nginx version: nginx/1.26.1", VerdictUndetermined},
		{"1.25.5 with mp4", withMP4, "nginx/1.25.5", VerdictUndetermined},
		{"1.26.1 without mp4", nginxTuned, "nginx/1.26.1", VerdictAbsent},
		{"no release, mp4", withMP4, "", VerdictUndetermined},
		{"no release, no mp4", nginxTuned, "", ""},
		{"1.26.2, fixed", withMP4, "nginx/1.26.2", ""},
		{"1.27.1, fixed", withMP4, "nginx/1.27.1", ""},
		{"1.28.0, later", withMP4, "nginx/1.28.0", ""},
		{"1.4.7, older than the flaw", withMP4, "nginx/1.4.7", ""},
	} {
		var got []string // the verdicts given on this advisory
		for _, f := range proxyFindings(t, c.config, c.version, sel) {
			if f.Rule == "proxy/cve" && strings.Contains(f.Current+f.Why, "CVE-2024-7347") {
				got = append(got, f.Verdict)
			}
		}
		if c.verdict == "" && len(got) != 0 || c.verdict != "" && !slices.Equal(got, []string{c.verdict}) {
			t.Errorf("%s: %q, want %q", c.name, got, c.verdict)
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
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	for name, dump := range map[string]string{
		"as printed": soundDump,
		"CRLF":       strings.ReplaceAll(soundDump, "\n", "\r\n"),
	} {
		if got := proxyFindings(t, dump, "nginx version: nginx/1.28.0", sel); len(got) != 0 {
			t.Errorf("%s: a sound dump: %+v", name, got)
		}
	}
	// 1.22.1 carries CVE-2024-7347, and no file of the dump uses mp4.
	var absent []string
	for _, f := range proxyFindings(t, soundDump, "nginx version: nginx/1.22.1", Selection{Components: {"proxy"}, CVEs: {"yes"}}) {
		if f.Verdict == VerdictAbsent {
			absent = append(absent, f.Why)
		}
	}
	if len(absent) != 1 || !strings.Contains(absent[0], "CVE-2024-7347") {
		t.Errorf("a release affected and a dump without mp4: %q", absent)
	}
	got := proxyFindings(t, strings.Replace(soundDump, "\tproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n", "", 1), "", sel)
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
		got := proxyFindings(t, c.dump, "nginx version: nginx/1.22.1", Selection{Components: {"proxy"}, CVEs: {"no"}})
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
// double at each level, masks tried on thousands of names or on long ones,
// blocks without end and two dumps in one file are refused, by an error that
// says which.
func TestADumpIsReadWithinBounds(t *testing.T) {
	section := func(name, body string) string { return "# configuration file /n/" + name + ":\n" + body + "\n" }
	var doubling strings.Builder
	doubling.WriteString(section("nginx.conf", "events {}\ninclude f0;"))
	for i := range 40 {
		doubling.WriteString(section(fmt.Sprintf("f%d", i), strings.Repeat(fmt.Sprintf("include f%d;\n", i+1), 2)))
	}
	doubling.WriteString(section("f40", "user a;"))
	var text, masks, empty, levels strings.Builder
	text.WriteString(section("nginx.conf", strings.Repeat("include a;\n", 100)))
	text.WriteString(section("a", strings.Repeat("user a;\n", 10_000)))
	masks.WriteString(section("nginx.conf", strings.Repeat("include e*-of-no-name;\n", 20_000)))
	empty.WriteString(section("nginx.conf", strings.Repeat("include e*;\n", 20_000)))
	for i := range 2_000 {
		fmt.Fprintf(&masks, "# configuration file /n/e%d:\n", i)
		fmt.Fprintf(&empty, "# configuration file /n/e%d:\n", i)
	}
	levels.WriteString(section("nginx.conf", "include f0;"))
	for i := range 13 {
		levels.WriteString(section(fmt.Sprintf("f%d", i), strings.Repeat(fmt.Sprintf("include f%d;", i+1), 2)))
	}
	levels.WriteString(section("f13", strings.Repeat("a;", 950)))
	var long strings.Builder
	long.WriteString(section("nginx.conf", "include *"+strings.Repeat("a", 2000)+"b;"))
	for i := range 20 {
		long.WriteString(section(fmt.Sprintf("%s%d", strings.Repeat("a", 4000), i), ""))
	}
	for name, c := range map[string]struct{ dump, want string }{
		"a loop":       {section("nginx.conf", "events {}\ninclude a;") + section("a", "include b;") + section("b", "include a;"), "/n/a includes itself"},
		"doubling":     {doubling.String(), "files once its includes are read"},
		"much text":    {text.String(), "bytes once its includes are read"},
		"many masks":   {masks.String(), "include masks"},
		"long names":   {long.String(), "include masks"},
		"blocks":       {strings.Repeat("a{", maxNginxDepth+1) + ";", "line 1: more than 100 blocks one in another"},
		"a large file": {"http { server { listen 80; } }" + strings.Repeat(" ", maxNginxText), "bytes once its includes are read"},
		"empty files":  {empty.String(), "files once its includes are read"},
		"13 levels":    {levels.String(), "once its includes are read"},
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
	for _, target := range []string{"http://$backend", "$scheme://$backend/v1", "$target", "http://${backend}", "${scheme}://${backend}/v1"} {
		config := strings.Replace(nginxTuned, "proxy_pass http://app;", "proxy_pass "+target+";", 1)
		got := proxyFindings(t, config, "", sel)
		if len(got) != 1 || got[0].Verdict != VerdictUndetermined || !strings.Contains(got[0].Current, "line 13: proxy_pass to $") ||
			strings.Contains(got[0].Current, "did not read") {
			t.Errorf("%s: %+v, want it undetermined", target, got)
		}
		old := strings.Replace(config, "proxy_http_version 1.1;", "", 1)
		got = proxyFindings(t, old, "nginx/1.28.3", sel)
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
			params, "nginx version: nginx/1.30.9", "include proxy_params (line 7)",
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
		firm[f.Rule] = firm[f.Rule] || f.Verdict != VerdictUndetermined ||
			slices.ContainsFunc(f.Advisories, func(a Advisory) bool { return a.Reached && a.ID == "CVE-2024-7347" })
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

// TestADumpIsKnownBehindTheLogOfItsRun: the output of nginx -T holds what
// the official image's scripts and nginx's error log printed before it. An
// ordinary file that quotes a dump's header in a comment stays one file.
func TestADumpIsKnownBehindTheLogOfItsRun(t *testing.T) {
	for name, said := range map[string]string{
		"the image's scripts": "/docker-entrypoint.sh: Looking for shell scripts in /docker-entrypoint.d/\n" +
			"10-listen-on-ipv6-by-default.sh: info: Enabled listen on IPv6 in /etc/nginx/conf.d/default.conf\n" +
			"/docker-entrypoint.sh: Sourcing /docker-entrypoint.d/15-local-resolvers.envsh\n",
		"the error log": "2026/12/13 01:08:28 [warn] 1#1: conflicting server name \"a\" on 0.0.0.0:80, ignored\n" +
			"nginx: [warn] conflicting server name \"a\" on 0.0.0.0:80, ignored\n",
	} {
		target, err := Open(Spec{ProxyConfig: seedFile(t, "dump.txt", said+soundDump)})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if unread := target.Proxy.Unread; len(unread) != 0 {
			t.Errorf("%s: not read: %q", name, unread)
		}
	}
	// A capture of both outputs may put nginx's own words after the files it
	// prints, or between two of them.
	const tested = "nginx: configuration file /etc/nginx/nginx.conf test is successful\n"
	const warned = "nginx: [warn] the \"listen ... http2\" directive is deprecated in /etc/nginx/conf.d/app.conf:3\n"
	before, after, _ := strings.Cut(soundDump, "\n# configuration file /etc/nginx/mime.types:")
	for name, dump := range map[string]string{
		"its words last":          strings.Replace(soundDump, tested, "", 1) + tested,
		"its words in the middle": strings.Replace(before, tested, "", 1) + warned + tested + "\n# configuration file /etc/nginx/mime.types:" + after,
	} {
		got := proxyFindings(t, strings.Replace(dump, "proxy_buffering off;", "", 1), "nginx/1.28.0", Selection{Components: {"proxy"}, CVEs: {"no"}})
		above, _, _ := strings.Cut(dump, "proxy_pass")
		line := strings.Count(above, "\n") + 1
		if len(got) != 1 || got[0].Verdict != "" || !strings.Contains(got[0].Current, fmt.Sprintf("line %d in", line)) {
			t.Errorf("%s: %+v, want the one directive left out, on line %d", name, got, line)
		}
	}
	// A comment that only looks like a header names no file nginx opened.
	for _, comment := range []string{"for example.com", "nginx.conf", "/etc/nginx/nginx.conf for example.com"} {
		config := "# configuration file " + comment + ":\n" + strings.Replace(nginxTuned, "    server {\n", "    include conf.d/*.conf;\n    server {\n", 1)
		target, err := Open(Spec{ProxyConfig: seedFile(t, "nginx.conf", config)})
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"include conf.d/*.conf (line 8)"}; !slices.Equal(target.Proxy.Unread, want) {
			t.Errorf("a comment on %q: not read %q, want %q", comment, target.Proxy.Unread, want)
		}
	}
	quoted := strings.Replace(nginxTuned, "    server {\n", "    # configuration file x:\n    include conf.d/*.conf;\n    server {\n# configuration file y:\n", 1)
	target, err := Open(Spec{ProxyConfig: seedFile(t, "nginx.conf", quoted)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"include conf.d/*.conf (line 8)"}; !slices.Equal(target.Proxy.Unread, want) {
		t.Errorf("a comment after code: not read %q, want %q", target.Proxy.Unread, want)
	}
}

// TestADumpCutByNginxsWordsIsJoinedOrRefused: a capture of both outputs
// holds what nginx says of the test anywhere in the dump, in the middle of a
// line too. The dump is read as if it were not there, on the capture's own
// lines, or is refused for it.
func TestADumpCutByNginxsWordsIsJoinedOrRefused(t *testing.T) {
	_, dump, _ := strings.Cut(soundDump, "successful\n")
	words := strings.TrimSuffix(soundDump, dump)
	dump = strings.Replace(dump, "proxy_buffering off;", "# as the others\nssl_protocols TLSv1 TLSv1.2;", 1)
	dump = strings.Replace(dump, "events {", "events { # few\n", 1)
	const warned = "nginx: [warn] conflicting server name \"a\" on 0.0.0.0:80, ignored\n"
	const logged = "2026/12/13 01:08:28 [warn] 1#1: conflicting server name \"a\" on 0.0.0.0:80, ignored\n"
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	whole := proxyFindings(t, dump, "nginx/1.28.0", sel)
	if len(whole) != 2 {
		t.Fatalf("the dump whole: %+v, want its two faults", whole)
	}
	onLine, inFile := regexp.MustCompile(`line \d+`), regexp.MustCompile(` in /\S+`)
	for name, said := range map[string]string{"on the test": words, "CRLF": strings.ReplaceAll(words, "\n", "\r\n"), "a warning": warned + words, "a log": logged + words} {
		refused := 0
		for at := range len(dump) + 1 {
			target, err := Open(Spec{ProxyConfig: seedFile(t, "dump.txt", dump[:at]+said+dump[at:]), ProxyVersion: "nginx/1.28.0"})
			if err != nil {
				if !strings.Contains(err.Error(), "nginx -T 2>/dev/null") {
					t.Fatalf("%s, at byte %d: %v", name, at, err)
				}
				refused++
				continue
			}
			got, err := Run(sel, nil, target)
			if err != nil || len(got) != len(whole) {
				t.Fatalf("%s, at byte %d: %+v, %v, want the findings of the dump whole", name, at, got, err)
			}
			for i := range got {
				current := inFile.ReplaceAllString(got[i].Current, "")
				want := onLine.ReplaceAllStringFunc(inFile.ReplaceAllString(whole[i].Current, ""), func(l string) string {
					n, _ := strconv.Atoi(strings.TrimPrefix(l, "line "))
					if above := strings.SplitAfterN(dump, "\n", n); at <= len(dump)-len(above[n-1]) {
						n += strings.Count(said, "\n")
					}
					return fmt.Sprintf("line %d", n)
				})
				if got[i].Rule != whole[i].Rule || got[i].Verdict != whole[i].Verdict || current != want {
					t.Fatalf("%s, at byte %d: %q, want %q", name, at, current, want)
				}
			}
		}
		// Only what cuts a comment may be refused.
		if most := len("# as the others") + len("# few"); refused == 0 || refused > most {
			t.Errorf("%s: refused at %d places, want one at least and %d at most", name, refused, most)
		}
	}
	// Two outputs apart, a comment that quotes nginx is only a comment.
	quoting := strings.Replace(dump, "# as the others", "# was nginx: [warn] the \"listen ... http2\" directive is deprecated", 1)
	if got := proxyFindings(t, quoting, "nginx/1.28.0", sel); len(got) != len(whole) {
		t.Errorf("a comment that quotes a warning: %+v, want the findings of the dump whole", got)
	}
}

// TestAFileSpelledTwoWaysIsOneFile: nginx prints a file under each spelling
// an include gives its path. The dump is one machine's as long as the
// contents agree and no name comes twice.
func TestAFileSpelledTwoWaysIsOneFile(t *testing.T) {
	const snippet = "proxy_http_version 1.1;\nproxy_set_header Connection \"\"; proxy_set_header X-Forwarded-For $remote_addr; proxy_buffering off;\n"
	dump := func(second string) string {
		return `# configuration file /etc/nginx/nginx.conf:
events {}
http {
  upstream app { server 127.0.0.1:8080; keepalive 32; }
  server { listen 80; include ./snippets/x.conf; location / { proxy_pass http://app; } }
  server { listen 81; include snippets/x.conf; location / { proxy_pass http://app; } }
}

# configuration file /etc/nginx/./snippets/x.conf:
` + snippet + `
# configuration file /etc/nginx/snippets/x.conf:
` + second
	}
	if got := proxyFindings(t, dump(snippet), "", Selection{Components: {"proxy"}, CVEs: {"no"}}); len(got) != 0 {
		t.Errorf("one file under two spellings: %+v", got)
	}
	cut := strings.Replace(snippet, "version", "vernginx: configuration file /etc/nginx/nginx.conf test is successful\nsion", 1)
	if got := proxyFindings(t, dump(cut), "", Selection{Components: {"proxy"}, CVEs: {"no"}}); len(got) != 0 {
		t.Errorf("one file under two spellings, the second cut by nginx's words: %+v", got)
	}
	_, err := Open(Spec{ProxyConfig: seedFile(t, "dump.txt", dump("proxy_buffering on;\n"))})
	if err == nil || !strings.Contains(err.Error(), "line 13: an nginx -T dump with /etc/nginx/snippets/x.conf twice, first on line 9") {
		t.Errorf("two contents under one path: err = %v", err)
	}
}

// TestAMaskMayExcludeCharacters: [!_] in an include is glob(3)'s negation,
// and the files it leaves out are said unread.
func TestAMaskMayExcludeCharacters(t *testing.T) {
	dump := strings.Replace(soundDump, "conf.d/*.conf", "conf.d/[!_]*.conf", 1)
	if got := proxyFindings(t, dump, "", Selection{Components: {"proxy"}, CVEs: {"no"}}); len(got) != 0 {
		t.Errorf("a mask that excludes a character: %+v", got)
	}
}

// TestAnIncludeReadTwiceIsSaidOnce: the file two servers include is read in
// each, and what it lacks is one line of the dump.
func TestAnIncludeReadTwiceIsSaidOnce(t *testing.T) {
	const dump = `# configuration file /n/nginx.conf:
events {}
http {
  server { listen 80; include app; }
  server { listen 81; include app; }
}
# configuration file /n/app:
location / { proxy_pass http://127.0.0.1:8080; }
`
	got := proxyFindings(t, dump, "", Selection{Components: {"proxy"}, CVEs: {"no"}})
	if len(got) != 3 {
		t.Errorf("%v, want the keep-alive, the buffering and the address", ruleNames(got))
	}
	for _, f := range got {
		if n := strings.Count(f.Current, "line 8") + strings.Count(f.Current, ", 8"); n != 1 {
			t.Errorf("%s names line 8 %d times: %s", f.Rule, n, f.Current)
		}
	}
}

// TestAWordIsReadAsNginxReadsIt: ${name} and a closing brace stay in their
// word, a quote opens a string only where a word starts, and a backslash
// takes the character after it. A file cut in the middle of a directive is
// refused.
func TestAWordIsReadAsNginxReadsIt(t *testing.T) {
	const config = `http {
    log_format j '{"a":"$host","b":"it\'s; {"}';
    add_header X it's;
    set $u "a \"quoted\"; word";
    if ($http_user_agent ~* "bot;") { return 403; }
    server { location ~ ^/a\d+}$ { proxy_pass http://${up}/b; } }
}
`
	root, _, err := parseNginx(config, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{
		"log_format": {"j", `{"a":"$host","b":"it's; {"}`},
		"add_header": {"X", "it's"},
		"set":        {"$u", `a "quoted"; word`},
		"if":         {"($http_user_agent", "~*", "bot;", ")"},
		"location":   {"~", `^/a\d+}$`},
		"proxy_pass": {"http://${up}/b"},
	} {
		if got := root.all(name); len(got) != 1 || !slices.Equal(got[0].Args, want) {
			t.Errorf("%s: %+v, want the arguments %q", name, got, want)
		}
	}
	if _, _, err := parseNginx("http { }\nproxy_buffering off", nil); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a file cut in a directive: err = %v", err)
	}
}

// TestTheRequestsPathIsNoPartOfTheAddress: a target that ends on the
// request's own path names its upstream block all the same; another
// variable after the name may change it.
func TestTheRequestsPathIsNoPartOfTheAddress(t *testing.T) {
	for target, want := range map[string]int{
		"http://app$request_uri":       0,
		"http://app$uri$is_args$args":  0,
		"http://app${request_uri}":     0,
		"http://app$document_uri":      0,
		"http://app$uri_suffix":        1,
		"http://app${request_uri_map}": 1,
		"http://$uri":                  1,
	} {
		config := strings.Replace(nginxTuned, "http://app;", target+";", 1)
		got := proxyFindings(t, config, "", Selection{Components: {"proxy"}, CVEs: {"no"}})
		if len(got) != want || want == 1 && got[0].Verdict != VerdictUndetermined {
			t.Errorf("%s: %+v, want %d undetermined", target, got, want)
		}
	}
}

// TestAStreamIsNotJudgedAsHTTP: a stream block passes connections on, so it
// has no request to keep alive, no response to buffer and no header to set,
// and its upstream is none of the HTTP servers'. Its TLS is judged.
func TestAStreamIsNotJudgedAsHTTP(t *testing.T) {
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	const stream = "stream { upstream pg { server 10.0.0.2:5432; } server { listen 5432 ssl; proxy_pass pg; } server { listen 6432; proxy_pass $target; } }\n"
	const fragment = "upstream pg { server 10.0.0.2:5432; }\nserver { listen 5432; proxy_pass pg; }\n"
	const byName = "map $ssl_preread_server_name $name { default web; db.example.com db; }\nupstream web { server a:443; }\nupstream db { server b:443; }\n" +
		"server { listen 443; ssl_preread on; proxy_pass $name; }\n"
	for name, config := range map[string]string{
		"beside HTTP": nginxTuned + stream, "alone": stream, "in its own file": fragment, "in its own file, to a variable": byName,
		"cut to its directives": "proxy_pass pg;\nproxy_timeout 1h;\nmap $a $b { }\n",
	} {
		if got := proxyFindings(t, config, "nginx/1.30.11", sel); len(got) != 0 {
			t.Errorf("a stream %s: %+v", name, got)
		}
	}
	old := strings.Replace(stream, "listen 5432 ssl;", "listen 5432 ssl; ssl_protocols TLSv1;", 1)
	if got := ruleNames(proxyFindings(t, nginxTuned+old, "", sel)); !slices.Equal(got, []string{"proxy/tls-protocols"}) {
		t.Errorf("a stream over TLS 1.0: %v", got)
	}
	named := strings.Replace(nginxTuned, "upstream app {", "upstream other {", 1) + "stream { upstream app { server 10.0.0.2:1; keepalive 8; } }\n"
	if got := proxyFindings(t, named, "", sel); len(got) != 1 || !strings.Contains(got[0].Current, "which no upstream block with keepalive names") {
		t.Errorf("an upstream of the stream block named by an HTTP server: %+v", got)
	}
}

// TestAConnectionHeaderIsReadForWhatItSays: only "close" closes. A WebSocket
// proxy sends "upgrade", often through a map, and is a sound configuration;
// a variable the file does not settle is undetermined.
func TestAConnectionHeaderIsReadForWhatItSays(t *testing.T) {
	const upgrade = " proxy_set_header Upgrade $http_upgrade;"
	const closing = "map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"
	const keeping = "map $http_upgrade $connection_upgrade { default upgrade; '' ''; }\n"
	for _, c := range []struct{ name, before, header, verdict string }{
		{"upgrade", "", `"upgrade";`, "none"},
		{"keep-alive, TE", "", `"keep-alive, TE";`, "none"},
		{"close", "", "close;", ""},
		{"close among others", "", `"TE, Close";`, ""},
		{"a WebSocket's variable", "", "$connection_upgrade;" + upgrade, "none"},
		{"a WebSocket's map", closing, "$connection_upgrade;" + upgrade, "none"},
		{"a map that keeps", keeping, "$connection_upgrade;", "none"},
		{"a map that closes some", closing, "${connection_upgrade};", VerdictUndetermined},
		{"a map of a file not given", strings.Replace(keeping, "''", "include m; ''", 1), "$connection_upgrade;", VerdictUndetermined},
		{"the client's own", "", "$http_connection;", VerdictUndetermined},
	} {
		config := c.before + strings.Replace(nginxTuned, `Connection "";`, "Connection "+c.header, 1)
		got := proxyFindings(t, config, "", Selection{Components: {"proxy"}, Goals: {"performance"}})
		switch {
		case c.verdict == "none" && len(got) != 0:
			t.Errorf("%s: %+v, want nothing", c.name, got)
		case c.verdict != "none" && (len(got) == 0 || got[0].Rule != "proxy/upstream-keepalive" || got[0].Verdict != c.verdict ||
			!strings.Contains(got[0].Current, "line ") || !strings.Contains(got[0].Current, "with Connection: ")):
			t.Errorf("%s: %+v, want the verdict %q", c.name, got, c.verdict)
		}
	}
	http2 := strings.Replace(nginxTuned, "proxy_http_version 1.1;", "proxy_http_version 2;", 1)
	if got := proxyFindings(t, http2, "", Selection{Components: {"proxy"}, CVEs: {"no"}}); len(got) != 0 {
		t.Errorf("HTTP/2 to the application: %+v", got)
	}

	// Under a load whose connections close, the WebSocket map may be why.
	config := closing + strings.Replace(nginxTuned, `Connection "";`, "Connection $connection_upgrade;"+upgrade, 1)
	load := reconnections(t, 2500, Spec{ProxyConfig: seedFile(t, "nginx.conf", config)}, "10000")
	if len(load) != 1 || load[0].Verdict != VerdictUndetermined || !strings.Contains(load[0].Current, "Connection: $connection_upgrade") {
		t.Errorf("reconnections behind a WebSocket map: %+v, want them undetermined", load)
	}
}

// TestAValueSetAboveAnUnreadIncludeIsUndetermined: the server sets what
// closes its connections, and a file its location includes may set it back.
func TestAValueSetAboveAnUnreadIncludeIsUndetermined(t *testing.T) {
	for name, c := range map[string]struct{ from, to, want string }{
		"the version": {"proxy_http_version 1.1;", "proxy_http_version 1.0;", "HTTP/1.0"},
		"the header":  {`Connection "";`, "Connection close;", "Connection: close"},
	} {
		set := strings.Replace(nginxTuned, c.from, c.to, 1)
		for _, config := range []string{set, strings.Replace(set, "proxy_pass http", "include proxy_params;\n            proxy_pass http", 1)} {
			verdict := ""
			if config != set {
				verdict = VerdictUndetermined
			}
			got := proxyFindings(t, config, "", Selection{Components: {"proxy"}, Goals: {"performance"}})
			if len(got) == 0 || got[0].Verdict != verdict || !strings.Contains(got[0].Current, c.want) {
				t.Errorf("%s, include %v: %+v, want the verdict %q on %q", name, config != set, got, verdict, c.want)
			}
		}
	}
}

// TestABindOfManyAddressesIsReadOnce: each address is a name, and what is
// written for it follows the length of the line, not its square.
func TestABindOfManyAddressesIsReadOnce(t *testing.T) {
	const n = 5000
	var ports strings.Builder
	for i := range n {
		fmt.Fprintf(&ports, ",:%d", i+1)
	}
	p, err := parseProxy("frontend a\n  timeout client 5s\n  bind "+ports.String()[1:]+" ssl ssl-min-ver TLSv1.0\n", "")
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	found, err := Run(Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"no"}}, nil, &Target{Proxy: p})
	runtime.ReadMemStats(&after)
	if err != nil || len(found) != 1 || len(found[0].Names) != 2*n {
		t.Errorf("%d findings, %v, want one of %d names", len(found), err, 2*n)
	}
	if wrote := after.TotalAlloc - before.TotalAlloc; wrote > 50<<20 {
		t.Errorf("%d bytes written for a line of %d", wrote, ports.Len())
	}
}

const forwardforDefaults = "defaults\n    mode http\n    timeout connect 5s\n    timeout client 30s\n    timeout server 300s\n\n"

// forwardedFor lists the backends reported for a missing X-Forwarded-For.
func forwardedFor(t *testing.T, config string) string {
	t.Helper()
	var out []string
	findings := proxyFindings(t, forwardforDefaults+config, "", Selection{Components: {"proxy"}, CVEs: {"no"}})
	for i := range findings {
		if findings[i].Rule == "proxy/forwarded-for" {
			out = append(out, findings[i].Current)
		}
	}
	return strings.Join(out, "|")
}

// TestForwardforInAFrontendCoversTheBackendsItServes: HAProxy adds the
// header when the frontend or the backend asks for it.
func TestForwardforInAFrontendCoversTheBackendsItServes(t *testing.T) {
	const bind = "    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.2\n"
	for name, config := range map[string]string{
		"default_backend": "frontend web\n" + bind + "    option forwardfor\n    default_backend app\n\nbackend app\n    server a 127.0.0.1:8080\n",
		"use_backend":     "frontend web\n" + bind + "    option forwardfor\n    use_backend app if { path /a }\n    default_backend app\n\nbackend app\n    server a 127.0.0.1:8080\n",
	} {
		if got := forwardedFor(t, config); got != "" {
			t.Errorf("%s: reported: %s", name, got)
		}
	}
	const bindTwo = "    bind :8443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.2\n"
	const app = "\nbackend app\n    server a 127.0.0.1:8080\n"
	one := "frontend one\n" + bind + "    option forwardfor\n    default_backend app\n\n"
	for name, config := range map[string]string{
		"a frontend without the option":     one + "frontend two\n" + bindTwo + "    default_backend app\n" + app,
		"a listen that routes to it":        one + "listen two\n" + bindTwo + "    use_backend app if { path /a }\n    server b 127.0.0.1:9090\n" + app,
		"a route resolved at run time":      one + "frontend two\n" + bindTwo + "    use_backend %[req.hdr(host),lower]\n" + app,
		"a route whose name may be its own": one + "frontend two\n" + bindTwo + "    use_backend a%f\n" + app,
		"a route of that kind, in quotes":   one + "frontend two\n" + bindTwo + "    use_backend \"a%f\"\n" + app,
		"default_backend from defaults":     "defaults\n    mode http\n    default_backend app\n\nfrontend one\n" + bind + "    option forwardfor\n\nfrontend two\n" + bindTwo + app,
		"a backend that is a listen":        one + "listen app\n" + bindTwo + "    server a 127.0.0.1:8080\n",
	} {
		if got := forwardedFor(t, config); !strings.Contains(got, "backend app") && !strings.Contains(got, "listen app") {
			t.Errorf("%s: not reported: %q", name, got)
		}
	}
	for name, config := range map[string]string{
		"a listen with the option":                                 "listen one\n" + bind + "    option forwardfor\n    default_backend app\n" + app,
		"a frontend that inherits its default_backend":             "defaults\n    mode http\n    default_backend app\n\nfrontend one\n" + bind + "    option forwardfor\n" + app,
		"a frontend whose own default_backend hides the defaults'": "defaults\n    mode http\n    default_backend app\n\nfrontend one\n" + bind + "    option forwardfor\n\nfrontend two\n" + bindTwo + "    default_backend other\n\nbackend other\n    option forwardfor\n    server b 127.0.0.1:9090\n" + app,
		"a route whose names all start otherwise":                  one + "frontend two\n" + bindTwo + "    use_backend bk_%[req.hdr(host),lower]\n    use_backend \"bk_%f\"\n" + app,
		"a route to a name that starts this one":                   one + "frontend two\n" + bindTwo + "    use_backend ap\n\nbackend ap\n    option forwardfor\n    server b 127.0.0.1:9090\n" + app,
	} {
		if got := forwardedFor(t, config); got != "" {
			t.Errorf("%s: reported: %s", name, got)
		}
	}
}

// TestAnHTTPRequestRuleSendsTheAddressOn: a section may write the header
// itself rather than ask for the option, in the frontend or the backend.
func TestAnHTTPRequestRuleSendsTheAddressOn(t *testing.T) {
	const front = "frontend web\n    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.2\n    default_backend app\n"
	const back = "\nbackend app\n    server a 127.0.0.1:8080\n"
	for rule, sent := range map[string]bool{
		"http-request set-header X-Forwarded-For %[src]":  true,
		"http-request add-header x-forwarded-for %[src]":  true,
		"http-request set-header X-Forwarded-Proto https": false,
		"http-request del-header X-Forwarded-For":         false,
		"http-response set-header X-Forwarded-For %[src]": false,
		"http-request set-header":                         false,
	} {
		for where, config := range map[string]string{
			"frontend": front + "    " + rule + "\n" + back,
			"backend":  front + back + "    " + rule + "\n",
			"defaults": "defaults d\n    mode http\n    " + rule + "\n\n" + strings.Replace(front, "web", "web from d", 1) + "\ndefaults\n    mode http\n" + back,
		} {
			if got := forwardedFor(t, config); (got == "") != sent {
				t.Errorf("%q in the %s: reported %q, want the address sent on: %v", rule, where, got, sent)
			}
		}
	}
}

// TestAFromKeywordNamesTheDefaultsASectionTakesItsSettingsFrom: a section
// is not given the defaults before it when it says from, and a named
// defaults section may itself take its settings from another one.
func TestAFromKeywordNamesTheDefaultsASectionTakesItsSettingsFrom(t *testing.T) {
	const bind = "    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.2\n"
	const app = "\nbackend app from d1\n    server a 127.0.0.1:8080\n"
	const d1 = "defaults d1\n    mode http\n    default_backend app\n\n"
	for name, config := range map[string]string{
		"a frontend from the first defaults": d1 + "defaults d2\n    mode http\n\nfrontend one from d2\n" + bind + "    option forwardfor\n    default_backend app\n\n" +
			"frontend two from d1\n" + bind + app,
		"a defaults that takes its settings from another": d1 + "defaults d3 from d1\n\nfrontend one from d3\n" + bind + "    option forwardfor\n\n" +
			"frontend two from d3\n" + bind + app,
	} {
		if got := forwardedFor(t, config); !strings.Contains(got, "backend app") {
			t.Errorf("%s: not reported: %q", name, got)
		}
	}
	// the option comes from the defaults the section names, not the one before
	covered := "defaults d1\n    mode http\n    option forwardfor\n    default_backend app\n\ndefaults d2\n    mode http\n\nfrontend one from d1\n" + bind + "\nbackend app from d2\n    server a 127.0.0.1:8080\n"
	if got := forwardedFor(t, covered); got != "" {
		t.Errorf("a frontend from the defaults that set the option: reported: %s", got)
	}
}

// TestTheNearestModeDecides: a section in mode tcp, its own or its nearest
// defaults', is not HTTP, whatever a defaults farther up says.
func TestTheNearestModeDecides(t *testing.T) {
	const web, db = "defaults web\n    mode http\n\n", "    server a 127.0.0.1:5432\n"
	for name, config := range map[string]string{
		"its own mode":           web + "backend db\n    mode tcp\n" + db,
		"a derived defaults'":    web + "defaults raw from web\n    mode tcp\n\nbackend db from raw\n" + db,
		"the last of two in one": web + "backend db\n    mode http\n    mode tcp\n" + db,
	} {
		if got := forwardedFor(t, config); got != "" {
			t.Errorf("%s: reported: %s", name, got)
		}
	}
	inherited := web + "defaults near from web\n\nbackend app from near\n    server a 127.0.0.1:8080\n"
	if got := forwardedFor(t, inherited); !strings.Contains(got, "backend app") {
		t.Errorf("mode http two defaults up: not reported: %q", got)
	}
}
