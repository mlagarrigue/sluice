package audit

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// reached is an advisory that what was read of a configuration reaches.
const reached = "reached"

// verdicts returns what a run says of each advisory on one configuration:
// reached, undetermined or absent. One finding has all that are no absence,
// and is never said to apply: a release does not tell what its package
// corrected.
func verdicts(t *testing.T, config, release string) map[string]string {
	t.Helper()
	out := map[string]string{}
	said := false
	findings := proxyFindings(t, config, "nginx/"+release, Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"yes"}})
	for i := range findings {
		f := &findings[i]
		if f.Rule != "proxy/cve" {
			continue
		}
		if f.Verdict == VerdictAbsent {
			for _, id := range regexp.MustCompile(`CVE-[0-9-]+`).FindAllString(f.Why, -1) {
				out[id] = f.Verdict
			}
			continue
		}
		if f.Verdict != VerdictUndetermined || said || len(f.Advisories) == 0 {
			t.Errorf("nginx %s: %+v, want one finding, undetermined", release, f)
		}
		said = true
		for _, a := range f.Advisories {
			if out[a.ID] != "" || !strings.Contains(f.Why, a.ID) {
				t.Errorf("nginx %s: %s said twice, or without what reaches it", release, a.ID)
			}
			if out[a.ID] = f.Verdict; a.Reached {
				out[a.ID] = reached
			}
		}
	}
	return out
}

// TestEachAdvisoryIsJudgedOnWhatReachesIt: on the last release an advisory
// affects, a configuration that holds what it needs reaches the flaw, one
// that holds none of it does not, and the releases that fix it say nothing.
func TestEachAdvisoryIsJudgedOnWhatReachesIt(t *testing.T) {
	in := func(body string) string { return "http { server { " + body + " } }\n" }
	stream := func(body string) string { return "stream { server { " + body + " } }\n" }
	mail := func(body string) string { return "mail { server { " + body + " } }\n" }
	const (
		applies = reached
		doubt   = VerdictUndetermined
		mp4     = "location /v/ { mp4; }"
		quic    = "listen 443 quic;"
		h2      = "http2 on;"
		tls13   = "listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3;"
		toApp   = "proxy_pass http://app;"
		dns     = "resolver 10.0.0.1;"
	)
	for id, c := range map[string]struct{ config, want string }{
		"CVE-2026-137663": {in("location / { auth_request /a; }"), applies},
		"CVE-2026-141128": {in(tls13), applies},
		"CVE-2026-141132": {in("underscores_in_headers on; location / { fastcgi_pass php; }"), applies},
		"CVE-2026-141133": {in("root /srv/$host;"), doubt},
		"CVE-2026-141135": {in(quic + " ssl_stapling on;"), applies},
		"CVE-2026-141138": {in(mp4), applies},
		"CVE-2026-132779": {in("ssl_early_data on;"), applies},
		"CVE-2026-123634": {in(dns + " ssi on; location / { proxy_pass http://$host; }"), doubt},
		"CVE-2026-123007": {in(h2), applies},
		"CVE-2026-121810": {in(quic), applies},
		"CVE-2026-123633": {in("listen 443 ssl http2; location / { grpc_pass grpc://app; }"), applies},
		"CVE-2026-118899": {in("listen 443 ssl;"), applies},
		"CVE-2026-113425": {mail("listen 25;"), applies},
		"CVE-2026-120993": {stream("proxy_protocol v2; ssl_certificate $name.pem;"), applies},
		"CVE-2026-125283": {"http { map $uri $to { ~^/(.*) $1; } server { location /a { alias /b; try_files $to =404; } } }\n", doubt},
		"CVE-2026-120967": {stream("server_name a; ssl_verify_client on;"), doubt},
		"CVE-2026-123640": {stream("ssl_preread on;"), applies},
		"CVE-2026-15176":  {in("location /a { alias /b; rewrite ^ /c; }"), doubt},
		"CVE-2026-93479":  {in("listen 80;"), doubt},
		"CVE-2026-95101":  {in(quic + toApp), applies},
		"CVE-2026-97629":  {in("ssl_session_cache shared:SSL:10m;"), applies},
		"CVE-2026-97205":  {in("aio threads; ssi on;"), doubt},
		"CVE-2026-90439":  {in(quic), doubt},
		"CVE-2026-42533":  {in("listen 80;"), doubt},
		"CVE-2026-60005":  {in("slice 1m;"), doubt},
		"CVE-2026-56434":  {in("ssi on; proxy_buffering off; location / { " + toApp + " }"), applies},
		"CVE-2026-42530":  {in(quic), applies},
		"CVE-2026-42055":  {in("ignore_invalid_headers off; large_client_header_buffers 4 4m; location / { grpc_pass app; }"), doubt},
		"CVE-2026-48142":  {in("source_charset utf-8; charset koi8-r;"), applies},
		"CVE-2026-9256":   {in("rewrite ^/((.*))$ /$1$2;"), doubt},
		"CVE-2026-42926":  {in("proxy_http_version 2; proxy_set_body x;"), applies},
		"CVE-2026-42945":  {in("rewrite ^/(.*)$ /a?$1;"), doubt},
		"CVE-2026-42946":  {in("location / { uwsgi_pass app; }"), applies},
		"CVE-2026-42934":  {in("source_charset utf-8; charset koi8-r; proxy_buffering off; " + toApp), applies},
		"CVE-2026-40460":  {in(quic), applies},
		"CVE-2026-40701":  {in("ssl_ocsp on; ssl_verify_client on;"), applies},
		"CVE-2026-27654":  {in("location /d/ { alias /d/; dav_methods PUT COPY; }"), doubt},
		"CVE-2026-27784":  {in(mp4), doubt},
		"CVE-2026-32647":  {in(mp4), applies},
		"CVE-2026-27651":  {mail("pop3_auth plain apop;"), doubt},
		"CVE-2026-28753":  {mail(dns), doubt},
		"CVE-2026-28755":  {stream("ssl_ocsp on; ssl_verify_client on;"), applies},
		"CVE-2026-1642":   {in("location / { proxy_pass https://app; }"), applies},
		"CVE-2025-53859":  {mail("smtp_auth login none;"), doubt},
		"CVE-2025-23419":  {in(tls13 + " ssl_verify_client on;"), doubt},
		"CVE-2024-7347":   {in(mp4), applies},
		"CVE-2024-32760":  {in(quic), applies},
		"CVE-2024-31079":  {in(quic), applies},
		"CVE-2024-35200":  {in(quic), applies},
		"CVE-2024-34161":  {in(quic), doubt},
		"CVE-2024-24989":  {in(quic), applies},
		"CVE-2024-24990":  {in(quic), applies},
		"CVE-2022-41741":  {in(mp4), applies},
		"CVE-2022-41742":  {in(mp4), applies},
		"CVE-2021-23017":  {"stream { " + dns + " }\n", applies},
		"CVE-2019-9511":   {in("listen 443 ssl http2;"), applies},
		"CVE-2019-9513":   {in("listen 443 ssl http2;"), applies},
		"CVE-2019-9516":   {in("listen 443 ssl http2;"), applies},
		"CVE-2018-16843":  {in("listen 443 ssl http2;"), applies},
		"CVE-2018-16844":  {in("listen 443 ssl http2;"), applies},
		"CVE-2018-16845":  {in(mp4), applies},
		"CVE-2017-7529":   {in("listen 80;"), applies},
		"CVE-2016-4450":   {in(toApp), applies},
		"CVE-2016-0742":   {in(dns), applies},
		"CVE-2016-0746":   {in(dns), applies},
		"CVE-2016-0747":   {in(dns), applies},
		"CVE-2014-3616":   {in("ssl_session_cache shared:SSL:1m;"), doubt},
		"CVE-2014-3556":   {mail("starttls on;"), doubt},
		"CVE-2014-0133":   {in("listen 443 ssl spdy;"), applies},
		"CVE-2014-0088":   {in("listen 443 ssl spdy;"), doubt},
		"CVE-2013-4547":   {in("listen 80;"), applies},
		"CVE-2013-2070":   {in(toApp), doubt},
		"CVE-2013-2028":   {in("listen 80;"), applies},
		"CVE-2012-2089":   {in(mp4), applies},
		"CVE-2012-1180":   {in(toApp), doubt},
		"CVE-2011-4315":   {in(dns), applies},
		"CVE-2009-3555":   {in("listen 443 ssl;"), applies},
		"CVE-2009-3898":   {in("dav_methods MOVE;"), applies},
		"CVE-2009-2629":   {in("listen 80;"), applies},
		"CVE-2009-3896":   {in("listen 80;"), applies},
	} {
		i := slices.IndexFunc(ngxAdvisories, func(adv ngxAdvisory) bool { return adv.ID == id })
		if i < 0 {
			t.Errorf("%s is not in the table", id)
			continue
		}
		adv := &ngxAdvisories[i]
		_, last, _ := strings.Cut(strings.Split(adv.Vulnerable, ", ")[0], "-")
		if got := verdicts(t, c.config, last)[id]; got != c.want {
			t.Errorf("%s on nginx %s: %q, want %q", id, last, got, c.want)
		}
		if got, want := verdicts(t, "events { worker_connections 1; }\n", last)[id], VerdictAbsent; got != want && len(adv.Reach) > 0 {
			t.Errorf("%s on nginx %s, nothing set: %q, want %q", id, last, got, want)
		}
		for fixed := range strings.SplitSeq(adv.Fixed, ", ") {
			if got := verdicts(t, c.config, fixed)[id]; got != "" {
				t.Errorf("%s on nginx %s, which fixes it: %q", id, fixed, got)
			}
		}
	}
	if len(ngxAdvisories) != 80 {
		t.Errorf("%d advisories in the table, 80 judged here", len(ngxAdvisories))
	}
}

// TestTheAdvisoriesAreWritten as the audit reads them: three numbers for a
// release, an expression that compiles, an identifier once.
func TestTheAdvisoriesAreWritten(t *testing.T) {
	seen := map[string]bool{}
	releases := regexp.MustCompile(`^\d+\.\d+\.\d+(, \d+\.\d+\.\d+)*$`)
	ranges := regexp.MustCompile(`^\d+\.\d+\.\d+-\d+\.\d+\.\d+(, \d+\.\d+\.\d+-\d+\.\d+\.\d+)*$`)
	p, err := parseProxy("http { }  events { worker_connections 1; }\n", "")
	if err != nil {
		t.Fatal(err)
	}
	index := newNgxIndex(p)
	for i := range ngxAdvisories {
		adv := &ngxAdvisories[i]
		if seen[adv.ID] || adv.Summary == "" || !releases.MatchString(adv.Fixed) || !ranges.MatchString(adv.Vulnerable) {
			t.Errorf("%+v", adv)
		}
		seen[adv.ID] = true
		for _, need := range adv.Reach {
			index.uses(need)
		}
	}
}

// TestWhatReachesAFlawIsInEffectTogether: the directives an advisory needs
// reach it in one same request, the nearest of each deciding.
func TestWhatReachesAFlawIsInEffectTogether(t *testing.T) {
	const id, release = "CVE-2026-56434", "1.30.3" // ssi, proxy_pass and proxy_buffering off
	for name, c := range map[string]struct{ config, want string }{
		"each at its level":         {"http { ssi on; server { proxy_buffering off; location / { proxy_pass http://a; } } }\n", reached},
		"taken back nearer":         {"http { ssi on; server { proxy_buffering off; location / { ssi off; proxy_pass http://a; } } }\n", VerdictUndetermined},
		"in two servers":            {"http { server { ssi on; } server { proxy_buffering off; proxy_pass http://a; } }\n", VerdictUndetermined},
		"one set to off":            {"http { ssi off; server { proxy_buffering off; proxy_pass http://a; } }\n", VerdictAbsent},
		"in a stream":               {"http { ssi on; server { proxy_buffering off; } } stream { server { proxy_pass a; } }\n", VerdictAbsent},
		"in an include":             {"http { ssi on; server { proxy_buffering off; include a.conf; } }\n", VerdictUndetermined},
		"in an include of a stream": {"http { ssi on; server { proxy_buffering off; } } stream { include a.conf; }\n", VerdictAbsent},
		"a map's values":            {"http { map $a $b { ssi on; } server { proxy_buffering off; proxy_pass http://a; } }\n", VerdictAbsent},
	} {
		if got := verdicts(t, c.config, release)[id]; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	for name, c := range map[string]struct{ config, release, id, want string }{
		"TLS 1.2 alone":               {"http { server { listen 443 ssl; ssl_protocols TLSv1.2; } }\n", "1.31.10", "CVE-2026-141128", VerdictAbsent},
		"TLS 1.3 left to 1.23.3":      {"http { server { listen 443 ssl; } }\n", "1.23.3", "CVE-2026-141128", VerdictAbsent},
		"TLS 1.3 left to 1.23.4":      {"http { server { listen 443 ssl; } }\n", "1.23.4", "CVE-2026-141128", reached},
		"a ticket key given":          {"http { ssl_session_cache shared:a:1m; ssl_session_ticket_key k; }\n", "1.30.5", "CVE-2026-97629", VerdictUndetermined},
		"a ticket key in an include":  {"http { ssl_session_cache shared:a:1m; include tls.conf; }\n", "1.30.5", "CVE-2026-97629", VerdictUndetermined},
		"a FastCGI cache":             {"http { server { location / { fastcgi_pass a:1; fastcgi_cache_background_update on; } } }\n", "1.31.9", "CVE-2026-137663", reached},
		"a uwsgi cache":               {"http { server { location / { uwsgi_pass a:1; uwsgi_cache_background_update on; } } }\n", "1.31.9", "CVE-2026-137663", reached},
		"an SCGI cache":               {"http { server { location / { scgi_pass a:1; scgi_cache_background_update on; } } }\n", "1.31.9", "CVE-2026-137663", reached},
		"two servers of a stream":     {"stream { server { listen 443 ssl; server_name a; ssl_verify_client on; } server { listen 443 ssl; server_name b; } }\n", "1.26.2", "CVE-2025-23419", VerdictUndetermined},
		"a stream of TLS 1.2 alone":   {"stream { ssl_protocols TLSv1.2; server { listen 443 ssl; server_name a; ssl_verify_client on; } }\n", "1.26.2", "CVE-2025-23419", VerdictAbsent},
		"TLS by ssl on":               {"http { server { listen 8444; ssl on; } }\n", "1.24.0", "CVE-2026-141128", reached},
		"TLS by ssl on, above":        {"http { ssl on; server { listen 8444; } }\n", "1.24.0", "CVE-2026-118899", reached},
		"TLS by ssl on, taken back":   {"http { ssl on; server { listen 80; ssl off; } }\n", "1.24.0", "CVE-2026-118899", VerdictAbsent},
		"a server of a stream's file": {"upstream a { server b:1; } server { listen 1 ssl; proxy_pass a; }\n", "1.31.10", "CVE-2026-141128", VerdictAbsent},
	} {
		if got := verdicts(t, c.config, c.release)[c.id]; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// TestTheAdvisoriesOfAReleaseAreOneFinding: Debian 12 ships an nginx 1.22.1
// that has the fixes of later ones. The report names what reaches each flaw
// and where the package's own fixes are told, and the gates see each one.
func TestTheAdvisoriesOfAReleaseAreOneFinding(t *testing.T) {
	sel := Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"yes"}}
	report := func(config, release string) Report {
		target, err := Open(Spec{ProxyConfig: seedFile(t, "nginx.conf", config), ProxyVersion: release})
		if err != nil {
			t.Fatal(err)
		}
		target.Proxy.Path = "nginx.conf"
		findings, err := Run(sel, nil, target)
		if err != nil {
			t.Fatal(err)
		}
		return Report{Findings: findings, NotRead: NotRead(sel, nil, target), Rules: Selected(sel), Fed: Fed(sel, nil, target)}
	}
	const video = "http { server { listen 80; location /v/ { mp4; } } }\n"
	debian := report(video, "nginx/1.22.1")
	f := debian.Findings[0]
	if len(f.Advisories) < 2 || !strings.Contains(f.Why, "CVE-2024-7347 (a crafted mp4 file") || !strings.Contains(f.Why, "by mp4, line 1") ||
		!strings.Contains(f.Proposed, "security-tracker.debian.org") || strings.Contains(f.Current, "CVE-") {
		t.Errorf("%+v", f)
	}
	plain := report("http { server { listen 80; } }\n", "nginx/1.22.1")
	for name, c := range map[string]struct {
		was, is Report
		trips   string // of the gates new, cve and security
	}{
		"the first report":       {Report{}, debian, "new cve security"},
		"the same one":           {debian, debian, ""},
		"none reached for sure":  {Report{}, plain, "new security"},
		"a directive added":      {plain, debian, "new cve security"},
		"a directive taken away": {debian, plain, ""},
		"a release with fewer":   {debian, report(video, "nginx/1.26.2"), ""},
		"a release with none":    {debian, report(video, "nginx/1.31.11"), ""},
		"one fewer, no release": {
			report("http { server { listen 80; location / { mp4; } location /d { dav_methods PUT; } } }\n", ""),
			report("http { server { listen 80; location / { root /x; } location /d { dav_methods PUT; } } }\n", ""), "",
		},
		"one more, no release": {
			report("http { server { listen 80; location / { root /x; } location /d { dav_methods PUT; } } }\n", ""),
			report("http { server { listen 80; location / { mp4; } location /d { dav_methods PUT; } } }\n", ""), "new security",
		},
		"the release not given now": {debian, report("http { server { listen 80; } }\n", ""), "new security"},
	} {
		d := Compare(c.was, c.is)
		var tripped []string
		for _, gate := range Gates {
			got, err := Gate([]string{gate}, c.is.Findings, &d)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) > 0 {
				tripped = append(tripped, gate)
			}
			if gate == "cve" && len(got) > 0 && (!strings.Contains(got[0], " CVE-2024-7347") || strings.Contains(got[0], "CVE-2026-42533")) {
				t.Errorf("%s: the gate names %q, want the advisories reached alone", name, got)
			}
		}
		if got := strings.Join(tripped, " "); got != c.trips {
			t.Errorf("%s: trips %q, want %q: %+v", name, got, c.trips, d)
		}
	}
	if d := Compare(debian, report(video, "nginx/1.31.11")); len(d.Resolved) == 0 || len(d.NotReadAnyMore) != 0 {
		t.Errorf("a release with none: %+v, want the finding resolved", d)
	}
}

// TestNoReleaseNamesTheAdvisoriesReached: without nginx's release, one
// finding names the flaws the configuration reaches on some release.
func TestNoReleaseNamesTheAdvisoriesReached(t *testing.T) {
	names := func(f Finding, id string) bool {
		return strings.Contains(f.Why, id) && slices.Contains(f.Advisories, Advisory{ID: id})
	}
	got := proxyFindings(t, "http { server { location / { mp4; } } }\n", "", Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"yes"}})
	if len(got) != 1 || got[0].Verdict != VerdictUndetermined || !names(got[0], "CVE-2026-27784") ||
		!names(got[0], "CVE-2026-32647") || strings.Contains(got[0].Why, "CVE-2026-42530") {
		t.Errorf("%+v", got)
	}
	got = proxyFindings(t, "http { server { listen 443 ssl; } }\n", "", Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"yes"}})
	if !slices.ContainsFunc(got, func(f Finding) bool { return names(f, "CVE-2026-141128") }) {
		t.Errorf("TLS 1.3 left to a release not given: %+v", got)
	}
}
