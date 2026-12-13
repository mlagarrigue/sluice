package audit

import (
	"slices"
	"strings"
	"testing"
)

// TestAnIncludeMattersWhereItStands: an include adds its directives to the
// block it stands in and to no other, and nginx refuses a second http block:
// a rule is undetermined for the files that may hold what it looks for.
func TestAnIncludeMattersWhereItStands(t *testing.T) {
	withTLS := []string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/tls-protocols", "proxy/forwarded-for"}
	for name, c := range map[string]struct {
		config string
		want   []string
	}{
		"in stream":               {nginxTuned + "stream { include streams/*.conf; }\n", []string{"proxy/tls-protocols"}},
		"in a server of stream":   {nginxTuned + "stream { server { include tls.conf; } }\n", []string{"proxy/tls-protocols"}},
		"in mail":                 {nginxTuned + "mail { include mail.conf; }\n", []string{"proxy/tls-protocols"}},
		"in a map":                {strings.Replace(nginxTuned, "http {", "http { map $uri $to { include to.map; }", 1), nil},
		"in a geo":                {strings.Replace(nginxTuned, "http {", "http { geo $net { include net.conf; }", 1), nil},
		"in types":                {strings.Replace(nginxTuned, "http {", "http { types { include more.types; }", 1), nil},
		"in http":                 {strings.Replace(nginxTuned, "http {", "http { include conf.d/*.conf;", 1), withTLS},
		"beside http":             {"include modules-enabled/*.conf;\n" + nginxTuned, []string{"proxy/tls-protocols"}},
		"beside http and streams": {"include modules-enabled/*.conf;\n" + nginxTuned + "stream { }\nmail { }\n", nil},
		"with no http block":      {"events { }\ninclude http.conf;\n", withTLS},
	} {
		got := proxyFindings(t, c.config, "nginx/1.28.3", Selection{Components: {"proxy"}, CVEs: {"no"}})
		if names := ruleNames(got); !slices.Equal(names, c.want) {
			t.Errorf("%s: %v, want %v", name, names, c.want)
		}
		for _, f := range got {
			if f.Verdict != VerdictUndetermined {
				t.Errorf("%s: %+v, want undetermined", name, f)
			}
		}
	}
}

// TestAnIncludeOfAStreamDoubtsNoHTTPServer: what the http block lacks is
// lacking, whatever a stream block includes.
func TestAnIncludeOfAStreamDoubtsNoHTTPServer(t *testing.T) {
	got := proxyFindings(t, "http { server { location / { proxy_pass http://127.0.0.1:1; } } }\nstream { include a.conf; }\n", "nginx/1.28.3",
		Selection{Components: {"proxy"}, Goals: {"performance", "reliability"}})
	if names := ruleNames(got); !slices.Equal(names, []string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/forwarded-for"}) {
		t.Errorf("%v", names)
	}
	for i := range got {
		if got[i].Verdict != "" {
			t.Errorf("%+v, want it said for sure", got[i])
		}
	}
}

// TestAFragmentIsNoWholeConfiguration: a server saved without the http block
// that includes it inherits what that block sets: what the file lacks is not
// said to be lacking, what it sets is judged.
func TestAFragmentIsNoWholeConfiguration(t *testing.T) {
	sel := Selection{Components: {"proxy"}, CVEs: {"no"}}
	got := proxyFindings(t, "server { listen 80; location / { proxy_pass http://app; } }\n", "nginx/1.28.3", sel)
	if names := ruleNames(got); !slices.Equal(names, []string{"proxy/upstream-keepalive", "proxy/buffering", "proxy/forwarded-for"}) {
		t.Errorf("a server alone: %v", names)
	}
	for _, f := range got {
		if f.Verdict != VerdictUndetermined || !strings.Contains(f.Current, "the file whose http block includes this one") {
			t.Errorf("a server alone: %+v, want undetermined, naming the file it lacks", f)
		}
	}
	got = proxyFindings(t, "server { listen 80; location / { proxy_pass http://app; proxy_buffering on; } }\n", "nginx/1.28.3", sel)
	if !slices.ContainsFunc(got, func(f Finding) bool { return f.Rule == "proxy/buffering" && f.Verdict == "" }) {
		t.Errorf("a server that sets proxy_buffering on: %+v", got)
	}
}

// TestWhatIsFoundDoesNotHideWhatIsNotRead: a fault found in the files read
// says nothing of the others, and the report says both.
func TestWhatIsFoundDoesNotHideWhatIsNotRead(t *testing.T) {
	got := proxyFindings(t, "http { ssl_protocols TLSv1; include conf.d/*.conf; }\n", "nginx/1.28.3",
		Selection{Components: {"proxy"}, Goals: {"security"}, CVEs: {"no"}})
	if len(got) != 2 || got[0].Verdict != "" || got[1].Verdict != VerdictUndetermined ||
		!strings.Contains(got[1].Current, "nothing more found") || !strings.Contains(got[1].Current, "include conf.d/*.conf (line 1)") {
		t.Errorf("TLS 1.0 beside an include not read: %+v", got)
	}
}
