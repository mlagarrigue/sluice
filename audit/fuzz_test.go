package audit

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Each reader of a text has its target: whatever the bytes, it ends without
// a panic and within the bounds it states, and what it read keeps a property
// that holds of every text.

// runAll runs every rule on what was read: none may panic, and a finding
// says what it is about.
func runAll(t *testing.T, target *Target) {
	t.Helper()
	findings, err := Run(Selection{CVEs: {"yes"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	for i := range findings {
		if f := &findings[i]; f.Current == "" || f.Why == "" {
			t.Errorf("%s says nothing: %+v", f.Rule, f)
		}
	}
}

// FuzzNginx: a configuration or a dump is refused or read within the bounds,
// and a comment after it changes nothing.
func FuzzNginx(f *testing.F) {
	for _, s := range []string{
		nginxDefaults, nginxTuned, haproxyDefaults, haproxyTuned, soundDump,
		"# configuration file /n/nginx.conf:\nevents {}\ninclude a*;\n# configuration file /n/ab:\ninclude a;\n# configuration file /n/a:\nuser b;\n",
		"# configuration file /n/a:\ninclude a;\n", "a{b{\"c\\\"\" '}';}}", "stream { server { proxy_pass $a; } }", "include [!a-;\nserver { }",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		p, err := parseProxy(text, "nginx/1.22.1")
		if err != nil {
			return
		}
		runAll(t, &Target{Proxy: p})
		dump, _, err := nginxDump(text)
		if p.Kind != "nginx" || err != nil {
			return
		}
		read := func(text string, dump *ngxDump) (*ngxBlock, *ngxParser) {
			root, r := &ngxBlock{Name: "main"}, &ngxParser{dump: dump, read: map[string]bool{}}
			if dump == nil {
				err = r.parse(text, 1, root)
			} else {
				err = r.file(dump.main, root)
			}
			if err != nil {
				t.Fatalf("read once, refused the second time: %v", err)
			}
			return root, r
		}
		root, r := read(text, dump)
		if r.opens > maxNginxOpens || r.size > maxNginxText || r.masks > maxNginxMasks || r.depth != 0 || len(r.open) != 0 {
			t.Errorf("%d files, %d bytes, %d of masks, %d blocks and %d files still open", r.opens, r.size, r.masks, r.depth, len(r.open))
		}
		if dump == nil {
			if again, _ := read(text+"\n# the end\n", nil); !reflect.DeepEqual(root, again) {
				t.Error("a comment at the end changed the configuration")
			}
		}
	})
}

// FuzzPgHBA: every line that says something is a record or is said not read.
func FuzzPgHBA(f *testing.F) {
	for _, s := range []string{
		openHBA, closedHBA, "host all \\\nall 10.0.0.0/8 \\\r\n trust\\", "host \"a\"\"b\", @f all 10.0.0.0 255.0.255.0 md5 # c\n",
		"include a.conf\ninclude_dir conf.d\ninclude_if_exists pg_hba.conf\n", "hostssl all all ::/0 cert clientcert=verify-full\nhostnossl all all all reject\n",
		"local all all\n\"", "host all all 10.0.0.0 ::1 trust\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		path := seedFile(t, "pg_hba.conf", text)
		records, _, unread, err := readHBA(path)
		if err != nil {
			return
		}
		r := &hbaReader{}
		if err := r.load(path, ""); err != nil {
			t.Fatal(err)
		}
		if lines := len(r.files[0].lines); len(records)+len(unread) != lines {
			t.Errorf("%d records and %d lines not read, of %d", len(records), len(unread), lines)
		}
		size := 0
		for i := range records {
			l := &records[i]
			size += hbaWordSize * (len(l.databases) + len(l.users) + 2)
			if l.reach&^hbaTypes[l.Type] != 0 {
				t.Errorf("line %d, %s, reaches %b", l.Line, l.Type, l.reach)
			}
		}
		if size > maxHBASize {
			t.Errorf("%d bytes of words read", size)
		}
		runAll(t, &Target{Postgres: &Postgres{HBA: records, HBAPath: path, HBAUnread: unread}})
	})
}

// checkRuleset: a comment before a ruleset changes nothing of what is read,
// and the walk ends, its steps spent or not.
func checkRuleset(t *testing.T, text string, parse func(string) *Firewall) {
	t.Helper()
	fw, again := parse(text), parse("# a comment\n"+text)
	if len(fw.Rules) != len(again.Rules) || len(fw.Unread) != len(again.Unread) || len(fw.Chains) != len(again.Chains) {
		t.Errorf("%d rules, %d chains, %d lines not read; behind a comment %d, %d and %d",
			len(fw.Rules), len(fw.Chains), len(fw.Unread), len(again.Rules), len(again.Chains), len(again.Unread))
	}
	lines := strings.Count(text, "\n") + 1
	for _, r := range fw.Rules {
		if r.Line < 1 || r.Line > lines {
			t.Errorf("a rule at line %d of %d", r.Line, lines)
		}
	}
	a := fw.ask(5432)
	a.steps = min(a.steps, 100_000)
	a.family("", fw.interfaces())
}

// FuzzNft: see checkRuleset.
func FuzzNft(f *testing.F) {
	for _, s := range []string{
		nftOpen, nftClosed, nftPolicyAccept, firewalldOpen, "table ip a { chain b { jump b } }", "table inet a { set s { type inet_service; elements = { 1-9, 5432 } }",
		"table ip nat { chain p { type nat hook prerouting priority dstnat; tcp dport { 1, 5432 } dnat to 10.0.0.5:5432 comment \"a { b\" } }", "}}{;,\"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) { checkRuleset(t, text, parseNft) })
}

// FuzzIptables: see checkRuleset.
func FuzzIptables(f *testing.F) {
	for _, s := range []string{
		iptablesOpen, iptablesClosed, iptablesDocker, iptablesDockerLoopback, "*filter\n:a - [0:0]\n-A a -j a\n", "-A\n*\n:\n*filter\n:INPUT DROP\n-A INPUT -m comment --comment \"a \\\" b\" -j",
		"*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp ! --dport 1:70000 ! --tcp-flags SYN,ACK SYN -s 10.0.0.0/99 -j REJECT\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) { checkRuleset(t, text, parseIptablesSave) })
}

// FuzzDockerfile: a comment after the last line is no instruction, and
// continues none.
func FuzzDockerfile(f *testing.F) {
	for _, s := range []string{
		"# escape=`\nFROM a`\nAS b\nUSER app\n", "ARG V=1\nFROM a:${V:-2} AS b\nFROM b\nCOPY --from=b / /\nUSER $U\n", "FROM a\nRUN <<A <<-B\nUSER x\nA\n\tB\nUSER root\n",
		"FROM a\nENV A=b\\\n# c\n  C=\"d e\" TOKEN=x\n", "FROM a\nRUN <<EOF\nUSER x\n", "\xef\xbb\xbfFROM --platform=$TARGETPLATFORM a\n", "FROM $A\nFROM 0\n", "ONBUILD USER a\n\\", "FROM a\nUSER b\\",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		d, again := readDockerfile(text), readDockerfile(text+"\n# the end")
		if !reflect.DeepEqual(d.instructions, again.instructions) || len(d.unread) != len(again.unread) {
			t.Errorf("%q, %q; with a comment at the end %q, %q", d.instructions, d.unread, again.instructions, again.unread)
		}
		if lines := strings.Count(text, "\n") + 1; len(d.instructions) > lines {
			t.Errorf("%d instructions of %d lines", len(d.instructions), lines)
		}
		runAll(t, &Target{DockerfilePath: "Dockerfile", Dockerfile: text})
	})
}

// FuzzProperties: the properties read, written back with the other
// separator, are read the same.
func FuzzProperties(f *testing.F) {
	for _, s := range []string{
		"spring.threads.virtual.enabled = true\nserver.tomcat.threads.max: 64\n", "spring.datasource.hikari.maximum-pool-size\t16", "# c\n! c\nserver.port\n=a\n:b\n a : = b\n", "spring.threads.virtual.enabled=${VT:true}\n",
	} {
		f.Add(s)
	}
	plain := regexp.MustCompile(`^[a-z0-9\[\]]+$`)
	f.Fuzz(func(t *testing.T, text string) {
		read := func(text string) *springConfig {
			s := &springConfig{props: map[string]springProp{}}
			s.add("application.properties", text)
			return s
		}
		s := read(text)
		var back strings.Builder
		for k, p := range s.props {
			if plain.MatchString(k) {
				back.WriteString(k + " : " + p.value + "\n")
			}
		}
		again := read(back.String())
		for k, p := range s.props {
			if got := again.props[k]; plain.MatchString(k) && got != p {
				t.Errorf("%q: %q, written back %q", k, p.value, got.value)
			}
		}
		runAll(t, &Target{Stack: &Stack{Spring: s}})
	})
}

// FuzzAppsettings: a UTF-8 mark and comments around a file change nothing,
// and no value kept is an object or an array.
func FuzzAppsettings(f *testing.F) {
	for _, s := range []string{
		`{"Kestrel": {"Limits": {"KeepAliveTimeout": "00:01:15", "RequestHeadersTimeout": null}}, "ConnectionStrings": {"pg": "Host=h;Maximum Pool Size=9"}}`,
		"{ // c\n\"kestrel:limits:keepalivetimeout\": [1,], /* d */ \"Logging\": {},\n}", `{"Kestrel": 3}`, "null", `{"ConnectionStrings": {"a": "Host=\"//\";x", "A": ""}}`, `{/* "`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		read := func(text string) (*dotnetConfig, error) {
			c := &dotnetConfig{}
			err := c.add("appsettings.json", []byte(text))
			return c, err
		}
		c, err := read(text)
		if err != nil {
			return
		}
		for k, v := range c.values {
			if !json.Valid(v.raw) || v.raw[0] == '{' || v.raw[0] == '[' {
				t.Errorf("%s kept as %s", k, v.raw)
			}
		}
		again, err := read("\xef\xbb\xbf/* c */" + strings.TrimPrefix(text, "\xef\xbb\xbf") + "\n// the end")
		if err != nil || !reflect.DeepEqual(c, again) {
			t.Errorf("%+v; between comments %+v, %v", c, again, err)
		}
		runAll(t, &Target{Stack: &Stack{Kestrel: c.kestrel(), Npgsql: c.npgsqls()}})
	})
}

// FuzzNode: comments leave with their text alone, and each pool is named by
// a line of the file, in order.
func FuzzNode(f *testing.F) {
	for _, s := range []string{
		"server.keepAliveTimeout = 75_000; // ms\nnew pg.Pool({ max: 16 })\nnew Pool(options)\n", "new Pool(new Pool({ ...a, [b]: 1 }), {", "/* a\n */ new Pool({ 'max': `${a}` }) /* b", "'a\nnew Pool({\"\\\"\": { max: 1 } })",
		"http.createServer({ requestTimeout, headersTimeout: 60 * 1000 })",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		const quotes = "\"'`"
		blank, err := blankComments(text, quotes)
		if err != nil {
			return
		}
		if again, _ := blankComments(blank, quotes); again != blank || len(blank) != len(text) || strings.Count(blank, "\n") != strings.Count(text, "\n") {
			t.Errorf("%q blanked to %q, then %q", text, blank, again)
		}
		n, err := parseNode("server.js", text)
		if err != nil {
			return
		}
		last, lines := 1, strings.Count(text, "\n")+1
		for _, p := range n.pools {
			if p.line < last || p.line > lines {
				t.Errorf("a pool at line %d of %d, behind line %d", p.line, lines, last)
			}
			last = p.line
		}
		runAll(t, &Target{Stack: &Stack{Node: []*nodeConfig{n}}})
	})
}

// FuzzAttestation: a statement says the same in an envelope, in either
// base64, and a predicate type is returned or the reason is.
func FuzzAttestation(f *testing.F) {
	for _, s := range []string{
		slsaLayer, `{"predicateType": "https://slsa.dev/provenance/v1", "predicate": {`, `{"payload": "eyJwcmVkaWNhdGVUeXBlIjoiYSJ9"}`,
		`{"dsseEnvelope": {"payload": "e30="}}`, `{"messageSignature": {}}`, `{"predicateType": "a?>?>?>"}`, `{"a": [{}], "payload": "-_-_"}`, "PK",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		readLayers(body)
		if got, err := statementPredicate(body, 0); (got == "") != (err != nil) {
			t.Errorf("%q, %v", got, err)
		}
		want, _ := statementPredicate(body, 1)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if got, _ := statementPredicate([]byte(`{"payload": "`+enc.EncodeToString(body)+`"}`), 0); got != want {
				t.Errorf("%q bare, %q in an envelope", want, got)
			}
		}
	})
}
