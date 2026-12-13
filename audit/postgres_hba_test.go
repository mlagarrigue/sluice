package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hbaSaid runs the rules that read pg_hba.conf, on a server with ssl off,
// and returns "verdict: current" for each, one a line.
func hbaSaid(t *testing.T, paths string) map[string]string {
	t.Helper()
	target, err := Open(Spec{
		PGSettings: seedFile(t, "settings.csv", "name,setting,unit\nserver_version,14.0,\nssl,off,\n"),
		PGHBA:      paths,
	})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(Selection{Components: {"postgres"}, CVEs: {"yes"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for i := range findings {
		f := &findings[i]
		said := f.Verdict + ": " + f.Current
		if f.Rule == "postgres/cve" {
			said += " " + f.Why
		}
		out[f.Rule] += said + "\n"
	}
	return out
}

// hbaDir writes pg_hba.conf and the files it includes, and returns the
// directory.
func hbaDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestAnIncludeOfPgHBANotGivenIsSaid: a file that was not read may hold a
// trust record, so no rule stays silent over it.
func TestAnIncludeOfPgHBANotGivenIsSaid(t *testing.T) {
	const sound = "local all all peer\nhost all all 127.0.0.1/32 scram-sha-256\n"
	for _, directive := range []string{"include extra.conf", "include_if_exists extra.conf", "include_dir conf.d", `include "extra.conf"`} {
		said := hbaSaid(t, seedFile(t, "pg_hba.conf", sound+directive+"\n"))
		name := strings.ReplaceAll(directive, `"`, "") + " (line 3)"
		for _, rule := range []string{"postgres/hba-trust", "postgres/hba-md5", "postgres/ssl"} {
			if got := said[rule]; !strings.HasPrefix(got, VerdictUndetermined) || !strings.Contains(got, name) {
				t.Errorf("%s: %s said %q, want it undetermined and naming %s", directive, rule, got, name)
			}
		}
		if got := said["postgres/cve"]; !strings.Contains(got, name) {
			t.Errorf("%s: postgres/cve said %q, want it to name %s", directive, got, name)
		}
	}
	said := hbaSaid(t, seedFile(t, "pg_hba.conf", "# TYPE DATABASE USER ADDRESS METHOD\n\n"+sound))
	for _, rule := range []string{"postgres/hba-trust", "postgres/hba-md5", "postgres/ssl"} {
		if got := said[rule]; got != "" {
			t.Errorf("%s said %q of a file read whole", rule, got)
		}
	}
	// What was found is said as it is, with what was not read.
	said = hbaSaid(t, seedFile(t, "pg_hba.conf", "host all all 10.0.0.0/8 trust\ninclude extra.conf\n"))
	if got := said["postgres/hba-trust"]; strings.HasPrefix(got, VerdictUndetermined) ||
		!strings.Contains(got, "line 1; not read: include extra.conf (line 2)") {
		t.Errorf("a trust record beside an include said %q", got)
	}
	// A line PostgreSQL does not load is a part not read either.
	said = hbaSaid(t, seedFile(t, "pg_hba.conf", sound+"host all all 10.0.0.0/8\n"))
	if got := said["postgres/hba-trust"]; !strings.Contains(got, "line 3, which is no record") {
		t.Errorf("a line with no method said %q", got)
	}
}

// TestAnIncludeOfPgHBAGivenIsReadInItsPlace: the included records stand
// where the directive does, the first that matches deciding.
func TestAnIncludeOfPgHBAGivenIsReadInItsPlace(t *testing.T) {
	dir := hbaDir(t, map[string]string{
		"pg_hba.conf":     "local all all peer\ninclude_dir conf.d\nhost all all all trust\n",
		"conf.d/b.conf":   "host all all all reject\n",
		"conf.d/a.conf":   "host app app 10.0.0.0/8 trust\ninclude ../deep.conf\n",
		"conf.d/.x.conf":  "host all all all password\n",
		"conf.d/a.backup": "host all all all password\n",
		"deep.conf":       "host app app 10.1.0.0/16 trust\nhost old old 10.0.0.0/8 md5\n",
	})
	in := func(names ...string) string {
		for i := range names {
			names[i] = filepath.Join(dir, names[i])
		}
		return strings.Join(names, ",")
	}
	said := hbaSaid(t, in("pg_hba.conf", "conf.d", "deep.conf"))
	// Line 3 comes after b.conf's reject, and deep.conf's first record after
	// a.conf's wider one: neither is ever used.
	if got, want := said["postgres/hba-trust"], "line 1 of "+in("conf.d/a.conf")+"\n"; !strings.HasSuffix(got, want) {
		t.Errorf("postgres/hba-trust said %q, want it to end in %q", got, want)
	}
	if got, want := said["postgres/hba-md5"], "line 2 of "+in("deep.conf")+" (md5)\n"; !strings.HasSuffix(got, want) {
		t.Errorf("postgres/hba-md5 said %q, want it to end in %q", got, want)
	}
	// A file of the directory given alone is read, and the others said.
	said = hbaSaid(t, in("pg_hba.conf", "conf.d/b.conf"))
	if got := said["postgres/hba-trust"]; !strings.Contains(got, "include_dir conf.d (line 2), given only b.conf") ||
		!strings.HasPrefix(got, VerdictUndetermined) {
		t.Errorf("one file of the include_dir given: %q", got)
	}
	_, err := Open(Spec{PGHBA: seedFile(t, "pg_hba.conf", "local all all peer\n") + "," + in("deep.conf")})
	if err == nil || !strings.Contains(err.Error(), "no include") {
		t.Errorf("a file no include names: err = %v", err)
	}
	loop := hbaDir(t, map[string]string{"pg_hba.conf": "include a.conf\n", "a.conf": "include a.conf\n"})
	_, err = Open(Spec{PGHBA: filepath.Join(loop, "pg_hba.conf") + "," + filepath.Join(loop, "a.conf")})
	if err == nil || !strings.Contains(err.Error(), "files deep") {
		t.Errorf("a file that includes itself: err = %v", err)
	}
}

// TestOnlyARecordThatAdmitsOthersInClearIsSaid: with ssl off, a record
// counts when a connection without TLS can be let in by it from elsewhere.
func TestOnlyARecordThatAdmitsOthersInClearIsSaid(t *testing.T) {
	for _, c := range []struct{ name, hba, want string }{
		{"a reject", "host all all 10.0.0.0/8 reject\n", ""},
		{"a reject over all that follows", "host all all all reject\nhost all all 10.0.0.0/8 md5\n", ""},
		{"a reject of what is in clear", "hostnossl all all all reject\nhost all all 10.0.0.0/8 md5\n", ""},
		{"a reject of another range", "host all all 10.0.0.0/8 reject\nhost all all 192.168.0.0/16 md5\n", "(line 2)"},
		{"a reject of a narrower range", "host all all 10.0.0.0/16 reject\nhost all all 10.0.0.0/8 md5\n", "(line 2)"},
		{"a reject of another family", "host all all 0.0.0.0/0 reject\nhost all all ::/0 md5\n", "(line 2)"},
		{"a reject of one database", "host app all all reject\nhost all all all md5\n", "(line 2)"},
		{"a reject of one user", "host all app all reject\nhost all all all md5\n", "(line 2)"},
		{"replication, which all does not name", "host all all all reject\nhost replication all all md5\n", "(line 2)"},
		{"a database named all in quotes", "host \"all\" all all reject\nhost all all all md5\n", "(line 2)"},
		{"hostssl", "hostssl all all all md5\n", ""},
		{"hostgssenc", "hostgssenc all all all gss\n", ""},
		{"hostnossl", "hostnossl all all 10.0.0.0/8 md5\n", "(line 1)"},
		{"hostnogssenc", "hostnogssenc all all 10.0.0.0/8 md5\n", "(line 1)"},
		{"the whole loopback range", "host all all 127.0.0.0/8 md5\nhost all all 127.0.0.0 255.0.0.0 md5\nhost all all ::1/128 md5\n", ""},
		{"more than the loopback range", "host all all 126.0.0.0/7 md5\n", "(line 1)"},
		{"a mask that is no prefix", "host all all 10.0.0.0 255.0.255.0 md5\n", "(line 1)"},
		{"lists with spaces and quotes", "host db1, db2 \"a user\", b 10.0.0.0/8 md5 # in clear\n", "(line 1)"},
	} {
		got := hbaSaid(t, seedFile(t, "pg_hba.conf", c.hba))["postgres/ssl"]
		if (got == "") != (c.want == "") || !strings.HasSuffix(strings.TrimSpace(got), c.want) {
			t.Errorf("%s: postgres/ssl said %q, want it to end in %q", c.name, got, c.want)
		}
	}
}

// TestARecordNeverUsedIsNotJudged: the first record that matches decides
// the connection, so one behind a wider one opens nothing.
func TestARecordNeverUsedIsNotJudged(t *testing.T) {
	said := hbaSaid(t, seedFile(t, "pg_hba.conf", `local all postgres peer
local all all scram-sha-256
host all all all scram-sha-256
local all all trust
host all all 10.0.0.0/8 trust
hostssl app app 10.0.0.0/8 password
hostssl all all 0.0.0.0/0 cert
`))
	for _, rule := range []string{"postgres/hba-trust", "postgres/hba-md5"} {
		if got := said[rule]; got != "" {
			t.Errorf("%s said %q of records never used", rule, got)
		}
	}
	if got := said["postgres/cve"]; strings.Contains(got, "line 7") {
		t.Errorf("postgres/cve said %q of a cert record never used", got)
	}
	// Names kept in a file widen a record and add none: the method is read.
	if got := hbaSaid(t, seedFile(t, "pg_hba.conf", "host all @admins 10.0.0.0/8 trust\n"))["postgres/hba-trust"]; !strings.Contains(got, "line 1 (names of @admins not read)") {
		t.Errorf("a trust record with a file of names said %q", got)
	}
	if got := hbaSaid(t, seedFile(t, "pg_hba.conf", "hostssl all @admins 10.0.0.0/8 scram-sha-256\n"))["postgres/hba-trust"]; got != "" {
		t.Errorf("a sound record with a file of names said %q", got)
	}
}
