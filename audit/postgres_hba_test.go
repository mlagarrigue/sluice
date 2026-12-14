package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

// hbaGiven writes the files, and returns pg_hba.conf followed by those given
// with it, as -pg-hba takes them.
func hbaGiven(t *testing.T, files map[string]string, given ...string) string {
	t.Helper()
	dir := hbaDir(t, files)
	paths := []string{filepath.Join(dir, "pg_hba.conf")}
	for _, name := range given {
		paths = append(paths, filepath.Join(dir, name))
	}
	return strings.Join(paths, ",")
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
	// What was found is said as it is, and beside it what was not read.
	said = hbaSaid(t, seedFile(t, "pg_hba.conf", "host all all 10.0.0.0/8 trust\ninclude extra.conf\n"))
	if got := said["postgres/hba-trust"]; !strings.Contains(got, "pg_hba.conf, line 1\n"+VerdictUndetermined+": no other trust record") ||
		strings.HasPrefix(got, VerdictUndetermined) || !strings.HasSuffix(got, "not read: include extra.conf (line 2)\n") {
		t.Errorf("a trust record beside an include said %q", got)
	}
	// A line PostgreSQL does not load is a part not read either.
	said = hbaSaid(t, seedFile(t, "pg_hba.conf", sound+"host all all 10.0.0.0/8\n"))
	if got := said["postgres/hba-trust"]; !strings.Contains(got, "line 3, which is no record") {
		t.Errorf("a line with no method said %q", got)
	}
}

// TestAWordFromAFileLeavesItsLineUnread: PostgreSQL reads @file in any column,
// and only a list of names may stand for more than it says.
func TestAWordFromAFileLeavesItsLineUnread(t *testing.T) {
	for line, unread := range map[string]bool{
		"host all all 0.0.0.0/0 @m":                 true,
		"host all all @ad scram-sha-256":            true,
		"host all all 10.0.0.0 @mask scram-sha-256": true,
		"@type all all 0.0.0.0/0 scram-sha-256":     true,
		"local all all @m":                          true,
		`host all all "@ad" scram-sha-256`:          false,
		"host @dbs @users 0.0.0.0/0 scram-sha-256":  false,
	} {
		got := hbaSaid(t, seedFile(t, "pg_hba.conf", "local all all peer\n"+line+"\n"))["postgres/hba-trust"]
		if is := strings.HasPrefix(got, VerdictUndetermined) && strings.Contains(got, "line 2, "); is != unread || !unread && got != "" {
			t.Errorf("%s: postgres/hba-trust said %q, want line 2 not read: %v", line, got, unread)
		}
	}
	got := hbaSaid(t, hbaGiven(t, map[string]string{
		"pg_hba.conf":   "host all all @ad scram-sha-256\ninclude_dir conf.d\n",
		"conf.d/a.conf": "host all all @ad trust\n",
	}, "conf.d"))["postgres/hba-trust"]
	if !strings.HasPrefix(got, VerdictUndetermined) || !strings.Contains(got, "line 1, ") || !strings.Contains(got, "line 1 of ") {
		t.Errorf("addresses of two files: postgres/hba-trust said %q, want both lines not read", got)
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
		{"a host named all in quotes", "host all all \"all\" reject\nhost all all 10.0.0.0/8 md5\n", "(line 2)"},
		{"a host named samehost in quotes", "host all all \"samehost\" md5\n", "(line 1)"},
		{"one name in quotes", "host all \"bob\" all reject\nhost all bob all md5\n", ""},
		{"hostssl", "hostssl all all all md5\n", ""},
		{"hostgssenc", "hostgssenc all all all gss\n", ""},
		{"hostnossl", "hostnossl all all 10.0.0.0/8 md5\n", "(line 1)"},
		{"hostnogssenc", "hostnogssenc all all 10.0.0.0/8 md5\n", "(line 1)"},
		{"the machine's own addresses", "host all all samehost md5\n", ""},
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
	// A type hides another when it matches all the other does: hostnossl
	// what GSSAPI encrypts, hostnogssenc what TLS does.
	// One of a list is hidden by a record that lists it among others, and a
	// list by the records of each of its own.
	for conf, want := range map[string]string{
		"host all a,b all reject\nhost all b all trust\n":                        "",
		"host all a all reject\nhost all b all reject\nhost all a,b all trust\n": "",
		"host all a all reject\nhost all a,b all trust\n":                        "line 2",
		"host app,web all all reject\nhost web,app,replication all all trust\n":  "line 2",

		"hostnossl all all all reject\nhostgssenc all all all trust\n":   "",
		"hostnossl all all all reject\nhostnogssenc all all all trust\n": "line 2",
		"hostnogssenc all all all reject\nhostssl all all all trust\n":   "",
		"hostnogssenc all all all reject\nhostnossl all all all trust\n": "line 2",
	} {
		if got := hbaSaid(t, seedFile(t, "pg_hba.conf", conf))["postgres/hba-trust"]; (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%q: postgres/hba-trust said %q, want %q", conf, got, want)
		}
	}
	// Names kept in a file widen a record and add none: the method is read.
	if got := hbaSaid(t, seedFile(t, "pg_hba.conf", "host all @admins 10.0.0.0/8 trust\n"))["postgres/hba-trust"]; !strings.Contains(got, "line 1 (names of @admins not read)") {
		t.Errorf("a trust record with a file of names said %q", got)
	}
	if got := hbaSaid(t, seedFile(t, "pg_hba.conf", "hostssl all @admins 10.0.0.0/8 scram-sha-256\n"))["postgres/hba-trust"]; got != "" {
		t.Errorf("a sound record with a file of names said %q", got)
	}
}

// TestATrustIsNotHiddenByAListNotRead: a word @file stands for names the
// audit does not have. "all" may not match them, one of them being
// "replication", and the same word names another file in another directory.
func TestATrustIsNotHiddenByAListNotRead(t *testing.T) {
	const sound, trust = " 0.0.0.0/0 scram-sha-256\n", " 0.0.0.0/0 trust\n"
	for name, c := range map[string]struct {
		files map[string]string
		given []string
		said  bool
	}{
		"all before @dbs":    {map[string]string{"pg_hba.conf": "host all all" + sound + "host @dbs all" + trust}, nil, true},
		"all before a name":  {map[string]string{"pg_hba.conf": "host all all" + sound + "host app all" + trust}, nil, false},
		"all before @users":  {map[string]string{"pg_hba.conf": "host all all" + sound + "host all @users" + trust}, nil, false},
		"a name in quotes":   {map[string]string{"pg_hba.conf": "host all all" + sound + `host "@dbs" all` + trust}, nil, false},
		"one list, one file": {map[string]string{"pg_hba.conf": "host @dbs @users" + sound + "host @dbs @users" + trust}, nil, false},
		"a file beside it": {
			map[string]string{"pg_hba.conf": "host all @users" + sound + "include a.conf\n", "a.conf": "host all @users" + trust},
			[]string{"a.conf"},
			false,
		},
		"two directories": {
			map[string]string{"pg_hba.conf": "host all @users" + sound + "include_dir conf.d\n", "conf.d/a.conf": "host all @users" + trust},
			[]string{"conf.d"},
			true,
		},
		"two directories, saved in one": {
			map[string]string{"pg_hba.conf": "host all @users" + sound + "include conf.d/a.conf\n", "a.conf": "host all @users" + trust},
			[]string{"a.conf"},
			true,
		},
	} {
		if got := hbaSaid(t, hbaGiven(t, c.files, c.given...))["postgres/hba-trust"]; (got != "") != c.said {
			t.Errorf("%s: postgres/hba-trust said %q, want it to speak: %v", name, got, c.said)
		}
	}
}

// TestAListIsTheSameByAnAbsolutePath: @n of a file included by its absolute
// path is that of pg_hba.conf when both are in one directory.
func TestAListIsTheSameByAnAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	main, included := filepath.Join(dir, "pg_hba.conf"), filepath.Join(dir, "x.conf")
	for path, body := range map[string]string{
		main:     "host all @n all reject\ninclude " + included + "\n",
		included: "host all @n 10.0.0.0/8 trust\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := hbaSaid(t, main+","+included)["postgres/hba-trust"]; got != "" {
		t.Errorf("a trust record that a reject before it decides: postgres/hba-trust said %q", got)
	}
}

// TestAFileGivenStandsForOneInclude: a copy saved elsewhere is known by its
// name only when no other include may be the one it is a copy of.
func TestAFileGivenStandsForOneInclude(t *testing.T) {
	const sound, trust = "host all all 0.0.0.0/0 scram-sha-256\n", "host all all 0.0.0.0/0 trust\n"
	for name, c := range map[string]struct {
		files map[string]string
		given []string
		want  string
	}{
		"two includes of one name": {
			map[string]string{"pg_hba.conf": "include a/x.conf\ninclude b/x.conf\n", "a/x.conf": trust, "b/x.conf": sound},
			[]string{"b/x.conf"},
			"include a/x.conf (line 1)",
		},
		"two include_dir of one name": {
			map[string]string{"pg_hba.conf": "include_dir a\ninclude_dir b/a\n", "a/x.conf": trust, "b/a/y.conf": sound},
			[]string{"b/a"},
			"include_dir a (line 1)",
		},
		"a file of the other include_dir": {
			map[string]string{"pg_hba.conf": "include_dir a\ninclude_dir b/a\n", "a/x.conf": trust, "b/a/y.conf": sound},
			[]string{"b/a/y.conf"},
			"include_dir a (line 1); include_dir b/a (line 2), given only y.conf",
		},
		"a file of an include_dir": {
			map[string]string{"pg_hba.conf": "include a/x.conf\ninclude_dir b\n", "a/x.conf": trust, "b/x.conf": sound},
			[]string{"b/x.conf"},
			"include a/x.conf (line 1); include_dir b (line 2), given only x.conf",
		},
		"two copies of one name": {
			map[string]string{"pg_hba.conf": "include a/x.conf\ninclude_dir b\n", "c/x.conf": sound, "d/x.conf": sound, "b/y.conf": sound},
			[]string{"b", "c/x.conf", "d/x.conf"},
			"",
		},
		"a copy of the only one": {
			map[string]string{"pg_hba.conf": "include a/x.conf\n", "c/x.conf": trust},
			[]string{"c/x.conf"},
			"line 1 of ",
		},
		"an include of an included file": {
			map[string]string{"pg_hba.conf": "include c/y.conf\ninclude x.conf\n", "y.conf": "include x.conf\n", "x.conf": sound},
			[]string{"y.conf", "x.conf"},
			"include x.conf (line 1 of ",
		},
	} {
		paths := hbaGiven(t, c.files, c.given...)
		if c.want == "" {
			if _, err := Open(Spec{PGHBA: paths}); err == nil || !strings.Contains(err.Error(), "x.conf: no include") {
				t.Errorf("%s: err = %v, want the file refused", name, err)
			}
			continue
		}
		got := hbaSaid(t, paths)["postgres/hba-trust"]
		if !strings.Contains(got, c.want) || strings.HasPrefix(got, VerdictUndetermined) != strings.HasPrefix(c.want, "include") {
			t.Errorf("%s: postgres/hba-trust said %q, want it to name %q", name, got, c.want)
		}
	}
}

// TestACopyOfAnIncludeIsNotOneOfADirectory: a file given alone that an
// include names is not taken for one of the only include_dir as well.
func TestACopyOfAnIncludeIsNotOneOfADirectory(t *testing.T) {
	const trust = "host all all 0.0.0.0/0 trust\n"
	r, err := readHBA(hbaGiven(t, map[string]string{"pg_hba.conf": "include a/x.conf\ninclude_dir b\n", "c/x.conf": trust}, "c/x.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []notRead{{"include_dir b (line 2)", "include_dir b"}}; len(r.records) != 1 || !slices.Equal(r.unread, want) {
		t.Errorf("%d records, not read %q, want one record and %q", len(r.records), r.unread, want)
	}
}

// TestPgHBAIsReadWithinBounds: includes too deep, or that multiply at each
// level, and more records than are worth comparing are refused; ten thousand
// records are read.
func TestPgHBAIsReadWithinBounds(t *testing.T) {
	chain, doubling := map[string]string{}, map[string]string{}
	var deep, twice []string
	for i := range 11 {
		name := fmt.Sprintf("f%d", i)
		chain[name] = fmt.Sprintf("include f%d\n", i+1)
		deep = append(deep, name)
		if i < 10 {
			doubling[name] = strings.Repeat(chain[name], 2)
			twice = append(twice, name)
		}
	}
	chain["pg_hba.conf"], chain["f10"] = "include f0\n", "local all all peer\n"
	doubling["pg_hba.conf"], doubling["f9"] = "include f0\ninclude f0\n", "local all all peer\n"
	const record = "host a b 10.0.0.0/8 trust\n"
	for name, c := range map[string]struct{ paths, want string }{
		"eleven deep":     {hbaGiven(t, chain, deep...), "more than 10 files deep"},
		"doubling":        {hbaGiven(t, doubling, twice...), "or 1000 in all"},
		"many records":    {seedFile(t, "pg_hba.conf", strings.Repeat(record, 20_000)), "more records than the audit compares"},
		"one long word":   {seedFile(t, "pg_hba.conf", strings.Repeat("a", maxHBASize)), "more records than the audit compares"},
		"a file included": {hbaGiven(t, map[string]string{"pg_hba.conf": strings.Repeat("include a.conf\n", 900), "a.conf": strings.Repeat(record, 100)}, "a.conf"), "more records than the audit compares"},
	} {
		if _, err := readHBA(c.paths); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one saying %q", name, err, c.want)
		}
	}
	r, err := readHBA(seedFile(t, "pg_hba.conf", strings.Repeat("host app app 10.0.0.0/8 scram-sha-256\n", 10_000)))
	if err != nil || len(r.records) != 10_000 {
		t.Errorf("ten thousand records are not all read: err = %v", err)
	}
	// Lists are taken apart when there are few words of them to compare.
	for n, want := range map[int]int{maxHBACells / 100: 100, maxHBACells/100 + 1: 1} {
		r, err := readHBA(seedFile(t, "pg_hba.conf", strings.Repeat("host a,b,c,d,e,f,g,h,i,j a,b,c,d,e,f,g,h,i,j 10.0.0.0/8 reject\n", n)))
		if err != nil || len(r.records) != n || len(r.records[0].cells) != want {
			t.Errorf("%d records of lists are not all read, err = %v, or the first one not in %d", n, err, want)
		}
	}
}

// TestRecordsOfOtherNamesAreNotCompared: a record is compared with those that
// may share a database and a user with it alone, in their order, and one left
// out has nothing in common with it.
func TestRecordsOfOtherNamesAreNotCompared(t *testing.T) {
	order := func(text string) *hbaOrder {
		r, err := readHBA(seedFile(t, "pg_hba.conf", text))
		if err != nil {
			t.Fatal(err)
		}
		var cells []*hbaCell
		for i := range r.records {
			cells = append(cells, r.records[i].cells...)
		}
		return hbaOrderOf(cells)
	}
	const triples = 500
	var many strings.Builder
	for i := range triples {
		fmt.Fprintf(&many, "host db%d,other%d all all reject\nhost all u%d all trust\nhost all w%d all trust\n", i%100, i%100, i, i%10)
	}
	o := order(many.String())
	for _, c := range o.cells {
		before, after := o.near(c)
		if n, most := len(before)+len(after), 2*triples+triples/10; n > most && (hbaNamed(c.users)[0] != hbaToken{} || hbaNamed(c.databases)[0] != hbaToken{}) {
			t.Fatalf("%s is compared with %d of %d, want %d at most", c.text(), n, len(o.cells), most)
		}
	}
	words := []string{"all", "a", "b", `"a"`, `"all"`, "a,b", "replication", "a,replication", "+staff", "@names", "/^a", "sameuser"}
	var each strings.Builder
	for _, database := range words {
		for _, user := range words {
			fmt.Fprintf(&each, "host %s %s all trust\n", database, user)
		}
	}
	// And by whole lists, when they are too many to be taken apart.
	whole := each.String() + "host a," + strings.Repeat("c,", 400) + "d b all trust\n"
	for i := range 400 {
		whole = strings.Replace(whole, "c,", fmt.Sprintf("c%d,", i), 1)
	}
	for _, text := range []string{each.String(), whole} {
		o := order(text)
		for _, c := range o.cells {
			c.reach = c.over
		}
		for i, c := range o.cells {
			before, after := o.near(c)
			near := slices.Concat(before, after)
			if !slices.IsSortedFunc(near, func(a, b *hbaCell) int { return a.at - b.at }) || len(before) > i || len(before) > 0 && before[len(before)-1].at >= i || len(after) > 0 && after[0].at <= i {
				t.Errorf("%s: those near it are not in their order", c.text())
			}
			for _, d := range o.cells {
				var both hbaCell
				if c != d && !slices.Contains(near, d) && (c.holds(d) || d.holds(c) || c.common(d, &both) || d.common(c, &both)) {
					t.Errorf("%s and %s are not compared", c.text(), d.text())
				}
			}
		}
	}
}

// TestALineOfPgHBAGoesOnPastABackslash: a record cut by backslashes is one,
// at its first line, and one that ends the file is kept.
func TestALineOfPgHBAGoesOnPastABackslash(t *testing.T) {
	for conf, want := range map[string]string{
		"host all \\\nall 10.0.0.0/8 \\\r\n trust\nhost all all ::/0 trust\n": "line 1, 4\n",
		"host all all 10.0.0.0/8 trust \\":                                    "line 1\n",
	} {
		if got := hbaSaid(t, seedFile(t, "pg_hba.conf", conf))["postgres/hba-trust"]; !strings.HasSuffix(got, want) {
			t.Errorf("%q: postgres/hba-trust said %q, want it to end in %q", conf, got, want)
		}
	}
}
