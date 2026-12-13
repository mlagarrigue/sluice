package audit

import (
	"slices"
	"strings"
	"testing"
)

// R as the study starts it: the contract's variables, and the server with
// no flag but the database's. Each test seeds one difference from it.
const appR = `PGHOST=127.0.0.1
PGUSER=bench
PGPASSWORD=secret
STUDY_DB_POOL=8
/usr/local/bin/server -db-name bench
`

func appFindings(t *testing.T, start string, settings string, sel Selection, ans Answers) []Finding {
	t.Helper()
	spec := Spec{AppArgs: seedFile(t, "start.txt", start)}
	if settings != "" {
		spec.PGSettings = seedFile(t, "settings.csv", settings)
	}
	target, err := Open(spec)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(sel, ans, target)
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

func TestTheReferenceConfigurationIsSilent(t *testing.T) {
	if got := appFindings(t, appR, tunedSettings, Selection{Components: {"app"}}, Answers{"exposure": "internet"}); len(got) != 0 {
		t.Errorf("R was reported: %+v", got)
	}
}

func TestSeededDeparturesFromRAreReported(t *testing.T) {
	for _, c := range []struct {
		name, start, settings string
		ans                   Answers
		rule, says            string
	}{
		{
			"a connection closed every 100 requests", appR + "-transport httpstream-h2 -max-requests-per-conn=100\n", "", nil,
			"app/max-requests-per-conn", "-max-requests-per-conn 100 on httpstream-h2",
		},
		{
			"a remote database, no password", "PGHOST=10.0.0.5\nPGUSER=bench\nserver\n", "", nil,
			"app/db-in-clear", "-db 10.0.0.5:5432",
		},
		{
			"TLS off on the internet", appR + "-tls=false\n", "",
			Answers{"exposure": "internet"},
			"app/tls-off", "-tls=false",
		},
		{
			"more connections than the server's slots", appR + "-db-conns 97\n", defaultSettings, nil,
			"app/db-conns", "98 in all, against 100",
		},
		{
			"session tickets in a comparison", "STUDY_TLS_RESUME=on\n" + appR, "", nil,
			"app/tls-resume", "-tls-resume",
		},
	} {
		got := appFindings(t, c.start, c.settings, Selection{Components: {"app"}}, c.ans)
		if len(got) != 1 || got[0].Rule != c.rule || !strings.Contains(got[0].Current, c.says) {
			t.Errorf("%s: %+v, want %s saying %q", c.name, got, c.rule, c.says)
		}
	}
	// Outside a comparison, resuming sessions is the production's choice.
	got := appFindings(t, "STUDY_TLS_RESUME=on\n"+appR, "", Selection{Components: {"app"}, Profile: {"production"}}, nil)
	if len(got) != 0 {
		t.Errorf("tls-resume reported under the production profile: %+v", got)
	}
	got = appFindings(t, "PGHOST=10.0.0.5\nPGUSER=bench\nserver\n", "", Selection{Components: {"app"}}, nil)
	if len(got) != 1 || !strings.Contains(got[0].Current, "trust") {
		t.Errorf("no password on a remote database is not named: %+v", got)
	}
}

// TestTheFlagsWinOverTheContract: the environment first, the command line
// over it, as the server reads them; a flag the table does not know is
// refused rather than skipped.
func TestTheFlagsWinOverTheContract(t *testing.T) {
	a, err := parseApp("STUDY_PROTOCOL=h3\nSTUDY_DB_POOL=4\nserver -db-conns 16 --gateway-eager -db=x:1\n")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"transport": "httpstream-h3", "db-conns": "16", "gateway-eager": "true", "db": "x:1", "tls": "true"} {
		if a.Flags[k] != want {
			t.Errorf("-%s = %q, want %q", k, a.Flags[k], want)
		}
	}
	for name, start := range map[string]string{
		"unknown flag":         "server -workers 4\n",
		"value missing":        "server -db-conns\n",
		"not a flag":           "server bench\n",
		"outside the contract": "STUDY_PROTOCOL=h4\n",
	} {
		if _, err := parseApp(start); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestTheSystemTablePublishesTheServersFlags(t *testing.T) {
	target, err := Open(Spec{AppArgs: seedFile(t, "start.txt", appR+"-gateway-within 500us\n")})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	var names []string
	for _, s := range System(target) {
		got[s.Name] = s.Value
		names = append(names, s.Name)
	}
	for name, want := range map[string]string{"app transport": "nethttp-h1", "app db-conns": "8", "app gateway-within": "500µs", "app tls-resume": "false"} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}
	if slices.ContainsFunc(names, func(n string) bool { return strings.Contains(n, "password") }) {
		t.Errorf("the password is in the system table: %v", names)
	}
}

// TestAFlagIsReadAsGoReadsIt: the server's bool flags take what
// strconv.ParseBool takes and its int flags any Go integer, 0x64 as 1_00 and
// 0144; the contract's variables are read as the flags they set; and a value
// its flag package refuses is refused here, not skipped.
func TestAFlagIsReadAsGoReadsIt(t *testing.T) {
	for _, c := range []struct {
		name, start string
		ans         Answers
		sel         Selection
		rule        string
	}{
		{"-tls=0", appR + "-tls=0\n", Answers{"exposure": "internet"}, Selection{Components: {"app"}}, "app/tls-off"},
		{"-tls-resume=1", appR + "-tls-resume=1\n", nil, Selection{Components: {"app"}, Profile: {"comparative"}}, "app/tls-resume"},
		{"-tls-resume=T", appR + "-tls-resume=T\n", nil, Selection{Components: {"app"}, Profile: {"comparative"}}, "app/tls-resume"},
	} {
		got := appFindings(t, c.start, "", c.sel, c.ans)
		if len(got) != 1 || got[0].Rule != c.rule {
			t.Errorf("%s: %+v, want %s alone", c.name, got, c.rule)
		}
	}
	const twenty = "name,setting,unit\nmax_connections,20,\nsuperuser_reserved_connections,3,\n"
	for _, start := range []string{
		"-db-conns=100", "-db-conns=0x64", "-db-conns=1_00", "-db-conns=0144", "-db-conns 0b1100100",
		"STUDY_DB_POOL=0x64", "STUDY_DB_POOL=0144",
	} {
		got := appFindings(t, start+"\n", twenty, Selection{Components: {"app"}}, nil)
		if len(got) != 1 || !strings.Contains(got[0].Current, "-db-conns 100 and the gateway's own connection, 101 in all") {
			t.Errorf("%s: %+v, want 100 connections", start, got)
		}
		a, err := parseApp(start + "\n")
		if err != nil || a.Flags["db-conns"] != "100" {
			t.Errorf("%s: published as %q, %v", start, a.Flags["db-conns"], err)
		}
	}
	for _, start := range []string{
		"-max-requests-per-conn=abc", "-tls=maybe", "-db-conns 1.5", "-gateway-within=soon",
		"STUDY_DB_POOL=abc", "STUDY_DB_POOL=08", "STUDY_DB_POOL=abc\n-db-conns=8",
	} {
		if _, err := Open(Spec{AppArgs: seedFile(t, "start.txt", appR+start+"\n")}); err == nil {
			t.Errorf("%s was read", start)
		}
	}
}
