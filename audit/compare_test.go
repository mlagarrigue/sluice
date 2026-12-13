package audit

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func finding(rule, current, verdict string) Finding {
	return Finding{Rule: rule, Current: current, Verdict: verdict, Goal: "security", Doc: "https://example.invalid/" + rule}
}

// TestTwoReportsAreCompared: one finding went, one came, one moved its
// value, one stayed; two advisories of one rule stay two findings.
func TestTwoReportsAreCompared(t *testing.T) {
	was := Report{
		Findings: []Finding{
			finding("linux/somaxconn", "proc/sys/net/core/somaxconn = 128 connections", ""),
			finding("postgres/ssl", "ssl = off", ""),
			finding("deps/cve", "GO-2024-0001 in example.com/m v1.0.0", VerdictApplies),
			finding("deps/cve", "GO-2024-0002 in example.com/m v1.0.0", VerdictApplies),
		},
		System: []Setting{{"net.core.somaxconn", "128"}, {"kernel", "6.1"}},
	}
	is := Report{
		Findings: []Finding{
			finding("linux/somaxconn", "proc/sys/net/core/somaxconn = 512 connections", ""),
			finding("deps/cve", "GO-2024-0002 in example.com/m v1.0.0", VerdictApplies),
			finding("postgres/hba-trust", "trust over the network in pg_hba.conf, line 3", ""),
		},
		System: []Setting{{"net.core.somaxconn", "512"}, {"kernel", "6.1"}, {"host smt active", "1"}},
	}
	d := Compare(was, is)
	rules := func(fs []Finding) (out []string) {
		for _, f := range fs {
			out = append(out, f.Rule+" "+f.Current)
		}
		return out
	}
	if got := rules(d.Appeared); len(got) != 1 || !strings.HasPrefix(got[0], "postgres/hba-trust") {
		t.Errorf("appeared %v", got)
	}
	if got := rules(d.Resolved); len(got) != 2 || !slices.Contains(got, "postgres/ssl ssl = off") ||
		!slices.Contains(got, "deps/cve GO-2024-0001 in example.com/m v1.0.0") {
		t.Errorf("resolved %v", got)
	}
	if len(d.Modified) != 1 || !strings.Contains(d.Modified[0].Was.Current, "128") || !strings.Contains(d.Modified[0].Is.Current, "512") {
		t.Errorf("modified %+v", d.Modified)
	}
	if d.Unchanged != 1 {
		t.Errorf("unchanged %d, want the second advisory", d.Unchanged)
	}
	want := []SettingChange{{"net.core.somaxconn", "128", "512"}, {"host smt active", "absent", "1"}}
	if !slices.Equal(d.System, want) {
		t.Errorf("system %+v, want %+v", d.System, want)
	}
}

func TestTheGateTripsOnWhatIsNew(t *testing.T) {
	applies := finding("postgres/cve", "CVE-2021-23214 on PostgreSQL 14.0: …", VerdictApplies)
	absent := finding("postgres/cve", "CVE-2021-23214 on PostgreSQL 14.0: …", VerdictAbsent)
	setting := finding("postgres/ssl", "ssl = off", "")
	for _, c := range []struct {
		name    string
		gates   []string
		was, is []Finding
		tripped int
	}{
		{"a new advisory that applies", []string{"cve"}, nil, []Finding{applies}, 1},
		{"the same advisory, already there", []string{"cve"}, []Finding{applies}, []Finding{applies}, 0},
		{"an advisory that does not apply", []string{"cve"}, nil, []Finding{absent}, 0},
		{"an advisory that came to apply", []string{"cve"}, []Finding{absent}, []Finding{applies}, 1},
		{"a new setting under cve", []string{"cve"}, nil, []Finding{setting}, 0},
		{"a new setting under security", []string{"security"}, nil, []Finding{setting}, 1},
		{"anything new under new", []string{"new"}, nil, []Finding{setting, absent}, 2},
	} {
		d := Compare(Report{Findings: c.was}, Report{Findings: c.is})
		got, err := Gate(c.gates, c.is, &d)
		if err != nil || len(got) != c.tripped {
			t.Errorf("%s: %v %v, want %d", c.name, got, err, c.tripped)
		}
	}
	if got, _ := Gate([]string{"cve"}, []Finding{applies, setting}, nil); len(got) != 1 {
		t.Errorf("without a diff, the whole report counts: %v", got)
	}
	if _, err := Gate([]string{"warnings"}, nil, nil); err == nil {
		t.Error("an unknown gate was accepted")
	}
}

// TestTheGateTripsOnACountThatGrew: more events are new events; another
// number of the text that moved, a count that fell, and a report written
// before the counts are not.
func TestTheGateTripsOnACountThatGrew(t *testing.T) {
	killed := func(n, count int64) Finding {
		f := finding("linux/oom-kill", fmt.Sprintf("the OOM killer took %d process(es) in kern.log: app", n), "")
		f.Count = count
		return f
	}
	wal := func(size string) Finding {
		f := finding("postgres/checkpoints", "2 line(s), with max_wal_size = "+size, "")
		f.Count = 2
		return f
	}
	reliability := func(f Finding) Finding { f.Goal = "reliability"; return f }
	for _, c := range []struct {
		name, gate string
		was, is    Finding
		tripped    int
	}{
		{"more", "new", killed(1, 1), killed(9, 9), 1},
		{"fewer", "new", killed(9, 9), killed(1, 1), 0},
		{"as many", "new", killed(9, 9), killed(9, 9), 0},
		{"another number", "new", wal("1024MB"), wal("2048MB"), 0},
		{"an earlier report without counts", "new", killed(1, 0), killed(9, 9), 0},
		{"more, under cve", "cve", killed(1, 1), killed(9, 9), 0},
		{"more, under security", "security", reliability(killed(1, 1)), reliability(killed(9, 9)), 0},
		{"more of a security finding, under security", "security", killed(1, 1), killed(9, 9), 1},
	} {
		d := Compare(Report{Findings: []Finding{c.was}}, Report{Findings: []Finding{c.is}})
		if got, err := Gate([]string{c.gate}, []Finding{c.is}, &d); err != nil || len(got) != c.tripped {
			t.Errorf("%s: %v %v, want %d", c.name, got, err, c.tripped)
		}
	}
}

// TestARuleThatCountsEventsCarriesTheirNumber: one event more in what a
// rule reads trips the gate.
func TestARuleThatCountsEventsCarriesTheirNumber(t *testing.T) {
	log := func(line string, n int) string { return strings.Repeat(line+"\n", n) }
	app := func(line string) func(int) Spec {
		return func(n int) Spec { return Spec{AppLog: seedFile(t, "app.log", log(line, n))} }
	}
	kernel := func(line string) func(int) Spec {
		return func(n int) Spec { return Spec{KernelLog: seedFile(t, "kern.log", log(line, n))} }
	}
	pg := func(line string) func(int) Spec {
		return func(n int) Spec { return Spec{PGLog: seedFile(t, "postgresql.log", log(line, n))} }
	}
	for _, c := range []struct {
		rule string
		spec func(n int) Spec
	}{
		{"linux/oom-kill", kernel("Out of memory: Killed process 42 (app) total-vm:1kB")},
		{"linux/conntrack-full", kernel("nf_conntrack: table full, dropping packet")},
		{"app/out-of-descriptors", app("accept: too many open files in system")},
		{"app/out-of-descriptors", app("accept: too many open files")},
		{"app/pool-exhausted", app(poolDry[0].words)},
		{"app/statement-cancelled", app(pgCancelled[0].words)},
		{"postgres/checkpoints", pg("LOG:  checkpoints are occurring too frequently (9 seconds apart)")},
		{"postgres/too-many-clients", pg("FATAL:  sorry, too many clients already")},
		{"linux/listen-overflows", func(n int) Spec {
			return Spec{
				NetstatBefore: seedFile(t, "before", "TcpExt: ListenOverflows ListenDrops\nTcpExt: 0 0\n"),
				NetstatAfter:  seedFile(t, "after", fmt.Sprintf("TcpExt: ListenOverflows ListenDrops\nTcpExt: 1 %d\n", n)),
			}
		}},
	} {
		report := func(n int) Report {
			target, err := Open(c.spec(n))
			if err != nil {
				t.Fatal(err)
			}
			findings, err := Run(Selection{Sources: {"logs"}}, nil, target)
			if err != nil {
				t.Fatal(err)
			}
			for i := range findings { // the file is another, of the same name
				findings[i].Current = regexp.MustCompile(`/\S+/`).ReplaceAllString(findings[i].Current, "")
			}
			return Report{Findings: findings}
		}
		few, more := report(2), report(3)
		if len(few.Findings) != 1 || few.Findings[0].Rule != c.rule || few.Findings[0].Count != 2 {
			t.Errorf("%s of two events: %+v", c.rule, few.Findings)
			continue
		}
		d := Compare(few, more)
		if got, err := Gate([]string{"new"}, more.Findings, &d); err != nil || len(d.Modified) != 1 || len(got) != 1 {
			t.Errorf("%s, an event more: %v %v, %+v", c.rule, got, err, d)
		}
	}
}

// TestAFileNotReadTripsNoGate: the environment of a process the audit may
// not read is a finding, and no value of -fail-on trips on it; a run asked
// to judge advisories and that judged none still trips the security gate.
func TestAFileNotReadTripsNoGate(t *testing.T) {
	root := unreadableAt(t, healthyRoot(), "proc/42/environ")
	findings, err := Run(Selection{}, nil, hostTarget(t, Spec{Root: root, PID: 42}))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Rule != "go/godebug" || findings[0].Goal != "security" || !findings[0].Unread {
		t.Fatalf("an environment not read: %+v", findings)
	}
	d := Compare(Report{}, Report{Findings: findings})
	for _, gate := range Gates {
		for name, diff := range map[string]*Diff{"the report": nil, "the comparison": &d} {
			if got, err := Gate([]string{gate}, findings, diff); err != nil || len(got) != 0 {
				t.Errorf("-fail-on %s, on %s: %v %v", gate, name, got, err)
			}
		}
	}

	unjudged, err := Run(Selection{Components: {"go"}, CVEs: {"yes"}, Sources: {"tools"}}, nil, &Target{BinaryPath: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Gate([]string{"security"}, unjudged, nil); len(got) != 1 {
		t.Errorf("no advisory was judged and the gate is green: %+v", unjudged)
	}
}

// TestAFindingNotReadAgainIsNotResolved: a finding gone from the second
// report is resolved when its rule read its input and found nothing; not
// when the input was not given, could not be read, or was not judged.
func TestAFindingNotReadAgainIsNotResolved(t *testing.T) {
	report := func(root string, pid int) Report {
		target := hostTarget(t, Spec{Root: root, PID: pid})
		sel := Selection{Components: {"linux"}}
		findings, err := Run(sel, nil, target)
		if err != nil {
			t.Fatal(err)
		}
		return Report{Findings: findings, NotRead: NotRead(sel, nil, target)}
	}
	files := healthyRoot()
	files["proc/sys/net/core/somaxconn"] = "128\n"
	files["proc/42/limits"] = "Max open files            1024                 4096                 files\n"
	was := report(seedRoot(t, files), 42)
	cve := finding("deps/cve", "GO-2024-0001 in example.com/m v1.0.0", VerdictApplies)
	for _, c := range []struct {
		name              string
		was, is           Report
		resolved, notRead []string
	}{
		{"both corrected", was, report(seedRoot(t, healthyRoot()), 42), []string{"linux/somaxconn", "linux/nofile"}, nil},
		{"the process not named", was, report(seedRoot(t, files), 0), nil, []string{"linux/nofile"}},
		{"somaxconn unreadable", was, report(unreadableAt(t, files, "proc/sys/net/core/somaxconn"), 42), nil, []string{"linux/somaxconn"}},
		{"no advisory judged", Report{Findings: []Finding{cve}}, Report{Findings: []Finding{{Rule: "deps/cve", Unjudged: true}}}, nil, []string{"deps/cve"}},
	} {
		d := Compare(c.was, c.is)
		if got := rulesOf(d.Resolved); !slices.Equal(got, c.resolved) {
			t.Errorf("%s: resolved %v, want %v", c.name, got, c.resolved)
		}
		if got := rulesOf(d.NotReadAnyMore); !slices.Equal(got, c.notRead) {
			t.Errorf("%s: not read any more %v, want %v", c.name, got, c.notRead)
		}
	}
}

func rulesOf(findings []Finding) (out []string) {
	for i := range findings {
		out = append(out, findings[i].Rule)
	}
	return out
}
