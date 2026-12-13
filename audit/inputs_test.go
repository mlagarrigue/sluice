package audit

import (
	"slices"
	"strings"
	"testing"
)

// TestEveryRuleNamesItsInput: each rule registered says what it reads, and
// says it is missing from a target that has nothing; the table holds no
// name no rule has.
func TestEveryRuleNamesItsInput(t *testing.T) {
	var names []string
	for _, r := range Rules() {
		names = append(names, r.Name)
		if r.Input == nil {
			t.Errorf("%s does not say what it reads", r.Name)
			continue
		}
		if r.Input(&Target{}) == "" {
			t.Errorf("%s: given nothing, it says it lacks nothing", r.Name)
		}
	}
	for name := range inputs {
		if !slices.Contains(names, name) {
			t.Errorf("the table gives an input to %s, which no rule is called", name)
		}
	}
	silent := Rule{
		Name:  "x/silent",
		Needs: Selection{Components: {"gobuild"}, Goals: {"security"}, Sources: {"binary"}},
		Doc:   "https://example.invalid/doc",
		Check: func(*Target, Answers) []Finding { return nil },
	}
	if err := validate([]Rule{silent}); err == nil || !strings.Contains(err.Error(), "does not say what it reads") {
		t.Errorf("a rule with no input was accepted: %v", err)
	}
}

// TestARuleGivenItsInputIsNotListed: of the rules a run selects, those not
// listed are the ones it gave something to read, no more and no fewer; and
// a rule listed raises no finding.
func TestARuleGivenItsInputIsNotListed(t *testing.T) {
	all := Selection{CVEs: {"yes"}, Profile: {"comparative"}}
	files := healthyRoot()
	files["proc/42/environ"] = "HOME=/\x00"
	root := seedRoot(t, files)
	settings := seedFile(t, "settings.csv", "name,setting,unit\nserver_version,17.2,\nssl,off,\nmax_connections,100,\n")
	hostRead := []string{
		"host/smt", "linux/somaxconn", "linux/syn-backlog", "linux/netdev-backlog", "linux/udp-rmem", "linux/udp-wmem",
		"linux/conntrack", "linux/ephemeral-ports", "linux/swap", "linux/transparent-hugepages", "linux/cpu-governor",
	}
	for _, c := range []struct {
		name string
		spec Spec
		read []string
	}{
		{"nothing", Spec{}, nil},
		{"a root", Spec{Root: root}, hostRead},
		{"a root and a process", Spec{Root: root, PID: 42}, append(slices.Clone(hostRead), "linux/nofile", "go/godebug")},
		{"a process that is gone", Spec{Root: root, PID: 7}, hostRead},
		{"a Dockerfile", Spec{Dockerfile: seedFile(t, "Dockerfile", "FROM alpine\n")}, []string{
			"docker/pinned-base", "docker/multi-stage", "docker/minimal-runtime", "docker/user", "docker/no-secret", "docker/dockerignore",
		}},
		{"PostgreSQL's settings", Spec{PGSettings: settings}, []string{
			"postgres/max-connections", "postgres/shared-buffers", "postgres/autovacuum", "postgres/password-encryption", "postgres/ssl", "postgres/cve",
		}},
		{"pg_hba.conf", Spec{PGHBA: seedFile(t, "pg_hba.conf", "host all all 0.0.0.0/0 trust\n")}, []string{"postgres/hba-trust", "postgres/hba-md5"}},
		{"a packet filter", Spec{Firewall: seedFile(t, "rules", "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")}, []string{"firewall/postgres-exposed"}},
	} {
		target := hostTarget(t, c.spec)
		listed := map[string]bool{}
		for _, n := range NotRead(all, target) {
			listed[n.Rule] = true
		}
		for _, r := range Rules() {
			if !all.Covers(r.Needs) {
				continue
			}
			if given := slices.Contains(c.read, r.Name); given == listed[r.Name] {
				t.Errorf("%s: %s listed as not read: %v", c.name, r.Name, listed[r.Name])
			}
		}
		findings, err := Run(all, nil, target)
		if err != nil {
			t.Fatal(err)
		}
		for i := range findings {
			if f := &findings[i]; listed[f.Rule] {
				t.Errorf("%s: %s is listed as not read and raised %q", c.name, f.Rule, f.Current)
			}
		}
	}
}

// TestAMissingInputIsNamedOnce: the rules are gathered under the input they
// lack, a rule that lacks two under each.
func TestAMissingInputIsNamedOnce(t *testing.T) {
	got := ByInput(NotRead(Selection{Components: {"postgres", "host", "linux"}}, hostTarget(t, Spec{})))
	under := map[string][]string{}
	for _, m := range got {
		if _, twice := under[m.Needs]; twice || m.Needs == "" {
			t.Errorf("%q has two lines, or no name", m.Needs)
		}
		under[m.Needs] = m.Rules
	}
	const activity, settings = "pg_stat_activity during a load, -pg-activity", "PostgreSQL's settings, -pg-settings"
	for _, what := range []string{activity, settings} {
		if !slices.Contains(under[what], "postgres/connections-saturated") {
			t.Errorf("postgres/connections-saturated is not under %q: %v", what, under[what])
		}
	}
	if slices.Contains(under[activity], "postgres/ssl") {
		t.Errorf("postgres/ssl is under %q", activity)
	}
}
