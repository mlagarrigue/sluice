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
		if r.Input(&Target{}, nil) == "" {
			t.Errorf("%s: given nothing, it says it lacks nothing", r.Name)
		}
	}
	for name := range inputs {
		if !slices.Contains(names, name) {
			t.Errorf("the table gives an input to %s, which no rule is called", name)
		}
	}
	for name, kinds := range feeds {
		if !slices.Contains(names, name) || len(kinds) == 0 {
			t.Errorf("the table counts %d kinds of input for %s, want some, of a rule", len(kinds), name)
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

// TestAMissingInputIsNamedOnce: the rules are gathered under the input they
// lack, a rule that lacks two under each.
func TestAMissingInputIsNamedOnce(t *testing.T) {
	got := ByInput(NotRead(Selection{Components: {"postgres", "host", "linux"}}, nil, hostTarget(t, Spec{})))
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
