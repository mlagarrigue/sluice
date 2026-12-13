package audit

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Two reports of the same target, taken at two moments: what appeared,
// what went, what changed. A finding is the same finding from one report
// to the next when its rule, its documentation and its text match once the
// numbers in the text are set aside — "somaxconn = 128" and "somaxconn =
// 4096" are one setting that moved, not one finding resolved and another
// raised. A name keeps its digits: two CVEs of one rule are two findings,
// and so are a port open through eth0 and one open through eth1.

// Report is the JSON form of a run: the findings always, and the system
// table when the comparative profile asked for it.
type Report struct {
	Findings []Finding `json:"findings"`
	System   []Setting `json:"system,omitempty"`
	// NotRead are the rules selected whose input the run was not given.
	NotRead []NotReadRule `json:"not_read,omitempty"`
	// Rules are the names of the rules selected ([Selected]), nil when the
	// report does not say: one left out says nothing of what it found before.
	Rules []string `json:"rules,omitempty"`
	// Fed are the inputs given to each rule that judges several apart
	// ([Fed]), nil when the report does not say.
	Fed map[string][]string `json:"fed,omitempty"`
}

// Diff is what changed between two reports.
type Diff struct {
	Appeared []Finding  `json:"appeared"`
	Resolved []Finding  `json:"resolved"`
	Modified []Modified `json:"modified"`
	// NotReadAnyMore are the findings gone because their rule did not judge,
	// this time, what it judged: they may still stand.
	NotReadAnyMore []Finding `json:"not_read_any_more,omitempty"`
	// Unchanged counts the findings found again as they were.
	Unchanged int `json:"unchanged"`
	// System holds the lines of the system table whose value moved, or
	// that one report has and the other has not ("not in the report").
	System []SettingChange `json:"system,omitempty"`
}

// Modified is one finding found in both reports with another value.
type Modified struct {
	Was Finding `json:"was"`
	Is  Finding `json:"is"`
}

// SettingChange is one line of the system table that moved.
type SettingChange struct {
	Name string `json:"name"`
	Was  string `json:"was"`
	Is   string `json:"is"`
}

var (
	advisoryID = regexp.MustCompile(`\b(CVE|GO|GHSA)-[0-9A-Za-z-]+`)
	numbers    = regexp.MustCompile(`\d+`)
	// placeOrWord is a path, or a word with what dots and dashes join to it:
	// eth0.100, IPv6, 1.5, 512MiB.
	placeOrWord = regexp.MustCompile(`[\w.-]*/[\w./-]*|\w+(?:[.-]\w+)*`)
	// named is a word whose digits are a name's, a release aside: v1.2.0.
	named   = regexp.MustCompile(`^[A-Za-z][^/]*$`)
	release = regexp.MustCompile(`^(?:v|go)\d`)
)

// identity is what a finding is called from one report to the next: its
// rule, its documentation, and its text with its numbers set aside. A name
// keeps its digits, an interface's, a protocol's, an advisory's identifier;
// a release, a path and the line of a log that the text cites do not. Those
// it gathers ([Finding.Advisories]) may change, and it is the same.
func identity(f *Finding) string {
	ids := advisoryID.FindAllString(f.Current, -1)
	said, cited, _ := strings.Cut(advisoryID.ReplaceAllString(f.Current, "\x01"), citing)
	said = placeOrWord.ReplaceAllStringFunc(said, func(w string) string {
		if named.MatchString(w) && !release.MatchString(w) {
			return w
		}
		return numbers.ReplaceAllString(w, "#")
	})
	return f.Rule + "\x00" + f.Doc + "\x00" + said + "\x00" + numbers.ReplaceAllString(cited, "#") + "\x00" + strings.Join(ids, ",")
}

// advisories are the identifiers a finding is about.
func (f *Finding) advisories() []string {
	ids := advisoryID.FindAllString(f.Current, -1)
	for _, a := range f.Advisories {
		ids = append(ids, a.ID)
	}
	return ids
}

// Compare says what changed from was to is.
func Compare(was, is Report) Diff {
	d := Diff{Appeared: []Finding{}, Resolved: []Finding{}, Modified: []Modified{}}
	pending := map[string][]Finding{}
	for i := range was.Findings {
		k := identity(&was.Findings[i])
		pending[k] = append(pending[k], was.Findings[i])
	}
	for i := range is.Findings {
		f := is.Findings[i]
		k := identity(&f)
		olds := pending[k]
		if len(olds) == 0 {
			d.Appeared = append(d.Appeared, f)
			continue
		}
		// The same text first, so that a finding repeated with two values
		// pairs each value with itself.
		i := slices.IndexFunc(olds, func(o Finding) bool {
			return o.Current == f.Current && o.Verdict == f.Verdict && slices.Equal(o.Advisories, f.Advisories)
		})
		if i >= 0 {
			d.Unchanged++
		} else {
			i = 0
			d.Modified = append(d.Modified, Modified{Was: olds[0], Is: f})
		}
		pending[k] = slices.Delete(olds, i, i+1)
	}
	blind := is.blind(&was, d.Appeared)
	for i := range was.Findings {
		k := identity(&was.Findings[i])
		if len(pending[k]) == 0 {
			continue
		}
		f := pending[k][0]
		pending[k] = pending[k][1:]
		if blind.hides(&is, &f) || !is.fedAs(&was, f.Rule) {
			d.NotReadAnyMore = append(d.NotReadAnyMore, f)
		} else {
			d.Resolved = append(d.Resolved, f)
		}
	}
	d.System = compareSystem(was.System, is.System)
	return d
}

// A blindness is what a report cannot say of the findings of an earlier one
// that it lacks: it did not judge again what they were judged on.
type blindness struct {
	rules      map[string]bool
	advisories map[string]bool // a rule and an advisory's identifier
}

// blind says which rules did not judge as they did for the earlier report:
// those the selection left out, those that lack an input the earlier report
// does not say they lacked, and those that could not read it whole or
// conclude, when the earlier report did not say the same. fresh are the
// findings of r that the earlier report lacks. One that is not determined on
// an advisory says nothing of the others.
func (r *Report) blind(was *Report, fresh []Finding) blindness {
	b := blindness{rules: map[string]bool{}, advisories: map[string]bool{}}
	lacked := map[[2]string]bool{}
	for _, n := range was.NotRead {
		for what := range strings.SplitSeq(n.Needs, betweenInputs) {
			lacked[[2]string{n.Rule, what}] = true
		}
	}
	for _, n := range r.NotRead {
		for what := range strings.SplitSeq(n.Needs, betweenInputs) {
			if !lacked[[2]string{n.Rule, what}] {
				b.rules[n.Rule] = true
			}
		}
	}
	for i := range fresh {
		f := &fresh[i]
		ids := f.advisories()
		switch {
		case f.Unread || f.Unjudged, f.Verdict == VerdictUndetermined && len(ids) == 0:
			b.rules[f.Rule] = true
		case f.Verdict == VerdictUndetermined:
			for _, id := range ids {
				b.advisories[f.Rule+"\x00"+id] = true
			}
		}
	}
	return b
}

// hides says whether f may still stand, unseen by r.
func (b *blindness) hides(r *Report, f *Finding) bool {
	if b.rules[f.Rule] || r.Rules != nil && !slices.Contains(r.Rules, f.Rule) {
		return true
	}
	return slices.ContainsFunc(f.advisories(), func(id string) bool { return b.advisories[f.Rule+"\x00"+id] })
}

// fedAs says whether rule was given in r every input it had in was: any of
// them may have given the finding that went. One that does not say leaves
// them all possible.
func (r *Report) fedAs(was *Report, rule string) bool {
	before, told := was.Fed[rule]
	if !told {
		before = slices.Collect(maps.Keys(feeds[rule]))
	}
	return !slices.ContainsFunc(before, func(in string) bool { return !slices.Contains(r.Fed[rule], in) })
}

// noLine is the value of a line that one report lacks: what it would read
// was not given, or is not there. "absent" is a value that was looked for.
const noLine = "not in the report"

func compareSystem(was, is []Setting) []SettingChange {
	old := map[string]string{}
	for _, s := range was {
		old[s.Name] = s.Value
	}
	var out []SettingChange
	seen := map[string]bool{}
	for _, s := range is {
		seen[s.Name] = true
		v, ok := old[s.Name]
		if !ok {
			v = noLine
		}
		if v != s.Value && (ok || s.Value != "absent") {
			out = append(out, SettingChange{Name: s.Name, Was: v, Is: s.Value})
		}
	}
	for _, s := range was {
		if !seen[s.Name] && s.Value != "absent" {
			out = append(out, SettingChange{Name: s.Name, Was: s.Value, Is: noLine})
		}
	}
	return out
}

// Gates are what a run may fail on: any new finding, a new advisory that
// applies, a new security finding.
var Gates = []string{"new", "cve", "security"}

// Gate returns why a run fails under gates, one line per finding that
// trips one, empty when it passes. With a diff, only what is new trips
// it — a finding that appeared, an advisory whose verdict became
// "applies", a finding whose count of events grew ([Finding.Count]; a
// report written without counts trips nothing) or that gathers one advisory
// more ([Finding.Advisories]) — and no other number of its text; without
// one, every finding of the report counts as new. A
// file that could not be read ([Finding.Unread]) trips none: it is in the
// report, and says nothing of what was audited.
func Gate(gates []string, findings []Finding, d *Diff) ([]string, error) {
	for _, g := range gates {
		if !slices.Contains(Gates, g) {
			return nil, fmt.Errorf("-fail-on %q: want one of %s", g, strings.Join(Gates, ", "))
		}
	}
	fresh := findings
	if d != nil {
		fresh = slices.Clone(d.Appeared)
		for i := range d.Modified {
			m := &d.Modified[i]
			applies := m.Is.Verdict == VerdictApplies && m.Was.Verdict != VerdictApplies
			f := m.Is
			f.Advisories = slices.DeleteFunc(slices.Clone(f.Advisories), func(a Advisory) bool {
				return slices.Contains(m.Was.Advisories, a) || slices.Contains(m.Was.Advisories, Advisory{a.ID, true})
			})
			if applies || m.Was.Count > 0 && m.Is.Count > m.Was.Count || len(f.Advisories) > 0 {
				fresh = append(fresh, f)
			}
		}
	}
	var out []string
	for i := range fresh {
		f := &fresh[i]
		all, reached := []string{f.Rule + ": " + f.Current}, []string{f.Rule + ": " + f.Current}
		for _, a := range f.Advisories {
			if all = append(all, a.ID); a.Reached {
				reached = append(reached, a.ID)
			}
		}
		switch {
		case f.Unread: // trips none
		case slices.Contains(gates, "new"):
			out = append(out, "new: "+strings.Join(all, " "))
		case slices.Contains(gates, "cve") && (f.Verdict == VerdictApplies || len(reached) > 1):
			out = append(out, "cve: "+strings.Join(reached, " "))
		case slices.Contains(gates, "security") && f.Goal == "security":
			out = append(out, "security: "+strings.Join(all, " "))
		}
	}
	return out, nil
}
