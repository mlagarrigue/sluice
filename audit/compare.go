package audit

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Two reports of the same target, taken at two moments: what appeared,
// what went, what changed. A finding is the same finding from one report
// to the next when its rule, its documentation, its key and its text match
// once the numbers in the text are set aside — "somaxconn = 128" and
// "somaxconn = 4096" are one setting that moved, not one finding resolved
// and another raised. Two CVEs of one rule are two findings, and so are a
// port open through eth0 and one open through eth1: the key names them.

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
	// Fed counts what each rule that judges several things apart was given of
	// each kind ([Fed]), nil when the report does not say.
	Fed map[string]map[string]int `json:"fed,omitempty"`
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
)

// identity is what a finding is called from one report to the next: its
// rule, its documentation, its key ([Finding.Key]), and its text with every
// number but an advisory's identifier set aside, the line of a log it cites
// left out. The advisories it gathers ([Finding.Advisories]) may change, and
// it is the same.
func identity(f *Finding) string {
	said, _, _ := strings.Cut(f.Current, citing)
	ids := advisoryID.FindAllString(said, -1)
	text := numbers.ReplaceAllString(advisoryID.ReplaceAllString(said, "\x01"), "#")
	return strings.Join([]string{f.Rule, f.Doc, f.Key, text, strings.Join(ids, ",")}, "\x00")
}

// keyOf is the key ([Finding.Key]) of a finding on the things named, in any
// order.
func keyOf(names ...string) string {
	names = slices.DeleteFunc(slices.Sorted(slices.Values(names)), func(n string) bool { return n == "" })
	return strings.Join(slices.Compact(names), ", ")
}

// hostName is the host that address names, its port left out; empty for one
// given by its number, which is no name.
func hostName(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	if _, err := netip.ParseAddr(address); err == nil {
		return ""
	}
	return address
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
	blind := is.blind(d.Appeared)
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
// those the selection left out, those that lack an input, whether or not they
// lacked it then, and those that could not read it whole or conclude, when the
// earlier report did not say the same. fresh are the findings of r that the
// earlier report lacks. One that is not determined on an advisory says
// nothing of the others.
func (r *Report) blind(fresh []Finding) blindness {
	b := blindness{rules: map[string]bool{}, advisories: map[string]bool{}}
	for _, n := range r.NotRead {
		b.rules[n.Rule] = true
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

// fedAs says whether rule was given in r as many of each kind as in was: any
// of them may have given the finding that went. A report that does not say
// leaves every kind possible.
func (r *Report) fedAs(was *Report, rule string) bool {
	before, told := was.Fed[rule]
	for kind := range feeds[rule] {
		n := before[kind]
		if !told {
			n = 1
		}
		if r.Fed[rule][kind] < n {
			return false
		}
	}
	return true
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
