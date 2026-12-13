package audit

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// Two reports of the same target, taken at two moments: what appeared,
// what went, what changed. A finding is the same finding from one report to
// the next by what the rule declares of it — which of its defects
// ([Finding.Case]), on what ([Finding.Names]) — and never by its text, which
// holds the path of a file, the number of a line, the order of a list:
// "somaxconn = 128" and "somaxconn = 4096" are one setting that moved, and a
// port open through eth0 is not one open through eth1.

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

// kind is what two findings must share to be one: a rule, a documentation, a
// case ([Finding.Case]).
func (f *Finding) kind() [3]string { return [3]string{f.Rule, f.Doc, f.Case} }

// beyond is what a has and b has not, both being sorted: one pass on the two.
func beyond[T any](a, b []T, compare func(T, T) int) []T {
	var out []T
	for _, x := range a {
		for len(b) > 0 && compare(b[0], x) < 0 {
			b = b[1:]
		}
		if len(b) > 0 && compare(b[0], x) == 0 {
			b = b[1:]
			continue
		}
		out = append(out, x)
	}
	return out
}

// gained are the names of f that was has not, nor holds in a wider one.
func (f *Finding) gained(was *Finding) []string {
	more := beyond(f.Names, was.Names, strings.Compare)
	if f.Rule == portExposed {
		return held(more, was.Names)
	}
	return more
}

// cites says whether two findings have an advisory in common, or neither has
// any.
func (f *Finding) cites(of *Finding) bool {
	if len(f.Advisories) == 0 || len(of.Advisories) == 0 {
		return len(f.Advisories) == len(of.Advisories)
	}
	return slices.ContainsFunc(f.Advisories, func(a Advisory) bool {
		return slices.ContainsFunc(of.Advisories, func(b Advisory) bool { return a.ID == b.ID })
	})
}

// How near two findings of one kind are, the nearest last. Two that name
// nothing in common are two findings.
const (
	apart = iota
	oneName
	sameNames
	identical
)

func nearness(was, is *Finding) int {
	switch {
	case !was.cites(is):
		return apart
	case !slices.Equal(was.Names, is.Names):
		if len(is.gained(was)) == len(is.Names) {
			return apart
		}
		return oneName
	case was.Current == is.Current && was.Verdict == is.Verdict && slices.Equal(was.Advisories, is.Advisories):
		return identical
	}
	return sameNames
}

// likeness counts the words two texts share. One with a letter in it, a
// path or a name, outweighs any number: the line of a file moves more than
// the file.
func likeness(a, b string) int {
	left := map[string]int{}
	for w := range strings.FieldsSeq(a) {
		left[w]++
	}
	shared := 0
	for w := range strings.FieldsSeq(b) {
		if left[w] == 0 {
			continue
		}
		left[w]--
		shared++
		if strings.ContainsFunc(w, unicode.IsLetter) {
			shared += 1000
		}
	}
	return shared
}

// paired gives, for each finding of is, the index of the one of was it is,
// -1 for none. The nearest of all are paired first, so that the order of a
// report changes nothing.
func paired(was, is []Finding) []int {
	type pair struct{ was, is, near, like int }
	olds := map[[3]string][]int{}
	for i := range was {
		olds[was[i].kind()] = append(olds[was[i].kind()], i)
	}
	var pairs []pair
	out := make([]int, len(is))
	for i := range is {
		out[i] = -1
		for _, o := range olds[is[i].kind()] {
			if near := nearness(&was[o], &is[i]); near != apart {
				pairs = append(pairs, pair{o, i, near, likeness(was[o].Current, is[i].Current)})
			}
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return cmp.Or(
			cmp.Compare(b.near, a.near), cmp.Compare(b.like, a.like),
			was[a.was].compare(&was[b.was]), is[a.is].compare(&is[b.is]),
			// What is left is equal in all that is written.
			cmp.Compare(a.was, b.was), cmp.Compare(a.is, b.is),
		)
	})
	taken := make([]bool, len(was))
	for _, p := range pairs {
		if out[p.is] < 0 && !taken[p.was] {
			out[p.is], taken[p.was] = p.was, true
		}
	}
	return out
}

// compare orders two findings of one kind by what they say.
func (f *Finding) compare(g *Finding) int {
	return cmp.Or(
		cmp.Compare(f.Current, g.Current), slices.Compare(f.Names, g.Names),
		cmp.Compare(f.Verdict, g.Verdict), cmp.Compare(f.Count, g.Count), cmp.Compare(f.Why, g.Why),
	)
}

// hostName is the host that address names, with its port, as the name of a
// finding; empty for a host given by its number, which is no name: another
// machine may have it tomorrow.
func hostName(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = strings.Trim(address, "[]")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return address
}

// Compare says what changed from was to is.
func Compare(was, is Report) Diff {
	d := Diff{Appeared: []Finding{}, Resolved: []Finding{}, Modified: []Modified{}}
	found := make([]bool, len(was.Findings))
	var doubts []*Finding
	for i, o := range paired(was.Findings, is.Findings) {
		f := &is.Findings[i]
		var old *Finding
		switch {
		case o < 0:
			d.Appeared = append(d.Appeared, *f)
		default:
			found[o], old = true, &was.Findings[o]
			if nearness(old, f) == identical {
				d.Unchanged++
			} else {
				d.Modified = append(d.Modified, Modified{Was: *old, Is: *f})
			}
		}
		if f.leavesInDoubt(old) {
			doubts = append(doubts, f)
		}
	}
	for i := range was.Findings {
		f := &was.Findings[i]
		switch {
		case found[i]:
		case is.judged(&was, f.Rule) && !slices.ContainsFunc(doubts, func(g *Finding) bool { return g.Rule == f.Rule && (len(g.Advisories) == 0 || g.cites(f)) }):
			d.Resolved = append(d.Resolved, *f)
		default:
			d.NotReadAnyMore = append(d.NotReadAnyMore, *f)
		}
	}
	d.System = compareSystem(was.System, is.System)
	return d
}

// leavesInDoubt says whether a finding that went may still stand, f being
// what its rule says now and was the same finding before, nil for a new one:
// the rule did not judge all it reads, or could not conclude where it did.
// What it could not read or conclude before either took nothing away, unless
// it does not name it: another file may be the one missing. One that is not
// determined on an advisory says nothing of the others.
func (f *Finding) leavesInDoubt(was *Finding) bool {
	switch {
	case f.Unjudged, was == nil && f.Unread:
		return true
	case f.Unread:
		return len(f.Names) == 0 && f.Current != was.Current
	}
	return f.Verdict == VerdictUndetermined && (was == nil || was.Verdict != VerdictUndetermined || len(f.gained(was)) > 0)
}

// judged says whether rule ran in r on all that it had in was: the selection
// has it, it lacks no input, whether or not it lacked it then, and it was
// given as many of each kind ([Fed]), any of which may have given the finding
// that went. A report that does not say leaves every kind possible.
func (r *Report) judged(was *Report, rule string) bool {
	if r.Rules != nil && !slices.Contains(r.Rules, rule) ||
		slices.ContainsFunc(r.NotRead, func(n NotReadRule) bool { return n.Rule == rule }) {
		return false
	}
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
// report written without counts trips nothing), that names one thing more
// ([Finding.Names]) or gathers one advisory more ([Finding.Advisories]) —
// and no other change; without one, every finding of the report counts as
// new. A file that could not be read ([Finding.Unread]) trips none: it is in
// the report, and says nothing of what was audited.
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
			gained := f.gained(&m.Was)
			f.Advisories = slices.DeleteFunc(slices.Clone(f.Advisories), func(a Advisory) bool {
				return slices.Contains(m.Was.Advisories, a) || slices.Contains(m.Was.Advisories, Advisory{a.ID, true})
			})
			if applies || m.Was.Count > 0 && m.Is.Count > m.Was.Count || len(gained) > 0 || len(f.Advisories) > 0 {
				if len(gained) > 0 {
					f.Current += " — not named before: " + strings.Join(gained, ", ")
				}
				fresh = append(fresh, f)
			}
		}
	}
	var out []string
	for i := range fresh {
		f := &fresh[i]
		all, reached := []string{f.Rule + ": " + f.Current}, []string{f.Rule + ": " + f.Current}
		for _, a := range f.Advisories {
			if strings.Contains(f.Current, a.ID) {
				continue // an advisory of its own finding
			}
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
