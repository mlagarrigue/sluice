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
	// each kind, an include of pg_hba.conf being one by its directive ([Fed]), nil
	// when the report does not say.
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
	// Read are the exceptions of Was ([Finding.Except]) that went because the
	// include they were made for was read since ([Report.Fed]): its records say
	// what it changes.
	Read []string `json:"read,omitempty"`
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

// exceptFor stands between a name and its exception ([Finding.Except]).
const exceptFor = " except "

// bared are the exceptions that was had and f has not, to the names f has: what
// goes with its name leaves nothing open.
func (f *Finding) bared(was *Finding) []string {
	return slices.DeleteFunc(beyond(was.Except, f.Except, strings.Compare), func(e string) bool {
		for i := range len(e) { // a name may hold the word itself
			if strings.HasPrefix(e[i:], exceptFor) {
				if _, named := slices.BinarySearch(f.Names, e[:i]); named {
					return false
				}
			}
		}
		return true
	})
}

// NoLongerExcepted are the exceptions ([Finding.Except]) that went while what
// they were made to stayed, those of Read aside: each is as new as a name more.
func (m *Modified) NoLongerExcepted() []string {
	return beyond(m.Is.bared(&m.Was), m.Read, strings.Compare)
}

// readSince are, of the exceptions that a finding of rule no longer has, those
// made for an include that r read and was did not: read once more, since two
// files may write the same directive, each for its own directory.
func (r *Report) readSince(was *Report, rule string, gone []string) []string {
	var out []string
	for _, e := range gone {
		for directive, times := range r.Fed[rule] {
			if times > was.Fed[rule][directive] && strings.HasSuffix(e, exceptFor+asWritten(hbaDecides(directive))) {
				out = append(out, e)
				break
			}
		}
	}
	return out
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

// same says whether two findings of one kind say the same of the same things.
func (f *Finding) same(g *Finding) bool {
	return f.Current == g.Current && f.Verdict == g.Verdict && slices.Equal(f.Names, g.Names) && slices.Equal(f.Except, g.Except) &&
		slices.Equal(f.Advisories, g.Advisories)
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
// -1 for none: the same one, then one of the same names, then one that shares a
// name. Two that name nothing in common are two findings.
func paired(was, is []Finding) []int { return pairFindings(was, is).of }

// maxLikened bounds the pairs of findings whose texts are compared, for the
// findings of one kind.
const maxLikened = 4096

// pairing is the work of pairing two reports.
type pairing struct {
	was, is []Finding
	of      []int  // what paired returns
	taken   []bool // those of was that are paired
	looked  int    // the findings looked at, each time one is
}

func pairFindings(was, is []Finding) *pairing {
	p := &pairing{was: was, is: is, of: slices.Repeat([]int{-1}, len(is)), taken: make([]bool, len(was))}
	type lists struct{ was, is []int }
	kinds := map[[3]string]*lists{}
	of := func(f *Finding) *lists {
		if kinds[f.kind()] == nil {
			kinds[f.kind()] = &lists{}
		}
		return kinds[f.kind()]
	}
	for i := range was {
		l := of(&was[i])
		l.was = append(l.was, i)
	}
	for i := range is {
		l := of(&is[i])
		l.is = append(l.is, i)
	}
	for _, l := range kinds {
		// The order of a report changes nothing.
		slices.SortStableFunc(l.was, func(a, b int) int { return was[a].compare(&was[b]) })
		slices.SortStableFunc(l.is, func(a, b int) int { return is[a].compare(&is[b]) })
		p.by(l.was, l.is, func(f *Finding) []string {
			return []string{fmt.Sprintf("%q %q %q %q %v", f.Names, f.Except, f.Current, f.Verdict, f.Advisories)}
		})
		p.by(l.was, l.is, func(f *Finding) []string { return []string{fmt.Sprintf("%q", f.Names)} })
		p.by(l.was, l.is, func(f *Finding) []string { return f.Names })
	}
	return p
}

// by pairs the findings left of one kind that have a key in common: those whose
// texts are the nearest first, or, when there are too many to compare each with
// each, in the order of their texts.
func (p *pairing) by(was, is []int, keys func(*Finding) []string) {
	olds := map[string][]int{}
	before := 0
	for _, o := range was {
		if p.taken[o] {
			continue
		}
		before++
		for _, key := range keys(&p.was[o]) {
			p.looked++
			olds[key] = append(olds[key], o)
		}
	}
	var left []int
	pairs := 0
	for _, i := range is {
		if p.of[i] >= 0 {
			continue
		}
		left = append(left, i)
		for _, key := range keys(&p.is[i]) {
			p.looked++
			pairs += len(olds[key])
		}
	}
	pairs = min(pairs, before*len(left))
	if pairs > maxLikened {
		for _, i := range left {
			for _, key := range keys(&p.is[i]) {
				for p.looked++; len(olds[key]) > 0 && p.taken[olds[key][0]]; p.looked++ {
					olds[key] = olds[key][1:]
				}
				if p.of[i] < 0 && len(olds[key]) > 0 && p.is[i].cites(&p.was[olds[key][0]]) {
					p.of[i], p.taken[olds[key][0]] = olds[key][0], true
				}
			}
		}
		return
	}
	type pair struct{ was, is, like int }
	near := make([]pair, 0, pairs)
	for _, i := range left {
		met := map[int]bool{} // by another key
		for _, key := range keys(&p.is[i]) {
			for _, o := range olds[key] {
				p.looked++
				if !met[o] && p.is[i].cites(&p.was[o]) {
					met[o] = true
					near = append(near, pair{o, i, likeness(p.was[o].Current, p.is[i].Current)})
				}
			}
		}
	}
	slices.SortStableFunc(near, func(a, b pair) int {
		return cmp.Or(
			cmp.Compare(b.like, a.like),
			p.was[a.was].compare(&p.was[b.was]), p.is[a.is].compare(&p.is[b.is]),
			// What is left is equal in all that is written.
			cmp.Compare(a.was, b.was), cmp.Compare(a.is, b.is),
		)
	})
	for _, n := range near {
		if p.of[n.is] < 0 && !p.taken[n.was] {
			p.of[n.is], p.taken[n.was] = n.was, true
		}
	}
}

// compare orders two findings of one kind by what they say.
func (f *Finding) compare(g *Finding) int {
	return cmp.Or(
		cmp.Compare(f.Current, g.Current), slices.Compare(f.Names, g.Names), slices.Compare(f.Except, g.Except),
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
	// What each rule left in doubt: one advisory, or all it finds, under "".
	doubts := map[string]map[string]bool{}
	doubt := func(rule, id string) {
		if doubts[rule] == nil {
			doubts[rule] = map[string]bool{}
		}
		doubts[rule][id] = true
	}
	for i, o := range paired(was.Findings, is.Findings) {
		f := &is.Findings[i]
		var old *Finding
		switch {
		case o < 0:
			d.Appeared = append(d.Appeared, *f)
		default:
			found[o], old = true, &was.Findings[o]
			if old.same(f) {
				d.Unchanged++
			} else {
				d.Modified = append(d.Modified, Modified{Was: *old, Is: *f, Read: is.readSince(&was, f.Rule, f.bared(old))})
			}
		}
		if f.leavesInDoubt(old) {
			if len(f.Advisories) == 0 {
				doubt(f.Rule, "")
			}
			for _, a := range f.Advisories {
				doubt(f.Rule, a.ID)
			}
		}
	}
	for i := range was.Findings {
		f := &was.Findings[i]
		left := doubts[f.Rule]
		inDoubt := left[""] || slices.ContainsFunc(f.Advisories, func(a Advisory) bool { return left[a.ID] })
		switch {
		case found[i]:
		case is.judged(&was, f.Rule) && !inDoubt:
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
	return f.Verdict == VerdictUndetermined && (was == nil || was.Verdict != VerdictUndetermined || len(f.gained(was)) > 0 || len(f.bared(was)) > 0)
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
// ([Finding.Names]), excepts one fewer ([Finding.Except]) or gathers one
// advisory more ([Finding.Advisories]) — and no other change; without one, every finding of the report counts as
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
			gained, bared := f.gained(&m.Was), m.NoLongerExcepted()
			f.Advisories = slices.DeleteFunc(slices.Clone(f.Advisories), func(a Advisory) bool {
				return slices.Contains(m.Was.Advisories, a) || slices.Contains(m.Was.Advisories, Advisory{a.ID, true})
			})
			if applies || m.Was.Count > 0 && m.Is.Count > m.Was.Count || len(gained)+len(bared) > 0 || len(f.Advisories) > 0 {
				if len(gained) > 0 {
					f.Current += " — not named before: " + strings.Join(gained, ", ")
				}
				if len(bared) > 0 {
					f.Current += " — no longer excepted: " + strings.Join(bared, ", ")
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
