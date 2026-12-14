// Package audit reads what a machine, an image and a binary were set to,
// and says what each setting costs — never changing any of them.
//
// Everything is parameterised by independent axes, each holding several
// values at once: a run asks for the components it cares about, the goals
// it pursues, the profile it reports under, whether CVEs are judged, the
// sources it may read and the output it wants. Every combination is valid,
// and a rule runs only when the selection covers what it declares. There
// is no mode: "security only, no CVE, on this binary" is a selection like
// any other, and a new rule adds values to the axes rather than a branch
// to the program.
//
// A recommendation always carries five things — the value found, the value
// proposed, the goal it serves, the reason in plain words, and a link to
// the official documentation. The last one is not a courtesy: a rule
// without it cannot be checked by whoever reads the report, so
// [ValidateRules] refuses it and a test holds that.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// An Axis is one dimension of a run's parameters. Axes are independent:
// naming values on one says nothing about another.
type Axis string

const (
	// Components is what is audited: the pieces of the stack a selection
	// points at. More values arrive with the rules that read them.
	Components Axis = "components"

	// Goals is what the audit is for. A rule serves exactly one.
	Goals Axis = "goals"

	// Profile is how the report reads: Comparative means every machine of
	// a comparison must be set the same way, and the report is the table
	// the study publishes; Production means the report is advice for one
	// deployment.
	Profile Axis = "profile"

	// CVEs says whether known vulnerabilities are judged. Judging them
	// costs a database and a call path analysis, which a run may not want.
	CVEs Axis = "cve"

	// Sources is what the audit may read. Nothing is read that a
	// selection has not allowed.
	Sources Axis = "sources"

	// Output is the shape of the report.
	Output Axis = "output"

	// Referentials is the published benchmarks a rule answers for
	// (references.go): a selection of "cis" keeps the rules a CIS
	// Benchmark item carries, "anssi" those an ANSSI recommendation does,
	// "none" the rules no benchmark does. A rule
	// never declares it: Register derives it from the rule's references.
	Referentials Axis = "referentials"
)

// The values of each axis. A rule declares the ones it needs, and
// [Selection.Validate] refuses anything that is not here: a typo in a
// value would otherwise silently select nothing, and an audit that found
// nothing because it ran nothing is the worst report of all.
var axisValues = map[Axis][]string{
	Components:   {"gobuild", "linux", "docker", "go", "postgres", "proxy", "firewall", "host", "app"},
	Goals:        {"performance", "security", "reliability", "compliance"},
	Profile:      {"comparative", "production"},
	CVEs:         {"yes", "no"},
	Sources:      {"binary", "config", "logs", "tools", "network"},
	Output:       {"text", "json"},
	Referentials: {"cis", "anssi", "none"},
}

// Axes returns the axes in a fixed order: a report's own order must not
// depend on a map's iteration.
func Axes() []Axis {
	out := slices.Collect(maps.Keys(axisValues))
	slices.Sort(out)
	return out
}

// Values of an axis, in the order they are declared.
func Values(a Axis) []string { return slices.Clone(axisValues[a]) }

// A Selection is what a run asked for: per axis, one or more values. An
// axis left out means every value of it — a run that says nothing about
// the output wants whatever the default output is, not nothing.
type Selection map[Axis][]string

// Validate refuses an unknown axis or value, and an axis named with no
// value at all, which is the one way to ask for nothing by accident.
func (s Selection) Validate() error {
	var errs []error
	for _, a := range slices.Sorted(maps.Keys(s)) {
		known, ok := axisValues[a]
		if !ok {
			errs = append(errs, fmt.Errorf("unknown axis %q", a))
			continue
		}
		if len(s[a]) == 0 {
			errs = append(errs, fmt.Errorf("axis %q names no value: leave it out to mean every value", a))
		}
		for _, v := range s[a] {
			if !slices.Contains(known, v) {
				errs = append(errs, fmt.Errorf("axis %q: unknown value %q, want one of %s", a, v, strings.Join(known, ", ")))
			}
		}
	}
	return errors.Join(errs...)
}

// Has reports whether the selection covers a value: an axis left out
// covers every value of it.
func (s Selection) Has(a Axis, v string) bool {
	chosen, named := s[a]
	if !named {
		return slices.Contains(axisValues[a], v)
	}
	return slices.Contains(chosen, v)
}

// Covers reports whether the selection admits a rule's needs: for every
// axis the rule names, the selection must hold at least one of the values
// the rule names. A rule that needs "security" does not run under a
// selection of "performance" alone, and one that needs a source it was
// not given does not read it.
func (s Selection) Covers(needs Selection) bool {
	for a, wanted := range needs {
		if !slices.ContainsFunc(wanted, func(v string) bool { return s.Has(a, v) }) {
			return false
		}
	}
	return true
}

// A Question is what reading cannot settle: the role of the machine, how
// exposed it is. Every question has a default, so a run in CI answers
// nothing and still gets a report.
type Question struct {
	Key     string
	Ask     string
	Default string
	Choices []string // nil for a free answer
	Number  bool     // a free answer that is a whole number, or "unknown"
}

// check says why a value answers nothing: a rule compares an answer with
// the choice it looks for, and would read any other value as the opposite.
func (q *Question) check(value string) error {
	switch {
	case len(q.Choices) > 0 && !slices.Contains(q.Choices, value):
		return fmt.Errorf("answer %s=%q: want %s", q.Key, value, strings.Join(q.Choices, ", "))
	case q.Number && value != "unknown":
		if n, err := strconv.ParseInt(value, 10, 64); err != nil || n < 0 {
			return fmt.Errorf("answer %s=%q: want a whole number, or unknown", q.Key, value)
		}
	}
	return nil
}

// Questions are the ones the rules may read.
var Questions = []Question{
	{Key: "role", Ask: "what does this machine do?", Default: "server", Choices: []string{"server", "workstation", "build"}},
	{Key: "exposure", Ask: "is it reachable from the internet?", Default: "private", Choices: []string{"internet", "private"}},
	{Key: "pools", Ask: "how many connections can every client's pool open at most, all processes together?", Default: "unknown", Number: true},
	{Key: "requests", Ask: "how many requests did the load step serve, between the two counter readings?", Default: "unknown", Number: true},
	{
		Key: "licenses", Ask: "which licences may the binary's modules carry (SPDX identifiers, comma-separated)?",
		Default: "MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC",
	},
}

// Answers holds what was answered; a key left out is the question's
// default, so a zero Answers is the run that answers nothing.
type Answers map[string]string

// Validate refuses an answer to no question, and one its question does not
// admit. [Run] calls it, whatever gave the answers.
func (a Answers) Validate() error {
	for _, key := range slices.Sorted(maps.Keys(a)) {
		i := slices.IndexFunc(Questions, func(q Question) bool { return q.Key == key })
		if i < 0 {
			return fmt.Errorf("answer %s=%q: no question is named %q", key, a[key], key)
		}
		if err := Questions[i].check(a[key]); err != nil {
			return err
		}
	}
	return nil
}

// Get returns the answer, or the question's default. An unknown key is a
// programming fault and says so rather than returning an empty string
// that a rule would read as an answer.
func (a Answers) Get(key string) string {
	if v, ok := a[key]; ok {
		return v
	}
	for _, q := range Questions {
		if q.Key == key {
			return q.Default
		}
	}
	panic("audit: no question named " + key)
}

// A Finding is one recommendation, with the five things every
// recommendation carries.
type Finding struct {
	Rule     string `json:"rule"`
	Current  string `json:"current"`
	Proposed string `json:"proposed"`
	Goal     string `json:"goal"`

	// Case says in a few words which of the rule's defects this is, a constant
	// of the code, and Names what the finding is about — roles, interfaces,
	// images, locations, modules, files not read — sorted; none is the whole
	// machine, or the whole run. Two defects of one name are two names, the
	// second numbered:
	// "x", "x (2)". A rule that meets one thing twice names it once. With the
	// rule, the documentation and the advisories they are what tells a finding
	// from another when two reports are compared ([Compare]), Current being text
	// alone. No name is a path the run was given, a line, a date, an image's
	// digest, a process's number or a quantity measured: it moves only when what
	// was audited does.
	Case  string   `json:"case,omitempty"`
	Names []string `json:"names,omitempty"`

	// Except is what the finding is not about although a name covers it: what an
	// earlier record of pg_hba.conf, or an include not read, decides in place of
	// the one named, or the clients its clientcert refuses. Each is the name,
	// " except " and the exception, sorted and numbered as Names is. It is read
	// the other way round: an exception that goes while its name stays is new
	// ([Compare], [Gate]), unless the include was read since; one more is not.
	Except []string `json:"except,omitempty"`

	// Verdict is [VerdictApplies], [VerdictUndetermined] or [VerdictAbsent]
	// for an advisory, which is judged. A setting is proposed, not judged,
	// and has none — unless the rule could not conclude from what it read:
	// it is then [VerdictUndetermined].
	Verdict string `json:"verdict,omitempty"`

	// Unread marks a finding that says one thing: a file the rule reads is
	// there and could not be read. It is about the run, not about what was
	// audited, so no gate trips on it ([Gate]).
	Unread bool `json:"unread,omitempty"`

	// Unjudged marks a finding whose rule did not judge all it was to: the tool
	// it calls failed, the run did not name what it needs, or a part of a file
	// was not read. Gates trip on it as on any other — a run asked to judge
	// advisories and that judged none has not passed — and it resolves no
	// earlier finding of its rule ([Compare]).
	Unjudged bool `json:"unjudged,omitempty"`

	// Count is how many events the finding counts — processes killed,
	// connections refused, lines of a log — for a rule that counts some, and
	// for docker/user how many stages that the last one may start from run as
	// the user found. One that grew is a new event, and the gate trips on it
	// ([Gate]).
	Count int64 `json:"count,omitempty"`

	// Advisories are those the finding is about: its own, or all that a rule
	// gathers in one, saying what a release alone leaves in doubt. Each is new
	// on its own ([Gate]).
	Advisories []Advisory `json:"advisories,omitempty"`

	Why string `json:"why"`
	Doc string `json:"doc"`

	// Fix is the setting that would remove the finding, when the value to
	// set is sure without asking: [Propose] writes it to a file for a
	// person to apply. Nil when the fix needs a judgment — a certificate,
	// a memory size — the report's Proposed then says it.
	Fix *Fix `json:"fix,omitempty"`

	// Refs is the benchmark items the rule answers for, its rule's
	// (references.go); empty for a rule no benchmark carries.
	Refs []Reference `json:"refs,omitempty"`
}

// An Advisory is one that a finding is about.
type Advisory struct {
	ID string `json:"id"`
	// Reached: what was read holds all the flaw needs, the release given
	// being in its range. The gate on advisories trips on it.
	Reached bool `json:"reached"`
}

// A Rule reads a target and says what it would change. Needs are the axis
// values it requires: a rule of the "gobuild" component serving
// "performance" and reading the "binary" source declares exactly that.
type Rule struct {
	Name  string
	Needs Selection
	Doc   string // the official documentation; a rule without it is refused
	Check func(*Target, Answers) []Finding

	// Input names what the rule reads that neither the target nor the
	// answers give — "-root and -pid" — and is empty when they do. [Run]
	// does not ask a rule that lacks some, and [NotRead] lists it rather
	// than let its silence read as nothing found. Register sets it from the
	// table of inputs.go.
	Input func(*Target, Answers) string

	// Refs is the benchmark items the rule answers for, set by Register
	// from references.go.
	Refs []Reference
}

// rules is the registry, in registration order so that a report's order
// is the one the rules were written in.
var rules []Rule

// Register adds a rule. It is called from the init of each family's file.
// The rule's references and its value on the referentials axis come from
// references.go, and its input from inputs.go, never from the rule's own
// declaration.
func Register(r Rule) {
	r.Refs = references[r.Name]
	r.Input = inputOf(r.Name)
	r.Needs = maps.Clone(r.Needs)
	if r.Needs == nil {
		r.Needs = Selection{}
	}
	r.Needs[Referentials] = referentialsOf(r.Refs)
	rules = append(rules, r)
}

// Rules returns the registry.
func Rules() []Rule { return slices.Clone(rules) }

// ValidateRules checks what no reviewer should have to: that every rule
// names a goal, declares needs the axes know, says what it reads, and links
// to the documentation a reader would check it against.
func ValidateRules() error { return validate(rules) }

func validate(rules []Rule) error {
	var errs []error
	seen := map[string]bool{}
	for _, r := range rules {
		switch {
		case r.Name == "":
			errs = append(errs, errors.New("a rule has no name"))
			continue
		case seen[r.Name]:
			errs = append(errs, fmt.Errorf("rule %q is registered twice", r.Name))
		}
		seen[r.Name] = true
		if strings.TrimSpace(r.Doc) == "" {
			errs = append(errs, fmt.Errorf("rule %q links to no documentation", r.Name))
		} else if !strings.HasPrefix(r.Doc, "https://") {
			errs = append(errs, fmt.Errorf("rule %q: %q is not a link", r.Name, r.Doc))
		}
		if r.Check == nil {
			errs = append(errs, fmt.Errorf("rule %q checks nothing", r.Name))
		}
		if r.Input == nil {
			errs = append(errs, fmt.Errorf("rule %q does not say what it reads", r.Name))
		}
		if err := r.Needs.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", r.Name, err))
		}
		if len(r.Needs[Goals]) != 1 {
			errs = append(errs, fmt.Errorf("rule %q serves %d goals, want exactly one", r.Name, len(r.Needs[Goals])))
		}
	}
	return errors.Join(errs...)
}

// Run applies the rules a selection covers and returns their findings. It
// reads nothing the selection did not allow: a rule declares its source,
// and a rule whose source is not selected does not run.
func Run(sel Selection, answers Answers, t *Target) ([]Finding, error) {
	if err := sel.Validate(); err != nil {
		return nil, err
	}
	if err := answers.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateRules(); err != nil {
		return nil, err
	}
	var out []Finding
	for _, r := range rules {
		if !sel.Covers(r.Needs) || r.Input(t, answers) != "" {
			continue
		}
		t.unreadable = nil
		found := r.Check(t, answers)
		for _, err := range t.unreadable {
			// A file that could not be read is not a file that is absent: the
			// rule that asked for it did not conclude.
			found = append(found, Finding{
				Case:     "a file not read",
				Current:  "a file the rule reads could not be read: " + err,
				Proposed: "make it readable by the user running the audit, or run the audit as one who can read it",
				Verdict:  VerdictUndetermined,
				Unread:   true,
				Why: "a setting that could not be read is not a setting that is absent: a report silent " +
					"about it reads as a host that has none",
			})
		}
		t.unreadable = nil
		for i := range found {
			f := &found[i]
			f.Rule = r.Name
			f.Names, f.Except = named(f.Names), named(f.Except)
			f.Current, f.Proposed, f.Why = asWritten(f.Current), asWritten(f.Proposed), asWritten(f.Why)
			if f.Doc == "" {
				// The rule's link is the default, not the law: an advisory
				// has a page of its own, and a finding that named it must
				// keep it. Overwriting it sent every CVE to the same
				// general page, which a reader cannot check anything
				// against.
				f.Doc = r.Doc
			}
			if f.Goal == "" {
				f.Goal = r.Needs[Goals][0]
			}
			f.Refs = r.Refs
			out = append(out, *f)
		}
	}
	return out, nil
}

// named is the form of a finding's names ([Finding.Names]): sorted, the second
// of one name and the next ones numbered. What a file leaves without a name
// gives none.
func named(names []string) []string {
	var out []string
	for _, n := range names {
		if n != "" {
			out = append(out, asWritten(n))
		}
	}
	slices.Sort(out)
	times := map[string]int{}
	for i, n := range out {
		times[n]++
		if times[n] > 1 {
			out[i] = n + " (" + strconv.Itoa(times[n]) + ")"
		}
	}
	slices.Sort(out)
	return out
}

// A notRead is a part of what was given that the audit did not read or
// understand: where it stands, and what names it, which no line added above it
// moves and which quotes nothing that may be a secret.
type notRead struct{ text, name string }

// distinct is a list sorted, each of its words once.
func distinct(words []string) []string { return slices.Compact(slices.Sorted(slices.Values(words))) }

// maxName bounds the names that each of many things below one place repeats.
const maxName = 1000

// bounded is a name, or when it is too long its start and a digest of it
// whole: what it ends with is often what tells it from another.
func bounded(name string) string {
	if len(name) <= maxName {
		return name
	}
	return strings.ToValidUTF8(name[:maxName], "") + " " + digest(name)
}

// digest is a few letters that tell a text from another.
func digest(s string) string {
	whole := sha256.Sum256([]byte(s))
	return hex.EncodeToString(whole[:8])
}

// asWritten is a text as a report in JSON holds it, which has no byte that is
// not UTF-8: the report of this run is compared with one read back.
func asWritten(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
