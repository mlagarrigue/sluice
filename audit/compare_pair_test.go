package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// about is a finding on names, as a rule gives it.
func about(text string, names ...string) Finding {
	f := finding("x/y", text, "")
	f.Case, f.Names = "a defect", names
	return f
}

// TestAFindingIsKnownByWhatItDeclares: its text is what it shows, and moves;
// its rule, documentation, case, names and advisories are what it is.
func TestAFindingIsKnownByWhatItDeclares(t *testing.T) {
	with := func(f Finding, change func(*Finding)) Finding { change(&f); return f }
	gathers := func(ids ...string) func(*Finding) {
		return func(f *Finding) {
			for _, id := range ids {
				f.Advisories = append(f.Advisories, Advisory{ID: id})
			}
		}
	}
	const monday, tuesday = "2 lines in app-Mon.log, the first: \"a\"", "9 lines in app-Tue.log, the first: \"b\""
	for name, c := range map[string]struct {
		was, is Finding
		same    bool
	}{
		"another text":            {about(monday, "a"), about(tuesday, "a"), true},
		"another text, no name":   {about(monday), about(tuesday), true},
		"another verdict":         {about(monday, "a"), with(about(monday, "a"), func(f *Finding) { f.Verdict = VerdictUndetermined }), true},
		"a name more":             {about(monday, "a"), about(monday, "a", "b"), true},
		"a name fewer":            {about(monday, "a", "b"), about(monday, "b"), true},
		"another name":            {about(monday, "a"), about(monday, "b"), false},
		"a name where none was":   {about(monday), about(monday, "a"), false},
		"no name where one was":   {about(monday, "a"), about(monday), false},
		"another case":            {about(monday, "a"), with(about(monday, "a"), func(f *Finding) { f.Case = "another" }), false},
		"another documentation":   {about(monday, "a"), with(about(monday, "a"), func(f *Finding) { f.Doc += "/b" }), false},
		"another rule":            {about(monday, "a"), with(about(monday, "a"), func(f *Finding) { f.Rule = "x/z" }), false},
		"another advisory":        {with(about(monday), gathers("CVE-1")), with(about(monday), gathers("CVE-2")), false},
		"an advisory more":        {with(about(monday), gathers("CVE-1")), with(about(monday), gathers("CVE-1", "CVE-2")), true},
		"an advisory where none":  {about(monday), with(about(monday), gathers("CVE-1")), false},
		"an advisory, other name": {with(about(monday, "a"), gathers("CVE-1")), with(about(monday, "b"), gathers("CVE-1")), false},
	} {
		d := Compare(Report{Findings: []Finding{c.was}}, Report{Findings: []Finding{c.is}})
		if c.same && len(d.Modified) != 1 || !c.same && (len(d.Appeared) != 1 || len(d.Resolved)+len(d.NotReadAnyMore) != 1) {
			t.Errorf("%s: %+v, want one finding: %t", name, d, c.same)
		}
	}
}

// TestTheNearestFindingIsPaired: between several that may be the one found
// again, the same, then the same names, then a name shared, then the nearest
// text, in whatever order the reports are.
func TestTheNearestFindingIsPaired(t *testing.T) {
	const s1, s2 = "a Pool without max, in s1/server.js (line 2)", "a Pool without max, in s2/server.js (line 2)"
	const s2Moved = "a Pool without max, in s2/server.js (line 3)"
	for name, c := range map[string]struct {
		was, is         []Finding
		gone, unchanged string
		changed         map[string]string // what each was
	}{
		"one file of two corrected, the other moved": {
			was: []Finding{about(s1), about(s2)}, is: []Finding{about(s2Moved)},
			gone: s1, changed: map[string]string{s2Moved: s2},
		},
		"a number in common with the wrong file": {
			was: []Finding{about("in s1/server.js line 3 col 4"), about("in s2/server.js line 2 col 9")}, is: []Finding{about("in s2/server.js line 3 col 4")},
			gone: "in s1/server.js line 3 col 4", changed: map[string]string{"in s2/server.js line 3 col 4": "in s2/server.js line 2 col 9"},
		},
		"the same one, under a nearer claim": {
			was: []Finding{about("t 1", "a"), about("t 2", "a")}, is: []Finding{about("t 1", "a"), about("t 3", "a")},
			unchanged: "t 1", changed: map[string]string{"t 3": "t 2"},
		},
		"the same names before a shared one": {
			was: []Finding{about("x y z", "a", "b"), about("far", "a")}, is: []Finding{about("x y z", "a")},
			gone: "x y z", changed: map[string]string{"x y z": "far"},
		},
		"each shares one name": {
			was: []Finding{about("p q", "a", "b"), about("r s", "b", "c")}, is: []Finding{about("r s t", "b", "d")},
			gone: "p q", changed: map[string]string{"r s t": "r s"},
		},
		"texts that share nothing": {
			was: []Finding{about("a-Mon"), about("b-Mon")}, is: []Finding{about("a-Tue"), about("b-Tue")},
			changed: map[string]string{"a-Tue": "a-Mon", "b-Tue": "b-Mon"},
		},
	} {
		for range 2 {
			slices.Reverse(c.was)
			for range 2 {
				slices.Reverse(c.is)
				d := Compare(Report{Findings: c.was}, Report{Findings: c.is})
				changed := map[string]string{}
				for i := range d.Modified {
					changed[d.Modified[i].Is.Current] = d.Modified[i].Was.Current
				}
				var gone []string
				for i := range d.Resolved {
					gone = append(gone, d.Resolved[i].Current)
				}
				if strings.Join(gone, ";") != c.gone || len(d.Appeared) > 0 || (d.Unchanged == 1) != (c.unchanged != "") || len(changed) != len(c.changed) {
					t.Errorf("%s: %+v", name, d)
				}
				for is, was := range c.changed {
					if changed[is] != was {
						t.Errorf("%s: %q was %q, want %q", name, is, changed[is], was)
					}
				}
			}
		}
	}
}

// TestTheGateTripsOnANameMore: what a finding names now and did not is new,
// and what it no longer names is nothing to fail on.
func TestTheGateTripsOnANameMore(t *testing.T) {
	for name, c := range map[string]struct {
		was, is Finding
		trips   string
	}{
		"one more":        {about("2 in f", "a"), about("2 in f", "a", "b"), "b"},
		"one for another": {about("2 in f", "a", "b"), about("2 in f", "b", "c"), "c"},
		"one fewer":       {about("2 in f", "a", "b"), about("1 in f", "b"), ""},
		"as many":         {about("2 in f", "a", "b"), about("3 in g", "a", "b"), ""},
	} {
		d := Compare(Report{Findings: []Finding{c.was}}, Report{Findings: []Finding{c.is}})
		for _, gate := range []string{"new", "security"} {
			got, err := Gate([]string{gate}, nil, &d)
			if err != nil || (len(got) == 1) != (c.trips != "") || c.trips != "" && !strings.HasSuffix(got[0], "not named before: "+c.trips) {
				t.Errorf("%s: -fail-on %s says %q, %v, want %q", name, gate, got, err, c.trips)
			}
		}
		if len(d.Resolved)+len(d.NotReadAnyMore) > 0 {
			t.Errorf("%s: gone %+v", name, d)
		}
	}
}

// TestAnExceptionLostIsReadAsANameGained: while what it was made to is named,
// and it is said.
func TestAnExceptionLostIsReadAsANameGained(t *testing.T) {
	excepting := func(names, except []string, verdict string) Finding {
		f := about("1 in f", names...)
		f.Except, f.Verdict = except, verdict
		return f
	}
	a, two := []string{"a"}, []string{"a except x", "a except y"}
	for name, c := range map[string]struct {
		was, is Finding
		lost    string
	}{
		"one fewer":                          {excepting(a, two, ""), excepting(a, two[:1], ""), "a except y"},
		"one more":                           {excepting(a, two[:1], ""), excepting(a, two, ""), ""},
		"with its name":                      {excepting([]string{"a", "b"}, two, ""), excepting([]string{"b"}, nil, ""), ""},
		"a name that holds another":          {excepting([]string{"a except x"}, []string{"a except x except y"}, ""), excepting([]string{"a except x"}, nil, ""), "a except x except y"},
		"a report without the field, before": {excepting(a, nil, ""), excepting(a, two, ""), ""},
	} {
		r := Report{Findings: []Finding{c.was}}
		d := Compare(asRead(t, r), Report{Findings: []Finding{c.is}})
		got, err := Gate([]string{"new"}, nil, &d)
		if err != nil || len(d.Modified) != 1 || strings.Join(d.Modified[0].NoLongerExcepted(), ", ") != c.lost ||
			(len(got) == 1) != (c.lost != "") || c.lost != "" && !strings.HasSuffix(got[0], "no longer excepted: "+c.lost) {
			t.Errorf("%s: the gate says %q, %v, want %q; %+v", name, got, err, c.lost, d)
		}
	}
	// A doubt that covers more than it did leaves what went in doubt.
	was := Report{Findings: []Finding{excepting(a, two, VerdictUndetermined), about("2 in f", "b")}}
	if d := Compare(was, Report{Findings: []Finding{excepting(a, two[:1], VerdictUndetermined)}}); len(d.NotReadAnyMore) != 1 {
		t.Errorf("beside a doubt that grew: %+v", d)
	}
}

// TestEveryFindingOfTheCodeSaysItsCase: the case is written where the finding
// is, as a constant, so that nothing read gets into it.
func TestEveryFindingOfTheCodeSaysItsCase(t *testing.T) {
	files := token.NewFileSet()
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	constants := map[string]bool{}
	var literals []*ast.CompositeLit
	var given []ast.Expr // to a Case, by a literal or after it
	isFinding := func(e ast.Expr) bool { id, ok := e.(*ast.Ident); return ok && id.Name == "Finding" }
	inspect := func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.GenDecl:
			for _, s := range n.Specs {
				if v, ok := s.(*ast.ValueSpec); ok && n.Tok == token.CONST {
					for _, name := range v.Names {
						constants[name.Name] = true
					}
				}
			}
		case *ast.CompositeLit:
			if list, ok := n.Type.(*ast.ArrayType); ok && isFinding(list.Elt) {
				for _, e := range n.Elts {
					if l, ok := e.(*ast.CompositeLit); ok {
						literals = append(literals, l)
					}
				}
			}
			if isFinding(n.Type) && len(n.Elts) > 0 { // Finding{} is none
				literals = append(literals, n)
			}
		case *ast.AssignStmt:
			for i, to := range n.Lhs {
				if s, ok := to.(*ast.SelectorExpr); ok && s.Sel.Name == "Case" {
					if len(n.Lhs) != len(n.Rhs) {
						t.Errorf("%s: a case given by a call", files.Position(n.Pos()))
						continue
					}
					given = append(given, n.Rhs[i])
				}
			}
		}
		return true
	}
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, inspect)
	}
	if len(literals) < 90 {
		t.Errorf("%d findings found in the code, want them all", len(literals))
	}
	for _, l := range literals {
		i := slices.IndexFunc(l.Elts, func(e ast.Expr) bool {
			kv, ok := e.(*ast.KeyValueExpr)
			return ok && kv.Key.(*ast.Ident).Name == "Case"
		})
		if i < 0 {
			t.Errorf("%s: a finding without its case", files.Position(l.Pos()))
			continue
		}
		given = append(given, l.Elts[i].(*ast.KeyValueExpr).Value)
	}
	for _, e := range given {
		text, ok := e.(*ast.BasicLit)
		name, named := e.(*ast.Ident)
		if (!ok || text.Kind != token.STRING || len(text.Value) <= 2) && (!named || !constants[name.Name]) {
			t.Errorf("%s: a case that is no constant", files.Position(e.Pos()))
		}
	}
}

// TestTwoReportsArePairedInOnePass: what is looked at follows the size of the
// reports, not its square, whatever moved in them.
func TestTwoReportsArePairedInOnePass(t *testing.T) {
	const n = 4000
	of := func(text func(i int) string, names func(i int) []string) []Finding {
		out := make([]Finding, n)
		for i := range out {
			out[i] = about(text(i), names(i)...)
		}
		return out
	}
	before := func(i int) string { return fmt.Sprintf("FROM debian:12.%d", i) }
	after := func(i int) string { return fmt.Sprintf("FROM debian:13.%d", i) }
	one := func(int) []string { return []string{"debian"} }
	own := func(i int) []string { return []string{"debian", fmt.Sprint("x", i)} }
	other := func(i int) []string { return []string{"debian", fmt.Sprint("y", i)} }
	for name, c := range map[string]struct{ was, is []Finding }{
		"nothing moved":        {of(before, one), of(before, one)},
		"every text moved":     {of(before, one), of(after, one)},
		"one name is the same": {of(before, own), of(after, other)},
		"no name is the same":  {of(before, own), of(after, func(i int) []string { return other(i)[1:] })},
	} {
		p := pairFindings(c.was, c.is)
		if p.looked > 22*n {
			t.Errorf("%s: %d findings looked at for %d", name, p.looked, n)
		}
		paired := 0
		for _, o := range p.of {
			if o >= 0 {
				paired++
			}
		}
		if want := map[bool]int{true: 0, false: n}[name == "no name is the same"]; paired != want {
			t.Errorf("%s: %d paired, want %d", name, paired, want)
		}
	}
	// One finding more, or a report in another order, moves no other.
	was := of(before, one)
	same := append([]Finding{about("FROM alpine", "debian")}, was...)
	for i, o := range pairFindings(was, same).of {
		if o != i-1 {
			t.Fatalf("%q is paired with %d", same[i].Current, o)
		}
	}
	turned := of(after, one)
	slices.Reverse(turned)
	for i, o := range pairFindings(was, turned).of {
		if o != n-1-i {
			t.Fatalf("%q is paired with %q", turned[i].Current, was[o].Current)
		}
	}
	// Nor are those of two advisories, however many share the names.
	citing := func(id string) []Finding {
		out := of(before, one)[:maxLikened/4]
		for i := range out {
			out[i].Advisories = []Advisory{{ID: id}}
		}
		return out
	}
	for i, o := range pairFindings(citing("CVE-1"), citing("CVE-2")).of {
		if o >= 0 {
			t.Fatalf("finding %d on an advisory is paired with one on another", i)
		}
	}
	if o := pairFindings(citing("CVE-1"), citing("CVE-1")).of[0]; o != 0 {
		t.Errorf("a finding on an advisory is paired with %d, want the same", o)
	}
	// Many names in common are one pair.
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("role%05d", i)
	}
	two := []Finding{about("1 one", names...), about("2 two", names[1:]...)}
	is := []Finding{about("1 two", names[2:]...), about("2 one", append(slices.Clone(names), "z")...)}
	if p := pairFindings(two, is); p.looked > 40*n || !slices.Equal(p.of, []int{1, 0}) {
		t.Errorf("%d names: %d looked at, paired %v", n, p.looked, p.of)
	}
	compared := 0
	compare := func(a, b string) int { compared++; return strings.Compare(a, b) }
	if more := beyond(append(slices.Clone(names), "z"), names, compare); !slices.Equal(more, []string{"z"}) || compared > 4*n {
		t.Errorf("gained %q, %d names compared", more, compared)
	}
}

// TestBeyondCountsWhatIsThereTwice: a name one more time than before is more.
func TestBeyondCountsWhatIsThereTwice(t *testing.T) {
	for _, c := range [][3]string{{"a b", "a b", ""}, {"a a", "a", "a"}, {"a", "a a", ""}, {"a c", "b", "a c"}, {"b", "a b c", ""}, {"", "a", ""}, {"a", "", "a"}} {
		if got := beyond(strings.Fields(c[0]), strings.Fields(c[1]), strings.Compare); strings.Join(got, " ") != c[2] {
			t.Errorf("%q beyond %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
