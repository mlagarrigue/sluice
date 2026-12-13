package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// What the build was given: the module's requirements, and the known
// vulnerabilities among them.
//
// The vulnerabilities are read by calling govulncheck rather than by
// reimplementing it. The database, the call-graph analysis and the
// advisory format are the Go team's, maintained daily; a second
// implementation here would be a second thing to be wrong, and wrong
// quietly. That is why "tools" is a value of the sources axis: a run that
// does not allow it gets no verdict rather than a guess.
//
// Each advisory is given one of three verdicts, and never any other:
//
//   - applies — the analysis reached the vulnerable function from this
//     module's own code. The trace names it.
//   - undetermined — the vulnerable package is linked, but no call path to
//     the vulnerable symbol was proved. It may be reachable through
//     reflection or a path the analysis cannot follow; a reader has to
//     decide, and the report says what is known.
//   - does not apply — the module is required, and nothing of it is
//     linked or called.
//
// A verdict with nothing behind it would be worse than none, so each one
// says what decided it.
const (
	VerdictApplies      = "applies"
	VerdictUndetermined = "undetermined"
	VerdictAbsent       = "does not apply"
)

// vulnFinding is one advisory as govulncheck reported it, already judged.
type vulnFinding struct {
	ID       string
	Summary  string
	Fixed    string
	Module   string
	Version  string
	Verdict  string
	Because  string
	Function string
}

// govulncheckJSON is the shape this reads of govulncheck's stream: the
// advisories it loaded, and the findings it reached. Everything else of
// the protocol is skipped on purpose — a field added upstream must not
// break the reading.
type govulncheckJSON struct {
	OSV *struct {
		ID       string   `json:"id"`
		Summary  string   `json:"summary"`
		Aliases  []string `json:"aliases"`
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"affected"`
	} `json:"osv"`
	Finding *struct {
		OSV          string `json:"osv"`
		FixedVersion string `json:"fixed_version"`
		Trace        []struct {
			Module   string `json:"module"`
			Version  string `json:"version"`
			Package  string `json:"package"`
			Function string `json:"function"`
		} `json:"trace"`
	} `json:"finding"`
}

// vulnerabilities runs govulncheck on a module and judges what it found.
// A missing govulncheck is not a failure of the audit: it is a source the
// machine does not have, and it says so.
//
// db is a local copy of the vulnerability database, empty for govulncheck's
// own default: the copy is read through file://, so the verdicts need no
// network.
func vulnerabilities(dir, db string) ([]vulnFinding, error) {
	bin, err := exec.LookPath("govulncheck")
	if err != nil {
		return nil, fmt.Errorf("govulncheck is not installed (go install golang.org/x/vuln/cmd/govulncheck@latest): %w", err)
	}
	args := []string{"-json"}
	if db != "" {
		args = append(args, "-db", "file://"+filepath.ToSlash(db))
	}
	cmd := exec.Command(bin, append(args, "./...")...) //nolint:gosec // G204: the binary is looked up, the arguments are the audit's own
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("govulncheck in %s: %w: %s", dir, err, strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("govulncheck in %s: %w", dir, err)
	}
	return judgeVulns(out)
}

// judgeVulns reads the stream and applies the three verdicts. It is apart
// from the call so that a recorded stream can be judged in a test without
// a network or a database.
func judgeVulns(stream []byte) ([]vulnFinding, error) {
	type osvEntry struct {
		summary string
		aliases []string
	}
	advisories := map[string]osvEntry{}
	strongest := map[string]vulnFinding{}

	dec := json.NewDecoder(strings.NewReader(string(stream)))
	for {
		var msg govulncheckJSON
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("govulncheck's output: %w", err)
		}
		switch {
		case msg.OSV != nil:
			advisories[msg.OSV.ID] = osvEntry{summary: msg.OSV.Summary, aliases: msg.OSV.Aliases}
		case msg.Finding != nil:
			f := msg.Finding
			v := vulnFinding{ID: f.OSV, Fixed: f.FixedVersion}
			if a, ok := advisories[f.OSV]; ok {
				v.Summary = a.summary
				if len(a.aliases) > 0 {
					v.Summary += " (" + strings.Join(a.aliases, ", ") + ")"
				}
			}
			// The trace runs from the vulnerable symbol outwards; its first
			// frame is the most precise thing the analysis proved.
			if len(f.Trace) > 0 {
				top := f.Trace[0]
				v.Module, v.Version, v.Function = top.Module, top.Version, top.Function
				switch {
				case top.Function != "":
					v.Verdict = VerdictApplies
					v.Because = "the analysis reached " + top.Package + "." + top.Function
				case top.Package != "":
					v.Verdict = VerdictUndetermined
					v.Because = "the package " + top.Package + " is linked, but no call path to the vulnerable symbol was proved"
				default:
					v.Verdict = VerdictAbsent
					v.Because = "the module is required, and nothing of it is linked or called"
				}
			}
			if v.Verdict == "" {
				v.Verdict = VerdictUndetermined
				v.Because = "govulncheck reported the advisory with no trace to judge it by"
			}
			// One line per advisory, at its strongest verdict. govulncheck
			// reports a finding per level it reached — module, package,
			// symbol — so the same advisory arrives two or three times; a
			// report that printed each of them would judge one thing three
			// ways and leave the reader to pick.
			if before, seen := strongest[v.ID]; !seen || rank(v.Verdict) > rank(before.Verdict) {
				strongest[v.ID] = v
			}
		}
	}
	out := make([]vulnFinding, 0, len(strongest))
	for id := range strongest {
		out = append(out, strongest[id])
	}
	slices.SortFunc(out, func(a, b vulnFinding) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// rank orders the verdicts, so that the strongest one an analysis reached
// is the one published.
func rank(verdict string) int {
	switch verdict {
	case VerdictApplies:
		return 3
	case VerdictUndetermined:
		return 2
	default:
		return 1
	}
}

// requiresSomething reports whether a go.mod has a require directive. The
// line is read, not the file searched: this module's own go.mod says the
// word "requires" in a comment, and a textual search called it a module
// with dependencies — found by reading a run's output, which is the whole
// point of reading one.
func requiresSomething(gomod string) bool {
	for line := range strings.SplitSeq(gomod, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "require" || line == "require(" ||
			strings.HasPrefix(line, "require ") || strings.HasPrefix(line, "require(") {
			return true
		}
	}
	return false
}

// finding is what deps/cve says of the advisory.
func (v *vulnFinding) finding() Finding {
	proposed := "no fix is published yet"
	if v.Fixed != "" {
		proposed = "upgrade " + v.Module + " to " + v.Fixed
	}
	current := v.ID
	if v.Module != "" {
		current += " in " + v.Module + " " + v.Version
	}
	if v.Summary != "" {
		current += ": " + v.Summary
	}
	return Finding{
		Case:       "a known vulnerability",
		Names:      []string{v.Module},
		Current:    current,
		Proposed:   proposed,
		Verdict:    v.Verdict,
		Advisories: []Advisory{{ID: v.ID, Reached: v.Verdict == VerdictApplies}},
		Why:        v.Because,
		Doc:        "https://pkg.go.dev/vuln/" + v.ID,
	}
}

func init() {
	Register(Rule{
		Name: "deps/cve",
		Needs: Selection{
			Components: {"go"},
			Goals:      {"security"},
			Sources:    {"tools"},
			CVEs:       {"yes"},
		},
		Doc: "https://go.dev/doc/security/vuln/",
		Check: func(t *Target, _ Answers) []Finding {
			if t.ModuleDir == "" {
				if t.BinaryPath == "" {
					return nil
				}
				return []Finding{{
					Case:     "no advisory judged",
					Current:  "the advisories were not read: the run names a binary and no module, and they are read from a module",
					Proposed: "name the module the binary was built from (-module)",
					Verdict:  VerdictUndetermined,
					Unjudged: true,
					Why: "a run that asked for CVEs and could not read them must say so: a report " +
						"silent about vulnerabilities reads as a report that found none",
				}}
			}
			found, err := vulnerabilities(t.ModuleDir, t.VulnDB)
			if err != nil {
				return []Finding{{
					Case:     "no advisory judged",
					Current:  "the advisories were not read: " + err.Error(),
					Proposed: "install govulncheck, or drop the tools source from the selection",
					Verdict:  VerdictUndetermined,
					Unjudged: true,
					Why: "a run that asked for CVEs and could not read them must say so: a report " +
						"silent about vulnerabilities reads as a report that found none",
				}}
			}
			var out []Finding
			for i := range found {
				out = append(out, found[i].finding())
			}
			return out
		},
	})

	Register(Rule{
		Name: "deps/gosum",
		Needs: Selection{
			Components: {"go"},
			Goals:      {"security"},
			Sources:    {"config"},
		},
		Doc: "https://go.dev/ref/mod#go-sum-files",
		Check: func(t *Target, _ Answers) []Finding {
			if t.ModuleDir == "" {
				return nil
			}
			mod, err := os.ReadFile(filepath.Join(t.ModuleDir, "go.mod")) //nolint:gosec // G304: the directory was opened by Open
			if err != nil {
				t.noteUnreadable(err)
				return nil
			}
			if !requiresSomething(string(mod)) {
				return nil // nothing to check sums of
			}
			if _, err := os.Stat(filepath.Join(t.ModuleDir, "go.sum")); !absent(err) {
				t.noteUnreadable(err)
				return nil
			}
			return []Finding{{
				Case:     "no go.sum",
				Current:  "go.mod requires modules and there is no go.sum",
				Proposed: "go mod tidy, and commit go.sum",
				Why: "without the sums a build takes whatever the proxy serves: nothing ties the " +
					"source that was reviewed to the source that is compiled, and a replaced " +
					"module version goes unnoticed",
			}}
		},
	})
}

// openVulnDB checks that dir holds a copy of the vulnerability database —
// index/db.json with its modified date — and returns it absolute, for a
// file:// URL. A directory that is not one is refused here, where the
// error can name it, rather than in govulncheck's output.
func openVulnDB(dir string) (abs, modified string, err error) {
	if abs, err = filepath.Abs(dir); err != nil {
		return "", "", err
	}
	b, err := os.ReadFile(filepath.Join(abs, "index", "db.json")) //nolint:gosec // G304: under the directory the caller named
	if err != nil {
		return "", "", fmt.Errorf("%s is not a copy of the vulnerability database (vuln.go.dev/vulndb.zip, unzipped): %w", dir, err)
	}
	var meta struct {
		Modified string `json:"modified"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", "", fmt.Errorf("%s/index/db.json: %w", dir, err)
	}
	if meta.Modified == "" {
		return "", "", fmt.Errorf("%s/index/db.json gives no modified date", dir)
	}
	return abs, meta.Modified, nil
}
