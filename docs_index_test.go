package sluice_test

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// docs/README.md is the index by use, and the one page the issue and pull
// request templates cite: every page of docs/ is linked from it, the
// decision records apart (their own index is docs/design/adr/README.md).
// reference/protocol-positions.md was reachable only through the four
// pages that link it.
func TestDocsIndexLinksEveryPage(t *testing.T) {
	index, err := os.ReadFile("docs/README.md")
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir("docs", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == filepath.Join("docs", "design", "adr") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".md") || p == filepath.Join("docs", "README.md") {
			return nil
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, "docs"+string(filepath.Separator)))
		if !bytes.Contains(index, []byte("("+rel+")")) && !bytes.Contains(index, []byte("("+rel+"#")) {
			t.Errorf("docs/README.md does not link %s", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// llms.txt is what a code assistant reads when it has nothing else: every
// guide, every reference page and the glossary are linked from it, as
// docs/README.md links every page. The guides to long jobs and to what
// "experimental" promises were missing from it while every test passed, and
// so were two reference pages.
func TestLLMsTxtLinksEveryGuideAndReference(t *testing.T) {
	index, err := os.ReadFile("llms.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(guidePages(t), "docs/glossary.md") {
		rel := filepath.ToSlash(p)
		if !bytes.Contains(index, []byte("("+rel+")")) && !bytes.Contains(index, []byte("("+rel+"#")) {
			t.Errorf("llms.txt does not link %s", rel)
		}
	}
}

// The index of decisions (docs/design/adr/README.md) is how a reader finds the
// record that answers their question: one line per record, under the section
// of its theme, linked by its exact title. A record added without its line,
// retitled without it, or filed under another theme is a decision the index
// hides.
func TestEveryDecisionHasItsLineInTheIndex(t *testing.T) {
	records, err := filepath.Glob("docs/design/adr/[0-9][0-9][0-9][0-9]-*.md")
	if err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile("docs/design/adr/README.md")
	if err != nil {
		t.Fatal(err)
	}
	type line struct {
		title, section string
	}
	entry := regexp.MustCompile(`^- \[(.+)\]\((\d{4}-[\w-]+\.md)\)`)
	listed := map[string][]line{}
	section := ""
	for l := range strings.SplitSeq(string(index), "\n") {
		if strings.HasPrefix(l, "## ") {
			section = l
			continue
		}
		if m := entry.FindStringSubmatch(l); m != nil {
			listed[m[2]] = append(listed[m[2]], line{m[1], section})
		}
	}
	for _, f := range records {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		title, _, _ := strings.Cut(string(b), "\n")
		title = strings.TrimPrefix(title, "# ")
		theme := ""
		for l := range strings.SplitSeq(string(b), "\n") {
			if t, ok := strings.CutPrefix(l, "- **Theme:** "); ok {
				theme = strings.TrimSpace(t)
				break
			}
		}
		name := filepath.Base(f)
		lines := listed[name]
		delete(listed, name)
		switch {
		case len(lines) != 1:
			t.Errorf("%s has %d lines in the index, not one", name, len(lines))
		case lines[0].title != title:
			t.Errorf("%s is listed as %q; its title is %q", name, lines[0].title, title)
		case !strings.Contains(lines[0].section, "(`"+theme+"`)"):
			t.Errorf("%s is listed under %q; its theme is %q", name, lines[0].section, theme)
		}
	}
	for name := range listed {
		t.Errorf("the index lists %s, which is not a decision record", name)
	}
}

// Every breaking commit since the last release — a subject with "!" before
// its colon — has its entry in docs/migration.md, found by its short hash: a
// user upgrading reads one page, and a break that lands without its entry is
// one they discover by compiling. An entry written in the breaking commit
// itself cannot know that commit's hash, so it may quote its subject instead.
func TestEveryBreakingCommitHasAMigrationEntry(t *testing.T) {
	if shallow, err := exec.Command("git", "rev-parse", "--is-shallow-repository").Output(); err != nil || strings.TrimSpace(string(shallow)) != "false" {
		t.Skip("a shallow clone does not hold the history since the last tag")
	}
	tag, err := exec.Command("git", "describe", "--tags", "--abbrev=0").Output()
	if err != nil {
		t.Skipf("no tag reachable: %v", err)
	}
	out, err := exec.Command("git", "log", "--format=%h %s", strings.TrimSpace(string(tag))+"..HEAD").Output() //nolint:gosec // G204: a tag of this repository
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("docs/migration.md")
	if err != nil {
		t.Fatal(err)
	}
	breaking := regexp.MustCompile(`^([0-9a-f]+) [a-z]+(\([a-z]+\))?!: (.+)$`)
	var n int
	for line := range strings.SplitSeq(string(out), "\n") {
		m := breaking.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n++
		if !strings.Contains(string(page), "`"+m[1][:7]+"`") && !strings.Contains(string(page), m[3]) {
			t.Errorf("%s has no entry in docs/migration.md", line)
		}
	}
	t.Logf("%d breaking commits since %s", n, strings.TrimSpace(string(tag)))
}

// The CHANGELOG's latest release lists every breaking commit of its own
// range. release-please writes it, and the tool reads only its last 500
// commits by default: 0.3.0 was 762 commits wide and lost 26 of its 47
// breaking changes, every one of them older than the cut, with no warning
// anywhere. commit-search-depth now covers a lot that size and this counts
// the result, since a silent omission is exactly what the setting failed
// to prevent once.
func TestEveryBreakingCommitIsInTheChangelog(t *testing.T) {
	if shallow, err := exec.Command("git", "rev-parse", "--is-shallow-repository").Output(); err != nil || strings.TrimSpace(string(shallow)) != "false" {
		t.Skip("a shallow clone does not hold the history of the release")
	}
	page, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	// The first section is the latest release, and its heading carries the
	// range it was written from: ## [0.3.0](…/compare/v0.2.2...v0.3.0) (date)
	head := regexp.MustCompile(`(?m)^## \[[^\]]+\]\([^)]*/compare/(.+?)\.{3}(.+?)\)`)
	m := head.FindSubmatch(page)
	if m == nil {
		// A failure, not a skip: the day the heading changes shape is the
		// day this check would go green forever without reading anything.
		t.Fatal("the latest CHANGELOG section names no compare range; update this test with the heading")
	}
	from, to := string(m[1]), string(m[2])
	section := string(page)[bytes.Index(page, m[0]):]
	if next := regexp.MustCompile(`(?m)^## \[`).FindStringIndex(section[1:]); next != nil {
		section = section[:next[0]+1]
	}
	out, err := exec.Command("git", "log", "--no-merges", "--format=%h %s", from+".."+to).Output() //nolint:gosec // G204: two tags of this repository
	if err != nil {
		t.Skipf("no history for %s..%s: %v", from, to, err)
	}
	breaking := regexp.MustCompile(`^([0-9a-f]+) [a-z]+(?:\([a-z]+\))?!: (.+)$`)
	var n, missing int
	for line := range strings.SplitSeq(string(out), "\n") {
		b := breaking.FindStringSubmatch(line)
		if b == nil {
			continue
		}
		n++
		if !strings.Contains(section, b[2]) {
			missing++
			t.Errorf("%s is not in the %s section of CHANGELOG.md: %q", b[1], to, b[2])
		}
	}
	t.Logf("%d breaking commits in %s..%s, %d missing", n, from, to, missing)
}

// The CHANGELOG lists breaking changes by their subject; what to write
// instead is in docs/migration.md, and the note that says so sits above the
// first release, where release-please inserts each new one and leaves the
// header as it is. A release that drops the note fails here, on its pull
// request.
func TestChangelogPointsToTheMigrationGuide(t *testing.T) {
	page, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	first := regexp.MustCompile(`(?m)^## \[`).FindIndex(page)
	if first == nil {
		t.Fatal("CHANGELOG.md has no release section")
	}
	if !bytes.Contains(page[:first[0]], []byte("(docs/migration.md)")) {
		t.Error("CHANGELOG.md does not link docs/migration.md above its first release")
	}
}

// A nested module's README that tables the versions it pins says what its
// go.mod requires: the table is what a reader checks a result against, and
// dependabot moves the go.mod alone. Every row "| `module` | vX |" is
// compared with the module's require line.
func TestNestedReadmesPinWhatTheirGoModRequires(t *testing.T) {
	mods, err := filepath.Glob("*/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("*/*/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+)` \\| (v[^ |]+) \\|")
	var rows int
	for _, mod := range append(mods, more...) {
		dir := filepath.Dir(mod)
		readme, err := os.ReadFile(filepath.Join(dir, "README.md")) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			continue
		}
		gomod, err := os.ReadFile(mod) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range row.FindAllSubmatch(readme, -1) {
			rows++
			path, pinned := string(m[1]), string(m[2])
			req := regexp.MustCompile(`(?m)^(?:require\s+|\s+)` + regexp.QuoteMeta(path) + `\s+(v\S+)`).FindSubmatch(gomod)
			switch {
			case req == nil:
				t.Errorf("%s/README.md pins %s %s, which %s does not require", dir, path, pinned, mod)
			case string(req[1]) != pinned:
				t.Errorf("%s/README.md pins %s %s; %s requires %s", dir, path, pinned, mod, req[1])
			}
		}
	}
	if rows == 0 {
		t.Fatal("no pinned version found in a nested module's README; update this test with the table's shape")
	}
}

// notAStatus are the three-digit numbers of the guides, between 400 and 599,
// that are not a status a reader may see, keyed by file and number.
var notAStatus = map[string]string{
	"docs/guide/postgres.md 512": "the statement cache's size",
	"docs/guide/limits.md 417":   "the status the transport never sends, as the sentence says",
}

// statusesIn are the numbers of text that may be a status: three digits
// from 400 to 599 that are the whole of a number — not part of 65,536, 1.11
// or x509 — and not a duration (500 µs).
func statusesIn(text string) []string {
	number := regexp.MustCompile(`\d+(?:[.,]\d+)*`)
	duration := regexp.MustCompile(`^\s?(?:µs|ms|ns)\b`)
	var out []string
	for _, ix := range number.FindAllStringIndex(text, -1) {
		n := text[ix[0]:ix[1]]
		if len(n) != 3 || strings.ContainsAny(n, ".,") || (n[0] != '4' && n[0] != '5') {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(text[:ix[0]])
		after, _ := utf8.DecodeRuneInString(text[ix[1]:])
		if unicode.IsLetter(before) || before == '_' || unicode.IsLetter(after) || duration.MatchString(text[ix[1]:]) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// troubleshooting.md starts from what a reader sees, a status code among
// them: every 4xx or 5xx a guide cites has its row in "By what you see".
// The table held five codes where the guides cited thirteen.
func TestEveryStatusOfTheGuidesIsInTroubleshooting(t *testing.T) {
	page, err := os.ReadFile("docs/reference/troubleshooting.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(page), "\n## By what you see\n")
	if !ok {
		t.Fatal(`troubleshooting.md has no "By what you see" section; update this test`)
	}
	table, _, _ = strings.Cut(table, "\n## ")
	seen := map[string]bool{}
	for _, code := range statusesIn(table) {
		seen[code] = true
	}
	guides, err := filepath.Glob("docs/guide/*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range guides {
		b, err := os.ReadFile(g) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			for _, code := range statusesIn(line) {
				if _, ok := notAStatus[filepath.ToSlash(g)+" "+code]; ok {
					continue
				}
				if !seen[code] {
					t.Errorf("%s:%d cites a %s, which troubleshooting.md's \"By what you see\" does not name", g, i+1, code)
				}
			}
		}
	}
}

// glossaryTerms are terms the guides use without defining them, counting on
// the glossary they recommend ("a word you do not know is likely in the
// glossary"); eleven of them had no entry. A closed list rather than every
// bold term of the guides: bold there is also emphasis.
var glossaryTerms = []string{
	"Isolation level", "SCRAM", "SASLprep", "Realm", "Wildcard", "HPACK",
	"GOAWAY", "RST_STREAM", "0-RTT", "NAT", "Congestion controller",
	"Slow start", "Reno", "Fuzzing", "Zero value", "RESP2", "Valkey",
	"JetStream", "Consumer",
}

// Every term of glossaryTerms has its entry, and is still used by a page of
// docs/ other than the glossary — a term no page uses leaves the list.
func TestGlossaryDefinesTheGuidesTerms(t *testing.T) {
	glossary, err := os.ReadFile("docs/glossary.md")
	if err != nil {
		t.Fatal(err)
	}
	var others []byte
	err = filepath.WalkDir("docs", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") || p == filepath.Join("docs", "glossary.md") {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a repository path, not input
		others = append(others, b...)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, term := range glossaryTerms {
		if !bytes.Contains(glossary, []byte("\n- **"+term)) {
			t.Errorf("docs/glossary.md has no entry for %q", term)
		}
		if !bytes.Contains(bytes.ToLower(others), bytes.ToLower([]byte(term))) {
			t.Errorf("%q is used by no page of docs/ but the glossary: drop it from glossaryTerms", term)
		}
	}
}

// Every public package's comment ends on the guide that teaches it — "The
// guide: docs/…" — so that a reader of the godoc knows where the prose is;
// web/stream put it in parentheses, net/quic in the middle of a list.
func TestEveryPackageCommentEndsOnItsGuide(t *testing.T) {
	guide := regexp.MustCompile(`^The guides?: (docs/[a-z/-]+\.md)`)
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		if p != "." {
			name := d.Name()
			if strings.HasPrefix(name, ".") || name == "testdata" || name == "internal" || name == "example" || name == "cmd" {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir // a nested module
			}
		}
		files, err := filepath.Glob(filepath.Join(p, "*.go"))
		if err != nil {
			return err
		}
		docs := map[string]string{} // package name → its package comment
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.PackageClauseOnly|parser.ParseComments)
			if err != nil {
				return err
			}
			name := file.Name.Name
			if _, ok := docs[name]; !ok {
				docs[name] = ""
			}
			if file.Doc != nil {
				docs[name] = file.Doc.Text()
			}
		}
		for name, doc := range docs {
			if name == "main" {
				continue
			}
			if doc == "" {
				t.Errorf("%s: package %s has no package comment", p, name)
				continue
			}
			paragraphs := strings.Split(strings.TrimSpace(doc), "\n\n")
			m := guide.FindStringSubmatch(paragraphs[len(paragraphs)-1])
			if m == nil {
				t.Errorf("%s: the package comment does not end on \"The guide: docs/….md\"", p)
				continue
			}
			if _, err := os.Stat(m[1]); err != nil {
				t.Errorf("%s: the package comment's guide %s: %v", p, m[1], err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// docs/benchmarks.md's contents list every section and subsection in the
// order the page has them, each under its own: the list once grouped by
// subject ranked a section of the page's end among its first, and left
// another out.
func TestBenchmarksContentsFollowThePage(t *testing.T) {
	page, err := os.ReadFile("docs/benchmarks.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(page), "\n## Contents\n")
	if !ok {
		t.Fatal(`docs/benchmarks.md has no "## Contents"; update this test`)
	}
	contents, body, _ := strings.Cut(rest, "\n## ")
	entry := regexp.MustCompile(`(?m)^( *)- \[[^\]]+\]\(#([^)]+)\)$`)
	var listed []string
	for _, m := range entry.FindAllStringSubmatch(contents, -1) {
		listed = append(listed, m[1]+m[2])
	}
	var headings []string
	fenced := false
	for _, line := range strings.Split("## "+body, "\n") {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		switch {
		case fenced:
		case strings.HasPrefix(line, "## "):
			headings = append(headings, slugOf(strings.TrimPrefix(line, "## ")))
		case strings.HasPrefix(line, "### "):
			headings = append(headings, "  "+slugOf(strings.TrimPrefix(line, "### ")))
		}
	}
	if !slices.Equal(listed, headings) {
		t.Errorf("docs/benchmarks.md's contents are not its headings in order:\nlisted   %q\nheadings %q", listed, headings)
	}
}
