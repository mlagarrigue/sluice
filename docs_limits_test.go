package sluice_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// maxLimitLines is how long one entry of the limits page may run. Twelve lines
// hold what is missing or refused, why, and the condition that lifts it; past
// that, an entry is telling the story of how the limit was found, which
// belongs to the page that explains it, reached by a link.
const maxLimitLines = 12

// Every top-level bullet of docs/guide/limits.md says its limit in twelve
// lines at most. A bullet runs from its "- " to the blank line that is
// followed by a line not indented under it; its nested lines and its own
// indented paragraphs count, the prose after the list does not.
func TestLimitsAreShort(t *testing.T) {
	const page = "docs/guide/limits.md"
	b, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	start, n, blanks := 0, 0, 0
	flush := func() {
		if start > 0 && n > maxLimitLines {
			t.Errorf("%s:%d: the bullet runs %d lines; say the limit in %d and link the story",
				page, start, n, maxLimitLines)
		}
		start, n, blanks = 0, 0, 0
	}
	fenced := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
		}
		switch {
		case !fenced && strings.HasPrefix(line, "- "):
			flush()
			start, n = i+1, 1
		case start == 0:
		case line == "":
			blanks++
		case blanks > 0 && !fenced && !strings.HasPrefix(line, " "):
			flush()
		default:
			n += blanks + 1
			blanks = 0
		}
	}
	flush()
}

// A learning guide ends on what its reader can now do and the command that
// shows it: one "## You can now" section, the last but for "What next", with
// a sh block that runs `go`. A guide that ends on a figure or a link leaves the
// reader to work out what they learned and whether it worked.
func TestGuidesEndOnWhatYouCanDo(t *testing.T) {
	for _, page := range []string{
		"docs/guide/getting-started.md", "docs/guide/operators.md",
		"docs/guide/postgres.md", "docs/guide/web.md", "docs/guide/httpstream.md",
	} {
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		var sections []string
		var body []string
		fenced := false
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "```") {
				fenced = !fenced
			}
			if !fenced && strings.HasPrefix(line, "## ") {
				sections = append(sections, line)
				body = append(body, "")
				continue
			}
			if len(body) > 0 {
				body[len(body)-1] += line + "\n"
			}
		}
		i := slices.Index(sections, "## You can now")
		switch {
		case i < 0:
			t.Errorf("%s: no \"## You can now\" section", page)
			continue
		case slices.Index(sections[i+1:], "## You can now") >= 0:
			t.Errorf("%s: two \"## You can now\" sections", page)
		case i != len(sections)-1 && sections[len(sections)-1] != "## What next" || i < len(sections)-2:
			t.Errorf("%s: \"## You can now\" is followed by %v; it closes the guide", page, sections[i+1:])
		}
		if !strings.Contains(body[i], "```sh\ngo ") {
			t.Errorf("%s: \"## You can now\" has no sh block starting with a go command", page)
		}
	}
}

// Every guide explains at least one term for a beginner: in a box of its
// own, "> **In plain words…", or inline, "In plain words:", the form the
// limits page uses in each of its entries. One name for the box, in every
// document: a second name is a reader wondering whether it means something
// else.
func TestEveryGuideHasAPlainWordsBox(t *testing.T) {
	guides, err := filepath.Glob("docs/guide/*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range guides {
		b, err := os.ReadFile(g) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "\n> **In plain words") && !strings.Contains(string(b), "In plain words:") {
			t.Errorf("%s: no \"> **In plain words\" box and no \"In plain words:\"", g)
		}
	}
	for _, f := range markdownFiles(t) {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "In plain terms"); n > 0 {
			t.Errorf("%s: %d boxes named \"In plain terms\"; the name is \"In plain words\"", f, n)
		}
	}
}

// maxRecordParagraph is the longest paragraph a decision record may hold.
const maxRecordParagraph = 14

// A decision record is read one idea at a time: no paragraph — the lines
// between two blank ones, a list without blank lines between its items
// counting as one — runs past fourteen lines outside code blocks.
func TestDecisionRecordParagraphsAreShort(t *testing.T) {
	records, err := filepath.Glob("docs/design/adr/[0-9][0-9][0-9][0-9]-*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range records {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		start, n, fenced := 0, 0, false
		for i, line := range append(strings.Split(string(b), "\n"), "") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
				n = 0
				continue
			}
			if fenced {
				continue
			}
			if strings.TrimSpace(line) != "" {
				if n == 0 {
					start = i + 1
				}
				n++
				continue
			}
			if n > maxRecordParagraph {
				t.Errorf("%s:%d: a paragraph of %d lines; one idea per paragraph", f, start, n)
			}
			n = 0
		}
	}
}

// maxRecordSection is how long a record's Decision or Rationale may run
// without a subheading.
const maxRecordSection = 60

// Past sixty lines a Decision or a Rationale is several subjects, and a
// reader who came for one of them needs its heading to find it: a longer
// section holds at least one `###`.
func TestDecisionRecordLongSectionsHaveSubheadings(t *testing.T) {
	records, err := filepath.Glob("docs/design/adr/[0-9][0-9][0-9][0-9]-*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range records {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		section, n, sub := "", 0, false
		check := func() {
			if (section == "Decision" || section == "Rationale") && n > maxRecordSection && !sub {
				t.Errorf("%s: the %s runs %d lines without a ### subheading", f, section, n)
			}
		}
		for line := range strings.Lines(string(b)) {
			switch {
			case strings.HasPrefix(line, "## "):
				check()
				section, n, sub = strings.TrimSpace(line[3:]), 0, false
			case strings.HasPrefix(line, "### "):
				sub = true
			default:
				n++
			}
		}
		check()
	}
}

// maxQuoteLines is the longest run of quotation the architecture may hold
// without a heading: past it, several subjects run together in one aside and
// a reader cannot find the one they came for.
const maxQuoteLines = 40

// The architecture quotes what the implementation learned, under the decision
// it revised. No run of quoted lines — blank ">" lines included — goes past
// forty: a longer one is a journal, and its subjects get headings.
func TestArchitectureQuotesAreShort(t *testing.T) {
	const page = "docs/design/architecture.md"
	b, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	start, n := 0, 0
	for i, line := range append(strings.Split(string(b), "\n"), "") {
		if strings.HasPrefix(line, ">") {
			if n == 0 {
				start = i + 1
			}
			n++
			continue
		}
		if n > maxQuoteLines {
			t.Errorf("%s:%d: %d quoted lines in a row; give their subjects headings", page, start, n)
		}
		n = 0
	}
}

// maxParagraphLines is the longest paragraph of prose a guide or an entry
// document may hold. Past it a paragraph carries eight or more things at
// once, and a beginner the guides are written for loses the thread; it is
// cut where its subject changes, or becomes a list.
const maxParagraphLines = 18

var numbered = regexp.MustCompile(`^\d+\. `)

// guidePages are the guides and the reference pages they hand their tables
// of settings to: the documents a reader of the guides reads.
func guidePages(t *testing.T) []string {
	t.Helper()
	var pages []string
	for _, dir := range []string{"docs/guide", "docs/reference"} {
		p, err := filepath.Glob(dir + "/*.md")
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, p...)
	}
	return pages
}

// maxGuideTableRows is the longest table a guide carries, header and rule
// included; a longer one is reference and lives in docs/reference.
const maxGuideTableRows = 6

// longGuideTables are the guide tables allowed past maxGuideTableRows, each
// a summary a beginner reads before anything else, keyed by file and the
// heading of the section that holds it.
var longGuideTables = map[string]string{
	"docs/guide/deployments.md At a glance":                              "what is supported, the page's first answer",
	"docs/guide/operators.md One question: what does it keep in memory?": "the one table the operators are placed by",
}

// A guide teaches and the reference answers: a table of more than six lines
// in a guide is a list of settings or types the beginner reads across to
// reach the next paragraph, and it lives in docs/reference, one click away
// and announced (docs/README.md, "I am looking for a setting").
func TestGuideTablesAreShort(t *testing.T) {
	guides, err := filepath.Glob("docs/guide/*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range guides {
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		heading, start, n := "", 0, 0
		flush := func() {
			if _, ok := longGuideTables[page+" "+heading]; n > maxGuideTableRows && !ok {
				t.Errorf("%s:%d: a table of %d lines under %q; move it to docs/reference and link it", page, start, n, heading)
			}
			n = 0
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "#") {
				heading = strings.TrimSpace(strings.TrimLeft(line, "#"))
			}
			if !strings.HasPrefix(line, "|") {
				flush()
				continue
			}
			if n == 0 {
				start = i + 1
			}
			n++
		}
		flush()
	}
}

// Every paragraph of prose in the README, CONTRIBUTING, the guides and the
// architecture runs maxParagraphLines lines at most. Code blocks and tables
// do not count; a list item counts as a paragraph of its own, from its
// marker; a quoted box counts without its "> ".
func TestProseParagraphsAreShort(t *testing.T) {
	guides := guidePages(t)
	for _, page := range append(guides, "README.md", "CONTRIBUTING.md", "docs/design/architecture.md", "docs/benchmarks.md") {
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		start, n, fenced := 0, 0, false
		flush := func() {
			if n > maxParagraphLines {
				t.Errorf("%s:%d: a paragraph of %d lines; cut it where its subject changes (at most %d)",
					page, start, n, maxParagraphLines)
			}
			n = 0
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "```") {
				fenced = !fenced
				flush()
				continue
			}
			if fenced {
				continue
			}
			text := strings.TrimPrefix(strings.TrimPrefix(line, ">"), " ")
			if strings.TrimSpace(text) == "" || strings.HasPrefix(text, "- ") || numbered.MatchString(text) || strings.HasPrefix(text, "|") {
				flush()
				if strings.HasPrefix(text, "- ") || numbered.MatchString(text) {
					start, n = i+1, 1
				}
				continue
			}
			if n == 0 {
				start = i + 1
			}
			n++
		}
		flush()
	}
}

// The documentation counts the interop matrix in words a reader trusts
// without checking: "31 peer-directions", "seventeen interop peers". The
// count is interop/expected-results.json's — one key per implementation, one
// side under it per direction — and a peer added to or dropped from the
// record moves it. Every count of peer-directions, interop peers or interop
// implementations in the README and docs/ is the record's; "at least two
// interop peers" is a threshold, not a count, and is not read.
func TestInteropCountsMatchTheRecord(t *testing.T) {
	b, err := os.ReadFile("interop/expected-results.json")
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]map[string]json.RawMessage
	if err := json.Unmarshal(b, &record); err != nil {
		t.Fatal(err)
	}
	peers, directions := len(record), 0
	for _, sides := range record {
		directions += len(sides)
	}
	if peers == 0 || directions == 0 {
		t.Fatal("interop/expected-results.json records no implementation")
	}
	pages := []string{"README.md"}
	err = filepath.WalkDir("docs", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
			pages = append(pages, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	count := regexp.MustCompile(`(?i)(at (?:least|most) )?\b([0-9]+|[a-z]+(?:-[a-z]+)?)[ \n]+(peer[- \n]directions|interop[ \n]+(?:peers|implementations))\b`)
	for _, page := range pages {
		text, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range count.FindAllSubmatchIndex(text, -1) {
			if m[2] >= 0 {
				continue
			}
			n, ok := countWord(string(text[m[4]:m[5]]))
			if !ok {
				continue
			}
			noun := strings.ToLower(string(text[m[6]:m[7]]))
			want := peers
			if strings.HasSuffix(noun, "directions") {
				want = directions
			}
			if n != want {
				line := 1 + strings.Count(string(text[:m[0]]), "\n")
				t.Errorf("%s:%d: %q: interop/expected-results.json records %d", page, line, text[m[0]:m[1]], want)
			}
		}
	}
}

// countWord reads a count written in digits or in English words up to
// ninety-nine; ok is false for any other word.
func countWord(s string) (n int, ok bool) {
	if v, err := strconv.Atoi(s); err == nil {
		return v, true
	}
	units := []string{
		"", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
		"ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
	}
	tens := []string{"", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"}
	s = strings.ToLower(s)
	ten, unit, _ := strings.Cut(s, "-")
	if i := slices.Index(tens, ten); i >= 2 {
		if unit == "" {
			return i * 10, true
		}
		if j := slices.Index(units, unit); j >= 1 && j <= 9 {
			return i*10 + j, true
		}
		return 0, false
	}
	if i := slices.Index(units, s); i >= 1 {
		return i, true
	}
	return 0, false
}

// declared reports the exported top-level names of the package in dir, its
// test files left out: functions, methods, types, variables and constants
// declared one to a line.
func declared(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	decl := regexp.MustCompile(`(?m)^(?:func(?: \([^)]*\))?|type|var|const) ([A-Z]\w*)`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range decl.FindAllStringSubmatch(string(b), -1) {
			names = append(names, m[1])
		}
	}
	return names
}

// mentioned reports the files of the package in dir, its tests and its
// static header tables left out, that hold one of words as a string
// literal, case aside. The HPACK and QPACK tables name every common field;
// naming is not reading.
func mentioned(t *testing.T, dir string, words ...string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "_static.go") {
			continue
		}
		src, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(src))
		for _, w := range words {
			if strings.Contains(lower, `"`+w+`"`) {
				found = append(found, f+": "+w)
			}
		}
	}
	return found
}

// The limits page, the PostgreSQL guide and the README say what is absent,
// and a limit of that kind is true only as long as nobody adds the thing:
// each absence below is tied to the sentence that states it and to the code
// that would make it false. A sentence that leaves the page takes its check
// with it; a symbol that arrives turns the check red, and the page changes
// with it.
func TestLimitsAbsencesHold(t *testing.T) {
	const limits, postgres, readme = "docs/guide/limits.md", "docs/guide/postgres.md", "README.md"
	pages := map[string]string{limits: "", postgres: "", readme: ""}
	for f := range pages {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		pages[f] = strings.Join(strings.Fields(string(b)), " ")
	}
	named := func(dir string, keep func(string) bool) []string {
		return slices.DeleteFunc(declared(t, dir), func(n string) bool { return !keep(n) })
	}
	poolSettings := func() []string {
		return named("database/postgres", func(n string) bool {
			return strings.Contains(n, "Lifetime") || strings.Contains(n, "Health") || strings.HasPrefix(n, "MaxIdle")
		})
	}
	copyOut := func() []string {
		return named("database/postgres", func(n string) bool {
			return strings.HasPrefix(n, "CopyTo") || strings.HasPrefix(n, "CopyOut")
		})
	}
	for _, a := range []struct {
		page    string
		says    string
		present func() []string
	}{
		{limits, "No `Sort`, `GroupBy` or `Materialize`", func() []string {
			return named(".", func(n string) bool { return n == "Sort" || n == "GroupBy" || n == "Materialize" })
		}},
		{limits, "No `Buffer`", func() []string {
			isBuffer := func(n string) bool { return n == "Buffer" }
			return append(named(".", isBuffer), named("parallel", isBuffer)...)
		}},
		{limits, "A fixed pool, without settings", poolSettings},
		{limits, "No COPY TO STDOUT", copyOut},
		{limits, "No HTTP compression", func() []string {
			var found []string
			for _, dir := range []string{"web", "web/stream", "net/httpstream"} {
				out, err := exec.Command("go", "list", "-f", `{{join .Imports " "}}`, "./"+dir).Output() //nolint:gosec // G204: a repository path, not input
				if err != nil {
					t.Fatalf("go list ./%s: %v", dir, err)
				}
				for _, imp := range strings.Fields(string(out)) {
					if strings.HasPrefix(imp, "compress/") {
						found = append(found, dir+": "+imp)
					}
				}
			}
			return found
		}},
		{limits, "Neither the transport nor `web/stream` reads the `If-*` fields", func() []string {
			ifs := []string{"if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "if-range"}
			return append(mentioned(t, "net/httpstream", ifs...), mentioned(t, "web/stream", ifs...)...)
		}},
		{postgres, "No pool settings", poolSettings},
		{postgres, "No `COPY ... TO STDOUT`", copyOut},
		{readme, "Three servers and two file formats", func() []string {
			var others []string
			for _, pattern := range []string{"database/*", "messaging/*", "encoding/*"} {
				dirs, err := filepath.Glob(pattern)
				if err != nil {
					t.Fatal(err)
				}
				others = append(others, dirs...)
			}
			return slices.DeleteFunc(others, func(d string) bool {
				return slices.Contains([]string{
					"database/postgres", "database/redis", "messaging/nats",
					"encoding/csvstream", "encoding/jsonl",
				}, filepath.ToSlash(d))
			})
		}},
	} {
		if !strings.Contains(pages[a.page], a.says) {
			t.Errorf("%s no longer says %q: drop its check here, or put the sentence back", a.page, a.says)
			continue
		}
		if found := a.present(); len(found) > 0 {
			t.Errorf("%s says %q, and the tree has %v: the page or the code is wrong", a.page, a.says, found)
		}
	}
	// The other way round: what a page once denied and the tree now has.
	for _, d := range []struct {
		denial *regexp.Regexp
		dir    string
		symbol string
	}{
		{regexp.MustCompile(`(?i)no connection pool`), "database/postgres", "NewPool"},
		{regexp.MustCompile(`(?i)\bno (ranges|composites)`), "database/postgres/pgtype", "RangeCodec"},
	} {
		if !slices.Contains(declared(t, d.dir), d.symbol) {
			continue
		}
		for f, page := range pages {
			if said := d.denial.FindString(page); said != "" {
				t.Errorf("%s says %q, and %s has %s", f, said, d.dir, d.symbol)
			}
		}
	}
}

// maxGlossaryGroup is how many terms one group of the glossary may hold: a
// reader scans a dozen, not fifty.
const maxGlossaryGroup = 12

// The glossary is read by scanning, so it is cut into groups under their own
// headings, a dozen terms at most each, every group one unbroken list; and a
// term is defined once — two entries for one word, the second added later
// and saying something else, is how "Source" came to mean two things.
func TestGlossaryGroupsAreShortAndTermsDefinedOnce(t *testing.T) {
	b, err := os.ReadFile("docs/glossary.md")
	if err != nil {
		t.Fatal(err)
	}
	entry := regexp.MustCompile(`^- \*\*([^*]+)\*\*`)
	seen := map[string]int{}
	group, count, blank, entries := "", 0, false, 0
	for i, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			group, count, blank = line[3:], 0, false
		case line == "":
			blank = count > 0
		case entry.MatchString(line):
			if group == "" {
				t.Errorf("glossary.md:%d: a term before any group heading", i+1)
			}
			if blank {
				t.Errorf("glossary.md:%d: a blank line splits the group %q", i+1, group)
			}
			count++
			if count == maxGlossaryGroup+1 {
				t.Errorf("glossary.md: the group %q holds more than %d terms", group, maxGlossaryGroup)
			}
			// The first word names the term: "Source, sink…" and "Source"
			// are one term.
			term := strings.ToLower(strings.FieldsFunc(entry.FindStringSubmatch(line)[1], func(r rune) bool {
				return r == ' ' || r == ',' || r == '/' || r == '('
			})[0])
			if prev, ok := seen[term]; ok {
				t.Errorf("glossary.md:%d: %q is defined again (first at line %d)", i+1, term, prev)
			}
			seen[term] = i + 1
			entries++
		}
	}
	if entries < 40 {
		t.Fatalf("read %d terms; the glossary's shape changed", entries)
	}
}

// An "In plain words" box glosses a term in bold — "A **parser** (the code
// that…)", "its **SQLSTATE** — PostgreSQL's…" — for the reader of that
// page. A term the other pages use too belongs in the glossary every guide
// sends its reader to, or the second page's reader never meets the gloss.
func TestBoxedTermsUsedElsewhereAreInTheGlossary(t *testing.T) {
	glossary, err := os.ReadFile("docs/glossary.md")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("docs/*/*.md")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	files = append(append(files, more...), "README.md", "CONTRIBUTING.md")
	files = slices.DeleteFunc(files, func(f string) bool { return f == "docs/glossary.md" })
	text := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		text[f] = strings.ToLower(string(b))
	}
	// Emphasis that happens to precede an aside, not a term being glossed.
	emphasis := map[string]bool{"cancelled": true, "cause": true}
	glossed := regexp.MustCompile(`\*\*([^*]+)\*\* (?:\(|— )`)
	for _, f := range files {
		for line := range strings.SplitSeq(text[f], "\n") {
			if !strings.HasPrefix(line, ">") {
				continue
			}
			for _, m := range glossed.FindAllStringSubmatch(line, -1) {
				term := m[1]
				if strings.HasPrefix(term, "in plain words") || emphasis[term] {
					continue
				}
				used := 0
				for _, other := range files {
					if regexp.MustCompile(`\b` + regexp.QuoteMeta(term) + `\b`).MatchString(text[other]) {
						used++
					}
				}
				if used > 1 && !strings.Contains(strings.ToLower(string(glossary)), "**"+term) {
					t.Errorf("%s glosses **%s** in a box, %d pages use it, and the glossary does not define it", f, term, used)
				}
			}
		}
	}
}
