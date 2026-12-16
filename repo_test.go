package sluice_test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	godoc "go/doc"
	"go/doc/comment"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// scopes is the closed list a commit's scope, an ADR's theme and an issue's
// component are drawn from. CONTRIBUTING.md and the issue template repeat it
// for readers; TestScopeListIsRepeatedVerbatim keeps the copies honest.
var scopes = []string{
	"core", "join", "window", "parallel", "distinct", "postgres", "encoding", "redis", "nats", "quic",
	"httpstream", "web", "gateway", "diagnostics", "phase", "bench", "docs", "ci",
	"devcontainer", "audit",
}

func TestScopeListIsRepeatedVerbatim(t *testing.T) {
	for _, f := range []string{"CONTRIBUTING.md", ".github/ISSUE_TEMPLATE/bug.yml"} {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range scopes {
			if !bytes.Contains(b, []byte(s)) {
				t.Errorf("%s does not list the scope %q", f, s)
			}
		}
	}
}

// Markdown documents meant for readers. The links between them are checked
// as a reader would follow them: a relative path must exist, and a fragment
// must name a heading of the target, slugged the way GitHub renders it.
func markdownFiles(t *testing.T) []string {
	t.Helper()
	out := []string{"README.md", "CONTRIBUTING.md", "SECURITY.md"}
	err := filepath.WalkDir("docs", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
			out = append(out, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// linkedPages is markdownFiles plus the pages a reader reaches outside docs/:
// the changelog, the code of conduct, the nested modules' READMEs and the
// pull request template. Their links are checked like the others; they are
// not documentation, so the tests that ask whether something is documented
// do not read them.
func linkedPages(t *testing.T) []string {
	t.Helper()
	// llms.txt is the plain-text index at the root that code assistants look
	// for; its links are Markdown and resolve like the pages'.
	out := append(markdownFiles(t), "CHANGELOG.md", "CODE_OF_CONDUCT.md", "llms.txt")
	for _, dir := range []string{"benchmarks", "comparison", "interop", ".github"} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			// A contender's installed packages (node_modules, ignored by
			// git) carry their own READMEs, which are not this repository's.
			if err == nil && d.IsDir() && d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
				out = append(out, p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// slug renders a heading as GitHub does: lowercased, punctuation dropped,
// spaces to hyphens, a numeric suffix for repeats.
func headingSlugs(content string) map[string]bool {
	seen := map[string]int{}
	out := map[string]bool{}
	inFence := false
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(line, "#") {
			continue
		}
		text := strings.TrimLeft(line, "#")
		if !strings.HasPrefix(text, " ") {
			continue
		}
		s := slugOf(text)
		n := seen[s]
		seen[s] = n + 1
		if n > 0 {
			s = s + "-" + string(rune('0'+n))
		}
		out[s] = true
	}
	return out
}

// slugOf is the slug of one heading's text, before any suffix for repeats.
func slugOf(text string) string {
	text = strings.TrimSpace(text)
	text = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`).ReplaceAllString(text, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(text) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

var linkRE = regexp.MustCompile(`\]\(([^)\s]+)\)`)

func TestDocumentationLinksResolve(t *testing.T) {
	slugs := map[string]map[string]bool{}
	for _, f := range linkedPages(t) {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		slugs[filepath.Clean(f)] = headingSlugs(string(b))
	}
	for _, f := range linkedPages(t) {
		b, _ := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		inFence := false
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "```") {
				inFence = !inFence
			}
			if inFence {
				continue
			}
			for _, m := range linkRE.FindAllStringSubmatch(line, -1) {
				target := m[1]
				if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				path, frag, _ := strings.Cut(target, "#")
				dest := filepath.Clean(f)
				if path != "" {
					dest = filepath.Clean(filepath.Join(filepath.Dir(f), path))
					if _, err := os.Stat(dest); err != nil {
						t.Errorf("%s:%d: link to %q: %v", f, i+1, target, err)
						continue
					}
				}
				if frag == "" {
					continue
				}
				heads, ok := slugs[dest]
				if !ok {
					continue // a fragment into a non-markdown file or a directory
				}
				if !heads[frag] {
					t.Errorf("%s:%d: no heading %q in %s", f, i+1, frag, dest)
				}
			}
		}
	}
}

// titleRef is a page named and then one of its titles quoted, in one
// sentence: `docs/README.md, "Security — verifiable properties"` or
// `docs/README.md ("I want to connect another system")`.
var titleRef = regexp.MustCompile(`([\w./-]+\.md)\)?[^".]{0,40}?["“]([A-Z][^"”]{2,80})["”]`)

// A sentence that sends the reader to a page by one of its titles is a link
// no tool follows: the page is renamed or the section retitled, and the
// sentence still reads as if it pointed somewhere. The quoted title must be a
// heading of the page or the text of one of its links — an index such as
// docs/README.md reaches a section through a link named after it. The issue
// templates are read too, since they cite the index the same way.
func TestReferencesByTitleResolve(t *testing.T) {
	templates, err := filepath.Glob(".github/ISSUE_TEMPLATE/*.yml")
	if err != nil {
		t.Fatal(err)
	}
	linkText := regexp.MustCompile(`\[([^\]]+)\]\(`)
	titles := map[string]map[string]bool{}
	titlesOf := func(page string) (map[string]bool, bool) {
		if ts, ok := titles[page]; ok {
			return ts, true
		}
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			return nil, false
		}
		ts := map[string]bool{}
		for line := range strings.SplitSeq(string(b), "\n") {
			if h := strings.TrimLeft(line, "#"); h != line && strings.HasPrefix(h, " ") {
				ts[strings.TrimSpace(h)] = true
			}
			for _, m := range linkText.FindAllStringSubmatch(line, -1) {
				ts[m[1]] = true
			}
		}
		titles[page] = ts
		return ts, true
	}
	var refs int
	for _, f := range append(linkedPages(t), templates...) {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		// A sentence may wrap: the page and the title are looked for in the
		// text with each line break and its indentation read as one space.
		lines := strings.Split(string(b), "\n")
		var text strings.Builder
		starts := make([]int, len(lines))
		for i, line := range lines {
			starts[i] = text.Len()
			text.WriteString(strings.TrimSpace(line))
			text.WriteByte(' ')
		}
		for _, m := range titleRef.FindAllStringSubmatchIndex(text.String(), -1) {
			page := text.String()[m[2]:m[3]]
			title := text.String()[m[4]:m[5]]
			line, _ := slices.BinarySearch(starts, m[0]+1)
			dest := filepath.Clean(filepath.Join(filepath.Dir(f), page))
			ts, ok := titlesOf(dest)
			if !ok {
				dest = filepath.Clean(page) // written from the repository root
				if ts, ok = titlesOf(dest); !ok {
					continue // a file name in passing, not a page of this tree
				}
			}
			refs++
			if !ts[title] {
				t.Errorf("%s:%d: %q is neither a heading nor a link of %s", f, line, title, dest)
			}
		}
	}
	t.Logf("%d references by title", refs)
}

// Every decision record has the same header, so the index of decisions can
// be built from the files and a reader always finds the date and the theme
// in the same place. The history of a decision is its git log, so a record
// is revised in place: no "superseded" status exists.
func TestDecisionRecordsShareOneHeader(t *testing.T) {
	files, err := filepath.Glob("docs/design/adr/[0-9][0-9][0-9][0-9]-*.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no decision records found")
	}
	title := regexp.MustCompile(`^# ADR (\d{4}) — .+`)
	date := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)
	for i, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		m := title.FindStringSubmatch(lines[0])
		if m == nil {
			t.Errorf("%s: first line %q is not `# ADR NNNN — title`", f, lines[0])
			continue
		}
		if want := filepath.Base(f)[:4]; m[1] != want {
			t.Errorf("%s: title numbers the record %s", f, m[1])
		}
		if want := i + 1; int(m[1][0]-'0')*1000+int(m[1][1]-'0')*100+int(m[1][2]-'0')*10+int(m[1][3]-'0') != want {
			t.Errorf("%s: records are numbered contiguously from 0001; expected %04d", f, want)
		}
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		var created, theme bool
		var sections []string
		for sc.Scan() {
			l := sc.Text()
			switch {
			case strings.HasPrefix(l, "- **Created:** "):
				created = date.MatchString(strings.TrimPrefix(l, "- **Created:** "))
			case strings.HasPrefix(l, "- **Revised:** "):
				// "—" says the record was never revised.
				if r := strings.TrimPrefix(l, "- **Revised:** "); r != "—" && !date.MatchString(r) {
					t.Errorf("%s: a revision is dated YYYY-MM-DD: %q", f, l)
				}
				// The header says when, not what: past 300 characters it
				// is a changelog nobody reads, and the record's history is
				// its git log (adr/README.md).
				if len(l) > 300 {
					t.Errorf("%s: the Revised line runs %d characters, 300 at most; keep the last revision and count the others", f, len(l))
				}
			case strings.HasPrefix(l, "- **Theme:** "):
				th := strings.TrimPrefix(l, "- **Theme:** ")
				theme = slices.Contains(scopes, th)
				if !theme {
					t.Errorf("%s: theme %q is not in the closed list", f, th)
				}
			case strings.HasPrefix(l, "## "):
				sections = append(sections, strings.TrimPrefix(l, "## "))
			}
		}
		if !created {
			t.Errorf("%s: no `- **Created:** YYYY-MM-DD` line", f)
		}
		if !theme {
			t.Errorf("%s: no `- **Theme:**` line", f)
		}
		if want := []string{"Problem", "Decision", "Rationale"}; !slices.Equal(sections, want) {
			t.Errorf("%s: sections are %v, want %v", f, sections, want)
		}
		if bytes.Contains(bytes.ToLower(b), []byte("superseded")) {
			t.Errorf("%s: a record is revised in place, never superseded", f)
		}
	}
}

// A record revised in place says when: its header's last date — Created or
// the last Revised — is no older than the last commit that changed its
// Decision or its Rationale. The header is what a reader dates the decision
// by, and ADR 0008's stopped a day before two commits changed what it
// decides. Problem, the header and the title may change without a date.
// Read from the history, so a shallow clone skips.
func TestDecisionRecordsDateTheirLastRevision(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if shallow, err := exec.Command("git", "rev-parse", "--is-shallow-repository").Output(); err != nil || strings.TrimSpace(string(shallow)) != "false" {
		t.Skip("needs the full history")
	}
	files, err := filepath.Glob("docs/design/adr/[0-9][0-9][0-9][0-9]-*.md")
	if err != nil {
		t.Fatal(err)
	}
	date := regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		var dated string
		for l := range strings.SplitSeq(string(b), "\n") {
			if strings.HasPrefix(l, "- **Created:** ") || strings.HasPrefix(l, "- **Revised:** ") {
				for _, d := range date.FindAllString(l, -1) {
					dated = max(dated, d)
				}
			}
		}
		// The whole file as context, so every changed line is seen under
		// its section's heading; one commit per record, newest first.
		out, err := exec.Command("git", "log", "--no-merges", "--format=\x1e%as", "-p", "-U100000", "--", f).Output() //nolint:gosec // G204: a repository path from a glob, not input
		if err != nil {
			t.Skipf("not a git checkout: %v", err)
		}
		for rec := range strings.SplitSeq(string(out), "\x1e") {
			when, diff, ok := strings.Cut(rec, "\n")
			if !ok {
				continue
			}
			if strings.Contains(diff, "\nnew file mode ") {
				// The commit that brings the record in — the history was
				// imported on 2026-10-09 — is not a revision: Created
				// dates the decision, which may be older than the file.
				break
			}
			section, inHunk, changed := "", false, false
			for l := range strings.SplitSeq(diff, "\n") {
				if strings.HasPrefix(l, "@@") {
					inHunk = true
					continue
				}
				if !inHunk || l == "" {
					continue
				}
				if text := l[1:]; strings.HasPrefix(text, "## ") && l[0] != '-' {
					section = strings.TrimPrefix(text, "## ")
				}
				if (l[0] == '+' || l[0] == '-') && (section == "Decision" || section == "Rationale") {
					changed = true
					break
				}
			}
			if !changed {
				continue
			}
			if when > dated {
				t.Errorf("%s: its Decision or Rationale changed on %s, and its header's last date is %s", f, when, dated)
			}
			break
		}
	}
}

// Every exported name of database/postgres/pgtype is one a reader can find:
// derived from the reference's table of codecs (AppendX and DecodeX for each
// X, and the OID constants of the same types), named in the PostgreSQL guide
// or reference,
// or used outside the package. A codec is the caller's to call, so a consumer
// in the tree is not required of it; a name nothing documents and nothing
// uses is.
//
// The guide states one rule for the OID constants — every type's OIDX has an
// OIDXArray for its array and an XCodec for its Codec — so a type's OID
// constant, documented or used, accounts for those two.
func TestPgtypeNamesAreDocumentedOrUsed(t *testing.T) {
	var guide []byte
	for _, page := range []string{"docs/guide/postgres.md", "docs/reference/postgres.md"} {
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		guide = append(guide, b...)
	}
	documented := map[string]bool{}
	row := regexp.MustCompile("(?m)^\\| `([a-z0-9_]+)`.*\\| `([A-Za-z0-9]+)`[^|]*\\| (?:yes|—|as text) \\|$")
	for _, m := range row.FindAllStringSubmatch(string(guide), -1) {
		for _, x := range regexp.MustCompile("`([A-Z][A-Za-z0-9]*)`").FindAllStringSubmatch(m[0][strings.Index(m[0], m[2])-1:], -1) {
			name := x[1]
			documented["Append"+name], documented["Decode"+name] = true, true
			documented["OID"+name], documented["OID"+name+"Array"] = true, true
		}
	}
	for _, w := range regexp.MustCompile(`\b[A-Z][A-Za-z0-9]*\b`).FindAllString(string(guide), -1) {
		documented[w] = true
	}
	used := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range packageDirs(t) {
		if filepath.ToSlash(dir) == "database/postgres/pgtype" {
			continue
		}
		for _, tests := range []bool{false, true} {
			for _, f := range parseDir(t, fset, dir, tests) {
				ast.Inspect(f, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == "pgtype" {
							used[sel.Sel.Name] = true
						}
					}
					return true
				})
			}
		}
	}
	for _, m := range []map[string]bool{maps.Clone(documented), used} {
		for name := range m {
			if x, ok := strings.CutPrefix(name, "OID"); ok && !strings.HasSuffix(x, "Array") {
				documented[name+"Array"], documented[x+"Codec"] = true, true
			}
		}
	}
	var missing []string
	for _, f := range parseDir(t, fset, "database/postgres/pgtype", false) {
		for _, d := range f.Decls {
			var names []string
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					names = append(names, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						names = append(names, s.Name.Name)
					case *ast.ValueSpec:
						for _, n := range s.Names {
							names = append(names, n.Name)
						}
					}
				}
			}
			for _, n := range names {
				if ast.IsExported(n) && !documented[n] && !used[n] {
					missing = append(missing, n)
				}
			}
		}
	}
	slices.Sort(missing)
	for _, n := range missing {
		t.Errorf("pgtype.%s is neither derived from the guide's table of codecs, named in the PostgreSQL guide, nor used outside the package", n)
	}
}

// The reference's table of codecs gives a rule — AppendX writes a type,
// DecodeX reads it, XCodec is its codec — and, in the row, the name of
// whatever departs from it: BorrowJSON, BitCodec. A name the rule makes or
// the row gives that the package does not have sends the reader to an
// "undefined".
func TestTheCodecTableNamesWhatPgtypeHas(t *testing.T) {
	b, err := os.ReadFile("docs/reference/postgres.md")
	if err != nil {
		t.Fatal(err)
	}
	names := declared(t, "database/postgres/pgtype")
	name := regexp.MustCompile("`([A-Z][A-Za-z0-9]*)`")
	rows := regexp.MustCompile("(?m)^\\| `[^|]*\\|[^|]*\\| (`[^|]*) \\| (?:yes|—|as text) \\|$").FindAllStringSubmatch(string(b), -1)
	if len(rows) < 30 {
		t.Fatalf("%d rows of the table of codecs read, want the thirty or so it has", len(rows))
	}
	for _, r := range rows {
		rule, departs, _ := strings.Cut(r[1], "(")
		var reader, codec bool
		for _, m := range name.FindAllStringSubmatch(departs, -1) {
			if !slices.Contains(names, m[1]) {
				t.Errorf("docs/reference/postgres.md: %s: pgtype has no %s", r[1], m[1])
			}
			reader = reader || strings.HasPrefix(m[1], "Decode") || strings.HasPrefix(m[1], "Borrow")
			codec = codec || strings.HasSuffix(m[1], "Codec")
		}
		for _, m := range name.FindAllStringSubmatch(rule, -1) {
			x := m[1]
			if !slices.Contains(names, "Append"+x) {
				t.Errorf("docs/reference/postgres.md: %s: pgtype has no Append%s", r[1], x)
			}
			if !reader && !slices.Contains(names, "Decode"+x) {
				t.Errorf("docs/reference/postgres.md: %s: pgtype has no Decode%s, and the row does not name what reads the type", r[1], x)
			}
			if !codec && !slices.Contains(names, x+"Codec") {
				t.Errorf("docs/reference/postgres.md: %s: pgtype has no %sCodec, and the row does not name the codec", r[1], x)
			}
		}
	}
}

// adrRuleSince is the last day before a commit that changes a decision
// record had to name it; the history before it is read as it was written.
const adrRuleSince = "2026-10-28"

// adrNamedLater holds the published commits that changed a record without
// naming it, each with the records it changed. History is not rewritten, so
// the commit that adds a line here names the records in its own message,
// and `git log --grep "ADR 0015"` still finds the revision through it.
var adrNamedLater = map[string][]string{
	"cec438de46da81cb7061c4c65d5808c3d96b6547": {"0015"},                 // a /64 bounds a host, not a site
	"c54b3411f6e4d90d9d03bca4914c3612a5fe5302": {"0001", "0004"},         // join.Merge becomes join.MergeJoin
	"22fc38060976c103a43b559edb457110860262ec": {"0015"},                 // the BBR draft cited by its revision
	"cd0041d5ac43f5da13366b6bec8a779e99459ca8": {"0018"},                 // IdleTimeout read by HTTP/3's own idle clock
	"f9c05215c11336a298c0065ae1df0f7b246f933b": {"0015"},                 // MaxConnsPerIP counts the addresses proved
	"57431e70c9cf136a989bab295ec5e2517e0d7283": {"0008", "0015", "0017"}, // Rationale under subheadings, nothing decided anew
}

// unnamedADRChanges lists, for the git repository at dir, every commit after
// adrRuleSince that changes a line of a decision record's Decision or
// Rationale without naming that record — "ADR 0007" or "adr/0007" — in its
// message. A record's first commit brings it in and is not a change.
func unnamedADRChanges(dir string) ([]string, error) {
	out, err := exec.Command("git", "-C", dir, "log", "--no-merges", "--format=%x1e%h%x00%as%x00%B%x00", "-p", "-U100000", "--", "docs/design/adr/").Output() //nolint:gosec // G204: a repository path, not input
	if err != nil {
		return nil, err
	}
	var faults []string
	for rec := range strings.SplitSeq(string(out), "\x1e") {
		parts := strings.SplitN(rec, "\x00", 4)
		if len(parts) < 4 || parts[1] <= adrRuleSince {
			continue
		}
		hash, msg, diff := parts[0], parts[2], parts[3]
		for _, n := range adrRecordsChanged(diff) {
			if slices.Contains(namedLater(hash), n) || namesADR(msg, n) {
				continue
			}
			faults = append(faults, fmt.Sprintf("%s changes ADR %s's Decision or Rationale and does not name it", hash, n))
		}
	}
	slices.Sort(faults)
	return faults, nil
}

// stagedUnnamedADRChanges is unnamedADRChanges for the commit being made:
// the records whose Decision or Rationale the staged changes of the
// repository at dir change and that msg, its message, does not name.
func stagedUnnamedADRChanges(dir, msg string) ([]string, error) {
	out, err := exec.Command("git", "-C", dir, "diff", "--cached", "-U100000", "--", "docs/design/adr/").Output() //nolint:gosec // G204: a repository path, not input
	if err != nil {
		return nil, err
	}
	var faults []string
	for _, n := range adrRecordsChanged(string(out)) {
		if !namesADR(msg, n) {
			faults = append(faults, fmt.Sprintf("the staged changes change ADR %s's Decision or Rationale and the message does not name it", n))
		}
	}
	return faults, nil
}

// adrRecordsChanged reads a diff of docs/design/adr/ taken with the whole
// file as context (-U100000), so that every changed line sits under its
// section's heading, and returns, sorted, the records whose Decision or
// Rationale it changes. A record the diff brings in is not a change.
func adrRecordsChanged(diff string) []string {
	record := regexp.MustCompile(`^diff --git a/\S*docs/design/adr/(\d{4})-\S+ b/`)
	num, fresh, section, inHunk := "", false, "", false
	changed := map[string]bool{}
	for l := range strings.SplitSeq(diff, "\n") {
		if m := record.FindStringSubmatch(l); m != nil {
			num, fresh, section, inHunk = m[1], false, "", false
			continue
		}
		if num == "" || fresh {
			continue
		}
		switch {
		case strings.HasPrefix(l, "new file mode "):
			fresh = true
			continue
		case strings.HasPrefix(l, "@@"):
			inHunk = true
			continue
		case !inHunk || l == "":
			continue
		}
		if text := l[1:]; strings.HasPrefix(text, "## ") && l[0] != '-' {
			section = strings.TrimPrefix(text, "## ")
		}
		if (l[0] == '+' || l[0] == '-') && (section == "Decision" || section == "Rationale") {
			changed[num] = true
		}
	}
	return slices.Sorted(maps.Keys(changed))
}

// namesADR reports whether a commit message names record n, as "ADR 0007"
// or "adr/0007".
func namesADR(msg, n string) bool {
	return strings.Contains(msg, "ADR "+n) || strings.Contains(msg, "adr/"+n)
}

// namedLater is the records adrNamedLater names for an abbreviated hash.
func namedLater(hash string) []string {
	for full, n := range adrNamedLater {
		if strings.HasPrefix(full, hash) {
			return n
		}
	}
	return nil
}

// A commit that changes what a decision record decides, or why, names the
// record in its message, so that `git log --grep "ADR 0015"` finds every
// revision of it. Read from the history, so a shallow clone skips.
func TestCommitsNameTheDecisionRecordTheyChange(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if shallow, err := exec.Command("git", "rev-parse", "--is-shallow-repository").Output(); err != nil || strings.TrimSpace(string(shallow)) != "false" {
		t.Skip("needs the full history")
	}
	faults, err := unnamedADRChanges(".")
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	for _, f := range faults {
		t.Error(f)
	}
}

// The same rule before the commit exists: a pre-commit hook passes the
// message it is about to commit in SLUICE_COMMIT_MESSAGE, and the staged
// changes are read against it. The history check above sees a fault only
// once it is committed, and a published commit is not rewritten.
func TestStagedChangesNameTheDecisionRecordTheyChange(t *testing.T) {
	msg, ok := os.LookupEnv("SLUICE_COMMIT_MESSAGE")
	if !ok {
		t.Skip("no commit in progress: SLUICE_COMMIT_MESSAGE is unset")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	faults, err := stagedUnnamedADRChanges(".", msg)
	if err != nil {
		t.Fatalf("reading the staged changes: %v", err)
	}
	for _, f := range faults {
		t.Error(f)
	}
}

// The reading above, on a repository made for it: a record brought in, a
// Decision changed without naming it, then changed again naming it, and a
// Problem changed without naming it, which is no revision of the decision.
func TestUnnamedADRChangesAreFound(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	git := func(date string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"}, args...)...) //nolint:gosec // G204: fixed arguments
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+date+"T12:00:00Z", "GIT_COMMITTER_DATE="+date+"T12:00:00Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(problem, decision string) {
		t.Helper()
		p := filepath.Join(dir, "docs", "design", "adr", "0007-x.md")
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		body := "# ADR 0007\n\n## Problem\n\n" + problem + "\n\n## Decision\n\n" + decision + "\n\n## Rationale\n\nBecause.\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("2026-11-01", "init", "-q")
	write("A problem.", "First.")
	git("2026-11-01", "add", "-A")
	git("2026-11-01", "commit", "-q", "-m", "docs: a record")
	write("A problem.", "Second.")
	git("2026-11-02", "commit", "-q", "-a", "-m", "docs: a quiet change")
	write("A problem.", "Third.")
	git("2026-11-03", "commit", "-q", "-a", "-m", "docs: ADR 0007 decides the third")
	write("Another problem.", "Third.")
	git("2026-11-04", "commit", "-q", "-a", "-m", "docs: the problem reworded")

	faults, err := unnamedADRChanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(faults) != 1 || !strings.Contains(faults[0], "ADR 0007") {
		t.Fatalf("faults = %q, want one, for the quiet change", faults)
	}

	// Staged and not yet committed: a Rationale change is found against a
	// message that does not name the record, and passes one that does; a
	// Problem change passes either.
	stagedFaults := func(msg string) []string {
		t.Helper()
		f, err := stagedUnnamedADRChanges(dir, msg)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	write("Another problem, staged.", "Third.")
	git("2026-11-05", "add", "-A")
	if f := stagedFaults("docs: a quiet change"); len(f) != 0 {
		t.Fatalf("a staged Problem change: faults = %q, want none", f)
	}
	p := filepath.Join(dir, "docs", "design", "adr", "0007-x.md")
	body, err := os.ReadFile(p) //nolint:gosec // G304: a file of the test's own repository
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(body), "Because.", "Because of the staged reason.", 1)), 0o600); err != nil { //nolint:gosec // G703: a file of the test's own repository
		t.Fatal(err)
	}
	git("2026-11-05", "add", "-A")
	if f := stagedFaults("docs: a quiet change"); len(f) != 1 || !strings.Contains(f[0], "ADR 0007") {
		t.Fatalf("a staged Rationale change: faults = %q, want one naming ADR 0007", f)
	}
	if f := stagedFaults("docs: ADR 0007 gives its reason anew"); len(f) != 0 {
		t.Fatalf("a staged Rationale change named in the message: faults = %q, want none", f)
	}
}

// scripts/check-hygiene.sh refuses the identifier of a private note in its
// compact form and in the forms whose date keeps its dashes, which passed it
// unseen before. Each identifier is played alone in a throwaway repository
// holding a copy of the script, with a clean file as the control. The
// identifiers are assembled here so that this file does not cite one.
func TestHygieneRefusesPrivateNoteIdentifiers(t *testing.T) {
	for _, tool := range []string{"git", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	script, err := os.ReadFile(filepath.Join("scripts", "check-hygiene.sh"))
	if err != nil {
		t.Fatal(err)
	}
	runIn := func(name, line string) (string, bool) {
		t.Helper()
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts", "check-hygiene.sh"), script, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own repository
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("package note\n\n// "+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"update-index", "--chmod=+x", "scripts/check-hygiene.sh"}} {
			if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed arguments
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		out, err := exec.Command("sh", filepath.Join(dir, "scripts", "check-hygiene.sh")).CombinedOutput() //nolint:gosec // G204: a file of the test's own repository
		return string(out), err == nil
	}
	run := func(line string) (string, bool) { t.Helper(); return runIn("note.go", line) }
	if out, ok := run("A plain comment."); !ok {
		t.Fatalf("a clean repository is refused:\n%s", out)
	}
	for _, date := range []string{"20261118", "2026-11-18", "2026-1118"} {
		id := "RP" + "-" + date + "-quic"
		if out, ok := run("See " + id + "."); ok || !strings.Contains(out, id) {
			t.Errorf("%s: passed = %v, want refused and named\n%s", id, ok, out)
		}
	}
	// The forms a Go identifier takes, which cannot hold a dash: a dated one,
	// whatever letters, digits and underscores come before the date, and a
	// probe template without a date, in a Go file.
	for _, id := range []string{
		"RP" + "h3_20261214_02", "RP" + "h1h2_20261117_01", "RP" + "Archi20261030_01",
		"RP" + "_20261214_quict_02", "RP" + "quict20261214_02", "Test" + "RPsecnet01Foo",
		"Test" + "RP_quict_02", "Test" + "RP01quict",
		// A code that begins with a digit, and a date whose separators are
		// underscores.
		"RP" + "-20261214-3gpp-01", "RP" + "_2026_12_14_quict_02",
		// A code that begins with a capital, and a date followed by a space.
		"RP" + "-20261020-T4-02", "RP" + "-20261023 secapp-C1a",
	} {
		if out, ok := run("See " + id + "."); ok || !strings.Contains(out, id) {
			t.Errorf("%s: passed = %v, want refused and named\n%s", id, ok, out)
		}
	}
	if out, ok := run("See Test" + "RPCServer."); !ok {
		t.Errorf("an identifier of the RPC family is refused:\n%s", out)
	}
	// A file named after a note passes a gate that reads contents only.
	for _, name := range []string{"net/quic/RP" + "-20261214-quict-02_test.go", "net/quic/RP" + "quict20261214_02_test.go"} {
		if out, ok := runIn(name, "A plain comment."); ok || !strings.Contains(out, name) {
			t.Errorf("a file named %s: passed = %v, want refused and named\n%s", name, ok, out)
		}
	}
}

// Commit messages are one line in Conventional Commits form with a scope
// from the closed list. Checked over the whole history, which is what a
// reader of `git log --oneline` gets. Merge commits are skipped: a pull
// request's CI runs on a synthetic merge whose subject GitHub writes. In a
// shallow clone that merge is a parentless boundary commit, which
// --no-merges cannot tell from an ordinary one, so the test asks for the
// whole history and skips without it; the hygiene job fetches it.
func TestCommitMessagesFollowTheConvention(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if shallow, err := exec.Command("git", "rev-parse", "--is-shallow-repository").Output(); err != nil || strings.TrimSpace(string(shallow)) != "false" {
		t.Skip("needs the full history: a shallow clone hides which commits are merges")
	}
	out, err := exec.Command("git", "log", "--no-merges", "--format=%H%x00%an%x00%s%x00%b%x1e").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	for rec := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x1e\n"), "\x1e\n") {
		parts := strings.SplitN(rec, "\x00", 4)
		if len(parts) < 3 {
			continue
		}
		body := ""
		if len(parts) == 4 {
			body = parts[3]
		}
		for _, fault := range commitMessageFaults(parts[1], parts[2], body) {
			if publishedFaults[parts[0]] == fault {
				continue
			}
			t.Errorf("%s: %s", parts[0][:7], fault)
		}
	}
}

// publishedFaults is the fault let through for a commit that reached main
// with it, by the commit's full hash: published history is not rewritten to
// shorten a subject. Any other fault of the same commit is still refused.
var publishedFaults = map[string]string{
	"300f92b8e93cf5298cfaac1975017e0653827785": "subject is 73 characters, 72 at most",
}

var (
	commitSubject = regexp.MustCompile(`^(feat|fix|perf|refactor|docs|test|build|ci|chore)(\(([a-z]+)\))?!?: \S.*[^.]$`)
	commitTrailer = regexp.MustCompile(`(?mi)^co-authored-by:`)
	// The same shape scripts/check-hygiene.sh exempts.
	releaseSubject = regexp.MustCompile(`^chore\([a-z][a-z-]*\): release ([a-z-]+ )?[0-9]+\.[0-9]+\.[0-9]+( \(#[0-9]+\))?$`)
)

// commitMessageFaults says what is wrong with one commit message — author,
// subject and body apart — or nothing. release-please's own commits are
// "chore(main): release X.Y.Z", or "chore(release-dry-run): release dryrun
// X.Y.Z" for a rehearsal under a component: that scope is its, not ours,
// and so is the trailer naming the bot that opened the pull request — both
// are let through on that one shape of subject, version included, and
// refused on every other. The
// trailer is also let through when the author is dependabot[bot]: GitHub
// writes the squash message of its pull requests, and adds a
// Co-authored-by line for every author the branch carried, as it does after
// an update of the branch from main. A person's commit with that trailer is
// still refused.
func commitMessageFaults(author, subj, body string) (faults []string) {
	releaseCommit := releaseSubject.MatchString(subj)
	m := commitSubject.FindStringSubmatch(subj)
	if m == nil && !releaseCommit {
		return []string{fmt.Sprintf("subject %q is not `<type>(<scope>): <subject>` without a trailing period", subj)}
	}
	if !releaseCommit && m[3] != "" && !slices.Contains(scopes, m[3]) {
		faults = append(faults, fmt.Sprintf("scope %q is not in the closed list", m[3]))
	}
	if len(subj) > 72 {
		faults = append(faults, fmt.Sprintf("subject is %d characters, 72 at most", len(subj)))
	}
	botCommit := releaseCommit || author == "dependabot[bot]"
	if !botCommit && commitTrailer.MatchString(body) {
		faults = append(faults, "a Co-Authored-By trailer")
	}
	return faults
}

// The trailer is let through for release-please's commits and dependabot's
// alone: the same trailer under any other subject or author is still
// refused.
func TestCommitMessageFaults(t *testing.T) {
	const trailer = "Release PR.\n\nCo-authored-by: github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>\n"
	for _, tc := range []struct {
		author, subj, body string
		want               int
	}{
		{"mlagarrigue", "chore(main): release 0.1.1 (#11)", trailer, 0},
		{"mlagarrigue", "chore(main): release 0.1.1 (#11)", "", 0},
		{"mlagarrigue", "fix(web): bound the int conversion explicitly", "", 0},
		{"mlagarrigue", "fix(web): bound the int conversion explicitly", trailer, 1},
		{"mlagarrigue", "chore(main): tidy the release notes", trailer, 2},
		{"sluice-release[bot]", "chore(release-dry-run): release dryrun 0.4.0 (#25)", trailer, 0},
		{"mlagarrigue", "chore(release-dry-run): tidy the rehearsal", trailer, 1},
		{"mlagarrigue", "chore(web): release 1.2.3 early", trailer, 1},
		{"mlagarrigue", "docs: a trailing period.", "", 1},
		{"mlagarrigue", "feat(nowhere): an unknown scope", "", 1},
		{"dependabot[bot]", "ci: bump actions/upload-artifact from 7.0.1 to 7.0.2 (#13)", trailer, 0},
		{"dependabot[bot]", "ci: bump actions/upload-artifact from 7.0.1 to 7.0.2.", trailer, 1},
	} {
		if got := commitMessageFaults(tc.author, tc.subj, tc.body); len(got) != tc.want {
			t.Errorf("%q: %d faults %v, want %d", tc.subj, len(got), got, tc.want)
		}
	}
}

// The package list is written in three places a reader meets before the
// code — the README's table, the experimental guide's opening sentence and
// the exit conditions in the limits guide — and each is checked against the
// tree and the godoc, so a package added, removed or relabelled fails here
// rather than waiting for a reader to notice.
func modulePackages(t *testing.T) (module string, docs map[string]string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not installed")
	}
	out, err := exec.Command("go", "list", "-f", "{{.ImportPath}}\t{{.Doc}}", "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	docs = map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		path, doc, _ := strings.Cut(line, "\t")
		if module == "" {
			module = path // the root is listed first
		}
		if strings.Contains(path, "/internal/") || strings.Contains(path, "/example/") {
			continue
		}
		docs[path] = doc
	}
	return module, docs
}

// readmePackageRows reads the README's package table: each row names one
// package (or two, joined by " · ") in the first cell and says in the last
// whether it is supported or experimental.
func readmePackageRows(t *testing.T, module string) (status map[string]string) {
	t.Helper()
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	// The packages are listed in small tables under "### The packages", one
	// per group; a group's "####" title is the status of its rows.
	_, section, _ := strings.Cut(string(b), "\n### The packages\n")
	section, _, _ = strings.Cut(section, "\n### ")
	row := regexp.MustCompile("^\\| (`[^`]+`(?: · `[^`]+`)*) \\| [^|]+ \\|$")
	status = map[string]string{}
	group := ""
	for _, line := range strings.Split(section, "\n") {
		if g, ok := strings.CutPrefix(line, "#### "); ok {
			group = strings.ToLower(g)
			continue
		}
		m := row.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, name := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(m[1], -1) {
			n := name[1]
			switch {
			case n == "sluice":
				n = module
			case strings.HasPrefix(n, "sluice/"):
				n = module + strings.TrimPrefix(n, "sluice")
			default:
				n = module + "/" + n
			}
			status[n] = group
		}
	}
	return status
}

func TestREADMEPackageTableFollowsTheTree(t *testing.T) {
	module, docs := modulePackages(t)
	rows := readmePackageRows(t, module)
	for path := range docs {
		if _, ok := rows[path]; !ok {
			t.Errorf("%s: not in the README's package table", path)
		}
	}
	for path, st := range rows {
		doc, ok := docs[path]
		if !ok {
			t.Errorf("README: row %q names a package that is not in the tree", path)
			continue
		}
		labelled := strings.Contains(strings.ToLower(doc), "experiment")
		if labelled != strings.Contains(st, "experimental") {
			t.Errorf("%s: README says %q, the godoc's first sentence %s the experimental label", path, st, map[bool]string{true: "carries", false: "lacks"}[labelled])
		}
	}
}

func TestExperimentalLabelMatchesTheGuides(t *testing.T) {
	module, docs := modulePackages(t)
	labelled := map[string]bool{}
	for path, doc := range docs {
		if strings.Contains(strings.ToLower(doc), "experiment") {
			labelled[path] = true
		}
	}
	// The guide's opening paragraph, up to the first blank line after the
	// title, names every labelled package in backticks.
	b, err := os.ReadFile("docs/guide/experimental.md")
	if err != nil {
		t.Fatal(err)
	}
	opening, _, _ := strings.Cut(strings.TrimPrefix(string(b), "# Experimental\n\n"), "\n\n")
	named := map[string]bool{}
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(opening, -1) {
		named[module+"/"+m[1]] = true
	}
	// The exit conditions page gives each one its conditions, one bullet each.
	b, err = os.ReadFile("docs/reference/exit-conditions.md")
	if err != nil {
		t.Fatal(err)
	}
	_, exits, ok := strings.Cut(string(b), "## Experimental: the exit conditions\n")
	if !ok {
		t.Fatal("docs/reference/exit-conditions.md: no section \"Experimental: the exit conditions\"")
	}
	exits, _, _ = strings.Cut(exits, "\n## ")
	conditioned := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^- \\*\\*`([^`]+)`\\*\\*").FindAllStringSubmatch(exits, -1) {
		conditioned[module+"/"+m[1]] = true
	}
	for path := range labelled {
		if !named[path] {
			t.Errorf("%s: labelled experimental in its godoc, not named in docs/guide/experimental.md's opening", path)
		}
		if !conditioned[path] {
			t.Errorf("%s: labelled experimental in its godoc, no exit conditions in docs/reference/exit-conditions.md", path)
		}
	}
	for path := range named {
		if !labelled[path] {
			t.Errorf("%s: named in docs/guide/experimental.md, its godoc's first sentence does not say so", path)
		}
	}
	for path := range conditioned {
		if !labelled[path] {
			t.Errorf("%s: has exit conditions in docs/reference/exit-conditions.md, its godoc's first sentence does not say so", path)
		}
	}
	// ADR 0020 keeps the labelled packages out of what v1 freezes, by name.
	b, err = os.ReadFile("docs/design/adr/0020-compatibility.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`the experimental packages \(today ([^)]*)\)`).FindStringSubmatch(strings.Join(strings.Fields(string(b)), " "))
	if m == nil {
		t.Fatal(`ADR 0020: no "the experimental packages (today …)" list`)
	}
	frozen := map[string]bool{}
	for _, p := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(m[1], -1) {
		frozen[module+"/"+p[1]] = true
	}
	for path := range labelled {
		if !frozen[path] {
			t.Errorf("%s: labelled experimental in its godoc, missing from ADR 0020's list", path)
		}
	}
	for path := range frozen {
		if !labelled[path] {
			t.Errorf("%s: listed experimental by ADR 0020, its godoc's first sentence does not say so", path)
		}
	}
	// Anywhere else, "experimental `pkg`" names a package that carries the label.
	pages, err := filepath.Glob("docs/*/*.md")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("docs/design/adr/*.md")
	if err != nil {
		t.Fatal(err)
	}
	called := regexp.MustCompile("(?i)experimental `([a-z/]+)`")
	for _, page := range append(append(pages, more...), "README.md") {
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range called.FindAllStringSubmatch(strings.Join(strings.Fields(string(b)), " "), -1) {
			if path := module + "/" + c[1]; docs[path] != "" && !labelled[path] {
				t.Errorf("%s: says %q, the package's godoc does not carry the label", page, c[0])
			}
		}
	}
}

// TestWorkflowCheckoutsDropTheirCredentials: a checkout leaves the job's
// token in the clone unless told not to, where every later step, a test
// binary or a tool built from a module included, can read it. No job here
// pushes through the clone (the badge job pushes by an explicit URL), so
// every checkout drops it.
func TestWorkflowCheckoutsDropTheirCredentials(t *testing.T) {
	files, err := filepath.Glob(".github/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow found: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			if !strings.Contains(l, "- uses: actions/checkout@") {
				continue
			}
			// The step's body is every following line indented deeper than
			// its dash.
			indent := len(l) - len(strings.TrimLeft(l, " "))
			dropped := false
			for _, body := range lines[i+1:] {
				if len(body)-len(strings.TrimLeft(body, " ")) <= indent {
					break
				}
				dropped = dropped || strings.TrimSpace(body) == "persist-credentials: false"
			}
			if !dropped {
				t.Errorf("%s:%d: a checkout without persist-credentials: false", f, i+1)
			}
		}
	}
}

// TestCheckRunsTheNestedTestsCIRuns: scripts/check.sh is the acceptance
// criterion, so what it skips of a nested module's tests must be what CI
// skips — no more. The two lists are written twice, once in the script and
// once in the workflow, and a list that drifts turns the script green while
// CI is red: on 2026-10-24 main stayed red for four commits behind a check
// that ran neither module's tests at all.
func TestCheckRunsTheNestedTestsCIRuns(t *testing.T) {
	skip := regexp.MustCompile(`-skip\s+'([^']+)'`)
	find := func(path string) string {
		b, err := os.ReadFile(path) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		m := skip.FindAllStringSubmatch(string(b), -1)
		if len(m) != 1 {
			t.Fatalf("%s: %d -skip expressions, want exactly one", path, len(m))
		}
		return m[0][1]
	}
	if a, b := find("scripts/check.sh"), find(".github/workflows/ci.yml"); a != b {
		t.Errorf("check.sh skips %s, ci.yml skips %s", a, b)
	}
	// And the script does run them: a `nested` that only vets is the state
	// this test exists to prevent.
	b, err := os.ReadFile("scripts/check.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"interop) ", "comparison/sluice) ", "comparison/loadgen) ", "comparison/go-nethttp) "} {
		if !strings.Contains(string(b), m) {
			t.Errorf("scripts/check.sh runs no tests for %s", strings.TrimSuffix(m, ") "))
		}
	}
}

// TestCILintsTheModulesCheckLints: scripts/check.sh lints and tests every
// nested module of its loop, and the lint job of ci.yml lints each in a step
// of its own. The two lists are written twice; comparison/go-nethttp was in
// the script's and missing from the workflow's, so a lint finding there
// turned check.sh red and CI green.
func TestCILintsTheModulesCheckLints(t *testing.T) {
	check, err := os.ReadFile("scripts/check.sh")
	if err != nil {
		t.Fatal(err)
	}
	loop := regexp.MustCompile(`(?m)^for m in ([^;]+); do`).FindSubmatch(check)
	if loop == nil {
		t.Fatal("scripts/check.sh: no `for m in …; do` loop over the nested modules")
	}
	ci, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, job, ok := strings.Cut(string(ci), "\n  lint:\n")
	if !ok {
		t.Fatal("ci.yml: no lint job")
	}
	if next := regexp.MustCompile(`(?m)^ {2}[a-z][a-z0-9-]*:$`).FindStringIndex(job); next != nil {
		job = job[:next[0]]
	}
	linted := map[string]bool{}
	for _, m := range regexp.MustCompile(`working-directory:\s*(\S+)`).FindAllStringSubmatch(job, -1) {
		linted[m[1]] = true
	}
	for _, m := range strings.Fields(string(loop[1])) {
		if !linted[m] {
			t.Errorf("scripts/check.sh lints %s, the lint job of ci.yml does not", m)
		}
	}
}

// TestDockerImagesArePinned: a tag moves, a digest does not. The interop
// image is published, so its base is pinned for the same reason the
// workflows pin every action by commit; Dependabot moves the digests. The
// study's images are pinned so that a campaign rebuilds the image it
// measured. A FROM that names a stage of the same file (FROM src AS …)
// is no image and is skipped. The files are every tracked Dockerfile, named
// Dockerfile or <name>.Dockerfile: a written list missed two of them.
func TestDockerImagesArePinned(t *testing.T) {
	out, err := exec.Command("git", "ls-files", "-z", "--", ":(glob)**/Dockerfile", ":(glob)**/*.Dockerfile").Output()
	if err != nil {
		t.Fatal(err)
	}
	files := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if len(files) == 0 || files[0] == "" {
		t.Fatal("git ls-files found no Dockerfile")
	}
	from := regexp.MustCompile(`(?m)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?`)
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		images := from.FindAllSubmatch(b, -1)
		if len(images) == 0 {
			t.Errorf("%s: no FROM line; if the file changed shape, update this test with it", f)
		}
		stages := map[string]bool{}
		for _, m := range images {
			if !stages[string(m[1])] && !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).Match(m[1]) {
				t.Errorf("%s: FROM %s is not pinned by digest", f, m[1])
			}
			if len(m[2]) > 0 {
				stages[string(m[2])] = true
			}
		}
	}
}

// TestComposeSetsNoContainerName: the name Compose generates,
// <project>-<service>-1, already follows the repository's Docker names
// (sluice-<env>-<component>), where a container_name is one more name to
// keep in step, and one a second copy of the project collides with. The
// files are every tracked Compose file; finding none fails, or a renamed
// file would pass with nothing read.
func TestComposeSetsNoContainerName(t *testing.T) {
	out, err := exec.Command("git", "ls-files", "-z", "--",
		":(glob)**/compose*.yml", ":(glob)**/compose*.yaml",
		":(glob)**/docker-compose*.yml", ":(glob)**/docker-compose*.yaml").Output()
	if err != nil {
		t.Fatal(err)
	}
	files := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if len(files) == 0 || files[0] == "" {
		t.Fatal("git ls-files found no Compose file")
	}
	key := regexp.MustCompile(`(?m)^\s*container_name\s*:`)
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for _, loc := range key.FindAllIndex(b, -1) {
			t.Errorf("%s:%d: container_name; the name Compose generates is the one to use",
				f, 1+bytes.Count(b[:loc[0]], []byte("\n")))
		}
	}
}

// TestInteropRunnerIsPinned: the QUIC interop runner is cloned at a commit,
// as h2spec is built from one, so that a result read today can be read
// again tomorrow; and the limits guide names the same revision as the one
// the script runs, since the guide's results are the script's.
func TestInteropRunnerIsPinned(t *testing.T) {
	script, err := os.ReadFile("scripts/interop-runner.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^RUNNER_REF=\$\{RUNNER_REF:-([0-9a-f]{40})\}`).FindSubmatch(script)
	if m == nil {
		t.Fatal("scripts/interop-runner.sh: RUNNER_REF does not default to a 40-hex commit; a branch moves under the results")
	}
	guide, err := os.ReadFile("docs/reference/protocol-positions.md")
	if err != nil {
		t.Fatal(err)
	}
	if short := string(m[1][:7]); !bytes.Contains(guide, []byte(short)) {
		t.Errorf("docs/reference/protocol-positions.md does not name the runner revision %s the script runs", short)
	}
}

// h3spec is a release binary the HTTP/3 conformance run downloads: it is held
// to one release by its tag and to one build by its SHA-256, as the runner is
// held to one commit, so a moved release cannot change what the exclusions
// file is read against.
func TestH3SpecIsPinned(t *testing.T) {
	script, err := os.ReadFile("scripts/interop-http3.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^H3SPEC_URL=\S+/releases/download/v\d+\.\d+\.\d+/\S+$`).Match(script) {
		t.Error("scripts/interop-http3.sh: H3SPEC_URL does not name a release tag; a latest link moves under the results")
	}
	if !regexp.MustCompile(`(?m)^H3SPEC_SHA256=[0-9a-f]{64}$`).Match(script) {
		t.Error("scripts/interop-http3.sh: H3SPEC_SHA256 is not a 64-hex digest; the binary would run unchecked")
	}
}

// TestCheckAPIIgnoresMainPackages: scripts/check-api.sh compares what each
// commit exports, and a main package exports nothing anyone can import.
// 99fcc10, a refactor without a '!', renamed cmd/sluicegen's Generate to
// generate, and the script refused it as a removal. It needs the commit in
// the clone: the hygiene job fetches the whole history and runs this test.
func TestCheckAPIIgnoresMainPackages(t *testing.T) {
	const commit = "99fcc10"
	if exec.Command("git", "cat-file", "-e", commit+"^{commit}").Run() != nil {
		t.Skipf("%s is not in this clone (a shallow fetch)", commit)
	}
	out, err := exec.Command("scripts/check-api.sh", commit+"^", commit).CombinedOutput()
	if err != nil {
		t.Fatalf("scripts/check-api.sh %s^ %s: %v\n%s", commit, commit, err, out)
	}
}

// TestPostgresRangeMatchesTheCIMatrix: the postgres job plays every major the
// PostgreSQL project still supports, and three documents name that range to
// a reader choosing a server. A major that leaves the matrix at its end of
// life, or one that joins it, moves them in the same commit.
func TestPostgresRangeMatchesTheCIMatrix(t *testing.T) {
	ci, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s+postgres: \[([^\]]*)\]$`).FindSubmatch(ci)
	if m == nil {
		t.Fatal(".github/workflows/ci.yml: no postgres: [...] matrix")
	}
	var majors []string
	for _, v := range strings.Split(string(m[1]), ",") {
		majors = append(majors, strings.Trim(strings.TrimSpace(v), `"`))
	}
	if len(majors) == 0 {
		t.Fatal(".github/workflows/ci.yml: an empty postgres matrix")
	}
	lo, hi := majors[0], majors[len(majors)-1]
	for file, phrase := range map[string]string{
		"docs/guide/postgres.md":               "Any PostgreSQL from " + lo + " to " + hi + " serves",
		"CONTRIBUTING.md":                      "PostgreSQL " + lo + " to " + hi + " (",
		"docs/reference/protocol-positions.md": "PostgreSQL " + lo + " to " + hi + " (",
	} {
		page, err := os.ReadFile(file) //nolint:gosec // G304: a path from the table above
		if err != nil {
			t.Fatal(err)
		}
		// The guide wraps its lines inside a quote block.
		flat := strings.Join(strings.Fields(strings.ReplaceAll(string(page), "\n>", " ")), " ")
		if !strings.Contains(flat, phrase) {
			t.Errorf("%s does not say %q, the range the CI matrix plays (%s)", file, phrase, strings.Join(majors, ", "))
		}
	}
}

// TestHeavyTestsRunThroughTheirScripts: mutation and fuzzing run beside
// nothing else, with their workers sized to the memory left and every process
// capped (scripts/alone.sh); started directly they have none of that, and
// mutation run that way drove the development container to its memory limit
// three times in an afternoon. scripts/mutation.sh is gremlins' one caller
// (gremlins reads its configuration only from --config or the home
// directory), scripts/fuzz.sh is go test -fuzz's, and every install of
// gremlins names the version the mutation script requires.
func TestHeavyTestsRunThroughTheirScripts(t *testing.T) {
	script, err := os.ReadFile("scripts/mutation.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^GREMLINS_VERSION=(v\d+\.\d+\.\d+)$`).FindSubmatch(script)
	if m == nil {
		t.Fatal("scripts/mutation.sh: GREMLINS_VERSION is not a release tag")
	}
	pinned := string(m[1])
	out, err := exec.Command("git", "ls-files").Output()
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`(?m)\bgremlins[ \t]+(unleash|run)\b`)
	// A command, not a comment that names it: no # before go on the line.
	fuzz := regexp.MustCompile(`(?m)^[^#\n]*\bgo[ \t]+(-C[ \t]+\S+[ \t]+)?test\b[^\n#]*[ \t]-fuzz[= ]`)
	install := regexp.MustCompile(`(?m)gremlins/cmd/gremlins@([^\s"']+)(.*)$`)
	for _, f := range strings.Fields(string(out)) {
		if f == "repo_test.go" {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // G304: a tracked path, not input
		if err != nil {
			continue // a submodule or a file deleted in the working tree
		}
		if f != "scripts/mutation.sh" && call.Match(b) {
			t.Errorf("%s calls gremlins directly; run scripts/mutation.sh, which holds the configuration", f)
		}
		if f != "scripts/fuzz.sh" && fuzz.Match(b) {
			t.Errorf("%s starts go test -fuzz directly; run scripts/fuzz.sh, which holds the limits", f)
		}
		if f == "scripts/mutation.sh" {
			continue // it names its own GREMLINS_VERSION in its messages
		}
		for _, v := range install.FindAllSubmatch(b, -1) {
			got, rest := string(v[1]), string(v[2])
			if got != pinned && !strings.Contains(got+rest, "mutation.sh --print-version") {
				t.Errorf("%s installs gremlins@%s; scripts/mutation.sh requires %s", f, got, pinned)
			}
		}
	}
}

// packageDirs lists the directory of every package of the root module, test
// files included or not: go list stops at nested modules, which have their
// own go.mod and their own reviews.
func packageDirs(t *testing.T) []string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not installed")
	}
	out, err := exec.Command("go", "list", "-f", "{{.Dir}}", "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	return strings.Fields(string(out))
}

// parseDir parses the Go files of one directory, its tests or the rest.
func parseDir(t *testing.T, fset *token.FileSet, dir string, tests bool) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") != tests {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

// guideFunctionsWithoutExample are the functions the guides name that need
// no Example, each with the reason; empty while every one has its own.
var guideFunctionsWithoutExample = map[string]string{}

// A function the guides or the README present to the reader — as `pkg.Func`
// in a sentence, or called as pkg.Func( in a code block — has an Example in
// its package (ExampleFunc, or ExampleFunc_suffix), which
// go test compiles and, when it states its output, runs: what the guide
// shows in a sentence, the example shows working. The guides are the list of
// what a reader meets first; a function they do not name is the godoc's.
func TestGuideFunctionsHaveAnExample(t *testing.T) {
	funcs, examples := map[string]map[string]bool{}, map[string]map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range packageDirs(t) {
		slashed := filepath.ToSlash(dir)
		if strings.Contains(slashed, "/internal") || strings.Contains(slashed, "/example") || strings.Contains(slashed, "/cmd/") {
			continue
		}
		for _, tests := range []bool{false, true} {
			for _, f := range parseDir(t, fset, dir, tests) {
				pkg := strings.TrimSuffix(f.Name.Name, "_test")
				for _, d := range f.Decls {
					fd, ok := d.(*ast.FuncDecl)
					if !ok || fd.Recv != nil {
						continue
					}
					if tests && strings.HasPrefix(fd.Name.Name, "Example") {
						if examples[pkg] == nil {
							examples[pkg] = map[string]bool{}
						}
						name, _, _ := strings.Cut(strings.TrimPrefix(fd.Name.Name, "Example"), "_")
						examples[pkg][name] = true
					}
					if !tests && fd.Name.IsExported() {
						if funcs[pkg] == nil {
							funcs[pkg] = map[string]bool{}
						}
						funcs[pkg][fd.Name.Name] = true
					}
				}
			}
		}
	}
	pages, err := filepath.Glob("docs/guide/*.md")
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	// Inline code names a function by its first word; a code block shows it
	// called, anywhere on a line. The block's own lines are what is read, so
	// a qualified call in a sentence outside code is not counted twice.
	inline := regexp.MustCompile("`([a-z]+)\\.([A-Z][A-Za-z0-9]*)\\b")
	called := regexp.MustCompile(`\b([a-z]+)\.([A-Z][A-Za-z0-9]*)\(`)
	note := func(ms [][]string) {
		for _, m := range ms {
			if funcs[m[1]][m[2]] && !examples[m[1]][m[2]] {
				named[m[1]+"."+m[2]] = true
			}
		}
	}
	for _, page := range append(pages, "README.md") {
		b, err := os.ReadFile(page) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		note(inline.FindAllStringSubmatch(string(b), -1))
		inBlock := false
		for line := range strings.Lines(string(b)) {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				inBlock = !inBlock
				continue
			}
			if inBlock {
				note(called.FindAllStringSubmatch(line, -1))
			}
		}
	}
	for name := range named {
		if _, ok := guideFunctionsWithoutExample[name]; !ok {
			t.Errorf("%s is named in a guide and has no Example", name)
		}
	}
}

// unresolvedLink is a doc link go doc leaves as plain text: [Name],
// [Type.Method], [pkg.Name]. A lowercase single word in brackets is prose.
var unresolvedLink = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\]])\[([A-Z][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_.]*)\]`)

// Doc links are resolved by go doc and pkg.go.dev against the package's own
// symbols, its imports and the standard library; one that resolves to
// nothing is shown as the bracketed text, a reader's dead end. The parser
// below is go doc's own, so what it leaves unresolved is exactly that.
func TestDocLinksResolve(t *testing.T) {
	for _, dir := range packageDirs(t) {
		fset := token.NewFileSet()
		files := parseDir(t, fset, dir, false)
		if len(files) == 0 {
			continue
		}
		p, err := godoc.NewFromFiles(fset, files, "example.com/p", godoc.PreserveAST)
		if err != nil {
			t.Fatal(err)
		}
		parse := p.Parser()
		for _, d := range exportedDocs(p) {
			for _, link := range plainLinks(parse.Parse(d.text).Content) {
				t.Errorf("%s, doc of %s: [%s] resolves to nothing go doc can link to", filepath.Base(dir), d.name, link)
			}
		}
	}
}

// plainLinks returns the bracketed identifiers left in the plain text of
// blocks, code blocks excluded.
func plainLinks(blocks []comment.Block) []string {
	var out []string
	var text func([]comment.Text)
	text = func(ts []comment.Text) {
		for _, x := range ts {
			switch x := x.(type) {
			case comment.Plain:
				for _, m := range unresolvedLink.FindAllStringSubmatch(string(x), -1) {
					out = append(out, m[1])
				}
			case *comment.Link:
				text(x.Text)
			}
		}
	}
	for _, b := range blocks {
		switch b := b.(type) {
		case *comment.Paragraph:
			text(b.Text)
		case *comment.Heading:
			text(b.Text)
		case *comment.List:
			for _, item := range b.Items {
				out = append(out, plainLinks(item.Content)...)
			}
		}
	}
	return out
}

// A code block in a doc comment is what a reader copies, and nothing
// compiles it the way an Example is compiled or resolves it the way a doc
// link is (plainLinks leaves code blocks out). So every pkg.Name in one,
// where pkg is the name of a package of this module, names an exported
// symbol of that package. Four names the doc of postgres.Param and
// Tx.ExecParams kept after 1608e0c moved them to pgtype were dead for a week
// under a green CI. A variable that shares a package's name would read as
// that package here; none does today.
func TestDocCodeBlocksNameRealSymbols(t *testing.T) {
	type pkgDoc struct {
		dir string
		p   *godoc.Package
	}
	var pkgs []pkgDoc
	exported := map[string]map[string]bool{}
	for _, dir := range packageDirs(t) {
		fset := token.NewFileSet()
		files := parseDir(t, fset, dir, false)
		if len(files) == 0 {
			continue
		}
		p, err := godoc.NewFromFiles(fset, files, "example.com/p", godoc.PreserveAST)
		if err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, pkgDoc{dir, p})
		names := exported[p.Name]
		if names == nil {
			names = map[string]bool{}
			exported[p.Name] = names
		}
		for _, v := range append(p.Consts, p.Vars...) {
			for _, n := range v.Names {
				names[n] = true
			}
		}
		for _, f := range p.Funcs {
			names[f.Name] = true
		}
		for _, ty := range p.Types {
			names[ty.Name] = true
			for _, v := range append(ty.Consts, ty.Vars...) {
				for _, n := range v.Names {
					names[n] = true
				}
			}
			for _, f := range ty.Funcs {
				names[f.Name] = true
			}
		}
	}
	checked := 0
	for _, pd := range pkgs {
		parse := pd.p.Parser()
		for _, d := range exportedDocs(pd.p) {
			for _, b := range parse.Parse(d.text).Content {
				code, ok := b.(*comment.Code)
				if !ok {
					continue
				}
				for _, m := range qualified.FindAllStringSubmatch(code.Text, -1) {
					names, ok := exported[m[1]]
					if !ok {
						continue // the standard library, or a variable
					}
					checked++
					if !names[m[2]] {
						t.Errorf("%s, doc of %s: the code block names %s.%s, which package %s does not export",
							filepath.Base(pd.dir), d.name, m[1], m[2], m[1])
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Error("no code block of a doc comment names a symbol of this module: the parser or the regexp changed")
	}
}

// A section number means something only beside the document it numbers.
// The protocol packages cite their RFCs and protocol pages by section, and
// name them in their package documentation; elsewhere a section sign and a number
// pointed at a numbered specification of this repository that no longer
// exists, and a reader could only guess. Outside the protocol packages, a
// comment that cites a section names its source in the same comment.
func TestSectionReferencesNameTheirSource(t *testing.T) {
	protocol := regexp.MustCompile(`/(net/quic|net/httpstream|database/postgres|internal/pgwire|internal/dgram)(/|$)`)
	section := regexp.MustCompile(`§\s?\d+(\.\d+)*`)
	source := regexp.MustCompile(`\bRFC\s*[0-9]{3,5}|PostgreSQL|\bdraft-|\bADR\b|\bBCP\s*[0-9]+`)
	for _, dir := range packageDirs(t) {
		if protocol.MatchString(filepath.ToSlash(dir)) {
			continue
		}
		fset := token.NewFileSet()
		for _, tests := range []bool{false, true} {
			for _, f := range parseDir(t, fset, dir, tests) {
				for _, g := range f.Comments {
					text := g.Text()
					if s := section.FindString(text); s != "" && !source.MatchString(text) {
						t.Errorf("%s: %s with no RFC, PostgreSQL page or ADR named in the comment", fset.Position(g.Pos()), s)
					}
				}
			}
		}
	}
}

// The comparison study's code cites its protocol by section — a section
// sign before the number of a heading of comparison/PROTOCOL.md, or before
// 5.3 for the third item of that document's section 5 — and a citation the
// document does not number
// sends the reader nowhere. An RFC's sections are named with the RFC, just
// before the section sign.
func TestComparisonCitesProtocolSections(t *testing.T) {
	doc, err := os.ReadFile("comparison/PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	numbered := map[string]bool{}
	heading := regexp.MustCompile(`^#{2,4} (\d+(?:\.\d+)*(?: bis)?)\.? `)
	item := regexp.MustCompile(`^(\d+)\. `)
	inFive := false
	for _, line := range strings.Split(string(doc), "\n") {
		if m := heading.FindStringSubmatch(line); m != nil {
			numbered[m[1]] = true
			inFive = m[1] == "5"
			continue
		}
		if strings.HasPrefix(line, "#") {
			inFive = false
		}
		if m := item.FindStringSubmatch(line); m != nil && inFive {
			numbered["5."+m[1]] = true
		}
	}
	if !numbered["0"] || !numbered["3.5"] || !numbered["5.3"] {
		t.Fatalf("comparison/PROTOCOL.md numbers %d sections, without §0, §3.5 or §5.3: the headings changed form", len(numbered))
	}
	out, err := exec.Command("git", "ls-files", "comparison").Output()
	if err != nil {
		t.Fatal(err)
	}
	cite := regexp.MustCompile(`§\s?(\d+(?:\.\d+)*)( bis\b)?`)
	rfc := regexp.MustCompile(`RFC\s*\d{3,5}[\s/#*]*(?:\(|,)?\s*$`)
	checked := 0
	for _, f := range strings.Fields(string(out)) {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a tracked path, not input
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		for _, m := range cite.FindAllStringSubmatchIndex(text, -1) {
			before := text[max(0, m[0]-24):m[0]]
			if rfc.MatchString(before) {
				continue // RFC 9110 §12.5.3, the section named with its RFC
			}
			n := text[m[2]:m[3]]
			if m[4] >= 0 {
				n += " bis"
			}
			checked++
			if !numbered[n] {
				t.Errorf("%s:%d: §%s is not a section of comparison/PROTOCOL.md", f, 1+strings.Count(text[:m[0]], "\n"), n)
			}
		}
	}
	if checked == 0 {
		t.Error("no section of the protocol is cited under comparison/: the pattern changed")
	}
}

// S1 to S14 are the architecture's security guarantees, a name a reader who
// opens one file cannot look up unless something says where they live. The
// first comment of each file that cites one names the architecture, or the
// guarantees, in its own text or within three lines of the citation.
func TestGuaranteeReferencesNameTheirSource(t *testing.T) {
	cite := regexp.MustCompile(`\bS([1-9]|1[0-4])\b`)
	named := regexp.MustCompile(`(?i)architecture|guarantee`)
	for _, dir := range packageDirs(t) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			b, err := os.ReadFile(p) //nolint:gosec // G304: a repository path, not input
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(b), "\n")
			for i, l := range lines {
				c := strings.Index(l, "//")
				if c < 0 || !cite.MatchString(l[c:]) {
					continue
				}
				near := strings.Join(lines[max(0, i-3):min(len(lines), i+4)], " ")
				if !named.MatchString(near) {
					t.Errorf("%s:%d: %q cites a guarantee without naming the architecture", p, i+1, cite.FindString(l[c:]))
				}
				break
			}
		}
	}
}

// namedDoc is one doc comment go doc shows, with what it documents.
type namedDoc struct{ name, text string }

// exportedDocs lists the doc comments of a package as go doc shows them: the
// package's, and its exported declarations'.
func exportedDocs(p *godoc.Package) []namedDoc {
	out := []namedDoc{{"package " + p.Name, p.Doc}}
	values := func(vs []*godoc.Value) {
		for _, v := range vs {
			out = append(out, namedDoc{strings.Join(v.Names, ", "), v.Doc})
		}
	}
	funcs := func(fs []*godoc.Func) {
		for _, f := range fs {
			name := f.Name
			if f.Recv != "" {
				name = strings.TrimLeft(f.Recv, "*") + "." + f.Name
			}
			out = append(out, namedDoc{name, f.Doc})
		}
	}
	values(p.Consts)
	values(p.Vars)
	funcs(p.Funcs)
	for _, ty := range p.Types {
		out = append(out, namedDoc{ty.Name, ty.Doc})
		// The exported fields of a struct: they carry the default, the
		// unit and the bound of a setting, and go doc renders their
		// comments, links included (net/quic's ActiveConnIDLimit linked to
		// a Validate method that had moved, under a green test).
		for _, spec := range ty.Decl.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			for _, f := range st.Fields.List {
				if f.Doc == nil {
					continue
				}
				for _, n := range f.Names {
					if n.IsExported() {
						out = append(out, namedDoc{ty.Name + "." + n.Name, f.Doc.Text()})
					}
				}
			}
		}
		values(ty.Consts)
		values(ty.Vars)
		funcs(ty.Funcs)
		funcs(ty.Methods)
	}
	return out
}

// httpstreamStatus is how net/httpstream's status is said, once, wherever a
// reader may ask: it had been "supported" in one page, "on no supported
// path" in its own documentation, "fuzzed in CI" in a guide and "not fuzzed"
// in the architecture.
const httpstreamStatus = "net/httpstream is supported — outside the experimental label " +
	"and under the compatibility promise — and fuzzed in CI without " +
	"a public corpus; it has neither run in production nor had an outside " +
	"security review."

func TestHTTPStreamStatusIsSaidOnce(t *testing.T) {
	flat := func(s string) string {
		s = strings.NewReplacer("//", " ", "**", "", "\n", " ").Replace(s)
		return strings.Join(strings.Fields(s), " ")
	}
	for _, f := range []string{"README.md", "docs/guide/httpstream.md", "docs/design/architecture.md", "net/httpstream/httpstream.go"} {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(flat(string(b)), httpstreamStatus) {
			t.Errorf("%s does not state net/httpstream's status as %q", f, httpstreamStatus)
		}
	}
}

// Every error the library exports — an Err variable or an *Error type — is
// named in the troubleshooting guide, which says it lists them all, so that
// someone who meets it in a log finds when it happens and what to do. A
// name cited only elsewhere (a limit, a migration note) is not where that
// reader looks. The examples and internal packages are not the library's
// surface; the nested modules are measured, not imported.
func TestEveryErrorIsDocumented(t *testing.T) {
	b, err := os.ReadFile("docs/reference/troubleshooting.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	skip := []string{"example", "internal", "cmd", "benchmarks", "comparison", "interop", "audit"}
	err = filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Hidden directories are not packages of the module.
			if slices.Contains(skip, d.Name()) || (p != "." && strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if ok && gen.Tok == token.TYPE {
				for _, spec := range gen.Specs {
					n := spec.(*ast.TypeSpec).Name
					if n.IsExported() && strings.HasSuffix(n.Name, "Error") &&
						!regexp.MustCompile(`\b`+n.Name+`\b`).MatchString(text) {
						t.Errorf("%s: %s.%s is not in docs/reference/troubleshooting.md", p, f.Name.Name, n.Name)
					}
				}
			}
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for _, name := range vs.Names {
					n := name.Name
					if !strings.HasPrefix(n, "Err") || !name.IsExported() {
						continue
					}
					if !regexp.MustCompile(`\b` + n + `\b`).MatchString(text) {
						t.Errorf("%s: %s.%s is not in docs/reference/troubleshooting.md", p, f.Name.Name, n)
					}
					// go doc shows a grouped variable under the group's
					// comment: each error says its own action, on its own
					// declaration or its own spec.
					if vs.Doc == nil && (gen.Lparen.IsValid() || gen.Doc == nil) {
						t.Errorf("%s: %s.%s has no doc comment of its own", p, f.Name.Name, n)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// settingsPages are the structs whose rows are looked for on one page alone:
// those a user fills in whose name does not end in Config or Parameters,
// where a field called Name or Config has its row on another page too, and
// those tabulated both in a guide and in the reference, where the guide's
// row would hide the one the reference lacks.
var settingsPages = map[string]string{
	"phase.Job":             "docs/guide/long-jobs.md",
	"phase.DirStore":        "docs/guide/long-jobs.md",
	"postgres.PhaseStore":   "docs/guide/long-jobs.md",
	"postgres.CopyConfig":   "docs/reference/postgres.md",
	"postgres.TxConfig":     "docs/reference/postgres.md",
	"postgres.ListenConfig": "docs/reference/postgres.md",
}

// TestSettingsHaveATableRow keeps the settings tables of the guides in step
// with the code: every exported field of a configuration type a guide
// tabulates, settingsPages included, has a row whose first cell names it, so
// a field added without a row fails here rather than at the next review.
func TestSettingsHaveATableRow(t *testing.T) {
	guides := guidePages(t)
	rows := map[string]bool{} // "Field", and "page Field"
	firstCell := regexp.MustCompile("^\\| `([A-Za-z0-9]+)` \\|")
	for _, g := range guides {
		b, err := os.ReadFile(g) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			if m := firstCell.FindStringSubmatch(line); m != nil {
				rows[m[1]] = true
				rows[filepath.ToSlash(g)+" "+m[1]] = true
			}
		}
	}
	// Every configuration the library exports: a struct named Config, ending
	// in Config or Parameters, or listed in settingsPages, outside the
	// examples, the internal packages and the nested modules.
	skip := []string{"example", "internal", "cmd", "benchmarks", "comparison", "interop", "audit"}
	configs, listed := 0, 0
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if slices.Contains(skip, d.Name()) || (p != "." && strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || !ts.Name.IsExported() {
				return true
			}
			page, named := settingsPages[f.Name.Name+"."+ts.Name.Name]
			if !named && !strings.HasSuffix(ts.Name.Name, "Config") && !strings.HasSuffix(ts.Name.Name, "Parameters") {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			configs++
			prefix, where := "", "docs/guide or docs/reference"
			if named {
				listed++
				prefix, where = page+" ", page
			}
			for _, field := range st.Fields.List {
				for _, name := range field.Names {
					if name.IsExported() && !rows[prefix+name.Name] {
						t.Errorf("%s: %s.%s.%s has no row in a settings table of %s", p, f.Name.Name, ts.Name.Name, name.Name, where)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if configs < 10 {
		t.Fatalf("found %d configuration types; the walk no longer sees them", configs)
	}
	if listed != len(settingsPages) {
		t.Errorf("found %d of the %d structs of settingsPages; drop or rename the one that is gone", listed, len(settingsPages))
	}
}

// TestSecurityPropertiesNameTheirTests holds SECURITY.md's promise that the
// security properties are testable: every row S1 to S14 of the architecture's
// table names, in its verification cell, a test or fuzz target declared in
// the module or a script of the repository, and every one it names exists —
// so a reporter knows which test a breach makes fail.
func TestSecurityPropertiesNameTheirTests(t *testing.T) {
	declared := map[string]bool{}
	decl := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`)
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != "." && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			return err
		}
		for _, m := range decl.FindAllSubmatch(b, -1) {
			declared[string(m[1])] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("docs/design/architecture.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile(`^\| (?:\*\*)?(S\d+)(?:\*\*)? \|`)
	named := regexp.MustCompile("`((?:Test|Fuzz)[A-Z]\\w*)`")
	script := regexp.MustCompile("`(scripts/[\\w./-]+\\.sh)`")
	var seen []string
	for line := range strings.SplitSeq(string(b), "\n") {
		m := row.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		seen = append(seen, m[1])
		cells := strings.Split(strings.TrimSuffix(strings.TrimSpace(line), "|"), " | ")
		cell := cells[len(cells)-1]
		tests, scripts := named.FindAllStringSubmatch(cell, -1), script.FindAllStringSubmatch(cell, -1)
		if len(tests) == 0 && len(scripts) == 0 {
			t.Errorf("%s names no test, fuzz target or script in its verification cell", m[1])
		}
		for _, n := range tests {
			if !declared[n[1]] {
				t.Errorf("%s names %s, which no _test.go declares", m[1], n[1])
			}
		}
		for _, s := range scripts {
			if _, err := os.Stat(s[1]); err != nil {
				t.Errorf("%s names %s: %v", m[1], s[1], err)
			}
		}
	}
	if len(seen) != 14 {
		t.Errorf("found the rows %v, want S1 to S14", seen)
	}
}

// TestEveryDecisionRecordIsLinked keeps every decision record reachable from
// the page that applies it: a record's file name appears in a document
// outside docs/design/adr, so a reader learns why from where the decision
// shows, not from a directory listing.
func TestEveryDecisionRecordIsLinked(t *testing.T) {
	var docs strings.Builder
	for _, f := range markdownFiles(t) {
		if strings.HasPrefix(f, filepath.Join("docs", "design", "adr")+string(filepath.Separator)) {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // G304: a repository path, not input
		if err != nil {
			t.Fatal(err)
		}
		docs.Write(b)
	}
	text := docs.String()
	records, err := filepath.Glob("docs/design/adr/[0-9][0-9][0-9][0-9]-*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if !strings.Contains(text, "adr/"+filepath.Base(r)) {
			t.Errorf("%s is linked by name from no document outside docs/design/adr", r)
		}
	}
}

// TestGuideCodeBlocksTypeCheck holds the Go blocks of the README and the
// guides to the code: each is type-checked as a reader would paste it, so a
// renamed field, a changed signature or a := that redeclares fails here
// rather than in the reader's editor. A block that declares at package level
// is checked as a file, any other as the body of a function. The names a
// block leaves to the reader — ctx, ln, handle, the reader's own types — are
// the one error tolerated: "undefined: x", never "undefined: pkg.X". The
// architecture also shows signatures alone, whose missing body is its point.
func TestGuideCodeBlocksTypeCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("type-checks the module from source")
	}
	packages := importablePackages(t)
	fset := token.NewFileSet()
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	files := guidePages(t)
	const architecture = "docs/design/architecture.md"
	files = append([]string{"README.md", architecture}, files...)
	tolerated := regexp.MustCompile(`^(undefined: \w+|declared and not used: \w+|"[\w/.]+" imported and not used)$`)
	qualifier := regexp.MustCompile(`\b([a-z][a-z0-9]*)\.[A-Za-z]`)
	for _, f := range files {
		for _, b := range goBlocks(t, f) {
			var imports []string
			seen := map[string]bool{}
			for _, m := range qualifier.FindAllStringSubmatch(b.code, -1) {
				if path, ok := packages[m[1]]; ok && !seen[path] {
					seen[path] = true
					imports = append(imports, fmt.Sprintf("%q", path))
				}
			}
			head := "package guide\n"
			if len(imports) > 0 {
				head += "import (\n" + strings.Join(imports, "\n") + "\n)\n"
			}
			// The prefix is what goes before the block's first line. A body
			// that returns a value of its own — "return err" — was written
			// inside a function returning an error; any other, inside one
			// returning nothing, as a net/http handler does.
			var prefix, src string
			switch {
			case strings.HasPrefix(strings.TrimSpace(b.code), "package "):
				src = b.code
			case parses(head + b.code):
				prefix = head
				src = head + b.code
			case returnsAValue(head + "func _() {\n" + b.code + "\n}\n"):
				prefix = head + "func _() error {\n"
				src = prefix + b.code + "return nil\n}\n"
			default:
				prefix = head + "func _() {\n"
				src = prefix + b.code + "\n}\n"
			}
			at := func(p token.Pos) int { return b.line + fset.Position(p).Line - 1 - strings.Count(prefix, "\n") }
			file, err := parser.ParseFile(fset, f, src, parser.SkipObjectResolution)
			if err != nil {
				t.Errorf("%s:%d: the block does not parse: %v", f, b.line, err)
				continue
			}
			conf.Error = func(err error) {
				var te types.Error
				if !errors.As(err, &te) {
					t.Errorf("%s:%d: %v", f, b.line, err)
					return
				}
				signature := f == architecture && strings.HasSuffix(te.Msg, "missing function body")
				if !signature && !tolerated.MatchString(te.Msg) {
					t.Errorf("%s:%d: %s", f, at(te.Pos), te.Msg)
				}
			}
			_, _ = conf.Check("guide", fset, []*ast.File{file}, nil)
		}
	}
}

// goBlock is a fenced Go block of a document and the line its code starts on.
type goBlock struct {
	line int
	code string
}

// goBlocks returns the blocks fenced as ```go in a document.
func goBlocks(t *testing.T, path string) []goBlock {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a repository path, not input
	if err != nil {
		t.Fatal(err)
	}
	var out []goBlock
	var cur *goBlock
	var code strings.Builder
	for i, line := range strings.Split(string(b), "\n") {
		switch {
		case cur == nil && strings.TrimSpace(line) == "```go":
			cur = &goBlock{line: i + 2}
			code.Reset()
		case cur != nil && strings.TrimSpace(line) == "```":
			cur.code = code.String()
			out = append(out, *cur)
			cur = nil
		case cur != nil:
			code.WriteString(line)
			code.WriteByte('\n')
		}
	}
	return out
}

// parses reports whether src is a Go file as it stands.
func parses(src string) bool {
	_, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	return err == nil
}

// returnsAValue reports whether a return with results appears in src outside
// the function literals it holds: the block's own returns, not a handler's.
func returnsAValue(src string) bool {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	if err != nil {
		return false
	}
	found := false
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.ReturnStmt:
				found = found || len(n.Results) > 0
			}
			return !found
		})
	}
	return found
}

// importablePackages maps the name a block qualifies an identifier with to
// the package it means: the module's packages by their last element, and the
// standard library's where no module package takes the name — the shortest
// path when two share one, as crypto/rand and math/rand do.
func importablePackages(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	add := func(list string, prefer bool) {
		for path := range strings.FieldsSeq(list) {
			if strings.Contains(path, "internal") || strings.HasPrefix(path, "vendor/") {
				continue
			}
			name := path[strings.LastIndex(path, "/")+1:]
			if old, ok := out[name]; ok && (!prefer || strings.Count(old, "/") <= strings.Count(path, "/")) {
				continue
			}
			out[name] = path
		}
	}
	std, err := exec.Command("go", "list", "std").Output()
	if err != nil {
		t.Fatal(err)
	}
	module, err := exec.Command("go", "list", "./...").Output()
	if err != nil {
		t.Fatal(err)
	}
	add(string(std), true)
	for path := range strings.FieldsSeq(string(module)) {
		out[path[strings.LastIndex(path, "/")+1:]] = path
	}
	out["sluice"] = "github.com/mlagarrigue/sluice"
	return out
}

// zeroSays is how a field's doc comment says what its zero value does:
// "Zero means 64 MiB", "zero is no bound", "A zero ... is refused".
var zeroSays = regexp.MustCompile(`(?i)\bzero\b|\bunset\b|\bleft at 0\b|\brequired\b`)

// zeroIsTheProtocols names the fields whose zero is not a default but the
// protocol's own value, carried as is: a transport parameter announced as 0
// grants nothing (RFC 9000 §18.2), and DefaultConfig fills the defaults.
var zeroIsTheProtocols = map[string]bool{
	"TransportParameters.InitialMaxData": true, "TransportParameters.InitialMaxStreamDataUni": true,
	"TransportParameters.InitialMaxStreamDataBidiLocal": true, "TransportParameters.InitialMaxStreamDataBidiRemote": true,
	"TransportParameters.InitialMaxStreamsBidi": true, "TransportParameters.InitialMaxStreamsUni": true,
}

// ADR 0018: a numeric field of a configuration whose zero is not refused
// means a default the field's documentation names. Every integer or
// duration field of an exported configuration says what its zero does.
func TestConfigZeroValuesAreNamed(t *testing.T) {
	skip := []string{"example", "internal", "cmd", "benchmarks", "comparison", "interop", "audit"}
	numeric := map[string]bool{
		"int": true, "int32": true, "int64": true, "uint": true, "uint8": true,
		"uint16": true, "uint32": true, "uint64": true, "time.Duration": true, "float64": true,
	}
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if slices.Contains(skip, d.Name()) || (p != "." && strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || !ts.Name.IsExported() || !strings.HasSuffix(ts.Name.Name, "Config") && !strings.HasSuffix(ts.Name.Name, "Parameters") {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			prev := ""
			for _, field := range st.Fields.List {
				doc := field.Doc.Text() + field.Comment.Text()
				// "IPv4PrefixBits and IPv6PrefixBits are …": one comment
				// above two fields says for both.
				if field.Doc == nil && len(field.Names) > 0 && strings.Contains(prev, field.Names[0].Name) {
					doc = prev
				}
				prev = doc
				typ := types.ExprString(field.Type)
				if !numeric[typ] || len(field.Names) == 0 || !field.Names[0].IsExported() ||
					zeroIsTheProtocols[ts.Name.Name+"."+field.Names[0].Name] {
					continue
				}
				if !zeroSays.MatchString(doc) {
					t.Errorf("%s: %s.%s.%s (%s) does not say what its zero does (ADR 0018)", p, f.Name.Name, ts.Name.Name, field.Names[0].Name, typ)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestADR0002NamesEveryNestedModule: ADR 0002 lists the nested modules and
// says how many there are, and both drifted once — comparison/go-nethttp was
// the sixth go.mod under the root while the record still counted five. The
// section names every directory with a go.mod below the root, and its count
// in words, so a module added without its paragraph is red the day it lands.
func TestADR0002NamesEveryNestedModule(t *testing.T) {
	out, err := exec.Command("git", "ls-files", "--", "*go.mod").Output()
	if err != nil {
		t.Skipf("git ls-files: %v", err)
	}
	var mods []string
	for line := range strings.Lines(string(out)) {
		if dir := filepath.Dir(strings.TrimSpace(line)); dir != "." {
			mods = append(mods, filepath.ToSlash(dir))
		}
	}
	src, err := os.ReadFile("docs/design/adr/0002-dependency-graph.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(src), "### The nested modules")
	if !ok {
		t.Fatal("ADR 0002: no section \"The nested modules\"")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	words := []string{"No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve"}
	if len(mods) >= len(words) {
		t.Fatalf("%d nested modules; extend the words of this test", len(mods))
	}
	if want := words[len(mods)] + " such modules exist"; !strings.Contains(section, want) {
		t.Errorf("ADR 0002 does not say %q: %d go.mod below the root (%s)", want, len(mods), strings.Join(mods, ", "))
	}
	for _, m := range mods {
		if !strings.Contains(section, "`"+m+"`") && !strings.Contains(section, "`"+m+"/`") {
			t.Errorf("ADR 0002, The nested modules: %s has a go.mod and is not named", m)
		}
	}
}
