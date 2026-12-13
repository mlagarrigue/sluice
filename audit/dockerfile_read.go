package audit

import (
	"regexp"
	"strings"
)

// The Dockerfile's text cut into instructions, as BuildKit's parser cuts it
// (frontend/dockerfile/parser): the escape directive, the lines an
// instruction continues on, the comments between them, and the bodies of
// here-documents, which are a script's text and no instruction.

// A dockerfile is the instructions of a file, each on one line, and the
// character that escapes in them.
type dockerfile struct {
	escape       byte
	instructions []string
}

var (
	// dockerDirective is a comment at the top of the file that the builder
	// reads; the first line that is none ends them.
	dockerDirective = regexp.MustCompile(`(?i)^#\s*(syntax|escape|check)\s*=\s*(.+?)\s*$`)
	// takesHeredoc are the instructions a here-document may follow.
	takesHeredoc = regexp.MustCompile(`(?i)^(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\s`)
	heredocWord  = regexp.MustCompile(`^\d*<<(-?)([^<\s]+)$`)
)

func readDockerfile(text string) dockerfile {
	d := dockerfile{escape: '\\'}
	lines := strings.Split(strings.TrimPrefix(text, "\xef\xbb\xbf"), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	for _, line := range lines {
		m := dockerDirective.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			break
		}
		if strings.EqualFold(m[1], "escape") && m[2] == "`" {
			d.escape = '`'
		}
	}
	for i := 0; i < len(lines); {
		// What an instruction begins with is trimmed; what continues it keeps
		// its indentation, which is what parts "C\" from the next word.
		line := strings.TrimLeft(lines[i], " \t")
		i++
		if line == "" || line[0] == '#' {
			continue // a comment continues nothing, whatever it ends with
		}
		line, more := d.continued(line)
		parts := []string{line}
		for more && i < len(lines) {
			next := lines[i]
			i++
			if t := strings.TrimSpace(next); t == "" || t[0] == '#' {
				continue
			}
			next, more = d.continued(next)
			parts = append(parts, next)
		}
		line = strings.Join(parts, "")
		d.instructions = append(d.instructions, line)
		for _, end := range d.heredocs(line) {
			for i < len(lines) {
				body := lines[i]
				i++
				if end.tabs {
					body = strings.TrimLeft(body, "\t")
				}
				if body == end.word {
					break
				}
			}
		}
	}
	return d
}

// continued says whether the next line goes on with this one: its last
// character, blanks aside, is the escape, alone or after anything but
// another escape. It returns the line without it.
func (d *dockerfile) continued(line string) (string, bool) {
	t := strings.TrimRight(line, " \t")
	n := len(t)
	if n == 0 || t[n-1] != d.escape || (n > 1 && t[n-2] == d.escape) {
		return line, false
	}
	return t[:n-1], true
}

// A heredoc is the line that ends a here-document; tabs, whether it may be
// indented by tabs ("<<-").
type heredoc struct {
	word string
	tabs bool
}

func (d *dockerfile) heredocs(line string) []heredoc {
	if !takesHeredoc.MatchString(line) {
		return nil
	}
	var out []heredoc
	for _, w := range d.words(line) {
		if m := heredocWord.FindStringSubmatch(w); m != nil {
			out = append(out, heredoc{word: strings.Trim(m[2], `"'`), tabs: m[1] == "-"})
		}
	}
	return out
}

// words cuts an instruction at its blanks, a quoted stretch counting as
// part of its word.
func (d *dockerfile) words(s string) []string {
	var out []string
	var quote byte
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 && (c == ' ' || c == '\t') {
			if start >= 0 {
				out = append(out, s[start:i])
			}
			start = -1
			continue
		}
		if start < 0 {
			start = i
		}
		switch {
		case c == d.escape && quote != '\'':
			i++ // the next character stands for itself
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// A dockerStage is one FROM and the instructions under it.
type dockerStage struct {
	image string // what FROM named, as written
	as    string // its name under AS, empty when it has none
	lines []string
}

var fromLine = regexp.MustCompile(`(?i)^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$`)

// stages splits a Dockerfile into its stages. What stands before the first
// FROM — an ARG, nothing else is allowed there — is in none.
func stages(text string) []dockerStage {
	var out []dockerStage
	for _, line := range readDockerfile(text).instructions {
		if m := fromLine.FindStringSubmatch(line); m != nil {
			out = append(out, dockerStage{image: m[1], as: m[2]})
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].lines = append(out[len(out)-1].lines, line)
		}
	}
	return out
}

// parent is the place of the earlier stage that stage i starts from, -1
// when it starts from an image. Stage names are case-insensitive.
func parent(ss []dockerStage, i int) int {
	for j := i - 1; j >= 0; j-- {
		if ss[j].as != "" && strings.EqualFold(ss[j].as, ss[i].image) {
			return j
		}
	}
	return -1
}

// lineage is the stage the image is — the last one, which docker build
// produces when no target is named — then the stages it starts from, down
// to the one that starts from an image.
func lineage(ss []dockerStage) []dockerStage {
	var out []dockerStage
	for i := len(ss) - 1; i >= 0; i = parent(ss, i) {
		out = append(out, ss[i])
	}
	return out
}

// A variable is one name an ENV or an ARG sets. Its value is read only to
// know whether there is one: it is never kept, so no report can quote it.
type variable struct {
	instruction string // ENV or ARG
	name        string // empty when it is not written as a name is
	secret      bool   // it is named as a secret is
	hasValue    bool
}

var (
	envOrArg     = regexp.MustCompile(`(?i)^(?:ONBUILD\s+)?(ENV|ARG)\s+(.*)$`)
	secretName   = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)`)
	variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// variables reads every ENV and ARG of the file, the ARG before the first
// FROM included: "name=value" words, the value quoted or not, and for an ENV
// the older "name value…" form, where the first word is the name and the
// rest its value.
func (d *dockerfile) variables() []variable {
	var out []variable
	for _, line := range d.instructions {
		m := envOrArg.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		instruction, words := strings.ToUpper(m[1]), d.words(m[2])
		add := func(name string, hasValue bool) {
			v := variable{instruction: instruction, secret: secretName.MatchString(name), hasValue: hasValue}
			if name = strings.Trim(name, `"'`); variableName.MatchString(name) {
				v.name = name
			}
			out = append(out, v)
		}
		if instruction == "ENV" && len(words) > 0 && !strings.Contains(words[0], "=") {
			if strings.HasPrefix(words[0], "--") {
				continue // ENV --unset takes names away
			}
			add(words[0], len(words) > 1)
			continue
		}
		for i, w := range words {
			name, value, isPair := strings.Cut(w, "=")
			if instruction == "ENV" && !isPair && i > 0 {
				// Docker refuses the word; whoever wrote it meant it as the
				// value of the name before.
				out[len(out)-1].hasValue = true
				continue
			}
			add(name, strings.Trim(value, `"'`) != "")
		}
	}
	return out
}
