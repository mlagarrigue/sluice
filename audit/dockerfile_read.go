package audit

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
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
	// stages are the FROM instructions with what is under each, and global
	// the ARG before the first, which are all a FROM may name.
	stages []dockerStage
	global map[string]dockerValue
	// unread are the places the audit did not understand, each by its line
	// and never by its text, which may hold a secret. What stands there, and
	// after a here-document that nothing ends, is in no other field.
	unread []notRead

	users map[int][]dockerUser // what usersOf found, by stage
}

var (
	// dockerDirective is a comment at the top of the file that the builder
	// reads; the first line that is none ends them.
	dockerDirective = regexp.MustCompile(`(?i)^#\s*(syntax|escape|check)\s*=\s*(.+?)\s*$`)
	// dockerInstruction is every instruction there is, with something after.
	dockerInstruction = regexp.MustCompile(`(?i)^(?:ONBUILD\s+)?(?:ADD|ARG|CMD|COPY|ENTRYPOINT|ENV|EXPOSE|FROM|HEALTHCHECK|LABEL|MAINTAINER|RUN|SHELL|STOPSIGNAL|USER|VOLUME|WORKDIR)\s+\S`)
	fromWord          = regexp.MustCompile(`(?i)^FROM\s`)
	// takesHeredoc are the instructions a here-document may follow.
	takesHeredoc = regexp.MustCompile(`(?i)^(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\s`)
	heredocWord  = regexp.MustCompile(`^\d*<<(-?)\s*([^<]*)$`)
)

func readDockerfile(text string) *dockerfile {
	d := &dockerfile{escape: '\\', users: map[int][]dockerUser{}}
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
		line := strings.TrimLeftFunc(lines[i], unicode.IsSpace)
		i++
		if line == "" || line[0] == '#' {
			continue // a comment continues nothing, whatever it ends with
		}
		at := i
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
		if !dockerInstruction.MatchString(line) || (fromWord.MatchString(line) && !fromLine.MatchString(line)) {
			d.unread = append(d.unread, notRead{"line " + strconv.Itoa(at) + ", which is no instruction it knows", "a line that is no instruction"})
			continue
		}
		d.instructions = append(d.instructions, line)
		for _, end := range heredocs(line) {
			ended := false
			for !ended && i < len(lines) {
				body := lines[i]
				i++
				if end.tabs {
					body = strings.TrimLeft(body, "\t")
				}
				ended = body == end.word
			}
			if !ended {
				d.unread = append(d.unread, notRead{"what follows line " + strconv.Itoa(at) + ", a here-document that no line ends", "a here-document that no line ends"})
				break
			}
		}
	}
	d.cut()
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

// heredocs are the here-documents a line opens. Their words are a shell's:
// its backslash escapes there, whatever the file's own escape, and a quote
// that nothing closes leaves none.
func heredocs(line string) []heredoc {
	if !takesHeredoc.MatchString(line) {
		return nil
	}
	words, closed := shellWords(line)
	if !closed {
		return nil
	}
	var out []heredoc
	for _, w := range words {
		if m := heredocWord.FindStringSubmatch(w); m != nil {
			if word := unquoted(m[2], '\\'); word != "" {
				out = append(out, heredoc{word: word, tabs: m[1] == "-"})
			}
		}
	}
	return out
}

// shellWords cuts a line at its blanks, those quoted, escaped, or after a
// "<<" aside; closed is false when a quote is left open.
func shellWords(s string) (out []string, closed bool) {
	var quote rune
	var word []rune
	escaped := false
	runes := []rune(s)
	for i, c := range runes {
		switch {
		case escaped:
			escaped = false
		case c == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case unicode.IsSpace(c):
			if opens := strings.TrimRightFunc(string(word), unicode.IsSpace); strings.HasSuffix(opens, "<<") && i+1 < len(runes) {
				break
			}
			if len(word) > 0 {
				out = append(out, string(word))
			}
			word = word[:0]
			continue
		}
		word = append(word, c)
	}
	if len(word) > 0 {
		out = append(out, string(word))
	}
	return out, quote == 0
}

// unquoted is a word without its quotes and its escapes, wherever they
// stand in it: \EOF, E"O"F and 'EOF' are one.
func unquoted(s string, escape byte) string {
	return written(s, escape, func(string) (string, int) { return "$", 1 })
}

// written is a word as a shell would pass it on, its quotes and its escapes
// taken off. variable is given what begins with a "$" that is neither
// escaped nor between single quotes, and returns what stands there and the
// length it replaces.
func written(s string, escape byte, variable func(string) (string, int)) string {
	var out strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == escape && quote != '\'' && i+1 < len(s):
			i++
			if quote == '"' && s[i] != '"' && s[i] != '$' && s[i] != escape {
				out.WriteByte(escape) // it escapes nothing else there
			}
			out.WriteByte(s[i])
		case c == escape && quote != '\'': // the last character escapes nothing
		case c == '$' && quote != '\'':
			text, n := variable(s[i:])
			out.WriteString(text)
			i += n - 1
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

// words cuts an instruction at its blanks, a quoted stretch counting as
// part of its word.
func (d *dockerfile) words(s string) []string {
	var out []string
	var quote rune
	start, escaped := -1, false
	for i, c := range s {
		if quote == 0 && !escaped && unicode.IsSpace(c) {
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
		case escaped: // the character stands for itself
			escaped = false
		case c == rune(d.escape) && quote != '\'':
			escaped = true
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

// cut parts the instructions into stages, and reads what stands before the
// first: an ARG, nothing else is allowed there.
func (d *dockerfile) cut() {
	before := newDockerScope()
	for _, line := range d.instructions {
		if m := fromLine.FindStringSubmatch(line); m != nil {
			d.stages = append(d.stages, dockerStage{image: m[1], as: m[2]})
			continue
		}
		if len(d.stages) > 0 {
			last := &d.stages[len(d.stages)-1]
			last.lines = append(last.lines, line)
			continue
		}
		d.set(before, line)
	}
	d.global = before.vars
	if len(d.stages) == 0 {
		d.unread = append(d.unread, notRead{"no line of it is a FROM", "no FROM"})
	}
}

// A variable is one name an ENV or an ARG sets. Its value is read only to
// know whether there is one: it is never kept, so no report can quote it.
type variable struct {
	instruction string // ENV or ARG
	name        string // empty when it is not written as a name is
	secret      bool   // it is named as a secret is, and its value may be one
	hasValue    bool
}

var (
	envOrArg     = regexp.MustCompile(`(?i)^(?:ONBUILD\s+)?(ENV|ARG)\s+(.*)$`)
	secretName   = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)`)
	variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// tokenizer is a word that "token" begins and that names no secret.
	tokenizer = regexp.MustCompile(`(?i)tokeni[sz]`)
	// secretFile is the name of a variable that gives the file a secret is
	// in, as the official images read POSTGRES_PASSWORD_FILE.
	secretFile = regexp.MustCompile(`(?i)_(file|path|dir)$`)
)

// namedSecret says whether a variable is named as a secret is, value being
// no path of one.
func namedSecret(name, value string) bool {
	if secretFile.MatchString(name) && strings.Contains(value, "/") {
		return false
	}
	return secretName.MatchString(tokenizer.ReplaceAllString(name, ""))
}

// An assignment is one name an ENV or an ARG sets, its value as written.
type assignment struct {
	name, value string
	set         bool // an ARG may give a name alone
}

// assignments reads the rest of an ENV or an ARG: "name=value" words, the
// value quoted or not, and for an ENV the older "name value…" form, where
// the first word is the name and the rest its value. What --unset takes
// away is in unset.
func (d *dockerfile) assignments(instruction, rest string) (out []assignment, unset []string) {
	words := d.words(rest)
	if instruction == "ENV" && len(words) > 0 && !strings.Contains(words[0], "=") {
		if strings.HasPrefix(words[0], "--") {
			return nil, words[1:]
		}
		return []assignment{{name: words[0], value: strings.Join(words[1:], " "), set: len(words) > 1}}, nil
	}
	for _, w := range words {
		name, value, isPair := strings.Cut(w, "=")
		if instruction == "ENV" && !isPair {
			// Docker refuses the word; whoever wrote it meant it as the
			// value of the name before.
			last := &out[len(out)-1]
			last.value, last.set = last.value+" "+w, true
			continue
		}
		out = append(out, assignment{name: name, value: value, set: isPair})
	}
	return out, nil
}

// variables reads every ENV and ARG of the file, the ARG before the first
// FROM included.
func (d *dockerfile) variables() []variable {
	var out []variable
	for _, line := range d.instructions {
		m := envOrArg.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		instruction := strings.ToUpper(m[1])
		all, _ := d.assignments(instruction, m[2])
		for _, a := range all {
			v := variable{instruction: instruction, secret: namedSecret(a.name, a.value), hasValue: strings.Trim(a.value, `"' `) != ""}
			if name := strings.Trim(a.name, `"'`); variableName.MatchString(name) {
				v.name = name
			}
			out = append(out, v)
		}
	}
	return out
}
