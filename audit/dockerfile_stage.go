package audit

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// What a stage starts from and who it runs as, the variables that say so
// given the values the file gives them by default. A value the file does
// not give — a platform's, one the base image sets — is not known, and what
// hangs on it is not either.

// A dockerValue is a variable's: known when the file gives it, or says that
// it has none (set is false then).
type dockerValue struct {
	text       string
	set, known bool
}

// A dockerScope is the variables an instruction sees: the last ENV or ARG of
// a name. env is the part of it that a stage made from this one sees.
type dockerScope struct {
	vars, env map[string]dockerValue
	// image says whether the image the stage starts from may set others.
	image bool
}

func newDockerScope() *dockerScope {
	return &dockerScope{vars: map[string]dockerValue{}, env: map[string]dockerValue{}}
}

func (s *dockerScope) get(name string) dockerValue {
	if v, ok := s.vars[name]; ok {
		return v
	}
	return dockerValue{known: !s.image}
}

// platformArg are the arguments the builder sets itself.
var platformArg = regexp.MustCompile(`^(TARGET|BUILD)(PLATFORM|OS|ARCH|VARIANT|STAGE)`)

// set takes the ENV or the ARG that line may be into the scope.
func (d *dockerfile) set(s *dockerScope, line string) {
	m := envOrArg.FindStringSubmatch(line)
	if m == nil || onbuild.MatchString(line) {
		return
	}
	instruction := strings.ToUpper(m[1])
	all, unset := d.assignments(instruction, m[2])
	for _, name := range unset {
		s.vars[name], s.env[name] = dockerValue{known: true}, dockerValue{known: true}
	}
	values := map[string]dockerValue{} // each is read in the scope before the line
	for _, a := range all {
		name := unquoted(a.name, d.escape)
		switch v, global := d.global[name]; {
		case a.set:
			text := d.expand(a.value, s)
			values[name] = dockerValue{text: text, set: true, known: !strings.Contains(text, notKnown)}
		case global:
			values[name] = v
		case platformArg.MatchString(name):
			values[name] = dockerValue{}
		}
	}
	maps.Copy(s.vars, values)
	if instruction == "ENV" {
		maps.Copy(s.env, values)
	}
}

// notKnown stands in a text for what a variable not known would put there.
const notKnown = "\x00"

// dockerReference is a variable's: $name, ${name}, or ${name:-word} and its
// like, whose word is a plain one.
var dockerReference = regexp.MustCompile(`^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:(:?)([-+])([^{}$"'\\` + "`" + `]*))?\})`)

// maxExpansion is how many bytes the variables of a word may put in it, far
// past any image's name or user's: each of a few lines may double the one
// before it.
const maxExpansion = 4096

// expand writes out the variables of a word, without its quotes and its
// escapes. One that they make longer than maxExpansion is not known.
func (d *dockerfile) expand(word string, s *dockerScope) string {
	added := 0
	return written(word, d.escape, func(rest string) (string, int) {
		if m := dockerReference.FindStringSubmatch(rest); m != nil {
			text := d.reference(m, s)
			if added += len(text); added <= maxExpansion {
				return text, len(m[0])
			}
		}
		return notKnown, len(rest)
	})
}

// reference is what a match of dockerReference stands for.
func (d *dockerfile) reference(m []string, s *dockerScope) string {
	v := s.get(m[1] + m[2])
	if !v.known {
		return notKnown
	}
	has := v.set && (m[3] == "" || v.text != "")
	switch {
	case m[4] == "-" && !has, m[4] == "+" && has:
		return m[5]
	case m[4] == "+":
		return ""
	}
	return v.text
}

// imageOf is what the FROM of stage i names, its variables written out.
func (d *dockerfile) imageOf(i int) string {
	image := d.expand(d.stages[i].image, &dockerScope{vars: d.globals()})
	if image == "" {
		return notKnown // the build gives it, or fails
	}
	return image
}

// globals are the arguments a FROM may name, the platform's among them.
func (d *dockerfile) globals() map[string]dockerValue {
	out := map[string]dockerValue{}
	for _, name := range []string{
		"TARGETPLATFORM", "TARGETOS", "TARGETARCH", "TARGETVARIANT", "TARGETSTAGE",
		"BUILDPLATFORM", "BUILDOS", "BUILDARCH", "BUILDVARIANT",
	} {
		out[name] = dockerValue{}
	}
	maps.Copy(out, d.global)
	return out
}

// parents are the places of the earlier stages that stage i starts from,
// none when it starts from an image: the nearest of the name, or each that
// the name may be when a part of it is not known, build-${TARGETARCH}.
// Stage names are case-insensitive.
func (d *dockerfile) parents(i int) []int {
	image := d.imageOf(i)
	if strings.Trim(image, notKnown) == "" {
		return nil
	}
	literal := strings.Split(image, notKnown)
	for j := range literal {
		literal[j] = regexp.QuoteMeta(literal[j])
	}
	name, err := regexp.Compile("(?i)^" + strings.Join(literal, ".*") + "$")
	if err != nil {
		return nil
	}
	var out []int
	for j := i - 1; j >= 0; j-- {
		if d.stages[j].as != "" && name.MatchString(d.stages[j].as) {
			out = append(out, j)
			if len(literal) == 1 {
				break
			}
		}
	}
	return out
}

// onbuild is an instruction of the images made from this one.
var onbuild = regexp.MustCompile(`(?i)^ONBUILD\s+`)

// lines are those of stage i started from stage p, -1 for an image, what p
// keeps for it first.
func (d *dockerfile) lines(i, p int) []string {
	if p < 0 {
		return d.stages[i].lines
	}
	var out []string
	for _, line := range d.stages[p].lines {
		if onbuild.MatchString(line) {
			out = append(out, onbuild.ReplaceAllString(line, ""))
		}
	}
	return append(out, d.stages[i].lines...)
}

// scope is what the lines of stage i, started from stage p, see once run.
func (d *dockerfile) scope(i, p int, lines []string) *dockerScope {
	s := newDockerScope()
	if p >= 0 {
		from := -1
		switch up := d.parents(p); len(up) {
		case 0:
		case 1:
			from = up[0]
		default:
			s.image = true // one of several
		}
		if !s.image {
			above := d.scope(p, from, d.lines(p, from))
			s.vars, s.env, s.image = maps.Clone(above.env), above.env, above.image
		}
	} else {
		s.image = !strings.EqualFold(d.imageOf(i), "scratch")
	}
	for _, line := range lines {
		d.set(s, line)
	}
	return s
}

// A dockerUser is who a stage may run as.
type dockerUser struct {
	written string // the USER as written, empty when none is
	name    string // its variables written out
	base    string // the image that may set one, when none is written
	stages  int64  // how many of those it may start from run as that one
}

var userLine = regexp.MustCompile(`(?i)^USER\s+(.*\S)`)

// usersOf are who stage i may run as: its last USER, or the one of the
// nearest stage it starts from that sets one.
func (d *dockerfile) usersOf(i int) []dockerUser {
	if out, ok := d.users[i]; ok {
		return out
	}
	var out []dockerUser
	add := func(u dockerUser, own bool) {
		at := slices.IndexFunc(out, func(v dockerUser) bool { return v.written == u.written && v.name == u.name && v.base == u.base })
		switch {
		case at < 0:
			out = append(out, u)
		case !own: // its own USER is one, whatever it starts from
			out[at].stages += u.stages
		}
	}
	from := d.parents(i)
	if len(from) == 0 {
		from = []int{-1}
	}
	for _, p := range from {
		lines := d.lines(i, p)
		at := len(lines) - 1
		for at >= 0 && !userLine.MatchString(lines[at]) {
			at--
		}
		switch {
		case at >= 0:
			written := userLine.FindStringSubmatch(lines[at])[1]
			name, own := d.expand(written, d.scope(i, p, lines[:at])), false
			if kept := len(lines) - len(d.stages[i].lines); at >= kept {
				// Its own USER, unless a variable is for the stage it starts from to give.
				alone := newDockerScope()
				alone.image = true
				for _, line := range lines[kept:at] {
					d.set(alone, line)
				}
				own = !strings.Contains(d.expand(written, alone), notKnown)
			}
			add(dockerUser{written: written, name: name, stages: 1}, own)
		case p < 0:
			add(dockerUser{base: d.stages[i].image, stages: 1}, true)
		default:
			for _, u := range d.usersOf(p) {
				add(u, false)
			}
		}
	}
	d.users[i] = out
	return out
}

// basesOf are the places of the stages whose image stage i is made on,
// through the stages between.
func (d *dockerfile) basesOf(i int) []int {
	seen := map[int]bool{}
	var out []int
	for next := []int{i}; len(next) > 0; next = next[1:] {
		if seen[next[0]] {
			continue
		}
		seen[next[0]] = true
		up := d.parents(next[0])
		if len(up) == 0 {
			out = append(out, next[0])
		}
		next = append(next, up...)
	}
	return out
}
