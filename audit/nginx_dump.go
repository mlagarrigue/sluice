package audit

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// What nginx -T prints: every file nginx read, whole, each behind a line
// "# configuration file <path>:", the main one first. An include in it is
// read in its place, so that a server of conf.d stands in the http block
// that includes it and inherits what that block sets.

// ngxFile is one file of a dump, and the line of the dump it starts on.
type ngxFile struct {
	text string
	line int
}

// ngxDump is a dump cut into its files, by their cleaned paths.
type ngxDump struct {
	main  string
	names []string // sorted, the order glob(3) gives a mask's files in
	files map[string]ngxFile
}

// What one configuration may ask of the audit once every include is read in
// its place: a few files that include one another twice double at each
// level, a mask is tried on every file of the dump, and a directive is looked
// for in each block around the one it serves. An installation of a thousand
// sites that each include a few snippets is within each bound.
const (
	maxNginxOpens = 10_000   // files read, one counted each time it is included
	maxNginxText  = 4 << 20  // bytes of their text
	maxNginxMasks = 64 << 20 // names a mask is tried on, and the bytes of both multiplied where it may match
	maxNginxDepth = 100      // blocks one in another
)

var (
	// ngxWords are nginx's own words on the test and the messages of its
	// error log, on lines of their own. They come by another output than the
	// files, between two lines of them in a capture of both, and no directive
	// starts so.
	ngxWords = regexp.MustCompile(`(?m)^(?:nginx: |\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[).*$`)
	// ngxStart is what the scripts of the official image print as they start
	// it, before the first file.
	ngxStart = regexp.MustCompile(`^\S+\.(?:sh|envsh): `)
	// ngxTested is how nginx -T ends its test, on the output it does not print
	// the files on: a text that holds it is a capture of both.
	ngxTested = regexp.MustCompile(`nginx: configuration file .* test is successful\r?\n`)
	// ngxSaid are messages of that other output, wherever they fall.
	ngxSaid = regexp.MustCompile(`(?:(?:nginx: (?:the )?configuration file .* (?:syntax is ok|test is successful)\r?|` +
		`(?:nginx:|\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[[a-z]+\] .*)\n)+`)
	// ngxBlank is what may end a line, and the blank lines after it.
	ngxBlank = regexp.MustCompile(`\s*\n`)
)

// ngxHeader reads the line that names a file of a dump.
func ngxHeader(l string) (name string, is bool) {
	name, is = strings.CutPrefix(strings.TrimRight(l, "\r\n"), "# configuration file ")
	name, colon := strings.CutSuffix(name, ":")
	return name, is && colon && path.IsAbs(name)
}

// ngxUnspaced is a file's text without its blank lines: those nginx's messages
// leave are not its own.
func ngxUnspaced(text string) string {
	return ngxBlank.ReplaceAllString(strings.TrimSpace(text), "\n")
}

// ngxJoined takes nginx's messages out of the lines they cut. The line
// feeds they took with them come after the line joined again, so that each
// line keeps its number. It returns the line it cannot join, if there is one:
// what follows a comment cut may be its end, or a directive after a comment
// that quotes nginx.
func ngxJoined(text string) (joined string, doubt int) {
	if !ngxTested.MatchString(text) {
		return text, 0
	}
	var b strings.Builder
	at, owed := 0, 0
	write := func(s string) {
		if i := strings.IndexByte(s, '\n') + 1; i > 0 {
			b.WriteString(s[:i])
			b.WriteString(strings.Repeat("\n", owed))
			s, owed = s[i:], 0
		}
		b.WriteString(s)
	}
	for _, m := range ngxSaid.FindAllStringIndex(text, -1) {
		cut := text[at+strings.LastIndexByte(text[at:m[0]], '\n')+1 : m[0]]
		write(text[at:m[0]])
		at = m[1]
		if cut == "" && owed == 0 {
			write(text[m[0]:m[1]]) // on lines of its own
			continue
		}
		rest, _, _ := strings.Cut(text[at:], "\n")
		next := strings.TrimSpace(rest)
		_, isHead := ngxHeader(cut + rest)
		if owed > 0 || strings.Contains(cut, "#") && !isHead && next != "" && next[0] != '#' {
			return text, strings.Count(text[:m[0]], "\n") + 1
		}
		owed = strings.Count(text[m[0]:m[1]], "\n")
	}
	write(text[at:])
	return b.String(), 0
}

// nginxDump cuts a dump into its files, and says whether text is one: a
// dump has nothing before its first file but what was said of the run, and
// names each by the absolute path nginx opened, where a comment may say
// anything. A file included under two spellings of its path is printed under
// each, and is one file here; a name printed twice, or two contents under one
// path, are two dumps.
func nginxDump(text string) (d *ngxDump, isDump bool, err error) {
	type section struct {
		name             string // as printed
		line, start, end int    // the line of its name; its text
	}
	text, doubt := ngxJoined(text)
	if doubt > 0 && strings.Contains(text, "# configuration file /") {
		return nil, false, fmt.Errorf("line %d: nginx's own messages cut a line of the dump: give what it prints on its standard output alone (nginx -T 2>/dev/null)", doubt)
	}
	var sections []section
	line, at := 1, 0
	for l := range strings.Lines(text) {
		head, isHead := ngxHeader(l)
		n := len(sections)
		switch {
		case isHead && (n > 0 || !strings.ContainsAny(head, " \t")):
			if n > 0 {
				sections[n-1].end = at
			}
			sections = append(sections, section{name: head, line: line, start: at + len(l)})
		case n == 0 && strings.TrimSpace(l) != "" && l[0] != '#' && !ngxWords.MatchString(l) && !ngxStart.MatchString(l):
			return nil, false, nil // an ordinary file
		}
		at += len(l)
		line++
	}
	if len(sections) == 0 {
		return nil, false, nil // an ordinary file
	}
	sections[len(sections)-1].end = len(text)

	d = &ngxDump{main: path.Clean(sections[0].name), files: map[string]ngxFile{}}
	printed := map[string]bool{}
	for _, s := range sections {
		name, body := path.Clean(s.name), ngxWords.ReplaceAllString(text[s.start:s.end], "")
		first, again := d.files[name]
		if printed[s.name] || again && ngxUnspaced(first.text) != ngxUnspaced(body) {
			return nil, false, fmt.Errorf("line %d: an nginx -T dump with %s twice, first on line %d: give one dump", s.line, name, first.line-1)
		}
		printed[s.name] = true
		if !again {
			d.files[name] = ngxFile{text: body, line: s.line + 1}
			d.names = append(d.names, name)
		}
	}
	slices.Sort(d.names)
	return d, true, nil
}

// matching returns the files an include names, a relative name taken from
// the main file's directory as nginx does; false when the dump does not
// hold it. A mask no file of the dump matches matched none when nginx read
// it, and names none: nginx prints every file it opens.
func (p *ngxParser) matching(include string) (names []string, held bool, err error) {
	d := p.dump
	if !path.IsAbs(include) {
		include = path.Join(path.Dir(d.main), include)
	}
	include = path.Clean(include)
	if !strings.ContainsAny(include, "*?[") {
		_, ok := d.files[include]
		return []string{include}, ok, nil
	}
	plain := include[:strings.IndexAny(include, `*?[\`)] // what every name it matches begins with
	mask := strings.ReplaceAll(include, "[!", "[^")      // glob(3)'s negation, as path.Match writes it
	held = true
	for _, name := range d.names {
		p.masks++
		begins := strings.HasPrefix(name, plain)
		if begins {
			p.masks += len(include) * len(name)
		}
		if p.masks > maxNginxMasks {
			return nil, false, errors.New("more include masks, on more files, than the audit compares")
		}
		if !begins {
			continue
		}
		ok, err := path.Match(mask, name)
		held = held && err == nil // a mask path.Match does not read may have matched
		if ok {
			names = append(names, name)
		}
	}
	return names, held, nil
}

// include reads the files d names into the block it stands in; false when
// the configuration read does not hold them.
func (p *ngxParser) include(d, into *ngxBlock) (bool, error) {
	if p.dump == nil || len(d.Args) != 1 {
		return false, nil
	}
	names, held, err := p.matching(d.Args[0])
	if err != nil || !held {
		return false, err
	}
	for _, name := range names {
		if err := p.file(name, into); err != nil {
			return false, err
		}
	}
	return true, nil
}

// file reads one file of the dump into a block.
func (p *ngxParser) file(name string, into *ngxBlock) error {
	if slices.Contains(p.open, name) {
		return fmt.Errorf("%s includes itself", name)
	}
	f := p.dump.files[name]
	p.opens++
	if p.opens > maxNginxOpens {
		return fmt.Errorf("more than %d files once its includes are read", maxNginxOpens)
	}
	if err := p.reads(f.text); err != nil {
		return err
	}
	p.read[name] = true
	p.open = append(p.open, name)
	defer func() { p.open = p.open[:len(p.open)-1] }()
	return p.parse(f.text, f.line, into)
}

// reads counts a text to read.
func (p *ngxParser) reads(text string) error {
	if p.size += len(text); p.size > maxNginxText {
		return fmt.Errorf("more than %d bytes once its includes are read", maxNginxText)
	}
	return nil
}

// unreadInclude says whether a directive left in the tree is an include the
// audit did not read. mime.types maps extensions to content types: no rule
// reads it.
func unreadInclude(d *ngxBlock) bool {
	return d.Name == "include" && len(d.Args) > 0 && path.Base(d.Args[0]) != "mime.types"
}

// ngxUnread is a file of an nginx configuration the audit did not read, and
// the blocks whose directives it may hold.
type ngxUnread struct {
	notRead
	contexts []string // of ngxContexts, or ngxTable
	above    bool     // it includes the configuration, and may set what this one lacks
}

// holds says whether the file may hold a directive of one of the contexts.
func (u ngxUnread) holds(contexts []string) bool {
	return slices.ContainsFunc(u.contexts, func(c string) bool { return slices.Contains(contexts, c) })
}

// ngxContexts are the blocks of the main file that hold servers: nginx
// refuses a second one of each.
var ngxContexts = []string{"http", "stream", "mail"}

// ngxTable stands for the blocks of ngxTables, which hold values and no server
// directive.
const ngxTable = "table"

var ngxTables = []string{"events", "types", "map", "geo", "split_clients", "charset_map"}

// mayHold returns the contexts whose directives an include not read may
// hold: those of the block it stands in, and in the main context the blocks
// the configuration lacks.
func (b *ngxBlock) mayHold() []string {
	c := b.Parent
	for ; c.Parent != nil; c = c.Parent {
		if slices.Contains(ngxTables, c.Name) {
			return []string{ngxTable}
		}
		if slices.Contains(ngxContexts, c.Name) {
			return []string{c.Name}
		}
	}
	if b.Parent != c {
		return ngxContexts // in a server saved without the block that includes it
	}
	return slices.DeleteFunc(slices.Clone(ngxContexts), func(name string) bool { return len(c.own(name)) > 0 })
}

// fragment returns the context a configuration that another file includes is
// read in, when it is one: a server, or what stands in one, outside an
// http, a stream or a mail block.
func (b *ngxBlock) fragment() (context string, is bool) {
	if !slices.ContainsFunc(b.Kids, func(k *ngxBlock) bool {
		return slices.Contains([]string{"server", "location", "upstream", "proxy_pass"}, k.Name)
	}) {
		return "", false
	}
	if len(b.all("proxy_pass")) > 0 && len(b.http("proxy_pass")) == 0 {
		return "stream", true
	}
	return "http", true
}

// parseNginx reads an nginx configuration, one file or an nginx -T dump,
// and returns its tree with the files it names that were not read.
func parseNginx(text string, dump *ngxDump) (root *ngxBlock, unread []ngxUnread, err error) {
	root = &ngxBlock{Name: "main"}
	p := &ngxParser{dump: dump, read: map[string]bool{}}
	if dump == nil {
		if err = p.reads(text); err == nil {
			err = p.parse(text, 1, root)
		}
	} else {
		err = p.file(dump.main, root)
	}
	if err != nil {
		return nil, nil, err
	}
	for _, d := range root.all("include") {
		if unreadInclude(d) {
			what := "include " + d.Args[0]
			unread = append(unread, ngxUnread{notRead{fmt.Sprintf("%s (line %d)", what, d.Line), bounded(what)}, d.mayHold(), false})
		}
	}
	if context, is := root.fragment(); is {
		what := "the file whose " + context + " block includes this one"
		unread = append(unread, ngxUnread{notRead{what, what}, []string{context}, true})
	}
	if dump != nil {
		for _, name := range dump.names {
			if !p.read[name] {
				what := notRead{fmt.Sprintf("%s (line %d), which no include read names", name, dump.files[name].line-1), bounded("file " + name)}
				unread = append(unread, ngxUnread{what, ngxContexts, false})
			}
		}
	}
	return root, unread, nil
}
