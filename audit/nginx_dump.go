package audit

import (
	"fmt"
	"path"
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

// ngxDump is a dump cut into its files.
type ngxDump struct {
	main  string
	names []string // sorted, the order glob(3) gives a mask's files in
	files map[string]ngxFile
}

// maxNginxText bounds the text read once every include is in its place: a
// few files that include one another twice would otherwise double at each
// level.
const maxNginxText = 16 << 20

// nginxDump cuts a dump into its files, nil when text is not one: a dump
// has nothing before its first file but what nginx says of the test.
func nginxDump(text string) (*ngxDump, error) {
	d := &ngxDump{files: map[string]ngxFile{}}
	name, start, line, at := "", 0, 1, 0
	end := func(to int) {
		if name != "" {
			f := d.files[name]
			f.text = text[start:to]
			d.files[name] = f
		}
	}
	for l := range strings.Lines(text) {
		head, isHead := strings.CutPrefix(strings.TrimRight(l, "\r\n"), "# configuration file ")
		head, colon := strings.CutSuffix(head, ":")
		switch {
		case isHead && colon:
			end(at)
			name, start = path.Clean(head), at+len(l)
			if f, twice := d.files[name]; twice {
				return nil, fmt.Errorf("line %d: an nginx -T dump with %s twice, first on line %d: give one dump", line, name, f.line-1)
			}
			d.files[name] = ngxFile{line: line + 1}
			d.names = append(d.names, name)
		case name == "" && strings.TrimSpace(l) != "" && l[0] != '#' && !strings.HasPrefix(l, "nginx: "):
			return nil, nil //nolint:nilnil // no dump and no fault: an ordinary file
		}
		at += len(l)
		line++
	}
	end(len(text))
	if name == "" {
		return nil, nil //nolint:nilnil // no dump and no fault: an ordinary file
	}
	d.main = d.names[0]
	slices.Sort(d.names)
	return d, nil
}

// matching returns the files an include names, a relative name taken from
// the main file's directory as nginx does; false when the dump does not
// hold it. A mask no file of the dump matches matched none when nginx read
// it, and names none: nginx prints every file it opens.
func (d *ngxDump) matching(include string) ([]string, bool) {
	if !path.IsAbs(include) {
		include = path.Join(path.Dir(d.main), include)
	}
	include = path.Clean(include)
	if !strings.ContainsAny(include, "*?[") {
		_, ok := d.files[include]
		return []string{include}, ok
	}
	mask := strings.ReplaceAll(include, "[!", "[^") // glob(3)'s negation, as path.Match writes it
	var out []string
	for _, name := range d.names {
		ok, err := path.Match(mask, name)
		if err != nil {
			return nil, false
		}
		if ok {
			out = append(out, name)
		}
	}
	return out, true
}

// include reads the files d names into the block it stands in; false when
// the configuration read does not hold them.
func (p *ngxParser) include(d, into *ngxBlock) (bool, error) {
	if p.dump == nil || len(d.Args) != 1 {
		return false, nil
	}
	names, ok := p.dump.matching(d.Args[0])
	if !ok {
		return false, nil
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
	if p.size += len(f.text); p.size > maxNginxText {
		return fmt.Errorf("more than %d bytes once its includes are read", maxNginxText)
	}
	p.read[name] = true
	p.open = append(p.open, name)
	defer func() { p.open = p.open[:len(p.open)-1] }()
	return p.parse(f.text, f.line, into)
}

// unreadInclude says whether a directive left in the tree is an include the
// audit did not read. mime.types maps extensions to content types: no rule
// reads it.
func unreadInclude(d *ngxBlock) bool {
	return d.Name == "include" && len(d.Args) > 0 && path.Base(d.Args[0]) != "mime.types"
}

// parseNginx reads an nginx configuration, one file or an nginx -T dump,
// and returns its tree with the files it names that were not read.
func parseNginx(text string, dump *ngxDump) (root *ngxBlock, unread []string, err error) {
	root = &ngxBlock{Name: "main"}
	p := &ngxParser{dump: dump, read: map[string]bool{}}
	if dump == nil {
		err = p.parse(text, 1, root)
	} else {
		err = p.file(dump.main, root)
	}
	if err != nil {
		return nil, nil, err
	}
	for _, d := range root.all("include") {
		if unreadInclude(d) {
			unread = append(unread, fmt.Sprintf("include %s (line %d)", d.Args[0], d.Line))
		}
	}
	if dump != nil {
		for _, name := range dump.names {
			if !p.read[name] {
				unread = append(unread, fmt.Sprintf("%s (line %d), which no include read names", name, dump.files[name].line-1))
			}
		}
	}
	return root, unread, nil
}
