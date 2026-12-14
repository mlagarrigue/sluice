package audit

import (
	"cmp"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// pg_hba.conf, as PostgreSQL reads it (src/backend/libpq/hba.c, and
// https://www.postgresql.org/docs/current/auth-pg-hba-conf.html): records in
// order, the first that matches a connection deciding it alone, and include
// directives whose files' records stand in their place.

// An HBALine is one record of pg_hba.conf: who may connect, from where, and
// how they prove who they are.
type HBALine struct {
	File    string // the included file it is in, empty for pg_hba.conf itself
	Line    int
	Type    string // local, host, hostssl, hostnossl, hostgssenc, hostnogssenc
	Address string // "10.0.0.0/8", a keyword or a name; empty for local
	Method  string
	Options []string // what follows the method: clientcert=verify-full, map=…

	databases, users []hbaToken // sorted
	cells            []*hbaCell
	// reach is the transports over which an earlier record does not decide
	// first all it matches. A record left with none is never used.
	reach hbaConns
}

// hbaToken is one word of a field; quoted, a keyword is a plain name.
type hbaToken struct {
	text   string
	quoted bool
	dir    string // for a word @file of a record, the directory PostgreSQL has the record in
}

// list says whether the word stands for the names a file holds.
func (t hbaToken) list() bool { return !t.quoted && strings.HasPrefix(t.text, "@") }

// hbaConns is a set of ways a client connects.
type hbaConns uint8

const (
	hbaLocal hbaConns = 1 << iota // the Unix socket
	hbaClear                      // TCP, neither TLS nor GSSAPI encryption
	hbaTLS
	hbaGSS
)

// hbaTypes is what each record type matches.
var hbaTypes = map[string]hbaConns{
	"local":        hbaLocal,
	"host":         hbaClear | hbaTLS | hbaGSS,
	"hostssl":      hbaTLS,
	"hostnossl":    hbaClear | hbaGSS,
	"hostgssenc":   hbaGSS,
	"hostnogssenc": hbaClear | hbaTLS,
}

// What PostgreSQL and the audit bound includes by: PostgreSQL refuses a file
// included more than ten deep, files that include one another several times
// multiply at each level, and each record is compared with those before it.
// Ten thousand records of ordinary length are within the last bound.
const (
	maxHBADepth = 10
	maxHBAReads = 1000
	maxHBASize  = 1 << 20 // bytes of the words read, and hbaWordSize more for each
	hbaWordSize = 8
)

// hbaFile is a file given: its path, the directory given whose file it is,
// and its lines.
type hbaFile struct {
	path, dir string
	lines     []hbaFields
	used      bool
}

// hbaFields is a line of a file, its continuations joined, cut into fields.
type hbaFields struct {
	line   int
	size   int // what it counts for in maxHBASize
	fields [][]hbaToken
}

// hbaReader reads pg_hba.conf and the files it includes.
type hbaReader struct {
	files   []*hbaFile
	dirs    []string // the directories given
	usedDir []string // those an include_dir names
	// The base names the include directives give, and the include_dir, one
	// for each directive.
	named, namedDirs []string
	reads, size      int
	records          []HBALine
	unread           []notRead
}

// readHBA reads pg_hba.conf, the first of paths, comma-separated, and the
// files and directories it includes among the others. unread is what the
// result lacks: each include whose file was not given, each line that is no
// record.
func readHBA(paths string) (records []HBALine, main string, unread []notRead, err error) {
	r := &hbaReader{}
	for i, path := range strings.Split(paths, ",") {
		path = strings.TrimSpace(path)
		info, err := os.Stat(path)
		if err != nil {
			return nil, "", nil, err
		}
		if i == 0 || !info.IsDir() {
			if err := r.load(path, ""); err != nil {
				return nil, "", nil, err
			}
			continue
		}
		r.dirs = append(r.dirs, path)
		entries, err := os.ReadDir(path) // in the order of their names, as PostgreSQL takes them
		if err != nil {
			return nil, "", nil, err
		}
		for _, e := range entries {
			if hbaIncludable(e.Name()) {
				if err := r.load(filepath.Join(path, e.Name()), path); err != nil {
					return nil, "", nil, err
				}
			}
		}
	}
	main = r.files[0].path
	if err := r.read(r.files[0], main, 0); err != nil {
		return nil, "", nil, fmt.Errorf("%s: %w", main, err)
	}
	for _, f := range r.files {
		if !f.used && f.dir == "" {
			return nil, "", nil, fmt.Errorf("%s: no include of %s names it, or several may", f.path, main)
		}
	}
	for _, dir := range r.dirs {
		if !slices.Contains(r.usedDir, dir) {
			return nil, "", nil, fmt.Errorf("%s: no include_dir of %s names it", dir, main)
		}
	}
	cells := hbaCells(r.records)
	for i, c := range cells {
		for _, earlier := range cells[:i] {
			if over := hbaTypes[earlier.line.Type]; c.reach&over != 0 && earlier.holds(c) {
				c.reach &^= over
			}
		}
		c.line.reach |= c.reach
	}
	return r.records, main, r.unread, nil
}

// hbaIncludable says whether include_dir reads a file of that name.
func hbaIncludable(name string) bool {
	return strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".")
}

// load cuts a file given into lines, and notes what they include.
func (r *hbaReader) load(path, dir string) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the caller's
	if err != nil {
		return err
	}
	f := &hbaFile{path: path, dir: dir}
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		n := i + 1
		var line strings.Builder
		for more := true; more && i < len(lines); i++ {
			var part string
			part, more = strings.CutSuffix(strings.TrimSuffix(lines[i], "\r"), `\`)
			line.WriteString(part)
		}
		i-- // the last line joined
		fields := cutHBA(line.String())
		if len(fields) == 0 {
			continue
		}
		size := 0
		for _, words := range fields {
			for _, w := range words {
				size += hbaWordSize + len(w.text)
			}
		}
		f.lines = append(f.lines, hbaFields{n, size, fields})
		switch directive, name := hbaInclude(fields); directive {
		case "":
		case "include_dir":
			r.namedDirs = append(r.namedDirs, filepath.Base(name))
		default:
			r.named = append(r.named, filepath.Base(name))
		}
	}
	r.files = append(r.files, f)
	return nil
}

// cutHBA cuts a line into its fields, each a list of words separated by
// commas, a comment left out. A word in double quotes holds spaces, commas
// and '#', and a quote written twice.
func cutHBA(line string) [][]hbaToken {
	var out [][]hbaToken
	var word strings.Builder
	var token hbaToken
	inWord, inQuote, more := false, false, false // more: a comma waits for the next word
	end := func() {
		if !inWord {
			return
		}
		token.text = word.String()
		if more {
			out[len(out)-1] = append(out[len(out)-1], token)
		} else {
			out = append(out, []hbaToken{token})
		}
		word.Reset()
		token, inWord, more = hbaToken{}, false, false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"' && inQuote && i+1 < len(line) && line[i+1] == '"':
			word.WriteByte(c)
			i++
		case c == '"':
			token.quoted = token.quoted || !inWord
			inWord, inQuote = true, !inQuote
		case inQuote:
			word.WriteByte(c)
		case c == '#':
			end()
			return out
		case c == ',':
			if inWord {
				end()
				more = true
			}
		case c == ' ' || c == '\t':
			end()
		default:
			inWord = true
			word.WriteByte(c)
		}
	}
	end()
	return out
}

// hbaInclude returns the include directive a line is, and what it names.
func hbaInclude(fields [][]hbaToken) (directive, name string) {
	if len(fields) != 2 || len(fields[1]) != 1 {
		return "", ""
	}
	switch fields[0][0].text {
	case "include", "include_if_exists", "include_dir":
		return fields[0][0].text, fields[1][0].text
	}
	return "", ""
}

// read adds the records of a file, and of those it includes, in order. at is
// the path PostgreSQL has the file under, which a copy saved elsewhere has
// not: what the file names is taken from there.
func (r *hbaReader) read(f *hbaFile, at string, depth int) error {
	f.used = true
	r.reads++
	if depth > maxHBADepth || r.reads > maxHBAReads {
		return fmt.Errorf("more than %d files deep, or %d in all, once its includes are read", maxHBADepth, maxHBAReads)
	}
	file := f.path
	if f == r.files[0] {
		file = ""
	}
	for _, l := range f.lines {
		if r.size += l.size; r.size > maxHBASize {
			return fmt.Errorf("more records than the audit compares, %d bytes of words, once its includes are read", maxHBASize)
		}
		place := hbaPlace(file, l.line)
		directive, name := hbaInclude(l.fields)
		if directive == "" {
			if hbaFromFile(l.fields) {
				r.unread = append(r.unread, notRead{"line " + place + ", which takes more than names from a file", hbaLineName(l.fields)})
			} else if record, ok := hbaRecord(l.fields, filepath.Dir(at)); ok {
				record.File, record.Line = file, l.line
				r.records = append(r.records, record)
			} else {
				r.unread = append(r.unread, notRead{"line " + place + ", which is no record PostgreSQL knows", hbaLineName(l.fields)})
			}
			continue
		}
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(at), name)
		}
		included, whole := r.included(directive, filepath.Clean(name))
		if !whole {
			what := directive + " " + l.fields[1][0].text
			missing := what + " (line " + place + ")"
			if len(included) > 0 {
				var given []string
				for _, g := range included {
					given = append(given, filepath.Base(g.path))
				}
				missing += ", given only " + strings.Join(given, " and ")
			}
			r.unread = append(r.unread, notRead{missing, bounded(what)})
		}
		for _, g := range included {
			inner := name
			if directive == "include_dir" {
				inner = filepath.Join(name, filepath.Base(g.path))
			}
			if err := r.read(g, inner, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// included returns the files given that a directive naming the path at
// includes, and whether they are all it includes. A copy saved elsewhere is
// known by its own name, when one alone bears it and no other directive may
// include it. The files of an include_dir are all given when the directory
// is; one given alone is its own when its directory is the one named, or
// when nothing else can include it.
func (r *hbaReader) included(directive, at string) (files []*hbaFile, whole bool) {
	base := filepath.Base(at)
	if directive != "include_dir" {
		for _, g := range r.files[1:] {
			if filepath.Clean(g.path) == at {
				return []*hbaFile{g}, true
			}
			if g.dir == "" && filepath.Base(g.path) == base && !slices.Contains(r.namedDirs, filepath.Base(filepath.Dir(g.path))) {
				files = append(files, g)
			}
		}
		if len(files) != 1 || !once(r.named, base) {
			return nil, false
		}
		return files, true
	}
	same := func(dir string) bool { return filepath.Clean(dir) == at }
	i := slices.IndexFunc(r.dirs, same)
	if i < 0 && once(r.namedDirs, base) {
		same = func(dir string) bool { return filepath.Base(dir) == base }
		i = slices.IndexFunc(r.dirs, same)
	}
	if i >= 0 {
		r.usedDir = append(r.usedDir, r.dirs[i])
	}
	for _, g := range r.files[1:] {
		name := filepath.Base(g.path)
		alone := i < 0 && g.dir == "" && hbaIncludable(name) &&
			(same(filepath.Dir(g.path)) || len(r.namedDirs) == 1 && !slices.Contains(r.named, name))
		if i >= 0 && g.dir == r.dirs[i] || alone {
			files = append(files, g)
		}
	}
	slices.SortStableFunc(files, func(a, b *hbaFile) int { return strings.Compare(filepath.Base(a.path), filepath.Base(b.path)) })
	return files, i >= 0
}

// once says whether a name is that of one directive alone.
func once(names []string, name string) bool {
	i := slices.Index(names, name)
	return i >= 0 && !slices.Contains(names[i+1:], name)
}

// hbaFromFile says whether a record has a word @file outside its databases and
// its users: what it admits is then in that file.
func hbaFromFile(f [][]hbaToken) bool {
	for i, field := range f {
		if i != 1 && i != 2 && slices.ContainsFunc(field, hbaToken.list) {
			return true
		}
	}
	return false
}

// hbaLineName names a line that is not read: by its type, its databases, its
// users and its address when its type is known, and by none of its words
// otherwise. An option, which has a "=", may hold a password.
func hbaLineName(f [][]hbaToken) string {
	if _, known := hbaTypes[f[0][0].text]; !known {
		return "a line of no known type"
	}
	var name []string
	for _, field := range f[:min(len(f), 4)] {
		if !slices.ContainsFunc(field, func(t hbaToken) bool { return strings.Contains(t.text, "=") }) {
			name = append(name, strings.Join(hbaWords(field), ","))
		}
	}
	return bounded(strings.Join(name, " "))
}

// hbaRecord reads a record from its fields, in a file of the directory dir;
// false for what PostgreSQL would not load.
func hbaRecord(f [][]hbaToken, dir string) (l HBALine, ok bool) {
	l.Type = f[0][0].text
	_, known := hbaTypes[l.Type]
	method := 3
	if l.Type != "local" {
		method = 4
	}
	if !known || len(f) <= method {
		return l, false
	}
	l.databases, l.users = hbaList(f[1], dir), hbaList(f[2], dir)
	if l.Type != "local" {
		l.Address = f[3][0].text
		if ip, err := netip.ParseAddr(l.Address); err == nil { // its mask is the next field
			method++
			mask, err := netip.ParseAddr(f[4][0].text)
			if err != nil || mask.Is4() != ip.Is4() || len(f) <= method {
				return l, false
			}
			l.Address = hbaRange(ip, mask)
		}
	}
	l.Method = f[method][0].text
	for _, option := range f[method+1:] {
		l.Options = append(l.Options, option[0].text)
	}
	return l, true
}

// hbaRange writes an address and its mask as a range, as they are when the
// mask is no prefix.
func hbaRange(ip, mask netip.Addr) string {
	ones, leading := 0, 0
	for i, b := range mask.AsSlice() {
		if ones == 8*i {
			leading += bits.LeadingZeros8(^b)
		}
		ones += bits.OnesCount8(b)
	}
	if ones != leading {
		return ip.String() + " " + mask.String()
	}
	return netip.PrefixFrom(ip, ones).String()
}

// compare orders the words of a list.
func (t hbaToken) compare(u hbaToken) int {
	quoted := func(t hbaToken) int {
		if t.quoted {
			return 1
		}
		return 0
	}
	return cmp.Or(strings.Compare(t.text, u.text), cmp.Compare(quoted(t), quoted(u)), strings.Compare(t.dir, u.dir))
}

// hbaList is a field of a record as a list of words, sorted, each once. A word
// @file stands for names not read, those of a file beside the record's own.
func hbaList(field []hbaToken, dir string) []hbaToken {
	out := slices.Clone(field)
	for i := range out {
		if out[i].list() {
			out[i].dir = dir
		}
	}
	slices.SortFunc(out, hbaToken.compare)
	return slices.Compact(out)
}

var (
	hbaAll         = hbaToken{text: "all"}
	hbaReplication = hbaToken{text: "replication"}
)

// An hbaAddress is the one of a record; network is not valid for a keyword, a
// name, or a mask that is no prefix.
type hbaAddress struct {
	text    string
	network netip.Prefix
}

func hbaAddressOf(text string) hbaAddress {
	network, _ := netip.ParsePrefix(text)
	return hbaAddress{text, network}
}

// holds says whether an address of a record holds another for sure. The
// machine's own addresses and a name's are not known.
func (a hbaAddress) holds(b hbaAddress) bool {
	return a.text == b.text || a.text == "all" ||
		a.network.IsValid() && b.network.IsValid() && a.network.Bits() <= b.network.Bits() && a.network.Contains(b.network.Addr())
}

// An hbaCell is what a record matches by one word of each of its two lists, so
// that a record is compared with another word by word; or by the whole lists,
// when they hold too many.
type hbaCell struct {
	line             *HBALine
	databases, users []hbaToken // sorted
	address          hbaAddress
	reach            hbaConns // as [HBALine.reach]
}

// What taking records apart is bounded by: maxHBANames is the names of one
// record, the databases it lists times the users and the three transports of
// TCP, and maxHBACells the cells of them all, each compared with those before
// it.
const (
	maxHBANames = 300
	maxHBACells = 10_000
)

// hbaCells takes the records apart, in their order.
func hbaCells(records []HBALine) []*hbaCell {
	total := 0
	for i := range records {
		if n := len(records[i].databases) * len(records[i].users); 3*n <= maxHBANames {
			total += n
		}
	}
	var out []*hbaCell
	for i := range records {
		l := &records[i]
		address := hbaAddressOf(l.Address)
		if 3*len(l.databases)*len(l.users) > maxHBANames || total > maxHBACells {
			l.cells = []*hbaCell{{l, l.databases, l.users, address, hbaTypes[l.Type]}}
		} else {
			for d := range l.databases {
				for u := range l.users {
					l.cells = append(l.cells, &hbaCell{l, l.databases[d : d+1], l.users[u : u+1], address, hbaTypes[l.Type]})
				}
			}
		}
		out = append(out, l.cells...)
	}
	return out
}

// holds says whether every connection d matches by its database, its user and
// its address is one c matches too, for the transports they share.
func (c *hbaCell) holds(d *hbaCell) bool {
	lists := func(outer, inner []hbaToken, database bool) bool {
		all := slices.Contains(outer, hbaAll)
		return !slices.ContainsFunc(inner, func(w hbaToken) bool {
			if _, listed := slices.BinarySearchFunc(outer, w, hbaToken.compare); listed {
				return false
			}
			// "all" does not match replication, which a file may name as well.
			return !all || database && (w == hbaReplication || w.list())
		})
	}
	return c.address.holds(d.address) && lists(c.databases, d.databases, true) && lists(c.users, d.users, false)
}

// loopback says whether a record admits the machine itself alone.
func (b *HBALine) loopback() bool {
	address := hbaAddressOf(b.Address)
	return b.Address == "localhost" || b.Address == "samehost" ||
		hbaAddressOf("127.0.0.0/8").holds(address) || hbaAddressOf("::1/128").holds(address)
}

// hbaPlace is where a line stands: its number, and its file when that is not
// pg_hba.conf itself.
func hbaPlace(file string, line int) string {
	if file == "" {
		return strconv.Itoa(line)
	}
	return strconv.Itoa(line) + " of " + file
}

// place is where a record stands. A word @file in its lists stands for the
// names that file holds: it widens the record, and adds none.
func (b *HBALine) place() string {
	var lists []string
	for _, t := range slices.Concat(b.databases, b.users) {
		if t.list() {
			lists = append(lists, t.text)
		}
	}
	at := hbaPlace(b.File, b.Line)
	if len(lists) == 0 {
		return at
	}
	return at + " (names of " + strings.Join(lists, " and ") + " not read)"
}

// hbaOver is how a name says each transport.
var hbaOver = []struct {
	conns hbaConns
	text  string
}{{hbaLocal, "on the socket"}, {hbaClear, "in clear"}, {hbaTLS, "over TLS"}, {hbaGSS, "over GSSAPI"}}

// hbaWords are the words of a field, sorted, those quoted told from keywords.
func hbaWords(field []hbaToken) []string {
	var out []string
	for _, t := range field {
		if t.quoted {
			t.text = strconv.Quote(t.text)
		}
		out = append(out, t.text)
	}
	return distinct(out)
}

// names are the record's: a database, a user, its address, its method and a
// transport it decides, wherever it stands and in whatever order its lists are,
// so that a user fewer is a name fewer, and hostssl in place of host is two
// names fewer. One that lists too many has a single name for each transport.
func (b *HBALine) names() []string {
	var out []string
	for _, c := range b.cells {
		for _, over := range hbaOver {
			if c.reach&over.conns != 0 {
				out = append(out, bounded(c.text()+" "+b.Method+" "+over.text))
			}
		}
	}
	return out
}

// text is what c matches, as a name says it.
func (c *hbaCell) text() string {
	return strings.TrimSpace(strings.Join(hbaWords(c.databases), ",") + " " + strings.Join(hbaWords(c.users), ",") + " " + c.address.text)
}

// hbaWhere returns the places and the names of the records in use that are
// asked for, a record a connection never reaches left out: an earlier one
// decides it.
func (pg *Postgres) hbaWhere(asked func(*HBALine) bool) (places, names []string) {
	for i := range pg.HBA {
		l := &pg.HBA[i]
		if l.reach == 0 || !asked(l) {
			continue
		}
		places, names = append(places, l.place()), append(names, l.names()...)
	}
	return places, names
}

// hbaUnsure is what a rule leaves in doubt, whatever it found, when pg_hba.conf
// was not read whole; nil when it was.
func (pg *Postgres) hbaUnsure(what string) []Finding {
	if len(pg.HBAUnread) == 0 {
		return nil
	}
	return []Finding{{
		Case:     "a file not read",
		Names:    pg.hbaUnread,
		Unjudged: true,
		Current:  what + " in what was read of " + pg.HBAPath + "; not read: " + strings.Join(pg.HBAUnread, "; "),
		Proposed: "give the included files too, -pg-hba pg_hba.conf,<file or directory>,…",
		Verdict:  VerdictUndetermined,
		Why: "the records of an included file stand in the place of the directive, and the first that matches a " +
			"connection decides it: a report silent about a file not read reads as a server that has no such record",
	}}
}
