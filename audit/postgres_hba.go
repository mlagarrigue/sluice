package audit

import (
	"cmp"
	"fmt"
	"hash/fnv"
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
	Address string // "10.0.0.0/8", a keyword or a name, in quotes a name that is a keyword; empty for local
	Method  string
	Options []string // what follows the method: clientcert=verify-full, map=…

	databases, users []hbaToken // sorted
	cells            []*hbaCell
	refused          int      // how many of hbaCertificates its clientcert refuses, the first ones
	gaps             int      // the lines and the includes before it that were not read
	unread           []string // those includes, as hbaDecides says them
	// reach is the transports over which an earlier record does not decide
	// first all it matches. A record left with none is never used.
	reach hbaConns
}

// hbaToken is one word of a field. PostgreSQL reads no keyword in one that a
// quote starts; quotes further on, as those around a word that is no keyword,
// change nothing.
type hbaToken struct {
	text   string
	quoted bool // in a list of a record (hbaList), when the quotes change what it is alone
	// In a list of a record, whether the audit does not know the names the word
	// stands for: a file's, a group's, the connection's own, or those of a
	// regular expression.
	unsure bool
	dir    string // for a word @file of a record, the directory PostgreSQL has the record in
}

// list says whether the word stands for the names a file holds.
func (t hbaToken) list() bool { return !t.quoted && len(t.text) > 1 && t.text[0] == '@' }

// written is the word as a name says it, in quotes when it would otherwise read
// as a keyword, or as more than one word.
func (t hbaToken) written() string {
	switch {
	case !t.quoted && t.text != "" && !strings.ContainsAny(t.text, " \t,\"#"):
		return t.text
	case !t.quoted && t.unsure: // what follows the "@" or the "+" in quotes, not they
		return t.text[:1] + strconv.Quote(t.text[1:])
	}
	return strconv.Quote(t.text)
}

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
	decided          []string       // the includes not read so far, for the records that follow
	whole            map[string]int // how many times each include was read
}

// hbaDecides is what an include takes from the records after it, as
// [Finding.Except] says it.
func hbaDecides(directive string) string { return "what " + directive + " decides" }

// skipped notes an include that was not read, once; past the exceptions that a
// name has one by one, all are one that another changes.
func (r *hbaReader) skipped(directive string) {
	what := hbaDecides(directive)
	const most = maxHBANames / 3
	switch n := len(r.decided); {
	case slices.Contains(r.decided, what):
	case n < most:
		r.decided = append(r.decided, what)
	case n == most:
		r.decided = append(r.decided, "what others decide, "+digest(what))
	default: // a list of its own, as earlier records have the last one
		r.decided = append(slices.Clone(r.decided[:most]), "what others decide, "+digest(r.decided[most]+what))
	}
}

// readHBA reads pg_hba.conf, the first of paths, comma-separated, and the
// files and directories it includes among the others. Its unread is what the
// records lack: each include whose file was not given, each line that is no
// record.
func readHBA(paths string) (*hbaReader, error) {
	r := &hbaReader{whole: map[string]int{}}
	for i, path := range strings.Split(paths, ",") {
		path = strings.TrimSpace(path)
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if i == 0 || !info.IsDir() {
			if err := r.load(path, ""); err != nil {
				return nil, err
			}
			continue
		}
		r.dirs = append(r.dirs, path)
		entries, err := os.ReadDir(path) // in the order of their names, as PostgreSQL takes them
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if hbaIncludable(e.Name()) {
				if err := r.load(filepath.Join(path, e.Name()), path); err != nil {
					return nil, err
				}
			}
		}
	}
	main := r.files[0].path
	if err := r.read(r.files[0], filepath.Base(main), 0); err != nil {
		return nil, fmt.Errorf("%s: %w", main, err)
	}
	for _, f := range r.files {
		if !f.used && f.dir == "" {
			return nil, fmt.Errorf("%s: no include of %s names it, or several may", f.path, main)
		}
	}
	for _, dir := range r.dirs {
		if !slices.Contains(r.usedDir, dir) {
			return nil, fmt.Errorf("%s: no include_dir of %s names it", dir, main)
		}
	}
	order := hbaOrderOf(hbaCells(r.records))
	for _, c := range order.cells {
		before, _ := order.near(c)
		for _, earlier := range before {
			if c.reach&earlier.over != 0 && earlier.holds(c) {
				c.reach &^= earlier.over
			}
		}
		c.line.reach |= c.reach
	}
	return r, nil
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

// under is the path that name has, from the directory of pg_hba.conf.
func (r *hbaReader) under(name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(filepath.Dir(r.files[0].path), name)
}

// read adds the records of a file, and of those it includes, in order. at is
// the path PostgreSQL has the file under, from the directory of pg_hba.conf,
// which a copy saved elsewhere has not: what the file names is taken from
// there.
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
			} else if record, ok := hbaRecord(l.fields, filepath.Dir(r.under(at))); ok {
				record.File, record.Line, record.gaps, record.unread = file, l.line, len(r.unread), r.decided
				r.records = append(r.records, record)
			} else {
				r.unread = append(r.unread, notRead{"line " + place + ", which is no record PostgreSQL knows", hbaLineName(l.fields)})
			}
			continue
		}
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(at), name)
		}
		included, whole := r.included(directive, r.under(name))
		what := bounded(directive + " " + filepath.Clean(name)) // two files may write one name, each for its own directory
		if whole {
			r.whole[what]++
		} else {
			missing := directive + " " + l.fields[1][0].text + " (line " + place + ")"
			if len(included) > 0 {
				var given []string
				for _, g := range included {
					given = append(given, filepath.Base(g.path))
				}
				missing += ", given only " + strings.Join(given, " and ")
			}
			r.unread = append(r.unread, notRead{missing, what})
			r.skipped(what)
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
	name := []string{f[0][0].text}
	for i, field := range f[1:min(len(f), 4)] {
		if slices.ContainsFunc(field, func(t hbaToken) bool { return strings.Contains(t.text, "=") }) {
			continue
		}
		if i < 2 {
			name = append(name, hbaWords(hbaList(field, "", i == 0)))
		} else {
			name = append(name, hbaAddressText(field[0]))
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
	l.databases, l.users = hbaList(f[1], dir, true), hbaList(f[2], dir, false)
	if l.Type != "local" {
		l.Address = hbaAddressText(f[3][0])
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
	l.refused = hbaRefused(l.Type, l.Options)
	return l, true
}

// hbaCertificates are the clients a record lets in by no method, for the
// certificate they show: both under clientcert=verify-full, the first alone
// under verify-ca.
var hbaCertificates = []string{"clients without a verified certificate", "a certificate that names another user"}

// hbaRefused counts the hbaCertificates that the options of a record refuse.
// PostgreSQL takes clientcert on hostssl alone, the last one given, and until
// version 13 writes verify-ca as 1 too
// (https://www.postgresql.org/docs/current/ssl-tcp.html#SSL-CLIENT-CERTIFICATES).
func hbaRefused(kind string, options []string) int {
	refused := 0
	for _, option := range options {
		if value, ok := strings.CutPrefix(option, "clientcert="); ok && kind == "hostssl" {
			refused = map[string]int{"1": 1, "verify-ca": 1, "verify-full": 2}[value]
		}
	}
	return refused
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

// hbaList is a field of a record, its databases or its users, as a list of
// words, sorted, each once, as check_db and check_role of hba.c read them. A
// word @file stands for names not read, those of a file beside the record's
// own. A regular expression is one in quotes too, and a plain name until
// PostgreSQL 15.
func hbaList(field []hbaToken, dir string, database bool) []hbaToken {
	out := slices.Clone(field)
	for i := range out {
		t := &out[i]
		var keyword, unsure bool
		if database {
			unsure = slices.Contains([]string{"sameuser", "samerole", "samegroup"}, t.text)
			keyword = unsure || t.text == "replication"
		} else {
			unsure = strings.HasPrefix(t.text, "+")
			keyword = unsure
		}
		file := len(t.text) > 1 && t.text[0] == '@'
		if t.list() {
			t.dir = dir
		}
		t.quoted = t.quoted && (keyword || file || t.text == "all")
		t.unsure = strings.HasPrefix(t.text, "/") || !t.quoted && (unsure || file)
	}
	slices.SortFunc(out, hbaToken.compare)
	return slices.Compact(out)
}

// hbaAddressText is the address of a record as a name says it: a host that has
// a keyword for a name is in quotes.
func hbaAddressText(t hbaToken) string {
	t.quoted = t.quoted && slices.Contains([]string{"all", "samehost", "samenet"}, t.text)
	return t.written()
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
	if a.network.IsValid() && b.network.IsValid() {
		return a.network.Bits() <= b.network.Bits() && a.network.Contains(b.network.Addr())
	}
	return a.text == "all" || a.text == b.text
}

// An hbaCell is what a record matches by one word of each of its two lists, so
// that a record is compared with another word by word; or by the whole lists,
// when they hold too many.
type hbaCell struct {
	line             *HBALine
	databases, users []hbaToken // sorted
	address          hbaAddress
	over             hbaConns // what its record's type matches
	reach            hbaConns // as [HBALine.reach]
	sum              uint64   // of its text
	at               int      // its place in the order
}

// What taking records apart is bounded by: maxHBANames is the names of one
// record, the databases it lists times the users and the three transports of
// TCP, or the exceptions to one of its cells; and maxHBACells the cells of them
// all, each compared with those before it, or the exceptions of a finding.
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
		whole := hbaCell{line: l, databases: l.databases, users: l.users, address: hbaAddressOf(l.Address), over: hbaTypes[l.Type], reach: hbaTypes[l.Type]}
		if 3*len(l.databases)*len(l.users) > maxHBANames || total > maxHBACells {
			l.cells = []*hbaCell{&whole}
		} else {
			for d := range l.databases {
				for u := range l.users {
					c := whole
					c.databases, c.users = l.databases[d:d+1], l.users[u:u+1]
					l.cells = append(l.cells, &c)
				}
			}
		}
		for _, c := range l.cells {
			h := fnv.New64a()
			_, _ = h.Write([]byte(c.text()))
			c.sum = h.Sum64()
		}
		out = append(out, l.cells...)
	}
	return out
}

// hbaOrder is the cells of the records in their order, and those that list a
// name apart, by its database and by its user: two cells that share neither
// have nothing in common, and are not compared. A list that may stand for names
// it does not write is under the zero word.
type hbaOrder struct {
	cells            []*hbaCell
	databases, users map[hbaToken][]*hbaCell
}

func hbaOrderOf(cells []*hbaCell) *hbaOrder {
	o := &hbaOrder{cells, map[hbaToken][]*hbaCell{}, map[hbaToken][]*hbaCell{}}
	for i, c := range cells {
		c.at = i
		for _, t := range hbaNamed(c.databases) {
			o.databases[t] = append(o.databases[t], c)
		}
		for _, t := range hbaNamed(c.users) {
			o.users[t] = append(o.users[t], c)
		}
	}
	return o
}

// hbaNamed is a list when it stands for the names it writes alone, and the zero
// word otherwise.
func hbaNamed(list []hbaToken) []hbaToken {
	if slices.ContainsFunc(list, func(t hbaToken) bool { return t == hbaAll || t.unsure }) {
		return []hbaToken{{}}
	}
	return list
}

// near returns, in their order, the cells before c and after it that may have
// something in common with it.
func (o *hbaOrder) near(c *hbaCell) (before, after []*hbaCell) {
	around := o.cells
	for _, by := range []struct {
		named []hbaToken
		cells map[hbaToken][]*hbaCell
	}{{hbaNamed(c.databases), o.databases}, {hbaNamed(c.users), o.users}} {
		others := by.cells[hbaToken{}]
		if by.named[0] == (hbaToken{}) || len(others) >= len(around) {
			continue
		}
		var same []*hbaCell
		for _, t := range by.named {
			same = hbaMerged(same, by.cells[t])
		}
		if len(same)+len(others) < len(around) {
			around = hbaMerged(same, others)
		}
	}
	i, _ := slices.BinarySearchFunc(around, c.at, func(d *hbaCell, at int) int { return cmp.Compare(d.at, at) })
	return around[:i], around[i+1:]
}

// hbaMerged is two lists of cells as one in their order, each cell once.
func hbaMerged(a, b []*hbaCell) []*hbaCell {
	if len(a) == 0 || len(b) == 0 {
		return append(a, b...)
	}
	out := make([]*hbaCell, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		switch {
		case a[0].at < b[0].at:
			out, a = append(out, a[0]), a[1:]
		case a[0].at > b[0].at:
			out, b = append(out, b[0]), b[1:]
		default:
			a = a[1:]
		}
	}
	return append(append(out, a...), b...)
}

// holds says whether every connection d matches by its database, its user and
// its address is one c matches too, for the transports they share.
func (c *hbaCell) holds(d *hbaCell) bool {
	lists := func(outer, inner []hbaToken, database bool) bool {
		if same := outer[0] == inner[0]; len(outer) == 1 && len(inner) == 1 && (same || outer[0] != hbaAll) {
			return same
		}
		all := slices.Contains(outer, hbaAll)
		return !slices.ContainsFunc(inner, func(w hbaToken) bool {
			if _, listed := slices.BinarySearchFunc(outer, w, hbaToken.compare); listed {
				return false
			}
			// "all" does not match replication, which a file may name as well.
			return !all || database && (w == hbaReplication || w.list())
		})
	}
	return c.address.holds(d.address) && lists(c.users, d.users, false) && lists(c.databases, d.databases, true)
}

// hbaCommon is what two lists of databases, or of users, may both match: the
// words of c, but those of d for "all". A file of databases may name
// replication, that "all" does not match: what it shares with "all" is
// "all", not the file.
func hbaCommon(c, d []hbaToken, database bool) []hbaToken {
	replication := func(t hbaToken) bool { return database && t == hbaReplication }
	file := func(t hbaToken) bool { return database && t.list() }
	if len(c) == 1 && len(d) == 1 {
		switch {
		case c[0] == d[0], d[0] == hbaAll && !replication(c[0]):
			return c
		case c[0] == hbaAll && !replication(d[0]) && !file(d[0]):
			return d
		}
	}
	anyone := slices.ContainsFunc(d, func(u hbaToken) bool { return u == hbaAll || u.unsure }) // any name but replication
	names := slices.ContainsFunc(d, func(u hbaToken) bool { return !replication(u) })
	files := slices.ContainsFunc(d, hbaToken.list) // which may name replication
	var out []hbaToken
	for _, t := range c {
		if t == hbaAll {
			for _, u := range d {
				switch {
				case replication(u):
				case file(u):
					out = append(out, hbaAll)
				default:
					out = append(out, u)
				}
			}
			continue
		}
		kept := replication(t) && files || !replication(t) && anyone || t.unsure && names || t.list()
		if !kept {
			_, kept = slices.BinarySearchFunc(d, t, hbaToken.compare)
		}
		if kept && len(c) == 1 {
			return c
		}
		if kept {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, hbaToken.compare)
	return slices.Compact(out)
}

// common writes to both what c and d may both match, over the transports where
// no earlier record decides it first, and says whether there is any: c's words
// where it is not known. What is not known is taken for something.
func (c *hbaCell) common(d, both *hbaCell) bool {
	if c.reach&d.reach == 0 {
		return false
	}
	address := c.address
	switch {
	case c.address.holds(d.address):
		address = d.address
	case d.address.holds(c.address):
	case c.address.network.IsValid() && d.address.network.IsValid():
		return false
	}
	databases := hbaCommon(c.databases, d.databases, true)
	if len(databases) == 0 {
		return false
	}
	both.databases, both.users, both.address, both.reach, both.at = databases, hbaCommon(c.users, d.users, false), address, c.reach&d.reach, c.at
	return len(both.users) > 0
}

// alike says whether two records let in by the same method, asking for the same
// certificate. No other option is compared.
func (b *HBALine) alike(l *HBALine) bool {
	return b.Method == l.Method && b.refused == l.refused
}

// redundant is the transports over which c could be taken out: a record of
// after admits alike all that c does, and none that decides otherwise, or that
// was not read, may take some of it between the two.
func (c *hbaCell) redundant(after []*hbaCell) hbaConns {
	var both hbaCell
	var out hbaConns
	left := c.reach
	for _, later := range after {
		if left == 0 {
			break
		}
		over := later.reach & left
		if over == 0 {
			continue
		}
		if later.line.alike(c.line) {
			if later.line.gaps == c.line.gaps && later.holds(c) {
				out, left = out|over, left&^over
			}
		} else if later.common(c, &both) {
			left &^= over
		}
	}
	return out
}

// excepted are the parts of c that a record of before decides first, and not as
// c's would or for fewer clients, for each transport in the order of hbaOver:
// the widest alone, so that a record which changes nothing of what c admits is
// no exception. When there are too many, they are one, which another of them,
// or one fewer, changes.
func (c *hbaCell) excepted(before []*hbaCell, most int) [][]string {
	var part hbaCell
	var parts []*hbaCell
	found, sums, out := 0, make([]uint64, len(hbaOver)), make([][]string, len(hbaOver))
	for _, earlier := range before {
		if earlier.line.Method == c.line.Method && earlier.line.refused <= c.line.refused {
			continue
		}
		if !earlier.common(c, &part) {
			continue
		}
		for k, over := range hbaOver {
			if part.reach&over.conns != 0 {
				sums[k] += earlier.sum // in whatever order they are
			}
		}
		found++
		if found <= most {
			kept := part
			parts = append(parts, &kept)
		}
	}
	if found > most {
		for k := range hbaOver {
			if sums[k] != 0 {
				out[k] = []string{fmt.Sprintf("more than %d others, %016x", most, sums[k])}
			}
		}
		return out
	}
	for _, part := range parts {
		for _, b := range before {
			if b.at >= part.at || part.reach == 0 {
				break
			}
			if b.reach&part.reach != 0 && b.holds(part) {
				part.reach &^= b.reach
			}
		}
	}
	for k, over := range hbaOver {
		for _, part := range parts {
			if part.reach&over.conns != 0 && !slices.ContainsFunc(parts, func(p *hbaCell) bool {
				return p != part && p.reach&over.conns != 0 && p.holds(part)
			}) {
				out[k] = append(out[k], bounded(part.text()))
			}
		}
	}
	return out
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

// hbaWords are the words of a list as a name says them, sorted.
func hbaWords(list []hbaToken) string {
	var out []string
	for _, t := range list {
		out = append(out, t.written())
	}
	return strings.Join(distinct(out), ",")
}

// text is what c matches, as a name says it.
func (c *hbaCell) text() string {
	return strings.TrimSpace(hbaWords(c.databases) + " " + hbaWords(c.users) + " " + c.address.text)
}

// hbaWhere returns the places of the records in use that are asked for, a
// record a connection never reaches left out: an earlier one decides it.
func (pg *Postgres) hbaWhere(asked func(*HBALine) bool) []string {
	var places []string
	for i := range pg.HBA {
		if l := &pg.HBA[i]; l.reach != 0 && asked(l) {
			places = append(places, l.place())
		}
	}
	return places
}

// hbaNames returns the names of the records in use that are asked for: a
// database, a user, an address, a method and a transport each decides, wherever
// it stands and in whatever order its lists are, so that a user fewer is a name
// fewer, and hostssl in place of host is two names fewer. One that lists too
// many has a single name for each transport, and one that a later record makes
// redundant has none, as it has none after it. except are what earlier records,
// the includes not read before it and the certificate it asks for take from each
// name ([Finding.Except]), in one when all of them are too many.
func (pg *Postgres) hbaNames(asked func(*HBALine) bool) (names, except []string) {
	var cells []*hbaCell
	for i := range pg.HBA {
		cells = append(cells, pg.HBA[i].cells...)
	}
	order := hbaOrderOf(cells)
	most := maxHBANames / 3 // exceptions said one by one, each compared with the others
	if len(cells) > maxHBACells/10 {
		most /= 4
	}
	var taken [][]string // from each name
	total := 0
	for _, c := range cells {
		if c.reach == 0 || !asked(c.line) {
			continue
		}
		before, after := order.near(c)
		reach := c.reach &^ c.redundant(after)
		if reach == 0 {
			continue
		}
		excepted := c.excepted(before, most)
		for k, over := range hbaOver {
			if reach&over.conns == 0 {
				continue
			}
			parts := slices.Concat(excepted[k], c.line.unread)
			if over.conns == hbaTLS {
				parts = append(parts, hbaCertificates[:c.line.refused]...)
			}
			names, taken = append(names, bounded(c.text()+" "+c.line.Method+" "+over.text)), append(taken, parts)
			total += len(parts)
		}
	}
	for i, parts := range taken {
		if total > maxHBACells && len(parts) > 1 {
			parts = []string{"several others, " + digest(strings.Join(distinct(parts), "; "))}
		}
		for _, part := range parts {
			except = append(except, names[i]+exceptFor+part)
		}
	}
	return names, except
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
