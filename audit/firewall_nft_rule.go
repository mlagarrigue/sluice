package audit

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A rule of nft, read word by word from closed lists: nftConditions, what
// a rule may look at, and the statements of nftStatement. A word neither
// knows makes the rule fwUnread, what was read before it standing: the
// kernel tries a rule's conditions in their order, and one that fails ends
// it there.

// nftConditions are the words that say what a condition looks at, and the
// key the walk judges it by. Those of key "" are read and not judged: the
// question does not tell what they come to.
var nftConditions = map[string]string{
	"iif": keyIif, "iifname": keyIif, "oif": keyOif, "oifname": keyOif,
	"meta l4proto": keyProto, "meta nfproto": keyFamily, "meta protocol": keyFamily, "meta pkttype": keyPktType,
	"tcp dport": keyDport, "udp dport": keyDport, "th dport": keyDport,
	"tcp sport": keySport, "udp sport": keySport, "th sport": keySport,
	"tcp flags": keyFlags,
	"ip saddr":  keySaddr, "ip6 saddr": keySaddr, "ip daddr": keyDaddr, "ip6 daddr": keyDaddr,
	"ip protocol": keyProto, "ip6 nexthdr": keyProto,
	"ct state": keyState, "ct status": keyStatus, "ct direction": keyDirection,
	"fib daddr type": keyDstType, "fib daddr . iif type": keyDstType, "fib saddr type": keySrcType, "fib saddr . iif type": keySrcType,
	"fib saddr . iif oif": keyRoute, "fib saddr . mark . iif oif": keyRoute, "fib saddr oif": keyRoute,
	// As nft 1.1.6 and later print them.
	"fib saddr . iif check": keyRoute, "fib saddr . mark . iif check": keyRoute, "fib saddr check": keyRoute,

	"meta mark": "", "meta length": "", "meta priority": "", "meta skuid": "", "meta skgid": "", "iifgroup": "", "oifgroup": "",
	"ct mark": "", "ether saddr": "", "ether daddr": "", "ether type": "",
	"ip ttl": "", "ip length": "", "ip dscp": "", "ip ecn": "", "ip id": "", "ip frag-off": "",
	"ip6 hoplimit": "", "ip6 length": "", "ip6 dscp": "", "ip6 ecn": "", "ip6 flowlabel": "",
	"tcp window": "", "tcp option maxseg size": "",
	"icmp type": "", "icmp code": "", "icmpv6 type": "", "icmpv6 code": "", "igmp type": "",
	"rt type": "",
}

// nftLongest is the number of words of the longest of them.
const nftLongest = 7

// nftNoValue are the words a value does not start with.
var nftNoValue = []string{
	"}", ",", "(", ")", "|", "/", "!", "-",
	"accept", "drop", "return", "continue", "jump", "goto", "reject", "queue", "dnat", "redirect", "vmap", "set", "map",
}

// nftImplied is what a condition on a header, or a value written to it, asks
// of the packet besides: that it has one.
var nftImplied = map[string][]fwMatch{
	"tcp": {is(keyProto, "tcp")}, "udp": {is(keyProto, "udp")}, "udplite": {is(keyProto, "udplite")},
	"sctp": {is(keyProto, "sctp")}, "dccp": {is(keyProto, "dccp")}, "esp": {is(keyProto, "esp")}, "ah": {is(keyProto, "ah")},
	"comp": {is(keyProto, "comp")}, "igmp": {is(keyProto, "igmp"), is(keyFamily, "ip")},
	"icmp": {is(keyProto, "icmp"), is(keyFamily, "ip")}, "icmpv6": {is(keyProto, "ipv6-icmp"), is(keyFamily, "ip6")},
	"ip": {is(keyFamily, "ip")}, "ip6": {is(keyFamily, "ip6")},
	"rt type": {is(keyNever, "")}, // ufw drops IPv6's routing header of type 0
}

// nftBits are the names of the bits of a condition on several.
var nftBits = map[string]map[string]uint64{keyFlags: tcpFlags, keyState: ctStates, keyStatus: ctStatuses}

// nftRewrites are the parts of a packet a rule may write without changing
// the answer, and nftOperand what it may write there: a value, or a mark
// worked out from others.
var (
	nftRewrites = []string{"meta mark", "ct mark", "meta priority", "meta nftrace", "ip dscp", "ip6 dscp", "ct helper", "tcp option maxseg size"}
	nftOperand  = regexp.MustCompile(`^("[^"]*"|[0-9a-z][0-9a-zA-Z:-]*)$`)
	nftMarkOps  = []string{"&", "|", "^", "<<", ">>", "and", "or", "xor"}
)

// nftLimit is a rate, all its words.
var nftLimit = regexp.MustCompile(`^limit rate (over )?\d+( [km]?bytes)?/(second|minute|hour|day|week)( burst \d+ ([km]?bytes|packets))?( |$)`)

// nftNATFlags are what may follow a translation's destination.
var nftNATFlags = []string{"random", "fully-random", "persistent", ","}

// nftLogOptions are those of log with one value; nftLogFlags what "flags"
// takes.
var (
	nftLogOptions = []string{"prefix", "group", "snaplen", "queue-threshold", "level"}
	nftLogFlags   = []string{"all", "tcp", "ip", "skuid", "ether", "sequence", "options", ","}
)

// nftMaxMapped is how many conditions the verdict maps of a ruleset may be
// written out in, one rule an entry: those of ten thousand services fit.
// Past it, a rule that names a map is not read.
const nftMaxMapped = 200_000

func wordAt(w []string, i int) string {
	if i < len(w) {
		return w[i]
	}
	return ""
}

// rule reads a rule. A verdict map gives one rule per entry, the key an
// added condition: its keys exclude one another, so reading them one after
// the other says what the map does.
func (p *nftReader) rule(w []string) []*fwRule {
	r := &fwRule{}
	for len(w) > 0 && r.Verdict == "" {
		if n := r.nftStatement(w); n > 0 {
			w = w[n:]
			continue
		}
		keys, n := r.nftSelect(w)
		if n == 0 {
			r.Verdict = fwUnread
			return []*fwRule{r}
		}
		if wordAt(w, n) == "vmap" {
			entries, used := p.list(w[n+1:])
			p.mapped += len(entries) * (1 + len(r.Matches))
			if used == 0 || p.mapped > nftMaxMapped {
				r.Verdict = fwUnread
				return []*fwRule{r}
			}
			return r.nftMap(keys, entries, w[n+1+used:])
		}
		used, ok := p.test(r, keys, w[n:])
		if !ok {
			r.Verdict = fwUnread
			return []*fwRule{r}
		}
		w = w[n+used:]
	}
	if len(w) > 0 && !nftTrailer(w) {
		r.Verdict = fwUnread
	}
	return []*fwRule{r}
}

// nftTrailer says whether w is what may follow a verdict: a comment.
func nftTrailer(w []string) bool {
	return len(w) == 0 || strings.HasPrefix(w[0], "#") || (w[0] == "comment" && len(w) == 2)
}

// nftStatement reads the statement w starts with and says how many words it
// took, none when it is not one it knows whole.
func (r *fwRule) nftStatement(w []string) int {
	switch w[0] {
	case "accept", "drop", "return":
		r.Verdict = w[0]
		return 1
	case "continue":
		return 1
	case "jump", "goto":
		if len(w) > 1 {
			r.Verdict, r.Target = w[0], w[1]
			return 2
		}
	case "reject":
		return r.nftReject(w)
	case "dnat", "redirect":
		return r.nftTranslate(w)
	case "snat", "masquerade":
		// The source written another way: the packet goes where it went.
		r.Verdict, r.Masks = fwAccept, true
		return len(w) - len(nftAfter(w, "comment"))
	case "comment":
		return min(2, len(w))
	case "counter":
		return 1 + nftPairs(w[1:], "packets", "bytes", "name")
	case "notrack":
		r.Untracks = true
		return 1
	case "log":
		return nftLog(w)
	case "limit":
		if words := nftLimit.FindString(strings.Join(w, " ")); words != "" {
			r.Matches = append(r.Matches, unknownMatch())
			return len(strings.Fields(words))
		}
	case "xt":
		return r.nftXT(w)
	}
	for _, at := range nftRewrites {
		n := strings.Count(at, " ") + 1
		if len(w) > n && strings.Join(w[:n], " ") == at && w[n] == "set" {
			if v := nftWritten(w[n+1:]); v > 0 {
				r.Matches = append(r.Matches, nftImplied[w[0]]...)
				return n + 1 + v
			}
		}
	}
	return 0
}

// nftAfter is w from the first of its words that is at.
func nftAfter(w []string, at string) []string {
	if i := slices.Index(w, at); i >= 0 {
		return w[i:]
	}
	return nil
}

// nftWritten says how many words a value written to a packet takes: one, a
// route's mtu, or marks joined by operators.
func nftWritten(w []string) int {
	n := 0
	for {
		switch two := strings.Join(w[min(n, len(w)):min(n+2, len(w))], " "); {
		case two == "meta mark", two == "ct mark", two == "rt mtu":
			n += 2
		case nftOperand.MatchString(wordAt(w, n)):
			n++
		default:
			return 0
		}
		if !slices.Contains(nftMarkOps, wordAt(w, n)) {
			return n
		}
		n++
	}
}

// nftPairs says how many words the options of names take, each with its
// value.
func nftPairs(w []string, names ...string) int {
	n := 0
	for n+1 < len(w) && slices.Contains(names, w[n]) {
		n += 2
	}
	return n
}

func nftLog(w []string) int {
	n := 1
	for {
		n += nftPairs(w[n:], nftLogOptions...)
		if wordAt(w, n) != "flags" {
			return n
		}
		for n++; slices.Contains(nftLogFlags, wordAt(w, n)); n++ {
		}
	}
}

// nftReject reads a reject and how it answers. An ICMP code answers its own
// family alone: in an inet table, nft adds the family to the rule and does
// not print it.
func (r *fwRule) nftReject(w []string) int {
	r.Verdict = fwDrop
	if wordAt(w, 1) != "with" {
		return 1
	}
	n := 4 // "with tcp reset", "with icmpx admin-prohibited"
	if wordAt(w, 3) == "type" {
		n++
	}
	switch wordAt(w, 2) {
	case "icmp":
		r.Matches = append(r.Matches, is(keyFamily, "ip"))
	case "icmpv6":
		r.Matches = append(r.Matches, is(keyFamily, "ip6"))
	case "icmpx", "tcp":
	default:
		return 0
	}
	return min(n, len(w))
}

// nftTranslate reads "dnat ip to 172.17.0.2:5432" and "redirect to :5432".
// A destination looked up in a map is not read, nor is whether the map
// holds the packet's.
func (r *fwRule) nftTranslate(w []string) int {
	r.Verdict = fwNAT
	end := len(w) - len(nftAfter(w, "comment"))
	if f := wordAt(w, 1); f == "ip" || f == "ip6" { // in an inet table, one family alone
		r.Matches = append(r.Matches, is(keyFamily, f))
	}
	how, to, found := cutWords(w[1:end], "to")
	switch {
	case w[0] == "redirect" && !found && len(how) == 0:
		r.To = fwDestination{read: true}
	case len(to) > 0 && (len(how) == 0 || w[1] == "ip" || w[1] == "ip6") && len(how) < 2 &&
		!slices.ContainsFunc(to[1:], func(f string) bool { return !slices.Contains(nftNATFlags, f) }):
		r.To = natDestination(to[0])
	}
	if slices.Contains(to, "map") {
		r.To = fwDestination{}
		r.Matches = append(r.Matches, unknownMatch())
	}
	return end
}

// nftXT reads a match or a target of iptables that nft cannot translate:
// the name alone is there, its options are not.
func (r *fwRule) nftXT(w []string) int {
	if len(w) < 3 {
		return 0
	}
	name := nftUnquote(w[2])
	switch w[1] {
	case "match":
		r.Matches = append(r.Matches, unknownMatch())
		return 3
	case "target":
		t, known := iptablesTargets[name]
		if known {
			r.Verdict, r.Untracks, r.Masks = t.verdict, t.untracks, t.masks
			return 3
		}
	}
	return 0
}

// nftSelect reads what a condition looks at, one thing or several joined by
// dots, and adds what it implies to the rule's conditions.
func (r *fwRule) nftSelect(w []string) (keys []string, used int) {
	for {
		words := w[used:]
		for _, header := range []string{wordAt(words, 0), strings.Join(words[:min(2, len(words))], " ")} {
			r.Matches = append(r.Matches, nftImplied[header]...)
		}
		n := min(nftLongest, len(words))
		for ; n > 0; n-- {
			if key, known := nftConditions[strings.Join(words[:n], " ")]; known {
				keys = append(keys, key)
				break
			}
		}
		if n == 0 {
			return nil, 0
		}
		used += n
		if wordAt(w, used) != "." {
			return keys, used
		}
		used++
	}
}

// test reads an operator and a value, and adds the condition they make. It
// is not ok when one of them is not known.
func (p *nftReader) test(r *fwRule, keys, w []string) (used int, ok bool) {
	if bits := nftBits[keys[0]]; bits != nil && len(keys) == 1 && wordAt(w, 0) != "@" {
		if m, n := nftBitTest(keys[0], bits, w); n > 0 {
			r.Matches = append(r.Matches, m)
			return n, true
		}
	}
	m := fwMatch{}
	op := ""
	if o := wordAt(w, 0); slices.Contains([]string{"!=", "==", "<", ">", "<=", ">=", "&"}, o) {
		op, used = o, 1
	}
	if op == "&" { // "& 0xff == 0x1"
		if len(w) < 4 || (w[2] != "==" && w[2] != "!=") || !nftOperand.MatchString(w[1]) || !nftOperand.MatchString(w[3]) {
			return 0, false
		}
		r.Matches = append(r.Matches, unknownMatch())
		return 4, true
	}
	n := 1
	m.Not = op == "!="
	if s := p.named(wordAt(w, used)); s != nil {
		if p.looked += len(s.entries); p.looked > fwMaxSteps { // more than a walk would judge
			r.Matches = append(r.Matches, unknownMatch())
			return used + n, true
		}
		m.Any = s.alternatives(keys)
	} else {
		var entries [][]string
		if entries, n = p.list(w[used:]); n == 0 {
			return 0, false
		}
		m.Any = nftAlternatives(keys, entries)
	}
	if op != "" && op != "!=" && op != "==" {
		port, err := strconv.Atoi(wordAt(w, 1))
		if len(keys) != 1 || (keys[0] != keyDport && keys[0] != keySport) || err != nil {
			m = unknownMatch()
		} else {
			m = is(keys[0], map[string]string{
				"<": "0-" + strconv.Itoa(port-1), "<=": "0-" + strconv.Itoa(port),
				">": strconv.Itoa(port+1) + "-65535", ">=": strconv.Itoa(port) + "-65535",
			}[op])
		}
	}
	r.Matches = append(r.Matches, m)
	return used + n, true
}

// A nftSet is a set or a map that a table declares: its elements, and what
// they ask of a packet, read once for the rules that name it.
type nftSet struct {
	entries [][]string
	asks    map[string][][]fwCond // by what the rule looks at
}

// named is the set that word, "@blocked", names, nil for a word that names
// none and for one the table does not declare.
func (p *nftReader) named(word string) *nftSet {
	if name, is := strings.CutPrefix(word, "@"); is {
		return p.sets[name]
	}
	return nil
}

func (s *nftSet) alternatives(keys []string) [][]fwCond {
	k := strings.Join(keys, " ")
	if _, read := s.asks[k]; !read {
		s.asks[k] = nftAlternatives(keys, s.entries)
	}
	return s.asks[k]
}

func nftAlternatives(keys []string, entries [][]string) [][]fwCond {
	out := make([][]fwCond, 0, len(entries))
	for _, e := range entries {
		out = append(out, nftAlternative(keys, e))
	}
	return out
}

// nftAlternative reads an element of a set, or the value alone: one word
// per thing looked at, dots between them, then what nft keeps beside it.
func nftAlternative(keys, e []string) []fwCond {
	for i, w := range e {
		if i > 0 && slices.Contains([]string{"comment", "timeout", "expires", "counter"}, w) {
			e = e[:i]
			break
		}
	}
	if bits := nftBits[keys[0]]; bits != nil && len(keys) == 1 {
		if v, _, n := nftBitList(bits, e); n > 0 && n == len(e) {
			return []fwCond{{Key: keys[0], Mask: ^uint64(0), Want: v}}
		}
		return []fwCond{{}}
	}
	if len(e) != 2*len(keys)-1 {
		return []fwCond{{}}
	}
	var out []fwCond
	for i, key := range keys {
		v := nftUnquote(e[2*i])
		if (i > 0 && e[2*i-1] != ".") || nftBits[key] != nil || strings.HasPrefix(v, "@") {
			return []fwCond{{}}
		}
		out = append(out, fwCond{Key: key, Value: v})
	}
	return out
}

// list reads a value: one word, or a set in braces, each entry the words
// between two commas. A set named is read where the table declares it; one
// the text does not declare stays its name, which holds nothing known.
func (p *nftReader) list(w []string) (entries [][]string, used int) {
	if len(w) == 0 || strings.HasPrefix(w[0], "#") || slices.Contains(nftNoValue, w[0]) {
		return nil, 0
	}
	if w[0] != "{" {
		if s := p.named(w[0]); s != nil {
			return s.entries, 1
		}
		return [][]string{w[:1]}, 1
	}
	start := 1
	for i := 1; i < len(w); i++ {
		if w[i] != "," && w[i] != "}" {
			continue
		}
		if i > start {
			entries = append(entries, w[start:i])
		}
		start = i + 1
		if w[i] == "}" {
			return entries, i + 1
		}
	}
	return nil, 0
}

// nftBitTest reads a condition on bits in the ways nft prints one. "syn,ack"
// asks for either and "! syn,ack" for neither; "== syn", "!= syn" and the
// elements of a set are the whole field; "& (syn | ack) == syn", which older
// versions print "syn / syn,ack", is the field under a mask.
func nftBitTest(key string, names map[string]uint64, w []string) (m fwMatch, used int) {
	on := func(mask, want uint64) { m.Any = [][]fwCond{{{Key: key, Mask: mask, Want: want}}} }
	if wordAt(w, 0) == "&" {
		mask, single, n := nftBitList(names, w[1:])
		op := wordAt(w, 1+n)
		if n == 0 || (!single && w[1] != "(") || (op != "==" && op != "!=") {
			return m, 0
		}
		want, _, v := nftBitList(names, w[n+2:])
		on(mask, want)
		m.Not = op == "!="
		if v == 0 {
			return m, 0
		}
		return m, n + 2 + v
	}
	op := wordAt(w, 0)
	if op == "!" || op == "==" || op == "!=" {
		used = 1
	}
	want, _, n := nftBitList(names, w[used:])
	if n == 0 {
		return m, 0
	}
	used += n
	if wordAt(w, used) == "/" {
		mask, _, n := nftBitList(names, w[used+1:])
		on(mask, want)
		m.Not = op == "!="
		if n == 0 || op == "!" {
			return m, 0
		}
		return m, used + 1 + n
	}
	switch op {
	case "==", "!=":
		on(^uint64(0), want)
		m.Not = op == "!="
	default:
		on(want, 0)
		m.Not = op != "!"
	}
	return m, used
}

// nftBitList reads bits by their names or as numbers, joined by commas or
// bars, in parentheses or not.
func nftBitList(names map[string]uint64, w []string) (v uint64, single bool, used int) {
	parens := wordAt(w, 0) == "("
	if parens {
		used++
	}
	for count := 1; ; count++ {
		bit, known := names[wordAt(w, used)]
		if !known {
			n, err := strconv.ParseUint(wordAt(w, used), 0, 64)
			if err != nil {
				return 0, false, 0
			}
			bit = n
		}
		v |= bit
		used++
		if sep := wordAt(w, used); sep != "," && sep != "|" {
			single = count == 1
			break
		}
		used++
	}
	if parens {
		if wordAt(w, used) != ")" {
			return 0, false, 0
		}
		used++
	}
	return v, single, used
}

// nftMap writes the rules a verdict map stands for, and after them the one
// the packet goes on with when the map does not hold it, when the rule has
// more to say.
func (r *fwRule) nftMap(keys []string, entries [][]string, rest []string) []*fwRule {
	var out []*fwRule
	var others *fwRule
	var known [][]fwCond
	with := func(m ...fwMatch) *fwRule { return &fwRule{Matches: append(slices.Clone(r.Matches), m...)} }
	for _, e := range entries {
		key, verdict, ok := cutWords(e, ":")
		one := with()
		switch {
		case !ok: // a map the text does not declare
			one.Matches = append(one.Matches, unknownMatch())
		case len(key) == 1 && key[0] == "*":
			others = one
		default:
			a := nftAlternative(keys, key)
			known = append(known, a)
			one.Matches = append(one.Matches, fwMatch{Any: [][]fwCond{a}})
		}
		if n := one.nftVerdict(verdict); n == 0 || n != len(verdict) {
			one.Verdict = fwUnread
		}
		if one != others {
			out = append(out, one)
		}
	}
	if others != nil { // "*" stands for every key the others do not name
		others.Matches = append(others.Matches, fwMatch{Not: true, Any: known})
		out = append(out, others)
	}
	if !nftTrailer(rest) {
		more := with()
		more.Verdict = fwUnread
		out = append(out, more)
	}
	return out
}

// nftVerdict reads the verdict of a map's entry.
func (r *fwRule) nftVerdict(w []string) int {
	if len(w) == 0 || !slices.Contains([]string{"accept", "drop", "return", "continue", "jump", "goto"}, w[0]) {
		return 0
	}
	return r.nftStatement(w)
}

func cutWords(w []string, sep string) (before, after []string, found bool) {
	i := slices.Index(w, sep)
	if i < 0 {
		return w, nil, false
	}
	return w[:i], w[i+1:], true
}

// natDestination reads where a translation sends a packet,
// "172.17.0.2:5432", "[fd00::2]:5432", ":5432": a port of zero when it names
// none and the packet keeps its own. A range of addresses or ports is not
// read.
func natDestination(s string) fwDestination {
	host, port := s, ""
	if i := strings.LastIndexByte(s, ':'); i >= 0 && (strings.Count(s, ":") == 1 || s[i-1] == ']') {
		host, port = strings.Trim(s[:i], "[]"), s[i+1:]
		if port == "" {
			return fwDestination{}
		}
	}
	d := fwDestination{read: true}
	var err1, err2 error
	if host != "" {
		d.addr, err1 = netip.ParseAddr(strings.Trim(host, "[]"))
	}
	if port != "" {
		d.port, err2 = strconv.Atoi(port)
	}
	if err1 != nil || err2 != nil {
		return fwDestination{}
	}
	return d
}
