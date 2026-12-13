package audit

import (
	"slices"
	"strings"
)

// nft list ruleset, read into the rules the walk judges: tables, chains in
// braces, a hooked chain's "type … hook …; policy …;" line, then its rules.
// What a rule matches on is read expression by expression — "tcp dport",
// an operator, a value or a set of them — and an expression not known here
// becomes a condition not read. nft -n, -a and -S print the same rules with
// numbers for names, a handle behind a "#", and names for port numbers.

// A nftWord is one word of a ruleset: a name, a value, a quoted string with
// its quotes, or one of { } , ; ( ) and the end of a line.
type nftWord struct {
	text     string
	line     int
	from, to int // its place in the text
}

const nftEndOfLine = "\n"

func nftWords(text string) []nftWord {
	var out []nftWord
	line := 1
	for i := 0; i < len(text); {
		start := i
		switch c := text[i]; c {
		case ' ', '\t', '\r':
			i++
			continue
		case '#': // a comment, where -a writes a rule's handle
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		case '"':
			i++
			for i < len(text) && text[i] != '"' && text[i] != '\n' {
				i++
			}
			if i < len(text) && text[i] == '"' {
				i++
			}
		case '{', '}', ',', ';', '(', ')', '\n':
			i++
		default:
			for i < len(text) && !strings.ContainsRune(" \t\r\n{},;()\"#", rune(text[i])) {
				i++
			}
		}
		out = append(out, nftWord{text[start:i], line, start, i})
		if text[start] == '\n' {
			line++
		}
	}
	return out
}

// nftReader walks the words of a ruleset, block by block.
type nftReader struct {
	text  string
	words []nftWord
	fw    *Firewall
}

func parseNft(text string) *Firewall {
	p := &nftReader{text: text, words: nftWords(text), fw: &Firewall{Format: "nft", Chains: map[string]*fwChain{}}}
	for len(p.words) > 0 {
		head, opens := p.head()
		switch {
		case opens && len(head) >= 3 && head[0] == "table":
			p.table(head[1], head[2])
		case opens:
			p.skipBlock()
		}
	}
	return p.fw
}

// head reads up to the brace that opens a block, or to the end of the
// statement, and says which it met. It stops before a closing brace.
func (p *nftReader) head() (words []string, opens bool) {
	for len(p.words) > 0 {
		w := p.words[0].text
		if w == "}" {
			if len(words) == 0 {
				p.words = p.words[1:]
			}
			return words, false
		}
		p.words = p.words[1:]
		switch w {
		case "{":
			return words, true
		case ";", nftEndOfLine:
			return words, false
		}
		words = append(words, w)
	}
	return words, false
}

// skipBlock reads past the brace that closes the block just opened.
func (p *nftReader) skipBlock() {
	for depth := 1; len(p.words) > 0 && depth > 0; p.words = p.words[1:] {
		switch p.words[0].text {
		case "{":
			depth++
		case "}":
			depth--
		}
	}
}

func (p *nftReader) table(family, name string) {
	for len(p.words) > 0 && p.words[0].text != "}" {
		head, opens := p.head()
		switch {
		case !opens:
		case len(head) >= 2 && head[0] == "chain":
			p.chain(family, family+" "+name, head[1])
		default:
			p.skipBlock() // a set, a map, a flow table: not read
		}
	}
	if len(p.words) > 0 {
		p.words = p.words[1:]
	}
}

func (p *nftReader) chain(family, table, name string) {
	c := &fwChain{Name: name, Family: family, Accept: true}
	// arp, bridge and netdev tables do not hold the question's packets: one
	// to the host crosses the ip, ip6 and inet ones.
	kept := family == "ip" || family == "ip6" || family == "inet"
	for len(p.words) > 0 && p.words[0].text != "}" {
		s := p.statement()
		switch {
		case len(s) == 0:
		case s[0].text == "type":
			c.Hook = nftHook(nftTexts(s))
		case s[0].text == "policy" && len(s) > 1:
			c.Accept = s[1].text != "drop"
		default:
			text := strings.Join(strings.Split(p.text[s[0].from:s[len(s)-1].to], "\n"), " ")
			for _, r := range nftRule(nftTexts(s)) {
				r.Line, r.Text, r.Family = s[0].line, text, family
				if r.Target != "" {
					r.Target = table + "/" + r.Target
				}
				c.Rules = append(c.Rules, r)
			}
		}
	}
	if len(p.words) > 0 {
		p.words = p.words[1:]
	}
	if kept {
		p.fw.add(table+"/"+name, c)
		p.fw.Rules = append(p.fw.Rules, c.Rules...)
	}
}

// statement reads one statement of a chain: to the end of its line or its
// semicolon, the braces of a set inside it left whole.
func (p *nftReader) statement() []nftWord {
	var out []nftWord
	depth := 0
	for len(p.words) > 0 {
		w := p.words[0]
		if depth == 0 && w.text == "}" {
			return out
		}
		p.words = p.words[1:]
		switch w.text {
		case "{":
			depth++
		case "}":
			depth--
		case nftEndOfLine, ";":
			if depth == 0 {
				return out
			}
			continue
		}
		out = append(out, w)
	}
	return out
}

func nftTexts(s []nftWord) []string {
	out := make([]string, len(s))
	for i, w := range s {
		out[i] = w.text
	}
	return out
}

// nftHook reads "type filter hook input priority filter": a translation
// chain (type nat) refuses nothing, and is not one the packet is judged by.
func nftHook(s []string) string {
	i := slices.Index(s, "hook")
	if i < 0 || i+1 >= len(s) || s[1] == "nat" || (s[i+1] != "input" && s[i+1] != "prerouting") {
		return ""
	}
	return s[i+1]
}

// nftRule reads a rule. A verdict map gives one rule per entry, the key an
// added condition: its keys exclude one another, so reading them one after
// the other says what the map does.
func nftRule(w []string) []*fwRule {
	r := &fwRule{}
	for len(w) > 0 {
		next := ""
		if len(w) > 1 {
			next = nftUnquote(w[1])
		}
		switch w[0] {
		case "accept", "drop", "reject", "return", "jump", "goto", "queue":
			r.Verdict, r.Target = nftVerdict(w)
			if with := wordAt(w, 2); with == "icmp" || with == "icmpv6" {
				// An ICMP code answers its own family alone: in an inet table,
				// nft adds the family to the rule and does not print it.
				family := map[string]string{"icmp": "ip", "icmpv6": "ip6"}[with]
				r.Matches = append(r.Matches, fwMatch{Key: keyFamily, Values: []string{family}})
			}
			return []*fwRule{r}
		case "dnat":
			r.Verdict, r.ToPort = fwDNAT, nftDNATPort(w[1:])
			return []*fwRule{r}
		case "snat", "masquerade", "redirect", "continue":
			return []*fwRule{r}
		case "xt":
			// A match or a target of iptables that nft cannot translate: the
			// name alone is there, its options are not.
			name := ""
			if len(w) > 2 {
				name = nftUnquote(w[2])
			}
			switch next {
			case "target":
				verdict, known := iptablesTargets[name]
				if !known {
					verdict = fwUnread
				}
				r.Verdict, r.ToPort = verdict, unreadPort
				if verdict != "" {
					return []*fwRule{r}
				}
			case "match":
				r.Matches = append(r.Matches, fwMatch{})
			}
			w = w[min(3, len(w)):]
		case "comment":
			w = w[min(2, len(w)):]
		case "counter":
			w = nftSkipPairs(w[1:], "packets", "bytes", "name")
		case "log":
			w = nftSkipPairs(w[1:], "prefix", "group", "snaplen", "queue-threshold", "level", "flags")
		case "notrack":
			w = w[1:]
		default:
			e := nftMatch(w)
			r.Matches = append(r.Matches, e.matches...)
			if e.verdicts != nil {
				return nftMapRules(r, e)
			}
			w = w[e.used:]
		}
	}
	return []*fwRule{r}
}

func nftSkipPairs(w []string, names ...string) []string {
	for len(w) > 1 && slices.Contains(names, w[0]) {
		w = w[2:]
	}
	return w
}

// nftVerdict reads a verdict and the chain it names.
func nftVerdict(w []string) (verdict, target string) {
	switch w[0] {
	case "accept", "drop", "return":
		return w[0], ""
	case "reject": // "with …" is the answer sent back
		return fwDrop, ""
	case "jump", "goto":
		if len(w) > 1 {
			return w[0], w[1]
		}
	case "continue":
		return "", ""
	}
	return fwUnread, "" // queue: a program decides
}

// nftMapRules writes the rules a verdict map stands for.
func nftMapRules(r *fwRule, e nftExpr) []*fwRule {
	var out []*fwRule
	for _, v := range e.verdicts {
		one := &fwRule{Matches: slices.Clone(r.Matches)}
		key, verdict, ok := cutWords(v, ":")
		switch {
		case !ok || len(verdict) == 0:
			one.Verdict = fwUnread // a map named, or one not written as nft prints it
		case len(key) == 1 && key[0] == "*":
			one.Verdict, one.Target = nftVerdict(verdict)
		default:
			m := fwMatch{Key: e.key, Values: []string{nftUnquote(strings.Join(key, " "))}}
			one.Matches = append(one.Matches, m)
			one.Verdict, one.Target = nftVerdict(verdict)
		}
		out = append(out, one)
	}
	// "*" stands for every key the others do not name.
	slices.SortStableFunc(out, func(a, b *fwRule) int { return len(b.Matches) - len(a.Matches) })
	return out
}

func cutWords(w []string, sep string) (before, after []string, found bool) {
	i := slices.Index(w, sep)
	if i < 0 {
		return w, nil, false
	}
	return w[:i], w[i+1:], true
}

// nftDNATPort reads the port of "to 172.17.0.2:5432", "ip to 172.17.0.2".
func nftDNATPort(w []string) int {
	_, to, ok := cutWords(w, "to")
	if !ok || len(to) == 0 || slices.Contains(to, "map") {
		return unreadPort
	}
	return natPort(to[0])
}

func nftUnquote(s string) string { return strings.Trim(s, `"`) }
