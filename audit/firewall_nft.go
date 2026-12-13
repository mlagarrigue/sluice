package audit

import (
	"slices"
	"strconv"
	"strings"
)

// nft list ruleset, read block by block: tables, what they declare, chains
// in braces, a hooked chain's "type … hook …; policy …;" line, then its
// rules, which firewall_nft_rule.go reads.

// nftHooks are the hooks known, by the family of the table, and where each
// puts its chain. An arp table holds no packet of the question's.
var nftHooks = map[string]map[string]string{
	"ip": nftRouted, "ip6": nftRouted, "inet": nftRouted,
	"netdev": {"ingress": hookEarly, "egress": hookLate},
	// What a bridge forwards goes from one of its ports to another.
	"bridge": {"prerouting": hookEarly, "input": hookEarly, "forward": "", "output": hookLate, "postrouting": hookLate},
}

var nftRouted = map[string]string{
	"ingress": hookEarly, "prerouting": hookPrerouting, "input": hookInput, "forward": hookForward,
	"output": hookOutput, "postrouting": hookPostrouting, "egress": hookLate,
}

// nftPriorities are the names nft gives the kernel's own priorities.
var nftPriorities = map[string]int{"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0, "security": 50, "srcnat": 100, "out": 100}

// nftTableFlags are the flags of a table that change nothing to its rules.
// A dormant one has none in force.
var nftTableFlags = []string{"owner", "persist", ","}

// A nftWord is one word of a ruleset: a name, a value, a quoted string with
// its quotes, one of { } , ; ( ) and the end of a line, or a comment inside
// a rule, where some versions of nft write what they cannot translate.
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
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			alone := len(out) == 0 || out[len(out)-1].text == nftEndOfLine
			if alone || nftNote(text[start:i]) {
				continue
			}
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

// nftNote says whether a comment is one nft writes beside a whole rule or a
// block: -a's handle, the program that owns a table.
func nftNote(comment string) bool {
	return strings.HasPrefix(comment, "# handle ") || strings.HasPrefix(comment, "# progname ")
}

// nftReader walks the words of a ruleset, block by block.
type nftReader struct {
	text  string
	words []nftWord
	fw    *Firewall
	// sets are the sets and maps of the table read: nft prints them before
	// the chains.
	sets map[string]*nftSet
	// looked counts the elements of the sets the rules name, once a rule,
	// and mapped the conditions of the rules written for a map's entries.
	looked, mapped int
}

func parseNft(text string) *Firewall {
	p := &nftReader{text: text, words: nftWords(text), fw: newFirewall("nft")}
	// What a ruleset has no table for is not filtered: both families are
	// asked, whatever it holds.
	p.fw.Families = []string{"ip", "ip6"}
	var chains []*fwChain
	for len(p.words) > 0 {
		line := p.words[0].line
		head, opens := p.head()
		switch {
		case opens && len(head) == 3 && head[0] == "table":
			chains = append(chains, p.table(line, head[1], head[2])...)
		case opens:
			p.fw.unread(line, strings.Join(head, " "))
			p.skipBlock()
		case len(head) > 0 && !slices.Equal(head, []string{"flush", "ruleset"}):
			p.fw.unread(line, strings.Join(head, " "))
		}
	}
	p.fw.hook(chains)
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

func (p *nftReader) table(line int, family, name string) []*fwChain {
	var chains []*fwChain
	dormant := false
	p.sets = map[string]*nftSet{}
	unread := len(p.fw.Unread)
	for len(p.words) > 0 && p.words[0].text != "}" {
		line := p.words[0].line
		head, opens := p.head()
		switch {
		case len(head) == 0 && !opens, !opens && head[0] == "comment":
		case len(head) == 2 && opens && head[0] == "chain":
			chains = append(chains, p.chain(family, family+" "+name, head[1]))
		case len(head) == 2 && opens && (head[0] == "set" || head[0] == "map"):
			p.set(head[1])
		case opens:
			p.skipBlock() // an object a rule may name: it does nothing alone
		case head[0] == "flags" && slices.Contains(head, "dormant"):
			dormant = true
		case head[0] != "flags" || slices.ContainsFunc(head[1:], func(f string) bool { return !slices.Contains(nftTableFlags, f) }):
			p.fw.unread(line, strings.Join(head, " "))
		}
	}
	if len(p.words) > 0 {
		p.words = p.words[1:]
	}
	if dormant || nftHooks[family] == nil {
		p.fw.Unread = p.fw.Unread[:unread]
		return nil
	}
	for _, c := range chains {
		if p.fw.Chains[c.Key] != nil { // a file that nft would put together
			p.fw.unread(line, "table "+family+" "+name+" and its chain "+c.Name+", a second time")
		}
		p.fw.Chains[c.Key] = c
		p.fw.Rules = append(p.fw.Rules, c.Rules...)
	}
	return chains
}

// set keeps the elements of a set or a map.
func (p *nftReader) set(name string) {
	read := &nftSet{asks: map[string][][]fwCond{}}
	for len(p.words) > 0 && p.words[0].text != "}" {
		if s := nftTexts(p.statement()); len(s) > 2 && s[0] == "elements" && s[1] == "=" {
			read.entries, _ = p.list(s[2:])
		}
	}
	p.sets[name] = read
	if len(p.words) > 0 {
		p.words = p.words[1:]
	}
}

func (p *nftReader) chain(family, table, name string) *fwChain {
	c := &fwChain{Key: table + "/" + name, Name: name, Family: family, Accept: true}
	if family != "ip" && family != "ip6" {
		c.Family = "inet" // it sees both
	}
	for len(p.words) > 0 && p.words[0].text != "}" {
		s := p.statement()
		if len(s) == 0 {
			continue
		}
		words := nftTexts(s)
		text := strings.Join(strings.Split(p.text[s[0].from:s[len(s)-1].to], "\n"), " ")
		add := func(rules ...*fwRule) {
			for _, r := range rules {
				r.Line, r.Text = s[0].line, text
				if r.Target != "" {
					r.Target = table + "/" + r.Target
				}
				c.Rules = append(c.Rules, r)
			}
		}
		switch {
		case words[0] == "type":
			if !c.onHook(family, words) {
				c.Hook = hookEarly + hookLate
				add(&fwRule{Verdict: fwUnread})
			}
		case words[0] == "policy" && len(words) == 2 && (words[1] == "accept" || words[1] == "drop"):
			c.Accept = words[1] == "accept"
		case words[0] == "comment", slices.Equal(words, []string{"flags", "offload"}):
		default:
			add(p.rule(words)...)
		}
	}
	if len(p.words) > 0 {
		p.words = p.words[1:]
	}
	return c
}

// onHook reads "type filter hook input priority filter + 10", and says
// whether it knows every word of it. A chain next to a device names it
// between the hook and the priority.
func (c *fwChain) onHook(family string, s []string) bool {
	at := slices.Index(s, "priority")
	if at < 4 || s[2] != "hook" || !slices.Contains([]string{"filter", "nat", "route"}, s[1]) {
		return false
	}
	hook, known := nftHooks[family][s[3]]
	if !known || (at > 4 && s[4] != "device" && s[4] != "devices") {
		return false
	}
	priority, ok := nftPriority(s[at+1:])
	c.Hook, c.NAT, c.Priority = hook, s[1] == "nat", priority
	return ok
}

// nftPriority reads "-150", "filter" and "filter + 10".
func nftPriority(s []string) (int, bool) {
	if len(s) != 1 && len(s) != 3 {
		return 0, false
	}
	n, named := nftPriorities[s[0]]
	if !named {
		var err error
		if n, err = strconv.Atoi(s[0]); err != nil {
			return 0, false
		}
	}
	if len(s) == 1 {
		return n, true
	}
	by, err := strconv.Atoi(s[2])
	if s[1] == "-" {
		by = -by
	}
	return n + by, err == nil && (s[1] == "+" || s[1] == "-")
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

func nftUnquote(s string) string { return strings.Trim(s, `"`) }
