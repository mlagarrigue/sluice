package audit

import (
	"slices"
	"strings"
)

// The conditions of an nft rule: an expression, an operator, a value.

// A nftExpr is one condition read: what it matches on, how many words it
// took, and, when it looks its value up in a verdict map, the map's entries.
type nftExpr struct {
	key      string
	matches  []fwMatch
	used     int
	verdicts [][]string
}

// nftMeta are the keys of "meta", which nft also prints alone for some.
var nftMeta = map[string]string{
	"iif": keyIif, "iifname": keyIif, "oif": keyOif, "oifname": keyOif,
	"l4proto": keyProto, "nfproto": keyFamily, "protocol": keyFamily, "pkttype": keyPktType,
}

// nftFields are the header fields read, by protocol. A field of a protocol
// implies that protocol, whatever its value.
var nftFields = map[string]map[string]string{
	"tcp": {"dport": keyDport, "sport": keySport, "flags": keyFlags},
	"udp": {"dport": keyDport, "sport": keySport}, "udplite": {}, "sctp": {}, "dccp": {},
	"th":   {"dport": keyDport, "sport": keySport},
	"ip":   {"saddr": keySaddr, "daddr": keyDaddr, "protocol": keyProto},
	"ip6":  {"saddr": keySaddr, "daddr": keyDaddr, "nexthdr": keyProto},
	"icmp": {}, "icmpv6": {}, "igmp": {}, "esp": {}, "ah": {}, "comp": {},
	"ct": {"state": keyState, "status": keyStatus, "direction": keyDirection},
}

// nftMatch reads the condition w starts with.
func nftMatch(w []string) nftExpr {
	key, matches, i := nftSelector(w)
	for wordAt(w, i) == "." { // a concatenation, "ip saddr . tcp dport"
		k, m, n := nftSelector(w[i+1:])
		matches = append(matches, m...)
		if key != keySaddr && k != keySaddr {
			key = ""
		} else {
			key = keySaddr // the sources listed bound it, whatever goes with them
		}
		i += 1 + n
	}
	if wordAt(w, i) == "vmap" {
		verdicts, n := nftList(w[i+1:])
		return nftExpr{key: key, matches: matches, used: i + 1 + n, verdicts: verdicts}
	}
	if key == keyFlags {
		if m, n := nftFlags(w[i:]); n > 0 {
			return nftExpr{matches: append(matches, m), used: i + n}
		}
	}
	m := fwMatch{Key: key}
	switch wordAt(w, i) {
	case "!=":
		m.Not = true
		i++
	case "==":
		i++
	}
	if key == "" || slices.Contains(nftOperators, wordAt(w, i)) || wordAt(w, i) == "" || i == 0 {
		return nftExpr{matches: append(matches, fwMatch{}), used: max(i, 1) + nftUnread(w[max(i, 1):])}
	}
	values, n := nftList(w[i:])
	for _, v := range values {
		m.Values = append(m.Values, nftUnquote(strings.Join(v, " ")))
	}
	return nftExpr{matches: append(matches, m), used: i + n}
}

// nftOperators make a value the audit does not work out.
var nftOperators = []string{"&", "|", "^", "<", ">", "<=", ">=", "<<", ">>", "map", "mod", "set", "over", "offset", "seed"}

func wordAt(w []string, i int) string {
	if i < len(w) {
		return w[i]
	}
	return ""
}

// nftSelector reads what a condition looks at: its key, "" when it is not
// one the walk reads, the conditions it implies, and its words.
func nftSelector(w []string) (key string, implied []fwMatch, used int) {
	if len(w) == 0 {
		return "", nil, 0
	}
	if k, ok := nftMeta[w[0]]; ok && w[0] != "protocol" {
		return k, nil, 1
	}
	if w[0] == "meta" {
		return nftMeta[wordAt(w, 1)], nil, min(2, len(w))
	}
	if w[0] == "fib" {
		return nftFib(w)
	}
	fields, ok := nftFields[w[0]]
	if !ok {
		return "", nil, 1
	}
	switch w[0] {
	case "th", "ct":
	case "ip", "ip6":
		implied = []fwMatch{{Key: keyFamily, Values: []string{w[0]}}}
	default:
		implied = []fwMatch{{Key: keyProto, Values: []string{w[0]}}}
	}
	return fields[wordAt(w, 1)], implied, min(2, len(w))
}

// nftFib reads "fib daddr . iif type", the kind of the address, and
// "fib saddr . iif oif", whether the source has a route back.
func nftFib(w []string) (key string, implied []fwMatch, used int) {
	for i := 2; i < len(w); i++ {
		if w[i-1] == "." || w[i] == "." {
			continue
		}
		switch {
		case w[i] == "type" && w[1] == "daddr":
			return keyDstType, nil, i + 1
		case w[i] == "type" && w[1] == "saddr":
			return keySrcType, nil, i + 1
		case w[i] == "oif" && w[1] == "saddr":
			return keyRoute, nil, i + 1
		}
		return "", nil, i + 1
	}
	return "", nil, len(w)
}

// nftList reads a value: one, several behind commas, or a set in braces.
// Each entry is the words between two commas.
func nftList(w []string) (entries [][]string, used int) {
	if wordAt(w, 0) != "{" {
		if len(w) == 0 {
			return nil, 0
		}
		entries, used = [][]string{w[:1]}, 1
		for wordAt(w, used) == "," && used+1 < len(w) {
			entries = append(entries, w[used+1:used+2])
			used += 2
		}
		return entries, used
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
	return entries, len(w)
}

// nftStarts are the words an expression not read ends before: the
// statements, and the conditions that are never a part of another one.
var nftStarts = []string{
	"accept", "drop", "reject", "return", "jump", "goto", "queue", "continue", "dnat", "snat", "masquerade", "redirect",
	"counter", "log", "comment", "xt", "tcp", "udp", "th", "ct", "meta", "iif", "iifname", "oif", "oifname", "fib", "vmap",
}

// nftUnread says how many words of an expression not read follow, a set in
// braces taken whole.
func nftUnread(w []string) int {
	for i := 0; i < len(w); i++ {
		if w[i] == "{" {
			_, n := nftList(w[i:])
			i += n - 1
			continue
		}
		if slices.Contains(nftStarts, w[i]) {
			return i
		}
	}
	return len(w)
}

// nftFlags reads what follows "tcp flags", in the two ways nft prints a
// mask — "syn / fin,syn,rst,ack" and "& (fin | syn | rst | ack) == syn" —
// and "syn" alone; zero words when it is written otherwise.
func nftFlags(w []string) (m fwMatch, used int) {
	m.Key = keyFlags
	i := 0
	flags := func() string {
		var out []string
		parens := wordAt(w, i) == "("
		if parens {
			i++
		}
		for i < len(w) && tcpFlags[w[i]] {
			out = append(out, w[i])
			i++
			if sep := wordAt(w, i); (sep != "|" && sep != ",") || !tcpFlags[wordAt(w, i+1)] {
				break
			}
			i++
		}
		if parens {
			if wordAt(w, i) != ")" {
				return ""
			}
			i++
		}
		return strings.Join(out, ",")
	}
	mask := ""
	if wordAt(w, 0) == "&" {
		i++
		if mask = flags(); mask == "" {
			return m, 0
		}
	}
	switch wordAt(w, i) {
	case "!=":
		m.Not = true
		i++
	case "==":
		i++
	}
	value := flags()
	if wordAt(w, i) == "/" && mask == "" {
		i++
		if mask = flags(); mask == "" {
			return m, 0
		}
	}
	switch {
	case value == "":
		return m, 0
	case mask == "":
		mask = value // "tcp flags syn": the flag is there
	}
	m.Values = []string{mask, value}
	return m, i
}
