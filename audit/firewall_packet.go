package audit

import (
	"cmp"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// What is known of the packet the question is about — the first of a new
// TCP connection, sent by another machine to the host's port — and the
// answer to each condition a rule may put on it: yes, no, or not known.

// A fwAnswer is yes, no, or not known; ordered, so that "and" is the least
// of two and "or" the greatest.
type fwAnswer int

const (
	fwNo fwAnswer = iota
	fwUnknown
	fwYes
)

func (a fwAnswer) not() fwAnswer { return fwYes - a }

// A fwPacket is what the question fixes of the packet. The rest of it —
// its source address, its source port — is the sender's to choose, so a
// rule that names one sender does not match "another machine".
type fwPacket struct {
	port   int
	family string // "ip", "ip6", or "" when the ruleset is of either
	// iif is the interface it comes in by: one the ruleset names, a star
	// at the end standing for any suffix, or "" for one no rule names.
	iif string
	// published: the address a DNAT names is the one it publishes at, not a
	// condition on the host's.
	published bool
}

// The keys of fwMatch.
const (
	keyFamily    = "family"
	keyProto     = "proto"
	keyDport     = "dport"
	keySport     = "sport"
	keySaddr     = "saddr"
	keyDaddr     = "daddr"
	keyIif       = "iif"
	keyOif       = "oif"
	keyState     = "state"
	keyStatus    = "status"
	keyDirection = "direction"
	keyDstType   = "dsttype"
	keySrcType   = "srctype"
	keyPktType   = "pkttype"
	keyFlags     = "flags"
	keyRoute     = "route"
)

// holds judges the rule: every condition must hold.
func (r *fwRule) holds(p *fwPacket) fwAnswer {
	out := fwYes
	for i := range r.Matches {
		out = min(out, r.Matches[i].holds(p))
	}
	return out
}

// holds judges one condition: one of its values must hold.
func (m *fwMatch) holds(p *fwPacket) fwAnswer {
	out := fwUnknown
	switch {
	case m.Key == keyFlags:
		out = synFlags(m.Values)
	case m.Key != "" && len(m.Values) > 0:
		out = fwNo
		for _, v := range m.Values {
			out = max(out, p.has(m.Key, v))
		}
	}
	if m.Not {
		out = out.not()
	}
	return out
}

// yesNo is the answer to a question read whole.
func yesNo(yes bool) fwAnswer {
	if yes {
		return fwYes
	}
	return fwNo
}

// has judges one value of a condition. Names are the ones nft and iptables
// print, numbers the ones nft -n prints for them.
func (p *fwPacket) has(key, v string) fwAnswer {
	low := strings.ToLower(v)
	switch key {
	case keySaddr:
		return hasSource(v)
	case keyDaddr:
		out := hasHostAddress(v)
		if out == fwUnknown && p.published && !strings.HasPrefix(v, "@") {
			return fwYes
		}
		return out
	}
	if strings.HasPrefix(v, "@") || v == "" {
		return fwUnknown // a named set, whose elements are not read
	}
	switch key {
	case keyFamily:
		return p.inFamily(low)
	case keyProto:
		return yesNo(low == "tcp" || low == "6" || low == "all" || low == "0")
	case keyDport:
		return hasPort(low, p.port)
	case keySport:
		if lo, hi, ok := portRange(low); ok && lo <= 1024 && hi == 65535 {
			return fwYes // the ports a client takes by itself
		}
		return fwUnknown
	case keyIif:
		return yesNo(v == p.iif || (strings.HasSuffix(v, "*") && strings.HasPrefix(p.iif, v[:len(v)-1])))
	case keyOif:
		return fwUnknown // a packet to the host leaves by none
	case keyState:
		return hasBit(low, "new", 8)
	case keyStatus: // a new connection has none yet
		return yesNo(low == "none")
	case keyDirection:
		return yesNo(low == "original" || low == "0")
	case keyDstType:
		return yesNo(low == "local" || low == "2")
	case keySrcType:
		return yesNo(low == "unicast" || low == "1")
	case keyPktType:
		return yesNo(low == "host" || low == "unicast" || low == "0")
	case keyRoute:
		switch low {
		case "exists", "1":
			return fwYes // its answer has to find the way back
		case "missing", "0":
			return fwNo
		}
	}
	return fwUnknown
}

func (p *fwPacket) inFamily(v string) fwAnswer {
	var family string
	switch v {
	case "ip", "ipv4", "2", "0x0800":
		family = "ip"
	case "ip6", "ipv6", "10", "0x86dd":
		family = "ip6"
	default:
		return fwUnknown
	}
	if p.family == "" {
		return fwUnknown
	}
	return yesNo(family == p.family)
}

// hasBit reads a name, or the number that holds its bit.
func hasBit(v, name string, bit uint64) fwAnswer {
	if v == name {
		return fwYes
	}
	n, err := strconv.ParseUint(v, 0, 64)
	return yesNo(err == nil && n&bit != 0)
}

// postgresPort is the port IANA registers under the name postgresql.
const postgresPort = 5432

// hasPort judges a port, a range or a service's name. The audit knows one
// name, postgresql: any other is a port other than 5432, and nothing more.
func hasPort(v string, port int) fwAnswer {
	if lo, hi, ok := portRange(v); ok {
		return yesNo(lo <= port && port <= hi)
	}
	switch {
	case v == "postgresql":
		return yesNo(port == postgresPort)
	case port == postgresPort && serviceName.MatchString(v):
		return fwNo
	}
	return fwUnknown
}

// serviceName is a service's name, a dash being one of its letters
// (http-alt): nft writes a range in numbers whatever its options.
var serviceName = regexp.MustCompile(`^[a-z][a-z0-9_.+-]*$`)

// portRange reads "5432", "5000-6000" as nft writes it or "5000:6000" as
// iptables does, an end left out being the last port on its side.
func portRange(v string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(strings.Replace(v, ":", "-", 1), "-")
	if !isRange {
		b = a
	} else {
		a, b = cmp.Or(a, "0"), cmp.Or(b, "65535")
	}
	lo, err1 := strconv.Atoi(a)
	hi, err2 := strconv.Atoi(b)
	return lo, hi, err1 == nil && err2 == nil
}

// hasSource: a list of sources, whatever it holds, is not any machine,
// unless it holds every address.
func hasSource(v string) fwAnswer {
	if a, err := netip.ParsePrefix(v); err == nil {
		return yesNo(a.Bits() == 0)
	}
	if strings.Contains(v, "/0") {
		return fwUnknown
	}
	return fwNo
}

// hasHostAddress judges the packet's destination. It is an address of the
// host that another machine can reach: not the loopback, not a group's, not
// one of the link alone. Which address it is, the question leaves open.
func hasHostAddress(v string) fwAnswer {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return fwUnknown
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Bits() == 0 {
		return fwYes
	}
	for _, never := range neverReached {
		if never.Contains(p.Addr()) && p.Bits() >= never.Bits() {
			return fwNo
		}
	}
	return fwUnknown
}

var neverReached = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// loopbackAddress says whether an address, written alone, is the host's own
// loopback.
func loopbackAddress(s string) bool {
	return strings.HasPrefix(s, "127.") || s == "::1" || s == "::1/128"
}

// tcpFlags are the names of the flags, as nft prints them.
var tcpFlags = map[string]bool{"fin": true, "syn": true, "rst": true, "psh": true, "ack": true, "urg": true, "ecn": true, "cwr": true}

// synFlags judges a mask and the flags wanted under it on a connection's
// first packet, which carries SYN alone.
func synFlags(values []string) fwAnswer {
	if len(values) != 2 {
		return fwUnknown
	}
	var sets [2]map[string]bool
	for i, v := range values {
		sets[i] = map[string]bool{}
		for f := range strings.SplitSeq(strings.ToLower(v), ",") {
			switch {
			case f == "all":
				for name := range tcpFlags {
					sets[i][name] = true
				}
			case f == "none":
			case tcpFlags[f]:
				sets[i][f] = true
			default:
				return fwUnknown
			}
		}
	}
	mask, want := sets[0], sets[1]
	return yesNo(mask["syn"] == want["syn"] && (len(want) == 0 || (len(want) == 1 && want["syn"])))
}

// natPort reads the port of a DNAT's destination, "172.17.0.2:5432" or
// "[fd00::2]:5432": zero when it names none and the packet keeps its own,
// unreadPort for a range or anything else.
func natPort(s string) int {
	host, port := s, ""
	if i := strings.LastIndexByte(s, ':'); i >= 0 && (strings.Count(s, ":") == 1 || s[i-1] == ']') {
		host, port = s[:i], s[i+1:]
	}
	if port == "" {
		if strings.HasPrefix(host, "@") {
			return unreadPort
		}
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return unreadPort
	}
	return n
}

// hostPort reads the port of "172.17.0.2:5432", zero when there is none.
func hostPort(s string) int {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return 0
	}
	p, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return 0
	}
	return p
}
