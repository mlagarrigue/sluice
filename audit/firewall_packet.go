package audit

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What is known of the packet the question is about — the first of a new
// TCP connection, sent by another machine to a port of the host, then its
// answer — and what each condition a rule may put on it comes to: yes, no,
// or not known.

// A fwAnswer is yes, no, or not known; ordered, so that "and" is the least
// of two and "or" the greatest.
type fwAnswer int

const (
	fwNo fwAnswer = iota
	fwUnknown
	fwYes
)

func (a fwAnswer) not() fwAnswer { return fwYes - a }

// yesNo is the answer to a question read whole.
func yesNo(yes bool) fwAnswer {
	if yes {
		return fwYes
	}
	return fwNo
}

// A fwPacket is what the question fixes of the packet. The rest of it —
// the sender's address, its port — is the sender's to choose, so a rule
// that names one sender does not match "another machine".
type fwPacket struct {
	family   string // "ip", "ip6", or "" when the ruleset does not say which
	iif, oif string // the interfaces it comes in and leaves by: see fwPacket.by
	src, dst fwPlace
	// sport and dport are 0 for the sender's own port.
	sport, dport int
	state        uint64 // its connection's, a bit of ctStates
	reply        bool   // the answer to the first packet, not the packet
	flags        uint64 // bits of tcpFlags
	// translated says whether a rule sent it on to another address or port.
	translated fwAnswer
	// untracked: no connection is known for it, or it may have none, so a
	// condition on one is not known. That is so before the kernel looks the
	// connection up, and past a rule that tells it not to.
	untracked bool
}

// noInterface is the interface a packet is not known to cross: it has none
// at that hook, or the ruleset does not tell which. The empty name is an
// interface that no rule names.
const noInterface = "?"

// A fwPlace is an end of the connection: a machine the question leaves
// open (the zero value), the host, or an address a rule sent the packet to.
type fwPlace struct {
	host bool
	addr netip.Addr
	// behind are the networks behind the host, whose addresses are not the
	// ones another machine reaches it at, or may not be: see fwNetwork.
	behind []fwNetwork
}

// newConnection is the packet the question starts from.
func newConnection(family, iif string, port int, behind []fwNetwork) fwPacket {
	return fwPacket{
		family: family, iif: iif, oif: noInterface, dport: port,
		dst: fwPlace{host: true, behind: behind}, state: ctStates["new"], flags: tcpFlags["syn"],
	}
}

// answer is the packet the host sends back to p. out is the interface p
// left by, when it was sent on to another machine.
func (p fwPacket) answer(out string) fwPacket {
	p.iif, p.oif = out, p.iif
	p.src, p.dst = p.dst, p.src
	p.sport, p.dport = p.dport, p.sport
	p.state, p.reply, p.flags = ctStates["established"], true, tcpFlags["syn"]|tcpFlags["ack"]
	return p
}

// The keys of a fwCond. One of "" is a condition whose words are read and
// whose outcome is not known: a mark, a rate, the length of the packet.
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
	// keyNever never holds: a header the packet does not carry, a list of
	// machines the sender is on.
	keyNever = "never"
)

// A fwMatch is one condition of a rule: one of the alternatives holds, or
// none does when it is negated. An alternative is whole: each of its parts
// holds. A port is one part, "10.0.0.1 . 5432" is two.
type fwMatch struct {
	Not bool
	Any [][]fwCond
}

// A fwCond is one thing looked at and the value it takes. For a set of
// bits, the bits under Mask are exactly Want.
type fwCond struct {
	Key, Value string
	Mask, Want uint64
}

// unknownMatch is a condition whose outcome the audit does not know.
func unknownMatch() fwMatch { return fwMatch{Any: [][]fwCond{{{}}}} }

// is is the condition that key takes one of values.
func is(key string, values ...string) fwMatch {
	m := fwMatch{}
	for _, v := range values {
		m.Any = append(m.Any, []fwCond{{Key: key, Value: v}})
	}
	return m
}

// holds judges the rule: every condition must hold.
func (r *fwRule) holds(p *fwPacket) fwAnswer {
	out := fwYes
	for i := range r.Matches {
		if out = min(out, r.Matches[i].holds(p)); out == fwNo {
			break
		}
	}
	return out
}

// publishesAt says whether the rule translates what is sent to an address
// it names, and asks nothing else that is not known: the port is open at
// that address, whatever becomes of the packets sent to the others.
func (r *fwRule) publishesAt(p *fwPacket) bool {
	return r.Verdict == fwNAT && !slices.ContainsFunc(r.Matches, func(m fwMatch) bool { return !m.namesHost(&p.dst) && m.holds(p) != fwYes })
}

// only says whether the condition is on key alone.
func (m *fwMatch) only(key string) bool {
	return !slices.ContainsFunc(m.Any, func(all []fwCond) bool { return len(all) != 1 || all[0].Key != key })
}

// namesHost says whether the condition is on the destination's address
// alone, each of its values read, and leaves it one that another machine
// reaches host at: not one of a network that may be behind it.
func (m *fwMatch) namesHost(host *fwPlace) bool {
	if !m.only(keyDaddr) {
		return false
	}
	reached := m.Not
	for _, all := range m.Any {
		lo, hi, ok := addressRange(all[0].Value)
		if !ok {
			return false
		}
		_, behind := networkOf(host.behind, lo, hi)
		reached = reached || !behind && host.in(all[0].Value) != fwNo
	}
	return reached
}

func (m *fwMatch) holds(p *fwPacket) fwAnswer {
	out := fwNo
	for _, all := range m.Any {
		whole := fwYes
		for _, c := range all {
			whole = min(whole, p.has(c))
		}
		out = max(out, whole)
	}
	if m.Not {
		out = out.not()
	}
	return out
}

// has judges one part of a condition. Names are the ones nft and iptables
// print, numbers the ones nft -n prints for them.
func (p *fwPacket) has(c fwCond) fwAnswer {
	v := strings.ToLower(c.Value)
	switch c.Key {
	case keyNever:
		return fwNo
	case keyFamily:
		return p.inFamily(v)
	case keyProto:
		return numbered(v, 6, "tcp")
	case keyDport:
		if _, hi, ok := numberRange(v); ok && p.dport == 0 && hi < 1024 {
			return fwNo // the answer goes to a port the client took by itself
		}
		return hasPort(v, p.dport)
	case keySport:
		return hasPort(v, p.sport)
	case keySaddr:
		return p.src.in(c.Value)
	case keyDaddr:
		return p.dst.in(c.Value)
	case keyIif:
		return by(p.iif, c.Value)
	case keyOif:
		return by(p.oif, c.Value)
	case keyDstType:
		return p.dst.kind(c.Value, p.family)
	case keySrcType:
		return p.src.kind(c.Value, p.family)
	case keyFlags:
		return yesNo(p.flags&c.Mask == c.Want)
	case keyPktType:
		if !p.reply {
			if v == "unicast" { // iptables' name
				return fwYes
			}
			return numbered(v, 0, "host")
		}
	case keyRoute:
		if !p.reply && (v == "exists" || v == "missing") {
			return yesNo(v == "exists") // its answer has to find the way back
		}
	case keyState, keyStatus, keyDirection:
		if !p.untracked {
			return p.ofConnection(c.Key, v, c)
		}
	}
	return fwUnknown
}

// ofConnection judges a condition on the connection the kernel keeps.
func (p *fwPacket) ofConnection(key, v string, c fwCond) fwAnswer {
	switch key {
	case keyState:
		return yesNo(p.state&c.Mask == c.Want)
	case keyDirection:
		if p.reply {
			return numbered(v, 1, "reply")
		}
		return numbered(v, 0, "original")
	}
	// Of its status, the question tells the one bit that a translation sets.
	if c.Mask != ctTranslated {
		return fwUnknown
	}
	if c.Want == 0 {
		return p.translated.not()
	}
	return p.translated
}

// ctStates and ctTranslated are the bits of "ct state" and the one of "ct
// status" that the walk judges (include/uapi/linux/netfilter/
// nf_conntrack_common.h); tcpFlags those of a TCP header.
var ctStates = map[string]uint64{"invalid": 0x1, "established": 0x2, "related": 0x4, "new": 0x8, "untracked": 0x40}

const ctTranslated = 0x20

var ctStatuses = map[string]uint64{
	"expected": 0x1, "seen-reply": 0x2, "assured": 0x4, "confirmed": 0x8, "snat": 0x10, "dnat": ctTranslated, "dying": 0x200,
}

var tcpFlags = map[string]uint64{"fin": 0x1, "syn": 0x2, "rst": 0x4, "psh": 0x8, "ack": 0x10, "urg": 0x20, "ecn": 0x40, "cwr": 0x80}

// by judges an interface's name against the one the packet crosses, a star
// at the end of either standing for any suffix.
func by(name, v string) fwAnswer {
	if name == noInterface {
		return fwUnknown
	}
	prefix, star := strings.CutSuffix(v, "*")
	return yesNo(v == name || (star && strings.HasPrefix(name, prefix)))
}

func (p *fwPacket) inFamily(v string) fwAnswer {
	if p.family == "" {
		return fwUnknown
	}
	for _, f := range []struct {
		family, name, ethertype string
		n                       int
	}{{"ip", "ipv4", "0x0800", 2}, {"ip6", "ipv6", "0x86dd", 10}} {
		if v == f.family || v == f.ethertype {
			return yesNo(p.family == f.family)
		}
		if p.family == f.family {
			return numbered(v, f.n, f.name)
		}
	}
	return fwUnknown
}

// numbered judges a value that is n, a number with a name: the two, a
// range of numbers, or the name of another number.
func numbered(v string, n int, name string) fwAnswer {
	if lo, hi, ok := numberRange(v); ok {
		return yesNo(lo <= n && n <= hi)
	}
	if v != name && !numberName.MatchString(v) {
		return fwUnknown
	}
	return yesNo(v == name)
}

// postgresPort is the port IANA registers under the name postgresql.
const postgresPort = 5432

// hasPort judges a port, a range or a service's name; port 0 is the
// sender's own, which the question leaves open. The audit knows one name,
// postgresql: any other is a port other than 5432, and nothing more.
func hasPort(v string, port int) fwAnswer {
	lo, hi, isRange := numberRange(v)
	switch {
	case isRange && port == 0 && lo <= 1024 && hi == 65535:
		return fwYes // the ports a client takes by itself
	case port == 0:
		return fwUnknown
	case isRange:
		return yesNo(lo <= port && port <= hi)
	case v == "postgresql":
		return yesNo(port == postgresPort)
	case port == postgresPort && numberName.MatchString(v):
		return fwNo
	}
	return fwUnknown
}

// numberName is the name of a number — a service's, a protocol's — a dash
// being one of its letters (http-alt): nft writes a range in numbers
// whatever its options.
var numberName = regexp.MustCompile(`^[a-z][a-z0-9_.+-]*$`)

// numberRange reads "5432", "5000-6000" as nft writes it or "5000:6000" as
// iptables does, an end left out being the last port on its side.
func numberRange(v string) (lo, hi int, ok bool) {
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

// in judges an address, a network or a range of addresses.
func (e fwPlace) in(v string) fwAnswer {
	lo, hi, ok := addressRange(v)
	switch {
	case !ok:
		return fwUnknown
	case e.addr.IsValid():
		return yesNo(lo.BitLen() == e.addr.BitLen() && lo.Compare(e.addr) <= 0 && e.addr.Compare(hi) <= 0)
	case !e.host:
		return hasSender(lo, hi)
	}
	return e.hasHost(lo, hi)
}

// hasSender: a list of sources is not any machine, unless it holds every
// address. A part of the internet too large to be one's own networks — more
// than a /8, or than IPv6's fc00::/7 — is neither.
func hasSender(lo, hi netip.Addr) fwAnswer {
	bits := netip.PrefixFrom(lo, commonBits(lo, hi)).Bits()
	switch {
	case !lo.Prev().IsValid() && !hi.Next().IsValid():
		return fwYes
	case lo.Is4() && bits < 8, lo.Is6() && bits < 7:
		return fwUnknown
	}
	return fwNo
}

// hasHost judges the packet's destination. It is an address of the host
// that another machine can reach: not the loopback, not a group's, not one
// of the link alone, not one of a network behind the host. Which address it
// is, the question leaves open.
func (e fwPlace) hasHost(lo, hi netip.Addr) fwAnswer {
	if !lo.Prev().IsValid() && !hi.Next().IsValid() {
		return fwYes
	}
	for _, never := range neverReached {
		if never.Contains(lo) && never.Contains(hi) {
			return fwNo
		}
	}
	if n, ok := networkOf(e.behind, lo, hi); ok && n.out != noInterface {
		return fwNo
	}
	return fwUnknown
}

var neverReached = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// kind judges what an address is to the host's routes ("fib … type",
// --dst-type): its own, another machine's, or neither, as a broadcast is.
// UNICAST, in capitals as iptables writes it, is any IPv6 address that is no
// group's, the host's too (net/netfilter/xt_addrtype.c, match_type6).
func (e fwPlace) kind(v, family string) fwAnswer {
	switch {
	case !e.host:
		return numbered(strings.ToLower(v), 1, "unicast")
	case v == "UNICAST" && family == "ip6":
		return fwYes
	case v == "UNICAST" && family == "":
		return fwUnknown
	}
	return numbered(strings.ToLower(v), 2, "local")
}

// addressRange reads an address, a network or "10.0.0.1-10.0.0.9".
func addressRange(v string) (lo, hi netip.Addr, ok bool) {
	if a, b, isRange := strings.Cut(v, "-"); isRange {
		lo, err1 := netip.ParseAddr(a)
		hi, err2 := netip.ParseAddr(b)
		return lo, hi, err1 == nil && err2 == nil && lo.BitLen() == hi.BitLen()
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return a, a, true
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	last := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(last)*8; i++ {
		last[i/8] |= 0x80 >> (i % 8)
	}
	hi, _ = netip.AddrFromSlice(last)
	return p.Masked().Addr(), hi, true
}

// commonBits is how many leading bits two addresses share.
func commonBits(a, b netip.Addr) int {
	if a == b { // most of a long list of sources
		return a.BitLen()
	}
	n := 0
	for n < a.BitLen() && netip.PrefixFrom(a, n+1).Masked().Contains(b) {
		n++
	}
	return n
}

// loopbackAddress says whether an address, written alone, is the host's own
// loopback; a name is not, whatever it starts with.
func loopbackAddress(s string) bool {
	a, err := netip.ParseAddr(strings.TrimSuffix(s, "/128"))
	return err == nil && a.IsLoopback()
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
