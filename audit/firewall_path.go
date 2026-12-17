package audit

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The packet's way, hook by hook: through prerouting, where a translation
// may send it elsewhere, then to the host or on to another machine, then
// its answer's way back. And the question, asked for each address family,
// for each interface the rules name, and for one they do not.

// A fwNetwork is one the host translates the addresses of on their way out.
// out is the interface that the rule excepts, as a container engine's does:
// the network is behind the host, there. It is noInterface when the rule
// excepts none, the loopback being no network's: a network behind the host,
// or the host's own.
type fwNetwork struct {
	netip.Prefix
	out string
}

// networkOf is the network that the addresses from lo to hi are of, one whose
// interface is told before one that may be the host's own.
func networkOf(networks []fwNetwork, lo, hi netip.Addr) (found fwNetwork, ok bool) {
	for _, n := range networks {
		if n.Contains(lo) && n.Contains(hi) {
			found, ok = n, true
			if n.out != noInterface {
				break
			}
		}
	}
	return found, ok
}

// fwAsk is the question, for one port.
type fwAsk struct {
	fw       *Firewall
	port     int
	steps    int // what is left of fwMaxSteps
	networks []fwNetwork
	// elsewhere are the other ports that a translation may send on to port.
	elsewhere []int
}

func (fw *Firewall) ask(port int) *fwAsk {
	a := &fwAsk{fw: fw, port: port, steps: fwMaxSteps}
	a.networks = fw.networks()
	a.elsewhere = fw.published(port)
	return a
}

// reached are the rules of the chains that chains lead to.
func (fw *Firewall) reached(chains []*fwChain) []*fwRule {
	var out []*fwRule
	chains = slices.Clone(chains)
	seen := map[*fwChain]bool{}
	for len(chains) > 0 {
		c := chains[0]
		chains = chains[1:]
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c.Rules...)
		for _, r := range c.Rules {
			if next := fw.Chains[r.Target]; next != nil {
				chains = append(chains, next)
			}
		}
	}
	return out
}

// networks are the sources that a rule of postrouting translates, or hands to
// a chain of translations.
func (fw *Firewall) networks() []fwNetwork {
	var out []fwNetwork
	translations := slices.DeleteFunc(slices.Clone(fw.Hooks[hookPostrouting]), func(c *fwChain) bool { return !c.NAT })
	for _, r := range fw.reached(translations) {
		if !r.Masks && r.Verdict != fwJump && r.Verdict != fwGoto {
			continue
		}
		n := fwNetwork{out: noInterface}
		for _, m := range r.Matches {
			if len(m.Any) != 1 || len(m.Any[0]) != 1 {
				continue
			}
			switch c := m.Any[0][0]; {
			case c.Key == keySaddr && !m.Not:
				n.Prefix = sourcePrefix(c.Value)
			case c.Key == keyOif && m.Not && c.Value != "lo": // "-s 172.17.0.0/16 ! -o docker0"
				n.out = c.Value
			}
		}
		if n.IsValid() && n.Bits() > 0 {
			out = append(out, n)
		}
	}
	return out
}

// published are the ports that a rule of prerouting may send on to port: a
// server's 5432 published as 15432. A rule not read may send any there. One
// that names a range, or no port, is asked with each port the rules name,
// and one they do not.
func (fw *Firewall) published(port int) []int {
	var out, all []int
	every := false
	for _, r := range fw.reached(fw.Hooks[hookPrerouting]) {
		ports, whole := r.ports()
		all = append(all, ports...)
		if (r.Verdict == fwNAT && (!r.To.read || r.To.port == port)) || r.Verdict == fwUnread {
			out = append(out, ports...)
			every = every || !whole
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if every {
		out = append(all, unnamedPort(all, port))
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(p int) bool { return p == port })
}

// ports are the ports the rule names, the first of each range, and whole
// says whether they are all it holds for.
func (r *fwRule) ports() (out []int, whole bool) {
	whole = r.names()
	for _, m := range r.Matches {
		for _, all := range m.Any {
			for _, c := range all {
				if c.Key != keyDport {
					continue
				}
				lo, hi, ok := numberRange(c.Value)
				if ok {
					out = append(out, lo)
				}
				whole = whole && ok && lo == hi && !m.Not
			}
		}
	}
	return out, whole
}

// unnamedPort is a port that is none of list, nor port.
func unnamedPort(list []int, port int) int {
	for p := 1; ; p++ {
		if p != port && !slices.Contains(list, p) {
			return p
		}
	}
}

// reach says how a packet to port of the host, come in by iif, gets to the
// server.
func (a *fwAsk) reach(family, iif string, port int) fwReach {
	p := newConnection(family, iif, port, a.networks)
	early := p
	early.untracked = true
	return a.cross(hookEarly, early, func(fwPacket) fwReach {
		return a.cross(hookPrerouting, p, func(p fwPacket) fwReach { return a.deliver(p) })
	})
}

// cross walks p through the chains of a hook: each must let it through, and
// each translation that may take it makes another way, from there on.
func (a *fwAsk) cross(hook string, p fwPacket, next func(fwPacket) fwReach) fwReach {
	return a.chains(a.fw.Hooks[hook], p, next)
}

func (a *fwAsk) chains(chains []*fwChain, p fwPacket, next func(fwPacket) fwReach) fwReach {
	for i, c := range chains {
		if !c.sees(&p) {
			continue
		}
		seen := p
		seen.untracked = p.untracked || ((c.Hook == hookPrerouting || c.Hook == hookOutput) && c.Priority <= conntrackPriority)
		out, ends := a.through(c, &seen)
		if c.Hook != hookInput && !out.named {
			out.by = "" // the policy that answers is the one of what comes to the host
		}
		if ends.unread { // it may be another packet from here on
			return out
		}
		p.untracked = p.untracked || ends.untracks
		rest := func(p fwPacket) fwReach { return a.chains(chains[i+1:], p, next) }
		if ends.to == nil && ends.at == nil {
			if out.answer == fwNo {
				return out
			}
			return out.and(rest(p))
		}
		if a.rivals(c, chains[i+1:], &seen) {
			return fwReach{answer: fwUnknown, doubts: []string{"two chains of one priority may each take it, and the ruleset does not say which comes first, " +
				a.fw.where(slices.Concat(ends.to, ends.at)[0])}}
		}
		to := ends.to
		if p.untracked { // a packet of no connection is not translated
			to = append(slices.Clone(to), ends.at...)
			ends.at = nil
		}
		var ways []fwReach
		if ends.accept || ends.drop || p.untracked {
			if out.answer != fwNo {
				out = out.and(rest(p))
			}
			ways = append(ways, out)
		}
		for _, r := range to {
			ways = append(ways, a.sentOn(r, p, rest))
		}
		got := oneOf(ways, ends.maybe)
		taken := false // what is sent to an address may go another way than in
		for i, r := range ends.at {
			way := a.sentOn(r, p, rest)
			taken = taken || (i == 0 && way.answer != fwYes)
			got = got.or(way)
		}
		if taken && got.answer == fwYes {
			got.answer = fwUnknown
			got.doubts = append(got.doubts, "what is sent to one address goes another way, "+a.fw.where(ends.at[0]))
		}
		return got
	}
	return next(p)
}

// rivals says whether one of the chains after c, of its priority, may
// translate or refuse p as c may: the kernel hands it to the one created
// last, and the ruleset does not tell when each was.
func (a *fwAsk) rivals(c *fwChain, after []*fwChain, p *fwPacket) bool {
	return c.NAT && c.Hook == hookPrerouting && slices.ContainsFunc(after, func(d *fwChain) bool {
		if !d.NAT || d.Priority != c.Priority || !d.sees(p) {
			return false
		}
		_, ends := a.through(d, p)
		return ends.to != nil || ends.at != nil || ends.drop || ends.unread
	})
}

// or is the answer of two ways in, each for some packets: one is enough.
func (r fwReach) or(other fwReach) fwReach {
	if other.answer > r.answer {
		r, other = other, r
	}
	r.doubts = append(slices.Clone(r.doubts), other.doubts...)
	return r
}

// and is the answer of two steps of one way: a rule on the port says more
// of it than a policy.
func (r fwReach) and(next fwReach) fwReach {
	out := fwReach{answer: min(r.answer, next.answer), doubts: append(slices.Clone(r.doubts), next.doubts...)}
	if out.answer == fwNo {
		return fwReach{}
	}
	out.published = next.published
	switch {
	case next.named == r.named:
		out.by, out.named = strings.Join(slices.DeleteFunc([]string{r.by, next.by}, func(s string) bool { return s == "" }), "; "), r.named
	case next.named:
		out.by, out.named = next.by, true
	default:
		out.by, out.named = r.by, true
	}
	return out
}

// oneOf is the answer of a packet that goes one of several ways; doubts are
// what leaves it not known which.
func oneOf(ways []fwReach, doubts []string) fwReach {
	if len(ways) == 0 {
		return fwReach{}
	}
	out := ways[len(ways)-1]
	for _, w := range ways[:len(ways)-1] {
		if w.answer != out.answer {
			out.answer = fwUnknown
		}
		doubts = append(doubts, w.doubts...)
	}
	if out.answer == fwUnknown {
		out.doubts = append(doubts, out.doubts...)
		if len(out.doubts) == 0 {
			out.doubts = []string{"one of several ways, " + out.by}
		}
	}
	return out
}

// sentOn is the way of a packet that r translates.
func (a *fwAsk) sentOn(r *fwRule, p fwPacket, rest func(fwPacket) fwReach) fwReach {
	kind := "a DNAT, "
	if r.To.read && !r.To.addr.IsValid() {
		kind = "a redirection, "
	}
	by := kind + a.fw.where(r)
	out := fwReach{answer: fwUnknown, named: true, published: r, by: "published by " + by}
	port := cmp.Or(r.To.port, p.dport)
	switch {
	case !r.To.read:
		out.doubts = []string{"a translation whose destination is not read, " + a.fw.where(r)}
		return out
	case p.dport != a.port && port != a.port:
		return fwReach{} // another server's
	case port != a.port: // where the server may listen too, or a pooler before it
		out.doubts = []string{"sent on to port " + strconv.Itoa(port) + ", " + a.fw.where(r)}
		return out
	case r.To.port == 0 && r.To.addr.IsValid() && !r.names():
		out.doubts = []string{"everything is sent on to " + r.To.addr.String() + ", " + a.fw.where(r)}
		return out
	}
	p.translated = fwUnknown
	if port != p.dport {
		p.translated = fwYes
	}
	p.dport = port
	p.dst.addr = r.To.addr
	if r.To.addr.IsValid() {
		p.dst.host = false
	}
	got := rest(p)
	got.by, got.named, got.published = out.by, true, r
	if got.answer == fwUnknown {
		for i := range got.doubts {
			got.doubts[i] = "sent on by " + by + ", and " + got.doubts[i]
		}
	}
	return got
}

// deliver takes a packet past prerouting to the host, or to the machine a
// translation sent it to. An address of no network known to be behind the
// host may be the host's own: both are asked.
func (a *fwAsk) deliver(p fwPacket) fwReach {
	addr := p.dst.addr
	if !addr.IsValid() {
		if p.dport != a.port {
			return fwReach{}
		}
		return a.arrive(p)
	}
	network, _ := networkOf(a.networks, addr, addr)
	onward := p
	onward.translated = fwYes
	here := p
	here.dst.host = true
	switch {
	case network.IsValid() && network.out != noInterface:
		return a.forward(onward, network.out)
	case addr.IsLoopback():
		return a.arrive(here).and(fwReach{answer: fwUnknown, doubts: []string{"the kernel drops it unless route_localnet is set"}})
	}
	there, own := a.forward(onward, noInterface), a.arrive(here)
	if there.answer == own.answer {
		return there
	}
	doubts := append(slices.Clone(there.doubts), own.doubts...)
	return fwReach{answer: fwUnknown, doubts: append(doubts, "the rules do not tell whether "+addr.String()+" is the host's own address, which they filter another way")}
}

// arrive takes the packet to a program of the host, and its answer back.
func (a *fwAsk) arrive(p fwPacket) fwReach {
	if !a.fw.filters(hookInput, &p) { // or the part of the ruleset that does was not saved
		return fwReach{answer: fwUnknown, doubts: []string{"no chain of " + a.fw.Path + " filters what comes to the host" + overFamily(p.family)}}
	}
	return a.cross(hookInput, p, func(p fwPacket) fwReach {
		return a.back(p.answer(noInterface), hookOutput, hookPostrouting, hookLate)
	})
}

// forward takes the packet on to another machine, by the interface out, and
// its answer back.
func (a *fwAsk) forward(p fwPacket, out string) fwReach {
	if a.fw.Format != "nft" && !a.fw.filters(hookForward, &p) {
		return fwReach{answer: fwUnknown, doubts: []string{"the filter table, which says what is forwarded, is not in " + a.fw.Path}}
	}
	p.oif = out
	r := a.back(p, hookForward, hookPostrouting, hookLate)
	if r.answer == fwNo {
		return r
	}
	return r.and(a.back(p.answer(out), hookEarly, hookPrerouting, hookForward, hookPostrouting, hookLate))
}

// back walks p through hooks that translate no destination, where a policy
// or a rule that lets everything through says nothing of the port.
func (a *fwAsk) back(p fwPacket, hooks ...string) fwReach {
	out := fwReach{answer: fwYes}
	for _, hook := range hooks {
		r := a.cross(hook, p, func(fwPacket) fwReach { return fwReach{answer: fwYes} })
		r.by, r.named = "", false
		if out = out.and(r); out.answer == fwNo {
			break
		}
	}
	return out
}

// filters says whether the ruleset has a chain that filters a packet at
// hook: iptables-save prints the filter table's chains whenever it prints
// the table, so without them the table was left out.
func (fw *Firewall) filters(hook string, p *fwPacket) bool {
	return slices.ContainsFunc(fw.Hooks[hook], func(c *fwChain) bool {
		return !c.NAT && c.sees(p) && (fw.Format == "nft" || c.Priority == 0)
	})
}

// interfaces are the ones the rules name, for what comes in or goes out, the
// loopback aside: no other machine comes in by it.
func (fw *Firewall) interfaces() []string {
	var out []string
	seen := map[string]bool{"lo": true, "*": true}
	for _, r := range fw.Rules {
		for _, name := range r.interfaces() {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// interfaces are those the conditions of r name.
func (r *fwRule) interfaces() []string {
	var out []string
	for _, m := range r.Matches {
		for _, all := range m.Any {
			for _, c := range all {
				if c.Key == keyIif || c.Key == keyOif {
					out = append(out, c.Value)
				}
			}
		}
	}
	return out
}

func overFamily(family string) string {
	switch family {
	case "ip":
		return " over IPv4"
	case "ip6":
		return " over IPv6"
	}
	return ""
}

// by is the packet's way in by one interface: the port itself, or another
// that is sent on to it.
func (a *fwAsk) by(family, iif string) fwReach {
	out := a.reach(family, iif, a.port)
	for _, port := range a.elsewhere {
		if out.answer == fwYes {
			break
		}
		out = out.or(a.reach(family, iif, port))
	}
	if out.answer == fwYes {
		out.doubts = nil
	}
	return out
}

// A fwExposure is what the rules say of a port: how a connection from another
// machine reaches it, empty when none is shown to, and through which
// interfaces; and what is left not known, empty when all is answered, of which
// interfaces, or of which lines when the ruleset was not read whole.
type fwExposure struct {
	how     string
	through []string
	doubts  []string
	of      []string
}

// family asks the question over one family, for each interface the rules
// name and for one they do not, and says what the answers make together.
// Which network is behind an interface is not in the ruleset, so a port open
// on some interfaces alone is never said open to any address, and one let in
// whole is a doubt.
func (a *fwAsk) family(family string, names []string) fwExposure {
	other := a.by(family, "")
	var open, whole, closed, unknown, refused []string
	var openBy, wholeBy string
	doubts := slices.Clone(other.doubts)
	for _, name := range names {
		r := a.by(family, name)
		switch {
		case r.answer == fwNo:
			closed = append(closed, name)
			if other.published != nil && other.published.takes(name) {
				refused = append(refused, name)
			}
		case r.answer == fwUnknown:
			unknown = append(unknown, name)
			for _, d := range r.doubts {
				if !slices.Contains(other.doubts, d) {
					doubts = append(doubts, "by "+name+", "+d)
				}
			}
		case r.named:
			open, openBy = append(open, name), cmp.Or(openBy, r.by)
		default:
			whole, wholeBy = append(whole, name), cmp.Or(wholeBy, r.by)
		}
	}
	doubted := doubtedOf(slices.Concat(whole, unknown), names)
	if other.answer == fwUnknown {
		doubted = append(doubted, otherNames)
	}
	if other.answer == fwYes {
		not, every := slices.Concat(closed, unknown), "every interface"
		if len(closed) > 0 {
			every += " but " + listed(closed, names)
		}
		if len(unknown) > 0 {
			every += " (not known: " + listed(unknown, names) + ")"
		}
		switch {
		case len(not) == 0:
			return fwExposure{how: "from any address: " + other.by, through: []string{anyInterface}}
		case other.named && len(refused) == 0:
			return fwExposure{
				how: "through " + every + ": " + other.by, through: []string{allBut + strings.Join(distinct(spansOf(not, names)), ", ")},
				doubts: doubts, of: doubtedOf(unknown, names),
			}
		case len(closed) > 0:
			doubts = append(doubts, "refused on "+listed(closed, names)+" and nowhere else: "+other.by)
		default:
			doubts = append(doubts, "on the other interfaces, "+other.by)
		}
		doubted = append(doubted, otherNames)
	}
	if slices.Contains(doubted, otherNames) {
		// What is known, or that nothing is: an interface that no longer is adds a
		// name, refused before or open.
		if known := slices.Concat(closed, open); len(known) > 0 {
			doubted = append(doubted, allBut+strings.Join(distinct(known), ", "))
		} else {
			doubted = append(doubted, anyInterface)
		}
	}
	if len(whole) > 0 {
		doubts = append(doubts, "everything that comes in by "+listed(whole, names)+" is let through: "+wholeBy)
	}
	out := fwExposure{through: spansOf(open, names), doubts: doubts, of: doubted}
	if len(open) > 0 {
		out.how = "through " + listed(open, names) + ": " + openBy
	}
	return out
}

// otherNames stands for the interfaces that no rule names, anyInterface and
// allBut for those and the ones they do, as no interface is named: by a word.
const (
	otherNames   = "the others"
	anyInterface = "any interface"
	allBut       = "all but "
	otherThan    = " other than "
	someOf       = "some of "
)

// A fwSpan is the interfaces that a name stands for: one, or a family of them,
// br-*, but the members that the rules answer another way.
type fwSpan struct {
	name string
	but  []string
}

// spanOf reads a name as [spansOf] writes it.
func spanOf(name string) fwSpan {
	name, but, some := strings.Cut(name, otherThan)
	if !some {
		return fwSpan{name: name}
	}
	return fwSpan{name: name, but: strings.Split(but, " and ")}
}

// within says whether an interface, or a family, is of another family, or it.
func within(name, family string) bool {
	prefix, star := strings.CutSuffix(family, "*")
	return name == family || star && strings.HasPrefix(name, prefix)
}

// holds says whether every interface of t is one of s.
func (s fwSpan) holds(t fwSpan) bool {
	return within(t.name, s.name) && !slices.ContainsFunc(s.but, func(out string) bool {
		of := within(out, t.name) || within(t.name, out)
		return of && !slices.ContainsFunc(t.but, func(name string) bool { return within(out, name) })
	})
}

// meets says whether s and t have an interface in common.
func (s fwSpan) meets(t fwSpan) bool {
	lacks := func(s, t fwSpan) bool {
		return slices.ContainsFunc(s.but, func(out string) bool { return within(t.name, out) })
	}
	return (within(s.name, t.name) || within(t.name, s.name)) && !lacks(s, t) && !lacks(t, s)
}

// held leaves out of the names a finding gained those that a wider one it had
// held: a port closed on one interface more is open on none that it was not,
// and one open on all but eth1 is open on eth0, as one open on br-* is on br-1.
func held(gained, was []string) []string {
	parts := func(name string) (family, through string) {
		for _, f := range []string{"ip", "ip6"} {
			if rest, ok := strings.CutPrefix(name, f+" "); ok {
				return f, rest
			}
		}
		return "", name
	}
	spans := func(list string) (out []fwSpan) {
		for _, name := range strings.Split(list, ", ") {
			out = append(out, spanOf(name))
		}
		return out
	}
	whole, shut, open := map[string]bool{}, map[string][]fwSpan{}, map[string][]fwSpan{} // by family
	for _, name := range was {
		family, through := parts(name)
		if but, some := strings.CutPrefix(through, allBut); some {
			shut[family] = spans(but)
		} else {
			open[family] = append(open[family], spanOf(through))
		}
		whole[family] = whole[family] || through == anyInterface
	}
	return slices.DeleteFunc(gained, func(name string) bool {
		family, through := parts(name)
		but, some := strings.CutPrefix(through, allBut)
		switch {
		case whole[family]:
			return true
		case through == anyInterface, strings.HasPrefix(through, "the "): // no interface, but a word
			return false
		case some:
			refused := spans(but)
			return shut[family] != nil && !slices.ContainsFunc(shut[family], func(s fwSpan) bool {
				return !slices.ContainsFunc(refused, func(r fwSpan) bool { return r.holds(s) })
			})
		}
		is := spanOf(through)
		return slices.ContainsFunc(open[family], func(s fwSpan) bool { return s.holds(is) }) ||
			shut[family] != nil && !slices.ContainsFunc(shut[family], is.meets)
	})
}

// spansOf names the interfaces of list; a family of them, br-*, is told from
// those of its members that the rules name and list leaves out.
func spansOf(list, names []string) []string {
	out := slices.Clone(list)
	for i, name := range list {
		if !strings.HasSuffix(name, "*") {
			continue
		}
		var but []string
		for _, n := range names {
			if within(n, name) && !slices.Contains(list, n) {
				but = append(but, n)
			}
		}
		if but != nil {
			out[i] += otherThan + strings.Join(distinct(but), " and ")
		}
	}
	return out
}

// doubtedOf names what is not known of list. A family has a second name, the
// same whichever of its members are left out: nothing else says that the doubt
// on fewer of them is the one there was.
func doubtedOf(list, names []string) []string {
	out := spansOf(list, names)
	for _, name := range list {
		if strings.HasSuffix(name, "*") {
			out = append(out, someOf+name)
		}
	}
	return out
}

func listed(list, names []string) string { return strings.Join(spansOf(list, names), ", ") }

// takes says whether the conditions r has on the interface admit name.
func (r *fwRule) takes(name string) bool {
	p := fwPacket{iif: name}
	return !slices.ContainsFunc(r.Matches, func(m fwMatch) bool { return m.only(keyIif) && m.holds(&p) == fwNo })
}

// fwCounters are the packets and bytes that a line counts, which move by
// themselves.
var fwCounters = regexp.MustCompile(`\s*(?:\[\d+:\d+\]|packets \d+ bytes \d+)`)

// exposed asks whether a new connection from another machine reaches port.
// IPv4 and IPv6 are asked apart, and each is named when the two do not say the
// same. The interfaces are named with their family, and with them the port
// itself over a family it is open in: it is the same port, whatever interface
// it is open on.
func (fw *Firewall) exposed(port int) fwExposure {
	if len(fw.Unread) > 0 {
		var out fwExposure
		for _, line := range fw.Unread {
			_, text, _ := strings.Cut(line, ": ") // after its number
			out.doubts = append(out.doubts, bounded(line))
			out.of = append(out.of, bounded("the line "+fwCounters.ReplaceAllString(text, "")))
		}
		return out
	}
	a := fw.ask(port)
	names := fw.interfaces()
	var all []fwExposure
	var out fwExposure
	same := true
	for _, family := range fw.Families {
		one := a.family(family, names)
		slices.Sort(one.doubts)
		one.doubts = slices.Compact(one.doubts)
		all = append(all, one)
		same = same && one.how == all[0].how && slices.Equal(all[0].doubts, one.doubts)
		if one.how != "" {
			out.through = append(out.through, "the port"+overFamily(family))
		}
		for _, name := range one.through {
			out.through = append(out.through, strings.TrimSpace(family+" "+name))
		}
		for _, name := range one.of {
			out.of = append(out.of, strings.TrimSpace(family+" "+name))
		}
	}
	if same {
		if len(all) == 0 {
			return fwExposure{doubts: []string{fw.Path + " holds no table"}}
		}
		out.how, out.doubts = all[0].how, all[0].doubts
		return out
	}
	var hows []string
	for i, t := range all {
		over := strings.TrimPrefix(overFamily(fw.Families[i]), " ") + ", "
		if t.how != "" {
			hows = append(hows, over+t.how)
		}
		for _, d := range t.doubts {
			out.doubts = append(out.doubts, over+d)
		}
	}
	out.how = strings.Join(hows, "; and ")
	return out
}

// sourcePrefix reads a source as a network: an address written alone, as nft
// prints a host, is its own /32 or /128. Invalid when it is neither.
func sourcePrefix(v string) netip.Prefix {
	if a, err := netip.ParseAddr(v); err == nil {
		return netip.PrefixFrom(a, a.BitLen())
	}
	p, _ := netip.ParsePrefix(v)
	return p
}
