package audit

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// The walk: what the kernel does with the packet, rule by rule, and what
// that makes of the port. Outcomes have three values as conditions do, and
// "not known" is one of them.

// fwEnds are the ends the packet may meet in a chain: more than one when a
// rule on its way has a condition not known. pass is neither accepted nor
// dropped: it fell through, or returned.
type fwEnds struct {
	accept, drop, pass bool
	by                 string // the acceptance, the last one when there are several
	named              bool   // the port is named on the way to it
}

var fwAnyEnd = fwEnds{accept: true, drop: true, pass: true}

// A fwDoubt is a step the walk could not settle. end is the verdict behind
// it, "" when that is not known either.
type fwDoubt struct{ end, text string }

// fwWalker is one packet's walk through the chains of one hook. Every chain
// is walked once: its ends do not depend on where it is jumped to from.
type fwWalker struct {
	fw     *Firewall
	packet *fwPacket
	walked map[string]*fwEnds // nil while the chain is being walked
	doubts []fwDoubt
}

func (w *fwWalker) doubt(end, format string, args ...any) {
	w.doubts = append(w.doubts, fwDoubt{end, fmt.Sprintf(format, args...)})
}

func (w *fwWalker) chain(key string) fwEnds {
	c, ok := w.fw.Chains[key]
	if !ok {
		w.doubt("", "a jump to %s, which the ruleset does not define", key)
		return fwAnyEnd
	}
	if ends, seen := w.walked[key]; seen {
		if ends == nil {
			w.doubt("", "chain %s is jumped to from itself: a loop", key)
			return fwAnyEnd
		}
		return *ends
	}
	w.walked[key] = nil
	ends := w.rules(c)
	w.walked[key] = &ends
	return ends
}

func (w *fwWalker) rules(c *fwChain) fwEnds {
	var ends fwEnds
	for _, r := range c.Rules {
		if r.Verdict == "" || r.Verdict == fwDNAT {
			continue
		}
		holds := r.holds(w.packet)
		if holds == fwNo {
			continue
		}
		e := w.verdict(r)
		if e.accept {
			ends.accept, ends.by, ends.named = true, e.by, e.named
		}
		ends.drop = ends.drop || e.drop
		leaves := e.pass && (r.Verdict == fwReturn || r.Verdict == fwGoto)
		ends.pass = ends.pass || leaves
		if holds == fwYes && (leaves || !e.pass) {
			return ends
		}
		if holds == fwUnknown {
			w.doubtRule(r, e, leaves)
		}
	}
	ends.pass = true
	return ends
}

// verdict is what becomes of a packet the rule matches.
func (w *fwWalker) verdict(r *fwRule) fwEnds {
	switch r.Verdict {
	case fwAccept:
		return fwEnds{accept: true, by: "accepted, " + w.fw.where(r), named: r.names()}
	case fwDrop:
		return fwEnds{drop: true}
	case fwReturn:
		return fwEnds{pass: true}
	case fwJump, fwGoto:
		e := w.chain(r.Target)
		e.named = e.named || r.names()
		return e
	}
	w.doubt("", "a verdict not read, %s", w.fw.where(r))
	return fwAnyEnd
}

// doubtRule notes a rule whose condition is not known, when its verdict
// matters.
func (w *fwWalker) doubtRule(r *fwRule, e fwEnds, leaves bool) {
	end, word := "", "decided"
	switch {
	case e.accept && !e.drop && !leaves:
		end, word = fwAccept, "accepted"
	case e.drop && !e.accept && !leaves:
		end, word = fwDrop, "refused"
	case !e.accept && !e.drop && leaves:
		end, word = fwReturn, "returned"
	case !e.accept && !e.drop:
		return // a jump that comes back
	}
	w.doubt(end, "%s behind a condition not read, %s", word, w.fw.where(r))
}

func (fw *Firewall) where(r *fwRule) string {
	return fmt.Sprintf("%s line %d: %s", fw.Path, r.Line, r.Text)
}

// A fwReach is whether the packet gets through, and by what.
type fwReach struct {
	answer fwAnswer
	by     string
	named  bool // a rule that names the port lets it through
	doubts []string
}

// hook walks the packet through one hooked chain, its policy at the end.
func (fw *Firewall) hook(key string, p *fwPacket) fwReach {
	w := fwWalker{fw: fw, packet: p, walked: map[string]*fwEnds{}}
	ends := w.chain(key)
	c := fw.Chains[key]
	if ends.pass {
		if c.Accept {
			ends.accept, ends.named = true, false
			ends.by = "let through by the policy of chain " + c.Name + ", which accepts"
		} else {
			ends.drop = true
		}
	}
	switch {
	case !ends.drop:
		return fwReach{answer: fwYes, by: ends.by, named: ends.named}
	case !ends.accept:
		return fwReach{answer: fwNo}
	}
	// A doubt whose end is the chain's own turns nothing round.
	own := fwDrop
	if ends.pass && c.Accept {
		own = fwAccept
	}
	out := fwReach{answer: fwUnknown}
	for _, d := range w.doubts {
		if d.end != own {
			out.doubts = append(out.doubts, d.text)
		}
	}
	if out.doubts == nil {
		for _, d := range w.doubts {
			out.doubts = append(out.doubts, d.text)
		}
	}
	return out
}

// input walks the packet through every chain it crosses: each must let it
// through.
func (fw *Firewall) input(p *fwPacket) fwReach {
	out := fwReach{answer: fwYes}
	var by []string
	filtered := false
	for _, key := range fw.Inputs {
		c := fw.Chains[key]
		if !c.serves(p.family) {
			continue
		}
		filtered = filtered || (c.Hook == "input" && (fw.Format == "nft" || key == "filter/INPUT"))
		r := fw.hook(key, p)
		out.answer = min(out.answer, r.answer)
		out.doubts = append(out.doubts, r.doubts...)
		switch {
		case r.named && !out.named: // a rule on the port says more than a policy
			by, out.named = []string{r.by}, true
		case r.named, r.answer == fwYes && c.Hook == "input" && !out.named:
			by = append(by, r.by)
		}
	}
	out.by = strings.Join(by, "; ")
	switch {
	case out.answer == fwNo:
		return fwReach{}
	case !filtered: // or the part of the ruleset that does was not saved
		return fwReach{answer: fwUnknown, doubts: []string{"no chain of " + fw.Path + " filters what comes to the host" + overFamily(p.family)}}
	}
	return out
}

// dnat says whether a translation sends the port on to a server: Docker's
// -p, which never crosses INPUT.
func (fw *Firewall) dnat(p fwPacket) fwReach {
	p.published = true
	out := fwReach{named: true}
	for _, r := range fw.Rules {
		if r.Verdict != fwDNAT || (p.family != "" && r.Family != "" && r.Family != "inet" && r.Family != p.family) {
			continue
		}
		switch r.publishes(&p) {
		case fwYes:
			return fwReach{answer: fwYes, named: true, by: "published by a DNAT, " + fw.where(r)}
		case fwUnknown:
			out.answer = fwUnknown
			out.doubts = append(out.doubts, "a DNAT not read whole, "+fw.where(r))
		}
	}
	return out
}

// publishes judges a DNAT on the packet's port, or on another port of the
// host that it sends to the packet's: a server's 5432 published as 15432.
func (r *fwRule) publishes(p *fwPacket) fwAnswer {
	elsewhere := *r // the rule, whatever port it names
	elsewhere.Matches = slices.DeleteFunc(slices.Clone(r.Matches), func(m fwMatch) bool { return m.Key == keyDport })
	out := fwNo
	if r.names() {
		out = r.holds(p)
	}
	switch {
	case r.ToPort == unreadPort, r.ToPort == p.port && !r.names():
		out = max(out, min(fwUnknown, elsewhere.holds(p)))
	case r.ToPort == p.port:
		out = max(out, elsewhere.holds(p))
	}
	return out
}

// interfaces are the ones the rules name, the loopback aside: no other
// machine comes in by it.
func (fw *Firewall) interfaces() []string {
	var out []string
	seen := map[string]bool{"lo": true, "*": true}
	for _, r := range fw.Rules {
		for _, m := range r.Matches {
			if m.Key != keyIif {
				continue
			}
			for _, v := range m.Values {
				if !seen[v] && !strings.HasPrefix(v, "@") {
					seen[v] = true
					out = append(out, v)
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

// reach asks the question for each interface the rules name, and for one
// they do not, and says what the answers make together. A port open on some
// interfaces alone is never said open to any address: which network is
// behind an interface is not in the ruleset.
func (fw *Firewall) reach(p fwPacket, names []string, ask func(fwPacket) fwReach) (how string, unknown []string) {
	other := ask(p)
	var open, whole, closed []string
	var by, wholeBy string
	doubts := other.doubts
	for _, name := range names {
		p.iif = name
		r := ask(p)
		switch {
		case r.answer == fwNo:
			closed = append(closed, name)
		case r.answer == fwUnknown:
			doubts = append(doubts, r.doubts...)
		case r.named:
			open, by = append(open, name), cmp.Or(by, r.by)
		default:
			whole, wholeBy = append(whole, name), cmp.Or(wholeBy, r.by)
		}
	}
	switch {
	case other.answer == fwYes && len(closed) == 0:
		return "from any address: " + other.by, nil
	case other.answer == fwYes && other.named:
		return "through every interface but " + strings.Join(closed, ", ") + ": " + other.by, nil
	case other.answer == fwYes:
		return "", []string{"refused on " + strings.Join(closed, ", ") + " and nowhere else: " + other.by}
	case len(open) > 0:
		return "through " + strings.Join(open, ", ") + ": " + by, nil
	case len(whole) > 0:
		doubts = append(doubts, "everything that comes in by "+strings.Join(whole, ", ")+" is let through: "+wholeBy)
	}
	return "", doubts
}

// exposed says how a new connection from another machine reaches port,
// empty when none is shown to, and what leaves that not known, empty when
// the port is closed. IPv4 and IPv6 are asked apart: a port is exposed when
// one of them reaches it.
func (fw *Firewall) exposed(port int) (how string, unknown []string) {
	names := fw.interfaces()
	families := fw.Families
	if len(families) == 0 {
		families = []string{""}
	}
	hows := map[string][]string{}
	var order []string
	for _, family := range families {
		p := fwPacket{port: port, family: family}
		h, doubts := fw.published(p, names)
		if h == "" {
			var more []string
			h, more = fw.reach(p, names, func(p fwPacket) fwReach { return fw.input(&p) })
			doubts = append(doubts, more...)
		}
		if h == "" {
			unknown = append(unknown, doubts...)
			continue
		}
		if hows[h] == nil {
			order = append(order, h)
		}
		hows[h] = append(hows[h], family)
	}
	if len(order) > 0 {
		for i, h := range order {
			if len(hows[h]) < len(families) {
				order[i] = strings.TrimPrefix(overFamily(hows[h][0]), " ") + ", " + h
			}
		}
		return strings.Join(order, "; and "), nil
	}
	slices.Sort(unknown)
	return "", slices.Compact(unknown)
}

// published is the answer of the translations: an interface a DNAT leaves
// out (Docker's own bridge) is not worth naming.
func (fw *Firewall) published(p fwPacket, names []string) (how string, unknown []string) {
	if r := fw.dnat(p); r.answer == fwYes {
		return "from any address: " + r.by, nil
	}
	return fw.reach(p, names, fw.dnat)
}
