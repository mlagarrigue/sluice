package audit

import (
	"fmt"
	"slices"
)

// The walk: what the kernel does with a packet in the chains of one hook,
// rule by rule. Outcomes have three values as conditions do, and "not
// known" is one of them.

// fwEnds are the ends the packet may meet in a chain: more than one when a
// rule on its way has a condition not known. pass is neither accepted nor
// dropped: it fell through, or returned.
type fwEnds struct {
	accept, drop, pass bool
	by                 *fwRule   // the acceptance, the last one when there are several
	named              bool      // the port is named on the way to it
	to                 []*fwRule // the translations that may take it
	at                 []*fwRule // the translations of what is sent to one address
	maybe              []string  // those of to behind a condition not known, as said
	untracks           bool      // it may have no connection from here on
	unread             bool      // a rule not read may have done anything to it
}

var fwAnyEnd = fwEnds{accept: true, drop: true, pass: true, unread: true}

// straight says whether a packet is sure to have come this far.
func (e *fwEnds) straight() bool { return !e.accept && !e.drop && !e.pass && !e.unread && e.to == nil }

// A fwDoubt is a step the walk could not settle. end is the verdict behind
// it, "" when that is not known either.
type fwDoubt struct{ end, text string }

// The walk is bounded: fwMaxDepth chains one in another, where the kernel
// itself refuses more than 16 jumps, and fwMaxSteps rules and elements of
// their sets in all for a question, which a ruleset of some thousands of
// interfaces reaches.
const (
	fwMaxDepth = 256
	fwMaxSteps = 20_000_000
)

// fwWalker is one packet's walk through the chains of one hook. Every chain
// is walked once: its ends do not depend on where it is jumped to from.
type fwWalker struct {
	fw     *Firewall
	packet *fwPacket
	steps  *int // what is left of fwMaxSteps
	depth  int
	walked map[string]*fwEnds // nil while the chain is being walked
	doubts []fwDoubt
}

func (w *fwWalker) doubt(end, format string, args ...any) {
	w.doubts = append(w.doubts, fwDoubt{end, fmt.Sprintf(format, args...)})
}

// texts are the doubts of the ends that keep takes.
func (w *fwWalker) texts(keep func(end string) bool) []string {
	var out []string
	for _, d := range w.doubts {
		if keep(d.end) {
			out = append(out, d.text)
		}
	}
	return out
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
	if w.depth == fwMaxDepth {
		w.doubt("", "more than %d chains one in another, at %s", fwMaxDepth, key)
		return fwAnyEnd
	}
	w.walked[key] = nil
	w.depth++
	ends := w.rules(c)
	w.depth--
	w.walked[key] = &ends
	return ends
}

func (w *fwWalker) rules(c *fwChain) fwEnds {
	var ends fwEnds
	for _, r := range c.Rules {
		if *w.steps -= r.cost(); *w.steps < 0 {
			w.doubt("", "%s holds more rules than the audit follows", w.fw.Path)
			return fwAnyEnd
		}
		if r.Verdict == "" && !r.Untracks {
			continue
		}
		holds := r.holds(w.packet)
		if holds == fwNo {
			continue
		}
		if holds == fwUnknown && r.publishesAt(w.packet) && ends.straight() {
			ends.at = append(ends.at, r)
			continue
		}
		ends.untracks = ends.untracks || r.Untracks
		if r.Verdict == "" {
			continue
		}
		e := w.verdict(r)
		if holds == fwYes && ends.straight() {
			ends.at = append(ends.at, e.at...)
		} else if e.at != nil {
			e.to = append(slices.Clone(e.to), e.at...)
		}
		if e.accept {
			ends.accept, ends.by, ends.named = true, e.by, e.named
		}
		ends.drop = ends.drop || e.drop
		ends.to = append(ends.to, e.to...)
		ends.untracks = ends.untracks || e.untracks
		ends.unread = ends.unread || e.unread
		leaves := e.pass && (r.Verdict == fwReturn || r.Verdict == fwGoto)
		ends.pass = ends.pass || leaves
		if holds == fwYes && (leaves || !e.pass) {
			return ends
		}
		if holds == fwUnknown {
			w.doubtRule(r, &e, leaves)
		}
	}
	ends.pass = true
	return ends
}

// cost is what judging the rule takes: one, and one for each value of its
// sets.
func (r *fwRule) cost() int {
	n := 1
	for i := range r.Matches {
		n += len(r.Matches[i].Any)
	}
	return n
}

// verdict is what becomes of a packet the rule matches.
func (w *fwWalker) verdict(r *fwRule) fwEnds {
	switch r.Verdict {
	case fwAccept:
		return fwEnds{accept: true, by: r, named: r.names()}
	case fwDrop:
		return fwEnds{drop: true}
	case fwReturn:
		return fwEnds{pass: true}
	case fwNAT:
		return fwEnds{to: []*fwRule{r}}
	case fwJump, fwGoto:
		e := w.chain(r.Target)
		e.named = e.named || r.names()
		return e
	}
	w.doubt("", "a rule not read whole, %s", w.fw.where(r))
	return fwAnyEnd
}

// doubtRule notes a rule whose condition is not known, when its verdict
// matters.
func (w *fwWalker) doubtRule(r *fwRule, e *fwEnds, leaves bool) {
	end, word := "", "decided"
	switch {
	case e.to != nil && !e.accept && !e.drop:
		end, word = fwNAT, "sent on"
	case e.accept && !e.drop && !leaves:
		end, word = fwAccept, "accepted"
	case e.drop && !e.accept && !leaves:
		end, word = fwDrop, "refused"
	case !e.accept && !e.drop && leaves:
		end, word = fwReturn, "returned"
	case !e.accept && !e.drop:
		return // a jump that comes back
	}
	w.doubt(end, "%s behind a condition whose outcome is not known, %s", word, w.fw.where(r))
}

func (fw *Firewall) where(r *fwRule) string {
	return fmt.Sprintf("%s line %d: %s", fw.Path, r.Line, r.Text)
}

// A fwReach is whether the packet gets through, and by what.
type fwReach struct {
	answer fwAnswer
	by     string
	// named says whether a rule on the port lets it through: one that does
	// not name it says nothing of the port.
	named bool
	// published is the translation that sends it on, nil for none.
	published *fwRule
	doubts    []string
}

// through walks p through one hooked chain, its policy at the end. The
// answer is for a packet that goes on as it came; the ends say what else
// may become of it.
func (a *fwAsk) through(c *fwChain, p *fwPacket) (fwReach, fwEnds) {
	w := fwWalker{fw: a.fw, packet: p, steps: &a.steps, walked: map[string]*fwEnds{}}
	ends := w.chain(c.Key)
	ends.maybe = w.texts(func(end string) bool { return end == fwNAT })
	out := fwReach{answer: fwYes, named: ends.named}
	if ends.by != nil {
		out.by = "accepted, " + a.fw.where(ends.by)
	}
	if ends.pass && c.Accept {
		ends.accept, out.named = true, false
		out.by = "let through by the policy of chain " + c.Name + ", which accepts"
	}
	ends.drop = ends.drop || (ends.pass && !c.Accept)
	switch {
	case !ends.drop && !ends.unread:
		return out, ends
	case !ends.accept && c.NAT:
		// The kernel hands it a packet of a connection it tracks, and tracks
		// those of a family when something asks for it.
		w.doubt("", "refused by translation chain %s, which sees tracked connections alone", c.Name)
	case !ends.accept && c.Hook != hookEarly && c.Hook != hookLate && c.Hook != hookEarly+hookLate:
		return fwReach{}, ends
	case !ends.accept:
		// Next to the device, or in a bridge, the packets refused may not be
		// the host's.
		w.doubt("", "refused by chain %s, next to the device", c.Name)
	}
	// A doubt whose end is the chain's own turns nothing round.
	own := fwDrop
	if ends.pass && c.Accept {
		own = fwAccept
	}
	out = fwReach{answer: fwUnknown, doubts: w.texts(func(end string) bool { return end != own })}
	if out.doubts == nil {
		out.doubts = w.texts(func(string) bool { return true })
	}
	return out, ends
}
