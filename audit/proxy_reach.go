package audit

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Whether an nginx configuration reaches the flaw of an advisory: the
// directives it needs are looked for, in the context each is read in, and
// together, in effect in one same server or location.

// ngxUse is a directive an advisory needs, one of the alternatives.
type ngxUse struct {
	context string // of ngxContexts
	name    string
	arg     *regexp.Regexp // one of its arguments matches; nil for any use but "off"
	tls13   bool           // a listen that offers TLS 1.3
	found   map[*ngxBlock]bool
}

// ngxIndex holds the directives of a configuration by context and name.
type ngxIndex struct {
	p      *Proxy
	byName map[[2]string][]*ngxBlock
}

func newNgxIndex(p *Proxy) *ngxIndex {
	x := &ngxIndex{p: p, byName: map[[2]string][]*ngxBlock{}}
	context, is := p.Nginx.fragment()
	if !is {
		context = "http"
	}
	x.add(p.Nginx, context)
	return x
}

func (x *ngxIndex) add(b *ngxBlock, context string) {
	for _, k := range b.Kids {
		x.byName[[2]string{context, k.Name}] = append(x.byName[[2]string{context, k.Name}], k)
		switch {
		case slices.Contains(ngxTables, k.Name): // values, whatever their names
		case slices.Contains(ngxContexts, k.Name):
			x.add(k, k.Name)
		default:
			x.add(k, context)
		}
	}
}

// uses reads a need of an advisory ([ngxAdvisory.Reach]) and finds its
// alternatives.
func (x *ngxIndex) uses(need string) []ngxUse {
	var out []ngxUse
	for alternative := range strings.SplitSeq(need, " | ") {
		u := ngxUse{context: "http", name: alternative, found: map[*ngxBlock]bool{}}
		if context, name, ok := strings.Cut(alternative, "/"); ok && slices.Contains(ngxContexts, context) {
			u.context, u.name = context, name
		}
		if name, arg, ok := strings.Cut(u.name, " "); ok {
			u.name, u.arg = name, regexp.MustCompile("(?i)"+arg)
		}
		if u.name == "tls1.3" {
			u.name, u.tls13 = "listen", true
		}
		for _, d := range x.byName[[2]string{u.context, u.name}] {
			if x.matches(&u, d) {
				u.found[d] = true
			}
		}
		out = append(out, u)
	}
	return out
}

func (x *ngxIndex) matches(u *ngxUse, d *ngxBlock) bool {
	switch {
	case u.tls13:
		return slices.Contains(d.Args, "ssl") && x.offersTLS13(d)
	case u.arg == nil:
		return len(d.Args) == 0 || d.Args[0] != "off"
	}
	// the sources a map compares are names of its block
	return slices.ContainsFunc(d.Args, u.arg.MatchString) ||
		d.Name == "map" && slices.ContainsFunc(d.Kids, func(k *ngxBlock) bool { return u.arg.MatchString(k.Name) })
}

// nginxTLS13 is the release from which nginx offers TLS 1.3 when no
// ssl_protocols is set (https://nginx.org/en/CHANGES, 1.23.4).
var nginxTLS13 = [3]int{1, 23, 4}

// offersTLS13 says whether a server that listens for TLS offers its version
// 1.3, or may, on a release not given.
func (x *ngxIndex) offersTLS13(listen *ngxBlock) bool {
	set, _ := listen.Parent.inherited("ssl_protocols")
	if len(set) == 0 {
		recent, known := x.p.since(nginxTLS13)
		return recent || !known
	}
	return slices.ContainsFunc(set, func(d *ngxBlock) bool { return slices.Contains(d.Args, "TLSv1.3") })
}

// reach says where the configuration holds what an advisory needs, empty
// when it lacks some of it, and what leaves it in doubt. Neither: nothing
// reaches the flaw.
func (x *ngxIndex) reach(adv *ngxAdvisory) (where, doubt string) {
	needs := make([][]ngxUse, len(adv.Reach))
	var lacking []string
	for i, need := range adv.Reach {
		needs[i] = x.uses(need)
		if slices.ContainsFunc(needs[i], func(u ngxUse) bool { return len(u.found) > 0 }) {
			continue
		}
		unread := x.unread(needs[i])
		if len(unread) == 0 {
			return "", ""
		}
		lacking = append(lacking, "no "+directives(needs[i])+" seen")
	}
	if len(lacking) > 0 {
		return "", strings.Join(lacking, "; ")
	}
	where, together := x.together(needs)
	doubts := []string{}
	if adv.When != "" {
		doubts = append(doubts, "when "+adv.When+", which the audit does not read")
	}
	if !together {
		doubts = append(doubts, "when they serve one same request, and they stand in different blocks")
	}
	if adv.Unless != "" {
		spared := x.uses(adv.Unless)
		unread := x.unread(spared)
		if slices.ContainsFunc(spared, func(u ngxUse) bool { return len(u.found) > 0 }) {
			doubts = append(doubts, "where "+directives(spared)+", which the configuration holds, is not in effect")
		} else if len(unread) > 0 {
			doubts = append(doubts, "unless what the audit did not read sets "+directives(spared)+": "+strings.Join(unread, ", "))
		}
	}
	return where, strings.Join(doubts, ", and ")
}

// unread are the files that may hold one of the uses.
func (x *ngxIndex) unread(uses []ngxUse) []string {
	var contexts []string
	for i := range uses {
		contexts = append(contexts, uses[i].context)
	}
	return x.p.unreadIn(contexts...)
}

// directives names the alternatives of a need.
func directives(uses []ngxUse) string {
	var out []string
	for i := range uses {
		if !slices.Contains(out, uses[i].name) {
			out = append(out, uses[i].name)
		}
	}
	return strings.Join(out, " or ") + " directive"
}

// together says where the needs are met, and whether they are in one same
// block: what stands in it or above, a nearer directive taking the place of
// the same one further out.
func (x *ngxIndex) together(needs [][]ngxUse) (where string, together bool) {
	if len(needs) == 0 {
		return "a server of any kind", true
	}
	met := make([][]*ngxBlock, len(needs))
	var visit func(b *ngxBlock, above [][]*ngxBlock)
	visit = func(b *ngxBlock, above [][]*ngxBlock) {
		here := make([][]*ngxBlock, len(needs)) // the directive in effect for each use, nil for none that matches
		whole := true
		for i, uses := range needs {
			here[i] = slices.Clone(above[i])
			for j := range uses {
				own := false
				for _, k := range b.Kids {
					if k.Name != uses[j].name {
						continue
					}
					if !own {
						own, here[i][j] = true, nil
					}
					if uses[j].found[k] {
						here[i][j] = k
					}
				}
			}
			whole = whole && slices.ContainsFunc(here[i], func(d *ngxBlock) bool { return d != nil })
		}
		if whole {
			together = true
			for i := range here {
				for _, d := range here[i] {
					if d != nil {
						met[i] = append(met[i], d)
					}
				}
			}
		}
		for _, k := range b.Kids {
			if len(k.Kids) > 0 && !slices.Contains(ngxTables, k.Name) {
				visit(k, here)
			}
		}
	}
	above := make([][]*ngxBlock, len(needs))
	for i := range needs {
		above[i] = make([]*ngxBlock, len(needs[i]))
	}
	visit(x.p.Nginx, above)
	if !together {
		for i, uses := range needs {
			for j := range uses {
				for d := range uses[j].found {
					met[i] = append(met[i], d)
				}
			}
		}
	}
	var out []string
	for i := range met {
		out = append(out, lines(met[i]))
	}
	return strings.Join(out, "; "), together
}

// lines names directives and their lines, the first five.
func lines(ds []*ngxBlock) string {
	slices.SortFunc(ds, func(a, b *ngxBlock) int { return cmp.Or(a.Line-b.Line, strings.Compare(a.Name, b.Name)) })
	var out []string
	for _, d := range ds {
		if s := fmt.Sprintf("%s, line %d", d.Name, d.Line); !slices.Contains(out, s) {
			out = append(out, s)
		}
		if len(out) == 5 {
			break
		}
	}
	return strings.Join(out, ", ")
}
