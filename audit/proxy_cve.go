package audit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// semver reads "1.26.2" as three numbers, false for anything else.
func semver(s string) ([3]int, bool) {
	var v [3]int
	f := strings.Split(s, ".")
	if len(f) != 3 {
		return v, false
	}
	for i := range f {
		n, err := strconv.Atoi(f[i])
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func cmpVersion(a, b [3]int) int { return slices.Compare(a[:], b[:]) }

// affected says whether release v is within the advisory's vulnerable
// range and not covered by a fix.
func (adv *ngxAdvisory) affected(v [3]int) bool {
	in := false
	for r := range strings.SplitSeq(adv.Vulnerable, ", ") {
		from, to, _ := strings.Cut(r, "-")
		lo, _ := semver(from)
		hi, _ := semver(to)
		in = in || (cmpVersion(v, lo) >= 0 && cmpVersion(v, hi) <= 0)
	}
	if !in {
		return false
	}
	var highest [3]int
	for f := range strings.SplitSeq(adv.Fixed, ", ") {
		if x, _ := semver(f); cmpVersion(x, highest) > 0 {
			highest = x
		}
	}
	for f := range strings.SplitSeq(adv.Fixed, ", ") {
		x, _ := semver(f)
		sameBranch := x[0] == v[0] && x[1] == v[1]
		if cmpVersion(v, x) >= 0 && (sameBranch || x == highest) {
			return false
		}
	}
	return true
}

func init() {
	Register(Rule{
		Name:  "proxy/cve",
		Needs: Selection{Components: {"proxy"}, Goals: {"security"}, Sources: {"config"}, CVEs: {"yes"}},
		Doc:   "https://nginx.org/en/security_advisories.html",
		Check: func(t *Target, _ Answers) []Finding {
			if t.Proxy == nil || t.Proxy.Kind != "nginx" {
				return nil
			}
			if v, known := semver(t.Proxy.Version); known {
				return t.Proxy.advisories(v)
			}
			return t.Proxy.advisoriesOfNoRelease()
		},
	})
}

// advisories judges each advisory of a release: one finding for each that
// the configuration reaches or may reach, one for all that hang on files not
// read, one for all that it does not reach.
func (p *Proxy) advisories(v [3]int) []Finding {
	var out []Finding
	var absent, unseen, ids, upgrades []string
	index := newNgxIndex(p)
	for i := range ngxAdvisories {
		adv := &ngxAdvisories[i]
		if !adv.affected(v) {
			continue
		}
		f := Finding{
			Current: adv.ID + " on nginx " + p.Version + ": " + adv.Summary,
			Proposed: "nginx " + strings.ReplaceAll(adv.Fixed, ", ", " or ") + ", or a later release of either branch; " +
				"or a distribution's package that carries the fix, which nginx -v does not tell",
		}
		switch where, doubt := index.reach(adv); {
		case where == "" && doubt == "":
			absent = append(absent, adv.ID)
			upgrades = slices.AppendSeq(upgrades, strings.SplitSeq(adv.Fixed, ", "))
			continue
		case where == "":
			unseen = append(unseen, adv.ID+", "+doubt)
			ids = append(ids, adv.ID)
			continue
		case doubt != "":
			f.Verdict = VerdictUndetermined
			f.Why = "the release is affected and " + p.Path + " has " + where + "; the flaw is reached " + doubt
		default:
			f.Verdict = VerdictApplies
			f.Why = "the release is affected and " + p.Path + " reaches the flaw: " + where
		}
		out = append(out, f)
	}
	if len(unseen) > 0 {
		out = append(out, Finding{
			Current:  "nginx " + p.Version + ", affected by advisories that " + p.Path + " may reach, " + "without what the audit did not read (" + strings.Join(p.Unread, ", ") + "): " + strings.Join(ids, ", "),
			Proposed: "give the audit the whole configuration (nginx -T prints it with every include)",
			Verdict:  VerdictUndetermined,
			Why: "the release is affected, and a directive that reaches the flaw may stand in a file not read: " +
				strings.Join(unseen, "; "),
		})
	}
	if len(absent) > 0 {
		slices.SortFunc(upgrades, func(a, b string) int {
			x, _ := semver(a)
			y, _ := semver(b)
			return cmpVersion(x, y)
		})
		out = append(out, Finding{
			Current:  fmt.Sprintf("nginx %s, affected by %d advisories that %s does not reach", p.Version, len(absent), p.Path),
			Proposed: "nginx " + upgrades[len(upgrades)-1] + " or later, or the last release of a branch still maintained",
			Verdict:  VerdictAbsent,
			Why: "the release is affected, but no directive of the configuration reaches these flaws; one added later " +
				"would, so the upgrade stays due: " + strings.Join(absent, ", "),
		})
	}
	return out
}

// advisoriesOfNoRelease names, for a configuration that came without its
// release, the advisories it reaches or may reach on the releases they
// affect.
func (p *Proxy) advisoriesOfNoRelease() []Finding {
	var ids []string
	index := newNgxIndex(p)
	for i := range ngxAdvisories {
		if where, doubt := index.reach(&ngxAdvisories[i]); where != "" || doubt != "" {
			ids = append(ids, ngxAdvisories[i].ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	why := "what " + p.Path + " sets reaches these flaws, or may, on the releases that have them"
	if len(p.Unread) > 0 {
		why += ", and so may what the audit did not read: " + strings.Join(p.Unread, ", ")
	}
	return []Finding{{
		Current:  "nginx release not given, whether it has the flaw is not known: " + strings.Join(ids, ", "),
		Proposed: "the release, what nginx -v printed (-proxy-version)",
		Verdict:  VerdictUndetermined,
		Why:      why,
	}}
}
