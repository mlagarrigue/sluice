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
	highest := adv.fixedBy([3]int{})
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

// advisories judges the advisories of a release: one finding for all those
// the configuration reaches or may reach, one for those it does not. The
// release says that nginx.org's own version is affected, never that a
// distribution's package is, which carries the fix under the number it had
// (Debian 12 ships a corrected 1.22.1): the first is undetermined at most.
func (p *Proxy) advisories(v [3]int) []Finding {
	var reached []Advisory
	var sure, doubtful, unseen, absent []string
	var last, lastAbsent [3]int // the release that fixes them all
	index := newNgxIndex(p)
	for i := range ngxAdvisories {
		adv := &ngxAdvisories[i]
		if !adv.affected(v) {
			continue
		}
		where, doubt := index.reach(adv)
		if where == "" && doubt == "" {
			absent = append(absent, adv.ID)
			lastAbsent = adv.fixedBy(lastAbsent)
			continue
		}
		last = adv.fixedBy(last)
		reached = append(reached, Advisory{ID: adv.ID, Reached: doubt == ""})
		switch said := adv.ID + " (" + adv.Summary + "), by " + where; {
		case where == "":
			unseen = append(unseen, adv.ID+", "+doubt)
		case doubt != "":
			doubtful = append(doubtful, said+", "+doubt)
		default:
			sure = append(sure, said)
		}
	}
	var out []Finding
	if len(reached) > 0 {
		f := Finding{
			Case:    "flaws within reach",
			Current: fmt.Sprintf("nginx %s, in the range of %d advisories that %s reaches, or may reach", p.Version, len(reached), p.Path),
			Proposed: "look these advisories up in the security tracker of the distribution nginx was installed from " +
				"(https://security-tracker.debian.org/tracker/source-package/nginx, https://ubuntu.com/security/cves?package=nginx, " +
				"https://access.redhat.com/security/security-updates/): its package may carry the fixes under an older number, which nginx -v " +
				"does not tell; for nginx.org's own packages, " + releaseName(last) + " or later, or the last release of a branch still maintained",
			Verdict:    VerdictUndetermined,
			Advisories: reached,
			Why:        "nginx.org says the release is affected",
		}
		if len(sure) > 0 {
			f.Why += "; the configuration reaches " + strings.Join(sure, "; ")
		}
		if len(doubtful) > 0 {
			f.Why += "; it may reach " + strings.Join(doubtful, "; ")
		}
		if len(unseen) > 0 {
			f.Proposed += "; and give the audit the whole configuration (nginx -T prints it with every include)"
			f.Why += "; what the audit did not read (" + strings.Join(p.Unread, ", ") + ") may hold a directive that reaches " + strings.Join(unseen, "; ")
		}
		out = append(out, f)
	}
	if len(absent) > 0 {
		out = append(out, Finding{
			Case:     "flaws out of reach",
			Current:  fmt.Sprintf("nginx %s, affected by %d advisories that %s does not reach", p.Version, len(absent), p.Path),
			Proposed: "nginx " + releaseName(lastAbsent) + " or later, or the last release of a branch still maintained",
			Verdict:  VerdictAbsent,
			Why: "the release is affected, but no directive of the configuration reaches these flaws; one added later " +
				"would, so the upgrade stays due: " + strings.Join(absent, ", "),
		})
	}
	return out
}

// fixedBy is the release, after or no earlier than v, from which every later
// one has the fix.
func (adv *ngxAdvisory) fixedBy(v [3]int) [3]int {
	for f := range strings.SplitSeq(adv.Fixed, ", ") {
		if x, _ := semver(f); cmpVersion(x, v) > 0 {
			v = x
		}
	}
	return v
}

func releaseName(v [3]int) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// advisoriesOfNoRelease names, for a configuration that came without its
// release, the advisories it reaches or may reach on the releases they
// affect.
func (p *Proxy) advisoriesOfNoRelease() []Finding {
	var ids []string
	var may []Advisory
	index := newNgxIndex(p)
	for i := range ngxAdvisories {
		if where, doubt := index.reach(&ngxAdvisories[i]); where != "" || doubt != "" {
			ids = append(ids, ngxAdvisories[i].ID)
			may = append(may, Advisory{ID: ngxAdvisories[i].ID})
		}
	}
	if len(ids) == 0 {
		return nil
	}
	why := "what " + p.Path + " sets reaches these flaws, or may, on the releases that have them: " + strings.Join(ids, ", ")
	if len(p.Unread) > 0 {
		why += "; so may what the audit did not read: " + strings.Join(p.Unread, ", ")
	}
	return []Finding{{
		Case:       "flaws of a release not given",
		Current:    fmt.Sprintf("nginx release not given, whether it has the flaws of %d advisories is not known", len(ids)),
		Proposed:   "the release, what nginx -v printed (-proxy-version)",
		Verdict:    VerdictUndetermined,
		Advisories: may,
		Why:        why,
	}}
}
