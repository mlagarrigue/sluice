package audit

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The host's packet filter, read from what nft list ruleset or
// iptables-save printed. The audit asks it one question: would a new TCP
// connection from another machine reach this port of the host.
//
// Each format has its reader (firewall_iptables.go, firewall_nft.go), which
// says what a rule matches on and what it does, and judges nothing. What a
// reader knows is a closed list, in tables at the top of its file: a rule
// with a word outside of it is fwUnread, a rule that may do anything, and
// so are a hook, a flag and a target the lists do not hold.
//
// The walk (firewall_walk.go) judges with three values — admitted, refused,
// not known — and firewall_path.go takes the packet from hook to hook: a
// verdict behind a condition the audit does not know may or may not happen,
// so where it could turn the answer round, the answer is "not known".

// Firewall is a saved ruleset.
type Firewall struct {
	Path   string
	Format string // "nft" or "iptables-save"
	// Chains are every chain read, keyed by table and name.
	Chains map[string]*fwChain
	// Hooks are the chains the kernel hands the packets to, by hook, in the
	// order of their priorities; those of one priority are in the file's,
	// which is not the kernel's.
	Hooks map[string][]*fwChain
	// Families are the address families the ruleset is of: "ip", "ip6", or
	// "" for an iptables-save without the line that says which.
	Families []string
	// Rules are every rule read, in file order.
	Rules []*fwRule
	// Unread are the lines no reader knows, each of which may change any
	// answer.
	Unread []string
}

type fwChain struct {
	Key      string // its table and name, as in Firewall.Chains
	Name     string
	Family   string // its table's: "ip", "ip6", "inet", "" for any
	Hook     string // one of the hook… below, or "" for a chain of the user's
	NAT      bool   // a translation chain, which sees a connection's first packet alone
	Priority int
	Accept   bool // a hooked chain's policy
	Rules    []*fwRule
}

// The hooks, in the order packets cross them. hookEarly and hookLate are
// those next to the device and those of a bridge, whose packets may not be
// the host's: a refusal there is never sure. A chain whose hook is not read
// is on both.
const (
	hookEarly       = "early"
	hookPrerouting  = "prerouting"
	hookInput       = "input"
	hookForward     = "forward"
	hookOutput      = "output"
	hookPostrouting = "postrouting"
	hookLate        = "late"
)

// conntrackPriority is where the kernel looks the connection up in the
// prerouting and output hooks: a chain at or before it knows none.
const conntrackPriority = -200

// sees says whether the chain is handed p.
func (c *fwChain) sees(p *fwPacket) bool {
	if c.NAT && (p.reply || (c.Hook == hookPrerouting && p.translated != fwNo)) {
		return false
	}
	return c.Family == p.family || c.Family == "inet" || c.Family == "" || p.family == ""
}

type fwRule struct {
	Line    int
	Text    string
	Matches []fwMatch // every one must hold
	Verdict string    // one of the fw… verdicts below, or "" when the packet goes on
	Target  string    // the chain a jump or a goto names, as in Firewall.Chains
	To      fwDestination
	// Untracks: a packet it matches may have no connection from there on.
	Untracks bool
	// Masks: the source of a packet it matches is written another way.
	Masks bool
}

// What a rule does with the packet it matches.
const (
	fwAccept = "accept"
	fwDrop   = "drop" // and every form of reject, which is a drop that answers
	fwReturn = "return"
	fwJump   = "jump"
	fwGoto   = "goto"
	fwNAT    = "nat"    // sent on to fwRule.To
	fwUnread = "unread" // a rule the reader does not know whole: it may do anything
)

// A fwDestination is where a translation sends a packet: an address, or
// the host itself when it has none, and a port, 0 when the packet keeps its
// own.
type fwDestination struct {
	addr netip.Addr
	port int
	read bool // false when the text does not give it
}

// names says whether the rule names a destination port.
func (r *fwRule) names() bool {
	return slices.ContainsFunc(r.Matches, func(m fwMatch) bool {
		return slices.ContainsFunc(m.Any, func(all []fwCond) bool {
			return slices.ContainsFunc(all, func(c fwCond) bool { return c.Key == keyDport })
		})
	})
}

// iptablesTable is the line that opens a table in iptables-save's output.
var iptablesTable = regexp.MustCompile(`(?m)^\*[a-z]+`)

func parseFirewall(text string) (*Firewall, error) {
	var fw *Firewall
	switch {
	case iptablesTable.MatchString(text):
		fw = parseIptablesSave(text)
	case strings.Contains(text, "table ") && strings.Contains(text, "{"):
		fw = parseNft(text)
	default:
		return nil, errors.New("neither nft list ruleset nor iptables-save output")
	}
	line := 0 // the last one said: a line may hold several rules
	for _, r := range fw.Rules {
		if r.Line != line && slices.ContainsFunc(r.interfaces(), func(name string) bool { return len(strings.TrimSuffix(name, "*")) > maxInterface }) {
			line = r.Line
			fw.unread(line, r.Text)
		}
	}
	return fw, nil
}

// maxInterface is how many bytes an interface's name has at most, which the
// kernel ends with a zero in the sixteen of IFNAMSIZ: no kernel printed a rule
// with a longer one.
const maxInterface = 15

func newFirewall(format string) *Firewall {
	return &Firewall{Format: format, Chains: map[string]*fwChain{}, Hooks: map[string][]*fwChain{}}
}

// hook puts the chains on their hooks, once every one is read.
func (fw *Firewall) hook(chains []*fwChain) {
	for _, c := range chains {
		switch c.Hook {
		case "":
		case hookEarly + hookLate:
			fw.Hooks[hookEarly] = append(fw.Hooks[hookEarly], c)
			fw.Hooks[hookLate] = append(fw.Hooks[hookLate], c)
		default:
			fw.Hooks[c.Hook] = append(fw.Hooks[c.Hook], c)
		}
	}
	for _, hooked := range fw.Hooks {
		slices.SortStableFunc(hooked, func(a, b *fwChain) int { return cmp.Compare(a.Priority, b.Priority) })
	}
}

// listensBeyondLoopback says whether listen_addresses admits other
// machines; true when it was not read, as the server's port is then all
// the audit knows.
func (pg *Postgres) listensBeyondLoopback() bool {
	s, ok := pg.setting("listen_addresses")
	if !ok {
		return true
	}
	for a := range strings.SplitSeq(s.Value, ",") {
		switch a = strings.TrimSpace(a); a {
		case "localhost", "127.0.0.1", "::1", "":
		default:
			return true
		}
	}
	return false
}

// atMost joins the first n of list, and counts the others.
func atMost(n int, list []string) string {
	if len(list) <= n {
		return strings.Join(list, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(list[:n], "; "), len(list)-n)
}

// portExposed is the one rule on the firewall.
const portExposed = "firewall/postgres-exposed"

func init() {
	Register(Rule{
		Name:  portExposed,
		Needs: Selection{Components: {"firewall"}, Goals: {"security"}, Sources: {"config"}},
		Doc:   "https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-LISTEN-ADDRESSES",
		Check: func(t *Target, _ Answers) []Finding {
			if t.Firewall == nil || !t.Postgres.listensBeyondLoopback() {
				return nil
			}
			port := 5432
			if n, ok := t.Postgres.integer("port"); ok && n > 0 && n <= 65535 {
				port = int(n)
			}
			found := t.Firewall.exposed(port)
			why := "a database port open to every address is tried by every scanner on the " +
				"network; pg_hba.conf then stands alone between them and the data, and a " +
				"trust or md5 line there becomes the whole defence"
			var out []Finding
			from := "from another machine"
			if found.how != "" {
				from = "any other way"
				out = append(out, Finding{
					Case:     "a port reachable",
					Names:    found.through,
					Current:  fmt.Sprintf("PostgreSQL's port %d reachable %s", port, found.how),
					Proposed: "accept the port from the application's network alone (a source address on the rule), or publish it on 127.0.0.1",
					Why:      why,
				})
			}
			if len(found.doubts) > 0 {
				out = append(out, Finding{
					Case:     "a port not known to be closed",
					Names:    found.of,
					Current:  fmt.Sprintf("whether PostgreSQL's port %d is reachable %s is not known: %s", port, from, atMost(5, found.doubts)),
					Proposed: "check the rules and the interfaces named by hand; save the ruleset whole (nft list ruleset, iptables-save without a table named), and with iptables-save where nft prints xt match or xt target",
					Verdict:  VerdictUndetermined,
					Why:      "a rule the audit does not read whole, or an interface it cannot tell the network of, may open the port: " + why,
				})
			}
			if family, why := t.Firewall.familyNotRead(); family != "" {
				out = append(out, Finding{
					Case:     "a family not read",
					Names:    []string{family},
					Current:  why,
					Proposed: "give both: iptables-save > ruleset.txt; ip6tables-save >> ruleset.txt",
					Verdict:  VerdictUndetermined,
					Unread:   true,
					Why:      "the kernel filters IPv4 and IPv6 by rules of their own, and a port closed over one may be open over the other",
				})
			}
			return out
		},
	})
}

// familyNotRead names the address family that a ruleset of iptables is not
// of and says why, both empty when the two are there: nft prints them
// together.
func (fw *Firewall) familyNotRead() (family, why string) {
	if fw.Format == "nft" || len(fw.Families) != 1 {
		return "", ""
	}
	switch fw.Families[0] {
	case "ip":
		return "IPv6", "IPv6 was not read: " + fw.Path + " holds what iptables-save prints, not ip6tables-save"
	case "ip6":
		return "IPv4", "IPv4 was not read: " + fw.Path + " holds what ip6tables-save prints, not iptables-save"
	}
	return "IPv4 or IPv6", "one address family was read: " + fw.Path + " holds the rules of IPv4 or of IPv6, and not the heading that says which"
}
