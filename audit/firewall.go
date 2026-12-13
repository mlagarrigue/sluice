package audit

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The host's packet filter, read from what nft list ruleset or
// iptables-save printed. The audit asks it one question: would a new TCP
// connection from another machine reach this port of the host.
//
// Each format has its reader (firewall_iptables.go, firewall_nft.go), which
// says what a rule matches on and what it does, and judges nothing. The
// walk (firewall_eval.go) answers with three values — admitted, refused,
// not known — and is the one place where a condition is judged: a verdict
// behind a condition the audit does not read may or may not happen, so
// where it could turn the answer round, the answer is "not known".

// Firewall is a saved ruleset.
type Firewall struct {
	Path   string
	Format string // "nft" or "iptables-save"
	// Chains are every chain read, keyed by table and name.
	Chains map[string]*fwChain
	// Inputs are the keys of the chains a packet to the host crosses before
	// a program gets it, in file order: those hooked on prerouting and on
	// input, the translation tables (nat) aside.
	Inputs []string
	// Families are the address families the ruleset has a table for, "ip"
	// and "ip6" (an inet table is both); iptables-save and ip6tables-save
	// print the same text, so their one family is "".
	Families []string
	// Rules are every rule read, in file order.
	Rules []*fwRule
}

type fwChain struct {
	Name   string
	Family string // its table's: "ip", "ip6", "inet", or "" when not known
	Hook   string // "input", "prerouting", or "" for a chain of the user's
	Accept bool   // a hooked chain's policy
	Rules  []*fwRule
}

// serves says whether the chain sees the packets of family.
func (c *fwChain) serves(family string) bool {
	return c.Family == family || c.Family == "inet" || c.Family == "" || family == ""
}

type fwRule struct {
	Line    int
	Text    string
	Family  string    // its table's, as fwChain.Family
	Matches []fwMatch // every one must hold
	Verdict string    // one of the fw… verdicts below, or "" when the packet goes on
	Target  string    // the chain a jump or a goto names, table-qualified
	ToPort  int       // a DNAT's destination port, 0 when it keeps the packet's, unreadPort
}

// What a rule does with the packet it matches.
const (
	fwAccept = "accept"
	fwDrop   = "drop" // and every form of reject, which is a drop that answers
	fwReturn = "return"
	fwJump   = "jump"
	fwGoto   = "goto"
	fwDNAT   = "dnat"
	fwUnread = "unread" // a target, a queue or a map whose outcome is not in the text read
)

// unreadPort is the port of a DNAT whose destination the text does not give.
const unreadPort = -1

// A fwMatch is one condition of a rule, as its reader found it: what it
// looks at and the values it takes, judged by the walk alone.
type fwMatch struct {
	Key    string // one of the keys fwMatch.holds reads, or "" for a condition not read
	Not    bool
	Values []string
}

// names says whether the rule names a destination port.
func (r *fwRule) names() bool {
	return slices.ContainsFunc(r.Matches, func(m fwMatch) bool { return m.Key == keyDport })
}

// iptablesTable is the line that opens a table in iptables-save's output.
var iptablesTable = regexp.MustCompile(`(?m)^\*[a-z]+`)

func parseFirewall(text string) (*Firewall, error) {
	switch {
	case iptablesTable.MatchString(text):
		return parseIptablesSave(text), nil
	case strings.Contains(text, "table ") && strings.Contains(text, "{"):
		return parseNft(text), nil
	}
	return nil, errors.New("neither nft list ruleset nor iptables-save output")
}

// add puts a chain in the ruleset.
func (fw *Firewall) add(key string, c *fwChain) {
	fw.Chains[key] = c
	if c.Hook != "" {
		fw.Inputs = append(fw.Inputs, key)
	}
	families := []string{c.Family}
	if c.Family == "inet" {
		families = []string{"ip", "ip6"}
	}
	for _, f := range families {
		if !slices.Contains(fw.Families, f) {
			fw.Families = append(fw.Families, f)
		}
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

func init() {
	Register(Rule{
		Name:  "firewall/postgres-exposed",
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
			how, unknown := t.Firewall.exposed(port)
			proposed := "accept the port from the application's network alone (a source address on the rule), or publish it on 127.0.0.1"
			why := "a database port open to every address is tried by every scanner on the " +
				"network; pg_hba.conf then stands alone between them and the data, and a " +
				"trust or md5 line there becomes the whole defence"
			switch {
			case how != "":
				return []Finding{{
					Current:  fmt.Sprintf("PostgreSQL's port %d reachable %s", port, how),
					Proposed: proposed,
					Why:      why,
				}}
			case len(unknown) > 0:
				return []Finding{{
					Current:  fmt.Sprintf("whether PostgreSQL's port %d is reachable from another machine is not known: %s", port, atMost(5, unknown)),
					Proposed: "check the rules and the interfaces named by hand; save the ruleset whole (nft list ruleset, iptables-save without a table named), and with iptables-save where nft prints xt match or xt target",
					Verdict:  VerdictUndetermined,
					Why:      "a rule the audit does not read whole, or an interface it cannot tell the network of, may open the port: " + why,
				}}
			}
			return nil
		},
	})
}
