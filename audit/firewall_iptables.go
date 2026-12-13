package audit

import (
	"regexp"
	"slices"
	"strings"
)

// iptables-save, read into the rules the walk judges: "*table",
// ":CHAIN POLICY [n:m]" ("-" for a chain of the user's), then
// "-A CHAIN matches -j TARGET its options".

// iptablesHooks are the chains a packet to the host crosses and that can
// refuse it, by table and name.
var iptablesHooks = map[string]string{
	"raw/PREROUTING": "prerouting", "mangle/PREROUTING": "prerouting",
	"mangle/INPUT": "input", "filter/INPUT": "input", "security/INPUT": "input",
}

// iptablesTargets are the targets that are no chain, and what each does
// with the packet: "" lets it go on to the next rule. A target of no chain
// and not here has an outcome the audit does not know.
var iptablesTargets = map[string]string{
	"ACCEPT": fwAccept, "DROP": fwDrop, "REJECT": fwDrop, "RETURN": fwReturn, "DNAT": fwDNAT,
	"AUDIT": "", "CHECKSUM": "", "CLASSIFY": "", "CONNMARK": "", "CONNSECMARK": "", "CT": "", "DSCP": "", "ECN": "",
	"HL": "", "HMARK": "", "IDLETIMER": "", "LED": "", "LOG": "", "MARK": "", "NFLOG": "", "NOTRACK": "", "RATEEST": "",
	"SECMARK": "", "SET": "", "TCPMSS": "", "TCPOPTSTRIP": "", "TEE": "", "TOS": "", "TRACE": "", "TTL": "", "ULOG": "",
	// Translations of the nat table the audit does not follow: the packet
	// stays the host's, and the filter judges it.
	"MASQUERADE": "", "NETMAP": "", "REDIRECT": "", "SNAT": "",
}

// iptablesCounters are the packets and bytes iptables-save -c puts before a
// rule.
var iptablesCounters = regexp.MustCompile(`^\[\d+:\d+\]\s+`)

func parseIptablesSave(text string) *Firewall {
	fw := &Firewall{Format: "iptables-save", Chains: map[string]*fwChain{}}
	table := ""
	tables := map[*fwRule]string{}
	for n, line := range strings.Split(text, "\n") {
		line = iptablesCounters.ReplaceAllString(strings.TrimSpace(line), "")
		f := iptablesWords(line)
		switch {
		case strings.HasPrefix(line, "*"):
			table = line[1:]
		case strings.HasPrefix(line, ":") && len(f) >= 2:
			name := table + "/" + f[0][1:]
			fw.add(name, &fwChain{Name: f[0][1:], Hook: iptablesHooks[name], Accept: f[1] != "DROP"})
		case strings.HasPrefix(line, "-A ") && len(f) >= 2:
			r := iptablesRule(f[2:])
			r.Line, r.Text = n+1, line
			fw.Rules = append(fw.Rules, r)
			tables[r] = table
			if c, ok := fw.Chains[table+"/"+f[1]]; ok {
				c.Rules = append(c.Rules, r)
			}
		}
	}
	// What a target is — a chain or a verdict — is settled once every chain
	// is declared. A target that is neither stays a jump to a chain the
	// ruleset does not hold, which the walk says it cannot follow.
	for _, r := range fw.Rules {
		if r.Target == "" {
			continue
		}
		key := tables[r] + "/" + r.Target
		verdict, isTarget := iptablesTargets[r.Target]
		if _, isChain := fw.Chains[key]; isTarget && !isChain {
			r.Verdict, r.Target = verdict, ""
			continue
		}
		r.Target = key
	}
	return fw
}

// iptablesWords cuts a line into words, a quoted stretch being one with its
// spaces: iptables-save quotes a value that holds any, and writes a quote
// or a backslash inside it behind a backslash.
func iptablesWords(line string) []string {
	var out []string
	var word strings.Builder
	in, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && quoted && i+1 < len(line):
			i++
			word.WriteByte(line[i])
		case c == '"':
			in, quoted = true, !quoted
		case !quoted && (c == ' ' || c == '\t'):
			if in {
				out = append(out, word.String())
				word.Reset()
			}
			in = false
		default:
			in = true
			word.WriteByte(c)
		}
	}
	if in {
		out = append(out, word.String())
	}
	return out
}

// iptablesKeys are the options that match on something the walk reads, each
// with one value.
var iptablesKeys = map[string]string{
	"-p": keyProto, "--protocol": keyProto,
	"--dport": keyDport, "--destination-port": keyDport, "--dports": keyDport, "--destination-ports": keyDport,
	"--sport": keySport, "--source-port": keySport, "--sports": keySport, "--source-ports": keySport,
	"--state": keyState, "--ctstate": keyState, "--ctstatus": keyStatus, "--ctdir": keyDirection,
	"-s": keySaddr, "--source": keySaddr, "--src-range": keySaddr,
	"-d": keyDaddr, "--destination": keyDaddr, "--dst-range": keyDaddr,
	"-i": keyIif, "--in-interface": keyIif, "-o": keyOif, "--out-interface": keyOif,
	"--dst-type": keyDstType, "--src-type": keySrcType, "--pkt-type": keyPktType,
}

// rpfilterOptions are read with -m rpfilter.
var rpfilterOptions = map[string]bool{"--invert": true, "--loose": true, "--validmark": true, "--accept-local": true}

func iptablesRule(f []string) *fwRule {
	r := &fwRule{}
	negate := false
	for i := 0; i < len(f); i++ {
		arg := ""
		if i+1 < len(f) {
			arg = f[i+1]
		}
		key, read := iptablesKeys[f[i]]
		switch opt := f[i]; {
		case opt == "!":
			negate = true
			continue
		case read:
			r.Matches = append(r.Matches, fwMatch{key, negate, strings.Split(iptablesValue(key, arg), ",")})
			i++
		case opt == "--tcp-flags":
			m := fwMatch{Key: keyFlags, Not: negate}
			if i+2 < len(f) {
				m.Values = f[i+1 : i+3]
			}
			r.Matches = append(r.Matches, m)
			i += 2
		case opt == "--syn":
			r.Matches = append(r.Matches, fwMatch{keyFlags, negate, []string{"FIN,SYN,RST,ACK", "SYN"}})
		case opt == "--match-set" && i+2 < len(f):
			// A set of sources is a list of addresses, as -s is; a set looked
			// up by anything else is not read.
			m := fwMatch{}
			if f[i+2] == "src" {
				m = fwMatch{keySaddr, negate, []string{"@" + arg}}
			}
			r.Matches = append(r.Matches, m)
			i += 2
		case opt == "-m" || opt == "--match":
			// A module matches nothing by itself, its options do; but for this
			// one, a packet whose source has a route back.
			if arg == "rpfilter" {
				r.Matches = append(r.Matches, fwMatch{keyRoute, slices.Contains(f, "--invert"), []string{"exists"}})
			}
			i++
		case rpfilterOptions[opt]: // read with the module

		case opt == "--comment":
			i++
		case opt == "-j" || opt == "--jump":
			r.Verdict, r.Target = fwJump, arg
			i++
		case opt == "-g" || opt == "--goto":
			r.Verdict, r.Target = fwGoto, arg
			i++
		case opt == "--to-destination":
			r.ToPort = natPort(arg)
			i++
		default:
			// An option after the target is the target's: --reject-with,
			// --log-prefix. One before it is a condition the audit does not
			// read. Its values go with it.
			if r.Verdict == "" {
				r.Matches = append(r.Matches, fwMatch{})
			}
			for i+1 < len(f) && !strings.HasPrefix(f[i+1], "-") && f[i+1] != "!" {
				i++
			}
		}
		negate = false
	}
	return r
}

// iptablesValue writes an interface's "any suffix" the way nft does, with a
// star for the plus.
func iptablesValue(key, v string) string {
	if name, plus := strings.CutSuffix(v, "+"); plus && (key == keyIif || key == keyOif) {
		return name + "*"
	}
	return v
}
