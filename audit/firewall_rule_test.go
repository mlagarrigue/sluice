package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestAVerdictIsNeverLost: a rule that ends on a verdict decides something,
// whatever comes before it: the verdict, when every word is known, and
// anything at all when one is not.
func TestAVerdictIsNeverLost(t *testing.T) {
	conditions := []string{
		"", "tcp dport >= 1024", "limit rate 100/second", "ct state new limit rate 100/second burst 5 packets", "meta mark 0x00000000",
		"ct protocol tcp", "ip protocol tcp", "ip6 nexthdr tcp", "meta l4proto tcp", "ip protocol { tcp, udp }", "icmp type echo-request",
		"tcp option maxseg size 1-500", "ct original ip saddr 10.0.0.1", "ip dscp cs1", "socket transparent 1", "osf name \"Linux\"",
		"ip saddr . tcp dport { 10.0.0.1 . 5432 }", "tcp flags & (fin | syn) == syn", "th dport 5432", "# xt_multiport", "exthdr frag exists",
		"log prefix \"drop { accept\"", "counter packets 1 bytes 2", "meta mark set 0x00000001", "tcp dport set 22", "frobnicate", "meta hour \"08:00\"-\"17:00\"",
		"add @seen { ip saddr timeout 1m }", "numgen random mod 2 0", "ct count over 10", "quota over 1 mbytes", "xt match \"recent\"",
		"tcp dport", "meta mark", "ip protocol", "ct state", "tcp flags", "ip saddr !=", "limit", "jump", "tcp dport vmap",
	}
	p := &nftReader{}
	for _, a := range conditions {
		for _, b := range conditions {
			for _, verdict := range []string{"accept", "drop", "reject", "reject with tcp reset", "return", "jump pg", "goto pg", "dnat to 10.0.0.2:5432", "redirect to :5432"} {
				text := "counter " + a + " " + b + " " + verdict
				for _, r := range p.rule(nftTexts(nftWords(text))) {
					if r.Verdict == "" {
						t.Errorf("%q has no verdict: %+v", text, r)
					}
				}
			}
		}
	}
}

// TestNoWordIsPassedOver: a word put anywhere in a rule that is read whole
// makes the rule one not read, or is the value of one of its conditions.
func TestNoWordIsPassedOver(t *testing.T) {
	const word = "frobnicate"
	takes := func(r *fwRule) bool {
		return r.Verdict == fwUnread || r.Target == word || (r.Verdict == fwNAT && !r.To.read) || slices.ContainsFunc(r.Matches, func(m fwMatch) bool {
			return slices.ContainsFunc(m.Any, func(all []fwCond) bool {
				return slices.ContainsFunc(all, func(c fwCond) bool { return c.Value == word || c.Key == "" })
			})
		})
	}
	p := &nftReader{}
	for _, text := range []string{
		"iifname != lo tcp dport { 22, 5432 } ct state new counter packets 1 bytes 2 accept",
		"tcp flags & ( syn | ack ) == syn tcp dport 5432 drop",
		"ip saddr 10.0.0.0/8 limit rate 5/minute burst 5 packets log level info reject with tcp reset",
		"fib daddr . iif type local iifname . tcp dport { pub0 . 5432 } jump pg",
		"meta l4proto tcp meta mark set 0x1 ct mark set meta mark notrack accept",
		"meta pkttype host tcp dport 5432 dnat ip to 172.17.0.2:5432 random",
		"tcp dport 5432 redirect to :6432",
	} {
		words := strings.Fields(strings.NewReplacer(",", " , ").Replace(text))
		if r := p.rule(words); len(r) != 1 || r[0].Verdict == fwUnread {
			t.Fatalf("%q is not read whole", text)
		}
		for i := range len(words) + 1 {
			got := p.rule(slices.Insert(slices.Clone(words), i, word))
			if !slices.ContainsFunc(got, takes) && !strings.HasPrefix(strings.Join(words[:i], " "), "log") {
				t.Errorf("%q at word %d of %q: %+v", word, i, text, got[0])
			}
		}
	}
	for _, line := range []string{
		"-p tcp -m tcp --dport 5432 WORD -j ACCEPT", "-p tcp --frob WORD -j ACCEPT", "-m WORD -j ACCEPT", "-j ACCEPT --WORD", "-j WORD --frob", "-g WORD",
	} {
		if r := iptablesRule(strings.Fields(strings.ReplaceAll(line, "WORD", word))); !takes(r) {
			t.Errorf("iptables %q: %+v", line, r)
		}
	}
}

// TestAProtocolBehindAConditionNotKnown: the name of a protocol is a value
// in some of nft's conditions and starts others; the verdict after it
// stands.
func TestAProtocolBehindAConditionNotKnown(t *testing.T) {
	checkFirewall(t, []firewallCase{
		{"a range of ports", nftInput("drop", "tcp dport >= 1024 ip protocol tcp accept"), "over IPv4, from any address", false},
		{"a rate", nftInput("drop", "limit rate 100/second ip protocol tcp accept"), "not known", true},
		{"a rate and IPv6", nftInput("drop", "ct state new limit rate 100/second ip6 nexthdr tcp accept"), "not known", true},
		{"the protocol of a connection", nftInput("drop", "ct protocol tcp accept"), "not known", true},
		{"a mark, dropped", nftInput("accept", "meta mark 0x00000000 ip protocol tcp drop"), "over IPv6, from any address\nany other way is not known: over IPv4, refused behind", false},
		{"a rate on another protocol", nftInput("drop", "limit rate 5/second icmp type echo-request accept"), "", false},
		{"a mark and a source", nftInput("drop", "meta mark 0x00000001 ip saddr 10.0.0.0/8 tcp dport 5432 accept"), "", false},
	})
}

// TestFlagsAreJudgedAsTheKernelDoes: a list asks for one of the flags, a
// set for a packet that carries exactly one of its elements, "!" for none of
// them, and a mask for what is under it.
func TestFlagsAreJudgedAsTheKernelDoes(t *testing.T) {
	const open, closed = "from any address", ""
	for _, c := range []struct{ flags, accepted string }{
		{"syn,ack", open},
		{"syn,rst", open},
		{"fin,rst", closed},
		{"{ syn, ack }", open},
		{"{ fin, ack }", closed},
		{"{ syn | ack, fin }", closed},
		{"!= { syn, ack }", closed},
		{"! syn,rst", closed},
		{"! fin,rst", open},
		{"! 0x1,0x4", open},
		{"== syn", open},
		{"!= syn", closed},
		{"== 0x12", closed},
		{"!= 0x12", open},
		{"& (syn | ack) == syn", open},
		{"& (syn | ack) == syn | ack", closed},
		{"& (syn | ack) != syn", closed},
		{"syn / syn,ack", open},
		{"!= syn / syn,ack", closed},
	} {
		refused := open
		if c.accepted == open {
			refused = closed
		}
		checkFirewall(t, []firewallCase{
			{"accept, " + c.flags, nftInput("drop", "tcp flags "+c.flags+" tcp dport 5432 accept"), c.accepted, false},
			{"drop, " + c.flags, nftInput("accept", "tcp flags "+c.flags+" tcp dport 5432 drop"), refused, false},
		})
	}
}

// TestAStateIsJudgedAsTheKernelDoes: the same forms on the state of the
// connection, where "!= a | b" is a field that is not exactly the two.
func TestAStateIsJudgedAsTheKernelDoes(t *testing.T) {
	checkFirewall(t, []firewallCase{
		{"one of a list", nftInput("drop", "ct state established,new accept"), "from any address", false},
		{"none of a list", nftInput("drop", "ct state ! established,related accept"), "from any address", false},
		{"not the two at once", nftInput("drop", "ct state != established | new accept"), "from any address", false},
		{"not this one", nftInput("drop", "ct state != new accept"), "", false},
		{"as a number", nftInput("drop", "ct state 0x2,0x4 accept"), "", false},
		{"a status not told", nftInput("drop", "ct status confirmed accept"), "not known", true},
		{"a state before the kernel looks it up", "table inet raw {\n\tchain pre {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\tct state invalid drop\n\t}\n}\n" +
			nftInput("accept"), "not known", true},
		{"the direction of the answer", nftInput("accept") + "table inet out {\n\tchain out {\n\t\ttype filter hook output priority filter; policy drop;\n\t\tct direction reply accept\n\t}\n}\n", "from any address", false},
		{"an answer refused by its direction", nftInput("accept") + "table inet out {\n\tchain out {\n\t\ttype filter hook output priority filter; policy accept;\n\t\tct direction reply drop\n\t}\n}\n", "", false},
	})
}

// TestASetIsReadWhereItsTableDeclaresIt: a set, a map and what stands for
// every other key.
func TestASetIsReadWhereItsTableDeclaresIt(t *testing.T) {
	with := func(declared, rule string) string {
		return strings.Replace(nftInput("drop", rule), "\tchain input", "\t"+declared+"\n\tchain input", 1)
	}
	const ports = "set pg {\n\t\ttype inet_service\n\t\tflags interval\n\t\telements = { 22,\n\t\t\t     5000-6000 comment \"pg\" }\n\t}"
	const verdicts = "map go {\n\t\ttype inet_service : verdict\n\t\telements = { 22 : drop, 5432 : accept }\n\t}"
	checkFirewall(t, []firewallCase{
		{"a set of ports", with(ports, "tcp dport @pg accept"), "from any address", false},
		{"a map of verdicts", with(verdicts, "tcp dport vmap @go"), "from any address", false},
		{"a set with nothing in it", with("set pg {\n\t\ttype inet_service\n\t}", "tcp dport @pg accept"), "", false},
		{"a set of another table", "table inet a {\n\t" + ports + "\n}\n" + nftInput("drop", "tcp dport @pg accept"), "not known", true},
		{"every other key", nftInput("drop", "tcp dport vmap { 5432 : continue, * : accept }"), "", false},
		{"more after a map", nftInput("drop", "tcp dport vmap { 22 : accept } frobnicate accept"), "not known", true},
		{"two things at once", nftInput("drop", `iifname . tcp dport { "eth0" . 5432, "eth1" . 22 } accept`), "reachable through eth0: ", false},
	})
}

// TestASetIsReadOnceForItsRules: the rules that name a set share what it
// holds, and a map that would be written out too many times is not read.
func TestASetIsReadOnceForItsRules(t *testing.T) {
	with := func(declared string, rules ...string) string {
		return strings.Replace(nftInput("drop", rules...), "\tchain input", "\t"+declared+"\n\tchain input", 1)
	}
	var sources, services strings.Builder
	for i := range 50_000 {
		fmt.Fprintf(&sources, "10.%d.%d.%d, ", i>>16, i>>8&255, i&255)
		fmt.Fprintf(&services, "%d : drop, ", i)
	}
	set := "set s {\n\t\ttype ipv4_addr\n\t\telements = { " + sources.String() + "}\n\t}"
	services.WriteString("60000 : drop")
	verdicts := "map m {\n\t\ttype inet_service : verdict\n\t\telements = { " + services.String() + " }\n\t}"
	rules := func(n int, rule string) []string { return slices.Repeat([]string{rule}, n) }

	fw := parseNft(with(set, rules(1000, "ip saddr @s tcp dport 5432 accept")...))
	for _, r := range fw.Rules[:fwMaxSteps/50_000] {
		if set := r.Matches[1].Any; len(set) != 50_000 || &set[0] != &fw.Rules[0].Matches[1].Any[0] {
			t.Fatalf("line %d holds %d sources of its own", r.Line, len(set))
		}
	}
	a := fw.ask(5432)
	a.steps = 1_000_000 // the bound, sooner
	if got := a.family("ip", nil); got.how != "" || !strings.Contains(strings.Join(got.doubts, ""), "more rules than the audit follows") {
		t.Errorf("a thousand rules on a set: %q, %.200q", got.how, got.doubts)
	}
	if last := fw.Rules[999]; last.holds(&fwPacket{family: "ip"}) != fwUnknown || last.Verdict != fwAccept {
		t.Errorf("past the bound, a set is still looked at: %+v", last)
	}

	written := parseNft(with(verdicts, rules(1000, "tcp dport vmap @m")...)).Rules
	if last := written[len(written)-1]; len(written) > nftMaxMapped || last.Verdict != fwUnread {
		t.Errorf("a map is written out in %d rules, the last one %+v", len(written), last)
	}
	checkFirewall(t, []firewallCase{
		{"a list of fifty thousand sources, then every one", with(set, "ip saddr @s tcp dport 5432 accept", "tcp dport 5432 accept"), "from any address: accepted", false},
		{"a map of fifty thousand ports", with(verdicts, "tcp dport vmap @m"), "", false},
	})
}

// TestASourceTooWideIsNoList: half of the addresses there are name no one,
// and are not said to be every one either.
func TestASourceTooWideIsNoList(t *testing.T) {
	checkFirewall(t, []firewallCase{
		{"half of IPv4", nftInput("drop", "ip saddr { 64.0.0.0/2, 128.0.0.0/1 } tcp dport 5432 accept"), "not known", true},
		{"as a range", nftInput("drop", "ip saddr { 64.0.0.0-255.255.255.255 } tcp dport 5432 accept"), "not known", true},
		{"IPv6's internet", nftInput("drop", "ip6 saddr 2000::/3 tcp dport 5432 accept"), "not known", true},
		{"the private networks", nftInput("drop", "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 5432 accept", "ip6 saddr fc00::/7 tcp dport 5432 accept"), "", false},
		{"a range of some", nftInput("drop", "ip saddr 10.0.0.1-10.0.0.9 tcp dport 5432 accept"), "", false},
		{"every one, as a range", iptablesInput("DROP", "-A INPUT -p tcp -m iprange --src-range 0.0.0.0-255.255.255.255 -m tcp --dport 5432 -j ACCEPT"), "from any address", false},
	})
}

// TestWhatIptablesMatchesOn: each option judged, on a rule that opens the
// port or leaves it closed by that option alone.
func TestWhatIptablesMatchesOn(t *testing.T) {
	const open, closed = "from any address", ""
	for _, c := range []struct{ options, accepted string }{
		{"-m tcp --syn", open},
		{"-m tcp ! --syn", closed},
		{"-m tcp --tcp-flags FIN,SYN,RST,ACK SYN", open},
		{"-m tcp --tcp-flags ALL NONE", closed},
		{"-m conntrack --ctdir ORIGINAL", open},
		{"-m conntrack --ctdir REPLY", closed},
		{"-m conntrack ! --ctdir REPLY", open},
		{"-m addrtype --src-type UNICAST", open},
		{"-m addrtype --src-type LOCAL", closed},
		{"-m addrtype --dst-type LOCAL --limit-iface-in", open},
		{"-m pkttype --pkt-type unicast", open},
		{"-m pkttype --pkt-type multicast", closed},
		{"-d 169.254.0.0/16", closed},
		{"-d 169.254.169.254/32", closed},
		{"-d fe80::/10", closed},
		{"-d 0.0.0.0/0", open},
		{"-m set --match-set office src", closed},
		{"-m set ! --match-set office src", open},
		{"-m iprange --dst-range 224.0.0.1-224.0.0.9", closed},
		{"-m rt --rt-type 0", closed},
		{"-p all", open},
		{"-p udp", closed},
		{"-m conntrack --ctstate DNAT", closed},
		{"-m conntrack --ctstate NEW,DNAT", open},
	} {
		checkFirewall(t, []firewallCase{{c.options, iptablesInput("DROP", "-A INPUT "+c.options+" -j ACCEPT"), c.accepted, false}})
	}
	for _, options := range []string{
		"-m set --match-set office dst", "-m set --match-set office src,dst", "-m conntrack --ctstatus NONE", "-m socket", "-m socket --transparent",
		"-m frobnicate", "-m tcp --tcp-flags FROB SYN", "-m multiport --ports 5432", "-m conntrack --ctstate SNAT", "-m geoip --source-country FR",
	} {
		checkFirewall(t, []firewallCase{
			{"accept, " + options, iptablesInput("DROP", "-A INPUT "+options+" -j ACCEPT"), "not known", true},
			{"drop, " + options, iptablesInput("ACCEPT", "-A INPUT "+options+" -j DROP"), "not known", true},
		})
	}
}

// TestTheTypeOfAnAddressIsIp6tablesOwn: an address of the host is UNICAST
// to ip6tables and LOCAL alone to iptables, and the two words together ask
// for both there, for one of them here.
func TestTheTypeOfAnAddressIsIp6tablesOwn(t *testing.T) {
	const ipv4, ipv6 = "# Generated by iptables-save v1.8.11\n", "# Generated by ip6tables-save v1.8.11\n"
	both := func(policy, rule string) string {
		return ipv4 + iptablesInput("DROP") + ipv6 + iptablesInput(policy, rule)
	}
	const unicast = "-A INPUT -m addrtype --dst-type UNICAST -p tcp -m tcp --dport 5432 -j "
	checkFirewall(t, []firewallCase{
		{"the host's, dropped", both("ACCEPT", unicast+"DROP"), "", false},
		{"the host's, accepted", both("DROP", unicast+"ACCEPT"), "reachable over IPv6, from any address", false},
		{"not the host's, accepted", both("DROP", strings.Replace(unicast, "--dst", "! --dst", 1)+"ACCEPT"), "", false},
		{"the sender's", both("DROP", strings.Replace(unicast, "dst", "src", 1)+"ACCEPT"), "reachable over IPv6, from any address", false},
		{"the host's, LOCAL", both("DROP", strings.Replace(unicast, "UNICAST", "LOCAL", 1)+"ACCEPT"), "reachable over IPv6, from any address", false},
		{"two types", both("DROP", strings.Replace(unicast, "UNICAST", "LOCAL,MULTICAST", 1)+"ACCEPT"), "not known: over IPv6, accepted behind", true},
		{"the host's, over IPv4", ipv4 + iptablesInput("DROP", unicast+"ACCEPT") + ipv6 + iptablesInput("DROP"), "", false},
		{"two types, over IPv4", ipv4 + iptablesInput("DROP", strings.Replace(unicast, "UNICAST", "UNICAST,LOCAL", 1)+"ACCEPT") + ipv6 + iptablesInput("DROP"), "reachable over IPv4, from any address", false},
		{"of a family not told", iptablesInput("DROP", unicast+"ACCEPT"), "not known", true},
	})
}

// TestEveryChainOnTheWayIsCrossed: the port is closed by any one of the
// chains a packet to the host meets, its answer's included, whatever the
// others say.
func TestEveryChainOnTheWayIsCrossed(t *testing.T) {
	for _, chain := range []string{
		"raw/PREROUTING", "mangle/PREROUTING", "mangle/INPUT", "security/INPUT",
	} {
		table, name, _ := strings.Cut(chain, "/")
		drops := "*" + table + "\n:" + name + " ACCEPT [0:0]\n-A " + name + " -p tcp -m tcp --dport 5432 -j DROP\nCOMMIT\n"
		checkFirewall(t, []firewallCase{{chain, drops + iptablesInput("ACCEPT"), "", false}})
	}
	answers := func(policy string, rules ...string) string {
		return strings.Replace(iptablesInput("ACCEPT", rules...), "*filter\n", "*filter\n:OUTPUT "+policy+" [0:0]\n", 1)
	}
	checkFirewall(t, []firewallCase{
		{"its answer is dropped", answers("DROP"), "", false},
		{"its answer is let out", answers("DROP", "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"), "from any address", false},
		{"its answer, by the port it comes from", answers("DROP", "-A OUTPUT -p tcp -m tcp --sport 5432 -j ACCEPT"), "from any address", false},
		{"a client's port is none under 1024", answers("ACCEPT", "-A OUTPUT -p tcp -m tcp --dport 25 -j DROP"), "from any address", false},
		{"the answer is no new connection", answers("DROP", "-A OUTPUT -m conntrack --ctstate NEW -j ACCEPT"), "", false},
	})
}

// TestARewrittenHeaderIsThere: a rule that writes a part of IPv6's header
// is one of IPv6 alone, and so is the verdict after it.
func TestARewrittenHeaderIsThere(t *testing.T) {
	checkFirewall(t, []firewallCase{
		{"IPv6's, accepted", nftInput("drop", "tcp dport 5432 ct state new ip6 dscp set cs0 accept"), "reachable over IPv6, from any address", false},
		{"IPv6's, dropped", nftInput("accept", "tcp dport 5432 ip6 dscp set cs0 drop"), "reachable over IPv4, from any address", false},
		{"IPv4's, accepted", nftInput("drop", "tcp dport 5432 ip dscp set cs0 accept"), "reachable over IPv4, from any address", false},
		{"IPv4's, dropped", nftInput("accept", "tcp dport 5432 ip dscp set cs0 drop"), "reachable over IPv6, from any address", false},
		{"TCP's", nftInput("drop", "tcp option maxseg size set rt mtu tcp dport 5432 accept"), "reachable from any address", false},
		{"a mark's", nftInput("drop", "tcp dport 5432 meta mark set 0x1 accept"), "reachable from any address", false},
	})
}

// TestARouteBackIsThere: what firewalld and others write against a source
// address that no route leads back to.
func TestARouteBackIsThere(t *testing.T) {
	pre := func(rule string) string {
		return "table inet pre {\n\tchain pre {\n\t\ttype filter hook prerouting priority filter + 10; policy accept;\n\t\t" + rule + "\n\t}\n}\n" + nftInput("accept")
	}
	checkFirewall(t, []firewallCase{
		{"nft, missing", pre("fib saddr . mark . iif oif missing drop"), "from any address", false},
		{"nft, exists", pre("fib saddr . iif oif exists drop"), "", false},
		{"nft 1.1.6, missing", pre("fib saddr . mark . iif check missing drop"), "from any address", false},
		{"nft 1.1.6, exists", pre("fib saddr . iif check exists drop"), "", false},
		{"nft 1.1.6, by any interface", pre("fib saddr check missing drop"), "from any address", false},
		{"nft, the kind of the source", pre("fib saddr type local drop"), "from any address", false},
		{"nft, of no kind a sender has", pre("fib saddr type != unicast drop"), "from any address", false},
		{"iptables, --invert", "*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -m rpfilter --validmark --invert -j DROP\nCOMMIT\n" + iptablesInput("ACCEPT"), "from any address", false},
		{"iptables, --loose", "*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -m rpfilter --loose -j DROP\nCOMMIT\n" + iptablesInput("ACCEPT"), "", false},
	})
}

// TestOnlyAnAddressOfTheLoopbackIsTheLoopback: a host name that starts with
// "127." resolves wherever its zone says.
func TestOnlyAnAddressOfTheLoopbackIsTheLoopback(t *testing.T) {
	for s, want := range map[string]bool{
		"127.0.0.1": true, "127.1.2.3": true, "::1": true, "::1/128": true,
		"127.foo.example": false, "127.0.0.1.nip.io": false, "db1": false, "10.0.0.5": false, "": false,
	} {
		if got := loopbackAddress(s); got != want {
			t.Errorf("loopbackAddress(%q) = %v, want %v", s, got, want)
		}
	}
}
