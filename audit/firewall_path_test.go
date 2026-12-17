package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestAFamilyNotGivenIsSaid: nft prints both families together, so one it
// prints no table for is not filtered; iptables-save prints IPv4 alone, and
// the report says what was not read.
func TestAFamilyNotGivenIsSaid(t *testing.T) {
	checkFirewall(t, []firewallCase{
		{"nft, IPv4 alone and closed", strings.Replace(nftInput("drop", "tcp dport 22 accept"), "inet", "ip", 1), "over IPv6, no chain", true},
		{"nft, IPv4 alone and open", strings.Replace(nftInput("drop", "tcp dport 5432 accept"), "inet", "ip", 1), "over IPv4, from any address\nany other way is not known: over IPv6, no chain", false},
	})
	ufw, ufw6 := savedRuleset(t, "ufw.txt"), savedRuleset(t, "ufw6.txt")
	for _, c := range []struct{ name, ruleset, says string }{
		{"iptables-save", ufw, "IPv6 was not read"},
		{"ip6tables-save", ufw6, "IPv4 was not read"},
		{"no heading", iptablesInput("DROP"), "one address family was read"},
		{"both", ufw + ufw6, ""},
	} {
		var said []string
		for _, f := range allFirewallFindings(t, c.ruleset, "") {
			if f.Unread && f.Verdict == VerdictUndetermined {
				said = append(said, f.Current)
			}
		}
		if (c.says == "") != (len(said) == 0) || !strings.Contains(strings.Join(said, ""), c.says) {
			t.Errorf("%s: %q, want %q", c.name, said, c.says)
		}
	}
	checkFirewall(t, []firewallCase{
		{"the two joined", ufw + ufw6, "over IPv4, from any address", false},
		{"the two joined, no heading between them", iptablesInput("DROP") + iptablesInput("DROP"), "not known", true},
	})
}

// TestARulesetOrdinaryToolsWriteIsAnswered: what ufw, firewalld and Docker
// write, whole: an answer, or what is not known beside it.
func TestARulesetOrdinaryToolsWriteIsAnswered(t *testing.T) {
	ufw := savedRuleset(t, "ufw_nft.txt")
	docker := savedRuleset(t, "docker.txt")
	redirect, recent := savedRuleset(t, "firewalld_redirect.txt"), savedRuleset(t, "firewalld_check.txt")
	const publishes = "-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.18.0.2:5432\n"
	ipv4, ipv6, _ := strings.Cut(ufw, "table ip6")
	behindDrop := strings.NewReplacer(":INPUT ACCEPT", ":INPUT DROP", ":FORWARD ACCEPT", ":FORWARD DROP").Replace(docker)
	checkFirewall(t, []firewallCase{
		{"ufw, both families open", ufw, "over IPv6, from any address: accepted", false},
		{"ufw, closed", strings.ReplaceAll(ufw, "\t\ttcp dport 5432 counter packets 0 bytes 0 accept\n", ""), "", false},
		{
			"ufw, open over IPv4 alone", ipv4 + "table ip6" + strings.ReplaceAll(ipv6, "tcp dport 5432", "tcp dport 22"),
			"reachable over IPv4, from any address", false,
		},
		{"Docker, published", docker, "from any address: published by a DNAT", false},
		{"Docker, published behind closed chains", behindDrop, "over IPv4, through every interface but docker0: published by a DNAT", false},
		{"Docker, on the loopback alone", without(t, behindDrop, publishes), "", false},
		{"Docker, a rule of one's own in DOCKER-USER", savedRuleset(t, "docker_user.txt"), "refused on eth0 and nowhere else: published by a DNAT", true},
		{"Docker as nft prints it", savedRuleset(t, "docker_nft.txt"), "a translation whose destination is not read", true},
		{"firewalld as nft 1.1.6 prints it, 5432 open", recent, "reachable from any address: accepted", false},
		{"firewalld as nft 1.1.6 prints it, 5432 closed", without(t, recent, "\t\ttcp dport 5432 accept\n"), "", false},
		{"firewalld, 15432 sent on to 5432", redirect, "over IPv4, from any address: published by a redirection", false},
		{"firewalld, 15432 sent on to another port", strings.ReplaceAll(redirect, "redirect to :5432", "redirect to :80"), "", false},
	})
	if got := firewallFindings(t, ufw, "")[0].Current; strings.Contains(got, "not known") {
		t.Errorf("ufw leaves something not known: %q", got)
	}
}

// TestAnInterfaceNotKnownIsSaid: an interface whose answer is not known is
// told beside the ones that are open, and "any address" is for all of them.
func TestAnInterfaceNotKnownIsSaid(t *testing.T) {
	checkFirewall(t, []firewallCase{
		{"a policy that accepts, a set not read", nftInput("accept", `iifname { "pub0", "vpn0" } tcp dport @closed drop`), "by pub0, refused behind", true},
		{"a policy that accepts, a country", iptablesInput("ACCEPT", "-A INPUT -i eth0 -p tcp -m tcp --dport 5432 -m geoip ! --source-country FR -j DROP"), "by eth0, refused behind", true},
		{
			"the port accepted, a mark", iptablesInput("DROP", "-A INPUT -i eth1 -m mark --mark 0x1 -j DROP", "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT"),
			"through every interface (not known: eth1): \nnot known: by eth1, refused behind", false,
		},
		{
			"the port accepted, one refused, a mark", iptablesInput("DROP", "-A INPUT -i eth0 -j DROP", "-A INPUT -i eth1 -m mark --mark 0x1 -j DROP", "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT"),
			"through every interface but eth0 (not known: eth1): \nnot known: by eth1, refused behind", false,
		},
		{
			"a family of interfaces and one of its own", iptablesInput("DROP", "-A INPUT -i br-1 -j DROP", "-A INPUT -i br-+ -p tcp -m tcp --dport 5432 -j ACCEPT"),
			"through br-* other than br-1: ", false,
		},
	})
	// Each finding names the interfaces it is about, and no other.
	got := firewallFindings(t, iptablesInput("DROP", "-A INPUT -i eth1 -m mark --mark 0x1 -j DROP", "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT"), "")
	if len(got) != 2 || !slices.Equal(got[0].Names, []string{"all but eth1", "the port"}) || !slices.Equal(got[1].Names, []string{"eth1"}) {
		t.Errorf("the port accepted, a mark on eth1: %+v", got)
	}
}

// TestAnInterfaceOfNoKernelLeavesItsLineUnread: a name has fifteen bytes at
// most, the star or the plus of a pattern aside. With a longer one the line is
// not understood, whatever it does.
func TestAnInterfaceOfNoKernelLeavesItsLineUnread(t *testing.T) {
	const port, tcp = " -p tcp -m tcp --dport 5432 -j ", " tcp dport 5432 "
	long, huge := strings.Repeat("e", 15), strings.Repeat("e", 100_000)
	for rule, unread := range map[string]bool{
		"-A INPUT -i " + long + port + "ACCEPT":                               false,
		"-A INPUT -i " + long + "+" + port + "ACCEPT":                         false,
		"-A INPUT -i " + long + "e" + port + "ACCEPT":                         true,
		"-A INPUT -i " + long + "e+" + port + "DROP":                          true,
		"-A INPUT -i " + huge + port + "ACCEPT":                               true,
		`iifname "` + long + `"` + tcp + "accept":                             false,
		`iifname "` + long + `*"` + tcp + "accept":                            false,
		`iifname "` + long + `e"` + tcp + "accept":                            true,
		`iifname != "` + long + `e*"` + tcp + "drop":                          true,
		`iifname { "eth0", "` + long + `e" }` + tcp + "accept":                true,
		`oifname "` + long + `e" accept`:                                      true,
		`iifname vmap { "` + long + `e" : accept, "` + long + `f" : accept }`: true,
	} {
		ruleset := nftInput("drop", rule, "tcp dport 22 accept")
		if strings.HasPrefix(rule, "-A") {
			ruleset = iptablesInput("DROP", rule, "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT")
		}
		got := reportOf(t, hostTarget(t, Spec{Firewall: seedFile(t, "rules", ruleset)}), nil).Findings
		i := slices.IndexFunc(got, func(f Finding) bool { return f.Rule == portExposed && f.Goal == "security" && !f.Unread })
		if i < 0 || strings.Contains(got[i].Current, "a line not read, line ") != unread || unread != (got[i].Verdict == VerdictUndetermined) {
			t.Errorf("%.80s: %.300v, want the line not read: %t", rule, got, unread)
			continue
		}
		if size := len(strings.Join(got[i].Names, "") + got[i].Current); size > 3*maxName {
			t.Errorf("%.80s: %d bytes said of it", rule, size)
		}
		if unread && len(got[i].Names) != 1 {
			t.Errorf("%.80s: named %d times", rule, len(got[i].Names))
		}
	}
}

// TestOnlyRulesInForceAreJudged: a table asleep, a connection the kernel is
// told not to follow, a chain next to the device, a word about a table that
// the audit does not know.
func TestOnlyRulesInForceAreJudged(t *testing.T) {
	closed := nftInput("drop", "ct state established,related accept")
	other := strings.Replace(closed, "inet filter", "inet other", 1)
	flags := func(f string) string {
		return strings.Replace(closed, "\tchain input", "\tflags "+f+"\n\tchain input", 1)
	}
	raw := func(rule string) string {
		return "table inet raw {\n\tchain pre {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\t" + rule + "\n\t}\n}\n"
	}
	untracked := nftInput("drop", "ct state established,related,untracked accept")
	device := func(family, rule string) string {
		return "table " + family + " dev {\n\tchain ing {\n\t\ttype filter hook ingress device \"eth0\" priority filter; policy accept;\n\t\t" + rule + "\n\t}\n}\n" + nftInput("accept")
	}
	checkFirewall(t, []firewallCase{
		{"dormant", flags("dormant"), "filters what comes to the host", true},
		{"owned by a program", flags("owner,persist"), "", false},
		{"a flag not known", flags("frobnicate"), "a line not read", true},
		{"notrack", raw("tcp dport 5432 notrack") + untracked, "not known", true},
		{"notrack on another port", raw("tcp dport 53 notrack") + untracked, "", false},
		{"iptables, CT --notrack", "*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 5432 -j CT --notrack\nCOMMIT\n" +
			iptablesInput("DROP", "-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT"), "not known", true},
		{"ingress, refused", device("inet", "tcp dport 5432 drop"), "next to the device", true},
		{"ingress of a device, refused", device("netdev", "tcp dport 5432 drop"), "next to the device", true},
		{"ingress, another port refused", device("netdev", "tcp dport 80 drop"), "from any address", false},
		{"a bridge that refuses", strings.Replace(closed, "inet", "bridge", 1) + nftInput("accept"), "not known", true},
		{"a hook not known", strings.Replace(other, "hook input", "hook frobnicate", 1) + nftInput("accept"), "a rule not read whole", true},
		{"a priority not known", strings.Replace(other, "priority filter", "priority frobnicate", 1) + nftInput("accept"), "a rule not read whole", true},
		{"a table in two parts", closed + nftInput("accept"), "a line not read", true},
		{"a file included", "include \"/etc/nftables.d/*.nft\"\n" + closed, "a line not read", true},
		{"iptables, a line that is no rule", strings.Replace(iptablesInput("DROP"), "COMMIT", "-I INPUT -j ACCEPT\nCOMMIT", 1), "a line not read", true},
		{"iptables, rules it could not print", "# Table `filter' is incompatible, use 'nft' tool.\n" + iptablesInput("DROP"), "a line not read", true},
	})
}

// TestATranslationIsJudgedWhereItApplies: only a rule that prerouting leads
// to translates what another machine sends, and what is sent on is filtered
// by the chains of what is forwarded.
func TestATranslationIsJudgedWhereItApplies(t *testing.T) {
	closed := nftInput("drop", "ct state established,related accept")
	output := "table ip nat {\n\tchain out {\n\t\ttype nat hook output priority dstnat; policy accept;\n\t\tip daddr 10.1.1.1 tcp dport 5432 dnat to 10.2.2.2:5432\n\t}\n}\n"
	ipt := func(forward, rule string, rules ...string) string {
		return "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING " + rule + "\n-A POSTROUTING -s 10.0.0.0/24 ! -o br0 -j MASQUERADE\nCOMMIT\n" +
			"*filter\n:INPUT DROP [0:0]\n:FORWARD " + forward + " [0:0]\n" + strings.Join(rules, "\n") + "\nCOMMIT\n"
	}
	const published = "-p tcp -m tcp --dport 5432 -j DNAT --to-destination 10.0.0.5:5432"
	inet := func(rule string) string {
		return "table inet nat {\n\tchain pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\t" + rule + "\n\t}\n" +
			"\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr 10.0.0.0/24 oifname != \"br0\" masquerade\n\t}\n}\n"
	}
	// A translation chain is handed the packets of tracked connections alone,
	// and the ruleset does not say whether the others are.
	refuses := "table inet nat {\n\tchain pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\ttcp dport 5432 drop\n\t}\n}\n"
	checkFirewall(t, []firewallCase{
		{"a refusal among the translations", refuses + nftInput("accept"), "refused by translation chain pre", true},
		{"their policy", strings.Replace(strings.Replace(refuses, "policy accept", "policy drop", 1), "5432 drop", "80 accept", 1) + nftInput("accept"), "refused by translation chain pre", true},
		{"a refusal among the translations, for nothing", refuses + closed, "", false},
		{"of what the host sends", output + closed, "", false},
		{"of a chain nothing leads to", strings.Replace(ipt("ACCEPT", "-j ACCEPT"), "-A PREROUTING", ":alone - [0:0]\n-A alone "+published+"\n-A PREROUTING", 1), "", false},
		{"sent on", ipt("ACCEPT", published), "published by a DNAT", false},
		{"sent on and refused", ipt("DROP", published), "", false},
		{"sent on to its interface", ipt("DROP", published, "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-A FORWARD -o br0 -j ACCEPT"), "published by a DNAT", false},
		{"sent on to a source", ipt("DROP", published, "-A FORWARD -s 192.168.0.0/16 -j ACCEPT"), "", false},
		{"its answer refused", ipt("DROP", published, "-A FORWARD -d 10.0.0.5/32 -j ACCEPT"), "", false},
		{"sent on behind a mark", ipt("ACCEPT", published, "-A FORWARD -m mark --mark 0x1 -j DROP"), "sent on by a DNAT", true},
		{"an address that may be the host's", strings.ReplaceAll(ipt("ACCEPT", published), "10.0.0.5", "192.0.2.7"), "whether 192.0.2.7 is the host's own address", true},
		{"the loopback", strings.ReplaceAll(strings.Replace(ipt("ACCEPT", published), ":INPUT DROP", ":INPUT ACCEPT", 1), "10.0.0.5", "127.0.0.1"), "route_localnet", true},
		{"no filter table saved", strings.Split(ipt("ACCEPT", published), "*filter")[0], "the filter table", true},
		{"IPv4 alone in an inet table", inet("tcp dport 5432 dnat ip to 10.0.0.5:5432") + nftInput("drop", "ct status dnat accept"), "reachable over IPv4, from any address: published", false},
		{"the host's other port", inet("tcp dport 15432 redirect to :5432") + nftInput("drop", "ct status dnat accept"), "published by a redirection", false},
		{"the host's other port, refused", inet("tcp dport 15432 redirect to :5432") + closed, "", false},
		{"the port sent to another", inet("tcp dport 5432 redirect to :6432") + nftInput("drop", "tcp dport 5432 accept"), "sent on to port 6432", true},
		{"iptables, REDIRECT", strings.Replace(ipt("ACCEPT", "-p tcp -m tcp --dport 15432 -j REDIRECT --to-ports 5432"), "*filter\n:INPUT DROP", "*filter\n:INPUT ACCEPT", 1), "from any address: ", false},
	})
}

// TestANetworkBehindTheHostIsOneItTranslates: a source that postrouting
// refuses, counts or leaves as it is may be the host's own network, and what
// is published at the host's address there is reachable.
func TestANetworkBehindTheHostIsOneItTranslates(t *testing.T) {
	const masked = "ip saddr 10.88.0.0/24 oifname != \"pod0\" masquerade"
	nft := func(kind, post string) string {
		return "table ip nat {\n\tchain pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\tip daddr 192.168.1.10 tcp dport 5432 dnat to 10.88.0.2:5432\n\t}\n" +
			"\tchain own {\n\t\t" + masked + "\n\t}\n" +
			"\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tjump own\n\t}\n}\n" +
			"table ip other {\n\tchain post {\n\t\ttype " + kind + " hook postrouting priority 0; policy accept;\n\t\t" + post + "\n\t}\n}\n" + nftInput("drop", "ct state established,related accept")
	}
	ipt := func(post string) string {
		return "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:OWN - [0:0]\n-A PREROUTING -d 192.168.1.10/32 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 10.88.0.2:5432\n" +
			post + "-A POSTROUTING -s 10.88.0.0/24 ! -o pod0 -j OWN\n-A OWN ! -d 224.0.0.0/4 -j MASQUERADE\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\nCOMMIT\n"
	}
	checkFirewall(t, []firewallCase{
		{"no other source", ipt(""), "published by a DNAT", false},
		{"its own network left as it is", ipt("-A POSTROUTING -s 192.168.0.0/16 -d 192.168.0.0/16 -j RETURN\n"), "published by a DNAT", false},
		{"its own network accepted", ipt("-A POSTROUTING -s 192.168.0.0/16 -j ACCEPT\n"), "published by a DNAT", false},
		{"nft, accepted", nft("nat", "ip saddr 192.168.0.0/16 accept"), "published by a DNAT", false},
		{"nft, a filter on another port", nft("filter", "ip saddr 192.168.0.0/16 udp sport 53 drop"), "published by a DNAT", false},
		{"nft, a filter that counts it", nft("filter", "ip saddr 192.168.0.0/16 oifname != \"eth1\" jump count\n\t}\n\tchain count {\n\t\tcounter"), "published by a DNAT", false},
	})
}

// TestANetworkTranslatedMayBeTheHostsOwn: a gateway translates the network it
// is on, and firewalld hands that of a source to a zone's chain. Only a rule
// that excepts the network's interface says that it is behind the host; a
// port open at an address of any other is not known to be, nor closed.
func TestANetworkTranslatedMayBeTheHostsOwn(t *testing.T) {
	ipt := func(post, pre, input, forward string) string {
		return "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:ZONE - [0:0]\n" + pre + post +
			"COMMIT\n*filter\n:INPUT DROP [0:0]\n:FORWARD " + forward + " [0:0]\n" + input + "COMMIT\n"
	}
	const docker, podman = "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\n", "-A POSTROUTING -s 172.17.0.0/16 -j ZONE\n-A ZONE ! -d 224.0.0.0/4 -j MASQUERADE\n"
	const gateway, zone = "-A POSTROUTING -s 192.168.1.0/24 -o eth0 -j MASQUERADE\n", "-A POSTROUTING -s 192.168.1.0/24 -j ZONE\n"
	const noLoopback = "-A POSTROUTING -s 192.168.1.0/24 ! -o lo -j MASQUERADE\n"
	const port = "-p tcp -m tcp --dport 5432 -j "
	accept := func(at string) string { return "-A INPUT -d " + at + " " + port + "ACCEPT\n" }
	publish := func(at, to string) string {
		return "-A PREROUTING " + at + port + "DNAT --to-destination " + to + ":5432\n"
	}
	const lan, container = "192.168.1.1", "172.17.0.2"
	const translated = "-A INPUT -m conntrack --ctstate DNAT -j ACCEPT\n"
	checkFirewall(t, []firewallCase{
		{"a gateway, published at its address", ipt(docker+gateway, publish("-d "+lan+"/32 ", container), "", "ACCEPT"), "not known: sent on behind a condition", true},
		{"a gateway, accepted at its address", ipt(gateway, "", accept(lan), "DROP"), "not known: accepted behind a condition", true},
		{"a gateway that excepts the loopback, accepted at its address", ipt(noLoopback, "", accept(lan), "DROP"), "not known: accepted behind a condition", true},
		{"a gateway that excepts the loopback, published at its address", ipt(docker+noLoopback, publish("-d "+lan+"/32 ", container), "", "ACCEPT"), "not known: sent on behind a condition", true},
		{"published at every address but the network's", ipt(docker+gateway, publish("! -d 192.168.1.0/24 ", container), "", "ACCEPT"), "published by a DNAT", false},
		{"a zone's source, published at the host's address", ipt(docker+zone, publish("-d "+lan+"/32 ", container), "", "ACCEPT"), "not known: sent on behind a condition", true},
		{"a zone's source, accepted at the host's address", ipt(zone, "", accept(lan), "DROP"), "not known: accepted behind a condition", true},
		{"a gateway, sent on to its own address", ipt(gateway, publish("", lan), translated, "DROP"), "whether 192.168.1.1 is the host's own address", true},
		{"and refused there", ipt(gateway, publish("", lan), "", "ACCEPT"), "whether 192.168.1.1 is the host's own address", true},
		{"podman, published at its bridge's address", ipt(podman, publish("-d 172.17.0.1/32 ", container), "", "ACCEPT"), "not known: sent on behind a condition", true},
		{"podman, accepted at its bridge's address", ipt(podman, "", accept("172.17.0.1"), "DROP"), "not known: accepted behind a condition", true},
		{"podman, published, as the host's port is", ipt(podman, publish("", container), "-A INPUT "+port+"ACCEPT\n", "ACCEPT"), "from any address: published by a DNAT", false},
		{"Docker, published at its bridge's address", ipt(docker, publish("-d 172.17.0.1/32 ", container), "", "ACCEPT"), "", false},
		{"Docker, accepted at its bridge's address", ipt(docker, "", accept("172.17.0.1"), "DROP"), "", false},
		{"Docker behind a gateway of a wider network", ipt("-A POSTROUTING -s 172.16.0.0/12 -o eth0 -j MASQUERADE\n"+docker, "", accept("172.17.0.1"), "DROP"), "", false},
		{"Docker, as nft prints the targets of iptables", "table ip nat {\n\tchain POSTROUTING {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr 172.17.0.0/16 oifname != \"docker0\" counter packets 0 bytes 0 xt target \"MASQUERADE\"\n\t}\n}\n" +
			nftInput("drop", "ct state established,related accept", "ip daddr 172.17.0.1 tcp dport 5432 accept"), "", false},
		{"nft, a gateway that excepts the loopback", "table ip nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr 192.168.1.0/24 oifname != \"lo\" masquerade\n\t}\n}\n" +
			nftInput("drop", "ct state established,related accept", "ip daddr 192.168.1.1 tcp dport 5432 accept"), "not known", true},
	})
}

// TestWhichTranslationTakesThePacketIsNotGuessed: a port sent elsewhere at
// one address of the host is not open by what the rules do at the others,
// and the order of two chains of one priority is not in the ruleset.
func TestWhichTranslationTakesThePacketIsNotGuessed(t *testing.T) {
	const open = "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT\n"
	nat := func(rules ...string) string {
		return "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n" + strings.Join(rules, "\n") + "\n-A POSTROUTING -s 10.0.0.0/24 ! -o br0 -j MASQUERADE\nCOMMIT\n" +
			"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n" + open + "-A FORWARD -d 10.0.0.5/32 -j ACCEPT\n-A FORWARD -s 10.0.0.5/32 -j ACCEPT\nCOMMIT\n"
	}
	const at = "-A PREROUTING -d 203.0.113.5/32 -p tcp -m tcp --dport 5432 -j "
	const pooler, onward, refused = at + "REDIRECT --to-ports 6432", at + "DNAT --to-destination 10.0.0.5:5432", at + "DNAT --to-destination 10.0.0.9:5432"
	const all = "-A PREROUTING -p tcp -m tcp --dport 5432 -j DNAT --to-destination 10.0.0.5:5432"
	chain := func(table, priority, rule string) string {
		return "table ip " + table + " {\n\tchain pre {\n\t\ttype nat hook prerouting priority " + priority + "; policy accept;\n\t\t" + rule + "\n\t}\n" +
			"\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr 10.88.0.0/24 oifname != \"pod0\" masquerade\n\t}\n}\n"
	}
	const dnat, redirect = "tcp dport 5432 dnat to 10.88.0.2:5432", "tcp dport 5432 redirect to :6432"
	closed := nftInput("drop", "ct state established,related accept")
	checkFirewall(t, []firewallCase{
		{"a pooler at one address", nat(pooler), "not known: ", true},
		{"a machine that forward refuses, at one address", nat(refused), "what is sent to one address goes another way", true},
		{"a pooler, then the same address published", nat(pooler, onward), "not known: ", true},
		{"a pooler at one address, every other published", nat(pooler, all), "not known: ", true},
		{"one address published, then a pooler", nat(onward, pooler), "reachable from any address: ", false},
		{"another port at one address", nat(strings.Replace(pooler, "5432", "80", 1)), "from any address: accepted", false},

		{"two chains of one priority", chain("a", "dstnat", dnat) + chain("b", "dstnat", redirect) + closed, "two chains of one priority", true},
		{"one of them that refuses", chain("a", "dstnat", dnat) + chain("b", "dstnat", "tcp dport 5432 drop") + closed, "two chains of one priority", true},
		{"one of them on another port", chain("a", "dstnat", "tcp dport 80 redirect to :8080") + chain("b", "dstnat", dnat) + closed, "published by a DNAT", false},
		{"two priorities, the last one first in the file", chain("a", "dstnat + 10", dnat) + chain("b", "dstnat", redirect) + closed, "sent on to port 6432", true},
		{"two priorities, as in the file", chain("a", "dstnat", dnat) + chain("b", "dstnat + 10", redirect) + closed, "published by a DNAT", false},
	})
}

// TestAHugeRulesetIsAnswered: thousands of interfaces, a million chains one
// in another: an answer, or "not known", and the process stands.
func TestAHugeRulesetIsAnswered(t *testing.T) {
	var interfaces, deep strings.Builder
	interfaces.WriteString("*filter\n:INPUT DROP [0:0]\n")
	for i := range 20_000 {
		fmt.Fprintf(&interfaces, "-A INPUT -i veth%d -p tcp --dport 22 -j ACCEPT\n", i)
	}
	deep.WriteString("*filter\n:INPUT DROP [0:0]\n-A INPUT -j c0\n")
	const chains = 100_000
	for i := range chains {
		fmt.Fprintf(&deep, ":c%d - [0:0]\n", i)
	}
	for i := range chains - 1 {
		fmt.Fprintf(&deep, "-A c%d -j c%d\n", i, i+1)
	}
	for _, c := range []struct{ name, ruleset, says string }{
		{"interfaces", interfaces.String(), "more rules than the audit follows"},
		{"chains", deep.String(), "chains one in another"},
	} {
		fw, err := parseFirewall(c.ruleset)
		if err != nil {
			t.Fatal(err)
		}
		a := fw.ask(5432)
		a.steps = min(a.steps, 1_000_000) // the bound, sooner
		got := a.family("", fw.interfaces())
		if got.how != "" || !strings.Contains(strings.Join(got.doubts, "\n"), c.says) {
			t.Errorf("%s: %q, %.200q, want %q", c.name, got.how, got.doubts, c.says)
		}
		if a.steps > 0 && c.name == "interfaces" {
			t.Errorf("%s: %d steps left", c.name, a.steps)
		}
	}
}

// TestAHostSourceIsANetwork: nft prints a host without a mask length, and a
// ruleset written by hand may give iptables a bare -s: that source is its /32 or /128.
func TestAHostSourceIsANetwork(t *testing.T) {
	for name, c := range map[string]struct {
		ruleset string
		want    string
	}{
		"nft":               {"table ip nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr 10.88.0.2 oifname != \"pod0\" masquerade\n\t}\n}\n", "10.88.0.2/32"},
		"nft v6":            {"table ip6 nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip6 saddr fd00::2 oifname != \"pod0\" masquerade\n\t}\n}\n", "fd00::2/128"},
		"iptables, by hand": {"*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -s 10.88.0.2 ! -o pod0 -j MASQUERADE\nCOMMIT\n", "10.88.0.2/32"},
	} {
		fw, err := parseFirewall(c.ruleset)
		if err != nil {
			t.Fatal(err)
		}
		n := fw.networks()
		if len(n) != 1 || n[0].String() != c.want {
			t.Errorf("%s: networks %v, want %s", name, n, c.want)
		}
	}
}
