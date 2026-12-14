package audit

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A drawnHBA is a record as it is drawn, and as the judge reads it.
type drawnHBA struct {
	kind             string
	databases, users []string
	address, method  string
	option           string
}

func (d drawnHBA) String() string {
	fields := []string{d.kind, strings.Join(d.databases, ","), strings.Join(d.users, ","), d.address, d.method, d.option}
	return strings.Join(slices.DeleteFunc(fields, func(f string) bool { return f == "" }), " ")
}

// unsure says whether the record has a word whose meaning the file does not
// give.
func (d drawnHBA) unsure() bool {
	return d.address == "samenet" || slices.Contains(d.users, "+staff") || slices.Contains(d.databases, "sameuser")
}

// drawHBA draws a record of one of methods.
func drawHBA(r *rand.Rand, methods []string) drawnHBA {
	one := func(words ...string) string { return words[r.IntN(len(words))] }
	some := func(words ...string) []string {
		out := []string{one(words...)}
		if more := one(words...); r.IntN(4) == 0 && more != out[0] {
			out = append(out, more)
		}
		return out
	}
	d := drawnHBA{
		kind:      one("host", "host", "host", "hostssl", "hostssl", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc", "local"),
		databases: some("all", "all", "all", "app", "web", "replication"),
		users:     some("all", "all", "alice", "bob"),
		address:   one("all", "0.0.0.0/0", "10.0.0.0/8", "10.0.0.0/8", "10.1.0.0/16", "10.2.0.0/16", "::/0"),
		method:    one(methods...),
	}
	switch r.IntN(24) {
	case 0:
		d.address = "samenet"
	case 1:
		d.users = []string{"+staff"}
	case 2:
		d.databases = []string{"sameuser"}
	}
	switch d.kind {
	case "local":
		d.address = ""
	case "hostssl":
		d.option = one("", "clientcert=verify-ca", "clientcert=verify-full")
	}
	return d
}

// drawHBAs draws a file, and another: one record more, one fewer, two that
// change places, one for another, one of another certificate, or another file.
func drawHBAs(r *rand.Rand) (was, is []drawnHBA) {
	methods := []string{"trust", "trust", "md5", "password", "reject", "reject", "scram-sha-256"}
	if r.IntN(2) == 0 {
		methods = []string{"trust", "trust", "reject"} // the more often alike
	}
	for range 1 + r.IntN(4) {
		was = append(was, drawHBA(r, methods))
	}
	is = slices.Clone(was)
	i, j := r.IntN(len(was)), r.IntN(len(was))
	switch r.IntN(10) {
	case 0, 1:
		is = slices.Insert(is, i, drawHBA(r, methods))
	case 2, 3:
		is = slices.Delete(is, i, i+1)
	case 4, 5:
		is[i], is[j] = is[j], is[i]
	case 6:
		is[i] = drawHBA(r, methods)
	case 7:
		is[i].method = drawHBA(r, methods).method
	case 8:
		certificates := []string{"", "clientcert=verify-ca", "clientcert=verify-full"}
		was[i].kind, was[i].option = "hostssl", certificates[r.IntN(3)]
		if was[i].address == "" {
			was[i].address = "all"
		}
		is[i] = was[i]
		is[i].option = certificates[r.IntN(3)]
	default:
		is = nil
		for range 1 + r.IntN(5) {
			is = append(is, drawHBA(r, methods))
		}
	}
	return was, is
}

// judgedHBA says by which method each connection is let in, the first record
// that takes it deciding alone, by a certificate it has not as by any method.
// alice is of the staff, and 10.1.0.0/16 is the server's own network.
func judgedHBA(records []drawnHBA) map[string]string {
	types := map[string]string{
		"local": "socket", "host": "clear TLS GSSAPI", "hostssl": "TLS", "hostnossl": "clear GSSAPI", "hostgssenc": "GSSAPI", "hostnogssenc": "clear TLS",
	}
	out := map[string]string{}
	for _, database := range []string{"app", "web", "alice", "replication"} {
		for _, user := range []string{"alice", "bob", "carol"} {
			for _, over := range []string{"socket", "clear", "TLS", "GSSAPI"} {
				for _, from := range []string{"10.1.0.1", "10.2.0.1", "10.3.0.1", "192.0.2.1", "2001:db8::1"} {
					takes := func(d drawnHBA) bool {
						in := over == "socket" || d.address == "all"
						if network, err := netip.ParsePrefix(strings.Replace(d.address, "samenet", "10.1.0.0/16", 1)); err == nil {
							in = network.Contains(netip.MustParseAddr(from))
						}
						return in && slices.Contains(strings.Fields(types[d.kind]), over) &&
							slices.ContainsFunc(d.databases, func(word string) bool {
								return word == database || database != "replication" && (word == "all" || word == "sameuser" && database == user)
							}) &&
							slices.ContainsFunc(d.users, func(word string) bool {
								return word == user || word == "all" || word == "+staff" && user == "alice"
							})
					}
					method, option := "reject", ""
					if i := slices.IndexFunc(records, takes); i >= 0 {
						method, option = records[i].method, records[i].option
					}
					// The records that refuse the client, by the certificate it shows.
					refused := map[string][]string{"no certificate": {"clientcert=verify-ca", "clientcert=verify-full"}}
					if over == "TLS" {
						refused["another's certificate"], refused["its own certificate"] = []string{"clientcert=verify-full"}, nil
					}
					for shown, by := range refused {
						connection := strings.Join([]string{database, user, over, from, shown}, " ")
						if out[connection] = method; slices.Contains(by, option) {
							out[connection] = "reject"
						}
					}
				}
			}
		}
	}
	return out
}

// TestTheGateFollowsWhoIsLetIn: of two files drawn at random, the gate says the
// one that lets a connection in by a weaker method it did not, and nothing of
// the one that lets in the same.
func TestTheGateFollowsWhoIsLetIn(t *testing.T) {
	n := drawnHBAs(t, 1, 400)
	if n.missed+n.noise > 0 {
		t.Errorf("%d missed, %d for nothing:\n%s", n.missed, n.noise, strings.Join(n.examples, "\n"))
	}
	if n.gained < 100 || n.alike < 100 {
		t.Errorf("too few pairs say something: %d gained, %d alike", n.gained, n.alike)
	}
}

// hbaDraws counts what drawn files make the gate say.
type hbaDraws struct {
	gained, alike int      // pairs where a method reported gained, where nothing changed
	missed, noise int      // of each, those the gate is silent on, or trips on
	examples      []string // the first of them
}

// drawnHBAs asks the gate about pairs of files.
func drawnHBAs(t *testing.T, seed uint64, pairs int) hbaDraws {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pg_hba.conf")
	report := func(records []drawnHBA) Report {
		var text strings.Builder
		for _, d := range records {
			text.WriteString(d.String() + "\n")
		}
		if err := os.WriteFile(path, []byte(text.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		sel := Selection{Components: {"postgres"}}
		target := hostTarget(t, Spec{PGHBA: path})
		findings, err := Run(sel, nil, target)
		if err != nil {
			t.Fatal(err)
		}
		return Report{Findings: findings, Rules: Selected(sel), Fed: Fed(sel, nil, target)}
	}
	r := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: the same files each time
	var n hbaDraws
	for range pairs {
		a, b := drawHBAs(r)
		was, is := judgedHBA(a), judgedHBA(b)
		gained, alike := map[string]string{}, true // by rule
		for connection, method := range is {
			if was[connection] == method {
				continue
			}
			alike = false
			switch method {
			case "trust":
				gained["postgres/hba-trust"] = connection
			case "md5", "password":
				gained["postgres/hba-md5"] = connection
			}
		}
		before, after := report(a), report(b)
		causes := tripped(t, "postgres/hba-trust", before, after)
		causes = append(causes, tripped(t, "postgres/hba-md5", before, after)...)
		example := func(what string) {
			if len(n.examples) < 12 {
				n.examples = append(n.examples, fmt.Sprintf("%s\n%v\nthen\n%v\n%q", what, a, b, causes))
			}
		}
		switch {
		case len(gained) > 0:
			n.gained++
			for of, connection := range gained {
				if !slices.ContainsFunc(causes, func(c string) bool { return strings.HasPrefix(c, "new: "+of+": ") }) {
					n.missed++
					example("missed, " + connection)
				}
			}
		case alike:
			if slices.ContainsFunc(append(slices.Clone(a), b...), drawnHBA.unsure) {
				continue // a doubt is said, whatever it hides
			}
			n.alike++
			if len(causes) > 0 {
				n.noise++
				example("noise")
			}
		}
	}
	return n
}
