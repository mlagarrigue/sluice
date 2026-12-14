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

	include string // the file an include names, in place of a record
	holds   []drawnHBA
}

func (d drawnHBA) String() string {
	if d.include != "" {
		return "include " + d.include
	}
	fields := []string{d.kind, strings.Join(d.databases, ","), strings.Join(d.users, ","), d.address, d.method, d.option}
	return strings.Join(slices.DeleteFunc(fields, func(f string) bool { return f == "" }), " ")
}

// unsure says whether the record has a word whose meaning the file does not
// give.
func (d drawnHBA) unsure() bool {
	is := func(special string) func(string) bool {
		return func(word string) bool { return keywordHBA(word) == special }
	}
	host := keywordHBA(d.address) == "" && slices.Contains([]string{"all", "samenet"}, nameHBA(d.address))
	return host || slices.ContainsFunc(d.holds, drawnHBA.unsure) || keywordHBA(d.address) == "samenet" || slices.ContainsFunc(d.users, is("+staff")) || slices.ContainsFunc(d.databases, is("sameuser"))
}

// nameHBA is a word of a record without its quotes.
func nameHBA(word string) string { return strings.ReplaceAll(word, `"`, "") }

// keywordHBA is a word as a keyword may be read in it: none is in one that a
// quote starts.
func keywordHBA(word string) string {
	if strings.HasPrefix(word, `"`) {
		return ""
	}
	return nameHBA(word)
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
	// One word in six in quotes, or with some that do not come first.
	quote := func(word *string) {
		switch r.IntN(12) {
		case 0:
			*word = `"` + *word + `"`
		case 1:
			*word = (*word)[:1] + `"` + (*word)[1:] + `"`
		}
	}
	for _, list := range [][]string{d.databases, d.users} {
		for i := range list {
			quote(&list[i])
		}
	}
	quote(&d.address)
	if r.IntN(24) == 0 {
		d.users = []string{`"alice,bob"`}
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
// change places, one for another, one of another certificate, or another file;
// or the same with the files it includes given, which none is otherwise. One
// line in ten is an include, of a file that lets no one in by a method reported.
func drawHBAs(r *rand.Rand) (was, is []drawnHBA, given bool) {
	methods := []string{"trust", "trust", "md5", "password", "reject", "reject", "scram-sha-256"}
	if r.IntN(2) == 0 {
		methods = []string{"trust", "trust", "reject"} // the more often alike
	}
	var files []drawnHBA
	for _, name := range []string{"a.conf", "b.conf"} {
		file := drawnHBA{include: name}
		for range r.IntN(3) {
			file.holds = append(file.holds, drawHBA(r, []string{"reject", "scram-sha-256"}))
		}
		files = append(files, file)
	}
	line := func() drawnHBA {
		if r.IntN(10) == 0 {
			return files[r.IntN(len(files))]
		}
		return drawHBA(r, methods)
	}
	for range 1 + r.IntN(4) {
		was = append(was, line())
	}
	is = slices.Clone(was)
	i, j := r.IntN(len(was)), r.IntN(len(was))
	switch r.IntN(11) {
	case 0, 1:
		is = slices.Insert(is, i, line())
	case 2, 3:
		is = slices.Delete(is, i, i+1)
	case 4, 5:
		is[i], is[j] = is[j], is[i]
	case 6:
		is[i] = line()
	case 9:
		was = slices.Insert(was, i, files[0])
		return was, was, true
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
			is = append(is, line())
		}
	}
	return was, is, false
}

// judgedHBA says by which method each connection is let in, the first record
// that takes it deciding alone, by a certificate it has not as by any method.
// alice is of the staff, and 10.1.0.0/16 is the server's own network. Some
// databases, users and hosts have a keyword for a name.
func judgedHBA(lines []drawnHBA) map[string]string {
	var records []drawnHBA
	for i := range lines {
		if lines[i].include == "" {
			records = append(records, lines[i])
		}
		records = append(records, lines[i].holds...)
	}
	types := map[string]string{
		"local": "socket", "host": "clear TLS GSSAPI", "hostssl": "TLS", "hostnossl": "clear GSSAPI", "hostgssenc": "GSSAPI", "hostnogssenc": "clear TLS",
	}
	hosts := map[string]string{"10.3.0.1": "all", "192.0.2.1": "samenet"}
	const replication = "" // a connection to no database
	out := map[string]string{}
	for _, database := range []string{"app", "web", "alice", "all", "sameuser", "replication", replication} {
		for _, user := range []string{"alice", "bob", "carol", "all", "+staff", "alice,bob"} {
			for _, over := range []string{"socket", "clear", "TLS", "GSSAPI"} {
				for _, from := range []string{"10.1.0.1", "10.2.0.1", "10.3.0.1", "192.0.2.1", "2001:db8::1"} {
					takes := func(d drawnHBA) bool {
						if !strings.Contains(types[d.kind], over) ||
							!slices.ContainsFunc(d.databases, func(word string) bool {
								switch keyword := keywordHBA(word); keyword {
								case "replication":
									return database == replication
								case "all", "sameuser":
									return database != replication && (keyword == "all" || database == user)
								}
								return nameHBA(word) == database
							}) ||
							!slices.ContainsFunc(d.users, func(word string) bool {
								switch keywordHBA(word) {
								case "all":
									return true
								case "+staff":
									return user == "alice"
								}
								return nameHBA(word) == user
							}) {
							return false
						}
						network := nameHBA(d.address)
						switch keywordHBA(d.address) {
						case "all":
							return true
						case "samenet":
							network = "10.1.0.0/16"
						}
						if in, err := netip.ParsePrefix(network); err == nil {
							return in.Contains(netip.MustParseAddr(from))
						}
						return over == "socket" || hosts[from] == network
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
	n := drawnHBAs(t, 5, 150)
	if n.missed+n.noise > 0 {
		t.Errorf("%d missed, %d for nothing:\n%s", n.missed, n.noise, strings.Join(n.examples, "\n"))
	}
	if n.gained < 30 || n.alike < 30 || n.read < 5 {
		t.Errorf("too few pairs say something: %d gained, %d alike, %d with an include read", n.gained, n.alike, n.read)
	}
}

// hbaDraws counts what drawn files make the gate say.
type hbaDraws struct {
	gained, alike int      // pairs where a method reported gained, where nothing changed
	read          int      // pairs whose second report read an include
	missed, noise int      // of each, those the gate is silent on, or trips on
	examples      []string // the first of them
}

// drawnHBAs asks the gate about pairs of files.
func drawnHBAs(t *testing.T, seed uint64, pairs int) hbaDraws {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, records []drawnHBA) string {
		var text strings.Builder
		for i := range records {
			text.WriteString(records[i].String() + "\n")
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	report := func(records []drawnHBA, given bool) Report {
		paths := write("pg_hba.conf", records)
		for i := range records {
			if name := records[i].include; given && name != "" && !strings.Contains(paths, "/"+name) {
				paths += "," + write(name, records[i].holds)
			}
		}
		sel := Selection{Components: {"postgres"}}
		target := hostTarget(t, Spec{PGHBA: paths})
		findings, err := Run(sel, nil, target)
		if err != nil {
			t.Fatal(err)
		}
		return Report{Findings: findings, Rules: Selected(sel), Fed: Fed(sel, nil, target)}
	}
	r := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: the same files each time
	var n hbaDraws
	for range pairs {
		a, b, given := drawHBAs(r)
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
		before, after := report(a, false), report(b, given)
		for what := range after.Fed["postgres/hba-trust"] {
			if strings.HasPrefix(what, "include ") {
				n.read++
				break
			}
		}
		causes := tripped(t, "postgres/hba-trust", before, after)
		causes = append(causes, tripped(t, "postgres/hba-md5", before, after)...)
		example := func(what string) {
			if len(n.examples) < 12 {
				n.examples = append(n.examples, fmt.Sprintf("%s, the files given: %t\n%v\nthen\n%v\n%q", what, given, a, b, causes))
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
			if slices.ContainsFunc(append(slices.Clone(a), b...), func(d drawnHBA) bool { return d.unsure() || d.include != "" && !given }) {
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
