package audit

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// stat writes /proc/stat's first lines with the times given, in ticks:
// user nice system idle iowait irq softirq steal guest guest_nice.
func stat(user, idle, steal string) string {
	return "cpu  " + user + " 0 100 " + idle + " 0 0 0 " + steal + " 0 0\ncpu0 1 0 1 1 0 0 0 0 0 0\nctxt 1\n"
}

func hostTarget(t *testing.T, spec Spec) *Target {
	t.Helper()
	target, err := Open(spec)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func hostRules(t *testing.T, target *Target, sel Selection) []string {
	t.Helper()
	findings, err := Run(sel, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range findings {
		f := &findings[i]
		out = append(out, f.Rule+": "+f.Current)
	}
	return out
}

// TestStolenTimeIsReported: 8% of the step's CPU time stolen is a
// measurement of the neighbours; 0.5% is noise.
func TestStolenTimeIsReported(t *testing.T) {
	sel := Selection{Components: {"host"}, Sources: {"logs"}}
	// 1,000 ticks pass: 300 user, 620 idle, 80 stolen.
	high := hostTarget(t, Spec{StatBefore: seedFile(t, "b", stat("1000", "5000", "100")), StatAfter: seedFile(t, "a", stat("1300", "5620", "180"))})
	if got := hostRules(t, high, sel); len(got) != 1 || !strings.Contains(got[0], "host/steal: 8.0%") {
		t.Errorf("8%%: %v", got)
	}
	// 1,000 ticks pass, 5 stolen.
	low := hostTarget(t, Spec{StatBefore: seedFile(t, "b", stat("1000", "5000", "100")), StatAfter: seedFile(t, "a", stat("1300", "5695", "105"))})
	if got := hostRules(t, low, sel); len(got) != 0 {
		t.Errorf("0.5%%: %v", got)
	}
}

func TestStatIsReadTwiceInOrder(t *testing.T) {
	for name, spec := range map[string]Spec{
		"one reading":    {StatBefore: seedFile(t, "b", stat("1", "1", "0"))},
		"swapped":        {StatBefore: seedFile(t, "b", stat("9", "9", "0")), StatAfter: seedFile(t, "a", stat("1", "1", "0"))},
		"not /proc/stat": {StatBefore: seedFile(t, "b", "intr 1\n"), StatAfter: seedFile(t, "a", "intr 2\n")},
	} {
		if _, err := Open(spec); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// fourThreadsOnTwoCores is a root with SMT on: CPUs 0 and 2 share core 0,
// 1 and 3 core 1, one socket.
func fourThreadsOnTwoCores(t *testing.T, extra map[string]string) string {
	t.Helper()
	files := map[string]string{"sys/devices/system/cpu/smt/active": "1"}
	for i, core := range []string{"0", "1", "0", "1"} {
		dir := "sys/devices/system/cpu/cpu" + string(rune('0'+i)) + "/topology/"
		files[dir+"core_id"], files[dir+"physical_package_id"] = core, "0"
	}
	for k, v := range extra {
		files[k] = v
	}
	return seedRoot(t, files)
}

func TestSMTIsAComparisonsQuestion(t *testing.T) {
	target := hostTarget(t, Spec{Root: fourThreadsOnTwoCores(t, nil)})
	if got := hostRules(t, target, Selection{Components: {"host"}, Profile: {"comparative"}}); len(got) != 1 || !strings.Contains(got[0], "4 CPUs on 2 cores") {
		t.Errorf("comparative: %v", got)
	}
	if got := hostRules(t, target, Selection{Components: {"host"}, Profile: {"production"}}); len(got) != 0 {
		t.Errorf("production: %v", got)
	}
}

const imds = `{"compute": {"azEnvironment": "AZUREPUBLICCLOUD", "location": "westeurope", "vmSize": "Standard_D8ds_v5",
 "zone": "2", "placementGroupId": ""}, "network": {"interface": []}}`

func systemOf(t *testing.T, spec Spec) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, s := range System(hostTarget(t, spec)) {
		got[s.Name] = s.Value
	}
	return got
}

// TestTheProviderIsPublished: Azure's size, region and zone from its
// metadata; WSL2 recognised by its kernel, with the common lines alone.
func TestTheProviderIsPublished(t *testing.T) {
	azure := systemOf(t, Spec{Root: fourThreadsOnTwoCores(t, nil), IMDS: seedFile(t, "imds.json", imds)})
	for name, want := range map[string]string{
		"host provider": "azure", "host azure vm size": "Standard_D8ds_v5", "host azure location": "westeurope",
		"host azure zone": "2", "host smt active": "1", "host cpus": "4", "host cores": "2", "host sockets": "1",
	} {
		if azure[name] != want {
			t.Errorf("azure: %s = %q, want %q", name, azure[name], want)
		}
	}
	wsl := systemOf(t, Spec{Root: fourThreadsOnTwoCores(t, map[string]string{"proc/sys/kernel/osrelease": "6.6.87.2-microsoft-standard-WSL2"})})
	if wsl["host provider"] != "wsl2" || wsl["host cores"] != "2" {
		t.Errorf("wsl2: %v", wsl)
	}
	if slices.ContainsFunc(keys(wsl), func(k string) bool { return strings.HasPrefix(k, "host azure") }) {
		t.Errorf("wsl2 publishes Azure's lines: %v", wsl)
	}
	if _, err := Open(Spec{IMDS: seedFile(t, "imds.json", `{"network": {}}`)}); err == nil {
		t.Error("metadata without compute.vmSize was read")
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// unreadableAt is a root of these files where those named are directories:
// reading one fails for a cause other than its absence, in root's hands as
// in anyone's.
func unreadableAt(t *testing.T, files map[string]string, names ...string) string {
	t.Helper()
	files = maps.Clone(files)
	for _, name := range names {
		delete(files, name)
	}
	root := seedRoot(t, files)
	for _, name := range names {
		if err := os.MkdirAll(filepath.Join(root, name), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestTheSystemTableTellsUnreadableFromAbsent: each line read from a file
// that is there and cannot be read says "unreadable" — a comparison would
// otherwise print it gone — and no count is given of a part of the CPUs.
func TestTheSystemTableTellsUnreadableFromAbsent(t *testing.T) {
	const core0, core1 = "sys/devices/system/cpu/cpu0/topology/", "sys/devices/system/cpu/cpu1/topology/"
	files := map[string]string{
		"sys/devices/system/cpu/smt/active": "1\n", "proc/sys/kernel/osrelease": "6.6-microsoft-standard-WSL2\n",
		"proc/42/limits":  "Max open files            1024                 4096                 files\n",
		core0 + "core_id": "0\n", core0 + "physical_package_id": "0\n", core1 + "core_id": "1\n", core1 + "physical_package_id": "0\n",
	}
	lines := map[string]string{
		"host smt active": "1", "host provider": "wsl2", "process 42 nofile": "1024:4096",
		"host cpus": "2", "host cores": "2", "host sockets": "1",
	}
	root := unreadableAt(t, files, "sys/devices/system/cpu/smt/active", "proc/sys/kernel/osrelease", "proc/42/limits", core1+"core_id")
	read, unread, gone := systemOf(t, Spec{Root: seedRoot(t, files), PID: 42}), systemOf(t, Spec{Root: root, PID: 42}), systemOf(t, Spec{Root: t.TempDir(), PID: 42})
	for name, want := range lines {
		if read[name] != want || unread[name] != "unreadable" {
			t.Errorf("%s: %q, want %q; and %q unreadable", name, read[name], want, unread[name])
		}
		if v, ok := gone[name]; ok && v != "absent" {
			t.Errorf("%s: %q on a host without it", name, v)
		}
	}
	smt := unreadableAt(t, files, core1+"core_id")
	got := hostRules(t, hostTarget(t, Spec{Root: smt}), Selection{Components: {"host"}, Profile: {"comparative"}})
	if len(got) != 2 || strings.Contains(got[0], "CPUs on") || !strings.Contains(got[1], "could not be read: ") {
		t.Errorf("a topology read in part: %v", got)
	}
}

// TestAnUnreadableFileOfASourceTreeIsNotAnAbsence: a go.mod, a go.sum or a
// .dockerignore that cannot be read is said so, never "there is no go.sum".
func TestAnUnreadableFileOfASourceTreeIsNotAnAbsence(t *testing.T) {
	const gomod = "module example.invalid/m\n\ngo 1.24.0\n\nrequire example.com/x v1.0.0\n"
	// A link to itself is there, and no one can open it.
	loop := func(dir, name string) string {
		if err := os.Symlink(name, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	sums := loop(seedRoot(t, map[string]string{"go.mod": gomod}), "go.sum")
	mod := unreadableAt(t, map[string]string{}, "go.mod")
	quota := seedRoot(t, map[string]string{"sys/fs/cgroup/cpu.max": "200000 100000\n"})
	ignored := filepath.Join(loop(seedRoot(t, map[string]string{"Dockerfile": "FROM scratch\n"}), ".dockerignore"), "Dockerfile")
	for _, c := range []struct {
		rule, file string
		spec       Spec
	}{
		{"deps/gosum", "go.sum", Spec{Module: sums}},
		{"deps/gosum", "go.mod", Spec{Module: mod}},
		{"go/gomaxprocs", "go.mod", Spec{Module: mod, Root: quota}},
		{"docker/dockerignore", ".dockerignore", Spec{Dockerfile: ignored}},
	} {
		findings, err := Run(Selection{Sources: {"config"}}, nil, hostTarget(t, c.spec))
		if err != nil {
			t.Fatal(err)
		}
		findings = slices.DeleteFunc(findings, func(f Finding) bool { return f.Rule != c.rule })
		if len(findings) != 1 || findings[0].Verdict != VerdictUndetermined || !strings.Contains(findings[0].Current, c.file+": ") {
			t.Errorf("%s, %s unreadable: %+v", c.rule, c.file, findings)
		}
	}
}

// TestAnUnreadableHostFileIsNotAnAbsence: a file that fails to read for any
// cause but its absence makes its rule say it could not read it, and the
// system table say "unreadable"; a path whose parent is no directory is an
// absence, as a file that is not there is.
func TestAnUnreadableHostFileIsNotAnAbsence(t *testing.T) {
	root := unreadableAt(t, healthyRoot(), "proc/sys/net/core/somaxconn")
	target := hostTarget(t, Spec{Root: root, PID: 42})
	findings, err := Run(Selection{Components: {"linux"}, Sources: {"config"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	var got []Finding
	for _, f := range findings {
		if strings.Contains(f.Current, "somaxconn") {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Rule != "linux/somaxconn" || got[0].Verdict != VerdictUndetermined ||
		!strings.Contains(got[0].Current, filepath.Join(root, "proc", "sys", "net", "core", "somaxconn")) {
		t.Errorf("an unreadable somaxconn: %+v", got)
	}
	if v := systemOf(t, Spec{Root: root})["net.core.somaxconn"]; v != "unreadable" {
		t.Errorf("system table: net.core.somaxconn = %q, want unreadable", v)
	}

	files := healthyRoot()
	delete(files, "proc/sys/net/core/somaxconn")
	files["proc/sys/net/core"] = "not a directory\n"
	delete(files, "proc/sys/net/core/rmem_max")
	delete(files, "proc/sys/net/core/wmem_max")
	delete(files, "proc/sys/net/core/netdev_max_backlog")
	notDir := seedRoot(t, files)
	if v := systemOf(t, Spec{Root: notDir})["net.core.somaxconn"]; v != "absent" {
		t.Errorf("a parent that is a file: net.core.somaxconn = %q, want absent", v)
	}
	findings, err = Run(Selection{Components: {"linux"}, Sources: {"config"}}, nil, hostTarget(t, Spec{Root: notDir, PID: 42}))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.Verdict == VerdictUndetermined {
			t.Errorf("an absence was read as unreadable: %+v", f)
		}
	}
}

// TestARuleWhoseInputWasNotGivenIsListed: the rules selected that read
// something the run was not given are listed apart, with what they needed,
// and raise no finding.
func TestARuleWhoseInputWasNotGivenIsListed(t *testing.T) {
	sel := Selection{Components: {"host", "linux"}}
	got := map[string]string{}
	none := hostTarget(t, Spec{})
	if found := hostRules(t, none, sel); len(found) != 0 {
		t.Errorf("given nothing to read, the rules found %v", found)
	}
	for _, n := range NotRead(sel, nil, none) {
		got[n.Rule] = n.Needs
	}
	for rule, want := range map[string]string{
		"host/steal":   "-stat-before and -stat-after",
		"host/smt":     "-root",
		"linux/nofile": "-root and -pid",
	} {
		if !strings.Contains(got[rule], want) {
			t.Errorf("%s: %q, want it to name %q (all: %v)", rule, got[rule], want, got)
		}
	}
	given := hostTarget(t, Spec{
		Root: seedRoot(t, healthyRoot()), PID: 42,
		StatBefore: seedFile(t, "b", stat("1000", "5000", "100")), StatAfter: seedFile(t, "a", stat("1300", "5695", "105")),
	})
	for _, n := range NotRead(sel, nil, given) {
		if n.Rule == "host/steal" || n.Rule == "linux/nofile" || n.Rule == "host/smt" {
			t.Errorf("%s was listed with its input given: %+v", n.Rule, n)
		}
	}
	// A root is not a process, and a process that is gone has no limits.
	for pid, want := range map[int]string{0: "-root and -pid", 7: "/proc/7/limits under -root, which is not there"} {
		target := hostTarget(t, Spec{Root: seedRoot(t, healthyRoot()), PID: pid})
		if !slices.ContainsFunc(NotRead(sel, nil, target), func(n NotReadRule) bool {
			return n.Rule == "linux/nofile" && strings.Contains(n.Needs, want)
		}) {
			t.Errorf("PID %d: linux/nofile is not listed as lacking %q: %+v", pid, want, NotRead(sel, nil, target))
		}
	}
	if got := NotRead(Selection{Components: {"gobuild"}}, nil, hostTarget(t, Spec{})); slices.ContainsFunc(got, func(n NotReadRule) bool { return n.Rule == "host/steal" }) {
		t.Errorf("a rule outside the selection was listed: %+v", got)
	}
}

// TestAStealShareOfNoTimeIsNotANumber: two readings that span no CPU time
// give no share, not NaN.
func TestAStealShareOfNoTimeIsNotANumber(t *testing.T) {
	target := &Target{CPUTime: &CPUTime{BeforePath: "b", AfterPath: "a"}}
	findings, err := Run(Selection{Components: {"host"}, Sources: {"logs"}}, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Verdict != VerdictUndetermined || strings.Contains(findings[0].Current, "NaN") {
		t.Errorf("no CPU time: %+v", findings)
	}
	for _, s := range System(target) {
		if s.Name == "host steal" && strings.Contains(s.Value, "NaN") {
			t.Errorf("the system table says %q", s.Value)
		}
	}
}
