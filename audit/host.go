package audit

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// The machine under the program: what the hypervisor takes from it, how
// its cores are shared, and what its provider says it is. The common
// checks read the host's own files under [Target.Root]; a provider adds
// what its metadata service reports, read from a saved file, and nothing
// else changes when one is added.

// A hostProvider is where the machine runs: a cloud whose metadata was
// saved, or a host recognised by its own files.
type hostProvider interface {
	// Name is the provider as the report names it: azure, wsl2.
	Name() string
	// Settings are the lines it adds to the system table.
	Settings() []Setting
}

// wsl2 is Windows' Linux virtual machine: no metadata service, the common
// checks alone.
type wsl2 struct{}

func (wsl2) Name() string        { return "wsl2" }
func (wsl2) Settings() []Setting { return nil }

// provider is the host's provider: the metadata saved when there is some,
// else what the kernel's release names, else none. The error is that of a
// release that could not be read.
func (t *Target) provider() (hostProvider, error) {
	if t.Azure != nil {
		return t.Azure, nil
	}
	rel, _, err := t.hostRead("proc/sys/kernel/osrelease")
	if strings.Contains(strings.ToLower(rel), "microsoft") {
		return wsl2{}, nil
	}
	return nil, err
}

// CPUTime is the difference between two readings of /proc/stat's first
// line: the time every CPU spent, by kind, in clock ticks.
type CPUTime struct {
	BeforePath, AfterPath string
	Total, Steal          int64
}

// cpuLine reads /proc/stat's "cpu" line: user nice system idle iowait irq
// softirq steal, then the guest times, which user already counts.
func cpuLine(text string) (total, steal int64, err error) {
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "cpu" {
			continue
		}
		if len(f) < 9 {
			return 0, 0, fmt.Errorf("a cpu line of %d fields, the steal time is the eighth value", len(f)-1)
		}
		for i := 1; i <= 8; i++ {
			n, err := strconv.ParseInt(f[i], 10, 64)
			if err != nil {
				return 0, 0, fmt.Errorf("cpu field %d: %q", i, f[i])
			}
			total += n
		}
		steal, _ = strconv.ParseInt(f[8], 10, 64)
		return total, steal, nil
	}
	return 0, 0, errors.New("no cpu line: want a copy of /proc/stat")
}

func openCPUTime(before, after string) (*CPUTime, error) {
	if before == "" || after == "" {
		return nil, errors.New("/proc/stat is read twice, before and after a load: name both files")
	}
	var totals, steals [2]int64
	for i, path := range []string{before, after} {
		b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the caller's
		if err != nil {
			return nil, err
		}
		if totals[i], steals[i], err = cpuLine(string(b)); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if totals[1] <= totals[0] {
		return nil, fmt.Errorf("%s was not read after %s: the CPU time did not grow", after, before)
	}
	return &CPUTime{BeforePath: before, AfterPath: after, Total: totals[1] - totals[0], Steal: steals[1] - steals[0]}, nil
}

// cpuDir is a logical CPU's directory under /sys/devices/system/cpu.
var cpuDir = regexp.MustCompile(`^cpu\d+$`)

// topology counts the host's logical CPUs, its cores and its sockets from
// /sys/devices/system/cpu/cpu*/topology: no CPU when they are not there,
// and an error rather than a part of the count when one cannot be read.
func (t *Target) topology() (cpus, cores, sockets int, err error) {
	if t.Root == "" {
		return 0, 0, 0, nil
	}
	const under = "sys/devices/system/cpu"
	entries, err := os.ReadDir(filepath.Join(t.Root, under))
	if err != nil {
		if absent(err) {
			err = nil
		}
		return 0, 0, 0, err
	}
	coreSet, socketSet := map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		if !cpuDir.MatchString(e.Name()) {
			continue
		}
		pkg, ok1, err1 := t.hostRead(filepath.Join(under, e.Name(), "topology", "physical_package_id"))
		core, ok2, err2 := t.hostRead(filepath.Join(under, e.Name(), "topology", "core_id"))
		if err := cmp.Or(err1, err2); err != nil {
			return 0, 0, 0, err
		}
		if !ok1 || !ok2 {
			continue // a CPU taken offline has no topology
		}
		cpus++
		coreSet[pkg+"/"+core], socketSet[pkg] = true, true
	}
	return cpus, len(coreSet), len(socketSet), nil
}

// stealBound is the share of CPU time taken by the hypervisor past which a
// measurement on this machine measures its neighbours too.
const stealBound = 2.0

// hostSystem returns the host's lines of the system table. What the host
// does not have has no line; what it has and could not be read says
// "unreadable".
func hostSystem(t *Target) []Setting {
	var out []Setting
	switch p, err := t.provider(); {
	case err != nil:
		out = append(out, Setting{"host provider", unreadableValue})
	case p != nil:
		out = append(out, Setting{"host provider", p.Name()})
		out = append(out, p.Settings()...)
	}
	switch smt, ok, err := t.hostRead("sys/devices/system/cpu/smt/active"); {
	case err != nil:
		out = append(out, Setting{"host smt active", unreadableValue})
	case ok:
		out = append(out, Setting{"host smt active", smt})
	}
	switch cpus, cores, sockets, err := t.topology(); {
	case err != nil:
		out = append(out, Setting{"host cpus", unreadableValue},
			Setting{"host cores", unreadableValue}, Setting{"host sockets", unreadableValue})
	case cpus > 0:
		out = append(out, Setting{"host cpus", strconv.Itoa(cpus)},
			Setting{"host cores", strconv.Itoa(cores)}, Setting{"host sockets", strconv.Itoa(sockets)})
	}
	if c := t.CPUTime; c != nil {
		share := "unread (no CPU time between the two readings)"
		if s, ok := c.stealShare(); ok {
			share = fmt.Sprintf("%.1f%%", s)
		}
		out = append(out, Setting{"host steal", share})
	}
	return out
}

// stealShare is the share of the CPU time stolen, in percent; false when
// the two readings span no time, which has no share.
func (c *CPUTime) stealShare() (float64, bool) {
	if c.Total <= 0 {
		return 0, false
	}
	return 100 * float64(c.Steal) / float64(c.Total), true
}

// init registers the host rules, in this order: the time the hypervisor
// took during a load, then the cores shared by two hardware threads.
func init() {
	Register(Rule{
		Name:  "host/steal",
		Needs: Selection{Components: {"host"}, Goals: {"performance"}, Sources: {"logs"}},
		Doc:   "https://man7.org/linux/man-pages/man5/proc_stat.5.html",
		Check: func(t *Target, _ Answers) []Finding {
			c := t.CPUTime
			if c == nil {
				return nil
			}
			share, ok := c.stealShare()
			if !ok {
				return []Finding{{
					Case:     "a share not known",
					Current:  fmt.Sprintf("no CPU time passed between %s and %s: the share stolen is not known", c.BeforePath, c.AfterPath),
					Proposed: "two copies of /proc/stat taken before and after the load, with the load between them",
					Verdict:  VerdictUndetermined,
					Why:      "a share of nothing is no number: a report silent about steal reads as a machine that lost none",
				}}
			}
			if share < stealBound {
				return nil
			}
			return []Finding{{
				Case:     "time stolen",
				Current:  fmt.Sprintf("%.1f%% of the CPU time stolen by the hypervisor between %s and %s", share, c.BeforePath, c.AfterPath),
				Proposed: fmt.Sprintf("under %.0f%%: a size with dedicated vCPUs, or the step run again at another time", stealBound),
				Why: "steal is time the program was ready to run and the hypervisor gave to another " +
					"machine: latencies grow and throughput drops for a cause outside the machine, " +
					"and a figure measured under it measures the neighbours too",
			}}
		},
	})

	Register(Rule{
		Name:  "host/smt",
		Needs: Selection{Components: {"host"}, Goals: {"performance"}, Sources: {"config"}, Profile: {"comparative"}},
		Doc:   "https://docs.kernel.org/admin-guide/hw-vuln/core-scheduling.html",
		Check: func(t *Target, _ Answers) []Finding {
			if smt, ok := t.hostFile("sys/devices/system/cpu/smt/active"); !ok || smt != "1" {
				return nil
			}
			current := "SMT active: two hardware threads share each core"
			cpus, cores, _, err := t.topology()
			t.noteUnreadable(err)
			if cpus > 0 {
				current += fmt.Sprintf(" (%d CPUs on %d cores)", cpus, cores)
			}
			return []Finding{{
				Case:     "shared cores",
				Current:  current,
				Proposed: "the same SMT setting on every machine of the comparison, published; processes pinned to whole cores where a figure depends on it",
				Why: "two threads on one core share its execution units and caches: a server and a load " +
					"generator, or two workers, paired on a core run slower than on two, and which " +
					"pairs the scheduler makes changes from one run to the next",
			}}
		},
	})
}
