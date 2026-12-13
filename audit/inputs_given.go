package audit

import (
	"fmt"
	"path"
	"strconv"
	"strings"
)

// An input is one thing a run may be given. It says what is missing, and
// nothing when the target, or an answer, has it. What a rule lacks to judge
// is decided here alone: [Run] asks no rule that lacks some.
type input func(*Target, Answers) string

func given(what string, has func(*Target) bool) input {
	return func(t *Target, _ Answers) string {
		if has(t) {
			return ""
		}
		return what
	}
}

var (
	inBinary     = given("a Go binary, -binary", func(t *Target) bool { return t.Build != nil })
	inBinaryPath = given("a Go binary, -binary", func(t *Target) bool { return t.BinaryPath != "" })
	inModule     = given("a module's directory, -module", func(t *Target) bool { return t.ModuleDir != "" })
	inDockerfile = given("a Dockerfile, -dockerfile", func(t *Target) bool { return t.DockerfilePath != "" })
	inImage      = given("an image's registry, -image", func(t *Target) bool { return t.Image != nil })
	inContainer  = given("a container's record, -container or -container-json", func(t *Target) bool { return t.Container != nil })

	inRoot = given("the host's files, -root", func(t *Target) bool { return t.Root != "" })
	// A host on cgroup v1 keeps its quotas elsewhere, and is not read.
	inCgroup = after(inRoot, given("the cgroup v2 files of the host, sys/fs/cgroup under -root", func(t *Target) bool {
		_, v2 := t.hostFile("sys/fs/cgroup/cgroup.controllers")
		_, quota := t.hostFile("sys/fs/cgroup/cpu.max")
		return v2 || quota
	}))
	inKernelLog = given("the kernel's log, -kernel-log", func(t *Target) bool { return t.KernelLogPath != "" })
	inCounters  = given("the network counters around a load, -netstat-before and -netstat-after", func(t *Target) bool { return t.Counters != nil })
	inCPUTime   = given("two copies of /proc/stat, -stat-before and -stat-after", func(t *Target) bool { return t.CPUTime != nil })
	inSockets   = given("what ss -tan printed, -ss", func(t *Target) bool { return t.TimeWait != nil })

	inFirewall = given("the packet filter's rules, -firewall", func(t *Target) bool { return t.Firewall != nil })
	inProxy    = given("a reverse proxy's configuration, -proxy-config", func(t *Target) bool { return t.Proxy != nil })
	// The audit knows the advisories of no other proxy.
	inNginx = after(inProxy, given("an nginx configuration, -proxy-config", func(t *Target) bool { return t.Proxy.Kind == "nginx" }))

	// What nginx does when nothing tells it changed with its releases.
	inRelease = func(leftToIt func(*Proxy) bool) input {
		return given("nginx's release, what nginx -v printed, -proxy-version", func(t *Target) bool { return !leftToIt(t.Proxy) })
	}

	inSettings = given("PostgreSQL's settings, -pg-settings", func(t *Target) bool { return t.Postgres != nil && t.Postgres.Settings != nil })
	inHBA      = given("pg_hba.conf, -pg-hba", func(t *Target) bool { return t.Postgres != nil && t.Postgres.HBAPath != "" })
	inPGLog    = given("PostgreSQL's log, -pg-log", func(t *Target) bool { return t.Postgres != nil && t.Postgres.LogPath != "" })
	inRoles    = given("PostgreSQL's roles, -pg-roles", func(t *Target) bool { return t.Postgres != nil && t.Postgres.RolesPath != "" })
	inActivity = given("pg_stat_activity during a load, -pg-activity", func(t *Target) bool { return t.Postgres != nil && t.Postgres.Activity != nil })

	inApp      = given("how the comparison's server was started, -app-args", func(t *Target) bool { return t.App != nil })
	inAppLog   = given("the application's log, -app-log", func(t *Target) bool { return t.AppLogPath != "" })
	inLoad     = given("the load generator's line, -load-line", func(t *Target) bool { return t.Load != nil })
	inRate     = after(inLoad, given("the rate and the connections of a load generator's line, -load-line", func(t *Target) bool { return t.Load.Rate > 0 && t.Load.Conns > 0 }))
	inMetrics  = given("the server's metrics around a load, -metrics-before and -metrics-after", func(t *Target) bool { return t.Study != nil })
	inBatches  = after(inMetrics, given("the server's metrics around a load of a hundred batches, -metrics-before and -metrics-after", func(t *Target) bool { return t.Study.Batches >= fewBatches }))
	inTLSChain = given("the certificate chain served, -tls-chain", func(t *Target) bool { return t.TLSChain != nil })

	inHandshake = given("what openssl s_client printed, -tls-handshake", func(t *Target) bool { return t.TLSHandshake != nil })
	inForced11  = inVersion("forced to a version before TLS 1.2 (-tls1_1)", before12)
	inForced12  = inVersion("forced to TLS 1.2 (-tls1_2)", only12)
	inOldSuites = inVersion("forced to TLS 1.2 or before (-tls1_2), whose suites alone may be weak", func(v string) bool { return only12(v) || before12(v) })
	inReconnect = after(inHandshake, given("what openssl s_client -reconnect printed, -tls-handshake", func(t *Target) bool { return t.TLSHandshake.reconnects() > 0 }))

	inSpring  = inStack("a Spring Boot application's configuration", func(s *Stack) bool { return s.Spring != nil })
	inUvicorn = inStack("the command line that starts uvicorn", func(s *Stack) bool { return s.Uvicorn != nil })
	inNode    = inStack("a Node server's source", func(s *Stack) bool { return s.Node != nil })
	inNpgsql  = inStack("an appsettings.json with an Npgsql connection string", func(s *Stack) bool { return s.Npgsql != nil })
	// uvicorn has no timeout on a request still arriving.
	inReadGuards = inStack("the configuration of a Spring Boot, a Node or an ASP.NET Core server", func(s *Stack) bool {
		return s.Spring != nil || s.Node != nil || s.Kestrel != nil
	})
)

// A connection says that the server takes its version, and nothing of the
// others: only a run forced to an older one does, taken or refused.
func only12(version string) bool   { return version == "TLSv1.2" }
func before12(version string) bool { return version != "TLSv1.3" && version != "TLSv1.2" }

// inVersion is a handshake that ended on one of the versions, or that the
// server refused.
func inVersion(how string, versions func(string) bool) input {
	return after(inHandshake, given("what openssl s_client printed "+how+", -tls-handshake", func(t *Target) bool {
		return t.TLSHandshake.transcripts(versions) > 0
	}))
}

// inStack is the file of one stack: those of another say nothing of it.
func inStack(what string, has func(*Stack) bool) input {
	return given(what+", -stack-config", func(t *Target) bool { return t.Stack != nil && has(t.Stack) })
}

// A feed counts what a run was given of one kind, the files of it when a flag
// takes several.
type feed func(*Target, Answers) int

// one is an input there is one of.
func one(in input) feed {
	return func(t *Target, ans Answers) int {
		if in(t, ans) != "" {
			return 0
		}
		return 1
	}
}

// answer is a question answered: what its default says is no answer.
func answer(key string) feed {
	return func(_ *Target, ans Answers) int {
		if _, given := ans[key]; given {
			return 1
		}
		return 0
	}
}

// reserved counts the lines of PostgreSQL's settings that take slots from the
// clients.
func reserved(t *Target, _ Answers) int {
	n := 0
	for _, name := range []string{"superuser_reserved_connections", "reserved_connections"} {
		if _, ok := t.Postgres.integer(name); ok {
			n++
		}
	}
	return n
}

// stackFiles counts the files of every stack.
func stackFiles(t *Target, ans Answers) int {
	return springFiles(t, ans) + dotnetFiles(t, ans) + nodeFiles(t, ans) + uvicornFiles(t, ans)
}

func springFiles(t *Target, _ Answers) int {
	if s := stackOf(t).Spring; s != nil {
		return filesOf(s.Path)
	}
	return 0
}

func dotnetFiles(t *Target, _ Answers) int {
	if k := stackOf(t).Kestrel; k != nil {
		return filesOf(k.Path)
	}
	return 0
}

// filesOf is how many files make one configuration: -stack-config parts them
// by commas, so none has one in its name.
func filesOf(paths string) int { return strings.Count(paths, ",") + 1 }

func nodeFiles(t *Target, _ Answers) int      { return len(stackOf(t).Node) }
func uvicornFiles(t *Target, _ Answers) int   { return len(stackOf(t).Uvicorn) }
func shaken12(t *Target, _ Answers) int       { return t.TLSHandshake.transcripts(only12) }
func shakenBefore12(t *Target, _ Answers) int { return t.TLSHandshake.transcripts(before12) }
func reconnected(t *Target, _ Answers) int    { return t.TLSHandshake.reconnects() }

// after is b, asked only when a is there.
func after(a, b input) input {
	return func(t *Target, ans Answers) string {
		if what := a(t, ans); what != "" {
			return what
		}
		return b(t, ans)
	}
}

// inSetting is one line of pg_settings: a file that leaves it out does not
// say that the server has its default.
func inSetting(name string) input {
	return after(inSettings, given(name+" among PostgreSQL's settings, -pg-settings", func(t *Target) bool {
		_, ok := t.Postgres.setting(name)
		return ok
	}))
}

// inNumber is one of them whose value read makes a number of.
func inNumber(name string, read func(*Postgres, string) (int64, bool)) input {
	return after(inSettings, given(name+", with its unit, among PostgreSQL's settings, -pg-settings", func(t *Target) bool {
		_, ok := read(t.Postgres, name)
		return ok
	}))
}

// inCounter is one of the kernel's counters, in both readings; file is the
// one that holds it.
func inCounter(name, file string) input {
	return after(inCounters, given(name+" in both readings (it is in "+file+", and nstat -az prints it), -netstat-before and -netstat-after", func(t *Target) bool {
		_, ok := t.Counters.Delta[name]
		return ok
	}))
}

// inHostFile is a file that every kernel has.
func inHostFile(file string) input {
	return after(inRoot, func(t *Target, _ Answers) string {
		if _, ok, err := t.hostRead(file); !ok && err == nil {
			return "/" + file + " under -root, which is not there"
		}
		return "" // there, or unreadable: the rule then says so itself
	})
}

// answered is the answer to a question whose default is "unknown".
func answered(key string) input {
	return func(_ *Target, ans Answers) string {
		if ans.Get(key) == "unknown" {
			return "an answer, -answer " + key + "=N"
		}
		return ""
	}
}

// inClearAdmitted is what says whether other machines may connect in clear:
// asked when TLS is off and the machine is not on the internet.
func inClearAdmitted(t *Target, ans Answers) string {
	if s, ok := t.Postgres.setting("ssl"); !ok || s.Value != "off" || ans.Get("exposure") == "internet" {
		return ""
	}
	return inHBA(t, ans)
}

// inProcess is a file of the process named, its own under /proc.
func inProcess(what, file string) input {
	return func(t *Target, _ Answers) string {
		if t.Root == "" || t.PID == 0 {
			return "a process's " + what + ", -root and -pid"
		}
		if _, ok, err := t.hostRead(path.Join("proc", strconv.Itoa(t.PID), file)); !ok && err == nil {
			return fmt.Sprintf("/proc/%d/%s under -root, which is not there", t.PID, file)
		}
		return "" // there, or unreadable: the rule then says so itself
	}
}

// either is missing when both are.
func either(a, b input) input {
	return func(t *Target, ans Answers) string {
		x, y := a(t, ans), b(t, ans)
		if x == "" || y == "" {
			return ""
		}
		return x + ", or " + y
	}
}
