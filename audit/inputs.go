package audit

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// What each rule reads, in one table: a run that was not given it has
// nothing to say through that rule, and the report lists the rule rather
// than let its silence read as nothing found.

// An input is one thing a run may be given. It says what is missing, and
// nothing when the target has it.
type input func(*Target) string

func given(what string, has func(*Target) bool) input {
	return func(t *Target) string {
		if has(t) {
			return ""
		}
		return what
	}
}

var (
	inBinary     = given("a Go binary, -binary", func(t *Target) bool { return t.Build != nil })
	inModule     = given("a module's directory, -module", func(t *Target) bool { return t.ModuleDir != "" })
	inDockerfile = given("a Dockerfile, -dockerfile", func(t *Target) bool { return t.DockerfilePath != "" })
	inImage      = given("an image's registry, -image", func(t *Target) bool { return t.Image != nil })
	inContainer  = given("a container's record, -container or -container-json", func(t *Target) bool { return t.Container != nil })

	inRoot      = given("the host's files, -root", func(t *Target) bool { return t.Root != "" })
	inKernelLog = given("the kernel's log, -kernel-log", func(t *Target) bool { return t.KernelLogPath != "" })
	inCounters  = given("the network counters around a load, -netstat-before and -netstat-after", func(t *Target) bool { return t.Counters != nil })
	inCPUTime   = given("two copies of /proc/stat, -stat-before and -stat-after", func(t *Target) bool { return t.CPUTime != nil })
	inSockets   = given("what ss -tan printed, -ss", func(t *Target) bool { return t.TimeWait != nil })

	inFirewall = given("the packet filter's rules, -firewall", func(t *Target) bool { return t.Firewall != nil })
	inProxy    = given("a reverse proxy's configuration, -proxy-config", func(t *Target) bool { return t.Proxy != nil })

	inSettings = given("PostgreSQL's settings, -pg-settings", func(t *Target) bool { return t.Postgres != nil && t.Postgres.Settings != nil })
	inHBA      = given("pg_hba.conf, -pg-hba", func(t *Target) bool { return t.Postgres != nil && t.Postgres.HBAPath != "" })
	inPGLog    = given("PostgreSQL's log, -pg-log", func(t *Target) bool { return t.Postgres != nil && t.Postgres.LogPath != "" })
	inRoles    = given("PostgreSQL's roles, -pg-roles", func(t *Target) bool { return t.Postgres != nil && t.Postgres.RolesPath != "" })
	inActivity = given("pg_stat_activity during a load, -pg-activity", func(t *Target) bool { return t.Postgres != nil && t.Postgres.Activity != nil })

	inApp       = given("how the comparison's server was started, -app-args", func(t *Target) bool { return t.App != nil })
	inAppLog    = given("the application's log, -app-log", func(t *Target) bool { return t.AppLogPath != "" })
	inLoad      = given("the load generator's line, -load-line", func(t *Target) bool { return t.Load != nil })
	inMetrics   = given("the server's metrics around a load, -metrics-before and -metrics-after", func(t *Target) bool { return t.Study != nil })
	inStack     = given("a contender's configuration files, -stack-config", func(t *Target) bool { return t.Stack != nil })
	inTLSChain  = given("the certificate chain served, -tls-chain", func(t *Target) bool { return t.TLSChain != nil })
	inHandshake = given("what openssl s_client printed, -tls-handshake", func(t *Target) bool { return t.TLSHandshake != nil })
)

// inProcess is a file of the process named, its own under /proc.
func inProcess(what, file string) input {
	return func(t *Target) string {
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
	return func(t *Target) string {
		x, y := a(t), b(t)
		if x == "" || y == "" {
			return ""
		}
		return x + ", or " + y
	}
}

// inputs is what each rule cannot do without. Every rule registered is
// here: ValidateRules refuses one that is not. What a rule reads when it is
// there, to say more, is not listed.
var inputs = map[string][]input{
	"gobuild/trimpath":  {inBinary},
	"gobuild/cgo":       {inBinary},
	"gobuild/goamd64":   {inBinary},
	"gobuild/pgo":       {inBinary},
	"gobuild/toolchain": {inBinary},
	"gobuild/vcs":       {inBinary},

	"deps/cve":     {either(inModule, inBinary)}, // of a binary alone, the rule says the module is wanted
	"deps/gosum":   {inModule},
	"deps/license": {inBinary},

	"go/godebug":    {either(inContainer, inProcess("environment", "environ"))},
	"go/gomaxprocs": {inRoot, inModule},

	"docker/pinned-base":      {inDockerfile},
	"docker/multi-stage":      {inDockerfile},
	"docker/minimal-runtime":  {inDockerfile},
	"docker/user":             {inDockerfile},
	"docker/no-secret":        {inDockerfile},
	"docker/dockerignore":     {inDockerfile},
	"docker/image-signature":  {inImage},
	"docker/image-provenance": {inImage},

	"container/nofile":            {inContainer},
	"container/cpuset":            {inContainer},
	"container/memory":            {inContainer},
	"container/network":           {inContainer},
	"container/log-driver":        {inContainer},
	"container/capabilities":      {inContainer},
	"container/no-new-privileges": {inContainer},
	"container/seccomp":           {inContainer},
	"container/apparmor":          {inContainer},
	"container/read-only":         {inContainer},
	"container/user":              {inContainer},
	"container/docker-socket":     {inContainer},

	"linux/somaxconn":             {inRoot},
	"linux/syn-backlog":           {inRoot},
	"linux/netdev-backlog":        {inRoot},
	"linux/udp-rmem":              {inRoot},
	"linux/udp-wmem":              {inRoot},
	"linux/conntrack":             {inRoot},
	"linux/ephemeral-ports":       {inRoot},
	"linux/swap":                  {inRoot},
	"linux/transparent-hugepages": {inRoot},
	"linux/cpu-governor":          {inRoot},
	"linux/nofile":                {inProcess("limits", "limits")},
	"linux/conntrack-full":        {inKernelLog},
	"linux/oom-kill":              {inKernelLog},
	"linux/listen-overflows":      {inCounters},
	"linux/reconnections":         {inCounters},
	"linux/time-wait":             {inSockets, inRoot},
	"host/smt":                    {inRoot},
	"host/steal":                  {inCPUTime},

	"firewall/postgres-exposed": {inFirewall},

	"proxy/upstream-keepalive": {inProxy},
	"proxy/buffering":          {inProxy},
	"proxy/timeouts":           {inProxy},
	"proxy/tls-protocols":      {inProxy},
	"proxy/forwarded-for":      {inProxy},
	"proxy/cve":                {inProxy},

	"postgres/max-connections":       {inSettings},
	"postgres/shared-buffers":        {inSettings},
	"postgres/autovacuum":            {inSettings},
	"postgres/password-encryption":   {inSettings},
	"postgres/ssl":                   {inSettings},
	"postgres/cve":                   {inSettings},
	"postgres/hba-trust":             {inHBA},
	"postgres/hba-md5":               {inHBA},
	"postgres/checkpoints":           {inPGLog},
	"postgres/too-many-clients":      {inPGLog},
	"postgres/superusers":            {inRoles},
	"postgres/connections-saturated": {inActivity, inSettings},
	"postgres/idle-in-transaction":   {inActivity},

	"app/max-requests-per-conn":   {inApp},
	"app/db-in-clear":             {inApp},
	"app/db-conns":                {inApp, inSettings},
	"app/tls-off":                 {inApp},
	"app/tls-resume":              {inApp},
	"app/out-of-descriptors":      {inAppLog},
	"app/access-log":              {inAppLog},
	"app/pool-exhausted":          {inAppLog},
	"app/statement-cancelled":     {inAppLog},
	"app/requests-per-connection": {inLoad},
	"app/idle-timeout":            {inLoad},
	"app/gc-share":                {inMetrics},
	"app/batch-size":              {inMetrics},
	"app/tomcat-threads":          {inStack},
	"app/uvicorn-defaults":        {inStack},
	"app/node-defaults":           {inStack},
	"app/npgsql-pool":             {inStack},
	"app/read-timeouts":           {inStack},

	"tls/cert-expiry":              {inTLSChain},
	"tls/cert-key":                 {inTLSChain},
	"tls/cert-chain":               {inTLSChain},
	"tls/legacy-version":           {inHandshake},
	"tls/version-in-comparison":    {inHandshake},
	"tls/weak-cipher":              {inHandshake},
	"tls/resumption-off":           {inHandshake},
	"tls/resumption-in-comparison": {inHandshake},
}

// betweenInputs parts the inputs a rule misses in [NotReadRule.Needs].
const betweenInputs = "; "

// inputOf is the rule's Input: what the target lacks of what the table
// gives it, nil for a rule the table does not have.
func inputOf(name string) func(*Target) string {
	needs := inputs[name]
	if len(needs) == 0 {
		return nil
	}
	return func(t *Target) string {
		var missing []string
		for _, in := range needs {
			if what := in(t); what != "" {
				missing = append(missing, what)
			}
		}
		return strings.Join(missing, betweenInputs)
	}
}

// A NotReadRule is a rule the selection covers and the target gave nothing
// to read: it found nothing because it saw nothing.
type NotReadRule struct {
	Rule  string `json:"rule"`
	Needs string `json:"needs"`
}

// NotRead lists the rules a selection covers whose input the target was
// not given, in registration order. A run that says only what it found
// would let each read as a clean bill.
func NotRead(sel Selection, t *Target) []NotReadRule {
	var out []NotReadRule
	for i := range rules {
		r := &rules[i]
		if !sel.Covers(r.Needs) {
			continue
		}
		if needs := r.Input(t); needs != "" {
			out = append(out, NotReadRule{Rule: r.Name, Needs: needs})
		}
	}
	return out
}

// A MissingInput is one thing a run was not given, and the rules that
// needed it.
type MissingInput struct {
	Needs string
	Rules []string
}

// ByInput turns the rules not read into the inputs they missed, in the
// order first met: a run given one file has most rules not read, and few
// inputs missing. A rule that needs two things is under each.
func ByInput(notRead []NotReadRule) []MissingInput {
	var out []MissingInput
	for _, n := range notRead {
		for what := range strings.SplitSeq(n.Needs, betweenInputs) {
			i := slices.IndexFunc(out, func(m MissingInput) bool { return m.Needs == what })
			if i < 0 {
				out = append(out, MissingInput{Needs: what})
				i = len(out) - 1
			}
			out[i].Rules = append(out[i].Rules, n.Rule)
		}
	}
	return out
}
