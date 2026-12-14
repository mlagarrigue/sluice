package audit

import (
	"maps"
	"slices"
	"strings"
)

// What each rule reads, in one table: a run that was not given it has
// nothing to say through that rule, and the report lists the rule rather
// than let its silence read as nothing found.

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

	"deps/cve":     {either(inModule, inBinaryPath)}, // of a binary alone, the rule says the module is wanted
	"deps/gosum":   {inModule},
	"deps/license": {inBinary},

	"go/godebug":    {either(inContainer, inProcess("environment", "environ"))},
	"go/gomaxprocs": {inRoot, inCgroup, inModule},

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

	"linux/somaxconn":             {inHostFile("proc/sys/net/core/somaxconn")},
	"linux/syn-backlog":           {inHostFile("proc/sys/net/ipv4/tcp_max_syn_backlog")},
	"linux/netdev-backlog":        {inHostFile("proc/sys/net/core/netdev_max_backlog")},
	"linux/udp-rmem":              {inHostFile("proc/sys/net/core/rmem_max")},
	"linux/udp-wmem":              {inHostFile("proc/sys/net/core/wmem_max")},
	"linux/conntrack":             {inRoot},
	"linux/ephemeral-ports":       {inHostFile(portRangeFile)},
	"linux/swap":                  {inRoot},
	"linux/transparent-hugepages": {inRoot},
	"linux/cpu-governor":          {inRoot},
	"linux/nofile":                {inProcess("limits", "limits")},
	"linux/conntrack-full":        {inKernelLog},
	"linux/oom-kill":              {inKernelLog},
	"linux/listen-overflows":      {inCounter("TcpExtListenOverflows", "/proc/net/netstat"), inCounter("TcpExtListenDrops", "/proc/net/netstat")},
	"linux/reconnections":         {inCounter("TcpPassiveOpens", "/proc/net/snmp"), either(answered("requests"), inLoad)},
	"linux/time-wait":             {inSockets, inHostFile(portRangeFile)},
	"host/smt":                    {inRoot},
	"host/steal":                  {inCPUTime},

	"firewall/postgres-exposed": {inFirewall},

	"proxy/upstream-keepalive": {inProxy},
	"proxy/buffering":          {inProxy},
	"proxy/timeouts":           {inProxy},
	"proxy/tls-protocols":      {inProxy},
	"proxy/forwarded-for":      {inProxy},
	"proxy/cve":                {inNginx},

	"postgres/max-connections":       {inNumber("max_connections", (*Postgres).integer), answered("pools")},
	"postgres/shared-buffers":        {inNumber("shared_buffers", (*Postgres).bytes)},
	"postgres/autovacuum":            {inSetting("autovacuum")},
	"postgres/password-encryption":   {inSetting("password_encryption")},
	"postgres/ssl":                   {inSetting("ssl"), inClearAdmitted},
	"postgres/cve":                   {inSettings},
	"postgres/hba-trust":             {inHBA},
	"postgres/hba-md5":               {inHBA},
	"postgres/checkpoints":           {inPGLog},
	"postgres/too-many-clients":      {inPGLog},
	"postgres/superusers":            {inRoles},
	"postgres/connections-saturated": {inActivity, inNumber("max_connections", (*Postgres).integer)},
	"postgres/idle-in-transaction":   {inActivity},

	"app/max-requests-per-conn":   {inApp},
	"app/db-in-clear":             {inApp},
	"app/db-conns":                {inApp, inNumber("max_connections", (*Postgres).integer)},
	"app/tls-off":                 {inApp},
	"app/tls-resume":              {inApp},
	"app/out-of-descriptors":      {inAppLog},
	"app/access-log":              {inAppLog},
	"app/pool-exhausted":          {inAppLog},
	"app/statement-cancelled":     {inAppLog},
	"app/requests-per-connection": {inLoad},
	"app/idle-timeout":            {inRate},
	"app/gc-share":                {inMetrics},
	"app/batch-size":              {inBatches},
	"app/tomcat-threads":          {inSpring},
	"app/uvicorn-defaults":        {inUvicorn},
	"app/node-defaults":           {inNode},
	"app/npgsql-pool":             {inNpgsql},
	"app/read-timeouts":           {inReadGuards},

	"tls/cert-expiry":              {inTLSChain},
	"tls/cert-key":                 {inTLSChain},
	"tls/cert-chain":               {inTLSChain},
	"tls/legacy-version":           {inForced11},
	"tls/version-in-comparison":    {inForced12},
	"tls/weak-cipher":              {inOldSuites},
	"tls/resumption-off":           {inReconnect},
	"tls/resumption-in-comparison": {inReconnect},
}

// inPart is what a rule lacks to judge a part of what it reads, and only
// that part: [Run] asks it for the rest, and the report lists it all the
// same. The release is asked for when the configuration leaves something to
// it.
var inPart = map[string]input{
	"proxy/upstream-keepalive": inRelease(func(p *Proxy) bool { return len(p.keepaliveGaps().release.texts) > 0 }),
	"proxy/tls-protocols":      inRelease((*Proxy).tlsOnRelease),
}

// feeds are what a rule judges each of apart, one being enough to run, or
// what a finding of it hangs on and it runs without: what it said of one is
// not judged again by a run given fewer. Two ways to give one same figure are
// not here, nor what changes the text of a finding and not whether it is there.
var feeds = map[string]map[string]feed{
	"deps/license":                   {"licences": answer("licenses")},
	"go/gomaxprocs":                  {"process": one(inProcess("cgroup", "cgroup"))},
	"app/db-conns":                   {"reserved slots": reserved},
	"app/idle-timeout":               {"stack": stackFiles},
	"app/requests-per-connection":    {"stack": stackFiles},
	"app/tls-off":                    {"exposure": answer("exposure")},
	"postgres/connections-saturated": {"reserved slots": reserved},
	"postgres/max-connections":       {"reserved slots": reserved},
	"postgres/ssl":                   {"exposure": answer("exposure")},
	"proxy/cve":                      {"release": one(given("nginx's release", func(t *Target) bool { _, known := t.Proxy.since(nginxTLS12); return known }))},
	"go/godebug":                     {"container": one(inContainer), "process": one(inProcess("environment", "environ"))},
	"app/read-timeouts":              {"spring": springFiles, "node": nodeFiles, "kestrel": dotnetFiles},
	"app/tomcat-threads":             {"spring": springFiles, "load line": one(inLoad)},
	"app/uvicorn-defaults":           {"uvicorn": uvicornFiles},
	"app/node-defaults":              {"node": nodeFiles},
	"app/npgsql-pool":                {"appsettings": dotnetFiles},
	"firewall/postgres-exposed":      {"PostgreSQL's port": one(inNumber("port", (*Postgres).integer))},
	"tls/legacy-version":             {"before tls1.2": shakenBefore12},
	"tls/version-in-comparison":      {"tls1.2": shaken12},
	"tls/weak-cipher":                {"tls1.2": shaken12, "before tls1.2": shakenBefore12},
	"tls/resumption-off":             {"reconnect": reconnected},
	"tls/resumption-in-comparison":   {"reconnect": reconnected},
}

// onIncludes are the rules whose findings hang on what the includes of
// pg_hba.conf decide: each one read is a kind of [Fed], by its directive and path.
var onIncludes = []string{"postgres/hba-trust", "postgres/hba-md5"}

// Fed counts, for each rule of feeds that ran, what it was given of each
// kind, and for each of onIncludes the includes that were read.
func Fed(sel Selection, answers Answers, t *Target) map[string]map[string]int {
	out := map[string]map[string]int{}
	for i := range rules {
		r := &rules[i]
		if !sel.Covers(r.Needs) || r.Input(t, answers) != "" {
			continue
		}
		if slices.Contains(onIncludes, r.Name) && len(t.Postgres.hbaWhole) > 0 {
			out[r.Name] = maps.Clone(t.Postgres.hbaWhole)
		}
		if feeds[r.Name] == nil {
			continue
		}
		out[r.Name] = map[string]int{}
		for kind, count := range feeds[r.Name] {
			if n := count(t, answers); n > 0 {
				out[r.Name][kind] = n
			}
		}
	}
	return out
}

// betweenInputs parts the inputs a rule misses in [NotReadRule.Needs].
const betweenInputs = "; "

// inputOf is the rule's Input: what the target lacks of what the table
// gives it, nil for a rule the table does not have.
func inputOf(name string) func(*Target, Answers) string {
	needs := inputs[name]
	if len(needs) == 0 {
		return nil
	}
	return func(t *Target, ans Answers) string {
		var missing []string
		for _, in := range needs {
			if what := in(t, ans); what != "" && !slices.Contains(missing, what) {
				missing = append(missing, what)
			}
		}
		return strings.Join(missing, betweenInputs)
	}
}

// A NotReadRule is a rule the selection covers and the target did not give
// all it reads: it found nothing in what it did not see.
type NotReadRule struct {
	Rule  string `json:"rule"`
	Needs string `json:"needs"`
}

// NotRead lists the rules a selection covers whose input neither the target
// nor the answers give, in registration order. A run that says only what it
// found would let each read as a clean bill.
func NotRead(sel Selection, answers Answers, t *Target) []NotReadRule {
	var out []NotReadRule
	for i := range rules {
		r := &rules[i]
		if !sel.Covers(r.Needs) {
			continue
		}
		needs := r.Input(t, answers)
		if part := inPart[r.Name]; needs == "" && part != nil {
			needs = part(t, answers)
		}
		if needs != "" {
			out = append(out, NotReadRule{Rule: r.Name, Needs: needs})
		}
	}
	return out
}

// Selected names the rules a selection covers, in registration order.
func Selected(sel Selection) []string {
	out := []string{}
	for i := range rules {
		if sel.Covers(rules[i].Needs) {
			out = append(out, rules[i].Name)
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
