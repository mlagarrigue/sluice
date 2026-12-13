package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The settings a contender's stack starts with, read from the file that
// holds them, each kind recognised by its content: a Spring Boot
// application.properties (or the SPRING_ and SERVER_ variables of its
// environment, the same keys relaxed), the command line that starts
// uvicorn, a Node server's source, an ASP.NET Core appsettings.json with
// its Kestrel limits and the Npgsql connection string in it. A setting
// left out is the stack's default, which the rules below name with the
// place it is documented.

// Stack is the settings files read, by kind. Several files of one Spring
// Boot or ASP.NET Core application are one configuration, each over those
// given before it, as a profile's file or an environment's is over the
// first; each Node source and each uvicorn command line is a server.
type Stack struct {
	Spring  *springConfig
	Uvicorn []*uvicornConfig
	Node    []*nodeConfig
	Kestrel *kestrelConfig
	Npgsql  []*npgsqlConfig // every Npgsql connection string, by name
}

// timeout is a delay a stack's server keeps: how long it waits for a
// request to arrive, or for the next one on an idle connection.
type timeout struct {
	setting string        // as the file names it
	d       time.Duration // negative: no limit
	set     bool          // the file sets it; false is the stack's default
	known   bool          // d was read; false for an expression the audit does not evaluate
	path    string        // the file that sets it, empty for a server of one file
}

// in is the file that sets a timeout, path being the files of its server.
func (o timeout) in(path string) string {
	if o.path != "" {
		path = o.path
	}
	return "in " + path
}

// where says where a timeout's value comes from, path being the files of
// its server.
func (o timeout) where(path string) string {
	switch {
	case o.set:
		return o.in(path)
	case strings.Contains(path, ", "):
		return "the default, " + path + " leave it out"
	}
	return "the default, " + path + " leaves it out"
}

// String is the timeout as a person reads it.
func (o timeout) String() string {
	switch {
	case !o.known:
		return o.setting + " set to an expression"
	case o.d < 0:
		return o.setting + " with no limit"
	}
	return o.setting + " " + o.d.String()
}

func defaultTimeout(setting string, d time.Duration) timeout {
	return timeout{setting: setting, d: d, known: true}
}

type springConfig struct {
	Path  string                // the files, in the order given
	props map[string]springProp // by canonical key
}

// springProp is a property's value, and the file that gives it.
type springProp struct{ value, path string }

// springKey is Spring Boot's relaxed binding reduced to one form: case,
// dots, dashes and underscores dropped, so that server.tomcat.threads.max
// and SERVER_TOMCAT_THREADS_MAX are one key.
func springKey(k string) string {
	return strings.NewReplacer(".", "", "-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(k)))
}

func (s *springConfig) get(key string) (string, bool) {
	p, ok := s.props[springKey(key)]
	return p.value, ok
}

type uvicornConfig struct {
	Path  string
	flags map[string]string // --name → value, "" for a switch
}

// kestrelConfig is the Kestrel:Limits section of an appsettings.json,
// which ASP.NET Core binds onto KestrelServerOptions.
type kestrelConfig struct {
	Path      string
	keepAlive timeout // Limits.KeepAliveTimeout, 130 s
	headers   timeout // Limits.RequestHeadersTimeout, 30 s
}

// The defaults, each from the server's own documentation: Node's
// http.Server, Tomcat's HTTP connector (connectionTimeout, which
// keepAliveTimeout follows when it is not set), Kestrel's
// KestrelServerLimits, uvicorn's settings.
const (
	nodeKeepAliveDefault  = 5 * time.Second
	nodeHeadersDefault    = 60 * time.Second
	nodeRequestDefault    = 300 * time.Second
	tomcatTimeoutDefault  = 60 * time.Second
	kestrelKeepAliveDflt  = 130 * time.Second
	kestrelHeadersDefault = 30 * time.Second
	uvicornKeepAliveDflt  = 5 * time.Second
)

// openStack reads every file named, comma-separated, in that order.
func openStack(paths string) (*Stack, error) {
	st := &Stack{}
	var dotnet dotnetConfig
	for _, path := range strings.Split(paths, ",") {
		path = strings.TrimSpace(path)
		b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the caller's
		if err != nil {
			return nil, err
		}
		text := string(b)
		switch ext := strings.ToLower(filepath.Ext(path)); {
		case ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".ts":
			n, err := parseNode(path, text)
			if err != nil {
				return nil, err
			}
			st.Node = append(st.Node, n)
		case ext == ".json":
			if err := dotnet.add(path, b); err != nil {
				return nil, err
			}
		case uvicornLine.MatchString(text):
			st.Uvicorn = append(st.Uvicorn, parseUvicorn(path, text))
		case springLine.MatchString(text):
			if st.Spring == nil {
				st.Spring = &springConfig{props: map[string]springProp{}}
			}
			st.Spring.add(path, text)
		default:
			return nil, fmt.Errorf("%s: not a stack's settings this audit reads: want application.properties, "+
				"the command line that starts uvicorn, a Node server's source or an appsettings.json", path)
		}
	}
	if len(dotnet.paths) > 0 {
		st.Kestrel, st.Npgsql = dotnet.kestrel(), dotnet.npgsqls()
	}
	return st, nil
}

var (
	uvicornLine = regexp.MustCompile(`(?m)^\s*(\S*/)?(uvicorn|python3?\s+-m\s+uvicorn)\s`)
	springLine  = regexp.MustCompile(`(?mi)^\s*(spring|server)[._]`)
)

// add reads one file over those before it. A key ends at the first '=', ':'
// or blank, and blanks may stand around the one that parts it from its value
// (Spring Boot's OriginTrackedPropertiesLoader).
func (s *springConfig) add(path, text string) {
	if s.Path != "" {
		s.Path += ", "
	}
	s.Path += path
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		const blanks = " \t\f"
		end := strings.IndexAny(line, "=:"+blanks)
		if end < 0 {
			continue
		}
		value := strings.TrimLeft(line[end:], blanks)
		if value[0] == '=' || value[0] == ':' {
			value = value[1:]
		}
		s.props[springKey(line[:end])] = springProp{strings.TrimSpace(value), path}
	}
}

// enabled reads a property that is true or false as Spring does
// (StringToBooleanConverter), false when it is left out; known is false for
// a value the audit does not evaluate, a placeholder.
func (s *springConfig) enabled(key string) (on, known bool) {
	v, _ := s.get(key)
	switch strings.ToLower(v) {
	case "true", "on", "yes", "1":
		return true, true
	case "", "false", "off", "no", "0":
		return false, true
	}
	return false, false
}

// idleTimeout is --timeout-keep-alive, in seconds.
func (u *uvicornConfig) idleTimeout() timeout {
	v, set := u.flags["--timeout-keep-alive"]
	if !set {
		return defaultTimeout("--timeout-keep-alive", uvicornKeepAliveDflt)
	}
	f, err := strconv.ParseFloat(v, 64)
	return timeout{setting: "--timeout-keep-alive", d: time.Duration(f * float64(time.Second)), set: true, known: err == nil}
}

func parseUvicorn(path, text string) *uvicornConfig {
	u := &uvicornConfig{Path: path, flags: map[string]string{}}
	f := strings.Fields(text[uvicornLine.FindStringIndex(text)[0]:])
	for i := 0; i < len(f); i++ {
		if !strings.HasPrefix(f[i], "--") {
			continue
		}
		name, value, ok := strings.Cut(f[i], "=")
		if !ok && i+1 < len(f) && !strings.HasPrefix(f[i+1], "-") {
			value = f[i+1]
			i++
		}
		u.flags[name] = value
	}
	return u
}

// springDuration reads a Spring Boot Duration: a number of milliseconds
// (the unit of the server.tomcat timeouts), a number with its unit (20s,
// 500ms, 1d) or ISO-8601 (PT20S). -1 is no limit.
func springDuration(v string) (time.Duration, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.Duration(n) * time.Millisecond, true
	}
	if iso, ok := strings.CutPrefix(strings.TrimPrefix(v, "-"), "pt"); ok {
		d, err := time.ParseDuration(iso)
		if strings.HasPrefix(v, "-") {
			d = -d
		}
		return d, err == nil
	}
	if days, ok := strings.CutSuffix(v, "d"); ok {
		n, err := strconv.ParseInt(days, 10, 64)
		return time.Duration(n) * 24 * time.Hour, err == nil
	}
	d, err := time.ParseDuration(v)
	return d, err == nil
}

// tomcatTimeout is a server.tomcat timeout of a Spring Boot application,
// its default when the file leaves it out.
func (s *springConfig) tomcatTimeout(key string, def timeout) timeout {
	v, set := s.get(key)
	if !set {
		return def
	}
	d, ok := springDuration(v)
	return timeout{setting: key, d: d, set: true, known: ok, path: s.props[springKey(key)].path}
}

// idleTimeout is how long Tomcat keeps a connection idle between two
// requests: keep-alive-timeout, or connection-timeout when it is left out
// (the connector's keepAliveTimeout "is to use the value that has been
// set for the connectionTimeout attribute").
func (s *springConfig) idleTimeout() timeout {
	conn := s.tomcatTimeout("server.tomcat.connection-timeout",
		defaultTimeout("server.tomcat.connection-timeout", tomcatTimeoutDefault))
	return s.tomcatTimeout("server.tomcat.keep-alive-timeout", conn)
}

// timeSpan reads a .NET TimeSpan as configuration binds it:
// [-][d.]hh:mm:ss[.fffffff], or a whole number of days.
func timeSpan(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	neg := strings.HasPrefix(v, "-")
	v = strings.TrimPrefix(v, "-")
	parts := strings.Split(v, ":")
	var days int64
	if len(parts) == 1 {
		n, err := strconv.ParseInt(v, 10, 64)
		return time.Duration(n) * 24 * time.Hour, err == nil
	}
	if len(parts) > 3 {
		return 0, false
	}
	if d, h, ok := strings.Cut(parts[0], "."); ok {
		n, err := strconv.ParseInt(d, 10, 64)
		if err != nil {
			return 0, false
		}
		days, parts[0] = n, h
	}
	units := []time.Duration{time.Hour, time.Minute, time.Second}
	d := time.Duration(days) * 24 * time.Hour
	for i, p := range parts {
		f, err := strconv.ParseFloat(p, 64)
		if err != nil || f < 0 {
			return 0, false
		}
		d += time.Duration(f * float64(units[i]))
	}
	if neg {
		d = -d
	}
	return d, true
}

// init registers the rules on the ceilings a stack keeps by default,
// in this order: Tomcat's threads, its connections and HikariCP's pool,
// uvicorn's settings, Node's keep-alive and node-postgres's pool, Npgsql's
// pool. Each is one call, read on its own.
func init() {
	Register(Rule{
		Name:  "app/tomcat-threads",
		Needs: Selection{Components: {"app"}, Goals: {"performance"}, Sources: {"config"}},
		Doc:   "https://docs.spring.io/spring-boot/appendix/application-properties/index.html#appendix.application-properties.server",
		Check: func(t *Target, _ Answers) []Finding {
			s := stackOf(t).Spring
			if s == nil {
				return nil
			}
			var out []Finding
			if on, known := s.enabled("spring.threads.virtual.enabled"); !on {
				if _, set := s.get("server.tomcat.threads.max"); !set {
					f := Finding{
						Case:    "the default threads",
						Current: "server.tomcat.threads.max left at 200 and virtual threads off, in " + s.Path,
						Proposed: "spring.threads.virtual.enabled=true (Spring Boot 3.2 and later, Java 21), " +
							"or server.tomcat.threads.max set from the requests in flight the load holds",
						Why: "Spring MVC holds a worker thread for the whole of a request, its wait on the " +
							"database included: past 200 requests in flight the others queue in Tomcat " +
							"before any code runs, a wait the server's own timings never show",
					}
					if !known {
						v, _ := s.get("spring.threads.virtual.enabled")
						f.Case, f.Verdict = "the default threads, unless they are virtual", VerdictUndetermined
						f.Current = "server.tomcat.threads.max left at 200 and spring.threads.virtual.enabled set to " + v +
							", which the audit does not evaluate, in " + s.Path
					}
					out = append(out, f)
				}
			}
			if _, set := s.get("server.tomcat.max-connections"); !set && t.Load != nil && t.Load.Conns > 8192 {
				out = append(out, Finding{
					Case: "the default connections",
					Current: fmt.Sprintf("server.tomcat.max-connections left at 8192 in %s, under a load of %d connections (%s)",
						s.Path, t.Load.Conns, t.Load.Path),
					Proposed: "server.tomcat.max-connections above the connections the load keeps open",
					Why: "past it Tomcat accepts no connection more: the next ones wait in the kernel's " +
						"accept queue (server.tomcat.accept-count, 100) and are refused once it is full",
				})
			}
			if _, set := s.get("spring.datasource.hikari.maximum-pool-size"); !set {
				out = append(out, Finding{
					Case:     "the default pool",
					Current:  "spring.datasource.hikari.maximum-pool-size left at HikariCP's 10, in " + s.Path,
					Proposed: "spring.datasource.hikari.maximum-pool-size set from the database's cores and max_connections",
					Why: "ten connections serve the requests in flight ten at a time: the others wait " +
						"for one (connectionTimeout, 30 s) while the database has cores to spare",
				})
			}
			return out
		},
	})

	Register(Rule{
		Name:  "app/uvicorn-defaults",
		Needs: Selection{Components: {"app"}, Goals: {"performance"}, Sources: {"config"}},
		Doc:   "https://uvicorn.dev/settings/",
		Check: func(t *Target, _ Answers) []Finding {
			var out []Finding
			for _, u := range stackOf(t).Uvicorn {
				out = append(out, u.defaults()...)
			}
			return out
		},
	})

	Register(Rule{
		Name:  "app/node-defaults",
		Needs: Selection{Components: {"app"}, Goals: {"performance"}, Sources: {"config"}},
		Doc:   "https://nodejs.org/api/http.html#serverkeepalivetimeout",
		Check: func(t *Target, _ Answers) []Finding {
			var out []Finding
			for _, n := range stackOf(t).Node {
				out = append(out, n.defaults()...)
			}
			return out
		},
	})

	Register(Rule{
		Name:  "app/npgsql-pool",
		Needs: Selection{Components: {"app"}, Goals: {"reliability"}, Sources: {"config"}},
		Doc:   "https://www.npgsql.org/doc/connection-string-parameters.html#pooling",
		Check: func(t *Target, _ Answers) []Finding {
			var out []Finding
			for _, n := range stackOf(t).Npgsql {
				if n.maxPool != "" {
					continue
				}
				current := "Maximum Pool Size left at Npgsql's 100, in " + n.Path
				if t.Postgres != nil {
					if limit, ok := t.Postgres.integer("max_connections"); ok {
						current += ", against max_connections " + strconv.FormatInt(limit, 10)
						if limit > 100 {
							continue
						}
					}
				}
				f := Finding{
					Case:     "the default pool",
					Names:    []string{n.Name},
					Current:  current + " (connection string " + strconv.Quote(n.Name) + ")",
					Proposed: "Maximum Pool Size in the connection string, below max_connections divided by the server's processes",
					Why: "the pool grows to 100 connections under load: one process can then take every slot " +
						"of a server at 100, and the next connection is refused (\"too many clients\")",
				}
				if !n.sure {
					f.Case, f.Verdict = "the default pool, if Npgsql reads the string", VerdictUndetermined
					f.Why += "; " + n.others + " the same keys, and the string does not say which driver reads it"
				}
				out = append(out, f)
			}
			return out
		},
	})
}

// stackOf is the target's stack settings, empty when none was read.
func stackOf(t *Target) *Stack {
	if t.Stack == nil {
		return &Stack{}
	}
	return t.Stack
}

// defaults are the settings a uvicorn command line leaves out.
func (u *uvicornConfig) defaults() []Finding {
	var out []Finding
	if _, set := u.flags["--timeout-keep-alive"]; !set {
		out = append(out, Finding{
			Case:     "the default keep-alive",
			Current:  "--timeout-keep-alive left at 5 seconds, in " + u.Path,
			Proposed: "--timeout-keep-alive above the longest pause of the clients, and above a proxy's own keep-alive towards it",
			Why: "uvicorn closes a connection idle for 5 s: a client that pauses longer, or a " +
				"proxy that keeps its connections for 60 s, sends its next request on a closed " +
				"one and pays a new handshake, or an error when the close crosses it",
		})
	}
	_, off := u.flags["--no-access-log"]
	if _, logging := u.flags["--access-log"]; logging || !off {
		out = append(out, Finding{
			Case:     "the access log on",
			Current:  "the access log on (no --no-access-log), in " + u.Path,
			Proposed: "--no-access-log, and the access log taken at a proxy if it is needed",
			Why: "uvicorn writes a line for every request from the event loop that serves them: " +
				"the formatting and the write are taken from the requests, see app/access-log",
		})
	}
	if _, set := u.flags["--workers"]; !set {
		out = append(out, Finding{
			Case:     "one worker",
			Current:  "--workers left at 1 (or $WEB_CONCURRENCY), in " + u.Path,
			Proposed: "--workers set to the cores the server is given",
			Why: "one uvicorn process runs its event loop on one core: the others the server " +
				"is given stay idle, whatever the load",
		})
	}
	return out
}
