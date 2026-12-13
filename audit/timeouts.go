package audit

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// How long a contender's HTTP server waits for a request: the next one on
// a connection left idle (Node's keepAliveTimeout, uvicorn's
// --timeout-keep-alive, Tomcat's keep-alive-timeout or the
// connection-timeout it follows, Kestrel's KeepAliveTimeout), and the
// request itself as it arrives (Node's headersTimeout and requestTimeout,
// Tomcat's connection-timeout, Kestrel's RequestHeadersTimeout).
//
// The idle timeout has a symptom the study's generator counts: a budget of
// connections too large for the rate leaves each idle for conns / rate
// seconds between two requests, and past the timeout the server ends every
// one of them — closed then counts nearly every request, which
// app/requests-per-connection would read as a limit of one request per
// connection. The read timeouts have none under that load: its requests
// arrive whole, in microseconds, and never meet a timeout of seconds. What
// they guard against is a client that sends slowly or not at all, so the
// rule on them is the one setting that removes the guard.

// idleSetting is how long a server keeps a connection idle, and the
// setting that raises it.
type idleSetting struct {
	server  string
	setting string // with its value, and where it comes from when read
	d       time.Duration
	fix     string
	match   func(t *Target) bool // the target shows this server; nil when nothing read can say
}

// idleDefaults are the idle timeouts the audit knows, each read in the
// server's own documentation, for a load whose server was not read. Go's
// net/http has none unless IdleTimeout or ReadTimeout is set.
var idleDefaults = []idleSetting{
	{server: "Node's http server", setting: "server.keepAliveTimeout 5s", d: nodeKeepAliveDefault, fix: "server.keepAliveTimeout"},
	{server: "uvicorn", setting: "--timeout-keep-alive 5", d: uvicornKeepAliveDflt, fix: "--timeout-keep-alive"},
	{server: "Apache httpd", setting: "KeepAliveTimeout 5", d: 5 * time.Second, fix: "KeepAliveTimeout"},
	{
		server: "Tomcat (Spring Boot's embedded server)", setting: "server.tomcat.connection-timeout 60s, which keep-alive-timeout follows",
		d: tomcatTimeoutDefault, fix: "server.tomcat.keep-alive-timeout",
	},
	{
		server: "nginx", setting: "keepalive_timeout 75s", d: 75 * time.Second, fix: "keepalive_timeout",
		match: func(t *Target) bool { return t.Proxy != nil && t.Proxy.Kind == "nginx" },
	},
	{
		server: "Sluice.go's httpstream", setting: "IdleTimeout 2m0s (the package's default)", d: 2 * time.Minute, fix: "IdleTimeout",
		match: func(t *Target) bool { return t.App != nil && t.App.httpstream() },
	},
	{server: "Kestrel", setting: "Kestrel:Limits:KeepAliveTimeout 2m10s", d: kestrelKeepAliveDflt, fix: "Kestrel:Limits:KeepAliveTimeout"},
}

// idleSettings are the idle timeouts of the stacks read, with a value and
// a limit: a timeout set to none explains nothing. A timeout set to an
// expression is not evaluated: it is returned apart, as unread, because the
// server it belongs to is the stack's, and the defaults of the others
// would say nothing of it.
func (st *Stack) idleSettings() (out []idleSetting, unread []string) {
	add := func(server, path string, o timeout, fix string) {
		switch {
		case !o.known:
			unread = append(unread, server+": "+o.String()+", "+o.in(path))
		case o.d > 0:
			out = append(out, idleSetting{server: server, setting: o.String() + ", " + o.where(path), d: o.d, fix: fix})
		}
	}
	for _, n := range st.Node {
		add("Node's http server", n.Path, n.keepAlive, "server.keepAliveTimeout")
	}
	for _, u := range st.Uvicorn {
		add("uvicorn", u.Path, u.idleTimeout(), "--timeout-keep-alive")
	}
	if s := st.Spring; s != nil {
		add("Tomcat (Spring Boot's embedded server)", s.Path, s.idleTimeout(), "server.tomcat.keep-alive-timeout")
	}
	if k := st.Kestrel; k != nil {
		add("Kestrel", k.Path, k.keepAlive, "Kestrel:Limits:KeepAliveTimeout")
	}
	return out, unread
}

// idleClosures is the idle gap of the load's connections, and the idle
// timeouts it passes when they explain the closures: most requests found
// their connection ended (each of the budget's carries one request every
// conns / rate seconds, the workers taking the jobs in turn), and the gap
// is past the timeout. The stack read says which timeout; without one,
// every default the gap passes is named, the proxy or the server read
// choosing when one of them fits. A stack whose timeout is an expression
// names no default: the closures are put on that timeout, unread.
func idleClosures(t *Target) (gap time.Duration, under []idleSetting, unread []string) {
	l := t.Load
	if l == nil || l.Rate <= 0 || l.Conns <= 0 {
		return 0, nil, nil
	}
	kept := l.Sent - l.Fresh()
	if kept <= 0 || l.Closed*2 < kept {
		return 0, nil, nil
	}
	gap = time.Duration(int64(l.Conns) * int64(time.Second) / int64(l.Rate))
	cands, unread := stackOf(t).idleSettings()
	if len(cands) == 0 && len(unread) == 0 {
		cands = idleDefaults
	}
	var shown []idleSetting
	for _, c := range cands {
		if c.d <= gap {
			under = append(under, c)
			if c.match != nil && c.match(t) {
				shown = append(shown, c)
			}
		}
	}
	if len(shown) > 0 {
		under = shown
	}
	return gap, under, unread
}

// guards are timeouts found wrong: what is said of each, and their settings.
type guards struct{ said, settings []string }

func (g *guards) add(setting, format string, args ...any) {
	g.said, g.settings = append(g.said, fmt.Sprintf(format, args...)), append(g.settings, setting)
}

// readGuards are the stack's timeouts on a request still arriving, or on
// the wait for the next one, set to no limit; and those set to an
// expression, which may be one.
func (st *Stack) readGuards() (off, unread guards) {
	judge := func(o timeout, isOff bool, path string) {
		switch {
		case o.set && !o.known:
			unread.add(o.setting, "%s, %s", o, o.in(path))
		case o.known && isOff && o.d == 0: // Node writes no limit 0
			off.add(o.setting, "%s 0 (no limit), %s", o.setting, o.in(path))
		case o.known && isOff:
			off.add(o.setting, "%s, %s", o, o.in(path))
		}
	}
	for _, n := range st.Node {
		for _, o := range []timeout{n.headers, n.request, n.keepAlive} {
			judge(o, o.d == 0, n.Path)
		}
		if !n.headers.set && n.requestOption && n.request.known && n.request.d == 0 {
			off.add("server.headersTimeout", "server.headersTimeout left out with requestTimeout 0 given to createServer, "+
				"whose default is the minimum of the two: 0 (no limit), in %s", n.Path)
		}
	}
	if s := st.Spring; s != nil {
		for _, key := range []string{"server.tomcat.connection-timeout", "server.tomcat.keep-alive-timeout"} {
			o := s.tomcatTimeout(key, timeout{})
			judge(o, o.d < 0, s.Path)
		}
	}
	if k := st.Kestrel; k != nil {
		for _, o := range []timeout{k.headers, k.keepAlive} {
			judge(o, o.d < 0, k.Path)
		}
	}
	return off, unread
}

// idleClosed is the one case of app/idle-timeout, whether the timeout that
// closes was read or not.
const idleClosed = "connections closed when idle"

func init() {
	Register(Rule{
		Name:  "app/idle-timeout",
		Needs: Selection{Components: {"app"}, Goals: {"performance"}, Sources: {"logs"}},
		Doc:   "https://www.rfc-editor.org/rfc/rfc9112#section-9.5",
		Check: func(t *Target, _ Answers) []Finding {
			gap, under, unread := idleClosures(t)
			l := t.Load
			if len(under) == 0 && len(unread) > 0 {
				return []Finding{{
					Case: idleClosed,
					Current: fmt.Sprintf("the server ended %d of the connections kept for %d requests (%s): each of the %d "+
						"connections waits %s between two requests at %d a second, and the idle timeout that may end them "+
						"is not read (%s)", l.Closed, l.Sent-l.Fresh(), l.Path, l.Conns, gap, l.Rate, strings.Join(unread, "; ")),
					Proposed: "give the timeout as a number, or compare it with the gap by hand",
					Verdict:  VerdictUndetermined,
					Why: "an idle timeout under the gap ends every connection between two requests, and the " +
						"closures are then no limit of requests per connection; the audit does not evaluate an expression",
				}}
			}
			if len(under) == 0 {
				return nil
			}
			var names, fixes []string
			least := under[0].d
			for _, s := range under {
				names = append(names, s.server+" ("+s.setting+")")
				if !slices.Contains(fixes, s.fix) {
					fixes = append(fixes, s.fix)
				}
				least = min(least, s.d)
			}
			above := gap.Truncate(time.Second) + time.Second
			return []Finding{{
				Case: idleClosed,
				Current: fmt.Sprintf("the server ended %d of the connections kept for %d requests (%s): each of the %d "+
					"connections waits %s between two requests at %d a second, past the idle timeout of %s",
					l.Closed, l.Sent-l.Fresh(), l.Path, l.Conns, gap, l.Rate, strings.Join(names, ", or ")),
				Proposed: fmt.Sprintf("%s above %s; or a budget below %d connections at %d requests a second",
					strings.Join(fixes, " or "), above, int64(least)*int64(l.Rate)/int64(time.Second), l.Rate),
				Why: "the server closes a connection left idle past the timeout: the next request on it opens " +
					"another, a TCP handshake and a TLS one before it is sent, or fails with a reset when the close " +
					"crosses it. Every request then pays it, and the latencies published are the handshakes'; " +
					"the closures are no limit of requests per connection",
			}}
		},
	})

	Register(Rule{
		Name:  "app/read-timeouts",
		Needs: Selection{Components: {"app"}, Goals: {"security"}, Sources: {"config"}},
		Doc:   "https://nodejs.org/api/http.html#serverheaderstimeout",
		Check: func(t *Target, _ Answers) []Finding {
			off, unread := stackOf(t).readGuards()
			var out []Finding
			if len(unread.said) > 0 {
				out = append(out, Finding{
					Case:     "a timeout not read",
					Names:    unread.settings,
					Current:  strings.Join(unread.said, "; "),
					Proposed: "give each timeout as a number, or check by hand that it is one above zero",
					Verdict:  VerdictUndetermined,
					Why: "the audit does not evaluate an expression: one that gives no limit leaves a slow or " +
						"silent client holding its connection for as long as it likes",
				})
			}
			if len(off.said) == 0 {
				return out
			}
			return append([]Finding{{
				Case:    "no limit",
				Names:   off.settings,
				Current: strings.Join(off.said, "; "),
				Proposed: "each left at its default (Node: headersTimeout 60 s, requestTimeout 300 s, keepAliveTimeout 5 s; " +
					"Tomcat: connection-timeout 60 s; Kestrel: RequestHeadersTimeout 30 s, KeepAliveTimeout 130 s), " +
					"or set to a number of seconds",
				Why: "a client that sends its request a byte at a time, or opens a connection and sends nothing, " +
					"holds the connection for as long as it likes: a few hundred such clients hold every connection " +
					"the server accepts, and the others wait or are refused. A load of whole requests never shows " +
					"it; the guard is the timeout, and nothing stands in for it unless a proxy in front buffers the request",
			}}, out...)
		},
	})
}
