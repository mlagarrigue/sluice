package audit

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The reverse proxy in front of the application, read from its saved
// configuration: nginx.conf or haproxy.cfg, told apart by what they hold.
// What the audit asks of it is what a streamed, batched response needs on
// its way out — a connection to the application kept between requests,
// the response passed on as it comes — and what any proxy owes the
// application behind it: bounded waits, a modern TLS, the client's address.

// Proxy is one proxy's configuration as read.
type Proxy struct {
	Path    string
	Kind    string // "nginx", "haproxy", "caddy" or "envoy"
	Version string // "1.26.1", empty when none was given
	// Nginx is the configuration's tree, its root the main context.
	Nginx *ngxBlock
	// HAProxy is the configuration's sections in file order.
	HAProxy []haSection
	// JSON is Caddy's or Envoy's configuration, decoded.
	JSON map[string]any
	// Unread are the files an nginx configuration includes, which the audit
	// does not open: "include path (line n)".
	Unread []string
	unread []ngxUnread // the same, with where each stands
}

// unreadIn returns the files not read that may hold a directive of one of
// these contexts: an include of a stream block adds nothing to the http
// block.
func (p *Proxy) unreadIn(contexts ...string) []string {
	var out []string
	for _, u := range p.unread {
		if u.holds(contexts) {
			out = append(out, u.text)
		}
	}
	return out
}

// ngxBlock is one nginx directive: its name, its arguments, the line it
// starts on, and the directives of its block when it has one.
type ngxBlock struct {
	Name   string
	Args   []string
	Line   int
	Parent *ngxBlock
	Kids   []*ngxBlock

	named map[string][]*ngxBlock // Kids by name, once own has been asked
	at    string                 // what place answers, once asked
}

// haSection is one HAProxy section: global, defaults, frontend, backend or
// listen, its name, and its lines split into words.
type haSection struct {
	Kind  string
	Name  string
	Line  int
	Lines [][]string
}

func parseProxy(text, version string) (*Proxy, error) {
	p := &Proxy{Version: proxyVersion(version)}
	dump, isDump, err := nginxDump(text)
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(strings.TrimSpace(text), "{") && !strings.Contains(text, ";"):
		kind, doc, err := parseProxyJSON(text)
		if err != nil {
			return nil, err
		}
		p.Kind, p.JSON = kind, doc
	case isDump:
		err = p.nginx(text, dump)
	case haproxyText(text):
		p.Kind, p.HAProxy = "haproxy", parseHAProxy(text)
	case strings.Contains(text, "{") && strings.Contains(text, ";"):
		err = p.nginx(text, nil)
	default:
		err = errors.New("neither an nginx, an HAProxy, a Caddy (JSON) nor an Envoy (JSON) configuration")
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// nginx reads an nginx configuration into p.
func (p *Proxy) nginx(text string, dump *ngxDump) (err error) {
	p.Kind = "nginx"
	p.Nginx, p.unread, err = parseNginx(text, dump)
	for _, u := range p.unread {
		p.Unread = append(p.Unread, u.text)
	}
	return err
}

// proxyVersion reads "nginx version: nginx/1.26.1" or "HAProxy version
// 2.8.5-1 2023/12/09": the first word that starts with a digit, after a
// slash when there is one.
func proxyVersion(s string) string {
	for f := range strings.FieldsSeq(s) {
		if _, after, ok := strings.Cut(f, "/"); ok {
			f = after
		}
		if f != "" && f[0] >= '0' && f[0] <= '9' {
			v, _, _ := strings.Cut(f, "-")
			return v
		}
	}
	return ""
}

// haproxyText says whether the text holds a section of HAProxy's: a keyword
// in column 0 on a line that nginx's syntax would not end with ';' or '{'
// (nginx's "listen 80;" starts like HAProxy's "listen web").
func haproxyText(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		code, _, _ := strings.Cut(line, "#")
		code = strings.TrimSpace(code)
		if strings.HasSuffix(code, ";") || strings.HasSuffix(code, "{") {
			continue
		}
		if f := strings.Fields(line); len(f) > 0 && line[0] != ' ' && line[0] != '\t' {
			switch f[0] {
			case "global", "defaults", "frontend", "backend", "listen":
				return true
			}
		}
	}
	return false
}

// ngxParser reads one file, or a dump's files into one another.
type ngxParser struct {
	dump        *ngxDump        // nil for a file read alone
	open        []string        // the dump's files being read, each included by the one before
	read        map[string]bool // the dump's files read at least once
	opens, size int             // the files read and their bytes, a file counted each time
	masks       int             // what maxNginxMasks bounds
	depth       int             // the blocks open
}

// parse reads nginx's syntax into root: directives ended by ';', blocks in
// braces, '#' comments where a word would start. first is the line text
// starts on.
func (p *ngxParser) parse(text string, first int, root *ngxBlock) error {
	cur := root
	var words []string
	line, start := first, 0
	for i := 0; i < len(text); {
		c := text[i]
		switch c {
		case '\n':
			line++
			i++
		case ' ', '\t', '\r':
			i++
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case ';', '{':
			i++
			if len(words) == 0 {
				return fmt.Errorf("line %d: %q with no directive", line, c)
			}
			b := &ngxBlock{Name: words[0], Args: words[1:], Line: start, Parent: cur}
			words = nil
			if c == ';' && b.Name == "include" {
				read, err := p.include(b, cur)
				if err != nil {
					return fmt.Errorf("line %d: %w", start, err)
				}
				if read {
					continue
				}
			}
			cur.Kids = append(cur.Kids, b)
			if c == '{' {
				p.depth++
				if p.depth > maxNginxDepth {
					return fmt.Errorf("line %d: more than %d blocks one in another", start, maxNginxDepth)
				}
				cur = b
			}
		case '}':
			i++
			if cur == root || len(words) > 0 {
				return fmt.Errorf("line %d: an unbalanced '}'", line)
			}
			cur = cur.Parent
			p.depth--
		default:
			word, n, closed := ngxWord(text[i:])
			if !closed {
				return fmt.Errorf("line %d: a quote never closed", line)
			}
			if len(words) == 0 {
				start = line
			}
			words = append(words, word)
			line += strings.Count(text[i:i+n], "\n")
			i += n
		}
	}
	switch {
	case len(words) > 0:
		return fmt.Errorf("line %d: the directive %q never ends", start, words[0])
	case cur != root:
		return fmt.Errorf("the block %q of line %d is never closed", cur.Name, cur.Line)
	}
	return nil
}

// ngxWord reads the word s starts with as nginx's ngx_conf_read_token does,
// and how many bytes it takes. A quote opens a string only where the word
// starts; elsewhere a word runs to a space, a ';' or a '{', the one of
// "${name}" aside, and any other character is its own. closed is false for
// a string that does not end.
func ngxWord(s string) (word string, n int, closed bool) {
	quote := byte(0)
	if s[0] == '"' || s[0] == '\'' {
		quote, n = s[0], 1
	}
	var b strings.Builder
	for ; n < len(s); n++ {
		c := s[n]
		switch {
		case c == '\\' && n+1 < len(s):
			n++
			b.WriteString(ngxEscape(s[n]))
		case quote != 0 && c == quote:
			return b.String(), n + 1, true
		case quote == 0 && (strings.IndexByte(" \t\r\n;", c) >= 0 || c == '{' && s[n-1] != '$'):
			return b.String(), n, true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), n, quote == 0
}

// ngxEscape is what a backslash before c stands for in a word.
func ngxEscape(c byte) string {
	switch c {
	case '"', '\'', '\\':
		return string(c)
	case 't':
		return "\t"
	case 'r':
		return "\r"
	case 'n':
		return "\n"
	}
	return `\` + string(c)
}

// all returns every directive named name in the tree under b, in order.
func (b *ngxBlock) all(name string) []*ngxBlock {
	var out []*ngxBlock
	for _, k := range b.Kids {
		if k.Name == name {
			out = append(out, k)
		}
		out = append(out, k.all(name)...)
	}
	return out
}

// http returns every directive named name that an HTTP server may use, in
// order: a stream block proxies connections, not requests, and its upstream
// and proxy_pass are another module's; a mail block takes neither. In a file
// saved without the block that includes it, a stream's proxy_pass is the one
// that stands in a server, where HTTP wants a location, or goes to a bare
// name, with neither a scheme nor a variable.
func (b *ngxBlock) http(name string) []*ngxBlock {
	var out []*ngxBlock
	for _, k := range b.Kids {
		if k.Name == "stream" {
			continue
		}
		stream := k.Name == "proxy_pass" && (b.Name == "server" || !slices.ContainsFunc(k.Args, func(a string) bool {
			return strings.Contains(a, "://") || strings.Contains(a, "$")
		}))
		if k.Name == name && !stream {
			out = append(out, k)
		}
		out = append(out, k.http(name)...)
	}
	return out
}

// own returns the directives named name directly in b, whose file is read:
// each server of a block asks it of the whole block.
func (b *ngxBlock) own(name string) []*ngxBlock {
	if b.named == nil {
		b.named = map[string][]*ngxBlock{}
		for _, k := range b.Kids {
			b.named[k.Name] = append(b.named[k.Name], k)
		}
	}
	return b.named[name]
}

// inherited returns the directives named name in effect in b: its own, or
// the nearest enclosing block's — nginx's rule for every proxy_ and ssl_
// directive, proxy_set_header included, whose list a level replaces whole.
// They are sure when no include left unread stands in a block nearer to b,
// where the same directive would take their place.
func (b *ngxBlock) inherited(name string) (found []*ngxBlock, sure bool) {
	sure = true
	for c := b; c != nil; c = c.Parent {
		if d := c.own(name); len(d) > 0 {
			return d, sure
		}
		sure = sure && !slices.ContainsFunc(c.own("include"), unreadInclude)
	}
	return nil, sure
}

// header returns the value proxy_set_header gives a header in b, whether
// it is set, and whether that value is sure, as inherited says it.
func (b *ngxBlock) header(name string) (value string, set, sure bool) {
	found, sure := b.inherited("proxy_set_header")
	for _, d := range found {
		if len(d.Args) >= 2 && strings.EqualFold(d.Args[0], name) {
			return d.Args[1], true, sure
		}
	}
	return "", false, sure
}

func parseHAProxy(text string) []haSection {
	var out []haSection
	for n, line := range strings.Split(text, "\n") {
		if c := strings.IndexByte(line, '#'); c >= 0 {
			line = line[:c]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "global", "defaults", "frontend", "backend", "listen":
			if line[0] != ' ' && line[0] != '\t' {
				s := haSection{Kind: f[0], Line: n + 1}
				if len(f) > 1 {
					s.Name = f[1]
				}
				out = append(out, s)
				continue
			}
		}
		if len(out) > 0 {
			out[len(out)-1].Lines = append(out[len(out)-1].Lines, f)
		}
	}
	return out
}

// has says whether a section, or the defaults section before it, holds a
// line starting with words. A "no option" line in the section itself
// cancels the defaults'.
func (p *Proxy) has(i int, words ...string) bool {
	match := func(s haSection) (found, cancelled bool) {
		for _, l := range s.Lines {
			if len(l) > len(words) && l[0] == "no" && slices.Equal(l[1:1+len(words)], words) {
				cancelled = true
			}
			if len(l) >= len(words) && slices.Equal(l[:len(words)], words) {
				found = true
			}
		}
		return found, cancelled
	}
	found, cancelled := match(p.HAProxy[i])
	if found || cancelled {
		return found
	}
	for j := i - 1; j >= 0; j-- {
		if p.HAProxy[j].Kind == "defaults" {
			f, _ := match(p.HAProxy[j])
			return f
		}
	}
	return false
}

func (s haSection) label() string { return strings.TrimSpace(s.Kind + " " + s.Name) }

// httpMode says whether a section proxies HTTP: mode http in it or in the
// defaults before it.
func (p *Proxy) httpMode(i int) bool { return p.has(i, "mode", "http") }

const (
	haproxyDoc = "https://docs.haproxy.org/3.2/configuration.html"
	nginxProxy = "https://nginx.org/en/docs/http/ngx_http_proxy_module.html"
)

// seen is what a rule found wrong: what the configuration sets, and what is
// missing from it. With a file it includes left unread, what is missing may
// be in that file, and is undetermined; so is, always, what hangs on a
// variable, whose value no file gives.
type seen struct {
	set      []string
	absent   []string
	variable []string
	// release is what a release of nginx before another one is wrong to leave
	// out, when the configuration came without its release.
	release []string
	// websocket are the proxy_pass that forward a client's Upgrade header
	// with a Connection header of a variable: a sound WebSocket proxy, whose
	// requests that ask no upgrade may close their connection all the same.
	websocket []string
	// names gives what each of them is about: a location, an upstream, a host.
	names proxyNames
}

// proxyNames is what each thing said of a configuration is about. A file
// included in several places says it of each.
type proxyNames map[string][]string

// of gathers the names of what is said.
func (n proxyNames) of(said []string) []string {
	var out []string
	for _, what := range said {
		out = append(out, n[what]...)
	}
	return out
}

// add puts what under set when the configuration sets it for sure, under
// absent otherwise, once: a file included in several places is read in each.
func (s *seen) add(sure bool, what string) {
	list := &s.absent
	if sure {
		list = &s.set
	}
	if !slices.Contains(*list, what) {
		*list = append(*list, what)
	}
}

// naming keeps the names of what, a thing found, and returns it.
func (s *seen) naming(what string, names ...string) string {
	if s.names == nil {
		s.names = proxyNames{}
	}
	for _, name := range names {
		if !slices.Contains(s.names[what], name) {
			s.names[what] = append(s.names[what], name)
		}
	}
	return what
}

// maxPlace bounds the name of a place, which each directive there repeats.
const maxPlace = 1000

// place names where a directive of b stands: its server, by its names or, when
// it has none, by what it listens on, and its locations; or the context above
// the servers.
func (b *ngxBlock) place() string {
	if b.at != "" {
		return b.at
	}
	at := b.Name
	switch b.Name {
	case "location", "if", "limit_except":
		at = strings.TrimSpace(b.Parent.place() + " " + strings.Join(append([]string{b.Name}, b.Args...), " "))
	case "server":
		var names, listens []string
		for _, d := range b.own("server_name") {
			names = append(names, d.Args...)
		}
		for _, d := range b.own("listen") {
			listens = append(listens, d.Args[:min(1, len(d.Args))]...)
		}
		names = slices.DeleteFunc(named(names), func(n string) bool { return n == "_" }) // no name
		if len(names) == 0 {
			names = named(listens)
		}
		at = strings.Join(append([]string{"server"}, names...), " ")
	}
	b.at = at[:min(len(at), maxPlace)]
	return b.at
}

// split returns what is wrong and what may be: what is missing is wrong when
// every file that may hold an HTTP directive was read.
func (p *Proxy) split(s seen) (wrong, maybe []string) {
	if len(p.unreadIn("http")) == 0 {
		return append(s.set, s.absent...), s.variable
	}
	return s.set, append(s.absent, s.variable...)
}

// unsure is the finding of a rule that cannot conclude: what it did not see,
// and the files that may hold it, or the variable it hangs on when every
// file was read.
func (p *Proxy) unsure(what string, contexts ...string) Finding {
	unread := p.unreadIn(contexts...)
	if len(unread) == 0 {
		return Finding{
			Case:    "a variable not known",
			Current: what + " in " + p.Path,
			Proposed: "check by hand each value the variable takes: for an address, an upstream block with keepalive; " +
				"for the Connection header, anything but close",
			Verdict: VerdictUndetermined,
			Why: "the variable is given its value for each request: the audit does not know which address, " +
				"or which upstream block, the connection goes to, nor whether it is closed after the request",
		}
	}
	return Finding{
		Case:     "a file not read",
		Current:  what + " in " + p.Path + ", without what the audit did not read: " + strings.Join(unread, ", "),
		Proposed: "give the audit the whole configuration (nginx -T prints it with every include)",
		Verdict:  VerdictUndetermined,
		Why: "a directive in a file not read may be the one this rule looks for: a report " +
			"silent about it reads as a configuration that has none",
	}
}

// init registers the proxy rules, in this order: the connections to the
// application kept alive, the response passed on as it comes, the waits
// bounded, then what the proxy owes the application and its clients — a
// modern TLS and the client's address. Each is one call, read on its own.
func init() {
	// contexts are the blocks of an nginx configuration the rule reads, none
	// for a rule that reads HAProxy alone.
	register := func(name, goal, doc string, contexts []string, check func(*Proxy) []Finding) {
		Register(Rule{
			Name:  "proxy/" + name,
			Needs: Selection{Components: {"proxy"}, Goals: {goal}, Sources: {"config"}},
			Doc:   doc,
			Check: func(t *Target, _ Answers) []Finding {
				if t.Proxy == nil {
					return nil
				}
				if t.Proxy.JSON != nil {
					return t.Proxy.jsonCheck(name)
				}
				out := check(t.Proxy)
				if !slices.ContainsFunc(t.Proxy.unread, func(u ngxUnread) bool { return !u.above && u.holds(contexts) }) ||
					slices.ContainsFunc(out, func(f Finding) bool { return f.Verdict == VerdictUndetermined }) {
					return out
				}
				// what was found does not say what the files not read hold
				found := "nothing found"
				if len(out) > 0 {
					found = "nothing more found"
				}
				return append(out, t.Proxy.unsure(name+": "+found, contexts...))
			},
		})
	}

	register("upstream-keepalive", "performance",
		"https://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive", []string{"http"},
		func(p *Proxy) []Finding {
			gaps := p.keepaliveGaps()
			var out []Finding
			if len(gaps.maybe) > 0 {
				f := p.unsure("connections to the application not seen kept alive: "+strings.Join(gaps.maybe, "; "), "http")
				f.Names = gaps.names.of(gaps.maybe)
				out = append(out, f)
			}
			if len(gaps.bad) == 0 {
				return out
			}
			f := Finding{
				Case:    "a connection for each request",
				Names:   gaps.names.of(gaps.bad),
				Current: "connections to the application closed after each request in " + p.Path + ": " + strings.Join(gaps.bad, "; "),
				Proposed: "nginx: keepalive in the upstream block, proxy_http_version 1.1 and proxy_set_header Connection \"\"; " +
					"HAProxy: neither httpclose nor http-server-close, http-reuse safe (its default)",
				Why: "each request then opens a TCP connection to the application, and a TLS session when " +
					"the hop is encrypted: a round trip or two before the first byte, a socket in TIME_WAIT " +
					"after the last, and under load ephemeral ports run out on the proxy's side",
			}
			if p.Kind == "haproxy" {
				f.Doc = haproxyDoc + "#4-http-reuse"
			}
			return append([]Finding{f}, out...)
		})

	register("buffering", "performance", nginxProxy+"#proxy_buffering", []string{"http"},
		func(p *Proxy) []Finding {
			if p.Kind != "nginx" {
				return nil
			}
			var s seen
			for _, l := range p.Nginx.http("proxy_pass") {
				d, sure := l.Parent.inherited("proxy_buffering")
				if len(d) == 0 || (len(d[0].Args) > 0 && d[0].Args[0] == "on") {
					s.add(len(d) > 0 && sure, s.naming(strconv.Itoa(l.Line), l.Parent.place()))
				}
			}
			lines, maybe := p.split(s)
			var out []Finding
			if len(maybe) > 0 {
				f := p.unsure("proxy_buffering off not seen for the proxy_pass of line "+strings.Join(maybe, ", "), "http")
				f.Names = s.names.of(maybe)
				out = append(out, f)
			}
			if len(lines) == 0 {
				return out
			}
			return append([]Finding{{
				Case:     "responses buffered",
				Names:    s.names.of(lines),
				Current:  "proxy_buffering on (nginx's default) for the proxy_pass of line " + strings.Join(lines, ", ") + " in " + p.Path,
				Proposed: "proxy_buffering off where the application streams its responses, or the X-Accel-Buffering: no header on those responses",
				Why: "nginx then holds the response until its buffers fill or the response ends: a stream " +
					"sent batch by batch reaches the client in lumps, its first byte as late as the " +
					"buffers are large, and the memory a stream was meant to spare is spent in the proxy",
			}}, out...)
		})

	register("timeouts", "reliability", haproxyDoc+"#4-timeout%20client", nil,
		func(p *Proxy) []Finding {
			var missing, names []string
			for i, s := range p.HAProxy {
				var want []string
				switch s.Kind {
				case "frontend":
					want = []string{"client"}
				case "backend":
					want = []string{"connect", "server"}
				case "listen":
					want = []string{"client", "connect", "server"}
				}
				for _, w := range want {
					if !p.has(i, "timeout", w) {
						at := fmt.Sprintf("timeout %s in %s", w, s.label())
						missing, names = append(missing, fmt.Sprintf("%s (line %d)", at, s.Line)), append(names, at)
					}
				}
			}
			if len(missing) == 0 {
				return nil
			}
			return []Finding{{
				Case:     "a wait without a bound",
				Names:    names,
				Current:  "no " + strings.Join(missing, ", ") + ", nor in a defaults section, in " + p.Path,
				Proposed: "timeout connect, client and server in the defaults section, the server's longer than the longest pause of a streamed response",
				Why: "an absent timeout is an infinite one: a client that stops reading, or an application " +
					"that stops answering, holds a connection and its buffers for ever, and the proxy " +
					"reaches maxconn with idle connections — HAProxy warns about it at start",
			}}
		})

	register("tls-protocols", "security", "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols", []string{"http", "stream", "mail"},
		func(p *Proxy) []Finding {
			old := func(v string) bool {
				v = strings.ToLower(v)
				return v == "sslv3" || v == "tlsv1" || v == "tlsv1.0" || v == "tlsv1.1"
			}
			var s seen
			if p.Kind == "nginx" {
				for _, d := range p.Nginx.all("ssl_protocols") {
					if slices.ContainsFunc(d.Args, old) {
						what := fmt.Sprintf("line %d: ssl_protocols %s", d.Line, strings.Join(d.Args, " "))
						for _, v := range d.Args {
							if old(v) {
								s.naming(what, d.Parent.place()+" "+v)
							}
						}
						s.add(true, what)
					}
				}
			}
			var unset []Finding
			if listens := nginxTLSDefaults(p); len(listens.absent) > 0 && !p.tlsOnRelease() {
				unset = append(unset, p.tlsByDefault(listens))
			}
			bad, names := s.set, s.names.of(s.set)
			for _, s := range p.HAProxy {
				for _, l := range s.Lines {
					// on a bind line, or in ssl-default-bind-options
					if k := slices.Index(l, "ssl-min-ver"); k >= 0 && k+1 < len(l) && old(l[k+1]) {
						bad = append(bad, fmt.Sprintf("%s: %s", s.label(), strings.Join(l, " ")))
						at := l[0]
						if at == "bind" {
							at = l[1]
						}
						names = append(names, s.label()+" "+at+" "+l[k+1])
					}
				}
			}
			if len(bad) == 0 {
				return unset
			}
			f := Finding{
				Case:     "an old version accepted",
				Names:    names,
				Current:  "TLS versions older than 1.2 accepted in " + p.Path + ": " + strings.Join(bad, "; "),
				Proposed: "nginx ssl_protocols TLSv1.2 TLSv1.3, its default since 1.27.3; HAProxy ssl-min-ver TLSv1.2",
				Why: "TLS 1.0 and 1.1 are deprecated by RFC 8996: their handshakes rest on SHA-1 and MD5, and " +
					"a client offered them can be steered down to them; no current browser needs them",
			}
			if p.Kind == "haproxy" {
				f.Doc = haproxyDoc + "#5.1-ssl-min-ver"
			}
			return append([]Finding{f}, unset...)
		})

	register("forwarded-for", "reliability", nginxProxy+"#proxy_set_header", []string{"http"},
		func(p *Proxy) []Finding {
			var s seen
			if p.Kind == "nginx" {
				for _, l := range p.Nginx.http("proxy_pass") {
					if _, set, _ := l.Parent.header("X-Forwarded-For"); !set {
						s.add(false, s.naming(fmt.Sprintf("the proxy_pass of line %d", l.Line), l.Parent.place()))
					}
				}
			}
			bad, maybe := p.split(s)
			if len(maybe) > 0 {
				f := p.unsure("X-Forwarded-For not seen for "+strings.Join(maybe, ", "), "http")
				f.Names = s.names.of(maybe)
				return []Finding{f}
			}
			names := s.names.of(bad)
			for i, s := range p.HAProxy {
				if (s.Kind == "backend" || s.Kind == "listen") && p.httpMode(i) && !p.has(i, "option", "forwardfor") {
					bad = append(bad, fmt.Sprintf("%s (line %d)", s.label(), s.Line))
					names = append(names, s.label())
				}
			}
			if len(bad) == 0 {
				return nil
			}
			f := Finding{
				Case:     "the client's address not sent on",
				Names:    names,
				Current:  "X-Forwarded-For not set for " + strings.Join(bad, ", ") + " in " + p.Path,
				Proposed: "nginx: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; HAProxy: option forwardfor",
				Why: "the application then sees the proxy as every client: its logs, its rate limits and " +
					"any decision by address apply to the proxy's address, one for all",
			}
			if p.Kind == "haproxy" {
				f.Doc = haproxyDoc + "#4-option%20forwardfor"
			}
			return []Finding{f}
		})
}

// nginxTLS12 is the release from which nginx offers TLS 1.2 and 1.3 alone
// when no ssl_protocols is set (https://nginx.org/en/CHANGES, 1.27.3).
var nginxTLS12 = [3]int{1, 27, 3}

// listensTLS says whether a listen is one of TLS: by its own word, or by the
// ssl on that nginx took until 1.25.1 for every listen of a server.
func (b *ngxBlock) listensTLS() bool {
	on, _ := b.Parent.inherited("ssl")
	return slices.Contains(b.Args, "ssl") || slices.ContainsFunc(on, func(d *ngxBlock) bool { return slices.Contains(d.Args, "on") })
}

// nginxTLSDefaults finds absent the versions of the lines that listen for TLS
// and leave them to a release that offers the old ones, or to one not given.
func nginxTLSDefaults(p *Proxy) (listens seen) {
	if p.Kind != "nginx" {
		return listens
	}
	if recent, _ := p.since(nginxTLS12); recent {
		return listens
	}
	for _, l := range p.Nginx.all("listen") {
		if set, _ := l.Parent.inherited("ssl_protocols"); len(set) == 0 && l.listensTLS() {
			listens.add(false, listens.naming(strconv.Itoa(l.Line), l.Parent.place()+" "+strings.Join(l.Args[:min(1, len(l.Args))], "")))
		}
	}
	return listens
}

// tlsOnRelease says whether a server leaves its TLS versions to a release
// that was not given, every file that may set them being read.
func (p *Proxy) tlsOnRelease() bool {
	_, known := p.since(nginxTLS12)
	return !known && len(nginxTLSDefaults(p).absent) > 0 && len(p.unreadIn("http", "stream", "mail")) == 0
}

// tlsByDefault is the finding of servers that leave their TLS versions to
// nginx. The OpenSSL it runs with may refuse the old ones all the same.
func (p *Proxy) tlsByDefault(listens seen) Finding {
	what, names := "ssl_protocols not seen for the listen of line "+strings.Join(listens.absent, ", "), listens.names.of(listens.absent)
	if contexts := []string{"http", "stream", "mail"}; len(p.unreadIn(contexts...)) > 0 {
		f := p.unsure(what, contexts...)
		f.Names = names
		return f
	}
	return Finding{
		Case:     "versions left to the release",
		Names:    names,
		Current:  what + " in " + p.Path + ", on nginx " + p.Version + ": before 1.27.3 nginx then offers TLS 1.0 and 1.1 too",
		Proposed: "ssl_protocols TLSv1.2 TLSv1.3, sound with every release",
		Verdict:  VerdictUndetermined,
		Why: "whether a client is served over TLS 1.0 then hangs on the release and on the security level of " +
			"the OpenSSL nginx runs with, neither of them in the configuration",
	}
}

// ngxPath is a target whose variable holds the request's path and nothing of
// the address before it: "http://app$request_uri".
var ngxPath = regexp.MustCompile(`^([^$/]+)\$(?:\{(?:request_uri|document_uri|uri)\}|(?:request_uri|document_uri|uri)(?:\W|$))`)

// ngxHost is the address a proxy_pass names: what stands between its scheme
// and the path.
func ngxHost(target string) string {
	if _, after, ok := strings.Cut(target, "://"); ok {
		target = after
	}
	if m := ngxPath.FindStringSubmatch(target); m != nil {
		return m[1]
	}
	host, _, _ := strings.Cut(target, "/")
	return host
}

// closes says whether a value of the Connection header closes the
// connection after the request, and whether that is known: a variable is
// looked up in the map that gives it its values, all of them read or none.
func (b *ngxBlock) closes(value string) (closing, known bool) {
	if !strings.Contains(value, "$") {
		return slices.ContainsFunc(strings.Split(value, ","), func(option string) bool {
			return strings.EqualFold(strings.TrimSpace(option), "close")
		}), true
	}
	for _, m := range b.http("map") {
		if len(m.Args) != 2 || m.Args[1] != strings.NewReplacer("{", "", "}", "").Replace(value) {
			continue
		}
		for _, k := range m.Kids {
			if k.Name == "include" || len(k.Args) == 1 && strings.Contains(k.Args[0], "$") {
				return false, false
			}
			if len(k.Args) == 1 {
				closing, _ = b.closes(k.Args[0])
			}
			if closing {
				return false, false // on some requests
			}
		}
		return false, true
	}
	return false, false
}

// since says whether nginx's release is r or a later one, and whether it was
// given.
func (p *Proxy) since(r [3]int) (is, known bool) {
	v, known := semver(p.Version)
	return known && cmpVersion(v, r) >= 0, known
}

// nginxKeeps is the release from which nginx keeps the connections to an
// upstream block unless told otherwise: its cache of connections is on,
// proxy_http_version is 1.1 and no Connection header is sent
// (https://nginx.org/en/CHANGES, 1.29.7). Before it, each of the three has
// to be set. A server no upstream block names has no cache in any release.
var nginxKeeps = [3]int{1, 29, 7}

// nginxKeepalive lists what keeps the connections to the application from
// being reused: an upstream block without keepalive, a proxy_pass to an
// address no upstream block names, HTTP/1.0 towards it, or a Connection
// header at "close", each set or left at what the release gives it.
func nginxKeepalive(p *Proxy) (gaps seen) {
	keeps, known := p.since(nginxKeeps)
	var dated []string // what a proxy_pass leaves to a release not given
	byDefault := func(what string) {
		switch {
		case !known:
			dated = append(dated, what)
		case !keeps:
			gaps.add(false, what)
		}
	}
	upstreams := map[string]*ngxBlock{}
	for _, u := range p.Nginx.http("upstream") {
		if len(u.Args) > 0 {
			upstreams[u.Args[0]] = u
		}
	}
	for _, l := range p.Nginx.http("proxy_pass") {
		dated = nil
		place, host := l.Parent.place(), ngxHost(l.Args[0])
		u, named := upstreams[host]
		switch {
		case strings.Contains(host, "$"):
			if what := gaps.naming(fmt.Sprintf("line %d: proxy_pass to %s, a variable", l.Line, host), host); !slices.Contains(gaps.variable, what) {
				gaps.variable = append(gaps.variable, what)
			}
		case !named:
			gaps.add(false, gaps.naming(fmt.Sprintf("line %d: proxy_pass to %s, which no upstream block with keepalive names", l.Line, host), cmp.Or(hostName(host), place)))
			continue
		default:
			cache := u.own("keepalive")
			if len(cache) == 0 {
				byDefault(gaps.naming(fmt.Sprintf("line %d: upstream %s without keepalive", u.Line, host), host))
				if known && !keeps {
					continue
				}
			} else if slices.Equal(cache[0].Args, []string{"0"}) {
				gaps.add(true, gaps.naming(fmt.Sprintf("line %d: upstream %s with keepalive 0", u.Line, host), host))
				continue
			}
		}
		version, closed := "", false // closed: by what the file sets, in every release
		v, sure := l.Parent.inherited("proxy_http_version")
		if len(v) > 0 && len(v[0].Args) > 0 {
			version = v[0].Args[0]
		}
		switch what := fmt.Sprintf("line %d: proxy_pass over HTTP/1.0 (proxy_http_version not 1.1)", l.Line); version {
		case "1.0":
			closed = sure
			gaps.add(sure, gaps.naming(what, place))
		case "":
			byDefault(gaps.naming(what, place))
		}
		value, set, sure := l.Parent.header("Connection")
		closing, constant := p.Nginx.closes(value)
		switch what := fmt.Sprintf("line %d: proxy_pass with Connection: close (proxy_set_header Connection \"\" absent)", l.Line); {
		case !constant:
			what, list := gaps.naming(fmt.Sprintf("line %d: proxy_pass with Connection: %s, a variable", l.Line, value), place), &gaps.variable
			if _, forwarded, _ := l.Parent.header("Upgrade"); forwarded {
				list = &gaps.websocket
			}
			if !slices.Contains(*list, what) {
				*list = append(*list, what)
			}
		case set && closing:
			closed = closed || sure
			gaps.add(sure, gaps.naming(what, place))
		case !set && version != "2": // HTTP/2 has no such header
			byDefault(gaps.naming(what, place))
		}
		for _, what := range dated {
			if !closed && !slices.Contains(gaps.release, what) {
				gaps.release = append(gaps.release, what)
			}
		}
	}
	return gaps
}

// hopGaps is what keeps the proxy's connections to the application from
// being reused, one line each.
type hopGaps struct {
	bad       []string   // closes them after each request
	maybe     []string   // may, for want of a file or of a variable's value
	release   []string   // does before nginx 1.29.7, and the release was not given
	websocket []string   // may, in a sound WebSocket proxy
	names     proxyNames // the host, the location, the section or the cluster of each
}

// keepaliveGaps lists what closes the proxy's connections to the
// application after each request, empty when nothing does.
func (p *Proxy) keepaliveGaps() (gaps hopGaps) {
	if p.JSON != nil {
		return p.jsonKeepaliveGaps()
	}
	if p.Kind == "nginx" {
		found := nginxKeepalive(p)
		gaps.websocket, gaps.release, gaps.names = found.websocket, found.release, found.names
		if len(p.unreadIn("http")) > 0 { // which may set them, whatever the release
			for _, what := range found.release {
				found.absent = append(found.absent, found.naming(what+", as it is before nginx 1.29.7", found.names[what]...))
			}
			gaps.release = nil
		}
		gaps.bad, gaps.maybe = p.split(found)
		return gaps
	}
	gaps.names = proxyNames{}
	add := func(s haSection, says string) {
		what := fmt.Sprintf("%s (line %d): %s", s.label(), s.Line, says)
		gaps.bad, gaps.names[what] = append(gaps.bad, what), []string{s.label()}
	}
	for i, s := range p.HAProxy {
		if s.Kind == "frontend" || s.Kind == "global" {
			continue
		}
		for _, opt := range []string{"httpclose", "http-server-close"} {
			if p.has(i, "option", opt) {
				add(s, "option "+opt)
			}
		}
		if p.has(i, "http-reuse", "never") {
			add(s, "http-reuse never")
		}
	}
	return gaps
}
