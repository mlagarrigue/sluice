package audit

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A Node server's source, read for the settings it gives http.createServer,
// the server it returns and node-postgres's Pool. The audit runs no code: a
// setting given by a name or an expression is there, and its value unread.

type nodeConfig struct {
	Path      string
	keepAlive timeout // server.keepAliveTimeout, 5 s
	headers   timeout // server.headersTimeout, 60 s
	request   timeout // server.requestTimeout, 300 s
	// requestOption: requestTimeout given to createServer, where it also
	// sets the default of headersTimeout, "the minimum between
	// server.requestTimeout or 60000".
	requestOption bool
	pools         []pgPool // every pg Pool built
}

// pgPool is one pg Pool: the line that builds it, and what is known of its
// max.
type pgPool struct {
	line int
	max  string // poolMax, poolNoMax or poolUnread
}

// What a pg Pool is given: its max, none, or an argument that may hold one —
// a variable, a spread — which the audit does not evaluate.
const (
	poolMax    = "max"
	poolNoMax  = "none"
	poolUnread = "unread"
)

// maxLookahead bounds the bytes of a file looked at again for the end of
// what one place opens: a comment or a call that nothing ends is followed to
// the end of the file, from each place that opens one.
const maxLookahead = 64 << 20

var errLookahead = errors.New("more comments or calls that nothing ends than the audit follows")

// blankComments puts spaces in place of the comments of s, // and /* */,
// and keeps its lines. quotes are the characters that open a string, whose
// text is none.
func blankComments(s, quotes string) (string, error) {
	out, looked := []byte(s), 0
	for i := 0; i < len(s); {
		n, comment := 1, false
		switch {
		case strings.IndexByte(quotes, s[i]) >= 0:
			n = quotedEnd(s[i:], s[i])
		case strings.HasPrefix(s[i:], "//"):
			comment = true
			if n = strings.IndexByte(s[i:], '\n'); n < 0 {
				n = len(s) - i
			}
		case strings.HasPrefix(s[i:], "/*"):
			if end := strings.Index(s[i+2:], "*/"); end >= 0 { // never closed, it is no comment
				comment = true
				n = 2 + end + 2
			} else if looked += len(s) - i; looked > maxLookahead {
				return "", errLookahead
			}
		}
		for end := i + n; i < end; i++ {
			if comment && out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return string(out), nil
}

// quotedEnd is how many bytes the string s starts with takes, its quotes
// included. One in single or double quotes ends with its line at most.
func quotedEnd(s string, quote byte) int {
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == quote:
			return i + 1
		case s[i] == '\n' && quote != '`':
			return i
		}
	}
	return len(s)
}

var nodePool = regexp.MustCompile(`new\s+(pg\.)?Pool\s*\(`)

// nodeTimeout reads a timeout of Node's http.Server, assigned to the
// server (server.name = …) or given to createServer (name: …, or name
// alone); the last in the file wins, as it would when the code runs. The
// value is in milliseconds: a literal, 75_000, or a product of literals,
// 75 * 1000.
func nodeTimeout(text, name string, def time.Duration) (o timeout, option bool) {
	o = defaultTimeout("server."+name, def)
	re := regexp.MustCompile(`(?:\.` + name + `|\[["']` + name + `["']\])\s*=\s*([^=,;)}\n][^,;)}\n]*)` +
		`|\b(` + name + `)["']?\s*:\s*([^,;)}\n]+)` +
		`|[{,]\s*(` + name + `)\s*[,}]`)
	ms := re.FindAllStringSubmatch(text, -1)
	if len(ms) == 0 {
		return o, false
	}
	m := ms[len(ms)-1]
	option = m[1] == ""
	o.d, o.set, o.known = 0, true, false
	product := int64(1)
	for _, f := range strings.Split(strings.ReplaceAll(m[1]+m[3], "_", ""), "*") {
		n, err := strconv.ParseInt(strings.TrimSpace(f), 10, 64)
		if err != nil {
			return o, option
		}
		product *= n
	}
	o.d, o.known = time.Duration(product)*time.Millisecond, true
	return o, option
}

func parseNode(path, text string) (*nodeConfig, error) {
	text, err := blankComments(text, "\"'`")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	n := &nodeConfig{Path: path}
	n.keepAlive, _ = nodeTimeout(text, "keepAliveTimeout", nodeKeepAliveDefault)
	n.headers, _ = nodeTimeout(text, "headersTimeout", nodeHeadersDefault)
	n.request, n.requestOption = nodeTimeout(text, "requestTimeout", nodeRequestDefault)
	line, read, looked := 1, 0, 0
	for _, m := range nodePool.FindAllStringIndex(text, -1) {
		line += strings.Count(text[read:m[0]], "\n")
		read = m[0]
		given, size := poolArgument(text[m[1]:])
		if looked += size; looked > maxLookahead {
			return nil, fmt.Errorf("%s: %w", path, errLookahead)
		}
		n.pools = append(n.pools, pgPool{line, given})
	}
	return n, nil
}

// poolArgument says what a pg Pool is given, from the text that follows its
// opening parenthesis, its comments blanked, and how much of it was read. An
// object written in place is read to its end, for its own keys; of anything
// else, a call or an Object.assign, an object inside it may give the max.
func poolArgument(s string) (given string, size int) {
	s = strings.TrimLeft(s, " \t\r\n")
	literal := strings.HasPrefix(s, "{")
	var open []byte           // the brackets around s[i], the pool's parenthesis aside
	var sized, unnamed bool   // a max is given; a key is, whose name the text does not say
	key, after := false, 0    // a key may start here; where the object written in place ends
	for i := 0; i < len(s); { // a token at a time
		c, n, name := s[i], 1, ""
		own := !literal || len(open) == 1 && after == 0
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
			continue
		case c == '"' || c == '\'' || c == '`':
			n = quotedEnd(s[i:], c)
			name = strings.Trim(s[i:i+n], string(c))
		case jsWord(c):
			for i+n < len(s) && jsWord(s[i+n]) {
				n++
			}
			name = s[i : i+n]
		case c == ')' && len(open) == 0:
			return poolGiven(s[:i], literal, sized, unnamed, after), i
		case (c == ')' || c == ']' || c == '}') && len(open) > 0:
			if open = open[:len(open)-1]; len(open) == 0 && literal && after == 0 {
				after = i + 1
			}
		}
		if key && own {
			sized = sized || name == "max" || name == "poolSize" // node-postgres's older name
			unnamed = unnamed || c == '[' || strings.HasPrefix(s[i:], "...")
		}
		if c == '(' || c == '[' || c == '{' {
			open = append(open, c)
		}
		key = c == '{' || c == ',' && len(open) > 0 && open[len(open)-1] == '{'
		i += n
	}
	if sized {
		return poolMax, len(s)
	}
	return poolUnread, len(s) // never closed: the file is cut, or is not read as its author wrote it
}

// poolGiven concludes on a whole argument, arg, the object it starts with
// ending at after.
func poolGiven(arg string, literal, sized, unnamed bool, after int) string {
	rest := strings.TrimSpace(arg[after:])
	inPlace := literal && (rest == "" || rest[0] == ',' || strings.HasPrefix(rest, "as ") || strings.HasPrefix(rest, "satisfies "))
	switch {
	case sized:
		return poolMax
	case unnamed, arg != "" && !inPlace:
		return poolUnread
	}
	return poolNoMax
}

func jsWord(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// defaults are the settings a Node source leaves out: the server's
// keepAliveTimeout, and the max of its pools.
func (n *nodeConfig) defaults() []Finding {
	var out []Finding
	if !n.keepAlive.set {
		out = append(out, Finding{
			Case:     "the default keep-alive",
			Current:  "server.keepAliveTimeout left at 5 seconds, in " + n.Path,
			Proposed: "server.keepAliveTimeout above the longest pause of the clients, and above a proxy's own keep-alive towards it",
			Why: "Node closes a connection idle for 5 s: a client or a proxy that keeps it longer " +
				"sends its next request on a closed one and pays a new handshake, or a reset",
		})
	}
	lines := map[string][]string{} // of the pools, by what is known of their max
	names := map[string][]string{} // none of its own: each is one more
	for _, p := range n.pools {
		names[p.max] = append(names[p.max], "new Pool()")
		l, said := strconv.Itoa(p.line), lines[p.max]
		if len(said) == 0 || said[len(said)-1] != l {
			lines[p.max] = append(said, l)
		}
	}
	pool := Finding{
		Case:     "the default pool",
		Proposed: "max set from the database's cores and max_connections",
		Why: "ten connections serve the queries ten at a time: the others wait in the pool " +
			"while the database has cores to spare (https://node-postgres.com/apis/pool)",
	}
	if bare := lines[poolNoMax]; len(bare) > 0 {
		pool.Names = names[poolNoMax]
		pool.Current = "a pg Pool without max, node-postgres's 10, in " + n.Path + " (line " + strings.Join(bare, ", ") + ")"
		out = append(out, pool)
	}
	if unread := lines[poolUnread]; len(unread) > 0 {
		pool.Case, pool.Verdict, pool.Names = "a pool not known", VerdictUndetermined, names[poolUnread]
		pool.Current = "a pg Pool given an argument the audit does not evaluate, so its max is not read, in " +
			n.Path + " (line " + strings.Join(unread, ", ") + ")"
		out = append(out, pool)
	}
	return out
}
