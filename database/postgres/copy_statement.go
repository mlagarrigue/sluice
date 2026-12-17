package postgres

import "strings"

// stdioCopy reports whether sql is a COPY the connection would have to feed
// or drain: COPY ... FROM STDIN (in) or COPY ... TO STDOUT (out). A COPY of a
// file or a PROGRAM is the server's own work and is neither.
//
// Which way the data goes is FROM or TO alone: the server takes either word
// after it, so COPY t FROM STDOUT and COPY t TO STDIN are COPYs too, and are
// refused like the usual spellings.
//
// It reads the grammar's one fixed shape — COPY, an optional BINARY, a target
// with an optional column list, FROM or TO, a source — far enough to see the
// source, stepping over comments, a quoted name that happens to be spelt
// stdin, and a parenthesised query. A statement it cannot read is reported as
// neither: the pipeline's reader still refuses a COPY the server announces
// (see [Conn.pipelinedCopy]). One spelling is left to that fallback, not
// followed here: a name written U&"...".
//
// escapes says that the session reads a backslash in an ordinary string as an
// escape: standard_conforming_strings = off, which a server takes up to
// PostgreSQL 18.
func stdioCopy(sql string, escapes bool) (in, out bool) {
	// Empty statements before it are no statement: ";COPY ..." is a COPY.
	for {
		i := skipSpaceAndComments(sql)
		if i >= len(sql) || sql[i] != ';' {
			break
		}
		sql = sql[i+1:]
	}
	word, rest := leadingKeyword(sql)
	if !strings.EqualFold(word, "copy") {
		return false, false
	}
	s := rest
	pos := 0
	next := func() { pos += skipSpaceAndComments(s[pos:]) }
	next()
	if pos >= len(s) {
		return false, false
	}
	if s[pos] == '(' {
		pos = skipParenthesised(s, pos, escapes)
	} else {
		w, end := sqlWord(s, pos)
		if strings.EqualFold(w, "binary") {
			// The pre-9.0 spelling, COPY BINARY table: BINARY is a reserved
			// word, so a name follows it.
			pos = end
			next()
		}
		pos = skipQualifiedName(s, pos)
	}
	next()
	if pos < len(s) && s[pos] == '(' {
		pos = skipParenthesised(s, pos, escapes)
		next()
	}
	direction, end := sqlWord(s, pos)
	pos = end
	next()
	source, _ := sqlWord(s, pos)
	if !strings.EqualFold(source, "stdin") && !strings.EqualFold(source, "stdout") {
		return false, false
	}
	switch {
	case strings.EqualFold(direction, "from"):
		return true, false
	case strings.EqualFold(direction, "to"):
		return false, true
	}
	return false, false
}

// sqlWord returns the bare word of s that starts at pos, and where it ends:
// empty, and pos, when none does.
func sqlWord(s string, pos int) (word string, end int) {
	end = pos
	for end < len(s) && isIdentByte(s[end]) {
		end++
	}
	return s[pos:end], end
}

func isIdentByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '$' || b >= 0x80
}

// skipQualifiedName steps over name or schema.name or db.schema.name, each
// part bare or double-quoted, and returns where it ends.
func skipQualifiedName(s string, pos int) int {
	for {
		if pos < len(s) && s[pos] == '"' {
			pos = skipQuoted(s, pos, '"')
		} else {
			_, pos = sqlWord(s, pos)
		}
		after := pos + skipSpaceAndComments(s[pos:])
		if after >= len(s) || s[after] != '.' {
			return pos
		}
		pos = after + 1
		pos += skipSpaceAndComments(s[pos:])
	}
}

// skipQuoted returns the offset just past the quoted run that opens at pos,
// where a doubled quote is a quote. An unterminated run ends at len(s).
func skipQuoted(s string, pos int, quote byte) int {
	for i := pos + 1; i < len(s); i++ {
		if s[i] == quote {
			if i+1 < len(s) && s[i+1] == quote {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(s)
}

// skipParenthesised returns the offset just past the parenthesis that closes
// the one opened at pos, stepping over what may hold a parenthesis that is
// not one: strings (the E-prefixed ones, and under escapes the ordinary ones,
// with their backslash escapes), quoted names, dollar-quoted bodies and
// comments.
func skipParenthesised(s string, pos int, escapes bool) int {
	depth := 0
	for i := pos; i < len(s); {
		switch c := s[i]; {
		case c == '(':
			depth++
			i++
		case c == ')':
			depth--
			i++
			if depth == 0 {
				return i
			}
		case c == '"':
			i = skipQuoted(s, i, '"')
		case c == '\'':
			if escapes || i > 0 && (s[i-1] == 'e' || s[i-1] == 'E') && (i < 2 || !isIdentByte(s[i-2])) {
				i = skipEscapeString(s, i)
			} else {
				i = skipQuoted(s, i, '\'')
			}
		case c == '$' && i > 0 && isIdentByte(s[i-1]):
			i++ // a dollar inside an identifier (a$b$c), not a tag
		case c == '$':
			i = skipDollar(s, i)
		case c == '-' && strings.HasPrefix(s[i:], "--"), c == '/' && strings.HasPrefix(s[i:], "/*"):
			i += skipSpaceAndComments(s[i:])
		default:
			i++
		}
	}
	return len(s)
}

// skipEscapeString returns the offset past the E'...' string whose quote is
// at pos: a backslash escapes the byte after it, a doubled quote is a quote.
// A piece continued on the next line is of the same string, its escapes
// included, where an ordinary one read alone would end elsewhere.
func skipEscapeString(s string, pos int) int {
	for i := pos + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\'':
			if i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			next := continuation(s, i+1)
			if next < 0 {
				return i + 1
			}
			i = next
		}
	}
	return len(s)
}

// continuation returns the offset of the quote that continues the string closed
// just before pos, or -1: one separated from it by white space that holds a
// line break, line comments allowed (quotecontinue in the server's scan.l).
func continuation(s string, pos int) int {
	line := false
	for i := pos; i < len(s); i++ {
		switch {
		case s[i] == '\n' || s[i] == '\r':
			line = true
		case s[i] == ' ' || s[i] == '\t' || s[i] == '\f' || s[i] == '\v':
		case s[i] == '\'' && line:
			return i
		case strings.HasPrefix(s[i:], "--"):
			end := strings.IndexAny(s[i:], "\r\n")
			if end < 0 {
				return -1
			}
			i += end
			line = true
		default:
			return -1
		}
	}
	return -1
}

// skipDollar returns the offset past the dollar-quoted body that opens at
// pos, or pos+1 when the dollar is no opening tag (a $1 parameter).
func skipDollar(s string, pos int) int {
	j := pos + 1
	for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= 0x80 || j > pos+1 && s[j] >= '0' && s[j] <= '9') {
		j++
	}
	if j >= len(s) || s[j] != '$' {
		return pos + 1
	}
	tag := s[pos : j+1]
	if end := strings.Index(s[j+1:], tag); end >= 0 {
		return j + 1 + end + len(tag)
	}
	return len(s)
}
