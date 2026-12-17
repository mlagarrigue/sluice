// Package logtext makes what a server sent fit for the text of an error, for
// the connectors whose errors repeat it: that text goes to logs and terminals,
// and both its length and its bytes are the server's choice.
package logtext

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Clip is s cut to its first most bytes, between two characters, its whole
// length said after the cut. A caller that quotes the result needs no Escape.
func Clip(s string, most int) string {
	if len(s) <= most {
		return s
	}
	cut := most
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (%d bytes)", s[:cut], len(s))
}

// Escape is s with every character that is not graphic, and every byte that is
// not UTF-8, written as Go escapes it. Quotes and backslashes stay as they are,
// where strconv.Quote would double them in every message that names a subject.
func Escape(s string) string {
	var b strings.Builder
	for s != "" {
		r, n := utf8.DecodeRuneInString(s)
		if strconv.IsGraphic(r) && (r != utf8.RuneError || n > 1) {
			b.WriteString(s[:n])
		} else {
			q := strconv.Quote(s[:n])
			b.WriteString(q[1 : len(q)-1])
		}
		s = s[n:]
	}
	return b.String()
}
