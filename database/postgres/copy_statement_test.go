package postgres

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestStdioCopyReadsTheSource(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		in, out bool
	}{
		{"COPY t FROM STDIN", true, false},
		{"copy t from stdin", true, false},
		{"  /* c */ COPY -- c\n t FROM STDIN (FORMAT csv)", true, false},
		{"COPY s.t (a, b) FROM STDIN WITH (FREEZE)", true, false},
		{`COPY "s"."stdin" (a) FROM STDIN`, true, false},
		{`COPY stdin FROM STDIN`, true, false},
		{`COPY t ("stdout", "a)b") TO STDOUT`, false, true},
		{"COPY (SELECT 'x) TO STDOUT' , $$ ) $$, E'\\') ') TO STDOUT", false, true},
		{"COPY (SELECT 1 /* ) */) TO STDOUT WITH (FORMAT csv)", false, true},
		{"COPY BINARY t FROM STDIN", true, false},
		{"COPY t FROM STDIN BINARY", true, false},
		{"COPY t FROM '/tmp/stdin'", false, false},
		{"COPY t TO 'stdout'", false, false},
		{"COPY t FROM PROGRAM 'stdin'", false, false},
		{"COPY t TO PROGRAM 'cat' WITH (FORMAT csv, NULL 'STDOUT')", false, false},
		{"COPY (SELECT 1) TO '/tmp/f'", false, false},
		{"SELECT 'COPY t FROM STDIN'", false, false},
		{"COPY", false, false},
		{"COPY t FROM", false, false},
		{"COPY (SELECT 1", false, false},
		{"", false, false},

		// The server takes either word on either side: FROM or TO alone
		// says which way the data goes.
		{"COPY t FROM STDOUT", true, false},
		{"COPY t TO STDIN", false, true},
		{"COPY (SELECT 1) TO STDIN", false, true},

		// What the server's lexer skips before and inside a statement.
		{";COPY t FROM STDIN", true, false},
		{" ; ;/* c */ COPY t TO STDOUT", false, true},
		{"\vCOPY t FROM STDIN", true, false},
		{"-- c\rCOPY t FROM STDIN", true, false},
		{"COPY (SELECT a$b$c, 1) TO STDOUT", false, true},
		{"COPY (SELECT x$$, ')') TO STDOUT", false, true},

		// Quoted names, strings and tags that look like something else.
		{`COPY (SELECT "a""b)", 1) TO STDOUT`, false, true},
		{`COPY "t""x" FROM STDIN`, true, false},
		{"COPY (SELECT 'it''s )') TO STDOUT", false, true},
		{"COPY (SELECT e'a\\')', 1) TO STDOUT", false, true},
		{"COPY (SELECT tue'\\', 1) TO STDOUT", false, true},
		{"COPY (SELECT é'a', 1) TO STDOUT", false, true},
		{"COPY été FROM STDIN", true, false},
		{"COPY (SELECT $a1$ ) $a1$, 1) TO STDOUT", false, true},
		{"COPY (SELECT $1, ')') TO STDOUT", false, true},
		{"COPY a$b$c FROM STDIN", true, false},
		{"COPY (SELECT e'a''\\')') TO STDOUT", false, true},

		// The server reads the pieces of a string continued past a line break
		// as one, backslash escapes included when it opened with E: the first
		// three write to a file, the last two to STDOUT.
		{"COPY (SELECT E'a'\n'\\') TO STDOUT --') TO '/tmp/f'", false, false},
		{"COPY (SELECT e'a' -- c'\r\t-- c\n'\\') TO STDOUT --') TO '/tmp/f'", false, false},
		{"COPY (SELECT E'a'\n'b' \n '\\') TO STDOUT --') TO '/tmp/f'", false, false},
		{"COPY (SELECT E'a'\n'\\')') TO STDOUT", false, true},
		{"COPY (SELECT E'a', '\\') TO STDOUT", false, true},

		// Left to the reader's fallback, said so in stdioCopy: U&"..." names are
		// not followed.
		{"COPY U&\"d\\0061ta\" FROM STDIN", false, false},
	} {
		in, out := stdioCopy(tc.sql, false)
		if in != tc.in || out != tc.out {
			t.Errorf("stdioCopy(%q) = %v, %v, want %v, %v", tc.sql, in, out, tc.in, tc.out)
		}
	}
}

// Whatever the bytes, the reader neither panics nor says both ways at once.
func FuzzStdioCopy(f *testing.F) {
	for _, s := range []string{
		"COPY t FROM STDIN", "COPY (SELECT 1) TO STDOUT", `COPY "a""b" (c, d) FROM STDIN (FORMAT csv)`,
		"COPY (SELECT $a$ ) $a$, E'\\')') TO STDOUT", "/* c */ ;COPY BINARY t TO STDOUT -- x\r", "COPY t FROM '/f'",
	} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, sql string, escapes bool) {
		in, out := stdioCopy(sql, escapes)
		if in && out {
			t.Fatalf("stdioCopy(%q) says both FROM STDIN and TO STDOUT", sql)
		}
		if (in || out) && !strings.Contains(strings.ToLower(sql), "copy") {
			t.Fatalf("stdioCopy(%q) found a COPY in a text with none", sql)
		}
	})
}

// Under standard_conforming_strings = off, which a server takes up to
// PostgreSQL 18, a backslash escapes in an ordinary string too: the same text
// is a COPY to a file there, and to STDOUT under the default.
func TestStdioCopyReadsStringsAsTheSessionDoes(t *testing.T) {
	const sql = "COPY (SELECT 'a\\') TO STDOUT --') TO '/tmp/f'"
	if in, out := stdioCopy(sql, true); in || out {
		t.Errorf("backslash escapes on: stdioCopy(%q) = %v, %v, want neither", sql, in, out)
	}
	if in, out := stdioCopy(sql, false); in || !out {
		t.Errorf("backslash escapes off: stdioCopy(%q) = %v, %v, want TO STDOUT", sql, in, out)
	}
}

// A refusal of a copy-in met while a pipelined write is still flushing waits
// for it, and writes nothing on a connection that write has broken.
//
// Mutant (copy.go refuseCopyIn): `err != nil` after c.sending() → `err == nil`.
func TestRefusingACopyInStopsAtTheSendersFailure(t *testing.T) {
	rw := &scriptedRW{Reader: bytes.NewReader(nil)}
	c := NewConn(rw, Config{})
	failed := errors.New("the write failed")
	c.sending = func() error { return failed }
	if err := c.refuseCopyIn(false); !errors.Is(err, failed) {
		t.Errorf("refuseCopyIn = %v, want the sender's error", err)
	}
	if n := rw.sent.Len(); n != 0 {
		t.Errorf("%d bytes were written after the sender failed", n)
	}
}
