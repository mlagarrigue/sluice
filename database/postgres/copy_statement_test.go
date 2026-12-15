package postgres

import "testing"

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
		{"COPY t FROM STDOUT", false, false},
		{"COPY t TO STDIN", false, false},
		{"SELECT 'COPY t FROM STDIN'", false, false},
		{"COPY", false, false},
		{"COPY t FROM", false, false},
		{"COPY (SELECT 1", false, false},
		{"", false, false},
	} {
		in, out := stdioCopy(tc.sql)
		if in != tc.in || out != tc.out {
			t.Errorf("stdioCopy(%q) = %v, %v, want %v, %v", tc.sql, in, out, tc.in, tc.out)
		}
	}
}
