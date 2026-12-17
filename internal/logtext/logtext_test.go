package logtext

import "testing"

func TestClipCutsBetweenCharacters(t *testing.T) {
	for _, tc := range []struct {
		s    string
		most int
		want string
	}{
		{"", 4, ""},
		{"abcd", 4, "abcd"},
		{"abcde", 4, "abcd... (5 bytes)"},
		{"abcé", 4, "abc... (5 bytes)"},
		{"\x80\x80\x80", 2, "... (3 bytes)"}, // no character starts there
	} {
		if got := Clip(tc.s, tc.most); got != tc.want {
			t.Errorf("Clip(%q, %d) = %q, want %q", tc.s, tc.most, got, tc.want)
		}
	}
}

func TestEscapeLeavesNothingATerminalActsOn(t *testing.T) {
	for s, want := range map[string]string{
		"":                       "",
		`key "k" in 'é' \d`:      `key "k" in 'é' \d`,
		"a\x1b[2J\r\n\a\x00\x7f": `a\x1b[2J\r\n\a\x00\x7f`,
		"bad \xff byte":          `bad \xff byte`,
		"\ufffd":                 "\ufffd", // the character itself, as sent
		"\u202eflip\u2028":       `\u202eflip\u2028`,
	} {
		if got := Escape(s); got != want {
			t.Errorf("Escape(%q) = %q, want %q", s, got, want)
		}
	}
}
