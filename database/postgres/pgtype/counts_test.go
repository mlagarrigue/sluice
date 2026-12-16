package pgtype

import (
	"encoding/binary"
	"testing"
)

// A count goes on the wire in two bytes. Past what they hold it is written as
// a count the server refuses, never as its low bits: 65,537 elements
// announced as one would leave the server to read the rest as something else.
func TestACountPastItsFieldIsOneTheServerRefuses(t *testing.T) {
	const n = 1<<16 + 1
	for _, tc := range []struct {
		name string
		b    []byte
		at   int
		max  int // a count up to here could be read as a value
	}{
		{"vector", AppendVector(nil, make([]float32, n)), 0, vectorMaxDim},
		// The count of lexemes, one letter and its NUL come first.
		{"tsvector", AppendTSVector(nil, []Lexeme{{Word: "a", Positions: make([]TSPosition, n)}}), 6, 256},
		// The server reads as many digits as announced and refuses the rest.
		{"numeric", AppendNumeric(nil, Numeric{Digits: make([]int16, n)}), 0, 1<<16 - 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Read as int16 where the server does: a vector's dimension that
			// comes out negative is refused as an empty vector, the wrong reason.
			got := int(int16(binary.BigEndian.Uint16(tc.b[tc.at:])))
			if tc.name != "vector" {
				got = int(binary.BigEndian.Uint16(tc.b[tc.at:]))
			}
			if got <= tc.max {
				t.Errorf("%d elements are announced as %d, want a count past %d", n, got, tc.max)
			}
		})
	}
}
