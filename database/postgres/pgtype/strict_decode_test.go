package pgtype

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

// Values no server sends, each the bytes of a value it does send but for one
// point: they are refused, as PostgreSQL's own receive functions refuse or
// normalise them, rather than read as a value no column holds.
func TestDecodersRefuseWhatNoServerSends(t *testing.T) {
	numeric := func(sign NumericSign) []byte { return AppendNumeric(nil, Numeric{Sign: sign, Dscale: 2}) }
	timetz := func(micros int64, west int32) []byte {
		return AppendTimeTZ(nil, TimeTZ{Micros: micros, SecondsWest: west})
	}
	num := func(b []byte) error { _, err := DecodeNumeric(b); return err }
	tod := func(b []byte) error { _, err := DecodeTime(b); return err }
	ttz := func(b []byte) error { _, err := DecodeTimeTZ(b); return err }
	for _, tc := range []struct {
		name   string
		decode func([]byte) error
		good   []byte
		bad    []byte
	}{
		{"a negative zero numeric", num, numeric(NumericPositive), numeric(NumericNegative)},
		{"a time before midnight", tod, AppendInt8(nil, 0), AppendInt8(nil, -1)},
		{"a timetz before midnight", ttz, timetz(0, 0), timetz(-1, 0)},
	} {
		if err := tc.decode(tc.good); err != nil {
			t.Errorf("%s: its neighbour %x was refused: %v", tc.name, tc.good, err)
		}
		if err := tc.decode(tc.bad); !errors.Is(err, ErrCodec) {
			t.Errorf("%s: %x decoded with %v, want ErrCodec", tc.name, tc.bad, err)
		}
	}
}

// A time past 24:00:00, which a table written before PostgreSQL 12.4 can hold,
// decodes as stored, prints as the server prints it and encodes as it came;
// InRange says the server would not take it.
func TestATimePastMidnightDecodesAsStored(t *testing.T) {
	const micros = microsPerDay + 999_999
	tod, err := DecodeTime(AppendInt8(nil, micros))
	if err != nil || tod.Micros != micros {
		t.Fatalf("DecodeTime = %+v, %v; want %d microseconds", tod, err, int64(micros))
	}
	if s := tod.String(); s != "24:00:00.999999" || tod.InRange() {
		t.Errorf("String = %q, InRange = %v; want 24:00:00.999999 and false", s, tod.InRange())
	}
	if got, err := DecodeInt8(AppendTime(nil, tod)); err != nil || got != micros {
		t.Errorf("encoded as %d, %v; want %d", got, err, int64(micros))
	}

	want := TimeTZ{Micros: micros, SecondsWest: -7200}
	if got, err := DecodeTimeTZ(AppendTimeTZ(nil, want)); err != nil || got != want {
		t.Errorf("DecodeTimeTZ = %+v, %v; want %+v", got, err, want)
	}
}

// PostgreSQL's numeric has no negative zero, and ParseNumeric makes none: the
// value it returns is one DecodeNumeric reads back.
func TestParseNumericMakesNoNegativeZero(t *testing.T) {
	for _, s := range []string{"-0", "-0.00", "-.0"} {
		n, err := ParseNumeric(s)
		if err != nil {
			t.Fatalf("ParseNumeric(%q): %v", s, err)
		}
		if n.Sign != NumericPositive {
			t.Errorf("ParseNumeric(%q) has the sign %#04x, want positive", s, uint16(n.Sign))
		}
		if _, err := DecodeNumeric(AppendNumeric(nil, n)); err != nil {
			t.Errorf("%q does not survive its own encoding: %v", s, err)
		}
	}
}

// A decoder that appends to dst returns it as it was given when the value is
// cut short: the elements read before the cut are not left in it.
func TestAppendingDecodersLeaveDstAsItWasOnAnError(t *testing.T) {
	check := func(name string, n int, err error) {
		t.Helper()
		if !errors.Is(err, ErrCodec) || n != 1 {
			t.Errorf("%s: dst of 1 element came back with %d, %v; want it as it was and ErrCodec", name, n, err)
		}
	}
	short := func(b []byte) []byte { return b[:len(b)-1] }
	for _, tail := range []struct {
		name string
		cut  func([]byte) []byte
	}{{"cut short", short}, {"a byte too many", func(b []byte) []byte { return append(b, 0) }}} {
		i2, err := DecodeInt2Vector([]int16{9}, tail.cut(AppendInt2Vector(nil, []int16{1, 2})))
		check("int2vector, "+tail.name, len(i2), err)
		oids, err := DecodeOIDVector([]uint32{9}, tail.cut(AppendOIDVector(nil, []uint32{1, 2})))
		check("oidvector, "+tail.name, len(oids), err)
		lex, err := DecodeTSVector([]Lexeme{{Word: "z"}}, tail.cut(AppendTSVector(nil, []Lexeme{{Word: "a"}, {Word: "b"}})))
		check("tsvector, "+tail.name, len(lex), err)
		items, err := DecodeTSQuery([]TSQueryItem{{Word: "z"}}, tail.cut(AppendTSQuery(nil, []TSQueryItem{{Operator: TSAnd}, {Word: "a"}, {Word: "b"}})))
		check("tsquery, "+tail.name, len(items), err)
	}
}

// An hstore is no array, and its errors do not call it one.
func TestHstoreErrorsDoNotNameAnArray(t *testing.T) {
	whole := AppendHstore(nil, Hstore{"k": {Value: "v", Valid: true}})
	huge := slices.Clone(whole)
	huge[7] = 0xff // the key's length
	for name, b := range map[string][]byte{"a byte too many": append(slices.Clone(whole), 0), "a key past its end": huge} {
		if _, err := DecodeHstore(b); !errors.Is(err, ErrCodec) || strings.Contains(err.Error(), "array") || !strings.Contains(err.Error(), "hstore") {
			t.Errorf("%s: %v, want ErrCodec naming hstore and no array", name, err)
		}
	}
}

// The instant that lies exactly on either end of int64 microseconds saturates
// as its neighbours do: the extremes themselves are PostgreSQL's infinities,
// and a finite time is never sent as one.
func TestAFiniteTimeIsNeverEncodedAsInfinity(t *testing.T) {
	top := time.Unix(pgEpoch.Unix()+maxMicrosSec, maxMicrosRem*1000).UTC()
	bottom := time.Unix(pgEpoch.Unix()+minMicrosSec, minMicrosRem*1000).UTC()
	for _, tc := range []struct {
		at   time.Time
		want int64
	}{
		{top, math.MaxInt64 - 1},
		{top.Add(-time.Microsecond), math.MaxInt64 - 1},
		{top.Add(-2 * time.Microsecond), math.MaxInt64 - 2},
		{bottom, math.MinInt64 + 1},
		{bottom.Add(time.Microsecond), math.MinInt64 + 1},
		{bottom.Add(2 * time.Microsecond), math.MinInt64 + 2},
	} {
		for name, enc := range map[string]func([]byte, time.Time) []byte{"timestamptz": AppendTimestampTZ, "timestamp": AppendTimestamp} {
			if got, err := DecodeInt8(enc(nil, tc.at)); err != nil || got != tc.want {
				t.Errorf("%s of %v is encoded as %d, %v; want %d", name, tc.at, got, err, tc.want)
			}
		}
	}
}
