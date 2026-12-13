package postgres

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
)

// replDecoder.relation reads a column count, then a column that many times,
// and a name with no NUL is scanned to the end of the message: a Relation
// whose first column name does not end must not be scanned once per declared
// column. The test counts bytes, not time: what stops at the first failure
// leaves all but the column's flag byte, what reads on leaves the body minus
// nine bytes per declared column.
func TestARelationStopsAtItsFirstFailingColumn(t *testing.T) {
	const columns = 1000
	body := func(tail []byte) []byte {
		b := binary.BigEndian.AppendUint32(nil, 1) // OID
		b = append(b, 'n', 0, 't', 0, 'd')
		b = binary.BigEndian.AppendUint16(b, columns)
		return append(b, tail...)
	}

	// Control: a well-formed Relation of as many columns is read to its end.
	var whole []byte
	for range columns {
		whole = append(whole, 0, 'c', 0)
		whole = binary.BigEndian.AppendUint32(whole, 20)
		whole = binary.BigEndian.AppendUint32(whole, 0xFFFFFFFF)
	}
	var d replDecoder
	r := replReader{b: body(whole)}
	d.relation(&r)
	if r.err != nil || len(r.b) != 0 {
		t.Fatalf("control: well-formed Relation: err %v, %d bytes left", r.err, len(r.b))
	}

	// The defect: no NUL anywhere after the column count, as many bytes as
	// the count check admits (ten per column).
	tail := bytes.Repeat([]byte{1}, 10*columns)
	r = replReader{b: body(tail)}
	d = replDecoder{}
	d.relation(&r)
	if !errors.Is(r.err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", r.err)
	}
	left := len(r.b)
	if left == len(tail)-9*columns {
		t.Errorf("relation ran all %d turns after the first column name failed (%d of %d bytes left): "+
			"each turn's cstring walked the whole remainder", columns, left, len(tail))
	}
	if left < len(tail)-9 {
		t.Errorf("%d bytes left, want at least %d: the loop went on after r.err was set", left, len(tail)-9)
	}
}

// A read that follows a failure yields nothing of the message and consumes
// none of it, so that a count read behind a field that did not end is zero,
// not two bytes of whatever lies there.
func TestAReplReaderReadsNothingOnceItHasFailed(t *testing.T) {
	body := bytes.Repeat([]byte{0xFF}, 16) // no NUL: the string does not end
	for name, read := range map[string]func(*replReader) bool{
		"u8":      func(r *replReader) bool { return r.u8("x") == 0 },
		"u16":     func(r *replReader) bool { return r.u16("x") == 0 },
		"u32":     func(r *replReader) bool { return r.u32("x") == 0 },
		"u64":     func(r *replReader) bool { return r.u64("x") == 0 },
		"cstring": func(r *replReader) bool { return r.cstring("x") == "" },
		"bytes":   func(r *replReader) bool { return r.bytes(1, "x") == nil },
	} {
		r := replReader{b: body}
		_ = r.cstring("the name")
		first := r.err
		if !errors.Is(first, ErrProtocol) {
			t.Fatalf("a string with no NUL: err %v, want ErrProtocol", first)
		}
		if !read(&r) {
			t.Errorf("%s after a failure returned bytes of the message", name)
		}
		if len(r.b) != len(body) {
			t.Errorf("%s after a failure consumed %d bytes", name, len(body)-len(r.b))
		}
		if !errors.Is(r.err, first) {
			t.Errorf("%s after a failure replaced its error: %v", name, r.err)
		}
	}
}

// A Relation whose namespace does not end is refused without sizing its
// columns from the bytes behind it: eight bytes asked for 65,535 columns,
// two megabytes.
func TestARelationWithNoNamespaceEndAllocatesNoColumns(t *testing.T) {
	const runs, most = 20, 64 << 10
	perDecode := func(body []byte) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			var d replDecoder
			if _, _, _, err := d.decode(body, 0, nil, nil, nil); !errors.Is(err, ErrProtocol) {
				t.Fatalf("decode of %x: err %v, want ErrProtocol", body, err)
			}
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / runs
	}
	if got := perDecode([]byte{'R', 0, 0, 0, 1, 'x', 0xFF, 0xFF}); got > most {
		t.Errorf("a Relation of 8 bytes, its namespace unended, allocated %d bytes, want at most %d", got, most)
	}
	if got := perDecode([]byte{'R', 0, 0, 0, 1, 's', 0, 't', 0, 'd', 0xFF, 0xFF}); got > most {
		t.Errorf("a Relation declaring 65535 columns and holding none allocated %d bytes, want at most %d", got, most)
	}
}
