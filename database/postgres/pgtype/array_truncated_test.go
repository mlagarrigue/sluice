package pgtype

import (
	"encoding/binary"
	"errors"
	"testing"
)

// truncatedArray is a one-dimensional array header declaring n elements of
// type oid, followed by body.
func truncatedArray(oid uint32, n int, body ...byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, 1)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, oid)
	b = binary.BigEndian.AppendUint32(b, uint32(n)) //nolint:gosec // G115: a test's small count
	b = binary.BigEndian.AppendUint32(b, 1)
	return append(b, body...)
}

// An array whose body stops short of its last element is refused. The body
// passes the four-bytes-per-element bound DecodeArray checks first, so the
// fast element loops of text, bytea and numeric stand guard with their
// len(body) < 4 test: inverted, it read the missing element's length out of
// an empty slice and panicked on what the server sent.
func TestATruncatedArrayBodyIsRefused(t *testing.T) {
	for name, decode := range map[string]func() error{
		"text": func() error {
			_, err := DecodeArray(Array[string]{}, truncatedArray(OIDText, 2, 0, 0, 0, 4, 'a', 'b', 'c', 'd'), TextCodec())
			return err
		},
		"bytea": func() error {
			_, err := DecodeArray(Array[[]byte]{}, truncatedArray(OIDBytea, 2, 0, 0, 0, 4, 1, 2, 3, 4), ByteaCodec())
			return err
		},
		"numeric": func() error {
			_, err := DecodeArray(Array[Numeric]{}, truncatedArray(OIDNumeric, 3, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0), NumericCodec())
			return err
		},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panicked on a truncated body: %v", name, r)
				}
			}()
			if err := decode(); err == nil {
				t.Errorf("%s: no error for a missing element", name)
			}
		}()
	}
}

// An array that carries more elements than it declares is refused wherever
// its NULLs stand. The type's loop stops at a NULL and resumes after it for
// the elements still missing: resumed for as many as were declared, it would
// take a surplus that long for the array's own.
func TestASurplusPastANullIsRefused(t *testing.T) {
	const declared = 3
	body := binary.BigEndian.AppendUint32(nil, 4) // the first element, 1
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, nullElement)
	for v := range uint32(4) { // one element of the array's, three past it
		body = binary.BigEndian.AppendUint32(body, 4)
		body = binary.BigEndian.AppendUint32(body, v)
	}
	for _, tc := range []struct {
		surplus int
		refused bool
	}{{0, false}, {1, true}, {2, true}, {3, true}} {
		raw := truncatedArray(OIDInt4, declared, body[:len(body)-8*(3-tc.surplus)]...)
		a, err := DecodeArray(Array[int32]{}, raw, Int4Codec())
		switch {
		case tc.refused && !errors.Is(err, ErrCodec):
			t.Errorf("%d elements past the %d declared: %d elements, err %v, want ErrCodec", tc.surplus, declared, len(a.Elems), err)
		case !tc.refused && (err != nil || len(a.Elems) != declared):
			t.Errorf("control: the array as declared: %d elements, err %v, want %d", len(a.Elems), err, declared)
		}
	}
}
