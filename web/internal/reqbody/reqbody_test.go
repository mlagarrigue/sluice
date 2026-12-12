package reqbody

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// RFC 9110 §8.3.1: "media-type = type "/" subtype parameters", type and
// subtype each a token. A Content-Type is one media type, not a list: a
// value carrying a comma passed the JSON gate whenever its tail ended in a
// +json subtype, while a hop reading the first member read the body as
// whatever that member named — two hops reading one request differently.
func TestJSONMediaTypeTakesOneMediaType(t *testing.T) {
	for _, tc := range []struct {
		value string
		json  bool
	}{
		{"application/json", true},
		{"application/merge-patch+json", true},
		{"APPLICATION/JSON; charset=utf-8", true},
		{" application/problem+json ;charset=utf-8", true},
		{"text/plain, a/b+json", false},
		{"a/b+json, text/plain", false},
		{"application/x-www-form-urlencoded, a/b+json", false},
		{"application/+json", false},
		{"/x+json", false},
		{"application/json/x+json", false},
		{"application /json", false},
		{"text/plain", false},
		{"", false},
	} {
		if got := JSONMediaType(tc.value); got != tc.json {
			t.Errorf("JSONMediaType(%q) = %v, want %v", tc.value, got, tc.json)
		}
		if got := JSONMediaType([]byte(tc.value)); got != tc.json {
			t.Errorf("JSONMediaType([]byte(%q)) = %v, want %v", tc.value, got, tc.json)
		}
	}
	// It runs on every request that carries a body.
	v := []byte("application/merge-patch+json; charset=utf-8")
	if n := testing.AllocsPerRun(100, func() { _ = JSONMediaType(v) }); n != 0 {
		t.Errorf("JSONMediaType allocates %v times per call, want none", n)
	}
}

// encoding/json quotes an unknown field's name with %q; the client must get
// back the name it sent, not the escaped rendering.
func TestMalformedArgsReturnsTheUnknownFieldAsSent(t *testing.T) {
	for _, name := range []string{"plain", `a"b`, "tab\tx", `back\slash`, "caf\u00e9", "nul\x00"} {
		doc, err := json.Marshal(map[string]int{name: 1})
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(strings.NewReader(string(doc)))
		dec.DisallowUnknownFields()
		err = dec.Decode(&struct{}{})
		args := MalformedArgs(err)
		if got := args["field"]; got != name {
			t.Errorf("field for %q = %q, want %q (err %v)", name, got, name, err)
		}
	}
}

// A name that does not unquote must neither panic nor carry the error text.
func TestMalformedArgsDropsAnUnquotableFieldName(t *testing.T) {
	if got := MalformedArgs(errors.New(`json: unknown field "a`)); got != nil {
		t.Errorf("MalformedArgs = %v, want nil", got)
	}
}
