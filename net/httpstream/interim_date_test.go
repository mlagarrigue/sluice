package httpstream

import (
	"errors"
	"testing"
)

// An interim response's fields are held to a final response's rules, Date
// among them: one HTTP-date, as an IMF-fixdate (RFC 9110 §5.6.7, §6.6.1).
func TestInterimHoldsADateToTheRulesOfAFinalResponse(t *testing.T) {
	date := func(v string) Header { return Header{Name: []byte("Date"), Value: []byte(v)} }
	good := date("Mon, 14 Dec 2026 10:00:00 GMT")
	for _, tc := range []struct {
		name    string
		fields  []Header
		refused bool
	}{
		{"one IMF-fixdate", []Header{good}, false},
		{"not a date", []Header{date("yesterday")}, true},
		{"two dates", []Header{good, date("Mon, 14 Dec 2026 10:00:01 GMT")}, true},
	} {
		if _, err := interimFields(tc.fields); errors.Is(err, ErrMalformed) != tc.refused {
			t.Errorf("%s: interimFields = %v, want it refused: %v", tc.name, err, tc.refused)
		}
	}
}
