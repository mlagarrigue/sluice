package web_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/web"
)

// HMACConfig.String's documentation says where the hiding of the keys stops,
// and this holds it to what fmt does. The keys are bytes, so a printer that
// shows them shows the decimal list of their first bytes.
func TestHMACConfigPrintedWhereItsDocumentationSaysTheHidingStops(t *testing.T) {
	cfg := web.HMACConfig{Secret: []byte("0123456789abcdef0123456789abcdef"), Audience: "a", Issuer: "i"}
	verifier, err := web.NewHMACVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	byValue := struct{ cfg web.HMACConfig }{cfg}
	byPointer := struct{ cfg *web.HMACConfig }{&cfg}
	shows := func(s string) bool { return strings.Contains(s, "48 49 50 51 52") }
	for _, tc := range []struct {
		name string
		got  bool
		want bool
	}{
		{"value in an unexported field, %v", shows(printedBy("%v", byValue)), true},
		{"value alone, %w", shows(printedBy("%w", cfg)), true},
		{"value alone, %p", shows(printedBy("%p", cfg)), true},
		{"value alone, %v", shows(printedBy("%v", cfg)), false},
		{"pointer alone, %w", shows(printedBy("%w", &cfg)), true},
		{"value in an exported field, %w", shows(printedBy("%w", struct{ Cfg web.HMACConfig }{cfg})), true},
		{"value in an exported field, %p", shows(printedBy("%p", struct{ Cfg web.HMACConfig }{cfg})), true},
		{"pointer in an unexported field, %v", shows(printedBy("%v", byPointer)), false},
		{"pointer in an unexported field, %s", shows(printedBy("%s", byPointer)), true},
		{"verifier, %w", shows(printedBy("%w", verifier)), true},
		{"verifier, %p", shows(printedBy("%p", verifier)), false},
		{"verifier, %v", shows(printedBy("%v", verifier)), false},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: shows the key %v, documented as %v", tc.name, tc.got, tc.want)
		}
	}
}

// printedBy prints v with a verb vet refuses to see on it: the verb is the subject.
func printedBy(verb string, v any) string { return fmt.Sprintf(verb, v) }
