package postgres_test

import (
	"fmt"
	"strings"
	"testing"

	pk "github.com/mlagarrigue/sluice/database/postgres"
)

// The documentation of Config.String says where its hiding stops. A Config kept by
// value in an unexported field of the caller's struct is printed field by
// field, secret included, and %w and %p print it wherever it is; a pointer
// in such a field prints as an address under %v, but %s still prints what
// it points to.
func TestConfigPrintedByTheLimitsItsDocumentationNames(t *testing.T) {
	cfg := pk.Config{Password: "hunter2zz"}
	byValue := struct{ cfg pk.Config }{cfg}
	byPointer := struct{ cfg *pk.Config }{&cfg}
	shows := func(verb string, v any) bool { return strings.Contains(printedBy(verb, v), "hunter2zz") }
	for _, tc := range []struct {
		name string
		verb string
		v    any
		want bool
	}{
		{"value in an unexported field, %v", "%v", byValue, true},
		{"value in an unexported field, %s", "%s", byValue, true},
		{"value alone, %w", "%w", cfg, true},
		{"value alone, %p", "%p", cfg, true},
		{"value alone, %v", "%v", cfg, false},
		{"pointer in an unexported field, %v", "%v", byPointer, false},
		{"pointer in an unexported field, %s", "%s", byPointer, true},
	} {
		if got := shows(tc.verb, tc.v); got != tc.want {
			t.Errorf("%s: shows the secret %v, documented as %v", tc.name, got, tc.want)
		}
	}
}

// printedBy prints v with a verb vet refuses to see on it: the verb is the subject.
func printedBy(verb string, v any) string { return fmt.Sprintf(verb, v) }
