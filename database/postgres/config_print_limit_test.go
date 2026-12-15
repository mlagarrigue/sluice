package postgres_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice/database/postgres"
)

// Config.String's documentation says where the hiding of the password
// stops, and this holds it to what fmt, encoding/json and slog do.
func TestConfigPrintedWhereItsDocumentationSaysTheHidingStops(t *testing.T) {
	cfg := postgres.Config{Password: "hunter2zz"}
	byValue := struct{ cfg postgres.Config }{cfg}
	byPointer := struct{ cfg *postgres.Config }{&cfg}
	exported := struct{ Cfg postgres.Config }{cfg}
	exportedPointer := struct{ Cfg *postgres.Config }{&cfg}
	shows := func(s string) bool { return strings.Contains(s, "hunter2zz") }
	logged := func(h func(*bytes.Buffer) slog.Handler, v any) bool {
		var b bytes.Buffer
		slog.New(h(&b)).Info("x", "v", v)
		return shows(b.String())
	}
	text := func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) }
	js := func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) }
	marshalled := func(v any) bool {
		b, err := json.Marshal(v)
		return err == nil && shows(string(b))
	}
	for _, tc := range []struct {
		name string
		got  bool
		want bool
	}{
		{"value in an unexported field, %v", shows(printedBy("%v", byValue)), true},
		{"value in an unexported field, %s", shows(printedBy("%s", byValue)), true},
		{"value in an unexported field, slog text", logged(text, byValue), true},
		{"value in an unexported field, slog JSON", logged(js, byValue), false},
		{"value in an unexported field, encoding/json", marshalled(byValue), false},
		{"value in an exported field, slog JSON", logged(js, exported), true},
		{"value in an exported field, encoding/json", marshalled(exported), true},
		{"value alone, %w", shows(printedBy("%w", cfg)), true},
		{"value alone, %p", shows(printedBy("%p", cfg)), true},
		{"value alone, %v", shows(printedBy("%v", cfg)), false},
		{"pointer alone, %w", shows(printedBy("%w", &cfg)), true},
		{"pointer alone, %v", shows(printedBy("%v", &cfg)), false},
		{"value in an exported field, %w", shows(printedBy("%w", exported)), true},
		{"value in an exported field, %p", shows(printedBy("%p", exported)), true},
		{"pointer in an unexported field, %v", shows(printedBy("%v", byPointer)), false},
		{"pointer in an unexported field, %s", shows(printedBy("%s", byPointer)), true},
		{"pointer in an unexported field, %w", shows(printedBy("%w", byPointer)), false},
		{"pointer in an unexported field, slog text", logged(text, byPointer), false},
		{"pointer in an unexported field, slog JSON", logged(js, byPointer), false},
		{"pointer in an exported field, encoding/json", marshalled(exportedPointer), true},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: shows the secret %v, documented as %v", tc.name, tc.got, tc.want)
		}
	}
}

// printedBy prints v with a verb vet refuses to see on it: the verb is the subject.
func printedBy(verb string, v any) string { return fmt.Sprintf(verb, v) }
