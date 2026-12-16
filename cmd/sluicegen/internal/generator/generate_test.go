package generator

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The drift guard, and the reason the generated file is committed at all:
// generated code that lives only on the machine that ran the generator is
// code nobody reviews and nothing compiles until it is too late. Regenerating
// and comparing makes a generator change that nobody re-ran fail the build.
func TestCommittedOutputIsCurrent(t *testing.T) {
	for _, tc := range []struct{ typ, src, out string }{
		{"Order", "../../../../database/postgres/internal/entity/order.go", "../../../../database/postgres/internal/entity/order_hydrate.go"},
		{"Product", "../../../../database/postgres/internal/entity/product.go", "../../../../database/postgres/internal/entity/product_hydrate.go"},
	} {
		in, err := os.ReadFile(tc.src)
		if err != nil {
			t.Fatal(err)
		}
		generated, err := generate(in, filepath.Base(tc.src), tc.typ)
		if err != nil {
			t.Fatalf("generate(%s) returned %v", tc.typ, err)
		}
		committed, err := os.ReadFile(tc.out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(generated, committed) {
			t.Errorf("%s is out of date — run go generate ./...", tc.out)
		}
	}
}

// The mappings beyond the plain scalars: every text type a string can hold,
// bytes copied out of the row buffer, an exact decimal, and a date selected
// by the tag. The committed Product fixture compiles them; this asserts what
// they render to.
func TestGeneratedMappings(t *testing.T) {
	src := []byte(`package fixture

import (
	"time"

	"github.com/mlagarrigue/sluice/database/postgres"
)

type Thing struct {
	Code  string           ` + "`db:\"code\"`" + `
	Blob  []byte           ` + "`db:\"blob\"`" + `
	Price pgtype.Numeric ` + "`db:\"price\"`" + `
	Day   time.Time        ` + "`db:\"day,date\"`" + `
	At    time.Time        ` + "`db:\"at\"`" + `
}
`)
	out, err := generate(src, "fixture.go", "Thing")
	if err != nil {
		t.Fatalf("generate returned %v", err)
	}
	got := string(out)
	for _, want := range []string{
		"pgtype.OIDBPChar", "pgtype.OIDName",
		"e.Blob = slices.Clone(b)",
		"pgtype.DecodeNumeric(b)", "pgtype.OIDNumeric",
		`case "day":`, "pgtype.DecodeDate(b)", "f.TypeOID != pgtype.OIDDate {",
		"f.TypeOID != pgtype.OIDTimestampTZ && f.TypeOID != pgtype.OIDTimestamp {",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q\n%s", want, got)
		}
	}
	if strings.Contains(got, `"day,date"`) {
		t.Error("the tag option leaked into the column name")
	}
}

func TestDateOptionRefusals(t *testing.T) {
	for name, field := range map[string]string{
		"not a time.Time": "N int64 `db:\"n,date\"`",
		"unknown option":  "N int64 `db:\"n,bogus\"`",
	} {
		_, err := generate([]byte("package p\ntype T struct{ "+field+" }\n"), "p.go", "T")
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What the generator makes of each field shape, asserted on the output rather
// than on internals: the tag renames a column, its absence takes the
// snake_case of the field, a pointer becomes a nullable branch, "-" opts out,
// and an unexported field is not a column.
func TestGeneratedShapes(t *testing.T) {
	src := []byte(`package fixture

import "time"

type Thing struct {
	ID        int64     ` + "`db:\"id\"`" + `
	TotalCost float64
	CustomerID int64
	Note      *string   ` + "`db:\"note\"`" + `
	Score     pgtype.Null[int32]
	Skipped   int64     ` + "`db:\"-\"`" + `
	hidden    int64
	At        time.Time ` + "`db:\"at\"`" + `
}
`)
	out, err := generate(src, "fixture.go", "Thing")
	if err != nil {
		t.Fatalf("generate returned %v", err)
	}
	got := string(out)

	tests := []struct {
		name  string
		want  string
		found bool
	}{
		{"the tag names the column", `case "id":`, true},
		{"no tag means snake_case", `case "total_cost":`, true},
		{"an acronym stays whole", `case "customer_id":`, true},
		{"a pointer field is nullable", "e.Note = &v", true},
		{"a Null[T] field is nullable without a pointer", "e.Score = pgtype.Null[int32]{Value: v, Valid: true}", true},
		{"a Null[T] field decodes as T", "pgtype.DecodeInt4(b)", true},
		{`db:"-" opts out`, "Skipped", false},
		{"an unexported field is not a column", "hidden", false},
		{"the type OID is checked", "pgtype.OIDInt8", true},
		{"a text column accepts varchar", "pgtype.OIDVarchar", true},
		{"the loop is row-major", "for i, row := range rows {", true},
		// Two same-named result columns — an ordinary join — used to bind
		// last-wins with no error: silent wrong data chosen by the SELECT's
		// column order. The binder must refuse a column it already bound.
		{"a doubled column is refused at bind time", "appears more than once in the result", true},
		// The bind-once loop every caller wrote by hand, emitted once.
		{"a collection over the source", "func CollectThing(dst []Thing, src sluice.Source[postgres.Row]) ([]Thing, error)", true},
		// What the result cannot fit is told apart from a transport failure
		// by errors.Is, which needs every such error to wrap the sentinel.
		{"a bind refusal wraps ErrCodec", "cannot hold: %w\", f.Name, f.TypeOID, pgtype.ErrCodec)", true},
		{"a missing column wraps ErrCodec", `for Thing.TotalCost: %w", "total_cost", pgtype.ErrCodec)`, true},
		{"an unexpected NULL wraps ErrNullValue", "postgres.ErrNullValue)", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if strings.Contains(got, tt.want) != tt.found {
				t.Errorf("output contains %q = %v, want %v\n%s", tt.want, !tt.found, tt.found, got)
			}
		})
	}
}

// A struct of nullable strings hydrates without an error to report, and the
// variables only an error reads must go with it: an unused one does not
// compile.
func TestGeneratedCodeDeclaresOnlyWhatItUses(t *testing.T) {
	for name, field := range map[string]string{
		"no column can fail": "Note *string",
		"one column can":     "Note *string; ID int64",
	} {
		src := "package fixture\n\ntype Thing struct {\n\t" + field + "\n}\n"
		out, err := generate([]byte(src), "thing.go", "Thing")
		if err != nil {
			t.Fatalf("%s: generate returned %v", name, err)
		}
		fset := token.NewFileSet()
		var files []*ast.File
		for file, text := range map[string]string{"thing.go": src, "thing_hydrate.go": string(out)} {
			f, err := parser.ParseFile(fset, file, text, 0)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			files = append(files, f)
		}
		// The imports are not resolved: what is looked for is in the
		// functions' own scopes, which the checker judges without them.
		conf := types.Config{Error: func(err error) {
			if strings.Contains(err.Error(), "declared and not used") {
				t.Errorf("%s: %v\n%s", name, err, out)
			}
		}}
		_, _ = conf.Check("fixture", fset, files, nil)
	}
}

// An unexported type gets unexported hydrators, so that a program's own
// struct — in package main, say — exports nothing it did not mean to; an
// exported one keeps the names it always had.
func TestGeneratedNamesFollowTheType(t *testing.T) {
	for _, tc := range []struct {
		typ  string
		want []string
	}{
		{"order", []string{"type orderPlan struct", "func bindOrder(", "func hydrateOrder(", "func collectOrder("}},
		{"Order", []string{"type OrderPlan struct", "func BindOrder(", "func HydrateOrder(", "func CollectOrder("}},
	} {
		src := []byte("package main\n\ntype " + tc.typ + " struct {\n\tID int64 `json:\"id\"`\n}\n")
		out, err := generate(src, "main.go", tc.typ)
		if err != nil {
			t.Fatalf("generate(%s) returned %v", tc.typ, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s: the output lacks %q", tc.typ, w)
			}
		}
	}
}

// A Go type the generator does not understand is refused at generation time.
// Guessing at runtime is how a connector ends up storing something plausible
// and wrong.
func TestUnknownTypeIsRefused(t *testing.T) {
	src := []byte(`package fixture

type Thing struct {
	Weird map[string]int ` + "`db:\"weird\"`" + `
}
`)
	_, err := generate(src, "fixture.go", "Thing")
	if err == nil {
		t.Fatal("a field of an unmapped type was accepted")
	}
	if !strings.Contains(err.Error(), "no decoder") {
		t.Errorf("error = %v, want it to name the missing decoder", err)
	}
}

// The refusal names the type as written. It used to render anything but an
// identifier, selector or array as "?", and an array with a named length as
// "[]byte" — which matched the bytea decoder for a field it cannot fill.
func TestUnknownTypeIsNamedInTheError(t *testing.T) {
	for _, typ := range []string{"map[string]int", "[N]byte", "chan int", "func()", "struct{}"} {
		src := []byte("package fixture\n\nconst N = 4\n\ntype Thing struct {\n\tF " + typ + " `db:\"f\"`\n}\n")
		_, err := generate(src, "fixture.go", "Thing")
		if err == nil {
			t.Errorf("%s: accepted", typ)
			continue
		}
		if !strings.Contains(err.Error(), strconv.Quote(typ)) {
			t.Errorf("%s: error = %v, want the type named", typ, err)
		}
	}
}

func TestGenerateErrors(t *testing.T) {
	tests := []struct {
		name string
		src  string
		typ  string
		want string
	}{
		{"missing type", "package p\n", "Absent", "no struct type"},
		{"not a struct", "package p\ntype Absent int\n", "Absent", "no struct type"},
		{"no usable fields", "package p\ntype T struct{ hidden int }\n", "T", "no hydratable"},
		{"embedded field", "package p\ntype E struct{ X int64 }\ntype T struct{ E }\n", "T", "embedded"},
		{"unparsable", "package\n", "T", "parsing"},
		// Two fields on one column render duplicate cases in the binder's
		// switch. The compiler rejects that while pointing at a DO NOT EDIT
		// file, with nothing to say which fields collided — so the generator
		// says it instead, and names both.
		// **T used to be read as *T, and the generated `e.F = &v` did not
		// compile against it.
		{"pointer to pointer", "package p\ntype T struct{ ID **int64 }\n", "T", "pointer to a pointer"},
		{"pointer to pointer, other type", "package p\nimport \"time\"\ntype T struct{ At **time.Time }\n", "T", "T.At"},
		// Null[T] is the other spelling of nullable; combining the two is
		// an absence said twice.
		{"pointer to Null", "package p\ntype T struct{ ID *pgtype.Null[int64] }\n", "T", "pointer to a pgtype.Null"},
		{"Null of pointer", "package p\ntype T struct{ ID pgtype.Null[*int64] }\n", "T", "Null of a pointer"},
		{"Null of an unknown type", "package p\ntype T struct{ ID pgtype.Null[uint8] }\n", "T", `"uint8"`},
		{
			"colliding columns",
			"package p\ntype T struct{\n\tUserID int64\n\tOwner int64 `db:\"user_id\"`\n}\n",
			"T", "both resolve to column",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := generate([]byte(tt.src), "fixture.go", tt.typ)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestSnakeCase(t *testing.T) {
	tests := []struct{ in, want string }{
		{"ID", "id"},
		{"Total", "total"},
		{"TotalCost", "total_cost"},
		{"CustomerID", "customer_id"},
		{"HTTPStatus", "http_status"},
		{"CreatedAt", "created_at"},
		{"A", "a"},
	}
	for _, tt := range tests {
		if got := snakeCase(tt.in); got != tt.want {
			t.Errorf("snakeCase(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// The db tag follows reflect.StructTag's grammar, because that is the grammar
// every other tool reading the same tag uses: a tag the compiler's vet and
// encoding/json accept means the same thing here.
func TestColumnNameFromTag(t *testing.T) {
	tests := []struct {
		tag, want string
		skip      bool
	}{
		{"`db:\"id\"`", "id", false},
		{"`json:\"x\" db:\"id\"`", "id", false},
		{"`json:\"x\"   db:\"id\"`", "id", false},
		{"`db:\"id\" json:\"x\"`", "id", false},
		{"`db:\"a\\\"b\"`", `a"b`, false},
		{"`json:\"x\"`", "field_name", false},
		{"`db:\"-\"`", "", true},
		{"`db:\"\"`", "field_name", false},
		{"``", "field_name", false},
		{"`malformed`", "field_name", false},
		{"`json:x db:\"id\"`", "field_name", false},
		{"`db:\"id`", "field_name", false},
		{"`json:\"x\" junk db:\"id\"`", "field_name", false},
		{`"db:\"id\""`, "id", false},
	}
	for _, tt := range tests {
		got, skip := columnName("FieldName", &ast.BasicLit{Kind: token.STRING, Value: tt.tag})
		if got != tt.want || skip != tt.skip {
			t.Errorf("columnName(%s) = %q, %v; want %q, %v", tt.tag, got, skip, tt.want, tt.skip)
		}
	}
	if got, _ := columnName("FieldName", nil); got != "field_name" {
		t.Errorf("columnName without a tag = %q", got)
	}
}

// run is thin, and it is the part a user actually invokes: the flags, the
// GOFILE go:generate sets, and the default output name. Untested glue that
// writes files is still glue that writes files.
func TestRun(t *testing.T) {
	src := "package fixture\n\ntype Thing struct {\n\tID int64 `db:\"id\"`\n}\n"

	t.Run("writes the default output name", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "thing.go")
		if err := os.WriteFile(in, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Run("Thing", in, ""); err != nil {
			t.Fatalf("run returned %v", err)
		}
		out := filepath.Join(dir, "thing_hydrate.go")
		b, err := os.ReadFile(out) //nolint:gosec // G304: a path this test just built in its own temp dir
		if err != nil {
			t.Fatalf("the default output %s was not written: %v", out, err)
		}
		if !strings.Contains(string(b), "func HydrateThing(") {
			t.Errorf("the output does not hold the hydrator:\n%s", b)
		}
	})

	t.Run("takes the input from GOFILE", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "thing.go")
		if err := os.WriteFile(in, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOFILE", in)
		out := filepath.Join(dir, "custom.go")
		if err := Run("Thing", "", out); err != nil {
			t.Fatalf("run returned %v", err)
		}
		if _, err := os.Stat(out); err != nil {
			t.Errorf("the named output was not written: %v", err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		t.Setenv("GOFILE", "")
		tests := []struct {
			name         string
			typ, in, out string
			want         string
		}{
			{"no type", "", "x.go", "", "-type is required"},
			{"no input and no GOFILE", "Thing", "", "", "-in is required"},
			{"unreadable input", "Thing", "/nonexistent/x.go", "", "no such file"},
			{"unknown type in a real file", "Absent", "generate.go", "", "no struct type"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				err := Run(tt.typ, tt.in, tt.out)
				if err == nil {
					t.Fatal("no error")
				}
				if !strings.Contains(err.Error(), tt.want) {
					t.Errorf("error = %v, want it to mention %q", err, tt.want)
				}
			})
		}
	})

	// The generated code exists, and the place it goes does not: go:generate
	// must fail, not report success with nothing written.
	t.Run("unwritable output", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "thing.go")
		if err := os.WriteFile(in, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "missing", "thing_hydrate.go")
		if err := Run("Thing", in, out); err == nil {
			t.Fatalf("Run wrote into a directory that does not exist and returned no error")
		}
	})
}
