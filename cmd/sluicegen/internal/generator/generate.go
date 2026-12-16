// Package generator is sluicegen's work: it reads the Go source of a struct
// and writes the code that hydrates it from decoded PostgreSQL rows. The
// command (cmd/sluicegen) parses the flags and calls [Run]; what is generated,
// and why, is said there.
//
// It is a package of its own, not part of the command, so that it can be
// mutation tested: gremlins finds the package a mutant belongs to by a
// directory ending in the package's name, which a package main has none of,
// and runs the module root's tests instead of these.
package generator

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"unicode"
	"unicode/utf8"
)

// column is one field of the entity, resolved to how it is decoded.
type column struct {
	Field      string   // Go field name
	Name       string   // column name in SQL
	Decode     string   // expression decoding `b` into the field's type
	OIDs       []string // acceptable type OIDs, by their constant names
	Nullable   bool     // the Go field is a pointer or a Null[T], so NULL is expressible
	Present    string   // expression wrapping a decoded `v` for a nullable field: &v or a valid pgtype.Null
	GoType     string   // the Go type, for the nullable branch
	Infallible bool     // Decode cannot fail, so no error branch is rendered
}

// generatedFormat is stamped into every generated file's header. It names
// the contract between the generator and the postgres and pgtype symbols
// the generated code calls: it changes when the generated code's shape
// changes, so a file produced by an older generator can be told apart from
// one that merely needs regenerating.
const generatedFormat = 4

// entity is what the template renders.
type entity struct {
	Package string
	Type    string
	Columns []column
	Format  int

	// The generated names: Bind, Hydrate and Collect followed by the type's
	// name, and the type's name followed by Plan, unexported when the type
	// is — a hydrator is as visible as what it hydrates.
	Plan, Bind, Hydrate, Collect string
}

// Fallible says whether hydrating a row can fail, so that the template
// declares what only its error branches read when there is one: a struct of
// nullable strings has none.
func (e entity) Fallible() bool {
	return slices.ContainsFunc(e.Columns, func(c column) bool { return !c.Nullable || !c.Infallible })
}

// typeMapping says how each supported Go type is decoded and which PostgreSQL
// types may legitimately feed it.
//
// A type absent from this table is a compile-time refusal rather than a
// runtime surprise: a field this generator does not understand means the
// entity and the schema disagree about something, and guessing is how a
// connector ends up storing a struct's address in a text column.
var typeMapping = map[string]struct {
	decode string
	oids   []string
	// infallible marks a decode expression that cannot fail — a plain
	// conversion — so the generator emits no error branch for it: any text
	// of any length is a valid Go string, and an `if err != nil` on an err
	// that is always nil is dead code in a DO NOT EDIT file.
	infallible bool
}{
	"int64":   {decode: "pgtype.DecodeInt8(b)", oids: []string{"pgtype.OIDInt8"}},
	"int32":   {decode: "pgtype.DecodeInt4(b)", oids: []string{"pgtype.OIDInt4"}},
	"int16":   {decode: "pgtype.DecodeInt2(b)", oids: []string{"pgtype.OIDInt2"}},
	"float64": {decode: "pgtype.DecodeFloat8(b)", oids: []string{"pgtype.OIDFloat8"}},
	"float32": {decode: "pgtype.DecodeFloat4(b)", oids: []string{"pgtype.OIDFloat4"}},
	"bool":    {decode: "pgtype.DecodeBool(b)", oids: []string{"pgtype.OIDBool"}},
	// text, varchar, char(n) and name all travel as their characters in
	// binary format; char(n) keeps its blank padding, as the server stores it.
	"string": {decode: "string(b)", oids: []string{"pgtype.OIDText", "pgtype.OIDVarchar", "pgtype.OIDBPChar", "pgtype.OIDName"}, infallible: true},
	// The row's bytes are the reader's buffer, reused for the next batch, so
	// the field gets its own copy.
	"[]byte":         {decode: "slices.Clone(b)", oids: []string{"pgtype.OIDBytea"}, infallible: true},
	"pgtype.Numeric": {decode: "pgtype.DecodeNumeric(b)", oids: []string{"pgtype.OIDNumeric"}},
	"time.Time":      {decode: "pgtype.DecodeTimestampTZ(b)", oids: []string{"pgtype.OIDTimestampTZ", "pgtype.OIDTimestamp"}},
	"[16]byte":       {decode: "pgtype.DecodeUUID(b)", oids: []string{"pgtype.OIDUUID"}},
}

// generate produces the hydration source for one struct type found in src.
//
// src is the Go source of a single file, filename names it in errors, and
// typeName is the struct to hydrate; the output's package clause is the
// input's own. Returning the bytes rather than writing them is what makes this
// testable against a golden file, which is the only way a generator's output
// stays reviewed.
func generate(src []byte, filename, typeName string) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", filename, err)
	}

	st, err := findStruct(file, typeName)
	if err != nil {
		return nil, err
	}

	e := entity{Package: file.Name.Name, Type: typeName, Format: generatedFormat, Plan: typeName + "Plan"}
	e.Bind, e.Hydrate, e.Collect = "Bind"+typeName, "Hydrate"+typeName, "Collect"+typeName
	if first, size := utf8.DecodeRuneInString(typeName); !unicode.IsUpper(first) {
		title := string(unicode.ToUpper(first)) + typeName[size:]
		e.Bind, e.Hydrate, e.Collect = "bind"+title, "hydrate"+title, "collect"+title
	}
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			return nil, fmt.Errorf("%s: embedded fields are not supported — name the columns explicitly", typeName)
		}
		for _, name := range f.Names {
			if !name.IsExported() {
				continue // an unexported field is not part of the row
			}
			col, err := columnFor(typeName, name.Name, f)
			if err != nil {
				return nil, err
			}
			if col == nil {
				continue // explicitly skipped with `db:"-"`
			}
			e.Columns = append(e.Columns, *col)
		}
	}
	if len(e.Columns) == 0 {
		return nil, fmt.Errorf("%s has no hydratable exported fields", typeName)
	}
	// Two fields resolving to one column would render duplicate switch cases
	// in the binder — a compile error pointing into a DO NOT EDIT file with no
	// hint of which fields collided. Refused here, naming both.
	byColumn := make(map[string]string, len(e.Columns))
	for _, c := range e.Columns {
		if prev, dup := byColumn[c.Name]; dup {
			return nil, fmt.Errorf("%s: fields %s and %s both resolve to column %q — rename one with a db tag",
				typeName, prev, c.Field, c.Name)
		}
		byColumn[c.Name] = c.Field
	}

	var buf bytes.Buffer
	if err := hydrateTemplate.Execute(&buf, e); err != nil {
		return nil, fmt.Errorf("rendering %s: %w", typeName, err)
	}
	// Formatting here rather than trusting the template: a generator whose
	// output has to be tidied by hand is a generator nobody runs twice.
	out, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("formatting the generated %s hydrator: %w\n%s", typeName, err, buf.String())
	}
	return out, nil
}

func findStruct(file *ast.File, typeName string) (*ast.StructType, error) {
	var found *ast.StructType
	ast.Inspect(file, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != typeName {
			return true
		}
		if st, ok := ts.Type.(*ast.StructType); ok {
			found = st
		}
		return false
	})
	if found == nil {
		return nil, fmt.Errorf("no struct type %q in the file", typeName)
	}
	return found, nil
}

// columnFor resolves one field to a column, or nil when the field opts out.
func columnFor(typeName, fieldName string, f *ast.Field) (*column, error) {
	name, skip := columnName(fieldName, f.Tag)
	if skip {
		return nil, nil
	}

	// A field says its column may be NULL in one of two ways: a pointer, or
	// a pgtype.Null[T]. Saying it twice has no meaning the generated code
	// could give it — `e.F = &v` would not even compile against **T, and a
	// Null[*T] or *Null[T] would be an absence with two spellings — so it is
	// refused here, where the message can name the field, rather than in a
	// DO NOT EDIT file.
	if star, ok := f.Type.(*ast.StarExpr); ok {
		if _, multi := star.X.(*ast.StarExpr); multi {
			return nil, fmt.Errorf("%s.%s: a pointer to a pointer is not supported — a nullable column is a single pointer, *T",
				typeName, fieldName)
		}
		if isNullType(star.X) {
			return nil, fmt.Errorf("%s.%s: a pointer to a pgtype.Null is not supported — a nullable column is either *T or pgtype.Null[T]",
				typeName, fieldName)
		}
	}
	if inner, ok := nullOf(f.Type); ok {
		if _, star := inner.(*ast.StarExpr); star {
			return nil, fmt.Errorf("%s.%s: a pgtype.Null of a pointer is not supported — a nullable column is either *T or pgtype.Null[T]",
				typeName, fieldName)
		}
	}
	goType, nullable, present := typeExpr(f.Type)
	m, ok := typeMapping[goType]
	if !ok {
		return nil, fmt.Errorf("%s.%s: no decoder for Go type %q — add one to the generator rather than guessing at runtime",
			typeName, fieldName, goType)
	}
	col := &column{
		Field:      fieldName,
		Name:       name,
		Decode:     m.decode,
		OIDs:       m.oids,
		Nullable:   nullable,
		Present:    present,
		GoType:     goType,
		Infallible: m.infallible,
	}
	switch opt := tagOption(f.Tag); opt {
	case "":
	case "date":
		// date is four bytes of days where timestamp and timestamptz are
		// eight of microseconds, so it needs its own decoder. Chosen here
		// from the tag rather than at bind time from the OID: a per-row
		// branch between the two measured +12% on the generated hydrator
		// for every time.Time field, date or not.
		if goType != "time.Time" {
			return nil, fmt.Errorf("%s.%s: the date option needs a time.Time field, not %s", typeName, fieldName, goType)
		}
		col.Decode, col.OIDs = dateMapping.decode, dateMapping.oids
	default:
		return nil, fmt.Errorf("%s.%s: unknown db tag option %q", typeName, fieldName, opt)
	}
	return col, nil
}

// dateMapping is time.Time read from a date column, selected with the `date`
// tag option: `db:"released,date"`.
var dateMapping = struct {
	decode string
	oids   []string
}{decode: "pgtype.DecodeDate(b)", oids: []string{"pgtype.OIDDate"}}

// tagOption returns what follows the column name in the `db` tag, if anything.
func tagOption(tag *ast.BasicLit) string {
	if tag == nil {
		return ""
	}
	unquoted, err := strconv.Unquote(tag.Value)
	if err != nil {
		return ""
	}
	v, _ := reflect.StructTag(unquoted).Lookup("db")
	_, opt, _ := strings.Cut(v, ",")
	return opt
}

// columnName reads the `db` tag, falling back to the snake_case of the field
// name — the convention PostgreSQL schemas overwhelmingly use, and one a
// caller overrides per field rather than fighting globally.
func columnName(fieldName string, tag *ast.BasicLit) (name string, skip bool) {
	if tag != nil {
		if unquoted, err := strconv.Unquote(tag.Value); err == nil {
			// reflect.StructTag is a string type with a parser attached; no
			// reflect.Type is built. Its grammar is the one vet and every
			// other tag reader apply, so the same tag means the same here.
			if v, ok := reflect.StructTag(unquoted).Lookup("db"); ok {
				v, _, _ = strings.Cut(v, ",") // options follow the name; see tagOption
				if v == "-" {
					return "", true
				}
				if v != "" {
					return v, false
				}
			}
		}
	}
	return snakeCase(fieldName), false
}

// typeExpr resolves a field's type to the Go type the mapping is keyed by,
// whether NULL is expressible, and how a present value is wrapped.
//
// Two spellings of nullable are accepted. `*T` is the one Go readers expect,
// and costs an allocation per row because the pointer the generated code
// takes escapes. `pgtype.Null[T]` is the form this package uses for its own
// arrays and column scans: a value beside a Valid bit, no pointer, no
// allocation — the same reason the batch decodes into one buffer plus
// offsets rather than a slice per row.
func typeExpr(e ast.Expr) (goType string, nullable bool, present string) {
	if star, ok := e.(*ast.StarExpr); ok {
		t, _, _ := typeExpr(star.X)
		return t, true, "&v"
	}
	if inner, ok := nullOf(e); ok {
		t, _, _ := typeExpr(inner)
		return t, true, "pgtype.Null[" + t + "]{Value: v, Valid: true}"
	}
	// ExprString renders any type expression as written, so a field the
	// mapping does not cover is named in the error — a map or a [N]byte with
	// a named length, not "?" or "[]byte", the latter matching the bytea
	// decoder for a type it cannot assign to.
	return types.ExprString(e), false, ""
}

// nullOf returns T when e is written pgtype.Null[T].
func nullOf(e ast.Expr) (ast.Expr, bool) {
	idx, ok := e.(*ast.IndexExpr)
	if !ok || !isNullType(idx.X) {
		return nil, false
	}
	return idx.Index, true
}

// isNullType reports whether e names pgtype.Null, with or without its type
// argument. The package is matched by the name the fixture imports it under,
// as typeMapping matches pgtype.Numeric: an aliased import is a type the
// generator does not know, and says so.
func isNullType(e ast.Expr) bool {
	if idx, ok := e.(*ast.IndexExpr); ok {
		e = idx.X
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Null" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "pgtype"
}

// snakeCase turns FieldName into field_name, and CustomerID into customer_id
// rather than customer_i_d.
func snakeCase(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) {
			prevLower := unicode.IsLower(runes[i-1])
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if prevLower || nextLower {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// Hydrate's loop runs row by row, every column of a row before the next row,
// rather than column by column across the batch: measured when the generator
// was first written, 31.2 ns a row against 34.7, and 26.3 against 37.6 on a
// batch of one. The reason stays here, not in the generated comment, which
// is read in the user's repository, where neither the measurement nor this
// project's documents are.
//
// The import block below is fixed, and that is a property of the output
// rather than an oversight: generated code infers every value's type with
// `:=`, so it never names time.Time or any other type a field might have. A
// decoder added to typeMapping that does name a type would have to extend it
// — and would fail the build immediately, since the generated file is
// compiled. The two groups are separated the way gofumpt wants them, so the
// generated file passes the project's formatter untouched.
var hydrateTemplate = template.Must(template.New("hydrate").Parse(`// Code generated by sluicegen (format {{.Format}}). DO NOT EDIT.

package {{.Package}}

import (
	"fmt"
	"slices"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
)

// {{.Plan}} binds {{.Type}}'s fields to the columns of one result.
//
// Binding happens once per result rather than once per row, and it is where
// two mistakes are caught that would otherwise be silent: a column that moved
// (columns are matched by name, never by position) and a column whose type
// changed under the entity. Both fail with an error that wraps
// pgtype.ErrCodec: the result does not match what {{.Type}} declares.
type {{.Plan}} struct {
{{- range .Columns}}
	col{{.Field}} int
{{- end}}
}

// {{.Bind}} resolves the columns {{.Type}} needs in the result described
// by fields.
func {{.Bind}}(fields []postgres.Field) ({{.Plan}}, error) {
	var p {{.Plan}}
{{range .Columns}}	p.col{{.Field}} = -1
{{end}}	for i, f := range fields {
		switch f.Name {
{{- range .Columns}}
		case {{printf "%q" .Name}}:
			if p.col{{.Field}} >= 0 {
				// Two columns of this name in one result — an ordinary join
				// does it. Last-wins binding would pick one silently, and
				// which one is a property of the SELECT's column order:
				// wrong data with no error. Alias one side instead.
				return p, fmt.Errorf("column %q appears more than once in the result and {{$.Type}}.{{.Field}} cannot choose between them — alias one in the query: %w", f.Name, pgtype.ErrCodec)
			}
			if {{range $i, $oid := .OIDs}}{{if $i}} && {{end}}f.TypeOID != {{$oid}}{{end}} {
				return p, fmt.Errorf("column %q is OID %d, which {{$.Type}}.{{.Field}} cannot hold: %w", f.Name, f.TypeOID, pgtype.ErrCodec)
			}
			p.col{{.Field}} = i
{{- end}}
		}
	}
{{range .Columns}}	if p.col{{.Field}} < 0 {
		return p, fmt.Errorf("the result has no column %q for {{$.Type}}.{{.Field}}: %w", {{printf "%q" .Name}}, pgtype.ErrCodec)
	}
{{end}}	return p, nil
}

// {{.Hydrate}} appends rows to dst: a batch's Items, those it is given and
// in their order, so a row that a Take or a Filter left out stays out. Call
// it before any operator that holds elements, Coalesce for one: a row kept
// past its batch panics with postgres.ErrRowRetained.
//
// On an error dst is returned as it stood before this batch — capacity and
// prior contents intact — so a caller that logs and moves on keeps its reuse
// buffer rather than having it replaced by nil.
func {{.Hydrate}}(dst []{{.Type}}, rows []postgres.Row, p {{.Plan}}) ([]{{.Type}}, error) {
{{- if .Fallible}}
	before := len(dst)
{{- end}}
	// Reserved up front with amortized growth: the batch's row count is
	// known, and slices.Grow both skips append's per-batch reallocation on a
	// fresh buffer and gives a buffer accumulating batch after batch the
	// headroom an exact-fit reservation would deny it.
	dst = slices.Grow(dst, len(rows))
	for {{if .Fallible}}i{{else}}_{{end}}, row := range rows {
		// Once per row, not per column: Block is what panics on a row
		// retained past its batch.
		block, at := row.Block(), row.Index()
		var e {{.Type}}
{{range .Columns}}		{
			b, isNull := block.Value(at, p.col{{.Field}})
{{- if .Nullable}}
			if !isNull {
{{- if .Infallible}}
				v := {{.Decode}}
{{- else}}
				v, err := {{.Decode}}
				if err != nil {
					return dst[:before], fmt.Errorf("row %d, column %q: %w", i, {{printf "%q" .Name}}, err)
				}
{{- end}}
				e.{{.Field}} = {{.Present}}
			}
{{- else}}
			if isNull {
				return dst[:before], fmt.Errorf("row %d: column %q is NULL and {{$.Type}}.{{.Field}} cannot hold it: %w", i, {{printf "%q" .Name}}, postgres.ErrNullValue)
			}
{{- if .Infallible}}
			e.{{.Field}} = {{.Decode}}
{{- else}}
			v, err := {{.Decode}}
			if err != nil {
				return dst[:before], fmt.Errorf("row %d, column %q: %w", i, {{printf "%q" .Name}}, err)
			}
			e.{{.Field}} = v
{{- end}}
{{- end}}
		}
{{end}}		dst = append(dst, e)
	}
	return dst, nil
}

// {{.Collect}} appends every row of src to dst: the columns bound by name on
// the first batch that holds a row, as {{.Bind}} binds them, and every batch
// hydrated as {{.Hydrate}} hydrates it. A result {{.Type}} cannot hold — a
// column missing, doubled or of another type, a value that will not decode,
// a NULL in a field that cannot say it — fails with an error that wraps
// pgtype.ErrCodec, and src's own failure with its error as it is; on either,
// dst is returned as it stood and the rest of src is not read.
func {{.Collect}}(dst []{{.Type}}, src sluice.Source[postgres.Row]) ([]{{.Type}}, error) {
	before := len(dst)
	var p {{.Plan}}
	bound := false
	for b := range src.Stream() {
		if b.Len() == 0 {
			continue
		}
		var err error
		if !bound {
			if p, err = {{.Bind}}(b.Items[0].Fields()); err != nil {
				return dst[:before], err
			}
			bound = true
		}
		if dst, err = {{.Hydrate}}(dst, b.Items, p); err != nil {
			return dst[:before], err
		}
	}
	if err := src.Err(); err != nil {
		return dst[:before], err
	}
	return dst, nil
}
`))

// Run generates the hydrator of typeName, read from the file input, into
// output: the command's flags, their defaults applied — input from $GOFILE,
// output beside the input as <type>_hydrate.go, lowercased.
func Run(typeName, input, output string) error {
	if typeName == "" {
		return errors.New("-type is required")
	}
	if input == "" {
		// go:generate sets GOFILE to the file holding the directive, which is
		// where the type is in the overwhelming majority of cases.
		input = os.Getenv("GOFILE")
	}
	if input == "" {
		return errors.New("-in is required outside go:generate")
	}
	if output == "" {
		output = filepath.Join(filepath.Dir(input), strings.ToLower(typeName)+"_hydrate.go")
	}

	// The path is the caller's, which is what a generator invoked from a
	// go:generate line is for. There is no boundary here to cross.
	src, err := os.ReadFile(input) //nolint:gosec // G304: reading the file named on the command line is the job
	if err != nil {
		return err
	}
	generated, err := generate(src, input, typeName)
	if err != nil {
		return err
	}
	// 0o644: generated source is source, and it is read by everyone who reads
	// the rest of the package.
	if err := os.WriteFile(output, generated, 0o644); err != nil { //nolint:gosec // G306: source files are world-readable
		return err
	}
	return nil
}
