package postgres

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
)

// Column scanners: one column of a whole batch, decoded in one pass.
//
// They exist to extract a column, which is a thing a batched pipeline wants
// often — the keys of one result becoming the `= ANY($1)` parameter of the
// next is the shape this whole package is built around.
//
// **They are not the fast way to hydrate structs**, as the architecture's
// "Hydration" measures: a monomorphic loop over a thousand values of one type
// might be expected to beat a row-major loop alternating decoders per field,
// and on this workload it does not: assembling five-column rows through
// scanners costs more than row-major, on a full batch and on a batch of one.
// The likely reason is that the scanners make two passes — into scratch
// arrays, then out again to build the structs — and the extra memory traffic
// costs more than the branch predictability buys, since a row-major loop over
// five repeating fields is a pattern the processor predicts perfectly well.
//
// The same section measures the other half: reflection costs more than
// generated code, which therefore emits row-major code. The figure lives in docs/benchmarks.md, measured by
// BenchmarkHydrateReflect against BenchmarkHydrateRowMajor (hydrate_test.go).
//
// Each scanner appends to dst so a caller reuses one slice per column across
// every batch, which is what keeps a scan allocation-free after the first.
// That reuse is why an error still returns dst rather than nil: a nil would
// discard the caller's buffer — and its capacity — over one bad batch, which
// is exactly the allocation the append contract exists to avoid. The returned
// slice holds the rows decoded before the failure; nothing partial is ever
// appended, so none of its content is garbage.
//
// A NULL is an error here. A column that can be NULL is a different column,
// and a scanner that silently produced a zero would turn a missing value into
// a real one — use [ScanNulls] alongside to get the mask, or read the column
// as bytes. Generated code knows which columns are NOT NULL and calls
// accordingly; hand-written code has to decide, which is the point at which it
// should.

// # The column's type is checked, once per call
//
// A scanner reads bytes by width, and width is a poor witness: a text column
// whose values happen to be eight bytes long scans as int8 and decodes into
// numbers nobody stored. So each scanner compares the column's type OID from
// the RowDescription against the types it reads, before the first row:
//
//   - A built-in type (OID below 16384, PostgreSQL's FirstNormalObjectId) that
//     the scanner does not read is an error naming both types.
//   - A type the database created (OID 16384 and above) is accepted, and the
//     per-value width checks are what stand guard: its OID is assigned per
//     database, so no fixed list could name it. A domain is not one of them:
//     the server describes its column by the type it is over, so a domain
//     over int8 scans as int8.
//   - A [RowBlock] built with newRows carries no description, so there is
//     nothing to compare and the scan goes ahead on width alone.

// firstNormalObjectID is PostgreSQL's FirstNormalObjectId: every OID below it
// is assigned at initdb and means the same type in every database.
const firstNormalObjectID = 16384

// checkColumn refuses a column the block does not have, whose number may be
// the statement's while the width is the server's, and a built-in column type
// the scanner does not read.
func checkColumn(rows *RowBlock, col int, scanner string, accepts ...uint32) error {
	if col < 0 || col >= rows.fields {
		return fmt.Errorf("%w: %s of column %d, and the answer has %d columns", pgtype.ErrCodec, scanner, col, rows.fields)
	}
	if col >= len(rows.desc) {
		return nil // no description to check against
	}
	got := rows.desc[col].TypeOID
	if got >= firstNormalObjectID {
		return nil
	}
	if slices.Contains(accepts, got) {
		return nil
	}
	return fmt.Errorf("%w: column %d (%s) has type %s, and %s reads %s",
		pgtype.ErrCodec, col, columnName(rows.desc[col]), oidName(got), scanner, oidName(accepts[0]))
}

// columnName quotes a column's name for an error, cut past the longest a
// PostgreSQL identifier runs: the name is the server's, and a message may
// carry one of megabytes.
func columnName(f Field) string { return `"` + logText(f.Name, maxIdentifierBytes) + `"` }

// oidName renders a type OID for an error message.
func oidName(oid uint32) string {
	name := map[uint32]string{
		pgtype.OIDBool: "bool", pgtype.OIDBytea: "bytea", pgtype.OIDInt8: "int8", pgtype.OIDInt2: "int2",
		pgtype.OIDInt4: "int4", pgtype.OIDText: "text", pgtype.OIDFloat4: "float4", pgtype.OIDFloat8: "float8",
		pgtype.OIDVarchar: "varchar", pgtype.OIDDate: "date", pgtype.OIDTimestamp: "timestamp",
		pgtype.OIDTimestampTZ: "timestamptz", pgtype.OIDUUID: "uuid", pgtype.OIDNumeric: "numeric",
		pgtype.OIDJSON: "json", pgtype.OIDJSONB: "jsonb", oidBpchar: "bpchar", oidNameType: "name",
	}[oid]
	if name == "" {
		return fmt.Sprintf("OID %d", oid)
	}
	return fmt.Sprintf("%s (OID %d)", name, oid)
}

// The text-like built-ins whose binary form is the string's bytes.
const (
	oidNameType uint32 = 19
	oidUnknown  uint32 = 705
	oidBpchar   uint32 = 1042
)

// ErrNullValue reports a NULL where a scanner was asked for a value. A
// column that can be NULL is scanned into a [pgtype.Null] of its type, which reads
// NULL as absent, or selected through COALESCE with the value it stands for.
var ErrNullValue = fmt.Errorf("%w: NULL in a column scanned as not-null", pgtype.ErrCodec)

// ScanNulls appends the NULL mask of a column: one bool per row.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included. It has no error to return, so a column the answer
// does not have panics with [IndexError], as [RowBlock.Value] does:
// [QueryConfig.Columns] refuses such an answer before it gets here.
func ScanNulls(dst []bool, rows *RowBlock, col int) []bool {
	for i := range rows.Len() {
		_, isNull := rows.Value(i, col)
		dst = append(dst, isNull)
	}
	return dst
}

// ScanInt8 appends column col of every row, decoded as int8 (int64). A column
// the answer does not have is an error wrapping [pgtype.ErrCodec], here and in
// every scanner that returns one.
//
// Every row is the block's: one that a [sluice.Take], a [sluice.Drop] or a
// [sluice.Filter] left out of the batch's Items is still in it (see
// [Row.Block]), and is appended with the others. Behind such an operator,
// read the column from the Items, with [Row.Value].
func ScanInt8(dst []int64, rows *RowBlock, col int) ([]int64, error) {
	if err := checkColumn(rows, col, "ScanInt8", pgtype.OIDInt8); err != nil {
		return dst, err
	}
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		v, err := pgtype.DecodeInt8(b)
		if err != nil {
			return dst, fmt.Errorf("row %d, column %d: %w", i, col, err)
		}
		dst = append(dst, v)
	}
	return dst, nil
}

// ScanInt4 appends column col of every row, decoded as int4 (int32).
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanInt4(dst []int32, rows *RowBlock, col int) ([]int32, error) {
	if err := checkColumn(rows, col, "ScanInt4", pgtype.OIDInt4); err != nil {
		return dst, err
	}
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		v, err := pgtype.DecodeInt4(b)
		if err != nil {
			return dst, fmt.Errorf("row %d, column %d: %w", i, col, err)
		}
		dst = append(dst, v)
	}
	return dst, nil
}

// ScanFloat8 appends column col of every row, decoded as float8 (float64).
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanFloat8(dst []float64, rows *RowBlock, col int) ([]float64, error) {
	if err := checkColumn(rows, col, "ScanFloat8", pgtype.OIDFloat8); err != nil {
		return dst, err
	}
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		v, err := pgtype.DecodeFloat8(b)
		if err != nil {
			return dst, fmt.Errorf("row %d, column %d: %w", i, col, err)
		}
		dst = append(dst, v)
	}
	return dst, nil
}

// ScanBool appends column col of every row, decoded as bool.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanBool(dst []bool, rows *RowBlock, col int) ([]bool, error) {
	if err := checkColumn(rows, col, "ScanBool", pgtype.OIDBool); err != nil {
		return dst, err
	}
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		v, err := pgtype.DecodeBool(b)
		if err != nil {
			return dst, fmt.Errorf("row %d, column %d: %w", i, col, err)
		}
		dst = append(dst, v)
	}
	return dst, nil
}

// ScanText appends column col of every row as strings. It reads text,
// varchar, bpchar, name, json, unknown (an untyped literal such as
// SELECT 'a'), xml and refcursor columns — the built-ins
// whose binary form is the string's own bytes — and, like every scanner, a
// column of a type the database created, such as an enum, whose binary form
// is its label. What tells a created type that is no string apart is a NUL
// byte, which no PostgreSQL text holds: a composite, or an array of an enum,
// starts with a 4-byte count and is refused at its first value. A binary form
// without one goes through as it came: an ltree is returned with the version
// byte that opens it, and is read with [pgtype.LtreeCodec] instead.
//
// Each string is a copy: a string is immutable in Go and the batch's buffer is
// not, so a borrowed one would change under its holder at the next batch.
// That copy is the one allocation hydration cannot avoid, and it is per value
// rather than per row.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanText(dst []string, rows *RowBlock, col int) ([]string, error) {
	if err := checkColumn(rows, col, "ScanText", pgtype.OIDText, pgtype.OIDVarchar, oidBpchar, oidNameType, pgtype.OIDJSON, oidUnknown,
		pgtype.OIDXML, pgtype.OIDRefcursor); err != nil {
		return dst, err
	}
	// The OID of a created type says nothing of its shape; its values do.
	created := col < len(rows.desc) && rows.desc[col].TypeOID >= firstNormalObjectID
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		if created && bytes.IndexByte(b, 0) >= 0 {
			return dst, fmt.Errorf("%w: row %d, column %d (%s) holds a NUL byte, which no text can: its type is not a label, such as a composite or an array — decode it with its codec",
				pgtype.ErrCodec, i, col, columnName(rows.desc[col]))
		}
		dst = append(dst, string(b))
	}
	return dst, nil
}

// ScanTimestampTZ appends column col of every row as UTC times.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanTimestampTZ(dst []time.Time, rows *RowBlock, col int) ([]time.Time, error) {
	if err := checkColumn(rows, col, "ScanTimestampTZ", pgtype.OIDTimestampTZ); err != nil {
		return dst, err
	}
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		v, err := pgtype.DecodeTimestampTZ(b)
		if err != nil {
			return dst, fmt.Errorf("row %d, column %d: %w", i, col, err)
		}
		dst = append(dst, v)
	}
	return dst, nil
}

// # One scanner per codec
//
// The six scanners above are written out by hand and sit on the batched-read
// hot path, with the figures the package header quotes measured against
// them. The seven below exist so the table in docs/guide/postgres.md has no
// hole in its Scan column — a uuid key is as common an `= ANY($1)` parameter
// as an int8 one — and they are built on one generic loop rather than copied
// seven more times. The hand-written six are deliberately not converted to
// it, for the reason pgtype's array_fast.go gives about its own loops: a
// per-value indirect call on the measured path is the kind of change that
// costs three percent and is noticed a month later.

// scanColumn is the loop every scanner runs: check the column's type once,
// then decode each row's value, refusing a NULL.
func scanColumn[T any](dst []T, rows *RowBlock, col int, name string, dec func([]byte) (T, error), accepts ...uint32) ([]T, error) {
	if err := checkColumn(rows, col, name, accepts...); err != nil {
		return dst, err
	}
	for i := range rows.Len() {
		b, isNull := rows.Value(i, col)
		if isNull {
			return dst, fmt.Errorf("%w: row %d, column %d", ErrNullValue, i, col)
		}
		v, err := dec(b)
		if err != nil {
			return dst, fmt.Errorf("row %d, column %d: %w", i, col, err)
		}
		dst = append(dst, v)
	}
	return dst, nil
}

// ScanInt2 appends column col of every row, decoded as int2 (int16).
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanInt2(dst []int16, rows *RowBlock, col int) ([]int16, error) {
	return scanColumn(dst, rows, col, "ScanInt2", pgtype.DecodeInt2, pgtype.OIDInt2)
}

// ScanFloat4 appends column col of every row, decoded as float4 (float32).
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanFloat4(dst []float32, rows *RowBlock, col int) ([]float32, error) {
	return scanColumn(dst, rows, col, "ScanFloat4", pgtype.DecodeFloat4, pgtype.OIDFloat4)
}

// ScanBytea appends column col of every row as byte slices. Each is a copy,
// for the reason [ScanText] gives: the batch's buffer is reused.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanBytea(dst [][]byte, rows *RowBlock, col int) ([][]byte, error) {
	return scanColumn(dst, rows, col, "ScanBytea", cloneBytes, pgtype.OIDBytea)
}

// cloneBytes is the column decoder for bytea: a copy, never the batch's buffer.
func cloneBytes(v []byte) ([]byte, error) {
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// ScanUUID appends column col of every row, decoded as uuid.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanUUID(dst [][16]byte, rows *RowBlock, col int) ([][16]byte, error) {
	return scanColumn(dst, rows, col, "ScanUUID", pgtype.DecodeUUID, pgtype.OIDUUID)
}

// ScanNumeric appends column col of every row, decoded as numeric — exact,
// as [pgtype.DecodeNumeric] keeps it.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanNumeric(dst []pgtype.Numeric, rows *RowBlock, col int) ([]pgtype.Numeric, error) {
	return scanColumn(dst, rows, col, "ScanNumeric", pgtype.DecodeNumeric, pgtype.OIDNumeric)
}

// ScanTimestamp appends column col of every row as times without a zone,
// as [pgtype.DecodeTimestamp] returns them. It reads timestamp only: a timestamptz
// column holds instants, and [ScanTimestampTZ] is the scanner that says so.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanTimestamp(dst []time.Time, rows *RowBlock, col int) ([]time.Time, error) {
	return scanColumn(dst, rows, col, "ScanTimestamp", pgtype.DecodeTimestamp, pgtype.OIDTimestamp)
}

// ScanDate appends column col of every row as midnight UTC times, as
// [pgtype.DecodeDate] returns them.
//
// Like [ScanInt8], it reads every row of the block, those an operator left
// out of the batch included.
func ScanDate(dst []time.Time, rows *RowBlock, col int) ([]time.Time, error) {
	return scanColumn(dst, rows, col, "ScanDate", pgtype.DecodeDate, pgtype.OIDDate)
}
