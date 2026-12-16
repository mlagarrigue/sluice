package postgres

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/internal/pgwire"
	"github.com/mlagarrigue/sluice/pushdown"
)

// emptyAnswer is a server's whole answer to a statement that returned no row:
// described by description, a RowDescription or a NoData.
func emptyAnswer(description []byte) []byte {
	return bytes.Join([][]byte{
		beSimple(pgwire.BackendParseComplete),
		beSimple(pgwire.BackendBindComplete),
		description,
		beCommandComplete("SELECT 0"),
		beReadyForQuery(),
	}, nil)
}

// readTwo reads columns 0 and 1 of every row, as a program that selected two
// does, and returns how many rows it was handed and what it panicked with.
func readTwo(src sluice.Source[Row]) (rows int, panicked any) {
	defer func() { panicked = recover() }()
	for b := range src.Stream() {
		for _, r := range b.Items {
			rows++
			_, _ = r.Value(0)
			_, _ = r.Value(1)
		}
	}
	return rows, nil
}

// How many columns an answer has is the server's word. A query that says how
// many it reads gets an error for any other width, before a row reaches it:
// its own read by position would panic in its callback instead.
func TestAQueryRefusesAnAnswerOfAnotherWidth(t *testing.T) {
	const sql = "SELECT id, total FROM orders"
	two := answerOf("1", "2")
	answers := []struct {
		name   string
		answer []byte
	}{
		{"one column", answerOf("1")},
		{"three columns", answerOf("1", "2", "3")},
		{"a row of no column", answerOf()},
		{"one column and no row", emptyAnswer(beRowDescription([]string{"c"}, []uint32{pgtype.OIDText}))},
		{"no result", emptyAnswer(beSimple(pgwire.BackendNoData))},
	}
	query := func(cfg QueryConfig) func(context.Context, *Conn) sluice.Source[Row] {
		return func(ctx context.Context, c *Conn) sluice.Source[Row] {
			return c.Query(ctx, sql, nil, cfg)
		}
	}
	for _, path := range []struct {
		name   string
		before [][]byte // answers the connection has read already
		read   func(context.Context, *Conn) sluice.Source[Row]
	}{
		{"Conn.Query in batches", nil, query(QueryConfig{Columns: 2, Fetch: FetchBatches})},
		{"Conn.Query whole", nil, query(QueryConfig{Columns: 2, Fetch: FetchAll})},
		{"Conn.Query under a demand", nil, query(QueryConfig{Columns: 2, Demand: new(pushdown.Demand)})},
		{"Conn.Query of a cached statement", [][]byte{two}, query(QueryConfig{Columns: 2})},
		{"Tx.Query", nil, func(ctx context.Context, c *Conn) sluice.Source[Row] {
			return (&Tx{conn: c}).Query(ctx, sql, nil, QueryConfig{Columns: 2})
		}},
		{"Pool.Query", nil, func(ctx context.Context, c *Conn) sluice.Source[Row] {
			pool := NewPool(1, func(context.Context) (*Conn, error) { return c, nil })
			t.Cleanup(func() { _ = pool.Close() })
			return pool.Query(ctx, sql, nil, QueryConfig{Columns: 2})
		}},
	} {
		for _, tc := range answers {
			t.Run(path.name+"/"+tc.name, func(t *testing.T) {
				script := bytes.Join(append(slices.Clone(path.before), tc.answer), nil)
				conn := NewConn(replayed{bytes.NewReader(script)}, Config{})
				for range path.before {
					if rows, p := readTwo(path.read(t.Context(), conn)); rows != 1 || p != nil || conn.Err() != nil {
						t.Fatalf("the answer of two columns: %d rows, panic %v, connection error %v", rows, p, conn.Err())
					}
				}
				src := path.read(t.Context(), conn)
				rows, p := readTwo(src)
				if rows != 0 || p != nil {
					t.Errorf("%d rows delivered, panic %v; want neither", rows, p)
				}
				if err := src.Err(); !errors.Is(err, ErrProtocol) || !errors.Is(err, ErrConnBroken) {
					t.Errorf("Err() = %v, want ErrConnBroken wrapping ErrProtocol", err)
				}
				if conn.Err() == nil {
					t.Error("the connection is still offered for use")
				}
			})
		}
		t.Run(path.name+"/the width asked for", func(t *testing.T) {
			conn := NewConn(replayed{bytes.NewReader(two)}, Config{})
			src := path.read(t.Context(), conn)
			if rows, p := readTwo(src); rows != 1 || p != nil || src.Err() != nil {
				t.Errorf("%d rows, panic %v, Err() = %v; want one row alone", rows, p, src.Err())
			}
		})
	}
}

// A re-bound portal is not described again, but nothing stops a server from
// describing it: the second description is held to the width too.
func TestAReboundPortalOfAnotherWidthIsRefused(t *testing.T) {
	suspended := beSimple(pgwire.BackendPortalSuspended)
	script := bytes.Join([][]byte{
		beSimple(pgwire.BackendParseComplete),
		beSimple(pgwire.BackendBindComplete),
		beRowDescription([]string{"a", "b"}, []uint32{pgtype.OIDText, pgtype.OIDText}),
		beDataRow([]byte("1"), []byte("2")),
		suspended,
		beSimple(pgwire.BackendBindComplete),
		beRowDescription([]string{"a"}, []uint32{pgtype.OIDText}),
		beDataRow([]byte("1")),
		suspended,
	}, nil)
	var d pushdown.Demand
	conn := NewConn(replayed{bytes.NewReader(script)}, Config{})
	src := conn.Query(t.Context(), "SELECT a, b FROM t WHERE a > $1 ORDER BY a", []Param{{}},
		QueryConfig{BatchRows: 1, Demand: &d, KeyParam: 1, Columns: 2})
	batches := 0
	for range src.Stream() {
		batches++
		d.AdvanceTo([]byte("1"))
	}
	if batches != 1 || !errors.Is(src.Err(), ErrProtocol) {
		t.Errorf("%d batches, Err() = %v; want the first batch, then ErrProtocol", batches, src.Err())
	}
}

// Without Columns, the width is the one the server announces, as Fields says.
func TestAQueryThatNamesNoWidthReadsAnyAnswer(t *testing.T) {
	conn := NewConn(replayed{bytes.NewReader(answerOf("1", "2", "3"))}, Config{})
	src := conn.Query(t.Context(), "SELECT * FROM orders", nil, QueryConfig{})
	width := 0
	for b := range src.Stream() {
		width = len(b.Items[0].Fields())
	}
	if width != 3 || src.Err() != nil {
		t.Errorf("read %d columns, Err() = %v; want 3 and none", width, src.Err())
	}
}

// Each part of a pipeline has its own width. The parts before the one whose
// answer has another are delivered, that one is not.
func TestAPipelinePartRefusesAnAnswerOfAnotherWidth(t *testing.T) {
	cycle := func(answer []byte) []byte { return bytes.TrimSuffix(answer, beReadyForQuery()) }
	for _, tc := range []struct {
		name   string
		second []byte
		want   []int // the parts delivered
		broken bool
	}{
		{"the width asked for", answerOf("1", "2"), []int{0, 1}, false},
		{"one column", answerOf("1"), []int{0}, true},
		{"three columns", answerOf("1", "2", "3"), []int{0}, true},
		{"one column and no row", emptyAnswer(beRowDescription([]string{"c"}, []uint32{pgtype.OIDText})), []int{0}, true},
		{"no result", emptyAnswer(beSimple(pgwire.BackendNoData)), []int{0}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The setting's answer has a column of its own, which no part reads.
			setting := bytes.Join([][]byte{
				beSimple(pgwire.BackendParseComplete), beSimple(pgwire.BackendBindComplete),
				beDataRow([]byte("7")), beCommandComplete("SELECT 1"),
			}, nil)
			script := bytes.Join([][]byte{cycle(answerOf("1")), setting, cycle(tc.second), beReadyForQuery()}, nil)
			conn := NewConn(replayed{bytes.NewReader(script)}, Config{})
			var got []int
			err := (&Tx{conn: conn}).Pipeline(t.Context(), []Part{
				{SQL: "SELECT id FROM orders", Columns: 1},
				{Setting: "app.tenant_id", Value: "7", SQL: "SELECT id, total FROM orders", Columns: 2},
			}, QueryConfig{}, func(i int, _ sluice.Batch[Row]) bool {
				got = append(got, i)
				return true
			})
			if !slices.Equal(got, tc.want) {
				t.Errorf("parts delivered = %v, want %v", got, tc.want)
			}
			if errors.Is(err, ErrProtocol) != tc.broken || (conn.Err() != nil) != tc.broken {
				t.Errorf("Pipeline = %v, connection error %v; want ErrProtocol and a broken connection: %v", err, conn.Err(), tc.broken)
			}
			if err != nil && !strings.Contains(err.Error(), "part 1") {
				t.Errorf("Pipeline = %v, want the part named", err)
			}
		})
	}
}

// A width that can only be a mistake is refused before anything is sent, by
// an error naming the field to change: a pipeline's parts each have their own.
func TestAWidthThatMeansNothingIsRefusedBeforeSending(t *testing.T) {
	pipeline := func(p Part, cfg QueryConfig) func(*Conn) error {
		return func(c *Conn) error {
			return (&Tx{conn: c}).Pipeline(t.Context(), []Part{p}, cfg, func(int, sluice.Batch[Row]) bool { return true })
		}
	}
	for _, tc := range []struct {
		name, field string
		run         func(*Conn) error
	}{
		{"a negative width", "QueryConfig.Columns", func(c *Conn) error {
			return drain(t, c.Query(t.Context(), "SELECT 1", nil, QueryConfig{Columns: -1}))
		}},
		{"a part's negative width", "Part.Columns", pipeline(Part{SQL: "SELECT 1", Columns: -1}, QueryConfig{})},
		{"one width for a whole pipeline", "Part.Columns", pipeline(Part{SQL: "SELECT 1"}, QueryConfig{Columns: 1})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeServer{}
			conn := NewConn(srv, Config{})
			if err := tc.run(conn); err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Errorf("got %v, want an error naming %s", err, tc.field)
			}
			if srv.sent.Len() != 0 || conn.Err() != nil {
				t.Errorf("%d bytes sent, connection error %v; want neither", srv.sent.Len(), conn.Err())
			}
		})
	}
}

// A scanner has an error to return: a column the answer does not have is one,
// with the caller's slice kept, and not the panic of a read by index.
func TestScannersRefuseAColumnTheAnswerDoesNotHave(t *testing.T) {
	rows := newRows(1, 4, 0)
	if err := rows.appendRow(beDataRow(int8Val(1))[5:]); err != nil {
		t.Fatal(err)
	}
	for _, col := range []int{-1, 1} {
		for name, scan := range map[string]func() (int, error){
			"ScanInt8":        func() (int, error) { d, err := ScanInt8(make([]int64, 1), rows, col); return len(d), err },
			"ScanInt4":        func() (int, error) { d, err := ScanInt4(make([]int32, 1), rows, col); return len(d), err },
			"ScanInt2":        func() (int, error) { d, err := ScanInt2(make([]int16, 1), rows, col); return len(d), err },
			"ScanFloat8":      func() (int, error) { d, err := ScanFloat8(make([]float64, 1), rows, col); return len(d), err },
			"ScanFloat4":      func() (int, error) { d, err := ScanFloat4(make([]float32, 1), rows, col); return len(d), err },
			"ScanBool":        func() (int, error) { d, err := ScanBool(make([]bool, 1), rows, col); return len(d), err },
			"ScanText":        func() (int, error) { d, err := ScanText(make([]string, 1), rows, col); return len(d), err },
			"ScanBytea":       func() (int, error) { d, err := ScanBytea(make([][]byte, 1), rows, col); return len(d), err },
			"ScanUUID":        func() (int, error) { d, err := ScanUUID(make([][16]byte, 1), rows, col); return len(d), err },
			"ScanNumeric":     func() (int, error) { d, err := ScanNumeric(make([]pgtype.Numeric, 1), rows, col); return len(d), err },
			"ScanTimestampTZ": func() (int, error) { d, err := ScanTimestampTZ(nil, rows, col); return len(d) + 1, err },
			"ScanTimestamp":   func() (int, error) { d, err := ScanTimestamp(nil, rows, col); return len(d) + 1, err },
			"ScanDate":        func() (int, error) { d, err := ScanDate(nil, rows, col); return len(d) + 1, err },
		} {
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("%s of column %d panicked: %v", name, col, p)
					}
				}()
				if n, err := scan(); !errors.Is(err, pgtype.ErrCodec) || n != 1 {
					t.Errorf("%s of column %d = %d values, %v; want the caller's one and ErrCodec", name, col, n, err)
				}
			}()
		}
	}
}
