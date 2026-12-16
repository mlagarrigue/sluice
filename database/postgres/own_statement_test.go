package postgres

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/internal/pgwire"
	"github.com/mlagarrigue/sluice/phase"
)

// answerOf is a server's whole answer to one statement: one row of the given
// text columns, or a row of no column at all.
func answerOf(columns ...string) []byte {
	names, oids, values := []string{}, []uint32{}, [][]byte{}
	for _, c := range columns {
		names, oids, values = append(names, "c"), append(oids, pgtype.OIDText), append(values, []byte(c))
	}
	return bytes.Join([][]byte{
		beSimple(pgwire.BackendParseComplete),
		beSimple(pgwire.BackendBindComplete),
		beRowDescription(names, oids),
		beDataRow(values...),
		beCommandComplete("SELECT 1"),
		beReadyForQuery(),
	}, nil)
}

// closeCounted is the lease's connection, which counts its closes.
type closeCounted struct {
	replayed
	closed *int
}

func (c closeCounted) Close() error { *c.closed++; return nil }

// lockAnswered is PhaseStore.Lock against a server that accepts the startup
// and gives the statements these answers, in order, whatever they ask. closed
// counts the closes of the first connection dialled, the lease's: the watch's
// statement running out of time would dial another to cancel it.
func lockAnswered(t *testing.T, closed *int, answers ...[]byte) (phase.Lease, error) {
	t.Helper()
	script := append(beAuth(authOK, ""), beReady()...)
	script = append(script, bytes.Join(answers, nil)...)
	var dialled atomic.Bool
	store := &PhaseStore{
		Dial: func(context.Context) (io.ReadWriteCloser, error) {
			if dialled.Swap(true) {
				return replayed{bytes.NewReader(nil)}, nil // closed at once: the cancellation confirmed
			}
			return closeCounted{replayed{bytes.NewReader(script)}, closed}, nil
		},
		Config: Config{User: "orders", Database: "shop", CancelTimeout: 30 * time.Millisecond},
		Table:  "phases",
	}
	return store.Lock(t.Context(), "job")
}

// The package reads the answers to the statements it writes itself by fixed
// index, and how many columns came is the server's word. An answer of another
// width is refused as any answer out of protocol, and the connection closed:
// it does not panic with the IndexError that is a caller's own mistake.
func TestLockRefusesAnAnswerOfAnotherWidth(t *testing.T) {
	resolved := answerOf("public", "phases", "true")
	for _, tc := range []struct {
		name    string
		answers [][]byte
	}{
		{"one column where the table's resolution selects three", [][]byte{answerOf("public")}},
		{"four columns where it selects three", [][]byte{answerOf("public", "phases", "true", "more")}},
		{"no column where the lock's statement selects one", [][]byte{resolved, answerOf()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("Lock panicked: %v", p)
				}
			}()
			closed := 0
			_, err := lockAnswered(t, &closed, tc.answers...)
			if !errors.Is(err, ErrProtocol) {
				t.Errorf("Lock = %v, want an error wrapping ErrProtocol", err)
			}
			if closed != 1 {
				t.Errorf("the connection was closed %d times, want once", closed)
			}
		})
	}
}

// The watch looks at the session from a goroutine of its own, where a panic
// ends the process: an answer of another width ends the lease instead, its
// reason in the next write's error.
func TestAnAnswerOfAnotherWidthToTheWatchLosesTheLease(t *testing.T) {
	closed := 0
	lease, err := lockAnswered(t, &closed, answerOf("public", "phases", "true"), answerOf("true"), answerOf())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-lease.Lost():
	case <-time.After(10 * time.Second): // a guard, not a measure
		t.Error("the watch read a row of no column and Lost stayed open")
	}
	if err := lease.Save(t.Context(), phase.Record{}); !errors.Is(err, phase.ErrLeaseLost) || !errors.Is(err, ErrProtocol) {
		t.Errorf("Save after it = %v, want ErrLeaseLost wrapping ErrProtocol", err)
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Errorf("Release of a lost lease: %v", err)
	}
	if closed != 1 {
		t.Errorf("the connection was closed %d times, want once", closed)
	}
}

func TestLookupTypeRefusesAnAnswerOfAnotherWidth(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("LookupType panicked: %v", p)
		}
	}()
	conn := NewConn(replayed{bytes.NewReader(answerOf("oid!"))}, Config{})
	if oids, err := conn.LookupType(t.Context(), "hstore"); !errors.Is(err, ErrProtocol) {
		t.Errorf("LookupType = %+v, %v, want an error wrapping ErrProtocol", oids, err)
	}
	if conn.Err() == nil {
		t.Error("the connection is still offered for use after an answer to another statement")
	}
}
