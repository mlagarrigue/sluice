package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
)

// backendPID is the server process of the connection the pool lends next.
func backendPID(t *testing.T, s *sluiceStore) int32 {
	t.Helper()
	var pid int32
	src := s.pool.Query(t.Context(), "SELECT pg_backend_pid()", nil, postgres.QueryConfig{BatchRows: 1})
	for b := range src.Stream() {
		v, _ := b.Items[0].Value(0)
		var err error
		if pid, err = pgtype.DecodeInt4(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}
	return pid
}

func listSome(s *sluiceStore) error {
	return s.listBatches(context.Background(), 0, 10, func([]orderRow) bool { return true })
}

// A connection the server dropped is not lent again: the pool replaces it,
// and the next list succeeds. Before the drop, a connection that served a
// list is the one lent for the next call.
func TestPoolReplacesADroppedConnection(t *testing.T) {
	requirePG(t)
	o, err := parseOptions([]string{"-db-conns", "1"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSluiceStore(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	pid := backendPID(t, s)
	if err := listSome(s); err != nil {
		t.Fatal(err)
	}
	if again := backendPID(t, s); again != pid {
		t.Fatalf("the session changed from %d to %d with no drop", pid, again)
	}

	// The backend of the pool's one connection, and only it, is ended.
	if err := s.gwConn.Exec(t.Context(), fmt.Sprintf("SELECT pg_terminate_backend(%d)", pid)); err != nil {
		t.Fatal(err)
	}
	// The server ends a backend in its own time: wait, without a fixed pause,
	// until it is gone from the activity view.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for gone := false; !gone; {
		src := s.gwConn.Query(ctx, fmt.Sprintf("SELECT count(*) FROM pg_stat_activity WHERE pid = %d", pid), nil, postgres.QueryConfig{BatchRows: 1})
		for b := range src.Stream() {
			v, _ := b.Items[0].Value(0)
			n, err := pgtype.DecodeInt8(v)
			if err != nil {
				t.Fatal(err)
			}
			gone = n == 0
		}
		if err := src.Err(); err != nil {
			t.Fatalf("waiting for backend %d to end: %v", pid, err)
		}
	}
	if err := listSome(s); err != nil {
		t.Fatalf("list after the connection was dropped: %v", err)
	}
	if after := backendPID(t, s); after == pid {
		t.Errorf("the dropped session %d is still the one lent", pid)
	}
}

// Lists read in batches, to the end or stopped early, leave the connection
// lent to the next call: a pool of one opens one session, not one per list.
func TestPoolKeepsItsConnectionAcrossLists(t *testing.T) {
	requirePG(t)
	o, err := parseOptions([]string{"-db-conns", "1"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSluiceStore(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	_ = s.pool.Close()
	var opened atomic.Int32
	dialled := connector(o.db)
	s.pool = postgres.NewPool(1, func(ctx context.Context) (*postgres.Conn, error) {
		opened.Add(1)
		return dialled(ctx)
	})
	// More rows than a batch holds, so the reads are batched and each leaves
	// a ReadyForQuery to arrive after it; the pause lets it arrive.
	for range 5 {
		for _, stop := range []bool{false, true} {
			err := s.listBatches(t.Context(), 0, 5000, func([]orderRow) bool { return !stop })
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if n := opened.Load(); n != 1 {
		t.Errorf("%d sessions opened by ten lists on a pool of one, want 1", n)
	}
}
