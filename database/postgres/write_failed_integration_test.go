package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres"
	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
)

// A write that fails after the server closed the connection reports the
// server's reason, against a real server (skipped without SLUICE_PG).

func wantServersReason(t *testing.T, what string, err error, code string) {
	t.Helper()
	var pgErr *postgres.Error
	switch {
	case err == nil:
		t.Errorf("%s: no error", what)
	case !errors.As(err, &pgErr) || pgErr.Code != code:
		if len(err.Error()) > 300 {
			err = errors.New(err.Error()[:150] + " … " + err.Error()[len(err.Error())-150:])
		}
		t.Errorf("%s: err = %v\nwant the server's %s reachable by errors.As: the server said why it closed", what, err, code)
	}
}

// idleInTx opens a transaction and lets idle_in_transaction_session_timeout
// end the session: the server has sent its FATAL 25P03 and closed when the
// next statement is written.
func idleInTx(t *testing.T, ctx context.Context) (*postgres.Conn, *postgres.Tx) {
	t.Helper()
	addr, cfg := pgTarget(t)
	conn, err := postgres.Connect(ctx, postgres.DialTCP(addr), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Exec(ctx, "SET idle_in_transaction_session_timeout = '200ms'"); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx, postgres.TxConfig{})
	if err != nil {
		t.Fatal(err)
	}
	waitBackendGone(t, ctx, addr, cfg, conn.CancelKey().PID)
	return conn, tx
}

// waitBackendGone returns once the backend no longer shows in pg_stat_activity,
// seen from a second connection, instead of after a delay that guesses how
// long the server takes to act on its timeout.
func waitBackendGone(t *testing.T, ctx context.Context, addr string, cfg postgres.Config, pid uint32) {
	t.Helper()
	other, err := postgres.Connect(ctx, postgres.DialTCP(addr), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	probe := fmt.Sprintf("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = %d) THEN RAISE EXCEPTION 'alive'; END IF; END $$", pid)
	for other.Exec(ctx, probe) != nil {
		if ctx.Err() != nil {
			t.Fatalf("backend %d is still there: %v", pid, ctx.Err())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A statement larger than the kernel takes in one go: the write runs into
// the closed peer before anything is read.
func TestALargeStatementAfterTheIdleInTransactionTimeoutReportsTheTimeout(t *testing.T) {
	big := []byte(strings.Repeat("p", 4<<20))
	for _, op := range []struct {
		name string
		run  func(context.Context, *postgres.Tx) error
	}{
		{"Tx.ExecParams", func(ctx context.Context, tx *postgres.Tx) error {
			_, err := tx.ExecParams(ctx, "SELECT length($1::text)", []postgres.Param{{Value: big}})
			return err
		}},
		{"Tx.Query", func(ctx context.Context, tx *postgres.Tx) error {
			src := tx.Query(ctx, "SELECT length($1::text)", []postgres.Param{{Value: big}}, postgres.QueryConfig{})
			src.Stream()(func(sluice.Batch[postgres.Row]) bool { return true })
			return src.Err()
		}},
		{"Tx.Exec", func(ctx context.Context, tx *postgres.Tx) error {
			return tx.Exec(ctx, "SELECT length('"+string(big)+"')")
		}},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		conn, tx := idleInTx(t, ctx)
		wantServersReason(t, op.name+", 4 MiB, after the idle-in-transaction timeout", op.run(ctx, tx), "25P03")
		_ = conn.Close()
		cancel()
	}
}

// The control: a small statement, which the kernel takes whole. The read
// that follows finds the FATAL.
func TestASmallStatementAfterTheIdleInTransactionTimeoutReportsTheTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	conn, tx := idleInTx(t, ctx)
	defer conn.Close()
	wantServersReason(t, "Tx.Exec, small, after the idle-in-transaction timeout", tx.Exec(ctx, "SELECT 1"), "25P03")
}

// A backend terminated by an administrator while a COPY is writing its rows.
func TestACopyTerminatedByAnAdministratorReportsTheTermination(t *testing.T) {
	addr, cfg := pgTarget(t)
	var batch []byte
	rows := 0
	for len(batch) < 4<<20 {
		batch = postgres.AppendField(postgres.AppendTupleHeader(batch, 1), pgtype.AppendInt8(nil, int64(rows)))
		rows++
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	conn, err := postgres.Connect(ctx, postgres.DialTCP(addr), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, sql := range []string{
		"CREATE TEMP TABLE sluice_wf_copy (id bigint)",
		"CREATE FUNCTION pg_temp.sluice_wf_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(5); RETURN NEW; END $$",
		"CREATE TRIGGER sluice_wf_slow BEFORE INSERT ON sluice_wf_copy FOR EACH ROW EXECUTE FUNCTION pg_temp.sluice_wf_slow()",
	} {
		if err := conn.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	cp, err := conn.CopyFrom(ctx, "COPY sluice_wf_copy (id) FROM STDIN WITH (FORMAT BINARY)", postgres.CopyConfig{RowsPerTx: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	pid := conn.CancelKey().PID
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(300 * time.Millisecond)
		octx, ocancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer ocancel()
		other, err := postgres.Connect(octx, postgres.DialTCP(addr), cfg)
		if err != nil {
			t.Errorf("second connection: %v", err)
			return
		}
		defer other.Close()
		if err := other.Exec(octx, fmt.Sprintf("SELECT pg_terminate_backend(%d)", pid)); err != nil {
			t.Errorf("pg_terminate_backend: %v", err)
		}
	}()
	var werr error
	for range 8 {
		if werr = cp.WriteTuples(batch, rows); werr != nil {
			break
		}
	}
	if werr == nil {
		werr = cp.Close(ctx)
	}
	<-done
	wantServersReason(t, "Copier, terminated while writing", werr, "57P01")
}

// A row the server refused ended the COPY, and its idle-in-transaction timeout
// then closed the session while the caller was away: Close and Abort report
// what the server said, not a broken pipe.
func TestACopyRefusedThenTimedOutByTheServerReportsTheServer(t *testing.T) {
	addr, cfg := pgTarget(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	for _, end := range []string{"Close", "Abort"} {
		t.Run(end, func(t *testing.T) {
			conn, err := postgres.Connect(ctx, postgres.DialTCP(addr), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for _, sql := range []string{
				"SET idle_in_transaction_session_timeout = '200ms'",
				"CREATE TEMP TABLE sluice_wf_refused (id bigint CHECK (id > 0))",
			} {
				if err := conn.Exec(ctx, sql); err != nil {
					t.Fatalf("%s: %v", sql, err)
				}
			}
			cp, err := conn.CopyFrom(ctx, "COPY sluice_wf_refused (id) FROM STDIN WITH (FORMAT BINARY)", postgres.CopyConfig{RowsPerTx: 1 << 30, ChunkBytes: 1})
			if err != nil {
				t.Fatal(err)
			}
			// The refused row: id 0 breaks the CHECK. The server answers while the
			// caller is away, and ends the session once the aborted transaction idles.
			if err := cp.WriteTuples(postgres.AppendField(postgres.AppendTupleHeader(nil, 1), pgtype.AppendInt8(nil, 0)), 1); err != nil {
				t.Fatal(err)
			}
			waitBackendGone(t, ctx, addr, cfg, conn.CancelKey().PID)
			if end == "Close" {
				err = cp.Close(ctx)
			} else {
				err = cp.Abort("test")
			}
			// What the kernel does with the writes decides which of the two the
			// call meets first; neither may be lost.
			var pgErr *postgres.Error
			if !errors.As(err, &pgErr) || (pgErr.Code != "25P03" && pgErr.Code != "23514") {
				t.Errorf("%s = %v, want the refused row (23514) or the idle-in-transaction timeout (25P03) reachable by errors.As", end, err)
			}
		})
	}
}
