package postgres_test

import (
	"context"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/database/postgres"
)

// A COPY ... FROM STDIN that Exec, ExecParams or a pipeline refuses must leave
// the connection at a known position. The server answers CopyInResponse and
// may then fail on its own — a view as the target, FREEZE on a table not
// created in the transaction, a BEFORE statement trigger that raises — in
// which case it is no longer in copy-in, skips to the Sync, and ignores the
// CopyFail: a client that counts one ReadyForQuery too few reads every later
// answer one statement late. The probe is the symptom: a failing statement
// must report its error, and the one after it must succeed.
func TestIntegrationRefusedCopyFromStdinLeavesTheConnectionInSync(t *testing.T) {
	conn := dial(t)
	ctx := t.Context()
	schema := testSchema(t, conn)
	for _, stmt := range []string{
		`CREATE TABLE ` + schema + `.t (v int)`,
		`CREATE VIEW ` + schema + `.v AS SELECT v FROM ` + schema + `.t`,
		`CREATE TABLE ` + schema + `.trig (v int)`,
		`CREATE FUNCTION ` + schema + `.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the trigger'; END $$`,
		`CREATE TRIGGER refuse BEFORE INSERT ON ` + schema + `.trig FOR EACH STATEMENT EXECUTE FUNCTION ` + schema + `.refuse()`,
	} {
		if err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	statements := map[string]string{
		"ready target":      `COPY ` + schema + `.t FROM STDIN`,
		"view target":       `COPY ` + schema + `.v FROM STDIN`,
		"freeze":            `COPY ` + schema + `.t FROM STDIN (FREEZE)`,
		"statement trigger": `COPY ` + schema + `.trig FROM STDIN`,
		"to stdout":         `COPY ` + schema + `.t TO STDOUT`,
	}
	routes := map[string]func(t *testing.T, conn *postgres.Conn, sql string){
		"ExecParams in a transaction": func(t *testing.T, conn *postgres.Conn, sql string) {
			t.Helper()
			tx, err := conn.Begin(ctx, postgres.TxConfig{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecParams(ctx, sql, nil); err == nil {
				t.Error("the COPY returned nil")
			}
			_ = tx.Rollback()
		},
		"ExecParams outside a transaction": func(t *testing.T, conn *postgres.Conn, sql string) {
			t.Helper()
			if _, err := conn.ExecParams(ctx, sql, nil); err == nil {
				t.Error("the COPY returned nil")
			}
		},
		"Exec outside a transaction": func(t *testing.T, conn *postgres.Conn, sql string) {
			t.Helper()
			if err := conn.Exec(ctx, sql); err == nil {
				t.Error("the COPY returned nil")
			}
		},
		"Pipeline in a transaction": func(t *testing.T, conn *postgres.Conn, sql string) {
			t.Helper()
			tx, err := conn.Begin(ctx, postgres.TxConfig{})
			if err != nil {
				t.Fatal(err)
			}
			err = tx.Pipeline(ctx, []postgres.Part{{SQL: sql}}, postgres.QueryConfig{},
				func(int, sluice.Batch[postgres.Row]) bool { return true })
			if err == nil {
				t.Error("the COPY returned nil")
			}
			_ = tx.Rollback()
		},
	}
	for rname, route := range routes {
		for sname, sql := range statements {
			t.Run(rname+"/"+sname, func(t *testing.T) {
				// A connection of its own: one left out of step would turn
				// every case after it red for the same reason.
				conn := dial(t)
				route(t, conn, sql)
				assertInSync(t, ctx, conn)
			})
		}
	}
}

// assertInSync runs a failing statement and a good one: each answer must be
// its own. A connection declared broken is an honest answer too.
func assertInSync(t *testing.T, ctx context.Context, conn *postgres.Conn) {
	t.Helper()
	if conn.Err() != nil {
		t.Skipf("the connection was declared broken, which is an honest answer: %v", conn.Err())
	}
	if err := conn.Exec(ctx, `SELECT 1/0`); err == nil {
		t.Error("a failing statement returned nil: it read the answer of an earlier one")
	}
	if err := conn.Exec(ctx, `SELECT 1`); err != nil {
		t.Errorf("the statement after a failing one returned %v: it read that one's answer", err)
	}
}
