package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres"
	"github.com/mlagarrigue/sluice/phase"
)

func phaseStore(t *testing.T) (*postgres.PhaseStore, *postgres.Conn) {
	t.Helper()
	addr, cfg := pgTarget(t)
	admin := dialWith(t, addr, cfg)
	schema := testSchema(t, admin)
	return &postgres.PhaseStore{Dial: postgres.DialTCP(addr), Config: cfg, Table: schema + ".etl_phases"}, admin
}

// jobLock is the condition that finds a job's lock in pg_locks by its key
// (PhaseStore.Lock: FNV-64a of schema.table and job); a bigint key shows as
// its high and low halves, objsubid 1.
func jobLock(table, job string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(table + "/" + job))
	key := h.Sum64()
	return fmt.Sprintf(`locktype = 'advisory' AND classid = %d AND objid = %d AND objsubid = 1`, key>>32, key&0xffffffff)
}

// TestIntegrationAPhaseStoreResumesAJob: a job whose second phase fails is
// resumed at it, its first phase skipped once verified, the record kept in
// the application's table.
func TestIntegrationAPhaseStoreResumesAJob(t *testing.T) {
	store, admin := phaseStore(t)
	rows, broken := int64(0), true
	job := phase.Job{
		Name:  "orders-nightly",
		Input: phase.Input{"day": "2026-11-15"},
		Store: store,
		Phases: []phase.Phase{
			{
				Name: "extract",
				Run:  func(context.Context) (phase.Counts, error) { rows = 10; return phase.Counts{"rows": 10}, nil },
				Verify: func(_ context.Context, c phase.Counts) error {
					if rows != c["rows"] {
						return errors.New("staging changed")
					}
					return nil
				},
			},
			{Name: "load", Run: func(context.Context) (phase.Counts, error) {
				if broken {
					return nil, errors.New("the warehouse is down")
				}
				return phase.Counts{"rows": rows}, nil
			}},
		},
	}
	if _, err := job.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "the warehouse is down") {
		t.Fatalf("first run: %v", err)
	}
	broken = false
	rep, err := job.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range rep.Phases {
		got = append(got, p.Name+"="+string(p.Outcome))
	}
	if !slices.Equal(got, []string{"extract=skipped", "load=ran"}) {
		t.Errorf("resume: %v", got)
	}
	if status := queryText(t, admin, `SELECT record->'phases'->1->>'status' FROM `+store.Table+` WHERE job = 'orders-nightly'`); status != "done" {
		t.Errorf("the record in the table says %q", status)
	}
}

// TestIntegrationAPhaseStoreLockIsTheServers: a second session is refused
// while the first holds the job; when the holder's session is terminated,
// its next write fails with ErrLeaseLost, and the job can be taken again.
func TestIntegrationAPhaseStoreLockIsTheServers(t *testing.T) {
	store, admin := phaseStore(t)
	held, err := store.Lock(t.Context(), "nightly")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Lock(t.Context(), "nightly"); !errors.Is(err, phase.ErrBusy) {
		t.Errorf("a second session: %v", err)
	}
	other, err := store.Lock(t.Context(), "weekly")
	if err != nil {
		t.Fatalf("another job of the same table: %v", err)
	}
	if err := other.Release(t.Context()); err != nil {
		t.Fatal(err)
	}

	if err := held.Save(t.Context(), phase.Record{Fingerprint: "f"}); err != nil {
		t.Fatal(err)
	}
	if rec, found, err := held.Load(t.Context()); err != nil || !found || rec.Fingerprint != "f" {
		t.Fatalf("Load: %+v, %v, %v", rec, found, err)
	}
	// The holder's session ends, as when its process dies or its network
	// goes: the server drops the lock with it.
	// Only that session: its last query named this test's own schema.
	schema, _, _ := strings.Cut(store.Table, ".")
	if got := queryText(t, admin, `SELECT count(pg_terminate_backend(pid))::text FROM pg_stat_activity
		WHERE pid <> pg_backend_pid() AND query LIKE '%`+schema+`%'`); got != "1" {
		t.Fatalf("terminated %s sessions, want the holder's alone", got)
	}
	if err := held.Save(t.Context(), phase.Record{Fingerprint: "g"}); !errors.Is(err, phase.ErrLeaseLost) {
		t.Errorf("a write after the session ended: %v", err)
	}
	if err := held.Release(t.Context()); err != nil {
		t.Errorf("Release of a lost lease: %v", err)
	}
	again, err := store.Lock(t.Context(), "nightly")
	if err != nil {
		t.Fatalf("the job taken again: %v", err)
	}
	if rec, _, err := again.Load(t.Context()); err != nil || rec.Fingerprint != "f" {
		t.Errorf("the record kept: %+v, %v", rec, err)
	}
	if err := again.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The lock's session ending while a phase runs closes Lost, within a third
// of CancelTimeout: nothing else is read on that connection between two
// phases, and the phase must not keep writing beside the run that takes the
// job over. Release leaves Lost open.
func TestIntegrationAPhaseStoreLeaseIsLostWithItsSession(t *testing.T) {
	store, admin := phaseStore(t)
	store.Config.CancelTimeout = 600 * time.Millisecond
	held, err := store.Lock(t.Context(), "nightly")
	if err != nil {
		t.Fatal(err)
	}
	if err := held.Save(t.Context(), phase.Record{Fingerprint: "f"}); err != nil {
		t.Fatal(err)
	}
	other, err := store.Lock(t.Context(), "weekly")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // a few looks at a live session
	select {
	case <-held.Lost():
		t.Fatal("Lost closed on a live session")
	default:
	}
	if err := other.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-other.Lost():
		t.Error("Release closed Lost")
	default:
	}

	// The session holding the job's advisory lock, found by the lock's key:
	// its last statement is the watch's, which names nothing of this test.
	if got := queryText(t, admin, `SELECT count(pg_terminate_backend(pid))::text FROM pg_locks WHERE `+jobLock(store.Table, "nightly")); got != "1" {
		t.Fatalf("terminated %s sessions, want the lease's alone", got)
	}
	select {
	case <-held.Lost():
	case <-time.After(10 * time.Second):
		t.Fatal("the lock's session ended and Lost stayed open")
	}
	if err := held.Release(t.Context()); err != nil {
		t.Errorf("Release of a lost lease: %v", err)
	}
}

func TestPhaseStoreTableIsAnIdentifier(t *testing.T) {
	for _, table := range []string{"", "a.b.c", "bad name", `x"; DROP TABLE y; --`} {
		s := &postgres.PhaseStore{Table: table}
		if _, err := s.Lock(t.Context(), "job"); err == nil || !strings.Contains(err.Error(), "PhaseStore.Table") {
			t.Errorf("%q: %v", table, err)
		}
	}
	refused := errors.New("refused")
	s := &postgres.PhaseStore{Table: "etl.phases", Config: postgres.Config{User: "etl"}, Dial: func(context.Context) (io.ReadWriteCloser, error) { return nil, refused }}
	if _, err := s.Lock(t.Context(), "job"); !errors.Is(err, refused) {
		t.Errorf("a server that cannot be reached: %v", err)
	}
}

// TestIntegrationJobsLockingAFreshTableAtOnce: jobs of different names take
// different locks, and nothing on the server serialises two CREATE TABLE IF
// NOT EXISTS of the same name — the loser saw 23505, 42P07 or 42710, and Lock
// failed for a job nothing else held. Sixteen jobs lock a fresh table at
// once, forty times over: the race is not certain on any one round.
func TestIntegrationJobsLockingAFreshTableAtOnce(t *testing.T) {
	addr, cfg := pgTarget(t)
	admin := dialWith(t, addr, cfg)
	schema := testSchema(t, admin)
	const sessions, rounds = 16, 40
	for round := range rounds {
		store := &postgres.PhaseStore{
			Dial: postgres.DialTCP(addr), Config: cfg,
			Table: fmt.Sprintf("%s.phases_%d", schema, round),
		}
		errs := make([]error, sessions)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range sessions {
			wg.Go(func() {
				<-start
				lease, err := store.Lock(t.Context(), fmt.Sprintf("job-%d", i))
				if err != nil {
					errs[i] = err
					return
				}
				errs[i] = lease.Release(t.Context())
			})
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d: job-%d, which no other session locks, could not take its lock on a table being created: %v", round, i, err)
			}
		}
	}
}

// muteConn is a connection to the real server that can stop delivering what
// the server answers: once muted, a read waits until the connection is
// closed. Writes still reach the server. It is the state the constat names —
// a server that no longer answers — installed on the client's side of a real
// PostgreSQL rather than forged.
type muteConn struct {
	io.ReadWriteCloser
	muted  *atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (m *muteConn) Read(p []byte) (int, error) {
	if m.muted.Load() {
		<-m.closed
		return 0, io.ErrClosedPipe
	}
	return m.ReadWriteCloser.Read(p)
}

func (m *muteConn) Close() error {
	m.once.Do(func() { close(m.closed) })
	return m.ReadWriteCloser.Close()
}

// TestIntegrationARunAgainstAMuteServerReturns: the phase ends with its
// caller's deadline while the server has stopped answering. Job.Run then
// writes the failure and releases the lock, a statement each on a connection
// with no deadline of its own, under a context that ends: the write is
// cancelled, the connection closed past CancelTimeout, and Run returns. Under
// context.WithoutCancel alone it waited for as long as the socket lived.
func TestIntegrationARunAgainstAMuteServerReturns(t *testing.T) {
	store, _ := phaseStore(t)
	var (
		muted atomic.Bool
		mu    sync.Mutex
		conns []*muteConn
	)
	realDial := store.Dial
	store.Dial = func(ctx context.Context) (io.ReadWriteCloser, error) {
		rw, err := realDial(ctx)
		if err != nil {
			return nil, err
		}
		m := &muteConn{ReadWriteCloser: rw, muted: &muted, closed: make(chan struct{})}
		mu.Lock()
		conns = append(conns, m)
		mu.Unlock()
		return m, nil
	}
	job := func(name string, mute bool) *phase.Job {
		return &phase.Job{
			Name:  name,
			Store: store,
			Phases: []phase.Phase{{
				Name: "load",
				Run: func(ctx context.Context) (phase.Counts, error) {
					if mute {
						muted.Store(true)
					}
					<-ctx.Done() // the phase ends by its caller's deadline
					return nil, ctx.Err()
				},
			}},
		}
	}
	run := func(name string, mute bool) (returned bool, err error) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, rerr := job(name, mute).Run(ctx)
			done <- rerr
		}()
		select {
		case err = <-done:
			return true, err
		case <-time.After(15 * time.Second): // a guard, not a measure
			// Release the run: closing the connections ends the reads.
			mu.Lock()
			for _, c := range conns {
				_ = c.Close()
			}
			mu.Unlock()
			<-done
			return false, nil
		}
	}

	// Control: the server answers. The phase fails by its deadline, the
	// failure is recorded, the lock released, and Run returns.
	returned, err := run("mute-control", false)
	if !returned || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("control: returned %v with %v, want the phase's deadline", returned, err)
	}

	// The server stops answering while the phase runs: the failure's write
	// ends by its own bound, the connection past CancelTimeout.
	returned, err = run("mute", true)
	if !returned {
		t.Errorf("fifteen seconds past a 300 ms deadline, Run had not returned: the record of the failed phase is being written under a context nothing ends")
	} else if err == nil {
		t.Errorf("Run returned no error against a server that stopped answering")
	}
}

// The job's lock belongs to the table the server resolves, not to the way
// its name is written: "t" on the search path and "schema.t" are one table,
// whether it exists yet or the first Lock creates it, and one job of it runs
// at a time. A table of the same name in another schema is another table.
func TestIntegrationTwoSpellingsOfAPhaseTableShareItsLock(t *testing.T) {
	qualified, admin := phaseStore(t)
	schema, name, _ := strings.Cut(qualified.Table, ".")
	elsewhere := testSchema(t, admin)
	onPath := func(path string) *postgres.PhaseStore {
		cfg := qualified.Config
		cfg.Params = map[string]string{"search_path": path}
		return &postgres.PhaseStore{Dial: qualified.Dial, Config: cfg, Table: name}
	}
	for _, tc := range []struct {
		name          string
		first, second *postgres.PhaseStore
	}{
		{"unqualified first, the table created by it", onPath(schema), qualified},
		{"qualified first, the table already there", qualified, onPath(schema)},
		{"found further down the path", qualified, onPath(elsewhere + "," + schema)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held, err := tc.first.Lock(t.Context(), "nightly")
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := held.Release(t.Context()); err != nil {
					t.Error(err)
				}
			}()
			if other, err := tc.second.Lock(t.Context(), "nightly"); !errors.Is(err, phase.ErrBusy) {
				if err == nil {
					_ = other.Release(t.Context())
				}
				t.Errorf("the same job of the same table, its name written %q then %q: %v, want ErrBusy", tc.first.Table, tc.second.Table, err)
			}
			apart, err := onPath(elsewhere).Lock(t.Context(), "nightly")
			if err != nil {
				t.Fatal(err)
			}
			if err := apart.Release(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := admin.Exec(t.Context(), "DROP TABLE "+elsewhere+"."+name); err != nil {
				t.Errorf("the table of %s's own schema: %v", name, err)
			}
		})
	}
}

// PostgreSQL cuts a name at 63 bytes, and the lock is for the name it kept:
// the run that created the table and the one that finds it are one job. The
// key is the cut name's even when the name is written with its schema, which
// is what docs/migration.md tells whoever deploys beside v0.5.1.
func TestIntegrationALongPhaseTableNameKeepsOneLock(t *testing.T) {
	store, admin := phaseStore(t)
	store.Table += strings.Repeat("_long", 14)
	held, err := store.Lock(t.Context(), "nightly")
	if err != nil {
		t.Fatal(err)
	}
	schema, name, _ := strings.Cut(store.Table, ".")
	if got := queryText(t, admin, `SELECT count(*)::text FROM pg_locks WHERE `+jobLock(schema+"."+name[:63], "nightly")); got != "1" {
		t.Errorf("%s sessions hold the lock of the name cut at 63 bytes, want the lease's", got)
	}
	if again, err := store.Lock(t.Context(), "nightly"); !errors.Is(err, phase.ErrBusy) {
		if err == nil {
			_ = again.Release(t.Context())
		}
		t.Errorf("a second run, once the first created the table: %v, want ErrBusy", err)
	}
	if err := held.Release(t.Context()); err != nil {
		t.Error(err)
	}
}

// A path that names no schema leaves an unqualified table nowhere to be
// created: Lock says so, and takes no lock.
func TestIntegrationAPhaseTableWithNoSchemaIsRefused(t *testing.T) {
	store, _ := phaseStore(t)
	_, store.Table, _ = strings.Cut(store.Table, ".")
	store.Config.Params = map[string]string{"search_path": "sluice_no_such_schema"}
	if _, err := store.Lock(t.Context(), "nightly"); err == nil || !strings.Contains(err.Error(), "search_path") {
		t.Errorf("Lock = %v, want an error that names search_path", err)
	}
}

// A role that may use the table but create nothing in its schema runs a job
// once the table is there: an administrator creates it, the job does not
// need CREATE.
func TestIntegrationAnExistingPhaseTableNeedsNoCreateRight(t *testing.T) {
	store, admin := phaseStore(t)
	schema, _, _ := strings.Cut(store.Table, ".")
	lease, err := store.Lock(t.Context(), "nightly") // creates the table
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Fatal(err)
	}

	role, password := schema+"_run", "run-"+schema
	if err := admin.Exec(t.Context(), "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"'"); err != nil {
		var pgErr *postgres.Error
		if errors.As(err, &pgErr) && pgErr.Code == "42501" {
			t.Skipf("%s may not create roles: %v", store.Config.User, err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 10*time.Second)
		defer cancel()
		// The grants go first: a role that holds one cannot be dropped, and
		// the schema outlives this cleanup.
		if err := admin.Exec(ctx, "REVOKE ALL ON "+store.Table+" FROM "+role+
			"; REVOKE ALL ON SCHEMA "+schema+" FROM "+role+"; DROP ROLE "+role); err != nil {
			t.Errorf("role %s left behind: %v", role, err)
		}
	})
	if err := admin.Exec(t.Context(), "GRANT USAGE ON SCHEMA "+schema+" TO "+role+
		"; GRANT SELECT, INSERT, UPDATE ON "+store.Table+" TO "+role); err != nil {
		t.Fatal(err)
	}
	store.Config.User, store.Config.Password = role, password
	lease, err = store.Lock(t.Context(), "nightly")
	if err != nil {
		t.Fatalf("Lock by a role without CREATE on the schema, the table there: %v", err)
	}
	if err := lease.Save(t.Context(), phase.Record{Fingerprint: "f"}); err != nil {
		t.Error(err)
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Error(err)
	}
}
