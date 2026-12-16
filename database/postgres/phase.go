package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"sync"
	"time"

	"github.com/mlagarrigue/sluice/database/postgres/pgtype"
	"github.com/mlagarrigue/sluice/phase"
)

// PhaseStore keeps long jobs' records ([phase.Job]) in a table of the
// application's own schema, beside the working tables their phases fill,
// and their locks as the server's advisory locks (ADR 0027).
//
// Lock opens a connection of the job's own for the whole run and takes a
// session-level advisory lock on it, which PostgreSQL holds "until
// explicitly released or the session ends": a process that dies releases
// it with its connection, and the next run takes it at once. The record is
// written on that same connection, so a connection lost — and the lock with
// it — fails the next write with [phase.ErrLeaseLost]: no process writes a
// record without holding the lock. The table is created on first use, which
// takes the CREATE right on its schema; once it is there, USAGE on the schema
// and SELECT, INSERT and UPDATE on the table are enough.
//
// The job's connection must be a server session of its own from start to
// end. Behind a pooler that lends a server session for one transaction at a
// time (PgBouncer in transaction mode, for one), the lock is taken on a
// session the next statement does not find again: another process served by
// that session is granted it in turn, and it stays held after the process
// dies for as long as the pooler keeps the session. Dial the server
// directly, or a pooler in session mode.
//
// The lock's key is a 64-bit hash of the table and the job's name, the table
// being the one the server resolves, schema included: "phases" and
// "etl.phases" are one lock when the search path leads to etl, and two
// tables are two locks. A collision between two names would make their jobs
// exclude each other, never share a lock silently.
type PhaseStore struct {
	// Dial and Config open the job's connection, as for [Connect].
	//
	// Config.CancelTimeout also sets how soon a lost lease is seen: the
	// session is looked at every third of it, 1.7 s at the default of 5 s,
	// and a look not answered within that third is cancelled, which closes
	// the connection, and loses the lease, when the cancellation fails too.
	// The cancellation is itself bounded by CancelTimeout, so on a network
	// gone silent the loss is seen after about five thirds of it: 8.3 s at the
	// default, an hour and forty minutes for an hour. 300 ms gives the server
	// 100 ms to answer each look.
	Dial   DialFunc
	Config Config

	// Table is where the records live, "schema.table" or "table" (the first
	// of that name on the search path, or a new one in the path's first
	// schema when there is none), each part a letter or '_' followed by
	// letters, digits and '_'.
	Table string
}

// phaseCreateLock is the first key of the lock that serialises a
// PhaseStore's table creation; the second is a hash of the table's name as the
// server resolves it.
const phaseCreateLock = 0x736c6331 // "slc1"

// phaseName is a PhaseStore's Table: a schema, if it names one, and a table.
var phaseName = regexp.MustCompile(`^(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)$`)

// names splits Table into its schema, empty when it names none, and its table.
func (s *PhaseStore) names() (schema, table string, err error) {
	m := phaseName.FindStringSubmatch(s.Table)
	if m == nil {
		return "", "", fmt.Errorf("postgres: PhaseStore.Table %q: want table or schema.table, each a letter or '_' followed by letters, digits and '_'", s.Table)
	}
	return m[1], m[2], nil
}

// resolvePhaseTable asks the server which table a name is, schema empty when
// it gives none: the one the name reaches, or, when there is none yet, the
// one CREATE TABLE would make. The casts to name cut a long name where the
// server cuts it, so that the answer is the same before and after the table's
// creation.
func resolvePhaseTable(ctx context.Context, conn *Conn, schema, table string) (inSchema, named string, exists bool, err error) {
	name := quoteIdent(table)
	if schema != "" {
		name = quoteIdent(schema) + "." + name
	}
	text := pgtype.TextCodec()
	src := conn.Query(ctx, `SELECT coalesce(n.nspname, nullif($2, '')::name, current_schema())::text,
			coalesce(c.relname, $3::name)::text, (c.oid IS NOT NULL)::text
		FROM (SELECT to_regclass($1) AS oid) AS named
		LEFT JOIN pg_class AS c ON c.oid = named.oid
		LEFT JOIN pg_namespace AS n ON n.oid = c.relnamespace`,
		[]Param{ParamOf(text, name), ParamOf(text, schema), ParamOf(text, table)}, QueryConfig{Columns: 3})
	for b := range src.Stream() {
		for _, r := range b.Items {
			s, _ := r.Value(0)
			t, _ := r.Value(1)
			there, _ := r.Value(2)
			inSchema, named, exists = string(s), string(t), string(there) == "true"
		}
	}
	if err := src.Err(); err != nil {
		return "", "", false, fmt.Errorf("postgres: resolving PhaseStore.Table %s: %w", name, err)
	}
	if inSchema == "" {
		return "", "", false, fmt.Errorf("postgres: PhaseStore.Table %s names no schema, and the connection's search_path has none to create it in — write it schema.table", name)
	}
	return inSchema, named, exists, nil
}

// Lock opens the job's connection, takes its advisory lock, or fails at
// once with an error wrapping [phase.ErrBusy] when another session holds
// it.
func (s *PhaseStore) Lock(ctx context.Context, job string) (phase.Lease, error) {
	schema, name, err := s.names()
	if err != nil {
		return nil, err
	}
	conn, err := Connect(ctx, s.Dial, s.Config)
	if err != nil {
		return nil, err
	}
	schema, name, exists, err := resolvePhaseTable(ctx, conn, schema, name)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	// Every statement of the lease names the table the lock is for, whatever
	// the search path leads to later.
	full, table := schema+"."+name, quoteIdent(schema)+"."+quoteIdent(name)
	h := fnv.New64a()
	_, _ = h.Write([]byte(full + "/" + job))
	key := int64(h.Sum64()) //nolint:gosec // G115: a hash's bits, reinterpreted as the bigint the lock takes
	got, _, err := queryOne(ctx, conn, `SELECT pg_try_advisory_lock($1)::text`,
		[]Param{ParamOf(pgtype.Int8Codec(), key)})
	if err == nil && got != "true" {
		err = fmt.Errorf("%w: job %q of %s is locked by another session (advisory lock %d)", phase.ErrBusy, job, full, key)
	}
	if err == nil && !exists {
		// Only when it is missing: CREATE TABLE IF NOT EXISTS asks for the
		// CREATE right on the schema even when the table is there.
		//
		// The job's lock does not serialise the table's creation: two jobs
		// hold two locks, and the server does not serialise two CREATE TABLE
		// IF NOT EXISTS of one name either — the second sees 23505, 42P07 or
		// 42710. A lock of the table's own does, held to the end of the
		// implicit transaction the two statements of one Query run in. It
		// takes two int4 keys, a space that does not overlap the jobs'
		// bigint keys (PostgreSQL, "Advisory Lock Functions"), so a job
		// holding its lock for a whole run never stands in its way.
		t := fnv.New32a()
		_, _ = t.Write([]byte(full))
		err = conn.Exec(ctx, fmt.Sprintf(`SELECT pg_advisory_xact_lock(%d, %d); `, phaseCreateLock, int32(t.Sum32()))+ //nolint:gosec // G115: a hash's bits, reinterpreted as the int4 the lock takes
			`CREATE TABLE IF NOT EXISTS `+table+
			` (job text PRIMARY KEY, record jsonb NOT NULL, updated timestamptz NOT NULL DEFAULT now())`)
	}
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	l := &pgLease{conn: conn, table: table, job: job, key: key, stop: make(chan struct{}), gone: make(chan struct{})}
	l.watching.Add(1)
	// The watch outlives Lock's call: ctx's values, not its end.
	go l.watch(context.WithoutCancel(ctx), conn.cancelBound()/3)
	return l, nil
}

// pgLease is a PhaseStore's lock, held on its connection.
type pgLease struct {
	conn  *Conn
	table string
	job   string
	key   int64

	// mu orders the connection's statements: Load, Save, Release and the
	// watch's look share it, and a Conn is not safe for concurrent use.
	mu       sync.Mutex
	stop     chan struct{} // closed by Release: the watch ends
	watching sync.WaitGroup
	gone     chan struct{} // closed once the session is found gone (Lost)
	goneOnce sync.Once
	stopOnce sync.Once
}

// Lost is closed once the lease's session is found gone: by the watch, or
// by a Load or Save that failed on a broken connection.
func (l *pgLease) Lost() <-chan struct{} { return l.gone }

// watch looks at the session once per every: a phase writes its working
// tables on connections of its own and the record only between phases, so
// nothing else would notice the lock's session gone — a network cut, the
// server restarted, pg_terminate_backend — before the phase ended. A
// statement is the only way the protocol tells a connection alive; one
// that fails on a broken connection is the lock gone with its session.
func (l *pgLease) watch(base context.Context, every time.Duration) {
	defer l.watching.Done()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
			l.mu.Lock()
			ctx, cancel := context.WithTimeout(base, every)
			_, _, err := queryOne(ctx, l.conn, `SELECT 1`, nil)
			cancel()
			err = l.lost(err)
			l.mu.Unlock()
			if errors.Is(err, phase.ErrLeaseLost) {
				return
			}
		}
	}
}

func (l *pgLease) jobParam() Param {
	return ParamOf(pgtype.TextCodec(), l.job)
}

// lost wraps an error of the lease's connection in ErrLeaseLost when the
// connection broke: its session, and the lock with it, are gone.
func (l *pgLease) lost(err error) error {
	if err != nil && l.conn.Err() != nil {
		l.goneOnce.Do(func() { close(l.gone) })
		return fmt.Errorf("%w: %w", phase.ErrLeaseLost, err)
	}
	return err
}

func (l *pgLease) Load(ctx context.Context) (phase.Record, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	text, found, err := queryOne(ctx, l.conn, `SELECT record::text FROM `+l.table+` WHERE job = $1`, []Param{l.jobParam()})
	if err != nil || !found {
		return phase.Record{}, false, l.lost(err)
	}
	var r phase.Record
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return phase.Record{}, false, fmt.Errorf("postgres: the record of job %q in %s: %w", l.job, l.table, err)
	}
	return r, true, nil
}

func (l *pgLease) Save(ctx context.Context, rec phase.Record) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.conn.ExecParams(ctx, `INSERT INTO `+l.table+` (job, record, updated) VALUES ($1, $2::jsonb, now())
		ON CONFLICT (job) DO UPDATE SET record = EXCLUDED.record, updated = now()`,
		[]Param{l.jobParam(), ParamOf(pgtype.TextCodec(), string(b))})
	return l.lost(err)
}

// Release gives the lock up and closes the connection; closing alone
// would release it, the unlock says so to a server that keeps the
// connection open behind a proxy.
func (l *pgLease) Release(ctx context.Context) error {
	l.stopOnce.Do(func() { close(l.stop) })
	l.watching.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn.Err() != nil {
		return l.conn.Close()
	}
	_, _, err := queryOne(ctx, l.conn, `SELECT pg_advisory_unlock($1)::text`,
		[]Param{ParamOf(pgtype.Int8Codec(), l.key)})
	return errors.Join(err, l.conn.Close())
}

// queryOne runs a statement of one column and reads its first row as text,
// false when the query returned no row.
func queryOne(ctx context.Context, conn *Conn, sql string, params []Param) (value string, found bool, err error) {
	src := conn.Query(ctx, sql, params, QueryConfig{Columns: 1})
	for b := range src.Stream() {
		if !found {
			v, _ := b.Items[0].Value(0)
			value, found = string(v), true // copied: the row is valid for this batch only
		}
	}
	return value, found, src.Err()
}
