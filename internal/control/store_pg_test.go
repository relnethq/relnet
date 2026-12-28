package control

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/pgdb/pgdbtest"
)

// schemaFacts describes a schema engine-neutrally, one sorted string per
// column, primary key, index and foreign key.
type schemaFacts struct{ cols, keys, indexes, fks []string }

func collect(t *testing.T, db *sql.DB, q string, f func(*sql.Rows) string) []string {
	t.Helper()
	rows, err := db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		out = append(out, f(rows))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func scan(t *testing.T, rows *sql.Rows, dst ...any) {
	t.Helper()
	if err := rows.Scan(dst...); err != nil {
		t.Fatal(err)
	}
}

var sqliteTypes = map[string]string{"INTEGER": "int", "TEXT": "text", "BLOB": "bytes"}

func sqliteFacts(t *testing.T, db *sql.DB) schemaFacts {
	const tables = `FROM sqlite_master m, %s WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%%'`
	var f schemaFacts
	pk := map[string][]string{}
	f.cols = collect(t, db, `SELECT m.name, p.name, p.type, p."notnull", p.dflt_value, p.pk `+fmt.Sprintf(tables, "pragma_table_info(m.name) p"), func(r *sql.Rows) string {
		var tbl, col, typ string
		var notNull, pkPos int
		var dflt sql.NullString
		scan(t, r, &tbl, &col, &typ, &notNull, &dflt, &pkPos)
		if pkPos > 0 {
			// SQLite lets a non-INTEGER primary key column hold NULL (a
			// legacy quirk); relnet never stores one.
			notNull = 1
			pk[tbl] = append(pk[tbl], fmt.Sprintf("%d:%s", pkPos, col))
		}
		return fmt.Sprintf("%s.%s %s notnull=%v default=%s", tbl, col, sqliteTypes[typ], notNull == 1, dflt.String)
	})
	for tbl, cols := range pk {
		slices.Sort(cols)
		for i := range cols {
			cols[i] = cols[i][strings.Index(cols[i], ":")+1:]
		}
		f.keys = append(f.keys, tbl+" pk="+strings.Join(cols, ","))
	}
	slices.Sort(f.keys)
	type index struct {
		tbl, name       string
		unique, partial bool
	}
	var idx []index
	collect(t, db, `SELECT m.name, il.name, il."unique", il.partial `+fmt.Sprintf(tables, "pragma_index_list(m.name) il")+` AND il.origin <> 'pk'`, func(r *sql.Rows) string {
		var i index
		scan(t, r, &i.tbl, &i.name, &i.unique, &i.partial)
		idx = append(idx, i)
		return ""
	})
	for _, i := range idx {
		cols := collect(t, db, `SELECT seqno || ':' || name FROM pragma_index_info('`+i.name+`')`, func(r *sql.Rows) string {
			var s string
			scan(t, r, &s)
			return s
		})
		for k := range cols {
			cols[k] = cols[k][strings.Index(cols[k], ":")+1:]
		}
		f.indexes = append(f.indexes, fmt.Sprintf("%s unique=%v partial=%v (%s)", i.tbl, i.unique, i.partial, strings.Join(cols, ",")))
	}
	slices.Sort(f.indexes)
	fk := map[string][]string{}
	collect(t, db, `SELECT m.name, f.id, f.seq, f."table", f."from", f."to", f.on_delete `+fmt.Sprintf(tables, "pragma_foreign_key_list(m.name) f"), func(r *sql.Rows) string {
		var tbl, ref, from, to, del string
		var id, seq int
		scan(t, r, &tbl, &id, &seq, &ref, &from, &to, &del)
		k := fmt.Sprintf("%s#%d", tbl, id)
		fk[k] = append(fk[k], fmt.Sprintf("%d|%s|%s|%s|%s|%s", seq, tbl, ref, from, to, del))
		return ""
	})
	for _, parts := range fk {
		slices.Sort(parts)
		var from, to []string
		var tbl, ref, del string
		for _, p := range parts {
			s := strings.Split(p, "|")
			tbl, ref, del = s[1], s[2], s[5]
			from, to = append(from, s[3]), append(to, s[4])
		}
		f.fks = append(f.fks, fmt.Sprintf("%s(%s) -> %s(%s) on delete %s", tbl, strings.Join(from, ","), ref, strings.Join(to, ","), del))
	}
	slices.Sort(f.fks)
	return f
}

var (
	pgTypes = map[string]string{"bigint": "int", "integer": "int", "text": "text", "bytea": "bytes"}
	pgCast  = regexp.MustCompile(`::[a-z ]+$`)
	pgDel   = map[string]string{"a": "NO ACTION", "c": "CASCADE", "n": "SET NULL", "r": "RESTRICT", "d": "SET DEFAULT"}
)

func postgresFacts(t *testing.T, db *sql.DB) schemaFacts {
	var f schemaFacts
	f.cols = collect(t, db, `SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default, '')
		FROM information_schema.columns WHERE table_schema = current_schema() AND table_name <> 'relnet_schema'`, func(r *sql.Rows) string {
		var tbl, col, typ, nullable, dflt string
		scan(t, r, &tbl, &col, &typ, &nullable, &dflt)
		return fmt.Sprintf("%s.%s %s notnull=%v default=%s", tbl, col, pgTypes[typ], nullable == "NO", pgCast.ReplaceAllString(dflt, ""))
	})
	const attnames = `array_to_string(ARRAY(SELECT a.attname FROM unnest(%s) WITH ORDINALITY k(n, o)
		JOIN pg_attribute a ON a.attrelid = %s AND a.attnum = k.n ORDER BY k.o), ',')`
	f.keys = collect(t, db, `SELECT t.relname, `+fmt.Sprintf(attnames, "ix.indkey", "t.oid")+`
		FROM pg_index ix JOIN pg_class t ON t.oid = ix.indrelid JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE n.nspname = current_schema() AND t.relname <> 'relnet_schema' AND ix.indisprimary`, func(r *sql.Rows) string {
		var tbl, cols string
		scan(t, r, &tbl, &cols)
		return tbl + " pk=" + cols
	})
	f.indexes = collect(t, db, `SELECT t.relname, ix.indisunique, ix.indpred IS NOT NULL, `+fmt.Sprintf(attnames, "ix.indkey", "t.oid")+`
		FROM pg_index ix JOIN pg_class t ON t.oid = ix.indrelid JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE n.nspname = current_schema() AND t.relname <> 'relnet_schema' AND NOT ix.indisprimary`, func(r *sql.Rows) string {
		var tbl, cols string
		var unique, partial bool
		scan(t, r, &tbl, &unique, &partial, &cols)
		return fmt.Sprintf("%s unique=%v partial=%v (%s)", tbl, unique, partial, cols)
	})
	f.fks = collect(t, db, `SELECT t.relname, r.relname, `+fmt.Sprintf(attnames, "c.conkey", "c.conrelid")+`, `+fmt.Sprintf(attnames, "c.confkey", "c.confrelid")+`, c.confdeltype
		FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_class r ON r.oid = c.confrelid
		JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE c.contype = 'f' AND n.nspname = current_schema()`, func(r *sql.Rows) string {
		var tbl, ref, from, to, del string
		scan(t, r, &tbl, &ref, &from, &to, &del)
		return fmt.Sprintf("%s(%s) -> %s(%s) on delete %s", tbl, from, ref, to, pgDel[del])
	})
	return f
}

func diffFacts(t *testing.T, what string, sqlite, pg []string) {
	t.Helper()
	for _, s := range sqlite {
		if !slices.Contains(pg, s) {
			t.Errorf("%s only in SQLite: %s", what, s)
		}
	}
	for _, s := range pg {
		if !slices.Contains(sqlite, s) {
			t.Errorf("%s only in PostgreSQL: %s", what, s)
		}
	}
}

// The hand-written PostgreSQL baseline plus the translated steps give the
// SQLite schema exactly: columns (type class, NOT NULL, default), primary
// keys, unique and plain indexes (partial or not) and foreign keys with
// their ON DELETE (PROTOCOL-M5 §1.2; stricter than the F0 column check).
func TestPG_SchemaEquivalent(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	lite, err := OpenDB(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	pg, err := OpenDB(pgdbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	a, b := sqliteFacts(t, lite), postgresFacts(t, pg)
	if len(a.cols) < 100 || len(a.fks) < 15 || len(a.indexes) < 20 {
		t.Fatalf("introspection found too little: %d columns, %d fks, %d indexes", len(a.cols), len(a.fks), len(a.indexes))
	}
	diffFacts(t, "column", a.cols, b.cols)
	diffFacts(t, "primary key", a.keys, b.keys)
	diffFacts(t, "index", a.indexes, b.indexes)
	diffFacts(t, "foreign key", a.fks, b.fks)
	// Identity: every single-column BIGINT primary key but retired_keys'.
	var ids []string
	rows, err := pg.Query(`SELECT table_name || '.' || column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND is_identity = 'YES' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		scan(t, rows, &s)
		ids = append(ids, s)
	}
	rows.Close()
	var want []string
	for _, k := range a.keys {
		tbl, cols, _ := strings.Cut(k, " pk=")
		if !strings.Contains(cols, ",") && slices.Contains(a.cols, fmt.Sprintf("%s.%s int notnull=true default=", tbl, cols)) {
			want = append(want, tbl+"."+cols)
		}
	}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("identity columns %v, want %v", ids, want)
	}
}

// pgSteps: the baseline is SQLite's v5, and every later SQLite migration
// has a step with its number.
func TestPG_StepsNumbering(t *testing.T) {
	st := pgSteps()
	if st[0].Version != pgBaselineVersion || len(st) != len(migrations)-pgBaselineVersion+1 {
		t.Fatalf("steps %d, baseline v%d", len(st), st[0].Version)
	}
	for i, s := range st[1:] {
		if s.Version != pgBaselineVersion+i+1 {
			t.Fatalf("step %d has version %d", i+1, s.Version)
		}
		if strings.Contains(s.SQL, "INTEGER") || strings.Contains(s.SQL, "BLOB") || strings.Contains(s.SQL, "AUTOINCREMENT") {
			t.Fatalf("v%d not translated:\n%s", s.Version, s.SQL)
		}
	}
}

// Three instances opening a fresh database at once: all start, the schema
// is applied once (the baseline's CREATE TABLEs would fail twice).
func TestPG_ConcurrentOpen(t *testing.T) {
	dsn := pgdbtest.DSN(t)
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			db, err := OpenDB(dsn)
			if err == nil {
				db.Close()
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("instance %d: %v", i, err)
		}
	}
	db, err := OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v int
	if err := db.QueryRow(`SELECT version FROM relnet_schema`).Scan(&v); err != nil || v != SchemaVersion {
		t.Fatalf("schema v%d (%v), want v%d", v, err, SchemaVersion)
	}
}

// Another instance commits the meta rows while this one starts: the conflict
// (40001) must not stop it.
func TestPG_ConcurrentMeta(t *testing.T) {
	dsn := pgdbtest.DSN(t)
	db, err := OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM meta WHERE key = 'ula48'`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('ula48', 'fd00:1:2::/48')`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		db, err := OpenDB(dsn)
		if err == nil {
			db.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("it did not wait for the other instance's row (%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var v string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'ula48'`).Scan(&v); err != nil || v != "fd00:1:2::/48" {
		t.Fatalf("ula48 %q (%v), want the first instance's", v, err)
	}
}

// A database migrated by a newer binary (unknown v7) does not start, on
// either engine, and is left untouched.
func TestPG_NewerSchemaRefused(t *testing.T) {
	newer := SchemaVersion + 1
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "c.db")
		db, err := OpenDB(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, newer)); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if db, err := OpenDB(path); err == nil || !strings.Contains(err.Error(), "newer") {
			if db != nil {
				db.Close()
			}
			t.Fatalf("OpenDB on v%d: %v", newer, err)
		}
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := pgdbtest.DSN(t)
		db, err := OpenDB(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE relnet_schema SET version = ?`, newer); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if db, err := OpenDB(dsn); err == nil || !strings.Contains(err.Error(), "newer") {
			if db != nil {
				db.Close()
			}
			t.Fatalf("OpenDB on v%d: %v", newer, err)
		}
	})
}

// The dialect fragments mean the same on both engines.
func TestPG_DialectFragments(t *testing.T) {
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(Config{DB: db, Clock: fake.New(time.Unix(1_700_000_000, 0))})
	if _, err := db.Exec(`CREATE TABLE frag (k INTEGER NOT NULL, tags TEXT NOT NULL, data TEXT NOT NULL, a INTEGER, b INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO frag (k, tags, data, a, b) VALUES
		(1, '["db","web"]', '{"id":"n1","x":2}', 5, 3),
		(2, '[]', '{"x":"y"}', 1, 9),
		(3, '["dbx"]', '{"id":"n3"}', 7, 7)`); err != nil {
		t.Fatal(err)
	}
	ints := func(q string, args ...any) []int64 {
		rows, err := db.Query(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer rows.Close()
		var out []int64
		for rows.Next() {
			var v int64
			scan(t, rows, &v)
			out = append(out, v)
		}
		return out
	}
	if got := ints(`SELECT k FROM frag WHERE `+s.sqlTagMatch("tags")+` ORDER BY k`, "db"); !slices.Equal(got, []int64{1}) {
		t.Errorf("sqlTagMatch(db) = %v", got)
	}
	if got := ints(`SELECT k FROM frag WHERE `+s.sqlJSONField("data", "id")+` = ? ORDER BY k`, "n3"); !slices.Equal(got, []int64{3}) {
		t.Errorf("sqlJSONField(id) = n3: %v", got)
	}
	if got := ints(`SELECT count(*) FROM frag WHERE ` + s.sqlJSONField("data", "id") + ` IS NULL`); !slices.Equal(got, []int64{1}) {
		t.Errorf("sqlJSONField(id) IS NULL: %v", got)
	}
	if got := ints(`SELECT ` + s.sqlMax("a", "b") + ` FROM frag ORDER BY k`); !slices.Equal(got, []int64{5, 9, 7}) {
		t.Errorf("sqlMax = %v", got)
	}
	if got := ints(`SELECT `+s.sqlMax("a", "?")+` FROM frag ORDER BY k`, 6); !slices.Equal(got, []int64{6, 6, 7}) {
		t.Errorf("sqlMax with a parameter = %v", got)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("sqlJSONField accepted a field that is not an identifier")
			}
		}()
		s.sqlJSONField("data", "id') OR ('1")
	}()
}

// lockEvents holds the events lock until the transaction ends (PostgreSQL;
// a no-op on SQLite).
func TestPG_LockEvents(t *testing.T) {
	ctx := context.Background()
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(Config{DB: db, Clock: fake.New(time.Unix(1_700_000_000, 0))})
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.lockEvents(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if s.dialect != dialectPostgres {
		tx.Rollback()
		return
	}
	other, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	try := func() bool {
		var ok bool
		if err := other.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, int64(eventsLock)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok {
			other.ExecContext(ctx, `SELECT pg_advisory_unlock(?)`, int64(eventsLock))
		}
		return ok
	}
	if try() {
		t.Fatal("events lock free while a transaction holds it")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// Other test processes may share the database: wait for a free turn.
	for deadline := time.Now().Add(10 * time.Second); !try(); {
		if time.Now().After(deadline) {
			t.Fatal("events lock still held after commit")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Tables (what `relnet control migrate` copies) is every table of the
// schema, parents before children, with the identity columns PostgreSQL
// generates.
func TestPG_TablesComplete(t *testing.T) {
	ctx := context.Background()
	lite, err := OpenDB(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	var names []string
	pos := map[string]int{}
	for i, tb := range Tables {
		names = append(names, tb.Name)
		pos[tb.Name] = i
	}
	slices.Sort(names)
	have, err := SchemaTables(ctx, lite)
	if err != nil || !slices.Equal(have, names) {
		t.Fatalf("SQLite tables %v (%v), Tables %v", have, err, names)
	}
	for _, fk := range sqliteFacts(t, lite).fks {
		// "child(cols) -> parent(cols) on delete X"
		child, rest, _ := strings.Cut(fk, "(")
		_, rest, _ = strings.Cut(rest, "-> ")
		parent, _, _ := strings.Cut(rest, "(")
		if pos[parent] >= pos[child] {
			t.Errorf("Tables lists %s before its parent %s", child, parent)
		}
	}
	if !pgdbtest.Enabled() {
		return
	}
	pg, err := OpenDB(pgdbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if have, err := SchemaTables(ctx, pg); err != nil || !slices.Equal(have, names) {
		t.Fatalf("PostgreSQL tables %v (%v), Tables %v", have, err, names)
	}
	ids := collect(t, pg, `SELECT table_name || '.' || column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND is_identity = 'YES'`, func(r *sql.Rows) string {
		var s string
		scan(t, r, &s)
		return s
	})
	var want []string
	for _, tb := range Tables {
		if tb.Identity != "" {
			want = append(want, tb.Name+"."+tb.Identity)
		}
	}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("identity columns %v, Tables says %v", ids, want)
	}
}

// IdentityHigh/SetIdentity carry the high-water mark of an identity
// column, above max(col) once the newest rows are gone.
func TestPG_IdentityHighWater(t *testing.T) {
	ctx := context.Background()
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := range 5 {
		if _, err := db.Exec(`INSERT INTO events (id, type, data, created_at) VALUES (?, 'x', '{}', 1)`, fmt.Sprint("evt_", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`DELETE FROM events WHERE seq > 2`); err != nil {
		t.Fatal(err)
	}
	if hi, err := IdentityHigh(ctx, db, db, "events", "seq"); err != nil || hi != 5 {
		t.Fatalf("IdentityHigh = %d, %v; want 5", hi, err)
	}
	if _, err := IdentityHigh(ctx, db, db, "events", "pk"); err == nil {
		t.Fatal("IdentityHigh on a column that is not the identity")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetIdentity(ctx, db, tx, "events", "seq", 40); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var seq int64
	if err := db.QueryRow(`INSERT INTO events (id, type, data, created_at) VALUES ('evt_new', 'x', '{}', 1) RETURNING seq`).Scan(&seq); err != nil || seq != 41 {
		t.Fatalf("next seq %d (%v), want 41", seq, err)
	}
	// Never below the rows already there.
	if tx, err = db.BeginTx(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := SetIdentity(ctx, db, tx, "networks", "pk", 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO networks (id, name, created_at) VALUES ('net_1', 'one', 1) RETURNING pk`).Scan(&seq); err != nil || seq != 1 {
		t.Fatalf("first network pk %d (%v)", seq, err)
	}
}
