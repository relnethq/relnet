package pgdb_test

// M5 F0 spike SP1: pgx stdlib behind a connector that rewrites placeholders;
// serialization failures and deadlocks are detectable; LISTEN on its own
// connection only sees notifications of committed transactions.

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

func TestSP1Rebind(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`SELECT 1`, `SELECT 1`},
		{`SELECT ? , ?`, `SELECT $1 , $2`},
		{`x = ?1 AND y = ?2 OR z = ?1`, `x = $1 AND y = $2 OR z = $1`},
		{`a = ?2, b = ?`, `a = $2, b = $3`}, // SQLite: ? is the highest so far + 1
		{`'what?' = ?`, `'what?' = $1`},
		{`'it''s?' || ?`, `'it''s?' || $1`},
		{`"col?" = ?`, `"col?" = $1`},
		{"-- why?\nSELECT ?", "-- why?\nSELECT $1"},
		{`/* a ? b */ SELECT ?`, `/* a ? b */ SELECT $1`},
		{`$$ a ? $$ || ?`, `$$ a ? $$ || $1`},
		{`$fn$ ? $fn$ || ?`, `$fn$ ? $fn$ || $1`},
		{`SELECT $1`, `SELECT $1`},
		{`'unterminated ?`, `'unterminated ?`},
	} {
		if got := pgdb.Rebind(c.in); got != c.want {
			t.Errorf("Rebind(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSP1NoPasswordInDSN(t *testing.T) {
	for _, dsn := range []string{
		"postgres://u:secret@h/db", "postgres://u@h/db?password=x", "host=h user=u password=x",
	} {
		if _, err := pgdb.Open(dsn, ""); err == nil {
			t.Errorf("Open(%q) accepted a password", dsn)
		}
	}
}

func TestSP1Postgres(t *testing.T) {
	db := pgdbtest.DB(t)
	ctx := context.Background()
	if !pgdb.Is(db) {
		t.Fatal("Is = false")
	}
	if _, err := db.Exec(`CREATE TABLE kv (k TEXT PRIMARY KEY, v BIGINT NOT NULL, b INTEGER NOT NULL, blob BYTEA)`); err != nil {
		t.Fatal(err)
	}
	// ? placeholders, bool → INTEGER, []byte → BYTEA, ?NNN reuse.
	if _, err := db.Exec(`INSERT INTO kv (k, v, b, blob) VALUES (?, ?, ?, ?)`, "a", int64(1)<<40, true, []byte{0, 1}); err != nil {
		t.Fatal(err)
	}
	var (
		v    int64
		b    bool
		blob []byte
		n    int
	)
	if err := db.QueryRow(`SELECT v, b, blob FROM kv WHERE k = ?1 AND k <> '?' AND ?2 > 0`, "a", 7).Scan(&v, &b, &blob); err != nil {
		t.Fatal(err)
	}
	if v != 1<<40 || !b || len(blob) != 2 {
		t.Fatalf("got %d %v %v", v, b, blob)
	}
	if err := db.QueryRow(`SELECT count(*) FROM kv`).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	// ON CONFLICT DO NOTHING and RETURNING (portable to SQLite >= 3.35).
	res, err := db.Exec(`INSERT INTO kv (k, v, b) VALUES (?, 1, 0) ON CONFLICT DO NOTHING`, "a")
	if err != nil {
		t.Fatal(err)
	}
	if ra, _ := res.RowsAffected(); ra != 0 {
		t.Fatalf("rows affected %d", ra)
	}
	var isoLevel string
	if err := db.QueryRow(`SHOW transaction_isolation`).Scan(&isoLevel); err != nil || isoLevel != "serializable" {
		t.Fatalf("isolation %q %v", isoLevel, err)
	}

	// 40001: write skew between two serializable transactions.
	if _, err := db.Exec(`INSERT INTO kv (k, v, b) VALUES ('x', 0, 0), ('y', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	t1, _ := db.BeginTx(ctx, nil)
	t2, _ := db.BeginTx(ctx, nil)
	var s1, s2 int64
	t1.QueryRow(`SELECT sum(v) FROM kv WHERE k IN ('x','y')`).Scan(&s1)
	t2.QueryRow(`SELECT sum(v) FROM kv WHERE k IN ('x','y')`).Scan(&s2)
	_, e1 := t1.Exec(`UPDATE kv SET v = v + 1 WHERE k = 'x'`)
	_, e2 := t2.Exec(`UPDATE kv SET v = v + 1 WHERE k = 'y'`)
	c1 := t1.Commit()
	c2 := t2.Commit()
	errs := []error{e1, e2, c1, c2}
	if !slicesAny(errs, pgdb.Retryable) {
		t.Fatalf("write skew committed: %v", errs)
	}

	// 40P01: deadlock.
	t3, _ := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	t4, _ := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	t3.Exec(`UPDATE kv SET v = 1 WHERE k = 'x'`)
	t4.Exec(`UPDATE kv SET v = 1 WHERE k = 'y'`)
	var wg sync.WaitGroup
	var d1, d2 error
	wg.Add(2)
	go func() { defer wg.Done(); _, d1 = t3.Exec(`UPDATE kv SET v = 2 WHERE k = 'y'`) }()
	go func() { defer wg.Done(); _, d2 = t4.Exec(`UPDATE kv SET v = 2 WHERE k = 'x'`) }()
	wg.Wait()
	t3.Rollback()
	t4.Rollback()
	if !pgdb.Retryable(d1) && !pgdb.Retryable(d2) {
		t.Fatalf("deadlock not retryable: %v / %v", d1, d2)
	}

	// LISTEN on its own connection; pg_notify inside a transaction is
	// delivered only if it commits.
	got := make(chan string, 4)
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- pgdb.NewListener(db).Listen(lctx, "relnet", func(p string) { got <- p })
	}()
	time.Sleep(200 * time.Millisecond) // LISTEN issued
	tx, _ := db.Begin()
	tx.Exec(`SELECT pg_notify('relnet', ?)`, "rolled-back")
	tx.Rollback()
	tx, _ = db.Begin()
	tx.Exec(`SELECT pg_notify('relnet', ?)`, "netmap:1")
	select {
	case p := <-got:
		t.Fatalf("notification %q before commit", p)
	case <-time.After(100 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if p != "netmap:1" {
			t.Fatalf("payload %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no notification")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func slicesAny(errs []error, f func(error) bool) bool {
	for _, e := range errs {
		if e != nil && f(e) {
			return true
		}
	}
	return false
}

var _ = errors.Is
