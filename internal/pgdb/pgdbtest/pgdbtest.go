// Package pgdbtest gives tests a fresh PostgreSQL schema when RELNET_TEST_PG
// is set (a DSN without password, e.g. from scripts/pg-test.sh), and skips
// or falls back to SQLite otherwise.
//
// Frozen in M5 F0 (signatures); stream P owns the body.
package pgdbtest

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"relnet/internal/pgdb"
)

// Env is the variable holding the test server's DSN.
const Env = "RELNET_TEST_PG"

// Enabled reports whether RELNET_TEST_PG is set: tests that open the
// control's database use PostgreSQL then, SQLite otherwise.
func Enabled() bool { return os.Getenv(Env) != "" }

// DSN returns a DSN whose search_path is a new, empty schema dropped when t
// ends; t.Skip without RELNET_TEST_PG. Register it before anything that
// must close first (cleanups run last-in first-out).
func DSN(t testing.TB) string {
	t.Helper()
	base := os.Getenv(Env)
	if base == "" {
		t.Skip(Env + " not set (scripts/pg-test.sh)")
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	schema := "t_" + hex.EncodeToString(b[:])
	admin, err := pgdb.Open(base, "")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatalf("pgdbtest: %v", err)
	}
	t.Cleanup(func() {
		a, err := pgdb.Open(base, "")
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// DB opens DSN(t) with pgdb.Open (no migrations) and closes it when t ends.
func DB(t testing.TB) *sql.DB {
	t.Helper()
	dsn := DSN(t)
	db, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// Or is the database a test opens with control.OpenDB: DSN(t) when
// RELNET_TEST_PG is set, else sqlitePath. Tests that only make sense on
// SQLite (migrations from v0, PRAGMA) open their path directly instead.
func Or(t testing.TB, sqlitePath string) string {
	t.Helper()
	if !Enabled() {
		return sqlitePath
	}
	return DSN(t)
}
