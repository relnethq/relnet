package pgdbtest_test

import (
	"net/url"
	"testing"

	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

// Every DSN is a new, empty schema of its own, dropped when its test ends.
func TestPG_FreshSchemaPerTest(t *testing.T) {
	if !pgdbtest.Enabled() {
		if got := pgdbtest.Or(t, "x.db"); got != "x.db" {
			t.Fatalf("Or without %s = %q", pgdbtest.Env, got)
		}
		t.Skip("needs " + pgdbtest.Env)
	}
	var schema string
	t.Run("inner", func(t *testing.T) {
		db := pgdbtest.DB(t)
		if err := db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema = ?`, schema).Scan(&n); err != nil || n != 0 {
			t.Fatalf("fresh schema %s has %d tables (%v)", schema, n, err)
		}
		other := pgdbtest.DSN(t)
		u, _ := url.Parse(other)
		if u.Query().Get("search_path") == schema {
			t.Fatal("two DSNs share a schema")
		}
	})
	admin, err := pgdb.Open(pgdbtest.DSN(t), "")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var n int
	if err := admin.QueryRow(`SELECT count(*) FROM information_schema.schemata WHERE schema_name = ?`, schema).Scan(&n); err != nil || n != 0 {
		t.Fatalf("schema %s still there after its test (%d, %v)", schema, n, err)
	}
}
