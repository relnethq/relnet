package pgdb_test

import (
	"strings"
	"sync"
	"testing"

	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

func TestPG_MigrateRejectsBadSteps(t *testing.T) {
	if err := pgdb.Migrate(nil, nil); err == nil {
		t.Fatal("no steps accepted")
	}
	if err := pgdb.Migrate(nil, []pgdb.Step{{Version: 2}, {Version: 2}}); err == nil {
		t.Fatal("repeated version accepted")
	}
}

func schemaVersion(t *testing.T, dsn string) int {
	t.Helper()
	db, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v int
	if err := db.QueryRow(`SELECT version FROM relnet_schema`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Three instances starting at once on a fresh database: one applies each
// step, the others wait on the lock and find nothing to do (the steps
// would fail if run twice).
func TestPG_MigrateConcurrent(t *testing.T) {
	dsn := pgdbtest.DSN(t)
	steps := []pgdb.Step{
		{Version: 3, SQL: `CREATE TABLE applied (v BIGINT NOT NULL); INSERT INTO applied VALUES (3)`},
		{Version: 4, SQL: `SELECT pg_sleep(0.2); CREATE TABLE four (x BIGINT); INSERT INTO applied VALUES (4)`},
	}
	var wg sync.WaitGroup
	errs := make([]error, 3)
	start := make(chan struct{})
	for i := range errs {
		db, err := pgdb.Open(dsn, "")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = pgdb.Migrate(db, steps)
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("instance %d: %v", i, err)
		}
	}
	check, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var n, sum int
	if err := check.QueryRow(`SELECT count(*), sum(v) FROM applied`).Scan(&n, &sum); err != nil || n != 2 || sum != 7 {
		t.Fatalf("applied %d steps (sum %d, %v), want each once", n, sum, err)
	}
	if v := schemaVersion(t, dsn); v != 4 {
		t.Fatalf("version %d", v)
	}
}

// A database newer than the binary does not start (PROTOCOL-M5 §1.2); a
// failed step leaves the previous version and the next run resumes there.
func TestPG_MigrateNewerAndResume(t *testing.T) {
	dsn := pgdbtest.DSN(t)
	db, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	v1 := pgdb.Step{Version: 1, SQL: `CREATE TABLE one (x BIGINT)`}
	bad := pgdb.Step{Version: 2, SQL: `CREATE TABLE two (x BIGINT); SELECT no_such_function()`}
	if err := pgdb.Migrate(db, []pgdb.Step{v1, bad}); err == nil || !strings.Contains(err.Error(), "v2") {
		t.Fatalf("failing step: %v", err)
	}
	if v := schemaVersion(t, dsn); v != 1 {
		t.Fatalf("after a failed v2: version %d", v)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'two'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("failed step left its table (%d, %v)", n, err)
	}
	good := pgdb.Step{Version: 2, SQL: `CREATE TABLE two (x BIGINT)`}
	if err := pgdb.Migrate(db, []pgdb.Step{v1, good}); err != nil {
		t.Fatal(err)
	}
	if err := pgdb.Migrate(db, []pgdb.Step{v1, good}); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if v := schemaVersion(t, dsn); v != 2 {
		t.Fatalf("version %d", v)
	}
	// An older binary (knows up to v1) refuses a v2 database.
	if err := pgdb.Migrate(db, []pgdb.Step{v1}); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("older binary on a newer database: %v", err)
	}
}
