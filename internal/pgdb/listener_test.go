package pgdb_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

// A Listener's connection never goes back to the pool once Listen returns:
// a later query must not land on a session that is still LISTENing.
func TestPG_ListenerConnNotReused(t *testing.T) {
	db := pgdbtest.DB(t)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pgdb.NewListener(db).Listen(ctx, "relnet", func(string) {}) }()
	time.Sleep(200 * time.Millisecond) // LISTEN issued
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pg_listening_channels()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("a pooled connection still listens on %d channels", n)
	}
}

// Read-only transactions run REPEATABLE READ (one snapshot, never a 40001
// that nobody retries); everything else stays SERIALIZABLE.
func TestPG_ReadOnlyTxIsolation(t *testing.T) {
	db := pgdbtest.DB(t)
	ctx := context.Background()
	for _, c := range []struct {
		opts *sql.TxOptions
		want string
	}{
		{&sql.TxOptions{ReadOnly: true}, "repeatable read"},
		{nil, "serializable"},
		{&sql.TxOptions{ReadOnly: true, Isolation: sql.LevelSerializable}, "serializable"},
	} {
		tx, err := db.BeginTx(ctx, c.opts)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if err := tx.QueryRowContext(ctx, `SHOW transaction_isolation`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		tx.Rollback()
		if got != c.want {
			t.Errorf("%+v: %s, want %s", c.opts, got, c.want)
		}
	}
	var got string
	if err := db.QueryRow(`SHOW transaction_isolation`).Scan(&got); err != nil || got != "serializable" {
		t.Errorf("outside a transaction: %s %v", got, err)
	}
}
