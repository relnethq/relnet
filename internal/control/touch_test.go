package control

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/pgdb/pgdbtest"
)

// touch must not make a transaction that read the node lose its conflicts
// (503 db_busy under bursts of changes, PostgreSQL), and writes at most
// every touchEvery.
func TestTouch(t *testing.T) {
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := fake.New(time.Unix(1_700_000_000, 0))
	s := New(Config{DB: db, Clock: clk})
	ctx := context.Background()
	n := &nodeRow{}
	var net int64
	if err := db.QueryRow(`INSERT INTO networks (id, name, version, created_at) VALUES ('net_x', 'x', 1, 1) RETURNING pk`).Scan(&net); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO nodes (id, network_pk, name, public_key, ip, key_hash, ephemeral, created_at, last_seen_at)
		VALUES ('node_x', ?, 'x', 'k', '100.64.0.2', ?, 0, 1, 1) RETURNING pk`, net, []byte("h")).Scan(&n.pk); err != nil {
		t.Fatal(err)
	}
	seen := func() int64 {
		var v sql.NullInt64
		if err := db.QueryRow(`SELECT last_seen_at FROM nodes WHERE pk = ?`, n.pk).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v.Int64
	}
	first := ms(clk.Now())
	s.touch(ctx, n)
	if seen() != first {
		t.Fatalf("first touch: %d, want %d", seen(), first)
	}
	clk.Advance(touchEvery - time.Millisecond)
	s.touch(ctx, n)
	if seen() != first {
		t.Fatal("wrote again before touchEvery")
	}
	clk.Advance(time.Millisecond)
	s.touch(ctx, n)
	if seen() != ms(clk.Now()) {
		t.Fatal("did not write after touchEvery")
	}

	if s.dialect != dialectPostgres {
		return // SQLite has one connection: nothing runs inside the transaction
	}
	clk.Advance(time.Minute)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var v sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT last_seen_at FROM nodes WHERE pk = ?`, n.pk).Scan(&v); err != nil {
			return err
		}
		s.touch(ctx, n)
		var ver int64 // what every node request does while authenticating
		if err := s.db.QueryRowContext(ctx, `SELECT w.version FROM nodes n JOIN networks w ON w.pk = n.network_pk WHERE n.pk = ?`, n.pk).Scan(&ver); err != nil {
			return err
		}
		ch.bump(net)
		return nil
	})
	if err != nil || s.txRetries.Load() != 0 {
		t.Fatalf("tx: %v after %d retries", err, s.txRetries.Load())
	}
}
