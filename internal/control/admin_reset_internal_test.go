package control

import (
	"context"
	"testing"
	"time"

	"relnet/internal/pgdb/pgdbtest"
)

// TestPG_ResetAdminTokenWaitsForWriters: on PostgreSQL the reset queues on
// the cluster-wide writer lock like every control's s.tx (it never commits
// in the middle of the leader's write).
func TestPG_ResetAdminTokenWaitsForWriters(t *testing.T) {
	db, err := OpenDB(pgdbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock(?)`, int64(eventsLock)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := ResetAdminToken(ctx, db)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("reset ran while another writer held the lock (err %v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_unlock(?)`, int64(eventsLock)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reset still waiting after the lock was released")
	}
	if n, err := ServerAdminTokens(ctx, db); err != nil || n != 1 {
		t.Fatalf("server admin tokens: %d %v", n, err)
	}
}
