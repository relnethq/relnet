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

// s.tx runs fn again from scratch on a retryable failure: nothing of the
// failed attempt (rows, map bumps, events, bus topics, wake-ups) survives
// (PROTOCOL-M5 "Transactions"; M5 F0 contract).
func TestTxRetryHasNoExternalEffects(t *testing.T) {
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(Config{DB: db, Clock: fake.New(time.Unix(1_700_000_000, 0))})
	ctx := context.Background()
	var netPK int64
	if err := db.QueryRow(`INSERT INTO networks (id, name, version, created_at) VALUES ('net_x', 'x', 1, 1) RETURNING pk`).Scan(&netPK); err != nil {
		t.Fatal(err)
	}
	woke := s.notify.wait(netPK)
	evWoke := s.evNotify.wait(evAny)
	attempts := 0
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		attempts++
		if attempts == 1 {
			if _, err := tx.ExecContext(ctx, `UPDATE networks SET name = 'changed' WHERE pk = ?`, netPK); err != nil {
				return err
			}
			ch.bump(netPK)
			id := "net_x"
			ch.emit(&id, EventNetworkUpdated, map[string]string{"id": id})
			ch.publish(topicWebhook + "new")
			return errRetryTx
		}
		return nil // second attempt: nothing to do
	})
	if err != nil || attempts != 2 {
		t.Fatalf("tx: %v after %d attempts", err, attempts)
	}
	var name string
	var version, events int64
	if err := db.QueryRow(`SELECT name, version FROM networks WHERE pk = ?`, netPK).Scan(&name, &version); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if name != "x" || version != 1 || events != 0 {
		t.Fatalf("failed attempt left name %q version %d events %d", name, version, events)
	}
	select {
	case <-woke:
		t.Fatal("the failed attempt woke the netmap long-polls")
	case <-evWoke:
		t.Fatal("the failed attempt woke the event long-polls")
	default:
	}
	if s.txRetries.Load() != 1 {
		t.Fatalf("retries %d", s.txRetries.Load())
	}

	// Every attempt lost: 503 db_busy, still without effects.
	attempts = 0
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error { attempts++; ch.bump(netPK); return errRetryTx })
	if ae, ok := err.(*apiError); !ok || ae.Code != "db_busy" || attempts != txAttempts {
		t.Fatalf("exhausted: %v after %d attempts", err, attempts)
	}
	select {
	case <-woke:
		t.Fatal("a lost transaction woke the long-polls")
	default:
	}
}
