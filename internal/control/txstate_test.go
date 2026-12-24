package control

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log"
	"path/filepath"
	"testing"

	"relnet/internal/pgdb/pgdbtest"
)

// An event is written in the same transaction as its change: a rollback
// leaves neither the change, the version bump nor the event, and wakes
// nobody; a commit leaves all three and wakes both notifiers.
func TestEventsEmittedInSameTx(t *testing.T) {
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(Config{DB: db, Logger: log.New(io.Discard, "", 0)})
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO networks (pk, id, name, created_at) VALUES (1, 'net_a', 'a', 0)`); err != nil {
		t.Fatal(err)
	}
	netID := "net_a"
	state := func() (version, events, keys int) {
		t.Helper()
		if err := db.QueryRow(`SELECT version, (SELECT count(*) FROM events), (SELECT count(*) FROM auth_keys) FROM networks WHERE pk = 1`).
			Scan(&version, &events, &keys); err != nil {
			t.Fatal(err)
		}
		return
	}
	mutate := func(ch *txState, tx *sql.Tx) error {
		ch.bump(1)
		ch.emit(&netID, EventAuthKeyCreated, map[string]string{"id": "ak_x"})
		_, err := tx.Exec(`INSERT INTO auth_keys (id, network_pk, hash, reusable, ephemeral, created_at, expires_at) VALUES ('ak_x', 1, ?, 0, 0, 0, 1)`, []byte{1})
		return err
	}

	netWake, anyWake := s.notify.wait(1), s.evNotify.wait(evAny)
	netEvWake := s.evNotify.wait(1)
	boom := errors.New("boom")
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		if err := mutate(ch, tx); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx: %v", err)
	}
	if v, ev, k := state(); v != 1 || ev != 0 || k != 0 {
		t.Fatalf("after rollback: version=%d events=%d keys=%d", v, ev, k)
	}
	for _, c := range []<-chan struct{}{netWake, anyWake, netEvWake} {
		select {
		case <-c:
			t.Fatal("rollback woke a waiter")
		default:
		}
	}

	if err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error { return mutate(ch, tx) }); err != nil {
		t.Fatal(err)
	}
	if v, ev, k := state(); v != 2 || ev != 1 || k != 1 {
		t.Fatalf("after commit: version=%d events=%d keys=%d", v, ev, k)
	}
	for _, c := range []<-chan struct{}{netWake, anyWake, netEvWake} {
		select {
		case <-c:
		default:
			t.Fatal("commit did not wake a waiter")
		}
	}

	// A failing emit (unmarshalable data) fails the whole transaction.
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		ch.emit(&netID, EventNetworkUpdated, func() {})
		return nil
	})
	if err == nil {
		t.Fatal("emit error was swallowed")
	}
	if _, ev, _ := state(); ev != 1 {
		t.Fatalf("events after failed emit: %d", ev)
	}
}
