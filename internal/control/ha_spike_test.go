package control_test

// M5 F0 spike SP3 (PostgreSQL only, RELNET_TEST_PG): two Servers on the same
// database. A single-use key used by 50 concurrent registrations through
// both instances registers exactly one node (SERIALIZABLE + s.tx retries);
// a reader of `seq > cursor` skips events committed out of seq order unless
// writers take the events lock first (H6).

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

func TestSP3SingleUseKeyTwoInstances(t *testing.T) {
	dsn := pgdbtest.DSN(t)
	var urls []string
	var srvs []*control.Server
	for range 2 {
		db, err := control.OpenDB(dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		s := control.New(control.Config{DB: db, Clock: fake.New(testEpoch), Logger: testLogger(t)})
		hs := httptest.NewServer(s.Handler())
		t.Cleanup(hs.Close)
		urls, srvs = append(urls, hs.URL), append(srvs, s)
	}
	token, err := srvs[0].Bootstrap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	admin := &cc.Client{BaseURL: urls[0], Token: token}
	if _, err := admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	k, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})
	if err != nil {
		t.Fatal(err)
	}
	const n = 50
	var ok, refused, other atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &cc.Client{BaseURL: urls[i%2], Token: k.Key}
			_, err := c.Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: fmt.Sprintf("n%d", i)})
			switch ae, isAE := err.(*cc.Error); {
			case err == nil:
				ok.Add(1)
			case isAE && ae.Code == "auth_key_invalid":
				refused.Add(1)
			default:
				other.Add(1)
				t.Logf("register %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	t.Logf("SP3 single-use key: %d registered, %d refused, %d other errors in %v; tx retries: %d + %d",
		ok.Load(), refused.Load(), other.Load(), time.Since(start), control.TxRetries(srvs[0]), control.TxRetries(srvs[1]))
	if ok.Load() != 1 || other.Load() != 0 {
		t.Fatalf("want exactly 1 registration, got %d (%d other errors)", ok.Load(), other.Load())
	}

	// Reusable key, 50 concurrent registrations: all get a unique name and
	// IP (allocateIP and uniqueName race; insertRace retries).
	rk, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	ok.Store(0)
	other.Store(0)
	start = time.Now()
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &cc.Client{BaseURL: urls[i%2], Token: rk.Key}
			if _, err := c.Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "same"}); err != nil {
				other.Add(1)
				t.Logf("register %d: %v", i, err)
				return
			}
			ok.Add(1)
		}()
	}
	wg.Wait()
	t.Logf("SP3 reusable key, same name: %d registered, %d errors in %v; tx retries: %d + %d",
		ok.Load(), other.Load(), time.Since(start), control.TxRetries(srvs[0]), control.TxRetries(srvs[1]))
	if ok.Load() != n {
		t.Fatalf("want %d registrations, got %d", n, ok.Load())
	}
}

func TestSP3EventOrder(t *testing.T) {
	for _, locked := range []bool{false, true} {
		t.Run(fmt.Sprintf("lock=%v", locked), func(t *testing.T) {
			db, err := control.OpenDB(pgdbtest.DSN(t))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(32)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const writers, each = 20, 15
			var wg sync.WaitGroup
			for w := range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range each {
						tx, err := db.BeginTx(ctx, nil)
						if err != nil {
							t.Error(err)
							return
						}
						if locked {
							if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(?)`, int64(0x72656c6e657465)); err != nil {
								t.Error(err)
								tx.Rollback()
								return
							}
						}
						if _, err := tx.Exec(`INSERT INTO events (id, network_id, type, data, created_at) VALUES (?, NULL, 'x', '{}', 0)`,
							fmt.Sprintf("evt_%d_%d", w, i)); err != nil {
							t.Error(err)
							tx.Rollback()
							return
						}
						time.Sleep(time.Duration(rand.IntN(3000)) * time.Microsecond) // commit late
						if err := tx.Commit(); err != nil {
							t.Error(err)
							return
						}
					}
				}()
			}
			// The reader of webhooks and `relnet events -f`: seq > cursor.
			seen := map[int64]bool{}
			var cursor int64
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			read := func() {
				rows, err := db.Query(`SELECT seq FROM events WHERE seq > ? ORDER BY seq`, cursor)
				if err != nil {
					t.Error(err)
					return
				}
				defer rows.Close()
				for rows.Next() {
					var s int64
					rows.Scan(&s)
					seen[s], cursor = true, s
				}
			}
			for finished := false; !finished; {
				select {
				case <-done:
					finished = true
				default:
				}
				read()
			}
			read()
			var all []int64
			rows, _ := db.Query(`SELECT seq FROM events`)
			for rows.Next() {
				var s int64
				rows.Scan(&s)
				all = append(all, s)
			}
			rows.Close()
			sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
			skipped := 0
			for _, s := range all {
				if !seen[s] {
					skipped++
				}
			}
			t.Logf("SP3 events lock=%v: %d events, %d skipped by the seq > cursor reader", locked, len(all), skipped)
			if locked && skipped > 0 {
				t.Fatalf("with the events lock %d events were skipped", skipped)
			}
		})
	}
}

var _ = sql.ErrNoRows
