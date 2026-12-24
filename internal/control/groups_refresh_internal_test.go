package control

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/oidc"
	"relnet/internal/pgdb/pgdbtest"
)

// slowRefresher is a provider whose refreshes take a while and are counted.
type slowRefresher struct {
	n, inFlight, maxInFlight atomic.Int64
	delay                    time.Duration
}

func (p *slowRefresher) AuthURL(state, nonce, challenge string) string {
	return "https://idp.example/authorize"
}
func (p *slowRefresher) Exchange(context.Context, string, string, string) (*oidc.Claims, error) {
	return nil, errors.New("not here")
}
func (p *slowRefresher) ExchangeTokens(context.Context, string, string, string) (*oidc.Tokens, error) {
	return nil, errors.New("not here")
}
func (p *slowRefresher) Refresh(ctx context.Context, refresh, sub string) (*oidc.Tokens, error) {
	p.n.Add(1)
	cur := p.inFlight.Add(1)
	defer p.inFlight.Add(-1)
	for {
		m := p.maxInFlight.Load()
		if cur <= m || p.maxInFlight.CompareAndSwap(m, cur) {
			break
		}
	}
	time.Sleep(p.delay)
	return &oidc.Tokens{Claims: &oidc.Claims{Issuer: "https://idp.example", Subject: sub, Groups: []string{"eng"}}}, nil
}

func grfServer(db *sql.DB, clk *fake.Clock, p oidc.Provider) *Server {
	return New(Config{DB: db, Clock: clk, SecretKey: make([]byte, 32), OIDCProvider: p,
		OIDC: &OIDCConfig{Issuer: "https://idp.example", ClientID: "relnet", PublicURL: "https://relnet.example",
			GroupsClaim: "groups", GroupsRefresh: time.Hour}})
}

// Two instances (or the sweep and POST .../refresh) at once: one refresh
// per user. A fenced refresh with a stale epoch redeems nothing.
func TestGRF_OneRefreshPerUser(t *testing.T) {
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := fake.New(time.Unix(1_700_000_000, 0))
	p := &slowRefresher{delay: 150 * time.Millisecond}
	s1 := grfServer(db, clk, p)
	s2 := s1
	if pgdbtest.Enabled() {
		s2 = grfServer(db, clk, p) // a second instance on the same database
	}
	ctx := context.Background()
	var pk int64
	err = s1.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO users (id, issuer, sub, email, name, created_at, last_login_at)
			VALUES ('usr_a', 'https://idp.example', 'sub-a', 'a@x.com', 'A', ?, ?) RETURNING pk`, ms(clk.Now()), ms(clk.Now())).Scan(&pk); err != nil {
			return err
		}
		return s1.storeRefreshToken(ctx, tx, ch, pk, "rt-secret")
	})
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Hour)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i, s := range []*Server{s1, s2, s1, s2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.refreshUser(ctx, pk, 0)
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, errRefreshBusy) && !errors.Is(err, errDBBusy):
			t.Fatalf("concurrent refresh: %v", err)
		}
	}
	// Never the same token twice at once; every redeem is one success, the
	// rest found the refresh in flight.
	if p.maxInFlight.Load() != 1 || int(p.n.Load()) != ok || ok == 0 || ok == len(errs) {
		t.Fatalf("%d redeemed (max %d at once), %d succeeded (%v)", p.n.Load(), p.maxInFlight.Load(), ok, errs)
	}
	// Due again: concurrent sweeps redeem once (the second finds it not due).
	before := p.n.Load()
	clk.Advance(2 * time.Hour)
	for _, s := range []*Server{s1, s2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.sweepGroups(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := p.n.Load() - before; n != 1 {
		t.Fatalf("two concurrent sweeps redeemed %d times, want 1", n)
	}
	if !pgdbtest.Enabled() {
		return
	}
	// PostgreSQL: a refresh fenced with an epoch that is not the lease's
	// claims nothing and never reaches the provider.
	clk.Advance(2 * time.Hour)
	if _, err := s1.refreshUser(ctx, pk, 1<<40); err == nil {
		t.Fatal("a stale epoch refreshed")
	}
	if n := p.n.Load() - before; n != 1 {
		t.Fatalf("a stale epoch reached the provider (%d)", n)
	}
}
