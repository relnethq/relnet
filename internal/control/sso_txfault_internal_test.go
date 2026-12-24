package control

import (
	"context"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/oidc"
	"relnet/internal/pgdb/pgdbtest"
)

// TestGRF_SSOUserRetriesAfterSerializationFailure reproduces the M5/M5.1
// bug F0 found under load (TestDemoM5 on PostgreSQL: "sso: user: …
// SQLSTATE 25P02" and a 403 at the callback): a first sign-in whose
// transaction loses a SERIALIZABLE conflict after the INSERT of the user.
// The deferred user.created emit ran on the aborted transaction, its
// 25P02 became ch.err and hid the retryable 40001, so s.tx gave up
// instead of running the transaction again. The conflict is injected
// with a trigger that raises 40001 the first time users is updated
// (nextval is not rolled back, so only once).
func TestGRF_SSOUserRetriesAfterSerializationFailure(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("PostgreSQL only (SQLite does not abort a transaction on a failed statement): " + pgdbtest.Env)
	}
	db, err := OpenDB(pgdbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE SEQUENCE grf_fault`,
		`CREATE FUNCTION grf_fault() RETURNS trigger LANGUAGE plpgsql AS $f$
		BEGIN
			IF nextval('grf_fault') = 1 THEN
				RAISE EXCEPTION 'injected serialization failure' USING ERRCODE = '40001';
			END IF;
			RETURN NEW;
		END $f$`,
		`CREATE TRIGGER grf_fault BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION grf_fault()`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s := New(Config{DB: db, Clock: fake.New(time.Unix(1_700_000_000, 0)), SecretKey: make([]byte, 32),
		OIDC: &OIDCConfig{Issuer: "https://idp.example", ClientID: "relnet", PublicURL: "https://relnet.example", GroupsClaim: "groups"}})
	u, refused := s.ssoUser(context.Background(), &oidc.Claims{Issuer: "https://idp.example", Subject: "sub-a",
		Email: "a@x.com", EmailVerified: true, Groups: []string{"eng"}}, "")
	if refused != nil {
		t.Fatalf("first sign-in refused after a retryable conflict: %+v", refused)
	}
	if u == nil || u.Email != "a@x.com" || TxRetries(s) == 0 {
		t.Fatalf("user %+v, retries %d", u, TxRetries(s))
	}
	var created int
	if err := db.QueryRow(`SELECT count(*) FROM events WHERE type = 'user.created'`).Scan(&created); err != nil || created != 1 {
		t.Fatalf("user.created events: %d %v", created, err)
	}
}
