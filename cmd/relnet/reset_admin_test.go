package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

// TestResetAdminToken runs relnet control reset-admin-token against the
// database of a running control (SQLite, or PostgreSQL with
// RELNET_TEST_PG, scripts/pg-test.sh).
func TestResetAdminToken(t *testing.T) {
	ctx := context.Background()
	dsn := pgdbtest.Or(t, filepath.Join(t.TempDir(), "relnet.db"))

	// The running control, on its own connection pool.
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := control.New(control.Config{DB: db, SecretKey: pgMigrateKey, Logger: log.New(io.Discard, "", 0)})
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	boot, err := srv.Bootstrap(ctx)
	if err != nil || boot == "" {
		t.Fatalf("bootstrap: %q %v", boot, err)
	}
	admin := &cc.Client{BaseURL: hs.URL, Token: boot}
	if _, err := admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	newToken := func(network string) cc.APIToken {
		t.Helper()
		var tok cc.APIToken
		if _, err := admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": network}, &tok, nil); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	second := newToken("") // a second server admin token
	netTok := newToken("lab")
	// A relnet login token (SSO user): not a server admin token.
	const ssoSecret = "rlt_ssouserssouserssouserssouser01"
	h := sha256.Sum256([]byte(ssoSecret))
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, issuer, sub, email, created_at) VALUES ('usr_1', 'https://idp', 'sub-1', 'alice@example.com', 1)`, nil},
		{`INSERT INTO api_tokens (id, description, hash, created_at, user_pk) SELECT 'tok_sso', 'login', ?, 1, pk FROM users WHERE id = 'usr_1'`, []any{h[:]}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}

	o := resetOpts{db: dsn}
	var out, errOut bytes.Buffer
	// Without a terminal and without -yes: refused, nothing changes.
	if err := resetAdminToken(ctx, o, strings.NewReader("y\n"), false, &out, &errOut); err == nil || !strings.Contains(err.Error(), "-yes") {
		t.Fatalf("non-TTY without -yes: %v", err)
	}
	// On a terminal, anything but y/yes is a no.
	if err := resetAdminToken(ctx, o, strings.NewReader("n\n"), true, &out, &errOut); err == nil {
		t.Fatal("answer n: want an error")
	}
	// A "terminal" with nothing to read (/dev/null is a character device).
	if err := resetAdminToken(ctx, o, strings.NewReader(""), true, &out, &errOut); err == nil || !strings.Contains(err.Error(), "-yes") {
		t.Fatalf("no answer: %v", err)
	}
	if !strings.Contains(errOut.String(), "revoke the 2 server admin token(s)") || !strings.Contains(errOut.String(), "[y/N]") {
		t.Fatalf("prompt: %q", errOut.String())
	}
	if _, err := admin.ListNetworks(ctx); err != nil {
		t.Fatalf("token revoked without confirmation: %v", err)
	}

	out.Reset()
	errOut.Reset()
	if err := resetAdminToken(ctx, o, strings.NewReader("y\n"), true, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^created server-scoped API token \(shown only once\):\n\n    (rlt_\S+)\n\n$`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("stdout: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "WARNING: revoked 2 server admin token(s)") || strings.Contains(errOut.String(), "rlt_") {
		t.Fatalf("stderr: %q", errOut.String())
	}

	// The running control rejects both old admin tokens at once.
	for _, old := range []string{boot, second.Token} {
		_, err := (&cc.Client{BaseURL: hs.URL, Token: old}).ListNetworks(ctx)
		if ae := (*cc.Error)(nil); !errors.As(err, &ae) || ae.Status != 401 {
			t.Fatalf("old admin token: %v, want 401", err)
		}
	}
	// The new one, the network token and the login token work.
	fresh := &cc.Client{BaseURL: hs.URL, Token: m[1]}
	if _, err := fresh.CreateNetwork(ctx, "prod"); err != nil {
		t.Fatalf("new admin token: %v", err)
	}
	if _, err := (&cc.Client{BaseURL: hs.URL, Token: netTok.Token}).ListNodes(ctx, "lab"); err != nil {
		t.Fatalf("network token: %v", err)
	}
	if _, err := (&cc.Client{BaseURL: hs.URL, Token: ssoSecret}).ListNetworks(ctx); err != nil {
		t.Fatalf("login token: %v", err)
	}

	// The event, server-level, in relnet events.
	evs, err := fresh.Events(ctx, cc.EventsQuery{Types: []string{control.EventAPITokenReset}})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Data) != 1 || evs.Data[0].NetworkID != nil {
		t.Fatalf("events: %+v", evs.Data)
	}
	var data struct {
		Token   cc.APIToken `json:"token"`
		Revoked []string    `json:"revoked"`
	}
	if err := json.Unmarshal(evs.Data[0].Data, &data); err != nil {
		t.Fatal(err)
	}
	var bootID string
	if err := db.QueryRowContext(ctx, `SELECT id FROM api_tokens WHERE network_pk IS NULL AND user_pk IS NULL`).Scan(&bootID); err != nil {
		t.Fatal(err)
	}
	if data.Token.ID != bootID || data.Token.Token != "" || len(data.Revoked) != 2 || !slices.Contains(data.Revoked, second.ID) {
		t.Fatalf("event data: %+v (new token %s)", data, bootID)
	}
	if bytes.Contains(evs.Data[0].Data, []byte("rlt_")) {
		t.Fatal("event data holds a secret")
	}
	// A network-scoped token never sees it.
	nevs, err := (&cc.Client{BaseURL: hs.URL, Token: netTok.Token}).Events(ctx, cc.EventsQuery{Types: []string{control.EventAPITokenReset}})
	if err != nil || len(nevs.Data) != 0 {
		t.Fatalf("network token sees %+v, %v", nevs.Data, err)
	}

	// -yes skips the prompt, without a terminal too; the token printed
	// last is the only one left.
	out.Reset()
	if err := resetAdminToken(ctx, resetOpts{db: dsn, yes: true}, strings.NewReader(""), false, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.ListNetworks(ctx); err == nil {
		t.Fatal("token of the first reset still works")
	}
}

func TestResetAdminTokenMissingSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "typo.db")
	err := resetAdminToken(context.Background(), resetOpts{db: path, yes: true}, nil, false, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("a missing SQLite file must not be created")
	}
}
