package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

var pgMigrateKey = bytes.Repeat([]byte{7}, 32)

func pgRandKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// pgControl serves a control on dsn (opened as the binary would) and
// returns its admin client for token.
func pgControl(t *testing.T, dsn, token string) (*cc.Client, *control.Server, func()) {
	t.Helper()
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := control.New(control.Config{DB: db, SecretKey: pgMigrateKey, Logger: log.New(io.Discard, "", 0), WebhookAllowPrivate: true,
		Clock: fake.New(time.Unix(1_700_000_000, 0))})
	hs := httptest.NewServer(s.Handler())
	return &cc.Client{BaseURL: hs.URL, Token: token}, s, func() { hs.Close(); db.Close() }
}

// pgSeed fills a SQLite control database through the API: networks,
// policy, ACL, auth keys, nodes, an access grant, a webhook, events. It
// returns the admin token and the reusable auth key.
func pgSeed(t *testing.T, path string) (token, key string) {
	t.Helper()
	ctx := context.Background()
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	s := control.New(control.Config{DB: db, SecretKey: pgMigrateKey, Logger: log.New(io.Discard, "", 0), WebhookAllowPrivate: true,
		Clock: fake.New(time.Unix(1_700_000_000, 0))})
	hs := httptest.NewServer(s.Handler())
	defer func() { hs.Close(); db.Close() }()
	if token, err = s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	admin := &cc.Client{BaseURL: hs.URL, Token: token}
	for _, n := range []string{"lab", "prod"} {
		if _, err := admin.CreateNetwork(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	k, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"db"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.CreateAuthKey(ctx, "prod", cc.AuthKeyCreate{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "db"} {
		if _, err := (&cc.Client{BaseURL: hs.URL, Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: pgRandKey(), Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}}); err != nil {
		t.Fatal(err)
	}
	wh, err := admin.CreateWebhook(ctx, "lab", cc.WebhookCreate{URL: "https://hooks.example/relnet"})
	if err != nil {
		t.Fatal(err)
	}
	// The tables the API above does not reach in a test, with NULLs,
	// blobs, JSON and text that sorts differently per engine.
	for _, q := range []string{
		`INSERT INTO users (id, issuer, sub, email, name, created_at, groups) VALUES ('usr_1', 'https://idp', 'Sub-1', 'alice@example.com', 'Álice', 1, '["dba-team"]')`,
		`INSERT INTO users (id, issuer, sub, email, created_at, last_login_at, groups_updated_at) VALUES ('usr_2', 'https://idp', 'sub-2', 'bob@example.com', 2, 3, 4)`,
		`UPDATE nodes SET owner_user_pk = (SELECT pk FROM users WHERE id = 'usr_1'), listen_port = 41641, capabilities = '["routes"]' WHERE name = 'a'`,
		`INSERT INTO acls (network_pk, version, doc, author, created_at) SELECT pk, 1, '{"rules":[]}', 'token:x', 5 FROM networks WHERE name = 'lab'`,
		`INSERT INTO logins (id, kind, poll_hash, code, verifier, status, created_at, expires_at, user_pk) SELECT 'lgn_1', 'admin', x'00ff10', 'ABCD', x'', 'pending', 6, 7, pk FROM users WHERE id = 'usr_2'`,
		`INSERT INTO retired_keys (hash, network_pk, node_id, kind, retired_at) SELECT x'deadbeef', pk, 'nod_x', 'wg', 8 FROM networks WHERE name = 'lab'`,
		`INSERT INTO idempotency (scope, key, req_hash, status, body, created_at, owner) VALUES ('tok', 'k-B', x'01', 201, x'7b7d', 9, NULL), ('tok', 'k-a', x'02', 0, NULL, 10, 'c1')`,
		`INSERT INTO node_routes (node_pk, prefix, advertised_at, approved_at, approved_by, primary_since) SELECT pk, '10.20.0.0/24', 11, 12, 'auto:tag:router', 13 FROM nodes WHERE name = 'b'`,
		`INSERT INTO node_routes (node_pk, prefix, advertised_at) SELECT pk, '0.0.0.0/0', 14 FROM nodes WHERE name = 'b'`,
		`INSERT INTO webhook_deliveries (id, webhook_pk, event_seq, event_id, attempt, status_code, error, duration_ms, created_at) SELECT 'whd_1', pk, 1, 'evt_1', 1, NULL, 'timeout', 3000, 15 FROM webhooks WHERE id = '` + wh.ID + `'`,
		`INSERT INTO leases (name, holder, epoch, until_ms) VALUES ('leader', 'c1', 3, 16)`,
		`INSERT INTO instances (id, url, version, started_at, seen_at) VALUES ('c1', 'http://10.0.0.1:7071', 'v0.6.0', 17, 18)`,
		`INSERT INTO meta (key, value) VALUES ('dns_suffix', 'mesh'), ('Idp_groups_version', '2'), ('secret_key_fp', 'ab12')`,
		// M7 (schema v9): inventory, snat_routes, created_by, latest release.
		`UPDATE nodes SET agent_version = 'v0.7.0', os = 'linux/amd64 · Ubuntu 24.04 · 6.8.0-45', snat_routes = 0 WHERE name = 'b'`,
		`UPDATE auth_keys SET created_by = 'user:ana@example.com'`,
		`INSERT INTO meta (key, value) VALUES ('latest_release', '{"tag":"v0.7.0","etag":"\"x\"","checked_at":19}')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return token, k.Key
}

// pgDump is every row of every table of a SQLite database, sorted.
func pgDump(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tables, err := control.SchemaTables(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tbl := range tables {
		r, err := db.Query(`SELECT * FROM ` + tbl)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			v := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range v {
				p[i] = &v[i]
			}
			if err := r.Scan(p...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s %v", tbl, v))
		}
		r.Close()
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func pgCount(t *testing.T, dsn, q string) int64 {
	t.Helper()
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int64
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// SQLite → (PostgreSQL with RELNET_TEST_PG, else SQLite) → SQLite gives
// the same rows; the middle database serves the same control: the old
// admin token works, a new node and a new event never reuse a key or a
// seq the source handed out (even after retention dropped the events).
func TestPG_MigrateRoundTrip(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "src.db")
	token, key := pgSeed(t, src)
	maxNode := pgCount(t, src, `SELECT max(pk) FROM nodes`)
	maxSeq := pgCount(t, src, `SELECT max(seq) FROM events`)
	if maxNode < 3 || maxSeq < 5 {
		t.Fatalf("seed: nodes %d, events %d", maxNode, maxSeq)
	}
	// Retention dropped the newest events too: only sqlite_sequence
	// remembers the high mark now.
	db, err := control.OpenDB(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM events WHERE seq > ?`, maxSeq-2); err != nil {
		t.Fatal(err)
	}
	db.Close()

	mid := filepath.Join(t.TempDir(), "mid.db")
	if pgdbtest.Enabled() {
		mid = pgdbtest.DSN(t)
	}
	if err := migrateDB(ctx, src, mid, ""); err != nil {
		t.Fatalf("to %s: %v", mid, err)
	}

	admin, _, stop := pgControl(t, mid, token)
	nets, err := admin.ListNetworks(ctx)
	if err != nil || len(nets) != 2 {
		t.Fatalf("networks on the copy with the old admin token: %v %v", nets, err)
	}
	reg, err := (&cc.Client{BaseURL: admin.BaseURL, Token: key}).Register(ctx, cc.RegisterRequest{PublicKey: pgRandKey(), Name: "new"})
	if err != nil {
		t.Fatalf("register on the copy: %v", err)
	}
	_ = reg
	stop()
	if n := pgCount(t, mid, `SELECT pk FROM nodes WHERE name = 'new'`); n <= maxNode {
		t.Fatalf("new node pk %d reuses a source key (max %d)", n, maxNode)
	}
	if n := pgCount(t, mid, `SELECT min(seq) FROM events WHERE seq > `+fmt.Sprint(maxSeq-2)); n <= maxSeq {
		t.Fatalf("new event seq %d reuses a source seq (high mark %d)", n, maxSeq)
	}

	// And back: the first copy again equals the source plus what the
	// control on mid added; compare a fresh round trip instead.
	mid2 := filepath.Join(t.TempDir(), "mid2.db")
	if pgdbtest.Enabled() {
		mid2 = pgdbtest.DSN(t)
	}
	back := filepath.Join(t.TempDir(), "back.db")
	if err := migrateDB(ctx, src, mid2, ""); err != nil {
		t.Fatal(err)
	}
	if err := migrateDB(ctx, mid2, back, ""); err != nil {
		t.Fatalf("back: %v", err)
	}
	if a, b := pgDump(t, src), pgDump(t, back); a != b {
		t.Fatalf("round trip differs:\n%s\n---\n%s", a, b)
	}
	if a, b := pgCount(t, src, `SELECT seq FROM sqlite_sequence WHERE name = 'events'`), pgCount(t, back, `SELECT seq FROM sqlite_sequence WHERE name = 'events'`); a != b {
		t.Fatalf("events high mark %d after the round trip, %d before", b, a)
	}
	// M6: the mesh's IPv6 /48 travels with the data (never redrawn).
	ula := func(dsn string) string {
		db, err := control.OpenDB(dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var v string
		err = db.QueryRow(`SELECT value FROM meta WHERE key = 'ula48'`).Scan(&v)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if a, m, b := ula(src), ula(mid2), ula(back); a != m || a != b {
		t.Fatalf("meta.ula48 changed by migrate: %s → %s → %s", a, m, b)
	}
}

func TestPG_MigrateRefusals(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := filepath.Join(dir, "src.db")
	pgSeed(t, src)
	other := func() string {
		if pgdbtest.Enabled() {
			return pgdbtest.DSN(t)
		}
		return filepath.Join(t.TempDir(), "dst.db")
	}

	if err := migrateDB(ctx, src, src, ""); err == nil {
		t.Error("same database accepted")
	}
	// The password never goes in a DSN, and is never echoed.
	err := migrateDB(ctx, src, "postgres://relnet:hunter2@127.0.0.1:1/relnet", "")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("DSN with a password: %v", err)
	}
	// A target with data is refused, and left as it was.
	dst := other()
	if err := migrateDB(ctx, src, dst, ""); err != nil {
		t.Fatal(err)
	}
	before := pgCount(t, dst, `SELECT count(*) FROM nodes`)
	if err := migrateDB(ctx, src, dst, ""); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("non-empty target: %v", err)
	}
	if n := pgCount(t, dst, `SELECT count(*) FROM nodes`); n != before {
		t.Errorf("refused copy changed the target: %d nodes, %d before", n, before)
	}
	// A control that was alive in the last minute: offline only.
	live := filepath.Join(dir, "live.db")
	pgSeed(t, live)
	db, err := control.OpenDB(live)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	if _, err := db.Exec(`INSERT INTO instances (id, url, version, started_at, seen_at) VALUES ('c9', 'http://c9', 'dev', ?, ?)`, now, now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := migrateDB(ctx, live, other(), ""); err == nil || !strings.Contains(err.Error(), "c9") {
		t.Errorf("live instance: %v", err)
	}
	// A failure half way leaves the target empty (one transaction).
	bad := filepath.Join(dir, "bad.db")
	pgSeed(t, bad)
	if db, err = control.OpenDB(bad); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE nodes SET listen_port = 'not a port' WHERE name = 'db'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	dst = other()
	if err := migrateDB(ctx, bad, dst, ""); err == nil || !strings.Contains(err.Error(), "listen_port") {
		t.Errorf("bad value: %v", err)
	}
	if n := pgCount(t, dst, `SELECT count(*) FROM networks`); n != 0 {
		t.Errorf("failed copy left %d networks in the target", n)
	}
}
