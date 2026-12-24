package control_test

// M7 F0 contract tests (frozen with the contracts): an M6 agent (the M6
// capabilities, no "lan_src") gets exactly the map it got from M6,
// whatever M7 puts in the maps of others (stripForCaps);
// created_by of auth keys; the v8 → v9 migration on both engines.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

// m6Caps are the capabilities of an M6 agent.
var m6Caps = []string{"routes", "ipv6", "lan_ingress", "dns_forward"}

// m7Keys are the JSON keys only an M7 agent may see in its map.
var m7Keys = []string{`"keep_src"`, `"return_routes"`, `"site_routes"`}

// TestM7ContractM6Map: the map of an M6 agent is byte for byte the same
// whether its peer is an M6 or an M7 agent (which reports agent_version,
// os and snat_routes), and carries no M7 key.
func TestM7ContractM6Map(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	old := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "old",
		Capabilities: m6Caps}))
	snat := false
	m7 := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "new",
		Capabilities: agent.Capabilities, AgentVersion: "v0.7.0", OS: "linux/amd64 · Ubuntu 24.04 · 6.8.0-45", SNATRoutes: &snat}))
	if want := agent.Capabilities; !slices.Equal(m7.Node.Capabilities, want) || !slices.Contains(want, "lan_src") {
		t.Fatalf("M7 capabilities stored %q, want %q (with lan_src)", m7.Node.Capabilities, want)
	}
	withM7Peer := rawNetMap(t, e, old.NodeKey)
	for _, k := range m7Keys {
		if bytes.Contains(withM7Peer, []byte(k)) {
			t.Errorf("M6 map carries %s: %s", k, withM7Peer)
		}
	}
	// The same peer as an M6 agent: the old node's map does not change.
	must[*cc.Node](t)(e.client(m7.NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: m6Caps}))
	withM6Peer := rawNetMap(t, e, old.NodeKey)
	if a, b := withoutVersion(t, withM7Peer), withoutVersion(t, withM6Peer); !bytes.Equal(a, b) {
		t.Fatalf("M6 map depends on the peer's version:\nM7 peer %s\nM6 peer %s", a, b)
	}
}

// m7Map is m6Map with every M7 field set (as the M7 streams will fill
// them): a LAN source keeping its address in allowed_in, a LAN → mesh
// flow keeping it (r4), a site-to-site rule (r6), return and site routes.
var m7Map = strings.NewReplacer(
	`"acl_rule":"v1:r1"}],`,
	`"acl_rule":"v1:r1"},{"access_id":null,"all":false,"ports":[514],"expires_at":null,"source":"acl","acl_rule":"v1:r5","src_lan":["10.1.0.8/32"],"keep_src":true}],`,
	`"acl_rule":"v1:r4","src_lan":["10.30.0.7/32"]}],`,
	`"acl_rule":"v1:r4","src_lan":["10.30.0.7/32"],"keep_src":true},`+
		`{"access_id":null,"all":false,"ports":[443],"expires_at":null,"source":"acl","acl_rule":"v1:r6","dst":["10.2.0.0/24"],"src_lan":["10.30.0.0/24"],"keep_src":true}],`,
	`"dns_forwarder":true}]`,
	`"dns_forwarder":true,"return_routes":["10.1.0.8/32"],"site_routes":["10.2.0.0/24"]}]`,
).Replace(m6Map)

func TestM7StripForCaps(t *testing.T) {
	if m7Map == m6Map || strings.Count(m7Map, "keep_src") != 3 {
		t.Fatalf("m7Map not built: %s", m7Map)
	}
	canon, err := control.StripForCapsJSON(agent.Capabilities, []byte(m7Map))
	if err != nil {
		t.Fatal(err)
	}
	if string(canon) != m7Map {
		t.Fatalf("an M7 agent loses something:\n got %s\nwant %s", canon, m7Map)
	}
	got, err := control.StripForCapsJSON(m6Caps, []byte(m7Map))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != m6Map {
		t.Fatalf("M6 map:\n got %s\nwant %s", got, m6Map)
	}
	again, _ := control.StripForCapsJSON(m6Caps, got)
	if !bytes.Equal(again, got) {
		t.Fatalf("strip is not idempotent:\n%s\n%s", got, again)
	}
	// M5.1 and M4 agents: the earlier strips still apply on top.
	if m51, _ := control.StripForCapsJSON([]string{"routes"}, []byte(m7Map)); string(m51) != m51Map {
		t.Fatalf("M5.1 map:\n got %s\nwant %s", m51, m51Map)
	}
	// lan_src without lan_ingress: keep_src and return routes stay, the
	// src_lan rules go (lan_ingress strip).
	got, _ = control.StripForCapsJSON([]string{"routes", "lan_src"}, []byte(m7Map))
	if strings.Contains(string(got), `"src_lan"`) || !strings.Contains(string(got), `"return_routes"`) {
		t.Fatalf("lan_src without lan_ingress: %s", got)
	}
}

// created_by: the credential that created the key (token:<id> for an API
// token), shown on the key and kept on rotation by whoever rotates.
func TestM7AuthKeyCreatedBy(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	if k.CreatedBy == nil || !strings.HasPrefix(*k.CreatedBy, "token:tok_") {
		t.Fatalf("created_by %v", k.CreatedBy)
	}
	g := must[*cc.AuthKey](t)(e.admin.GetAuthKey(ctx, "lab", k.ID))
	if g.CreatedBy == nil || *g.CreatedBy != *k.CreatedBy {
		t.Fatalf("get: created_by %v, want %s", g.CreatedBy, *k.CreatedBy)
	}
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Description: "ops"}))
	r := must[*cc.AuthKey](t)(e.client(tok.Token).RotateAuthKey(ctx, "lab", k.ID, cc.AuthKeyRotate{}))
	if r.CreatedBy == nil || *r.CreatedBy != "token:"+tok.ID {
		t.Fatalf("rotated by %s: created_by %v", tok.ID, r.CreatedBy)
	}
	// A join key: whoever created the access grant.
	must[*cc.RegisterResponse](t)(e.client(r.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	a := must[*cc.Access](t)(e.client(tok.Token).CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:ci",
		Target: "node:db", Ports: []int{5432}, TTL: "1h"}))
	var by sql.NullString
	if err := e.db.QueryRow(`SELECT created_by FROM auth_keys WHERE access_pk IS NOT NULL`).Scan(&by); err != nil ||
		by.String != "token:"+tok.ID {
		t.Fatalf("join key of %s: created_by %v %v", a.ID, by, err)
	}
	// Reporting the version and the OS is accepted by register and PATCH.
	n := must[*cc.RegisterResponse](t)(e.client(r.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "x",
		AgentVersion: "v0.7.0", OS: "linux/arm64"}))
	if _, err := e.client(n.NodeKey).PatchSelf(ctx, cc.SelfUpdate{AgentVersion: "v0.7.0", OS: "linux/arm64"}); err != nil {
		t.Fatal(err)
	}
	// GET /v1/server/release is routed (server-scoped token only; F0:
	// 501 until stream I).
	var ce *cc.Error
	if _, err := e.client(tok.Token).Release(ctx); err != nil && errors.As(err, &ce) && ce.Status == http.StatusNotFound {
		t.Fatalf("release: %v", err)
	}
}

// v8 seeds: the same rows on both engines (an auth key and a node that
// registered with it).
var v8Rows = []string{
	`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
	`INSERT INTO auth_keys (pk, id, network_pk, hash, reusable, ephemeral, created_at, expires_at) VALUES (1, 'ak_a', 1, x'02', 1, 0, 1, 99999999999999)`,
	`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, auth_key_pk, created_at, last_seen_at, capabilities)
	 VALUES ('node_a', 1, 'db', '100.64.0.9', 'pk', x'03', '["db"]', 0, 1, 1, 1, '["routes","ipv6"]')`,
}

func checkV9(t *testing.T, db *sql.DB) {
	t.Helper()
	var (
		name, caps, keyID      string
		ver, osName, createdBy sql.NullString
		snat                   sql.NullInt64
	)
	if err := db.QueryRow(`SELECT n.name, n.capabilities, n.agent_version, n.os, n.snat_routes, k.id, k.created_by
		FROM nodes n JOIN auth_keys k ON k.pk = n.auth_key_pk WHERE n.id = 'node_a'`).Scan(&name, &caps, &ver, &osName, &snat,
		&keyID, &createdBy); err != nil {
		t.Fatal(err)
	}
	if name != "db" || caps != `["routes","ipv6"]` || keyID != "ak_a" || ver.Valid || osName.Valid || snat.Valid || createdBy.Valid {
		t.Fatalf("after v8→v9: node %s %s version %v os %v snat %v key %s created_by %v", name, caps, ver, osName, snat, keyID, createdBy)
	}
	if _, err := db.Exec(`UPDATE nodes SET agent_version = 'v0.7.0', os = 'linux/amd64', snat_routes = 0 WHERE id = 'node_a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE auth_keys SET created_by = 'user:ana@example.com' WHERE id = 'ak_a'`); err != nil {
		t.Fatal(err)
	}
}

// v8 → v9 keeps the data; the new columns are NULL (not reported, before
// M7).
func TestMigrationV8ToV9KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m6.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(append(slices.Clone(control.Migrations[:8]), `PRAGMA user_version = 8`), v8Rows...) {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ver int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != 17 || ver != len(control.Migrations) {
		t.Fatalf("user_version %d %v", ver, err)
	}
	checkV9(t, db)
}

// The same on PostgreSQL (RELNET_TEST_PG).
func TestPG_MigrationV8ToV9KeepsData(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	dsn := pgdbtest.DSN(t)
	old, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := control.MigratePGTo(old, 8); err != nil {
		t.Fatal(err)
	}
	for _, q := range v8Rows {
		q = strings.NewReplacer("x'02'", `'\x02'::bytea`, "x'03'", `'\x03'::bytea`).Replace(q)
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkV9(t, db)
}
