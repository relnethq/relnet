package control_test

// M8 F0 contract tests (frozen with the contracts): an M7 agent (the M7
// capabilities) gets exactly the map it got from M7, whatever M8 puts in the
// maps of others (stripForCaps, docs/PROTOCOL-M8.md "Recorte por
// capacidades"); the defaults of the new API fields; the v10 → v11 migration
// on both engines; the via /64 never collides with a network's.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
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

// m7Caps are the capabilities of an M7 agent (agent.Capabilities, frozen as
// the M7 list); m8Caps those of an M8 agent that can do everything.
var (
	m7Caps = []string{"routes", "ipv6", "lan_ingress", "dns_forward", "lan_src"}
	m8Caps = append(slices.Clone(m7Caps), "self_update", "lan_src6", "via6")
)

// m8Keys are the JSON keys only an M8 agent may see in its map.
var m8Keys = []string{`"update"`, `"via_routes"`, `"auto_update"`, `"via":{`}

// TestM8ContractM7Map: the map of an M7 agent is byte for byte the same
// whether its peer is an M7 or an M8 agent, and carries no M8 key.
func TestM8ContractM7Map(t *testing.T) {
	if !slices.Equal(agent.Capabilities, m7Caps) {
		t.Fatalf("agent.Capabilities %q changed: M8's are added by (*agent).capabilities", agent.Capabilities)
	}
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	on := true
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{IPv6: &on, AutoUpdate: "auto"}))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	old := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "old",
		Capabilities: m7Caps, AgentVersion: "v0.7.0", OS: "linux/amd64"}))
	m8 := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "new",
		Capabilities: m8Caps, AgentVersion: "v0.8.0", OS: "linux/amd64 · Ubuntu 24.04 · 6.8.0-45"}))
	if !slices.Equal(m8.Node.Capabilities, m8Caps) {
		t.Fatalf("M8 capabilities stored %q, want %q", m8.Node.Capabilities, m8Caps)
	}
	withM8Peer := rawNetMap(t, e, old.NodeKey)
	for _, k := range m8Keys {
		if bytes.Contains(withM8Peer, []byte(k)) {
			t.Errorf("M7 map carries %s: %s", k, withM8Peer)
		}
	}
	// The same peer as an M7 agent: the old node's map does not change.
	must[*cc.Node](t)(e.client(m8.NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: m7Caps}))
	withM7Peer := rawNetMap(t, e, old.NodeKey)
	if a, b := withoutVersion(t, withM8Peer), withoutVersion(t, withM7Peer); !bytes.Equal(a, b) {
		t.Fatalf("M7 map depends on the peer's version:\nM8 peer %s\nM7 peer %s", a, b)
	}
}

// m8Map is m7Map with every M8 field set (as the M8 streams will fill
// them): IPv6 in src_lan (r5; alone in r8), return and site routes; a rule
// to a network of site 8 (r7, alone) and one that also has a plain dst
// (r3); via routes, dns.via, update and via.
var m8Map = strings.NewReplacer(
	`"acl_rule":"v1:r5","src_lan":["10.1.0.8/32"],"keep_src":true}],`,
	`"acl_rule":"v1:r5","src_lan":["10.1.0.8/32","fd10:a::8/128"],"keep_src":true},`+
		`{"access_id":null,"all":false,"ports":[515],"expires_at":null,"source":"acl","acl_rule":"v1:r8","src_lan":["fd10:a::/64"],"keep_src":true}],`,
	`"acl_rule":"v1:r3","dst":["fd00:20::/64"]},`,
	`"acl_rule":"v1:r3","dst":["fd00:20::/64","fd8a:1b2c:3d4e:ffff:0:7:a00:100/120"]},`+
		`{"access_id":null,"all":false,"ports":[80],"expires_at":null,"source":"acl","acl_rule":"v1:r7","dst":["fd8a:1b2c:3d4e:ffff:0:8:c0a8:100/120"]},`,
	`"return_routes":["10.1.0.8/32"],"site_routes":["10.2.0.0/24"]}]`,
	`"return_routes":["10.1.0.8/32","fd10:a::8/128"],"site_routes":["10.2.0.0/24","fd10:b::/64"],"via_routes":["fd8a:1b2c:3d4e:ffff:0:8:c0a8:100/120"]}]`,
	`"servers":["10.20.0.53"]}]},`,
	`"servers":["10.20.0.53"]}],"via":{"prefix":"fd8a:1b2c:3d4e:ffff::/64","suffix":"mesh"}},`,
	`"key":{"rotate":false,"expires_at":null}}`,
	`"key":{"rotate":false,"expires_at":null},`+
		`"update":{"order":"upd_1","version":"v0.8.1","sha256":"00","size":3,"url":"/v1/self/update/binary?version=v0.8.1","manifest":"e30=","sig":"c2ln"},`+
		`"via":{"prefix":"fd8a:1b2c:3d4e:ffff::/64","site":9,"route":"fd8a:1b2c:3d4e:ffff:0:9::/96"}}`,
).Replace(m7Map)

func strip(t *testing.T, caps []string, m string) string {
	t.Helper()
	b, err := control.StripForCapsJSON(caps, []byte(m))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func without(caps []string, drop ...string) []string {
	return slices.DeleteFunc(slices.Clone(caps), func(c string) bool { return slices.Contains(drop, c) })
}

func TestM8StripForCaps(t *testing.T) {
	if strings.Count(m8Map, "fd8a:1b2c:3d4e:ffff") != 6 || strings.Count(m8Map, "fd10:") != 4 || !strings.Contains(m8Map, `"update":{`) {
		t.Fatalf("m8Map not built: %s", m8Map)
	}
	if got := strip(t, m8Caps, m8Map); got != m8Map {
		t.Fatalf("an M8 agent loses something:\n got %s\nwant %s", got, m8Map)
	}
	got := strip(t, m7Caps, m8Map)
	if got != m7Map {
		t.Fatalf("M7 map:\n got %s\nwant %s", got, m7Map)
	}
	if again := strip(t, m7Caps, got); again != got {
		t.Fatalf("strip is not idempotent:\n%s\n%s", got, again)
	}
	// Older agents: the earlier strips still apply on top.
	if got := strip(t, m6Caps, m8Map); got != m6Map {
		t.Fatalf("M6 map:\n got %s\nwant %s", got, m6Map)
	}
	if got := strip(t, []string{"routes"}, m8Map); got != m51Map {
		t.Fatalf("M5.1 map:\n got %s\nwant %s", got, m51Map)
	}
	// Each capability takes its own fields and nothing else.
	for _, c := range []struct {
		drop      string
		gone, has []string
	}{
		{"self_update", []string{`"update"`}, []string{`"via_routes"`, "fd10:a::"}},
		{"lan_src6", []string{"fd10:", `"v1:r8"`}, []string{`"update"`, `"via_routes"`, `"10.1.0.8/32"`}},
		{"via6", []string{"fd8a:1b2c:3d4e:ffff", `"v1:r7"`}, []string{`"update"`, "fd10:a::", `"v1:r3"`}},
		// Both need IPv6.
		{"ipv6", []string{"fd8a:1b2c:3d4e:ffff", "fd10:", `"v1:r7"`, `"v1:r8"`}, []string{`"update"`}},
	} {
		got := strip(t, without(m8Caps, c.drop), m8Map)
		for _, s := range c.gone {
			if strings.Contains(got, s) {
				t.Errorf("without %s the map keeps %s: %s", c.drop, s, got)
			}
		}
		for _, s := range c.has {
			if !strings.Contains(got, s) {
				t.Errorf("without %s the map loses %s: %s", c.drop, s, got)
			}
		}
	}
	// A rule whose whole dst or src_lan goes is left out, never widened to
	// "self" or "from the peer".
	for _, caps := range [][]string{m7Caps, without(m8Caps, "via6"), without(m8Caps, "lan_src6"), without(m8Caps, "ipv6")} {
		var m cc.NetMap
		if err := json.Unmarshal([]byte(strip(t, caps, m8Map)), &m); err != nil {
			t.Fatal(err)
		}
		for _, r := range slices.Concat(m.Peers[0].AllowedIn, m.Peers[0].AllowedOut) {
			if id := *r.ACLRule; (id == "v1:r7" && len(r.Dst) == 0) || (id == "v1:r8" && len(r.SrcLAN) == 0) {
				t.Errorf("caps %q: rule %s widened: %+v", caps, id, r)
			}
		}
	}
}

// The defaults of the new fields: auto_update notify, no update, no site,
// and an M7 agent blocked for lack of the capability.
func TestM8Defaults(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nw := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	if nw.AutoUpdate != "notify" {
		t.Fatalf("auto_update %q, want notify", nw.AutoUpdate)
	}
	if nw = must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{AutoUpdate: "off"})); nw.AutoUpdate != "off" {
		t.Fatalf("auto_update %q, want off", nw.AutoUpdate)
	}
	_, err := e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{AutoUpdate: "always"})
	wantCode(t, err, "validation_failed")
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	n := must[*cc.RegisterResponse](t)(e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a", Capabilities: m7Caps})).Node
	if n.Update != (cc.NodeUpdateStatus{State: cc.UpdateNone}) || n.UpdateBlocked == nil || *n.UpdateBlocked != "no_capability" || n.Routes.SiteID != nil {
		t.Fatalf("update %+v blocked %v site %v", n.Update, n.UpdateBlocked, n.Routes.SiteID)
	}
	r := must[*cc.Release](t)(e.admin.Release(ctx))
	if r.Enabled || r.Manifest != nil || r.Cached || r.Verified {
		t.Fatalf("release without a source %+v", r)
	}
}

// v10 seeds, the same on both engines: a network whose IPv6 /64 already
// uses the subnet the via /64 would take (ffff), a node and its route.
var v10Rows = []string{
	`INSERT INTO meta (key, value) VALUES ('ula48', 'fd8a:1b2c:3d4e::/48')`,
	`INSERT INTO networks (pk, id, name, version, created_at, policy, ip6_subnet) VALUES (1, 'net_a', 'lab', 9, 1, 'grants', 65535)`,
	`INSERT INTO nodes (pk, id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, created_at, last_seen_at, capabilities, agent_version)
	 VALUES (1, 'node_a', 1, 'r1', '100.64.0.9', 'pk', x'03', '[]', 0, 1, 1, '["routes","lan_src"]', 'v0.7.0')`,
	`INSERT INTO node_routes (node_pk, prefix, advertised_at) VALUES (1, '192.168.1.0/24', 1)`,
}

func checkV11(t *testing.T, db *sql.DB) {
	t.Helper()
	var (
		name, ver, auto, prefix string
		target, state, errText  sql.NullString
		at, site                sql.NullInt64
	)
	if err := db.QueryRow(`SELECT n.name, n.agent_version, w.auto_update, r.prefix, n.update_target, n.update_state, n.update_error,
		n.update_at, n.site_id FROM nodes n JOIN networks w ON w.pk = n.network_pk JOIN node_routes r ON r.node_pk = n.pk
		WHERE n.id = 'node_a'`).Scan(&name, &ver, &auto, &prefix, &target, &state, &errText, &at, &site); err != nil {
		t.Fatal(err)
	}
	if name != "r1" || ver != "v0.7.0" || auto != "notify" || prefix != "192.168.1.0/24" || target.Valid || state.Valid ||
		errText.Valid || at.Valid || site.Valid {
		t.Fatalf("after v10→v11: %s %s auto_update %s route %s update %v %v %v %v site %v", name, ver, auto, prefix, target, state, errText, at, site)
	}
	// The whole range of a site (32 bits without sign) fits.
	if _, err := db.Exec(`UPDATE nodes SET site_id = 4294967295, update_state = 'pending', update_at = 1 WHERE id = 'node_a'`); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO release_files (version, goos, goarch, size, sha256) VALUES ('v0.8.0', 'linux', 'amd64', 3, 'aa')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO release_blobs (version, goos, goarch, chunk, data) VALUES (?, ?, ?, ?, ?)`, "v0.8.0", "linux", "amd64", 0, []byte{0, 1, 0xff}); err != nil {
		t.Fatal(err)
	}
	var data []byte
	if err := db.QueryRow(`SELECT data FROM release_blobs WHERE version = 'v0.8.0'`).Scan(&data); err != nil || !bytes.Equal(data, []byte{0, 1, 0xff}) {
		t.Fatalf("blob %x %v", data, err)
	}
	// The via /64 is none of the networks' and never becomes one's.
	sub, err := control.ViaSubnet(db)
	if err != nil || sub == 0xffff {
		t.Fatalf("via subnet %x %v: taken by network lab", sub, err)
	}
	if again, err := control.ViaSubnet(db); err != nil || again != sub {
		t.Fatalf("via subnet moved from %x to %x (%v)", sub, again, err)
	}
}

func TestMigrationV10ToV11KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m7.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(append(slices.Clone(control.Migrations[:10]), `PRAGMA user_version = 10`), v10Rows...) {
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
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != len(control.Migrations) {
		t.Fatalf("user_version %d %v", ver, err)
	}
	checkV11(t, db)
}

// The same on PostgreSQL (RELNET_TEST_PG).
func TestPG_MigrationV10ToV11KeepsData(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	dsn := pgdbtest.DSN(t)
	old, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := control.MigratePGTo(old, 10); err != nil {
		t.Fatal(err)
	}
	for _, q := range v10Rows {
		if _, err := old.Exec(strings.ReplaceAll(q, "x'03'", `'\x03'::bytea`)); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkV11(t, db)
}

// v12: last_used_at starts from the machines still in the network.
func TestMigrationV12LastUsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v11.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(slices.Clone(control.Migrations[:11]), `PRAGMA user_version = 11`,
		`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
		`INSERT INTO auth_keys (pk, id, network_pk, hash, reusable, ephemeral, uses, created_at, expires_at) VALUES
		 (1, 'ak_used', 1, x'01', 1, 0, 2, 1, 2), (2, 'ak_new', 1, x'02', 0, 0, 0, 1, 2)`,
		`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, created_at, last_seen_at, auth_key_pk) VALUES
		 ('node_a', 1, 'a', '100.64.0.9', 'pa', x'03', '[]', 0, 50, 1, 1), ('node_b', 1, 'b', '100.64.0.10', 'pb', x'04', '[]', 0, 70, 1, 1)`) {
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
	var used, unused sql.NullInt64
	if err := db.QueryRow(`SELECT (SELECT last_used_at FROM auth_keys WHERE id = 'ak_used'), (SELECT last_used_at FROM auth_keys WHERE id = 'ak_new')`).Scan(&used, &unused); err != nil {
		t.Fatal(err)
	}
	if used.Int64 != 70 || unused.Valid {
		t.Fatalf("last_used_at %v %v, want 70 and NULL", used, unused)
	}
}

// Turning IPv6 on never gives a network the via subnet: with a random
// source that draws it first, the next draw is taken.
func TestM8FreeIP6SubnetNeverVia(t *testing.T) {
	e := newEnv(t)
	if sub := must[uint16](t)(control.ViaSubnet(e.db)); sub != 0xffff {
		t.Fatalf("via subnet %x on a new installation, want ffff", sub)
	}
	tx, err := e.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// The source is injected: crypto/rand.Reader is process-wide, and
	// other tests' goroutines may be reading it.
	got, err := control.FreeIP6Subnet(tx, bytes.NewReader([]byte{0xff, 0xff, 0x12, 0x34}))
	if err != nil || got != 0x1234 {
		t.Fatalf("drew %x %v, want 1234 (ffff is the via subnet)", got, err)
	}
}
