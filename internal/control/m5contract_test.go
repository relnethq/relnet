package control_test

// M5 F0 contract tests (frozen with the contracts): the "routes"
// capability gate, the v5 → v6 migration and, on
// PostgreSQL, the baseline + steps equal to the SQLite schema.

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// A node without the "routes" capability (an M4 agent) never gets an
// allowed_ip other than a /32 of the mesh, nor a Rule with dst/internet,
// nor Peer.routes/exit_node, nor NetMap.dns.search: the M4 agent rejects
// such a map whole (H17). A node with it is stored with it.
func TestM5ContractNoRoutesCapability(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	m4 := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "m4"}))
	m5 := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "m5",
		Capabilities: []string{"routes", "from-the-future"}}))
	if len(m4.Node.Capabilities) != 0 || !slices.Equal(m5.Node.Capabilities, []string{"routes"}) {
		t.Fatalf("capabilities: m4 %q, m5 %q (unknown ones dropped)", m4.Node.Capabilities, m5.Node.Capabilities)
	}
	if n := must[*cc.Node](t)(e.client(m4.NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: []string{"routes"}})); !slices.Equal(n.Capabilities, []string{"routes"}) {
		t.Fatalf("PATCH capabilities: %q", n.Capabilities)
	}
	must[*cc.Node](t)(e.client(m4.NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: []string{}}))

	req, _ := http.NewRequest("GET", e.url+"/v1/self/netmap", nil)
	req.Header.Set("Authorization", "Bearer "+m4.NodeKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("netmap: %d %s", resp.StatusCode, body)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	var peers []map[string]json.RawMessage
	if err := json.Unmarshal(m["peers"], &peers); err != nil || len(peers) != 1 {
		t.Fatalf("peers: %v %s", err, m["peers"])
	}
	mesh := netip.MustParsePrefix("100.64.0.0/10")
	for _, p := range peers {
		for _, k := range []string{"routes", "exit_node"} {
			if _, ok := p[k]; ok {
				t.Errorf("peer of an M4 node carries %q", k)
			}
		}
		var ips []string
		_ = json.Unmarshal(p["allowed_ips"], &ips)
		for _, s := range ips {
			if pr, err := netip.ParsePrefix(s); err != nil || pr.Bits() != 32 || !mesh.Contains(pr.Addr()) {
				t.Errorf("allowed_ip %q is not a /32 of the mesh", s)
			}
		}
		for _, dir := range []string{"allowed_in", "allowed_out"} {
			var rules []map[string]json.RawMessage
			_ = json.Unmarshal(p[dir], &rules)
			for _, r := range rules {
				if _, ok := r["dst"]; ok {
					t.Errorf("%s rule with dst", dir)
				}
				if _, ok := r["internet"]; ok {
					t.Errorf("%s rule with internet", dir)
				}
			}
		}
	}
	if strings.Contains(string(m["dns"]), `"search"`) {
		t.Errorf("dns.search for an M4 node: %s", m["dns"])
	}
}

// v5 → v6 keeps the data and fills the new columns with their defaults.
func TestMigrationV5ToV6KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m4.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	stmts := append(slices.Clone(control.Migrations[:5]), `PRAGMA user_version = 5`,
		`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
		`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, created_at, last_seen_at)
		 VALUES ('node_a', 1, 'db', '100.64.0.9', 'pk', x'03', '["db"]', 0, 1, 1)`,
		`INSERT INTO users (id, issuer, sub, email, name, created_at) VALUES ('usr_a', 'https://idp', 's', 'a@x.com', 'A', 1)`,
	)
	for _, q := range stmts {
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
	var (
		ver, version, search, tagNames int
		caps, groups, name             string
	)
	for _, q := range []struct {
		sql  string
		dest []any
	}{
		{`PRAGMA user_version`, []any{&ver}},
		{`SELECT version, dns_search, dns_tag_names FROM networks WHERE id = 'net_a'`, []any{&version, &search, &tagNames}},
		{`SELECT name, capabilities FROM nodes WHERE id = 'node_a'`, []any{&name, &caps}},
		{`SELECT groups FROM users WHERE id = 'usr_a'`, []any{&groups}},
	} {
		if err := db.QueryRow(q.sql).Scan(q.dest...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	if ver != len(control.Migrations) || ver != 18 || version != 9 || search != 0 || tagNames != 1 ||
		name != "db" || caps != "[]" || groups != "[]" {
		t.Fatalf("after migration: ver %d version %d search %d tag_names %d name %q caps %q groups %q",
			ver, version, search, tagNames, name, caps, groups)
	}
	for _, table := range []string{"node_routes", "leases", "instances", "meta WHERE key NOT IN ('ula48', 'via_subnet')"} { // M6: meta.ula48
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d %v", table, n, err)
		}
	}
}
