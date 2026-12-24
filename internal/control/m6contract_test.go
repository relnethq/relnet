package control_test

// M6 F0 contract tests (frozen with the contracts): an M5.1 agent (only
// the "routes" capability) gets exactly the map it got from M5.1, whatever
// M6 puts in the maps of others (stripForCaps); the v7 → v8
// migration on both engines; meta.ula48.

import (
	"bytes"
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

	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

// m6Keys are the JSON keys only an M6 agent may see in its map.
var m6Keys = []string{`"ip6"`, `"ipv6"`, `"exit_node_v6"`, `"dns_forwarder"`, `"src_lan"`, `"forward"`, `"serve"`, `"AAAA"`, `ip6.arpa`}

func rawNetMap(t *testing.T, e *env, nodeKey string) []byte {
	t.Helper()
	req, _ := http.NewRequest("GET", e.url+"/v1/self/netmap", nil)
	req.Header.Set("Authorization", "Bearer "+nodeKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("netmap: %d %s", resp.StatusCode, body)
	}
	return body
}

// withoutVersion is a map with its version zeroed (bumps change only that).
func withoutVersion(t *testing.T, b []byte) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["version"] = json.RawMessage("0")
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestM6ContractM51Map: the map of an M5.1 agent is byte for byte the
// same whether its peer is an M5.1 or an M6 agent, and carries no M6 key;
// an M6 agent's map does carry them (so the strip is what hides them).
func TestM6ContractM51Map(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	old := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "old",
		Capabilities: []string{"routes"}}))
	m6 := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "new",
		Capabilities: agent.Capabilities}))
	if want := agent.Capabilities; !slices.Equal(m6.Node.Capabilities, want) { // knownCapabilities order
		t.Fatalf("M6 capabilities stored %q, want %q", m6.Node.Capabilities, want)
	}

	withM6Peer := rawNetMap(t, e, old.NodeKey)
	for _, k := range m6Keys {
		if bytes.Contains(withM6Peer, []byte(k)) {
			t.Errorf("M5.1 map carries %s: %s", k, withM6Peer)
		}
	}
	if m := rawNetMap(t, e, m6.NodeKey); !bytes.Contains(m, []byte(`"ipv6":{"enabled":false,"prefix":null}`)) {
		t.Errorf("M6 map without network.ipv6: %s", m)
	}

	// The same peer as an M5.1 agent: the old node's map does not change.
	must[*cc.Node](t)(e.client(m6.NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: []string{"routes"}}))
	withM51Peer := rawNetMap(t, e, old.NodeKey)
	if a, b := withoutVersion(t, withM6Peer), withoutVersion(t, withM51Peer); !bytes.Equal(a, b) {
		t.Fatalf("M5.1 map depends on the peer's version:\nM6 peer   %s\nM5.1 peer %s", a, b)
	}
}

// m6Map is a map with every M6 field set (as the M6 streams will fill
// them), in the server's field order.
const m6Map = `{"version":3,"network":{"id":"net_a","name":"lab","cidr":"100.64.0.0/10","dns_suffix":"mesh","policy":"grants",` +
	`"created_at":"2026-01-01T00:00:00Z","key_rotation":null,"key_expiry":null,"human_key_expiry":null,` +
	`"ipv6":{"enabled":true,"prefix":"fd8a:1b2c:3d4e:7::/64"}},` +
	`"policy":"grants","next_change_at":null,` +
	`"self":{"id":"node_a","name":"a","fqdn":"a.mesh","ip":"100.64.0.1","public_key":"k","tags":[],"subject":null,` +
	`"ephemeral":false,"last_seen_at":"2026-01-01T00:00:00Z","expires_at":null,"owner":null,"ip6":"fd8a:1b2c:3d4e:7::6440:1"},` +
	`"peers":[{"id":"node_b","name":"b","fqdn":"b.mesh","ip":"100.64.0.2","public_key":"k2","tags":[],"subject":null,` +
	`"ephemeral":false,"last_seen_at":"2026-01-01T00:00:00Z","expires_at":null,"owner":null,"ip6":"fd8a:1b2c:3d4e:7::6440:2",` +
	`"endpoints":[],"direct_first":false,"probe_key":null,` +
	`"allowed_ips":["100.64.0.2/32","fd8a:1b2c:3d4e:7::6440:2/128","10.20.0.0/24","fd00:20::/64"],` +
	`"allowed_in":[{"access_id":null,"all":false,"ports":[22],"expires_at":null,"source":"acl","acl_rule":"v1:r1"}],` +
	`"allowed_out":[` +
	`{"access_id":null,"all":false,"ports":[5432],"expires_at":null,"source":"acl","acl_rule":"v1:r2","dst":["10.20.0.0/24","fd00:20::/64"]},` +
	`{"access_id":null,"all":false,"ports":[80],"expires_at":null,"source":"acl","acl_rule":"v1:r3","dst":["fd00:20::/64"]},` +
	`{"access_id":null,"all":false,"ports":[514],"expires_at":null,"source":"acl","acl_rule":"v1:r4","src_lan":["10.30.0.7/32"]}],` +
	`"routes":["10.20.0.0/24","fd00:20::/64"],"exit_node":true,"exit_node_v6":true,"dns_forwarder":true}],` +
	`"relays":[],` +
	`"dns":{"suffix":"mesh","domains":["mesh"],"records":[` +
	`{"name":"b.mesh","type":"A","value":"100.64.0.2"},{"name":"b.mesh","type":"AAAA","value":"fd8a:1b2c:3d4e:7::6440:2"},` +
	`{"name":"2.0.64.100.in-addr.arpa","type":"PTR","value":"b.mesh"},` +
	`{"name":"2.0.0.0.0.4.4.6.0.0.0.0.0.0.0.0.7.0.0.0.e.4.d.3.c.2.b.1.a.8.d.f.ip6.arpa","type":"PTR","value":"b.mesh"}],` +
	`"forward":[{"domain":"corp.example.com","via":["100.64.0.2"]}],"serve":[{"domain":"corp.example.com","servers":["10.20.0.53"]}]},` +
	`"key":{"rotate":false,"expires_at":null}}`

// What stripForCaps leaves of m6Map for an M5.1 agent ("routes").
const m51Map = `{"version":3,"network":{"id":"net_a","name":"lab","cidr":"100.64.0.0/10","dns_suffix":"mesh","policy":"grants",` +
	`"created_at":"2026-01-01T00:00:00Z","key_rotation":null,"key_expiry":null,"human_key_expiry":null},` +
	`"policy":"grants","next_change_at":null,` +
	`"self":{"id":"node_a","name":"a","fqdn":"a.mesh","ip":"100.64.0.1","public_key":"k","tags":[],"subject":null,` +
	`"ephemeral":false,"last_seen_at":"2026-01-01T00:00:00Z","expires_at":null,"owner":null},` +
	`"peers":[{"id":"node_b","name":"b","fqdn":"b.mesh","ip":"100.64.0.2","public_key":"k2","tags":[],"subject":null,` +
	`"ephemeral":false,"last_seen_at":"2026-01-01T00:00:00Z","expires_at":null,"owner":null,` +
	`"endpoints":[],"direct_first":false,"probe_key":null,` +
	`"allowed_ips":["100.64.0.2/32","10.20.0.0/24"],` +
	`"allowed_in":[{"access_id":null,"all":false,"ports":[22],"expires_at":null,"source":"acl","acl_rule":"v1:r1"}],` +
	`"allowed_out":[` +
	`{"access_id":null,"all":false,"ports":[5432],"expires_at":null,"source":"acl","acl_rule":"v1:r2","dst":["10.20.0.0/24"]}],` +
	`"routes":["10.20.0.0/24"],"exit_node":true}],` +
	`"relays":[],` +
	`"dns":{"suffix":"mesh","domains":["mesh"],"records":[` +
	`{"name":"b.mesh","type":"A","value":"100.64.0.2"},` +
	`{"name":"2.0.64.100.in-addr.arpa","type":"PTR","value":"b.mesh"}]},` +
	`"key":{"rotate":false,"expires_at":null}}`

func TestM6StripForCaps(t *testing.T) {
	all := agent.Capabilities
	canon, err := control.StripForCapsJSON(all, []byte(m6Map))
	if err != nil {
		t.Fatal(err)
	}
	if string(canon) != m6Map {
		t.Fatalf("an M6 agent loses something:\n got %s\nwant %s", canon, m6Map)
	}
	got, err := control.StripForCapsJSON([]string{"routes"}, []byte(m6Map))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != m51Map {
		t.Fatalf("M5.1 map:\n got %s\nwant %s", got, m51Map)
	}
	// A map without M6 content is untouched byte for byte.
	again, _ := control.StripForCapsJSON([]string{"routes"}, got)
	if !bytes.Equal(again, got) {
		t.Fatalf("strip is not idempotent:\n%s\n%s", got, again)
	}
	// One capability at a time removes only its part.
	for _, c := range []struct {
		caps    []string
		gone    []string
		present []string
	}{
		{[]string{"routes", "ipv6", "dns_forward"}, []string{`"src_lan"`}, []string{`"ip6"`, `"AAAA"`, `"forward"`}},
		{[]string{"routes", "lan_ingress", "dns_forward"}, []string{`"ip6"`, `"AAAA"`, `"exit_node_v6"`, `fd00:20::/64`}, []string{`"src_lan"`, `"dns_forwarder"`}},
		{[]string{"routes", "ipv6", "lan_ingress"}, []string{`"forward"`, `"serve"`, `"dns_forwarder"`}, []string{`"ip6"`, `"src_lan"`}},
	} {
		got, _ := control.StripForCapsJSON(c.caps, []byte(m6Map))
		for _, k := range c.gone {
			if strings.Contains(string(got), k) {
				t.Errorf("%v: %s still there", c.caps, k)
			}
		}
		for _, k := range c.present {
			if !strings.Contains(string(got), k) {
				t.Errorf("%v: %s missing", c.caps, k)
			}
		}
	}
	// Without "routes" (M4) the M5 strip still applies on top.
	m4, _ := control.StripForCapsJSON(nil, []byte(m6Map))
	if strings.Contains(string(m4), `"routes"`) || strings.Contains(string(m4), `"dst"`) || strings.Contains(string(m4), "10.20.0.0/24") {
		t.Fatalf("M4 map: %s", m4)
	}
}

// v7 seeds: the same rows on both engines.
var v7Rows = []string{
	`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
	`INSERT INTO nodes (id, network_pk, name, ip, public_key, key_hash, tags, ephemeral, created_at, last_seen_at, capabilities)
	 VALUES ('node_a', 1, 'db', '100.64.0.9', 'pk', x'03', '["db"]', 0, 1, 1, '["routes"]')`,
	`INSERT INTO users (id, issuer, sub, email, name, created_at, groups) VALUES ('usr_a', 'https://idp', 's', 'a@x.com', 'A', 1, '["dba"]')`,
	`INSERT INTO instances (id, url, version, started_at, seen_at) VALUES ('i1', 'http://10.0.0.1:7070', 'm5.1', 1, 1)`,
}

func checkV8(t *testing.T, db *sql.DB) {
	t.Helper()
	var (
		ipv6, dnsExit, failures                     int
		ip6Subnet, ip6                              sql.NullInt64
		ip6s                                        sql.NullString
		upstreams, source, caps, relay, ncaps, name string
		groups                                      string
	)
	for _, q := range []struct {
		sql  string
		dest []any
	}{
		{`SELECT ipv6, ip6_subnet, dns_upstreams, dns_exit FROM networks WHERE id = 'net_a'`, []any{&ipv6, &ip6Subnet, &upstreams, &dnsExit}},
		{`SELECT name, capabilities, ip6 FROM nodes WHERE id = 'node_a'`, []any{&name, &ncaps, &ip6s}},
		{`SELECT groups, groups_source, idp_refresh_failures FROM users WHERE id = 'usr_a'`, []any{&groups, &source, &failures}},
		{`SELECT capabilities, relay FROM instances WHERE id = 'i1'`, []any{&caps, &relay}},
		{`SELECT count(*) FROM auth_keys WHERE rotated_from IS NOT NULL`, []any{&ip6}},
		{`SELECT count(*) FROM node_routes WHERE lan_ingress <> 0`, []any{&failures}},
	} {
		if err := db.QueryRow(q.sql).Scan(q.dest...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	if ipv6 != 0 || ip6Subnet.Valid || upstreams != "[]" || dnsExit != 1 || name != "db" || ncaps != `["routes"]` || ip6s.Valid ||
		groups != `["dba"]` || source != "login" || caps != "[]" || relay != "{}" || ip6.Int64 != 0 || failures != 0 {
		t.Fatalf("after v7→v8: ipv6 %d subnet %v upstreams %s exit %d node %s %s %v user %s %s instance %s %s",
			ipv6, ip6Subnet, upstreams, dnsExit, name, ncaps, ip6s, groups, source, caps, relay)
	}
	ula, err := control.ULA48(db)
	if err != nil {
		t.Fatal(err)
	}
	p, err := netip.ParsePrefix(ula)
	if err != nil || p.Bits() != 48 || p != p.Masked() || !netip.MustParsePrefix("fd00::/8").Contains(p.Addr()) ||
		p.Overlaps(netip.MustParsePrefix("fd52:4c4e:6574::/48")) {
		t.Fatalf("meta.ula48 %q %v", ula, err)
	}
}

// v7 → v8 keeps the data, fills the new columns with their defaults and
// draws meta.ula48 once (a reopen keeps it).
func TestMigrationV7ToV8KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m51.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(append(slices.Clone(control.Migrations[:7]), `PRAGMA user_version = 7`), v7Rows...) {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	var ver int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != 17 || ver != len(control.Migrations) {
		t.Fatalf("user_version %d %v", ver, err)
	}
	checkV8(t, db)
	ula, _ := control.ULA48(db)
	db.Close()
	db, err = control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if again, _ := control.ULA48(db); again != ula {
		t.Fatalf("ula48 changed on reopen: %s → %s", ula, again)
	}
}

// The same on PostgreSQL (RELNET_TEST_PG).
func TestPG_MigrationV7ToV8KeepsData(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	dsn := pgdbtest.DSN(t)
	old, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := control.MigratePGTo(old, 7); err != nil {
		t.Fatal(err)
	}
	for _, q := range v7Rows {
		q = strings.ReplaceAll(q, "x'03'", `'\x03'::bytea`) // a bytea literal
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
	checkV8(t, db)
}
