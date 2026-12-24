package control_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
	"relnet/internal/policy"
)

func (n *dnsNet) domain(d string) (*cc.DNSConfig, error) {
	n.e.t.Helper()
	cur := must[*cc.DNSConfig](n.e.t)(n.e.admin.GetDNS(context.Background(), n.name))
	return n.e.admin.PutDNS(context.Background(), n.name, cc.DNSConfig{Aliases: cur.Aliases, Domain: d})
}

func (n *dnsNet) magic(on bool) *cc.DNSConfig {
	n.e.t.Helper()
	cur := must[*cc.DNSConfig](n.e.t)(n.e.admin.GetDNS(context.Background(), n.name))
	return must[*cc.DNSConfig](n.e.t)(n.e.admin.PutDNS(context.Background(), n.name, cc.DNSConfig{Aliases: cur.Aliases, Enabled: &on}))
}

// A change of domain: every name under the new one, the previous one
// answering for 30 days, then gone with a new map.
func TestDNSDomain_Change(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	db := n.regM5("db", "db")
	n.regM5("app")
	m4 := n.reg("m4")
	must[*cc.DNSConfig](t)(n.put("pg=db"))
	n.flags(ptr(true), nil)
	a := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "node:db", Ports: []int{5432}, TTL: "60d"}))
	before := n.netmap("app")

	cfg := must[*cc.DNSConfig](t)(n.domain("Relnet."))
	if cfg.Domain != "relnet" || cfg.OldDomain == nil || *cfg.OldDomain != "mesh" || cfg.OldDomainUntil == nil ||
		!cfg.OldDomainUntil.Equal(testEpoch.Add(30*24*time.Hour)) || cfg.Enabled == nil || !*cfg.Enabled || len(cfg.Aliases) != 1 {
		t.Fatalf("put: %+v", cfg)
	}
	if net := must[*cc.Network](t)(e.admin.GetNetwork(ctx, "lab")); net.DNSSuffix != "relnet" {
		t.Fatalf("network suffix %q", net.DNSSuffix)
	}
	if got := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", a.ID)); got.Address == nil || *got.Address != "db.relnet:5432" {
		t.Fatalf("address %v", got.Address)
	}
	m := n.netmap("app")
	if m.Version <= before.Version || m.DNS.Suffix != "relnet" || !slices.Equal(m.DNS.Search, []string{"relnet"}) ||
		!slices.Equal(m.DNS.Domains, []string{"relnet", "lab.relnet", "mesh", "lab.mesh"}) || m.Self.FQDN != "app.relnet" {
		t.Fatalf("map: %+v", m.DNS)
	}
	recs := dnsRecords(m)
	ip := db.Node.IP
	for _, w := range []string{"db.relnet A " + ip, "db.lab.relnet A " + ip, "pg.relnet CNAME db.relnet", "db.tag.relnet A " + ip,
		"db.mesh A " + ip, "db.lab.mesh A " + ip, "pg.mesh CNAME db.mesh", "db.tag.mesh A " + ip, dnsPTR(ip) + " PTR db.relnet"} {
		if !slices.Contains(recs, w) {
			t.Errorf("missing %q in %q", w, recs)
		}
	}
	if slices.ContainsFunc(recs, func(r string) bool { return strings.Contains(r, "PTR") && strings.HasSuffix(r, "mesh") }) {
		t.Errorf("PTR to the previous domain: %q", recs)
	}
	// An agent of before "routes" gets both too.
	if r := dnsRecords(n.netmap("m4")); !slices.Contains(r, "m4.mesh A "+m4.Node.IP) || !slices.Contains(r, "m4.relnet A "+m4.Node.IP) {
		t.Errorf("m4 zone %q", r)
	}
	// The same domain again: nothing new.
	v := n.netmap("app").Version
	must[*cc.DNSConfig](t)(n.domain("relnet"))
	if n.netmap("app").Version != v {
		t.Error("the same domain bumped the map")
	}
	// Split DNS cannot take the previous domain while it answers.
	_, err := e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: cfg.Aliases, Upstreams: []cc.DNSUpstream{{Domain: "corp.mesh", Servers: []string{"10.0.0.53"}}}})
	wantCode(t, err, "dns_upstream_invalid")

	// Past its time it is gone on read, and the sweep tells the agents.
	e.clock.Advance(30*24*time.Hour - time.Minute)
	if d := n.netmap("app").DNS.Domains; len(d) != 4 {
		t.Fatalf("just before the end: %q", d)
	}
	e.sweep()
	v = n.netmap("app").Version
	e.clock.Advance(2 * time.Minute)
	if d := n.netmap("app").DNS.Domains; !slices.Equal(d, []string{"relnet", "lab.relnet"}) {
		t.Fatalf("after the end, before the sweep: %q", d)
	}
	e.sweep()
	if m := n.netmap("app"); m.Version <= v || slices.ContainsFunc(dnsRecords(m), func(r string) bool { return strings.Contains(r, "mesh") }) {
		t.Fatalf("after the sweep (v%d → v%d): %q", v, m.Version, dnsRecords(m))
	}
	if cfg := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab")); cfg.OldDomain != nil || cfg.OldDomainUntil != nil || cfg.Domain != "relnet" {
		t.Fatalf("after the sweep: %+v", cfg)
	}
}

// Going back, and domains inside one another: no name is answered twice.
func TestDNSDomain_BackAndNested(t *testing.T) {
	e := newEnv(t)
	n := dnsNewNet(e, "lab", "open")
	n.regM5("db", "db")
	must[*cc.DNSConfig](t)(n.domain("first"))
	if cfg := must[*cc.DNSConfig](t)(n.domain("mesh")); cfg.Domain != "mesh" || *cfg.OldDomain != "first" {
		t.Fatalf("back: %+v", cfg)
	}
	// db.lab.mesh is both <node>.<domain> and the old <node>.<net>.<domain>.
	must[*cc.DNSConfig](t)(n.domain("lab.mesh"))
	m := n.netmap("db")
	if !slices.Equal(m.DNS.Domains, []string{"lab.mesh", "lab.lab.mesh", "mesh"}) {
		t.Fatalf("domains %q", m.DNS.Domains)
	}
	seen := map[string]bool{}
	for _, r := range dnsRecords(m) {
		if seen[r] {
			t.Errorf("%q twice", r)
		}
		seen[r] = true
	}
}

func TestDNSDomain_Validation(t *testing.T) {
	e := newEnv(t, func(c *control.Config) {
		c.PublicURL = "https://vpn.acme.example"
		c.Relay = control.RelayConfig{Enabled: true, URL: "https://relay.other.example"}
	})
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	n.reg("db")
	must[*cc.DNSConfig](t)(e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{},
		Upstreams: []cc.DNSUpstream{{Domain: "corp.acme.net", Servers: []string{"10.0.0.53"}}}}))
	v := n.netmap("db").Version
	for _, d := range []string{".", "a b", "-x", "x-", "a..b", "a_b", "ñ", strings.Repeat("a", 64), strings.Repeat("abcdefgh.", 14) + "x",
		"local", "x.local", "localhost", "arpa", "home.arpa", "10", "net.10",
		"com", "co.uk", "dev", "github.io",
		"vpn.acme.example", "acme.example", "example", "other.example",
		"corp.acme.net", "acme.net", "x.corp.acme.net"} {
		if _, err := n.domain(d); err == nil {
			t.Errorf("%q accepted", d)
		} else if ae, ok := err.(*cc.Error); !ok || ae.Status != 422 {
			t.Errorf("%q: %v", d, err)
		}
	}
	if n.netmap("db").Version != v {
		t.Error("a refused domain bumped the map")
	}
	for _, d := range []string{"relnet", "internal", "net.acme.example", "x.vpn.acme.example", "a.co.uk", "lan", "other.acme.net"} {
		if _, err := n.domain(d); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
	// The upstreams of the same request are checked against its domain.
	_, err := e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Domain: "corp",
		Upstreams: []cc.DNSUpstream{{Domain: "x.corp", Servers: []string{"10.0.0.53"}}}})
	wantCode(t, err, "dns_upstream_invalid")
}

func rawPut(t *testing.T, e *env, path, host, body string) int {
	t.Helper()
	req, err := http.NewRequest("PUT", e.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host // "" = the URL's
	req.Header.Set("Authorization", "Bearer "+e.admin.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// The Host the request came to is a name of this server too.
func TestDNSDomain_RequestHost(t *testing.T) {
	e := newEnv(t)
	dnsNewNet(e, "lab", "open")
	u, err := url.Parse(e.url)
	if err != nil {
		t.Fatal(err)
	}
	st := rawPut(t, e, "/v1/networks/lab/dns", "ctl.home.example:"+u.Port(), `{"aliases":[],"domain":"home.example"}`)
	if st != 422 {
		t.Fatalf("status %d", st)
	}
	// What GET returns can be sent back whole.
	st = rawPut(t, e, "/v1/networks/lab/dns", "", `{"aliases":[],"domain":"mesh","enabled":true,"old_domain":null,"old_domain_until":null}`)
	if st != 200 {
		t.Fatalf("round trip: status %d", st)
	}
}

// Off: no dns block for any agent, no split DNS nor DNS through exits, and
// no address that needs a name; on brings all of it back.
func TestDNSDomain_Disabled(t *testing.T) {
	requireComputeDNS(t)
	e := newEnv(t)
	ctx := context.Background()
	n := rtNet(t, e, policy.Open)
	n.regDNS("exit", "exit")
	n.regDNS("laptop", "laptop")
	n.announce("exit", "0.0.0.0/0", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("exit", "0.0.0.0/0", "10.20.0.0/24"))
	n.acl(`{"rules": [{"id": "web", "src": ["tag:laptop"], "dst": ["autogroup:internet", "10.20.0.0/24"], "all_ports": true}]}`)
	must[*cc.DNSConfig](t)(putUpstreams(t, e, cc.DNSUpstream{Domain: "corp.example", Servers: []string{"10.20.0.53"}}))
	a := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:x", Target: "node:exit", Ports: []int{22}, TTL: "1h"}))
	on := n.netmap("laptop")
	if on.DNS == nil || len(on.DNS.Forward) != 1 || !m4peer(on, "exit").DNSForwarder || len(n.netmap("exit").DNS.Serve) != 1 {
		t.Fatalf("before: %+v", on.DNS)
	}
	d := &dnsNet{e: e, name: "lab"}
	seq := e.lastSeq()
	if cfg := d.magic(false); cfg.Enabled == nil || *cfg.Enabled || len(cfg.Upstreams) != 1 {
		t.Fatalf("off: %+v", cfg)
	}
	if evs := e.events(seq); len(evs) != 1 || evs[0].Type != "network.updated" {
		t.Fatalf("events %+v", evs)
	}
	off := n.netmap("laptop")
	if off.DNS != nil || off.Version <= on.Version || m4peer(off, "exit").DNSForwarder {
		t.Fatalf("off: dns %+v, exit %+v", off.DNS, m4peer(off, "exit"))
	}
	ex := n.netmap("exit")
	if p := m4peer(ex, "laptop"); ex.DNS != nil || p == nil || dnsRule(p.AllowedIn) {
		t.Fatalf("off: exit's map %+v %+v", ex.DNS, p)
	}
	if got := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", a.ID)); got.Address != nil || len(got.TargetIPs) != 1 {
		t.Fatalf("off: address %v, ips %v", got.Address, got.TargetIPs)
	}
	d.magic(true)
	if m := n.netmap("laptop"); m.DNS == nil || len(m.DNS.Forward) != 1 || !m4peer(m, "exit").DNSForwarder || !slices.Equal(dnsRecords(m), dnsRecords(on)) {
		t.Fatalf("on again: %+v", m.DNS)
	}
}

// The domain of a server, by its -dns-suffix and its database.
func TestResolveDNSSuffix(t *testing.T) {
	ctx := context.Background()
	open := func() *sql.DB {
		db, err := control.OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	check := func(db *sql.DB, flag string, cluster bool, want string) {
		t.Helper()
		if got, err := control.ResolveDNSSuffix(ctx, db, flag, cluster); err != nil || got != want {
			t.Errorf("-dns-suffix %q: got %q %v, want %q", flag, got, err, want)
		}
	}
	network := func(db *sql.DB) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO networks (id, name, policy, created_at) VALUES ('net_a', 'lab', 'open', 1)`); err != nil {
			t.Fatal(err)
		}
	}
	db := open()
	check(db, "", false, "relnet")
	network(db) // a fresh installation stays so once it has a network
	check(db, "", false, "relnet")
	check(db, "corp", true, "corp") // a cluster's is for checkClusterConfig
	check(db, "", true, "relnet")
	check(db, "corp", false, "corp")
	check(db, "", false, "corp")
	db = open()
	network(db) // from before the domain was kept
	check(db, "", false, "mesh")
	check(db, "", false, "mesh")
}
