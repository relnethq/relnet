package control_test

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// ---- D: internal DNS (aliases API, NetMap.dns, names shared with nodes) ----

// dnsNet is a network with nodes registered by name (stream D's helper).
type dnsNet struct {
	e     *env
	name  string
	nodes map[string]*cc.RegisterResponse
}

func dnsNewNet(e *env, name, policy string) *dnsNet {
	must[*cc.Network](e.t)(e.admin.CreateNetworkWith(context.Background(), cc.NetworkCreate{Name: name, Policy: policy}))
	return &dnsNet{e: e, name: name, nodes: map[string]*cc.RegisterResponse{}}
}

func (n *dnsNet) reg(name string, tags ...string) *cc.RegisterResponse {
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name}))
	n.nodes[name] = r
	return r
}

func (n *dnsNet) netmap(name string) *cc.NetMap {
	return must[*cc.NetMap](n.e.t)(n.e.client(n.nodes[name].NodeKey).NetMap(context.Background(), -1, 0))
}

func (n *dnsNet) put(aliases ...string) (*cc.DNSConfig, error) {
	cfg := cc.DNSConfig{Aliases: []cc.DNSAlias{}}
	for _, a := range aliases {
		name, target, _ := strings.Cut(a, "=")
		cfg.Aliases = append(cfg.Aliases, cc.DNSAlias{Name: name, Target: "node:" + target})
	}
	return n.e.admin.PutDNS(context.Background(), n.name, cfg)
}

// dnsRecords renders the zone as "name TYPE value" lines.
func dnsRecords(m *cc.NetMap) []string {
	if m.DNS == nil {
		return nil
	}
	var out []string
	for _, r := range m.DNS.Records {
		out = append(out, r.Name+" "+r.Type+" "+r.Value)
	}
	return out
}

func dnsPTR(ip string) string {
	p := strings.Split(ip, ".")
	return p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa"
}

func TestDNS_NetmapZone(t *testing.T) {
	e := newEnv(t)
	n := dnsNewNet(e, "lab", "grants")
	ci := n.reg("ci", "ci")
	db := n.reg("db", "db")
	n.reg("other")
	must[*cc.Access](t)(e.admin.CreateAccess(context.Background(), "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	must[*cc.DNSConfig](t)(n.put("pg=db", "secret=other", "me=ci"))

	m := n.netmap("ci")
	if m.DNS == nil || m.DNS.Suffix != "mesh" || !slices.Equal(m.DNS.Domains, []string{"mesh", "lab.mesh"}) {
		t.Fatalf("dns %+v", m.DNS)
	}
	ciIP, dbIP := ci.Node.IP, db.Node.IP
	want := []string{
		"ci.mesh A " + ciIP, "ci.lab.mesh A " + ciIP,
		"db.mesh A " + dbIP, "db.lab.mesh A " + dbIP,
		"pg.mesh CNAME db.mesh", "pg.lab.mesh CNAME db.lab.mesh",
		"me.mesh CNAME ci.mesh", "me.lab.mesh CNAME ci.lab.mesh",
		dnsPTR(ciIP) + " PTR ci.mesh", dnsPTR(dbIP) + " PTR db.mesh",
	}
	if got := dnsRecords(m); !slices.Equal(got, want) {
		t.Fatalf("zone of ci:\n got %q\nwant %q", got, want)
	}
	// "other" sees nobody (grants policy, no grant): only itself and the
	// alias to itself.
	got := dnsRecords(n.netmap("other"))
	for _, r := range got {
		if strings.Contains(r, "db") || strings.Contains(r, "ci.") || strings.HasPrefix(r, "pg.") || strings.HasPrefix(r, "me.") {
			t.Fatalf("other's zone reveals a hidden node: %q", got)
		}
	}
	if !slices.Contains(got, "secret.mesh CNAME other.mesh") {
		t.Fatalf("other's zone misses its own alias: %q", got)
	}
}

// Revoking the grant takes the peer (and the alias to it) out of the zone.
func TestDNS_ZoneFollowsVisibility(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	n.reg("ci", "ci")
	n.reg("db", "db")
	must[*cc.DNSConfig](t)(n.put("pg=db"))
	a := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	if r := dnsRecords(n.netmap("ci")); !slices.Contains(r, "pg.mesh CNAME db.mesh") {
		t.Fatalf("with the grant: %q", r)
	}
	if err := e.admin.RevokeAccess(ctx, "lab", a.ID); err != nil {
		t.Fatal(err)
	}
	for _, r := range dnsRecords(n.netmap("ci")) {
		if strings.HasPrefix(r, "db.") || strings.HasPrefix(r, "pg.") {
			t.Fatalf("after revoking: %q", r)
		}
	}
}

func TestDNS_AliasesAPI(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	n.reg("db")
	n.reg("web")

	got := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab"))
	if got.Aliases == nil || len(got.Aliases) != 0 {
		t.Fatalf("no aliases yet: %+v", got)
	}
	v0 := n.netmap("db").Version
	seq := e.lastSeq()
	put := must[*cc.DNSConfig](t)(n.put("pg=db", "www=web"))
	if len(put.Aliases) != 2 || put.Aliases[0] != (cc.DNSAlias{Name: "pg", Target: "node:db"}) {
		t.Fatalf("put %+v", put)
	}
	if got := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab")); !slices.Equal(got.Aliases, put.Aliases) {
		t.Fatalf("get %+v", got)
	}
	v1 := n.netmap("db").Version
	if v1 <= v0 {
		t.Fatalf("no bump: %d → %d", v0, v1)
	}
	var updated int
	for _, ev := range e.events(seq) {
		if ev.Type == "network.updated" {
			updated++
		}
	}
	if updated != 1 {
		t.Fatalf("%d network.updated events", updated)
	}
	// The same aliases again: no new version, no event.
	seq = e.lastSeq()
	must[*cc.DNSConfig](t)(n.put("pg=db", "www=web"))
	if v := n.netmap("db").Version; v != v1 || len(e.events(seq)) != 0 {
		t.Fatalf("unchanged PUT bumped (%d → %d) or emitted", v1, v)
	}
	// An empty list removes them all.
	must[*cc.DNSConfig](t)(n.put())
	if got := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab")); len(got.Aliases) != 0 {
		t.Fatalf("after clearing: %+v", got)
	}
	if r := dnsRecords(n.netmap("db")); slices.ContainsFunc(r, func(s string) bool { return strings.Contains(s, "CNAME") }) {
		t.Fatalf("aliases left in the zone: %q", r)
	}
}

func TestDNS_AliasesValidation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	n.reg("db")
	n.reg("web")
	for _, tc := range []struct {
		body string
		code string
	}{
		{`{}`, "validation_failed"},
		{`{"aliases": null}`, "validation_failed"},
		{`{"aliases": [{"name": "PG", "target": "node:db"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg.x", "target": "node:db"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg", "target": "tag:db"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg", "target": "db"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg", "target": "node:pg"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg", "target": "node:db"}, {"name": "pg", "target": "node:db"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg", "target": "node:nobody"}]}`, "validation_failed"},
		{`{"aliases": [{"name": "pg", "target": "node:db", "ttl": 5}]}`, "invalid_request"},
		{`{"aliases": [{"name": "db", "target": "node:web"}]}`, "name_taken"},
	} {
		_, err := e.admin.Do(ctx, "PUT", "/v1/networks/lab/dns", rawJSON(tc.body), nil, nil)
		wantCode(t, err, tc.code)
	}
	var many []string
	for i := range 257 {
		many = append(many, "a"+strconv.Itoa(i)+"=db")
	}
	_, err := n.put(many...)
	wantCode(t, err, "validation_failed")
	must[*cc.DNSConfig](t)(n.put(many[:256]...))
	if got := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab")); len(got.Aliases) != 256 {
		t.Fatalf("%d aliases", len(got.Aliases))
	}
	_, err = e.admin.GetDNS(ctx, "nope")
	wantCode(t, err, "not_found")
}

// rawJSON is a request body sent as is.
type rawJSON string

func (r rawJSON) MarshalJSON() ([]byte, error) { return []byte(r), nil }

// Nodes and aliases share one namespace: registering or renaming a node to
// an alias's name is 409 name_taken, and so is an alias with a node's name.
func TestDNS_NamesSharedWithNodes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	n.reg("db")
	web := n.reg("web")
	must[*cc.DNSConfig](t)(n.put("pg=db"))

	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	_, err := e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "pg"})
	wantCode(t, err, "name_taken")
	name := "pg"
	_, err = e.admin.UpdateNode(ctx, "lab", web.Node.ID, cc.NodeUpdate{Name: &name})
	wantCode(t, err, "name_taken")
	// Another name works, and so does the alias's name in another network.
	must[*cc.RegisterResponse](t)(e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "pg2"}))
	other := dnsNewNet(e, "other", "open")
	if r := other.reg("pg"); r.Node.Name != "pg" {
		t.Fatalf("name in another network: %q", r.Node.Name)
	}
	_, err = n.put("pg=db", "web=db")
	wantCode(t, err, "name_taken")
	// A name the server picks skips aliases instead of failing: an
	// unnamed node would be "node", taken by the alias.
	must[*cc.DNSConfig](t)(n.put("pg=db", "node=db"))
	if r := must[*cc.RegisterResponse](t)(e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)})); r.Node.Name != "node-2" {
		t.Fatalf("server-picked name %q, want node-2", r.Node.Name)
	}
	// A removed alias frees the name.
	must[*cc.DNSConfig](t)(n.put())
	must[*cc.RegisterResponse](t)(e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "pg"}))
}

// Renaming a node changes the zone in the next map, which long-polls wake
// up for at once.
func TestDNS_RenameUpdatesZoneQuickly(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	n.reg("ci")
	db := n.reg("db")
	m := n.netmap("ci")
	type res struct {
		m   *cc.NetMap
		err error
	}
	got := make(chan res, 1)
	go func() {
		m2, err := e.client(n.nodes["ci"].NodeKey).NetMap(ctx, m.Version, 30*time.Second)
		got <- res{m2, err}
	}()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	name := "postgres"
	must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", db.Node.ID, cc.NodeUpdate{Name: &name}))
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		recs := dnsRecords(r.m)
		if !slices.Contains(recs, "postgres.mesh A "+db.Node.IP) || slices.Contains(recs, "db.mesh A "+db.Node.IP) {
			t.Fatalf("zone after rename: %q", recs)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("new zone after %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no new map after the rename")
	}
}

// A network token reads and writes only its network's aliases.
func TestDNS_NetworkTokenScope(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := dnsNewNet(e, "a", "open")
	a.reg("db")
	b := dnsNewNet(e, "b", "open")
	b.reg("db")
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &tok, nil))
	scoped := e.client(tok.Token)
	must[*cc.DNSConfig](t)(scoped.PutDNS(ctx, "a", cc.DNSConfig{Aliases: []cc.DNSAlias{{Name: "pg", Target: "node:db"}}}))
	_, err := scoped.PutDNS(ctx, "b", cc.DNSConfig{Aliases: []cc.DNSAlias{{Name: "pg", Target: "node:db"}}})
	wantCode(t, err, "not_found")
	_, err = scoped.GetDNS(ctx, "b")
	wantCode(t, err, "not_found")
	_, err = e.client("rlt_nope").GetDNS(ctx, "a")
	if err == nil {
		t.Fatal("no token check")
	}
	if got := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "b")); len(got.Aliases) != 0 {
		t.Fatalf("b changed: %+v", got)
	}
}

// Join-key identities get a zone with just themselves and their target.
func TestDNS_IdentityResolvesOnlyItsTarget(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	db := n.reg("db")
	n.reg("web")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}, TTL: "1h"}))
	if acc.JoinKey == "" || acc.Address == nil || *acc.Address != "db.mesh:5432" {
		t.Fatalf("access %+v", acc)
	}
	r := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	m := must[*cc.NetMap](t)(e.client(r.NodeKey).NetMap(ctx, -1, 0))
	want := []string{
		r.Node.Name + ".mesh A " + r.Node.IP, r.Node.Name + ".lab.mesh A " + r.Node.IP,
		"db.mesh A " + db.Node.IP, "db.lab.mesh A " + db.Node.IP,
		dnsPTR(r.Node.IP) + " PTR " + r.Node.Name + ".mesh", dnsPTR(db.Node.IP) + " PTR db.mesh",
	}
	if got := dnsRecords(m); !slices.Equal(got, want) {
		t.Fatalf("identity zone:\n got %q\nwant %q", got, want)
	}
}

// The suffix comes from the server's -dns-suffix.
func TestDNS_CustomSuffix(t *testing.T) {
	e := newEnv(t, func(c *control.Config) { c.DNSSuffix = "internal" })
	n := dnsNewNet(e, "lab", "open")
	db := n.reg("db")
	m := n.netmap("db")
	if m.DNS.Suffix != "internal" || !slices.Equal(m.DNS.Domains, []string{"internal", "lab.internal"}) {
		t.Fatalf("dns %+v", m.DNS)
	}
	if r := dnsRecords(m); !slices.Contains(r, "db.lab.internal A "+db.Node.IP) {
		t.Fatalf("zone %q", r)
	}
	if m.Self.FQDN != "db.internal" {
		t.Fatalf("fqdn %q", m.Self.FQDN)
	}
}

// ---- N (M5): short names, tag names, Access.address of tag targets ----

// regM5 registers name like reg but as an M5 agent ("routes" capability).
func (n *dnsNet) regM5(name string, tags ...string) *cc.RegisterResponse {
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{
		PublicKey: wgKey(n.e.t), Name: name, Capabilities: []string{"routes"}}))
	n.nodes[name] = r
	return r
}

// flags PUTs the M5 switches (nil = unchanged), keeping the aliases.
func (n *dnsNet) flags(search, tagNames *bool) *cc.DNSConfig {
	n.e.t.Helper()
	cur := must[*cc.DNSConfig](n.e.t)(n.e.admin.GetDNS(context.Background(), n.name))
	return must[*cc.DNSConfig](n.e.t)(n.e.admin.PutDNS(context.Background(), n.name,
		cc.DNSConfig{Aliases: cur.Aliases, Search: search, TagNames: tagNames}))
}

// aOf is the sorted A values of name in m's zone.
func aOf(m *cc.NetMap, name string) []string {
	var out []string
	if m.DNS != nil {
		for _, r := range m.DNS.Records {
			if r.Name == name && r.Type == "A" {
				out = append(out, r.Value)
			}
		}
	}
	slices.Sort(out)
	return out
}

func sortedIPs(rs ...*cc.RegisterResponse) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Node.IP)
	}
	slices.Sort(out)
	return out
}

// Q11: <tag>.tag.<suffix> (and .<network>.) answers the visible nodes with
// that tag, never a hidden one, and only to M5 agents.
func TestDNS5_TagNamesOnlyVisible(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	n.regM5("ci", "ci")
	db1, db2 := n.regM5("db1", "db"), n.regM5("db2", "db", "pg")
	hidden := n.regM5("db3", "db")
	n.reg("m4", "ci")
	for _, target := range []string{"node:db1", "node:db2"} {
		for _, subject := range []string{"node:ci", "node:m4"} {
			must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: subject, Target: target, Ports: []int{5432}, TTL: "1h"}))
		}
	}
	m := n.netmap("ci")
	want := sortedIPs(db1, db2)
	for _, name := range []string{"db.tag.mesh", "db.tag.lab.mesh"} {
		if got := aOf(m, name); !slices.Equal(got, want) {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if got := aOf(m, "pg.tag.mesh"); !slices.Equal(got, []string{db2.Node.IP}) {
		t.Fatalf("pg.tag.mesh = %q", got)
	}
	// Self is in its own zone, so are its tags.
	if got := aOf(m, "ci.tag.mesh"); !slices.Equal(got, []string{n.nodes["ci"].Node.IP}) {
		t.Fatalf("ci.tag.mesh = %q", got)
	}
	for _, r := range dnsRecords(m) {
		if strings.Contains(r, " "+hidden.Node.IP) || strings.Contains(r, "db3") {
			t.Fatalf("ci's zone reveals the hidden db3: %q", r)
		}
	}
	// db3 sees nobody (grants, no grant to or from it): only itself.
	if got := aOf(n.netmap("db3"), "db.tag.mesh"); !slices.Equal(got, []string{hidden.Node.IP}) {
		t.Fatalf("db3's db.tag.mesh = %q", got)
	}
	// An M4 agent gets the M4 zone: no tag names at all.
	for _, r := range dnsRecords(n.netmap("m4")) {
		if strings.Contains(r, ".tag.") {
			t.Fatalf("M4 node got a tag name: %q", r)
		}
	}
}

// Revoking the grant takes the node out of the tag name.
func TestDNS5_TagNamesFollowVisibility(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	n.regM5("ci", "ci")
	db := n.regM5("db", "db")
	a := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	if got := aOf(n.netmap("ci"), "db.tag.mesh"); !slices.Equal(got, []string{db.Node.IP}) {
		t.Fatalf("with the grant: %q", got)
	}
	if err := e.admin.RevokeAccess(ctx, "lab", a.ID); err != nil {
		t.Fatal(err)
	}
	if got := aOf(n.netmap("ci"), "db.tag.mesh"); len(got) != 0 {
		t.Fatalf("after revoking: %q", got)
	}
}

// At most 32 addresses per tag name: the lowest IPs (the agent shuffles).
func TestDNS5_TagNamesMax32(t *testing.T) {
	e := newEnv(t)
	n := dnsNewNet(e, "lab", "open")
	n.regM5("app")
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(context.Background(), "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"db"}}))
	var all []netip.Addr
	for i := range 40 {
		r := must[*cc.RegisterResponse](t)(e.client(k.Key).Register(context.Background(), cc.RegisterRequest{
			PublicKey: wgKey(t), Name: "db" + strconv.Itoa(i)}))
		all = append(all, netip.MustParseAddr(r.Node.IP))
	}
	slices.SortFunc(all, netip.Addr.Compare)
	var want []string
	for _, a := range all[:32] {
		want = append(want, a.String())
	}
	slices.Sort(want)
	if got := aOf(n.netmap("app"), "db.tag.mesh"); !slices.Equal(got, want) {
		t.Fatalf("got %d %q\nwant the 32 lowest %q", len(got), got, want)
	}
}

// tag_names on by default, search off (Q10, Q11); PUT changes them, GET
// shows them, absent = unchanged, and the map follows.
func TestDNS5_Flags(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "open")
	n.regM5("app")
	n.regM5("db", "db")
	n.reg("m4")
	cfg := must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab"))
	if cfg.Search == nil || *cfg.Search || cfg.TagNames == nil || !*cfg.TagNames {
		t.Fatalf("defaults: %+v", cfg)
	}
	m := n.netmap("app")
	if m.DNS.Search != nil || len(aOf(m, "db.tag.mesh")) != 1 {
		t.Fatalf("default map: search %q, db.tag %q", m.DNS.Search, aOf(m, "db.tag.mesh"))
	}
	v := m.Version

	cfg = n.flags(ptr(true), nil)
	if !*cfg.Search || !*cfg.TagNames {
		t.Fatalf("search on: %+v", cfg)
	}
	m = n.netmap("app")
	if !slices.Equal(m.DNS.Search, []string{"mesh"}) || m.Version == v {
		t.Fatalf("search on: %q (version %d → %d)", m.DNS.Search, v, m.Version)
	}
	if mm := n.netmap("m4"); mm.DNS.Search != nil {
		t.Fatalf("M4 node got search %q", mm.DNS.Search)
	}

	cfg = n.flags(nil, ptr(false))
	if !*cfg.Search || *cfg.TagNames {
		t.Fatalf("tag names off: %+v", cfg)
	}
	if got := aOf(n.netmap("app"), "db.tag.mesh"); len(got) != 0 {
		t.Fatalf("tag names off: %q", got)
	}
	// An aliases-only PUT (relnet dns add) keeps the switches.
	must[*cc.DNSConfig](t)(n.put("pg=db"))
	cfg = must[*cc.DNSConfig](t)(e.admin.GetDNS(ctx, "lab"))
	if !*cfg.Search || *cfg.TagNames || len(cfg.Aliases) != 1 {
		t.Fatalf("after an aliases-only PUT: %+v", cfg)
	}
	// The same switches again: no new map version.
	v = n.netmap("app").Version
	n.flags(ptr(true), ptr(false))
	if n.netmap("app").Version != v {
		t.Fatal("an unchanged PUT bumped the map")
	}
}

// A network called "tag" from before M5 gets no tag names: there
// <node>.tag.<suffix> is one of its nodes.
func TestDNS5_LegacyNetworkNamedTag(t *testing.T) {
	e := newEnv(t)
	n := dnsNewNet(e, "lab", "open")
	db := n.regM5("db", "db")
	if _, err := e.db.Exec(`UPDATE networks SET name = 'tag' WHERE name = 'lab'`); err != nil {
		t.Fatal(err)
	}
	m := n.netmap("db")
	if got := aOf(m, "db.tag.mesh"); !slices.Equal(got, []string{db.Node.IP}) {
		t.Fatalf("db.tag.mesh = %q (the node's own name, once)", got)
	}
	for _, r := range dnsRecords(m) {
		if strings.HasPrefix(r, "db.tag.tag.mesh") {
			t.Fatalf("tag name in a network called tag: %q", r)
		}
	}
	// Nor does a grant's address name one.
	a := must[*cc.Access](t)(e.admin.CreateAccess(context.Background(), "tag", cc.AccessCreate{Subject: "agent:bot", Target: "tag:db", Ports: []int{22}}))
	if a.Address != nil {
		t.Fatalf("tag access address in a network called tag: %q", *a.Address)
	}
	// Since M5 no new network may be called tag.
	_, err := e.admin.CreateNetwork(context.Background(), "tag")
	wantCode(t, err, "validation_failed")
}

// Q11: Access.address of a tag: target is <tag>.tag.<suffix>[:port] while
// the network serves tag names.
func TestDNS5_AccessAddressOfTag(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	n.reg("db", "db")
	one := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "tag:db", Ports: []int{5432}, TTL: "1h"}))
	if one.Address == nil || *one.Address != "db.tag.mesh:5432" {
		t.Fatalf("one port: %v", one.Address)
	}
	two := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432, 22}, TTL: "1h"}))
	if two.Address == nil || *two.Address != "db.tag.mesh" {
		t.Fatalf("two ports: %v", two.Address)
	}
	n.flags(nil, ptr(false))
	if got := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", one.ID)); got.Address != nil {
		t.Fatalf("tag names off: %q", *got.Address)
	}
}

// putACL stores doc (JSON) as the network's ACL.
func (n *dnsNet) putACL(doc string) {
	n.e.t.Helper()
	a := must[*cc.ACL](n.e.t)(n.e.admin.PutACL(context.Background(), n.name, []byte(doc), 0))
	if strings.Contains(doc, `"hosts"`) && !strings.Contains(string(a.Document), `"hosts"`) {
		n.e.t.Fatal("the stored ACL lost its hosts")
	}
}

// Q18: an ACL host is a name like an alias: a node cannot take it.
func TestDNS5_HostNameTaken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	n.putACL(`{"hosts": {"host:billing-db": "10.20.0.5/32"}}`)
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	_, err := e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "billing-db"})
	wantCode(t, err, "name_taken")
	r := n.reg("web")
	_, err = e.admin.UpdateNode(ctx, "lab", r.Node.ID, cc.NodeUpdate{Name: ptr("billing-db")})
	wantCode(t, err, "name_taken")
}

// Q18: <host>.<suffix> for a single-address ACL host, only in the zone of
// a node that reaches it through an approved route (a rule naming the
// host, or one whose prefix covers its address); never a host behind a
// wider prefix, never someone who cannot reach it.
func TestDNS5_HostNamesOnlyReachable(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := dnsNewNet(e, "lab", "grants")
	router := n.regM5("router", "router")
	n.regM5("ci", "ci")
	n.regM5("other")
	n.reg("m4", "ci")
	must[*cc.Node](t)(e.client(router.NodeKey).PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{"10.20.0.0/24"}}))
	must[*cc.Node](t)(e.admin.ApproveRoutes(ctx, "lab", router.Node.ID, cc.RoutesApproval{Approved: []string{"10.20.0.0/24"}}))
	n.putACL(`{"hosts": {"host:billing-db": "10.20.0.5/32", "host:office": "10.20.0.0/24", "host:old-db": "10.20.0.6/32",
		"host:hr-db": "10.30.0.6/32"},
		"rules": [{"src": ["tag:ci"], "dst": ["host:billing-db", "host:office"], "ports": [5432]}]}`)
	m := n.netmap("ci")
	routed := false
	for _, p := range m.Peers {
		routed = routed || len(p.Routes) > 0
	}
	if !routed {
		t.Fatal("ci got no Peer.routes")
	}
	// billing-db is named by the rule; old-db is not, but ci reaches its
	// address through host:office (port 5432), so it may know its name.
	for _, name := range []string{"billing-db.mesh", "billing-db.lab.mesh"} {
		if got := aOf(m, name); !slices.Equal(got, []string{"10.20.0.5"}) {
			t.Fatalf("ci: %s = %q", name, got)
		}
	}
	if got := aOf(m, "old-db.mesh"); !slices.Equal(got, []string{"10.20.0.6"}) {
		t.Fatalf("ci: old-db.mesh = %q", got)
	}
	for _, r := range dnsRecords(m) {
		if strings.HasPrefix(r, "office.") || strings.HasPrefix(r, "hr-db.") {
			t.Fatalf("ci: %q (a /24 host, or a /32 that ci cannot reach)", r)
		}
	}
	for _, who := range []string{"other", "router", "m4"} {
		for _, r := range dnsRecords(n.netmap(who)) {
			if strings.HasPrefix(r, "billing-db.") || strings.HasPrefix(r, "old-db.") {
				t.Fatalf("%s reaches no host, yet %q", who, r)
			}
		}
	}
	// A grant to the host: Access.address is its name.
	a := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:other", Target: "host:billing-db", Ports: []int{5432}, TTL: "1h"}))
	if a.Address == nil || *a.Address != "billing-db.mesh:5432" {
		t.Fatalf("host access address %v", a.Address)
	}
	if got := aOf(n.netmap("other"), "billing-db.mesh"); !slices.Equal(got, []string{"10.20.0.5"}) {
		t.Fatalf("other with the grant: %q", got)
	}
}
