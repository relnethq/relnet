//go:build m5red

package control_test

// M5 contract tests written at F0, red until each stream
// lands; the integrator drops the build tag when they are all green.
// Filter by stream: go test -tags m5red ./internal/control -run 'TestM5Red_<P|H|R|G|N>_'.
// PostgreSQL-only cases skip without RELNET_TEST_PG.

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

// ---- helpers ----

// m5pair is two control instances on the same PostgreSQL database.
type m5pair struct {
	a, b   *control.Server
	ua, ub string
	admin  *cc.Client
	clk    *fake.Clock
}

func newM5Pair(t *testing.T) *m5pair {
	t.Helper()
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	dsn := pgdbtest.DSN(t)
	p := &m5pair{clk: fake.New(testEpoch)}
	for i := range 2 {
		db, err := control.OpenDB(dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		s := control.New(control.Config{DB: db, Clock: p.clk, Logger: testLogger(t), InstanceID: []string{"a", "b"}[i]})
		srv := httptest.NewServer(s.Handler())
		t.Cleanup(srv.Close)
		hs := srv.URL
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go s.Run(ctx, 50*time.Millisecond)
		if i == 0 {
			p.a, p.ua = s, hs
		} else {
			p.b, p.ub = s, hs
		}
	}
	tok, err := p.a.Bootstrap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p.admin = &cc.Client{BaseURL: p.ua, Token: tok}
	return p
}

// routerNet: network "lab" (grants) with a router (tag:router, routes
// capability) and a client ci (tag:ci, routes capability).
func routerNet(t *testing.T, e *env) *m4net {
	t.Helper()
	n := newM4Net(e, "lab", "grants")
	for _, nd := range []struct{ name, tag string }{{"router", "router"}, {"ci", "ci"}, {"other", ""}} {
		k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(context.Background(), "lab", cc.AuthKeyCreate{Tags: tagsOf(nd.tag)}))
		n.nodes[nd.name] = must[*cc.RegisterResponse](t)(e.client(k.Key).Register(context.Background(), cc.RegisterRequest{
			PublicKey: wgKey(t), Name: nd.name, Capabilities: []string{"routes"}}))
	}
	return n
}

func tagsOf(t string) []string {
	if t == "" {
		return nil
	}
	return []string{t}
}

func (n *m4net) advertise(name string, prefixes ...string) {
	n.e.t.Helper()
	must[*cc.Node](n.e.t)(n.e.client(n.nodes[name].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{AdvertisedRoutes: prefixes}))
}

func (n *m4net) putACLDoc(d *acl.Doc) {
	n.e.t.Helper()
	b, _ := json.Marshal(d)
	must[*cc.ACL](n.e.t)(n.e.admin.PutACL(context.Background(), n.name, b, 0))
}

// ---- P / H: PostgreSQL and several instances ----

// Q3: a single-use key used by 50 concurrent registrations through two
// instances registers exactly one node.
func TestM5Red_H_SingleUseKeyTwoInstances(t *testing.T) {
	p := newM5Pair(t)
	ctx := context.Background()
	must[*cc.Network](t)(p.admin.CreateNetwork(ctx, "lab"))
	k := must[*cc.AuthKey](t)(p.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	var mu sync.Mutex
	ok, other := 0, 0
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := (&cc.Client{BaseURL: []string{p.ua, p.ub}[i%2], Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else if ae, isAE := err.(*cc.Error); !isAE || ae.Code != "auth_key_invalid" {
				other++
			}
		}()
	}
	wg.Wait()
	if ok != 1 || other != 0 {
		t.Fatalf("%d registered, %d unexpected errors", ok, other)
	}
}

// Bus: a change made through instance A wakes a netmap long-poll on B in
// under a second.
func TestM5Red_H_WakeAcrossInstances(t *testing.T) {
	p := newM5Pair(t)
	ctx := context.Background()
	must[*cc.Network](t)(p.admin.CreateNetwork(ctx, "lab"))
	k := must[*cc.AuthKey](t)(p.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	a := must[*cc.RegisterResponse](t)((&cc.Client{BaseURL: p.ua, Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"}))
	onB := &cc.Client{BaseURL: p.ub, Token: a.NodeKey}
	m := must[*cc.NetMap](t)(onB.NetMap(ctx, -1, 0))
	got := make(chan *cc.NetMap, 1)
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		nm, _ := onB.NetMap(pctx, m.Version, 25*time.Second)
		got <- nm
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	must[*cc.RegisterResponse](t)((&cc.Client{BaseURL: p.ua, Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "b"}))
	select {
	case nm := <-got:
		if nm == nil || nm.Version <= m.Version {
			t.Fatalf("long-poll on B returned %+v", nm)
		}
	case <-time.After(time.Second):
		t.Fatalf("long-poll on B not woken %v after the change on A", time.Since(start))
	}
}

// Leader lease: of two instances exactly one is leader, and both list the
// same two instances.
func TestM5Red_H_OneLeader(t *testing.T) {
	p := newM5Pair(t)
	ctx := context.Background()
	var leaders int
	for _, u := range []string{p.ua, p.ub} {
		h, err := (&cc.Client{BaseURL: u}).Health(ctx)
		if err != nil {
			t.Fatalf("healthz %s: %v", u, err)
		}
		if h.Leader {
			leaders++
		}
	}
	if leaders != 1 {
		t.Fatalf("%d leaders", leaders)
	}
	is := must[[]cc.Instance](t)(p.admin.ListInstances(ctx))
	if len(is) != 2 {
		t.Fatalf("instances %+v", is)
	}
}

// SQLite: /healthz answers and there is one instance, the leader.
func TestM5Red_H_SingleInstance(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h, err := (&cc.Client{BaseURL: e.url}).Health(ctx)
	if err != nil || h.Status != "ok" || h.DB != "ok" || !h.Leader {
		t.Fatalf("healthz %+v %v", h, err)
	}
	is, err := e.admin.ListInstances(ctx)
	if err != nil || len(is) != 1 || !is[0].Leader || is[0].Schema != len(control.Migrations) {
		t.Fatalf("instances %+v %v", is, err)
	}
}

// ---- R: routes ----

func TestM5Red_R_PutRoutesNotAdvertised(t *testing.T) {
	e := newEnv(t)
	n := routerNet(t, e)
	n.advertise("router", "10.20.0.0/24")
	_, err := e.admin.ApproveRoutes(context.Background(), "lab", "router", cc.RoutesApproval{Approved: []string{"10.30.0.0/24"}})
	wantCode(t, err, "route_not_advertised")
	_, err = e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{AdvertisedRoutes: []string{"100.64.0.0/24"}})
	wantCode(t, err, "route_invalid")
}

// tag:ci → host:billing-db:5432: ci gets Peer.routes = [10.20.0.5/32] on
// the router; the router gets Rule{dst} in allowed_in; other gets nothing.
func TestM5Red_R_HostRule(t *testing.T) {
	e := newEnv(t)
	n := routerNet(t, e)
	n.advertise("router", "10.20.0.0/24")
	node := must[*cc.Node](t)(e.admin.ApproveRoutes(context.Background(), "lab", "router", cc.RoutesApproval{Approved: []string{"10.20.0.0/24"}}))
	if !slices.Equal(node.Routes.Primary, []string{"10.20.0.0/24"}) {
		t.Fatalf("router routes %+v", node.Routes)
	}
	n.putACLDoc(&acl.Doc{
		Hosts: map[string]string{"host:billing-db": "10.20.0.5/32"},
		Rules: []acl.Rule{{Src: []string{"tag:ci"}, Dst: []string{"host:billing-db"}, Ports: []int{5432}}},
	})
	p := m4peer(n.netmap("ci"), "router")
	if p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) || !slices.Contains(p.AllowedIPs, "10.20.0.5/32") {
		t.Fatalf("ci's router peer %+v", p)
	}
	rp := m4peer(n.netmap("router"), "ci")
	if rp == nil || !slices.ContainsFunc(rp.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.Dst, []string{"10.20.0.5/32"}) && slices.Equal(r.Ports, []int{5432})
	}) {
		t.Fatalf("router's ci peer %+v", rp)
	}
	if op := m4peer(n.netmap("other"), "router"); op != nil && len(op.Routes) > 0 {
		t.Fatalf("other sees routes %v", op.Routes)
	}
}

// auto_approvers approves by tag, never by user.
func TestM5Red_R_AutoApprovers(t *testing.T) {
	e := newEnv(t)
	n := routerNet(t, e)
	n.putACLDoc(&acl.Doc{AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{"10.20.0.0/16": {"tag:router"}}}})
	n.advertise("router", "10.20.0.0/24")
	n.advertise("other", "10.20.1.0/24")
	if r := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", "router")).Routes; !slices.Equal(r.Approved, []string{"10.20.0.0/24"}) {
		t.Fatalf("router not auto-approved: %+v", r)
	}
	if r := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", "other")).Routes; len(r.Approved) != 0 {
		t.Fatalf("untagged node auto-approved: %+v", r)
	}
	b, _ := json.Marshal(&acl.Doc{AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{"10.20.0.0/16": {"user:a@x.com"}}}})
	_, err := e.admin.PutACL(context.Background(), "lab", b, 0)
	wantCode(t, err, "acl_invalid")
}

// A second router takes the prefix over when the primary stops being seen.
func TestM5Red_R_Failover(t *testing.T) {
	e := newEnv(t)
	n := routerNet(t, e)
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(context.Background(), "lab", cc.AuthKeyCreate{Tags: []string{"router"}}))
	n.nodes["router2"] = must[*cc.RegisterResponse](t)(e.client(k.Key).Register(context.Background(), cc.RegisterRequest{
		PublicKey: wgKey(t), Name: "router2", Capabilities: []string{"routes"}}))
	for _, r := range []string{"router", "router2"} {
		n.advertise(r, "10.20.0.0/24")
		must[*cc.Node](t)(e.admin.ApproveRoutes(context.Background(), "lab", r, cc.RoutesApproval{Approved: []string{"10.20.0.0/24"}}))
	}
	if r := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", "router")).Routes; !slices.Equal(r.Primary, []string{"10.20.0.0/24"}) {
		t.Fatalf("first router not primary: %+v", r)
	}
	for range 4 { // router2 keeps polling, router goes silent
		e.clock.Advance(10 * time.Second)
		must[*cc.NetMap](t)(e.client(n.nodes["router2"].NodeKey).NetMap(context.Background(), -1, 0))
		e.sweep()
	}
	if r := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", "router2")).Routes; !slices.Equal(r.Primary, []string{"10.20.0.0/24"}) {
		t.Fatalf("no failover to router2: %+v", r)
	}
}

// ---- G: identity provider groups ----

// The groups claim is stored on sign-in; idp:<g> in an ACL group gives the
// group's people its rules; leaving the provider group takes them away.
func TestM5Red_G_IdPGroups(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	s.idp.SetUser("admin@x.com", "sub-admin", true, "dba-team")
	st, verifier := s.startAdmin("cli-state")
	resp, _ := get(t, s.browser(nil), st.URL)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("browser stopped at %d %s", resp.StatusCode, loc)
	}
	u := must[*cc.User](t)(s.admin.GetUser(ctx, must[*cc.LoginTokenResult](t)(
		s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier})).User.ID))
	if !slices.Equal(u.Groups, []string{"dba-team"}) || u.GroupsUpdatedAt == nil {
		t.Fatalf("user groups %q at %v", u.Groups, u.GroupsUpdatedAt)
	}
	d := acl.Resolve(&acl.Doc{Groups: map[string][]string{"group:dbas": {"idp:dba-team"}}},
		func(g string) []string { return map[string][]string{"dba-team": {"user:admin@x.com"}}[g] })
	if !slices.Equal(d.Groups["group:dbas"], []string{"user:admin@x.com"}) {
		t.Fatalf("Resolve: %v", d.Groups)
	}
}

// ---- N: short names and tag DNS ----

func TestM5Red_N_TagNamesAndSearch(t *testing.T) {
	e := newEnv(t)
	n := newM4Net(e, "lab", "open")
	n.reg("db1", "db")
	n.reg("db2", "db")
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(context.Background(), "lab", cc.AuthKeyCreate{}))
	n.nodes["app"] = must[*cc.RegisterResponse](t)(e.client(k.Key).Register(context.Background(), cc.RegisterRequest{
		PublicKey: wgKey(t), Name: "app", Capabilities: []string{"routes"}}))
	on := true
	must[*cc.DNSConfig](t)(e.admin.PutDNS(context.Background(), "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Search: &on}))
	m := n.netmap("app")
	if m.DNS == nil || !slices.Equal(m.DNS.Search, []string{"mesh"}) {
		t.Fatalf("dns.search %+v", m.DNS)
	}
	var as []string
	for _, r := range m.DNS.Records {
		if r.Name == "db.tag.mesh" && r.Type == "A" {
			as = append(as, r.Value)
		}
	}
	if len(as) != 2 {
		t.Fatalf("db.tag.mesh A records %q", as)
	}
	for _, a := range as {
		if !netip.MustParsePrefix("100.64.0.0/10").Contains(netip.MustParseAddr(a)) {
			t.Fatalf("A %s", a)
		}
	}
}
