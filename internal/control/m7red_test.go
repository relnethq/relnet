package control_test

// M7 contract tests written at F0; red until each stream
// landed, green since the integration (build tag m7red dropped).
// Filter by stream: go test ./internal/control -run 'TestM7Red_<I|A>_'.
// Stream F (dataplane) has no control-side red: its contract is the agent's
// translate (frozen in F0, green) and its own golden and privileged tests.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// ---- helpers ----

// regM7 registers name as an M7 agent (every capability) reporting
// version (and, when snat is not nil, snat_routes).
func (n *m4net) regM7(name, version string, snat *bool, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: agent.Capabilities, AgentVersion: version, OS: "linux/amd64 · Ubuntu 24.04 · 6.8.0-45", SNATRoutes: snat}))
	n.nodes[name] = r
	return r
}

func bptr(b bool) *bool { return &b }

// siteNet: r1 routes the office A 10.1.0.0/24 (with LAN ingress), r2 the
// office B 10.2.0.0/24; both M7 routers reporting snat; logs and laptop
// are M7 nodes.
func siteNet(t *testing.T, e *env, snat1, snat2 bool) *m4net {
	t.Helper()
	n := rtNet(t, e, "grants")
	n.regM7("r1", "v0.7.0", bptr(snat1), "router")
	n.regM7("r2", "v0.7.0", bptr(snat2), "router")
	n.regM7("logs", "v0.7.0", nil, "syslog")
	n.regM7("laptop", "v0.7.0", nil, "laptop")
	n.announce("r1", "10.1.0.0/24")
	n.announce("r2", "10.2.0.0/24", "0.0.0.0/0")
	must[*cc.Node](t)(n.approve("r1", "10.1.0.0/24"))
	must[*cc.Node](t)(n.approve("r2", "10.2.0.0/24", "0.0.0.0/0"))
	must[*cc.Node](t)(e.client(n.nodes["r1"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{LANIngress: []string{"10.1.0.0/24"}}))
	return n
}

const siteACL = `{"hosts": {"host:oficina-a": "10.1.0.0/24", "host:oficina-b": "10.2.0.0/24", "host:printer": "10.1.0.8/32"},
 "rules": [{"id": "s2s", "src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443]},
           {"id": "syslog", "src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]},
           {"id": "inet", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`

// fakeRelease serves a GitHub-like latest release and counts requests.
func fakeRelease(t *testing.T, tag string) (*httptest.Server, *atomic.Int64) {
	var n atomic.Int64
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"r1"`)
		_, _ = w.Write([]byte(`{"tag_name":"` + tag + `","html_url":"https://example.invalid/releases/` + tag + `","draft":false,"prerelease":false}`))
	}))
	t.Cleanup(hs.Close)
	return hs, &n
}

// waitLatest advances the fake clock until GET /v1/server/release knows
// latest (real-time bound: 5 s).
func waitLatest(t *testing.T, e *env, latest string) *cc.Release {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := e.admin.Release(context.Background())
		if err == nil && r.Latest != nil && *r.Latest == latest {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("release never learnt %s: %+v %v", latest, r, err)
		}
		e.clock.Advance(time.Hour + time.Minute)
		time.Sleep(20 * time.Millisecond)
	}
}

// ---- I: inventory ----

// Register and PATCH store agent_version and os (trimmed, without control
// characters); reporting them bumps no map and emits no event.
func TestM7Red_I_RegisterInventory(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	db := n.regM7("db", "v0.6.0", nil, "db")
	n.regM7("ci", "v0.7.0", nil, "ci")
	if v, o := db.Node.AgentVersion, db.Node.OS; v == nil || *v != "v0.6.0" || o == nil || *o != "linux/amd64 · Ubuntu 24.04 · 6.8.0-45" {
		t.Fatalf("register: version %v os %v", v, o)
	}
	before := n.netmap("ci").Version
	seq := e.lastSeq()
	ctx := context.Background()
	got := must[*cc.Node](t)(e.client(db.NodeKey).PatchSelf(ctx, cc.SelfUpdate{AgentVersion: "  v0.7.0\x1b[31m ", OS: "linux/arm64\n · Debian 12"}))
	if v := got.AgentVersion; v == nil || !strings.HasPrefix(*v, "v0.7.0") || strings.ContainsAny(*v, " \x1b") {
		t.Fatalf("version not sanitised: %v", v)
	}
	if o := got.OS; o == nil || strings.ContainsAny(*o, "\n\x1b") || !strings.HasPrefix(*o, "linux/arm64") {
		t.Fatalf("os not sanitised: %q", *o)
	}
	if after := n.netmap("ci").Version; after != before {
		t.Fatalf("inventory bumped the map: %d → %d", before, after)
	}
	if ev := e.events(seq); len(ev) != 0 {
		t.Fatalf("inventory emitted %+v", ev)
	}
	long := strings.Repeat("x", 200)
	got = must[*cc.Node](t)(e.client(db.NodeKey).PatchSelf(ctx, cc.SelfUpdate{AgentVersion: long, OS: long}))
	if len(*got.AgentVersion) > 64 || len(*got.OS) > 128 {
		t.Fatalf("not capped: %d %d", len(*got.AgentVersion), len(*got.OS))
	}
}

// With a release v0.7.0: v0.6.0 is marked, v0.7.0, dev builds and
// non-semver versions are not; the leader asked the release server.
func TestM7Red_I_UpdateAvailable(t *testing.T) {
	hs, reqs := fakeRelease(t, "v0.7.0")
	e := newEnv(t, func(c *control.Config) {
		c.UpdateCheck, c.UpdateCheckURL, c.Version = true, hs.URL+"/repos/x/relnet/releases/latest", "v0.6.0"
	})
	e.run()
	n := rtNet(t, e, "open")
	for name, v := range map[string]string{"old": "v0.6.0", "cur": "v0.7.0", "dev": "dev+1a2b3c4", "m6": "m6", "rc": "v0.7.1-rc1"} {
		n.regM7(name, v, nil)
	}
	r := waitLatest(t, e, "v0.7.0")
	if !r.Enabled || r.Current != "v0.6.0" || !r.UpdateAvailable || r.CheckedAt == nil || r.URL == nil {
		t.Fatalf("release %+v", r)
	}
	for name, want := range map[string]bool{"old": true, "cur": false, "dev": false, "m6": false, "rc": false} {
		if got := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", name)); got.UpdateAvailable != want {
			t.Errorf("%s (%v): update_available %v", name, *got.AgentVersion, got.UpdateAvailable)
		}
	}
	if reqs.Load() == 0 {
		t.Fatal("no request to the release server")
	}
}

// Without -update-check-url: no request ever, release says not configured,
// nothing is marked. With a URL and -update-check=false: no request either.
func TestM7Red_I_NotConfigured(t *testing.T) {
	hs, reqs := fakeRelease(t, "v9.0.0")
	for _, c := range []struct {
		name string
		cfg  func(*control.Config)
		want string
	}{
		{"no url", func(c *control.Config) { c.UpdateCheck = true }, "not configured"},
		{"off", func(c *control.Config) { c.UpdateCheck, c.UpdateCheckURL = false, hs.URL }, "disabled"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, c.cfg)
			e.run()
			n := rtNet(t, e, "open")
			n.regM7("old", "v0.1.0", nil)
			e.clock.Advance(3 * time.Hour)
			time.Sleep(50 * time.Millisecond)
			r := must[*cc.Release](t)(e.admin.Release(context.Background()))
			if r.Enabled || r.Error == nil || !strings.Contains(*r.Error, c.want) || r.Latest != nil || r.UpdateAvailable {
				t.Fatalf("release %+v", r)
			}
			if must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", "old")).UpdateAvailable {
				t.Fatal("marked without a release")
			}
		})
	}
	if reqs.Load() != 0 {
		t.Fatalf("%d requests with the check off", reqs.Load())
	}
}

// managed_by: the SSO owner, else the creator of the auth key, else null
// (a key from before M7).
func TestM7Red_I_ManagedBy(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	n.regM7("ci", "v0.7.0", nil)
	n.regM7("laptop", "v0.7.0", nil)
	n.regM7("old", "v0.6.0", nil)
	n.own("laptop", "bob@example.com")
	if _, err := e.db.Exec(`UPDATE auth_keys SET created_by = NULL WHERE pk = (SELECT auth_key_pk FROM nodes WHERE name = 'old')`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if m := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "ci")).ManagedBy; m == nil || !strings.HasPrefix(*m, "token:tok_") {
		t.Fatalf("ci managed_by %v", m)
	}
	if m := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "laptop")).ManagedBy; m == nil || *m != "user:bob@example.com" {
		t.Fatalf("laptop managed_by %v", m)
	}
	if m := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "old")).ManagedBy; m != nil {
		t.Fatalf("old managed_by %v", *m)
	}
}

// ---- A: site-to-site and source IP ----

// host:oficina-a → host:oficina-b :443: r1 sees r2 with Out{SrcLAN, Dst}
// and site_routes; r2 sees r1 with In{Dst} (masquerade: no src_lan);
// access/check goes through both routers.
func TestM7Red_A_SiteToSiteRule(t *testing.T) {
	e := newEnv(t)
	n := siteNet(t, e, true, true)
	n.acl(siteACL)
	p := m4peer(n.netmap("r1"), "r2")
	if p == nil || !slices.Equal(p.SiteRoutes, []string{"10.2.0.0/24"}) || !slices.ContainsFunc(p.AllowedOut, func(r cc.Rule) bool {
		return slices.Equal(r.SrcLAN, []string{"10.1.0.0/24"}) && slices.Equal(r.Dst, []string{"10.2.0.0/24"}) &&
			slices.Equal(r.Ports, []int{443}) && !r.KeepSrc
	}) {
		t.Fatalf("r1's r2 %+v", p)
	}
	q := m4peer(n.netmap("r2"), "r1")
	if q == nil || !slices.ContainsFunc(q.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.Dst, []string{"10.2.0.0/24"}) && slices.Equal(r.Ports, []int{443}) && r.SrcLAN == nil
	}) || len(q.ReturnRoutes) != 0 {
		t.Fatalf("r2's r1 %+v", q)
	}
	c := n.check("host:oficina-a", "10.2.0.5", 443)
	if !c.Allowed || !slices.Equal(c.ViaRouters, []string{"r1", "r2"}) || c.SeenAs == nil || *c.SeenAs != n.nodes["r2"].Node.IP {
		t.Fatalf("check a → b:443 %+v", c)
	}
	if c := n.check("host:oficina-a", "10.2.0.5", 22); c.Allowed {
		t.Fatalf("check a → b:22 %+v", c)
	}
	if c := n.check("host:oficina-b", "10.1.0.7", 443); c.Allowed {
		t.Fatalf("check b → a %+v", c)
	}
	// Both routers keep the source: r2 gets In{SrcLAN, Dst} and r1 the
	// return route.
	must[*cc.Node](t)(e.client(n.nodes["r2"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{SNATRoutes: bptr(false)}))
	must[*cc.Node](t)(e.client(n.nodes["r1"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{SNATRoutes: bptr(false)}))
	q = m4peer(n.netmap("r2"), "r1")
	if q == nil || !slices.ContainsFunc(q.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.SrcLAN, []string{"10.1.0.0/24"}) && slices.Equal(r.Dst, []string{"10.2.0.0/24"})
	}) || !slices.Equal(q.ReturnRoutes, []string{"10.1.0.0/24"}) {
		t.Fatalf("r2's r1 with the real source %+v", q)
	}
}

// Source and destination LANs that overlap: 422 lan_overlap.
func TestM7Red_A_LANOverlap(t *testing.T) {
	e := newEnv(t)
	n := siteNet(t, e, true, true)
	n.announce("r2", "10.1.0.128/25")
	must[*cc.Node](t)(n.approve("r2", "10.1.0.128/25"))
	_, err := putACL(t, e, "lab", `{"hosts": {"host:a": "10.1.0.0/24", "host:b": "10.1.0.128/25"},
		"rules": [{"src": ["host:a"], "dst": ["host:b"], "ports": [443]}]}`)
	wantCode(t, err, "lan_overlap")
}

// keep_src only with the three requisites (router snat_routes=false, router
// and destination with lan_src); otherwise SNAT exactly as M6.
func TestM7Red_A_KeepSrcNeedsAll(t *testing.T) {
	e := newEnv(t)
	n := siteNet(t, e, false, true)
	n.acl(siteACL)
	keep := func(name string) bool {
		p := m4peer(n.netmap(name), "logs")
		return p != nil && slices.ContainsFunc(p.AllowedOut, func(r cc.Rule) bool { return len(r.SrcLAN) > 0 && r.KeepSrc })
	}
	if !keep("r1") {
		t.Fatalf("r1 (snat_routes=false, lan_src) → logs (lan_src): no keep_src")
	}
	q := m4peer(n.netmap("logs"), "r1")
	if q == nil || !slices.Equal(q.ReturnRoutes, []string{"10.1.0.8/32"}) || !slices.ContainsFunc(q.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.SrcLAN, []string{"10.1.0.8/32"}) && slices.Equal(r.Ports, []int{514})
	}) {
		t.Fatalf("logs's r1 %+v", q)
	}
	ctx := context.Background()
	// logs becomes an M6 agent: SNAT, its map is M6's.
	must[*cc.Node](t)(e.client(n.nodes["logs"].NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: m6Caps}))
	if keep("r1") {
		t.Fatal("keep_src towards a destination without lan_src")
	}
	if q := m4peer(n.netmap("logs"), "r1"); q == nil || len(q.ReturnRoutes) != 0 || !slices.ContainsFunc(q.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.Ports, []int{514}) && r.SrcLAN == nil
	}) {
		t.Fatalf("M6 logs's r1 %+v", q)
	}
	// Back to M7, but r1 masquerades: SNAT.
	must[*cc.Node](t)(e.client(n.nodes["logs"].NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: agent.Capabilities}))
	must[*cc.Node](t)(e.client(n.nodes["r1"].NodeKey).PatchSelf(ctx, cc.SelfUpdate{SNATRoutes: bptr(true)}))
	if keep("r1") {
		t.Fatal("keep_src from a router that masquerades")
	}
}

// snat_routes: stored and shown (NodeRoutes.snat), a change bumps the
// maps; an exit node with snat_routes=false is still an exit node.
func TestM7Red_A_SNATRoutesReported(t *testing.T) {
	e := newEnv(t)
	n := siteNet(t, e, true, false)
	n.acl(siteACL)
	if s := n.routesOf("r2").SNAT; s == nil || *s {
		t.Fatalf("r2 snat %v", s)
	}
	if s := n.routesOf("r1").SNAT; s == nil || !*s {
		t.Fatalf("r1 snat %v", s)
	}
	before := n.netmap("laptop").Version
	must[*cc.Node](t)(e.client(n.nodes["r1"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{SNATRoutes: bptr(false)}))
	if after := n.netmap("laptop").Version; after == before {
		t.Fatal("snat_routes change did not bump the network")
	}
	if p := m4peer(n.netmap("laptop"), "r2"); p == nil || !p.ExitNode {
		t.Fatalf("exit with snat_routes=false: %+v", p)
	}
}
