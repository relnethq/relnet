package control_test

// M7 stream A: site-to-site and source IP in the control (PROTOCOL-M7 "IP
// real de origen", "Site-to-site"): the ACL regime (A1), the maps (A2),
// snat_routes, NodeRoutes.snat and access/check (A3).

import (
	"context"
	"slices"
	"testing"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// regA7 registers name as an M7 agent (every capability), reporting
// snat_routes when snat is not nil.
func (n *m4net) regA7(name string, snat *bool, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: agent.Capabilities, AgentVersion: "v0.7.0", SNATRoutes: snat}))
	n.nodes[name] = r
	return r
}

func boolp(b bool) *bool { return &b }

// setSNAT is router name's PATCH /v1/self snat_routes.
func (n *m4net) setSNAT(name string, snat *bool) {
	n.e.t.Helper()
	must[*cc.Node](n.e.t)(n.e.client(n.nodes[name].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{SNATRoutes: snat}))
}

// a7Net: r1 routes office A 10.1.0.0/24 with LAN ingress, r2 office B
// 10.2.0.0/24 (and is an exit node); logs and laptop are M7 nodes.
func a7Net(t *testing.T, e *env, snat1, snat2 *bool) *m4net {
	t.Helper()
	n := rtNet(t, e, "grants")
	n.regA7("r1", snat1, "router")
	n.regA7("r2", snat2, "router")
	n.regA7("logs", nil, "syslog")
	n.regA7("laptop", nil, "laptop")
	n.announce("r1", "10.1.0.0/24")
	n.announce("r2", "10.2.0.0/24", "0.0.0.0/0")
	must[*cc.Node](t)(n.approve("r1", "10.1.0.0/24"))
	must[*cc.Node](t)(n.approve("r2", "10.2.0.0/24", "0.0.0.0/0"))
	must[*cc.Node](t)(n.lanIngress("r1", "10.1.0.0/24"))
	return n
}

const a7ACL = `{"hosts": {"host:oficina-a": "10.1.0.0/24", "host:oficina-b": "10.2.0.0/24", "host:printer": "10.1.0.8/32"},
 "rules": [{"id": "s2s", "src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443]},
           {"id": "syslog", "src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]},
           {"id": "inet", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`

func hasWarnCode(ws []cc.Warning, code string) bool {
	return slices.ContainsFunc(ws, func(w cc.Warning) bool { return w.Code == code })
}

// ---- A1: the ACL ----

// Source and destination of one rule overlapping: 422 lan_overlap on PUT
// and validate; in two rules they do not count.
func TestSITE_ACLLANOverlap(t *testing.T) {
	e := newEnv(t)
	n := a7Net(t, e, nil, nil)
	n.announce("r2", "10.2.0.0/24", "10.1.0.128/25")
	must[*cc.Node](t)(n.approve("r2", "10.2.0.0/24", "10.1.0.128/25"))
	doc := `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.2.0.0/24", "10.1.0.128/25"], "ports": [443]}]}`
	_, err := putACL(t, e, "lab", doc)
	wantCode(t, err, "lan_overlap")
	_, err = e.admin.ValidateACL(context.Background(), "lab", []byte(doc))
	wantCode(t, err, "lan_overlap")
	n.acl(`{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.2.0.0/24"], "ports": [443]},
	                  {"src": ["tag:laptop"], "dst": ["10.1.0.128/25"], "ports": [443]}]}`)
}

// A site-to-site destination follows the regime of LAN sources: served
// now, fine; approved once or in force, a lan_src_unroutable warning;
// inside no approved route, 422 lan_src_unroutable.
func TestSITE_ACLSiteDestinationRegime(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := a7Net(t, e, nil, nil)
	a := must[*cc.ACL](t)(putACL(t, e, "lab", a7ACL))
	if hasWarnCode(a.Warnings, "lan_src_unroutable") {
		t.Fatalf("served destination warned: %+v", a.Warnings)
	}
	_, err := putACL(t, e, "lab", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.9.0.0/24"], "ports": [443]}]}`)
	wantCode(t, err, "lan_src_unroutable")
	// r2 loses the approval of office B: the ACL in force only warns.
	must[*cc.Node](t)(n.approve("r2", "0.0.0.0/0"))
	v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(a7ACL)))
	if !v.Valid || !hasWarnCode(v.Warnings, "lan_src_unroutable") {
		t.Fatalf("validate in force: %+v", v)
	}
	_, err = putACL(t, e, "lab", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.2.0.0/25"], "ports": [443]}]}`)
	wantCode(t, err, "lan_src_unroutable")
	must[*cc.Node](t)(n.approve("r2", "10.2.0.0/24", "0.0.0.0/0"))
	if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(a7ACL))); !v.Valid || hasWarnCode(v.Warnings, "lan_src_unroutable") {
		t.Fatalf("validate served again: %+v", v)
	}
	// R1 = R2: a destination only the source's own router serves.
	n.announce("r1", "10.1.0.0/24", "10.1.1.0/24")
	must[*cc.Node](t)(n.approve("r1", "10.1.0.0/24", "10.1.1.0/24"))
	must[*cc.Node](t)(n.lanIngress("r1", "10.1.0.0/24"))
	_, err = putACL(t, e, "lab", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.1.1.0/24"], "ports": [443]}]}`)
	wantCode(t, err, "lan_src_unroutable")
	// Destinations of the other family or the Internet stay parse errors.
	_, err = putACL(t, e, "lab", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["autogroup:internet"], "all_ports": true}]}`)
	wantCode(t, err, "acl_invalid")
}

// ---- A2: the maps ----

func siteRule(r cc.Rule) bool {
	return slices.Equal(r.SrcLAN, []string{"10.1.0.0/24"}) && slices.Equal(r.Dst, []string{"10.2.0.0/24"}) && slices.Equal(r.Ports, []int{443})
}

// Site-to-site with masquerade: r1 sees r2 with Out{SrcLAN, Dst} and
// site_routes; r2 sees r1 with In{Dst} (an M6 r2 too, which understands
// it); the relay lets them talk; laptop and logs see nothing of it.
func TestSITE_MapsSiteToSite(t *testing.T) {
	e := newEnv(t)
	n := a7Net(t, e, nil, nil)
	n.acl(a7ACL)
	p := m4peer(n.netmap("r1"), "r2")
	if p == nil || !slices.Equal(p.SiteRoutes, []string{"10.2.0.0/24"}) || len(p.ReturnRoutes) != 0 ||
		!hasRule(p.AllowedOut, func(r cc.Rule) bool { return siteRule(r) && !r.KeepSrc }) ||
		slices.Contains(p.AllowedIPs, "10.2.0.0/24") {
		t.Fatalf("r1's r2 %+v", p)
	}
	in := func() *cc.NetMapPeer { return m4peer(n.netmap("r2"), "r1") }
	if q := in(); q == nil || len(q.ReturnRoutes)+len(q.SiteRoutes) != 0 || !hasRule(q.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.Dst, []string{"10.2.0.0/24"}) && slices.Equal(r.Ports, []int{443}) && r.SrcLAN == nil && !r.KeepSrc
	}) {
		t.Fatalf("r2's r1 %+v", q)
	}
	for _, name := range []string{"laptop", "logs"} {
		for _, peer := range n.netmap(name).Peers {
			if len(peer.SiteRoutes)+len(peer.ReturnRoutes) > 0 {
				t.Fatalf("%s's %s %+v", name, peer.Name, peer)
			}
		}
	}
	// r2 as an M6 agent: same In rule, no M7 field.
	must[*cc.Node](t)(e.client(n.nodes["r2"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{Capabilities: m6Caps}))
	if q := in(); q == nil || !hasRule(q.AllowedIn, func(r cc.Rule) bool { return slices.Equal(r.Dst, []string{"10.2.0.0/24"}) && r.SrcLAN == nil }) {
		t.Fatalf("M6 r2's r1 %+v", q)
	}
	// r1 as an M6 agent: it cannot read the rule, so nothing opens.
	must[*cc.Node](t)(e.client(n.nodes["r2"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{Capabilities: agent.Capabilities}))
	must[*cc.Node](t)(e.client(n.nodes["r1"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{Capabilities: m6Caps}))
	if q := in(); q != nil && hasRule(q.AllowedIn, func(r cc.Rule) bool { return len(r.Dst) > 0 }) {
		t.Fatalf("r2 opens to an M6 r1: %+v", q)
	}
	if p := m4peer(n.netmap("r1"), "r2"); p != nil && (len(p.SiteRoutes) > 0 || hasRule(p.AllowedOut, siteRule)) {
		t.Fatalf("M6 r1's r2 %+v", p)
	}
}

// ---- A3: snat_routes, NodeRoutes.snat, access/check ----

// snat_routes is stored as reported (null = not reported) and shown in
// NodeRoutes.snat for subnet routers only; a change bumps the maps and
// emits node.routes_changed, the same value changes nothing.
func TestSITE_SNATRoutesStored(t *testing.T) {
	e := newEnv(t)
	n := a7Net(t, e, boolp(false), nil)
	if s := n.routesOf("r1").SNAT; s == nil || *s {
		t.Fatalf("r1 snat %v", s)
	}
	if s := n.routesOf("r2").SNAT; s != nil {
		t.Fatalf("r2 (not reported) snat %v", *s)
	}
	// Not a subnet router: logs (no routes) and an exit node only.
	n.setSNAT("logs", boolp(false))
	n.regA7("exit", boolp(false), "exit")
	n.announce("exit", "0.0.0.0/0")
	for _, name := range []string{"logs", "exit"} {
		if s := n.routesOf(name).SNAT; s != nil {
			t.Fatalf("%s snat %v", name, *s)
		}
	}
	before, seq := n.netmap("laptop").Version, e.lastSeq()
	n.setSNAT("r1", boolp(false))
	if n.netmap("laptop").Version != before || hasEvent(e, seq, "node.routes_changed") {
		t.Fatal("the same snat_routes bumped or emitted")
	}
	n.setSNAT("r1", boolp(true))
	if n.netmap("laptop").Version == before || !hasEvent(e, seq, "node.routes_changed") {
		t.Fatal("snat_routes change: no bump or no node.routes_changed")
	}
	if s := n.routesOf("r1").SNAT; s == nil || !*s {
		t.Fatalf("r1 snat after true: %v", s)
	}
	// Register with it, before routes: shown once it advertises them.
	n.regA7("r3", boolp(false), "router")
	n.announce("r3", "10.3.0.0/24")
	if s := n.routesOf("r3").SNAT; s == nil || *s {
		t.Fatalf("r3 snat %v", s)
	}
}

// With both routers on snat_routes=false: keep_src and return routes in
// the maps; access/check says through which routers and as whom.
func TestSITE_KeepSrcAndCheck(t *testing.T) {
	e := newEnv(t)
	n := a7Net(t, e, boolp(false), boolp(false))
	n.acl(`{"hosts": {"host:oficina-a": "10.1.0.0/24", "host:oficina-b": "10.2.0.0/24", "host:printer": "10.1.0.8/32"},
	 "rules": [{"id": "s2s", "src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443]},
	           {"id": "syslog", "src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]},
	           {"id": "web", "src": ["tag:laptop"], "dst": ["host:oficina-b", "tag:syslog"], "ports": [443]}]}`)
	if p := m4peer(n.netmap("r1"), "r2"); p == nil || !hasRule(p.AllowedOut, func(r cc.Rule) bool { return siteRule(r) && r.KeepSrc }) {
		t.Fatalf("r1's r2 %+v", p)
	}
	if q := m4peer(n.netmap("r2"), "r1"); q == nil || !slices.Equal(q.ReturnRoutes, []string{"10.1.0.0/24"}) ||
		!hasRule(q.AllowedIn, func(r cc.Rule) bool { return siteRule(r) && r.KeepSrc }) {
		t.Fatalf("r2's r1 %+v", q)
	}
	if q := m4peer(n.netmap("logs"), "r1"); q == nil || !slices.Equal(q.ReturnRoutes, []string{"10.1.0.8/32"}) {
		t.Fatalf("logs's r1 %+v", q)
	}
	ip := func(name string) string { return n.nodes[name].Node.IP }
	for _, c := range []struct {
		from, to string
		port     int
		allowed  bool
		via      []string
		seenAs   string
	}{
		{"10.1.0.7", "10.2.0.5", 443, true, []string{"r1", "r2"}, "10.1.0.7"},
		{"host:oficina-a", "host:oficina-b", 443, true, []string{"r1", "r2"}, "10.1.0.0/24"},
		{"10.1.0.7", "10.2.0.5", 22, false, []string{}, ""},
		{"10.2.0.5", "10.1.0.7", 443, false, []string{}, ""},
		{"host:printer", "logs", 514, true, []string{"r1"}, "10.1.0.8"},
		{"node:laptop", "10.2.0.5", 443, true, []string{"r2"}, ip("laptop")},
		{"node:laptop", "logs", 443, true, []string{}, ip("laptop")},
		{"node:laptop", "logs", 22, false, []string{}, ""},
	} {
		got := n.check(c.from, c.to, c.port)
		seen := ""
		if got.SeenAs != nil {
			seen = *got.SeenAs
		}
		if got.Allowed != c.allowed || !slices.Equal(nonNilStrings(got.ViaRouters), c.via) || seen != c.seenAs {
			t.Errorf("check %s → %s:%d: %+v (seen_as %q)", c.from, c.to, c.port, got, seen)
		}
	}
	// Masquerading routers: the destination sees the router.
	n.setSNAT("r1", boolp(true))
	n.setSNAT("r2", boolp(true))
	for _, c := range []struct{ from, to, seenAs string }{
		{"10.1.0.7", "10.2.0.5", ip("r2")},
		{"host:printer", "logs", ip("r1")},
		{"node:laptop", "10.2.0.5", ip("r2")},
	} {
		port := 443
		if c.to == "logs" {
			port = 514
		}
		if got := n.check(c.from, c.to, port); !got.Allowed || got.SeenAs == nil || *got.SeenAs != c.seenAs {
			t.Errorf("masquerade check %s → %s: %+v", c.from, c.to, got)
		}
	}
	// From a LAN to the Internet is still refused.
	_, err := e.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: "10.1.0.7", To: "autogroup:internet", Port: 443})
	wantCode(t, err, "validation_failed")
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
