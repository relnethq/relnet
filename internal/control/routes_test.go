package control_test

// M5 stream R (R3): subnet routes and exit nodes on the control.
// Every security check has its negative test: route hijack, unapproved
// routes, ACL bypass, the capability gate.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// rtNet is a network for route tests: nodes registered with or without the
// "routes" capability.
func rtNet(t *testing.T, e *env, policy string) *m4net {
	t.Helper()
	return newM4Net(e, "lab", policy)
}

// regRT registers name with the "routes" capability (an M5 agent).
func (n *m4net) regRT(name string, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: []string{"routes"}}))
	n.nodes[name] = r
	return r
}

// announce makes name advertise exactly prefixes (PATCH /v1/self).
func (n *m4net) announce(name string, prefixes ...string) {
	n.e.t.Helper()
	if prefixes == nil {
		prefixes = []string{}
	}
	must[*cc.Node](n.e.t)(n.e.client(n.nodes[name].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{AdvertisedRoutes: prefixes}))
}

func (n *m4net) id(name string) string { return n.nodes[name].Node.ID }

func (n *m4net) routesOf(name string) cc.NodeRoutes {
	n.e.t.Helper()
	return must[*cc.Node](n.e.t)(n.e.admin.GetNode(context.Background(), n.name, n.id(name))).Routes
}

func (n *m4net) approve(name string, prefixes ...string) (*cc.Node, error) {
	return n.e.admin.ApproveRoutes(context.Background(), n.name, n.id(name), cc.RoutesApproval{Approved: prefixes})
}

func (n *m4net) acl(doc string) {
	n.e.t.Helper()
	must[*cc.ACL](n.e.t)(putACL(n.e.t, n.e, n.name, doc))
}

// poll is a router's long-poll (it keeps the router alive).
func (n *m4net) poll(name string) { n.netmap(name) }

func (n *m4net) check(from, to string, port int) *cc.AccessCheckResult {
	n.e.t.Helper()
	return must[*cc.AccessCheckResult](n.e.t)(n.e.admin.CheckAccess(context.Background(), n.name, cc.AccessCheck{From: from, To: to, Port: port}))
}

const hostACL = `{"hosts": {"host:billing-db": "10.20.0.5/32"},
 "rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["host:billing-db"], "ports": [5432]}]}`

func TestRT_AdvertiseValidation(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.reg("m4", "router") // no capability
	ctx := context.Background()
	self := e.client(n.nodes["router"].NodeKey)
	for _, bad := range [][]string{
		{"100.64.0.0/24"}, {"100.64.0.0/10"}, {"64.0.0.0/2"}, {"127.0.0.0/8"}, {"169.254.0.0/16"}, {"224.0.0.0/4"},
		{"10.20.0.1/24"}, {"fd00::/64"}, {"10.20.0.0"}, {"nonsense"}, {"10.0.0.0/8", "100.100.0.0/16"},
		func() []string {
			var many []string
			for i := range 65 {
				many = append(many, fmt.Sprintf("10.%d.0.0/24", i))
			}
			return many
		}(),
	} {
		_, err := self.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: bad})
		wantCode(t, err, "route_invalid")
	}
	if r := n.routesOf("router"); len(r.Advertised) != 0 {
		t.Fatalf("a rejected advertisement left %v", r.Advertised)
	}
	// Without the capability (an M4 agent, or one that hides it) nothing
	// is advertised.
	_, err := e.client(n.nodes["m4"].NodeKey).PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{"10.20.0.0/24"}})
	wantCode(t, err, "route_invalid")
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	_, err = e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), AdvertisedRoutes: []string{"10.20.0.0/24"}})
	wantCode(t, err, "route_invalid")
	// An identity (join key) never routes.
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:router", Ports: []int{22}}))
	_, err = e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Capabilities: []string{"routes"},
		AdvertisedRoutes: []string{"10.20.0.0/24"}})
	wantCode(t, err, "route_invalid")

	// Valid: canonical, deduplicated, sorted; exit node; [] withdraws.
	got := must[*cc.Node](t)(self.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{"192.168.1.0/24", "10.20.0.0/24", "0.0.0.0/0", "10.20.0.0/24"}}))
	if !slices.Equal(got.Routes.Advertised, []string{"0.0.0.0/0", "10.20.0.0/24", "192.168.1.0/24"}) || len(got.Routes.Approved) != 0 {
		t.Fatalf("advertised %+v", got.Routes)
	}
	got = must[*cc.Node](t)(self.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{}}))
	if len(got.Routes.Advertised) != 0 {
		t.Fatalf("withdraw %+v", got.Routes)
	}
	reg := must[*cc.RegisterResponse](t)(e.client(must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})).Key).Register(ctx,
		cc.RegisterRequest{PublicKey: wgKey(t), Name: "r2", Capabilities: []string{"routes"}, AdvertisedRoutes: []string{"10.30.0.0/16"}}))
	if !slices.Equal(reg.Node.Routes.Advertised, []string{"10.30.0.0/16"}) {
		t.Fatalf("register advertised %+v", reg.Node.Routes)
	}
}

// Unapproved routes never reach anyone, whatever the ACL says.
func TestRT_UnapprovedRouteIsNotRouted(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.regRT("ci", "ci")
	n.acl(hostACL)
	n.announce("router", "10.20.0.0/24")
	if p := m4peer(n.netmap("ci"), "router"); p != nil {
		t.Fatalf("ci sees an unapproved router: %+v", p)
	}
	if p := m4peer(n.netmap("router"), "ci"); p != nil {
		t.Fatalf("the router accepts ci for an unapproved route: %+v", p)
	}
	if r := n.check("node:ci", "host:billing-db", 5432); r.Allowed || r.Via != nil {
		t.Fatalf("check %+v", r)
	}
	// Approved: now it is.
	if node := must[*cc.Node](t)(n.approve("router", "10.20.0.0/24")); !slices.Equal(node.Routes.Primary, []string{"10.20.0.0/24"}) {
		t.Fatalf("approve %+v", node.Routes)
	}
	if p := m4peer(n.netmap("ci"), "router"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) {
		t.Fatalf("after approval %+v", p)
	}
	// Taken back: gone again.
	must[*cc.Node](t)(n.approve("router"))
	if p := m4peer(n.netmap("ci"), "router"); p != nil {
		t.Fatalf("after unapproval %+v", p)
	}
}

// Route hijack: a second node advertising the same prefix does not take
// it, auto_approvers do not approve it without the tag, and approved it
// waits as a standby while the primary lives (no going back either).
func TestRT_RouteHijack(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.regRT("evil", "web")
	n.regRT("ci", "ci")
	n.acl(`{"hosts": {"host:billing-db": "10.20.0.5/32"},
	 "auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router"]}},
	 "rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["host:billing-db"], "ports": [5432]}]}`)
	n.announce("router", "10.20.0.0/24")
	n.announce("evil", "10.20.0.0/24", "10.20.0.5/32") // same prefix, and a more specific one
	if r := n.routesOf("evil"); len(r.Approved) != 0 {
		t.Fatalf("auto-approved without the tag: %+v", r)
	}
	if p := m4peer(n.netmap("ci"), "evil"); p != nil {
		t.Fatalf("ci routes through evil: %+v", p)
	}
	if r := n.check("node:ci", "10.20.0.5", 5432); !r.Allowed || r.Via == nil || *r.Via != "router" {
		t.Fatalf("check %+v", r)
	}
	// An admin approves evil's /24 (not the /32): router stays primary.
	must[*cc.Node](t)(n.approve("evil", "10.20.0.0/24"))
	if r := n.routesOf("evil"); len(r.Primary) != 0 {
		t.Fatalf("standby became primary: %+v", r)
	}
	if p := m4peer(n.netmap("ci"), "router"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) {
		t.Fatalf("ci %+v", p)
	}
	// A more specific approved prefix does win: that is what approving means.
	must[*cc.Node](t)(n.approve("evil", "10.20.0.0/24", "10.20.0.5/32"))
	if p := m4peer(n.netmap("ci"), "evil"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) {
		t.Fatalf("most specific approved prefix: %+v", p)
	}
	if p := m4peer(n.netmap("ci"), "router"); p != nil {
		t.Fatalf("two routers for one prefix: %+v", p)
	}
}

func TestRT_PutRoutes(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.announce("router", "10.20.0.0/24", "0.0.0.0/0")
	_, err := n.approve("router", "10.30.0.0/24")
	wantCode(t, err, "route_not_advertised")
	_, err = n.approve("router", "10.20.0.0/24", "10.20.0.1/24")
	wantCode(t, err, "route_not_advertised")
	_, err = e.admin.ApproveRoutes(context.Background(), "lab", "node_nope", cc.RoutesApproval{Approved: []string{}})
	wantCode(t, err, "not_found")
	var raw map[string]any
	_, err = e.admin.Do(context.Background(), "PUT", "/v1/networks/lab/nodes/"+n.id("router")+"/routes", map[string]any{}, &raw, nil)
	wantCode(t, err, "validation_failed")

	seq := e.lastSeq()
	node := must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	if !slices.Equal(node.Routes.Approved, []string{"10.20.0.0/24"}) || !slices.Equal(node.Routes.Primary, []string{"10.20.0.0/24"}) {
		t.Fatalf("%+v", node.Routes)
	}
	evs := e.events(seq)
	if len(evs) != 1 || evs[0].Type != "node.routes_changed" || evs[0].Data["reason"] != "approved" {
		t.Fatalf("events %+v", evs)
	}
	// Idempotent: same set, no event, no bump; by name works too.
	v := n.netmap("router").Version
	seq = e.lastSeq()
	must[*cc.Node](t)(e.admin.ApproveRoutes(context.Background(), "lab", "router", cc.RoutesApproval{Approved: []string{"10.20.0.0/24"}}))
	if len(e.events(seq)) != 0 || n.netmap("router").Version != v {
		t.Fatal("an identical PUT changed something")
	}
	list := must[[]cc.Route](t)(e.admin.ListRoutes(context.Background(), "lab"))
	if len(list) != 2 || list[0].Prefix != "0.0.0.0/0" || list[0].Approved || !list[0].ExitNode ||
		list[1].Prefix != "10.20.0.0/24" || !list[1].Approved || !list[1].Primary || !list[1].Online ||
		list[1].ApprovedBy == nil || !regexp.MustCompile(`^token:`).MatchString(*list[1].ApprovedBy) {
		t.Fatalf("list %+v", list)
	}
	// A network token of another network cannot touch them.
	must[*cc.Network](t)(e.admin.CreateNetwork(context.Background(), "other"))
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(context.Background(), "POST", "/v1/api-tokens", map[string]string{"network": "other"}, &tok, nil))
	_, err = e.client(tok.Token).ApproveRoutes(context.Background(), "lab", n.id("router"), cc.RoutesApproval{Approved: []string{}})
	wantCode(t, err, "not_found")
	_, err = e.client(tok.Token).ListRoutes(context.Background(), "lab")
	wantCode(t, err, "not_found")
	// A node key is not an admin.
	_, err = e.client(n.nodes["router"].NodeKey).ApproveRoutes(context.Background(), "lab", n.id("router"), cc.RoutesApproval{Approved: []string{"0.0.0.0/0"}})
	if err == nil {
		t.Fatal("a node approved its own routes")
	}
}

// tag:ci → host:billing-db:5432 (the PLAN's case), with IDs.
func TestRT_HostRuleEndToEnd(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.regRT("ci", "ci")
	n.regRT("other")
	n.announce("router", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	n.acl(hostACL)
	p := m4peer(n.netmap("ci"), "router")
	if p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) || !slices.Contains(p.AllowedIPs, "10.20.0.5/32") ||
		len(p.AllowedOut) != 1 || !slices.Equal(p.AllowedOut[0].Dst, []string{"10.20.0.5/32"}) {
		t.Fatalf("ci's router %+v", p)
	}
	rp := m4peer(n.netmap("router"), "ci")
	if rp == nil || len(rp.AllowedIn) != 1 || !slices.Equal(rp.AllowedIn[0].Dst, []string{"10.20.0.5/32"}) ||
		!slices.Equal(rp.AllowedIn[0].Ports, []int{5432}) || len(rp.Routes) != 0 {
		t.Fatalf("router's ci %+v", rp)
	}
	if op := m4peer(n.netmap("other"), "router"); op != nil {
		t.Fatalf("other sees the router %+v", op)
	}
	// access/check: IP, host:, the port, and nobody else.
	for _, c := range []struct {
		from, to string
		port     int
		allowed  bool
	}{
		{"node:ci", "host:billing-db", 5432, true},
		{"node:ci", "10.20.0.5", 5432, true},
		{"node:ci", "10.20.0.5", 22, false},
		{"node:ci", "10.20.0.6", 5432, false},
		{"node:other", "10.20.0.5", 5432, false},
		{"node:router", "10.20.0.5", 5432, false},
		{"node:ci", "autogroup:internet", 443, false},
	} {
		r := n.check(c.from, c.to, c.port)
		if r.Allowed != c.allowed || (r.Via != nil) != c.allowed {
			t.Errorf("check %s → %s:%d = %+v", c.from, c.to, c.port, r)
		} else if c.allowed && (*r.Via != "router" || r.Reason != "acl" || !slices.Equal(r.ACLRules, []string{"v1:ci-db"})) {
			t.Errorf("check %s → %s:%d = %+v", c.from, c.to, c.port, r)
		}
	}
	// A node's mesh IP is that node.
	if r := n.check("node:ci", n.nodes["router"].Node.IP, 22); r.Allowed || r.Via != nil || r.Reason != "no_grant" {
		t.Fatalf("mesh IP %+v", r)
	}
	_, err := e.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: "node:ci", To: "host:nope", Port: 1})
	wantCode(t, err, "validation_failed")
	_, err = e.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: "node:ci", To: "10.20.0.0/24", Port: 1})
	wantCode(t, err, "validation_failed")
	_, err = e.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: "node:ci", To: "127.0.0.1", Port: 1})
	wantCode(t, err, "validation_failed")
}

// auto_approvers approve by tag only, at advertisement and when the ACL
// changes; they take back what they no longer approve; an admin cannot
// take back what they approve (409).
func TestRT_AutoApprovers(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.regRT("other")
	n.acl(`{"auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router"]}, "exit_node": ["tag:router"]}}`)
	n.announce("router", "10.20.0.0/24", "10.30.0.0/24", "0.0.0.0/0")
	n.announce("other", "10.20.1.0/24", "0.0.0.0/0")
	if r := n.routesOf("router"); !slices.Equal(r.Approved, []string{"0.0.0.0/0", "10.20.0.0/24"}) {
		t.Fatalf("router %+v", r)
	}
	if r := n.routesOf("other"); len(r.Approved) != 0 {
		t.Fatalf("untagged node auto-approved: %+v", r)
	}
	list := must[[]cc.Route](t)(e.admin.ListRoutes(context.Background(), "lab"))
	for _, r := range list {
		if r.Node == "router" && r.Approved && (r.ApprovedBy == nil || *r.ApprovedBy != "auto:tag:router") {
			t.Fatalf("approved_by %+v", r)
		}
	}
	_, err := n.approve("router", "0.0.0.0/0")
	wantCode(t, err, "conflict")
	// user:/group: approvers are refused.
	for _, doc := range []string{
		`{"auto_approvers": {"routes": {"10.20.0.0/16": ["user:a@x.com"]}}}`,
		`{"groups": {"group:g": ["user:a@x.com"]}, "auto_approvers": {"exit_node": ["group:g"]}}`,
		`{"auto_approvers": {"routes": {"10.20.0.0/16": ["*"]}}}`,
	} {
		_, err := putACL(t, e, "lab", doc)
		wantCode(t, err, "acl_invalid")
	}
	// The ACL drops the approver: the sweep takes the auto approvals back
	// (an admin's stay).
	must[*cc.Node](t)(n.approve("router", "0.0.0.0/0", "10.20.0.0/24", "10.30.0.0/24"))
	n.acl(`{"auto_approvers": {"exit_node": ["tag:router"]}}`)
	e.sweep()
	if r := n.routesOf("router"); !slices.Equal(r.Approved, []string{"0.0.0.0/0", "10.30.0.0/24"}) {
		t.Fatalf("after the ACL change %+v", r)
	}
	// And gives them when the ACL grows.
	n.acl(`{"auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router"]}, "exit_node": ["tag:router"]}}`)
	seq := e.lastSeq()
	e.sweep()
	if r := n.routesOf("router"); !slices.Equal(r.Approved, []string{"0.0.0.0/0", "10.20.0.0/24", "10.30.0.0/24"}) {
		t.Fatalf("after the ACL grows %+v", r)
	}
	if evs := e.events(seq); len(evs) != 1 || evs[0].Data["reason"] != "approved" {
		t.Fatalf("events %+v", evs)
	}
	// A sweep with nothing to do changes nothing.
	v := n.netmap("router").Version
	e.sweep()
	if n.netmap("router").Version != v {
		t.Fatal("an idle sweep bumped the map")
	}
}

// The primary fails over when it stops polling, sticks to the new one
// when the old comes back, and hands over at once on leave.
func TestRT_Failover(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	for _, r := range []string{"r1", "r2", "r3"} {
		n.regRT(r, "router")
		n.announce(r, "10.20.0.0/24")
		must[*cc.Node](t)(n.approve(r, "10.20.0.0/24"))
	}
	n.regRT("ci", "ci")
	n.acl(`{"rules": [{"id": "lan", "src": ["tag:ci"], "dst": ["10.20.0.0/24"], "all_ports": true}]}`)
	routers := []string{"r1", "r2", "r3"}
	primary := func() string {
		t.Helper()
		var out []string
		for _, r := range routers {
			if p := n.routesOf(r).Primary; len(p) > 0 {
				out = append(out, r)
			}
		}
		if len(out) > 1 {
			t.Fatalf("two primaries: %v", out)
		}
		if len(out) == 0 {
			return ""
		}
		return out[0]
	}
	via := func() string {
		for _, p := range n.netmap("ci").Peers {
			if len(p.Routes) > 0 {
				return p.Name
			}
		}
		return ""
	}
	if primary() != "r1" || via() != "r1" {
		t.Fatalf("first primary %s via %s", primary(), via())
	}
	// r1 goes silent; r2 and r3 keep polling.
	seq := e.lastSeq()
	for range 3 {
		e.clock.Advance(10 * time.Second)
		n.poll("r2")
		n.poll("r3")
		e.sweep()
	}
	if primary() != "r2" || via() != "r2" {
		t.Fatalf("after r1 died: primary %s via %s", primary(), via())
	}
	var reasons []string
	for _, ev := range e.events(seq) {
		if ev.Type == "node.routes_changed" {
			reasons = append(reasons, ev.Data["node"].(map[string]any)["name"].(string)+":"+ev.Data["reason"].(string))
		}
	}
	if !slices.Equal(reasons, []string{"r1:failover", "r2:failover"}) {
		t.Fatalf("events %v", reasons)
	}
	// r1 comes back: no going back.
	n.poll("r1")
	e.sweep()
	if primary() != "r2" {
		t.Fatalf("went back to %s", primary())
	}
	// r2 leaves: r1 (lowest pk alive) at once, no sweep needed.
	if err := e.client(n.nodes["r2"].NodeKey).Leave(context.Background()); err != nil {
		t.Fatal(err)
	}
	routers = []string{"r1", "r3"}
	if primary() != "r1" || via() != "r1" {
		t.Fatalf("after r2 left: %s via %s", primary(), via())
	}
	// Every router silent: no primary, nobody gets the route.
	for range 3 {
		e.clock.Advance(10 * time.Second)
		n.poll("ci")
		e.sweep()
	}
	if primary() != "" || via() != "" {
		t.Fatalf("dead routers still route: %s via %s", primary(), via())
	}
	// A router that polls again is eligible again.
	n.poll("r3")
	e.sweep()
	if primary() != "r3" {
		t.Fatalf("r3 back: %s", primary())
	}
}

// Exit nodes: no single primary; a client reaches them only with a rule
// naming autogroup:internet.
func TestRT_ExitNodes(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	for _, x := range []string{"exit1", "exit2"} {
		n.regRT(x, "exit")
		n.announce(x, "0.0.0.0/0")
		must[*cc.Node](t)(n.approve(x, "0.0.0.0/0"))
	}
	n.regRT("laptop", "laptop")
	n.regRT("ci", "ci")
	n.acl(`{"rules": [{"id": "web", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`)
	m := n.netmap("laptop")
	for _, x := range []string{"exit1", "exit2"} {
		p := m4peer(m, x)
		if p == nil || !p.ExitNode || len(p.Routes) != 0 || slices.Contains(p.AllowedIPs, "0.0.0.0/0") ||
			len(p.AllowedOut) != 1 || !p.AllowedOut[0].Internet {
			t.Fatalf("laptop's %s %+v", x, p)
		}
		if !slices.Equal(n.routesOf(x).Primary, []string{"0.0.0.0/0"}) {
			t.Fatalf("%s %+v", x, n.routesOf(x))
		}
	}
	if rp := m4peer(n.netmap("exit1"), "laptop"); rp == nil || len(rp.AllowedIn) != 1 || !rp.AllowedIn[0].Internet {
		t.Fatalf("exit1's laptop %+v", rp)
	}
	if p := m4peer(n.netmap("ci"), "exit1"); p != nil {
		t.Fatalf("ci without a rule sees the exit %+v", p)
	}
	if r := n.check("node:laptop", "autogroup:internet", 443); !r.Allowed || r.Via == nil || *r.Via != "exit1" {
		t.Fatalf("check %+v", r)
	}
	if r := n.check("node:ci", "autogroup:internet", 443); r.Allowed {
		t.Fatalf("check ci %+v", r)
	}
	// An exit node that dies stops being offered.
	for range 3 {
		e.clock.Advance(10 * time.Second)
		n.poll("exit2")
		n.poll("laptop")
		e.sweep()
	}
	if m := n.netmap("laptop"); m4peer(m, "exit1") != nil || m4peer(m, "exit2") == nil {
		t.Fatalf("after exit1 died: %v", peerNames(m))
	}
}

// Open networks: the mesh does not open the routes; a rule naming them
// does (Q5).
func TestRT_OpenNetworkNeedsRule(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	n.regRT("router", "router")
	n.regRT("ci", "ci")
	n.announce("router", "10.20.0.0/24", "0.0.0.0/0")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24", "0.0.0.0/0"))
	p := m4peer(n.netmap("ci"), "router")
	if p == nil || len(p.Routes) != 0 || p.ExitNode || !slices.Equal(p.AllowedIPs, []string{n.nodes["router"].Node.IP + "/32"}) {
		t.Fatalf("open mesh gave routes: %+v", p)
	}
	if r := n.check("node:ci", "10.20.0.5", 22); r.Allowed {
		t.Fatalf("check %+v", r)
	}
	n.acl(hostACL)
	if p := m4peer(n.netmap("ci"), "router"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) {
		t.Fatalf("rule in open %+v", p)
	}
}

// Capability gate: a node without "routes" gets the map an M4 control
// would send, byte for byte, even when rules name it; the router does not
// accept it either (the relay agrees, TestRT_RelayFollowsRoutes).
func TestRT_NoCapabilityMapIsM4(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.reg("old", "ci") // M4 agent
	n.regRT("db", "db")
	n.acl(`{"rules": [{"id": "db", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}]}`)
	ctx := context.Background()
	pk := must[int64](t)(e.srv.NodePK(ctx, n.id("old")))
	before := must[[]byte](t)(e.srv.NetMapJSON(ctx, pk))

	n.announce("router", "10.20.0.0/24", "0.0.0.0/0")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24", "0.0.0.0/0"))
	n.acl(`{"hosts": {"host:billing-db": "10.20.0.5/32"},
	 "rules": [{"id": "db", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]},
	           {"id": "lan", "src": ["tag:ci"], "dst": ["host:billing-db", "10.20.0.0/24", "autogroup:internet"], "all_ports": true}]}`)
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:old", Target: "cidr:10.20.0.0/24", Ports: []int{22}}))
	after := must[[]byte](t)(e.srv.NetMapJSON(ctx, pk))
	strip := func(b []byte) []byte {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "version")
		out, _ := json.Marshal(m)
		// The ACL's version changed (v1 → v2); the rule did not.
		return bytes.ReplaceAll(out, []byte(`"acl_rule":"v1:`), []byte(`"acl_rule":"v2:`))
	}
	if !bytes.Equal(strip(before), strip(after)) {
		t.Fatalf("the M4 node's map changed:\n%s\n%s", before, after)
	}
	if p := m4peer(n.netmap("router"), "old"); p != nil {
		t.Fatalf("the router accepts an M4 node: %+v", p)
	}
	if r := n.check("node:old", "10.20.0.5", 22); r.Allowed {
		t.Fatalf("check for an M4 node %+v", r)
	}
	// Once it announces the capability, it gets them.
	must[*cc.Node](t)(e.client(n.nodes["old"].NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: []string{"routes"}}))
	if p := m4peer(n.netmap("old"), "router"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.0/24"}) || !p.ExitNode {
		t.Fatalf("after the capability %+v", p)
	}
}

// Temporary grants to host:/cidr: (Q14): validation, effect, revocation.
func TestRT_AccessToHostAndCIDR(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("router", "router")
	n.regRT("ci", "ci")
	n.announce("router", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	ctx := context.Background()
	for _, target := range []string{"host:billing-db", "host:BAD", "cidr:10.20.0.1/24", "cidr:100.64.0.0/24", "cidr:0.0.0.0/0", "cidr:fd00::/8", "cidr:x"} {
		_, err := e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: target, Ports: []int{5432}})
		wantCode(t, err, "validation_failed")
	}
	n.acl(`{"hosts": {"host:billing-db": "10.20.0.5/32"}}`)
	g := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "host:billing-db", Ports: []int{5432}, TTL: "2h"}))
	if g.JoinKey != "" {
		t.Fatal("join key for a selector subject")
	}
	p := m4peer(n.netmap("ci"), "router")
	if p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) || p.AllowedOut[0].AccessID == nil || *p.AllowedOut[0].AccessID != g.ID {
		t.Fatalf("grant to host: %+v", p)
	}
	if r := n.check("node:ci", "10.20.0.5", 5432); !r.Allowed || r.Reason != "grant" || !slices.Equal(r.AccessIDs, []string{g.ID}) {
		t.Fatalf("check %+v", r)
	}
	g2 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "cidr:10.20.0.0/28", Ports: []int{22}}))
	if p := m4peer(n.netmap("ci"), "router"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.0/28"}) {
		t.Fatalf("grant to cidr: %+v", p)
	}
	if err := e.admin.RevokeAccess(ctx, "lab", g.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.admin.RevokeAccess(ctx, "lab", g2.ID); err != nil {
		t.Fatal(err)
	}
	if p := m4peer(n.netmap("ci"), "router"); p != nil {
		t.Fatalf("after revocation %+v", p)
	}
	// Expiry: a 1h grant ends with the sweep.
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "host:billing-db", Ports: []int{5432}, TTL: "1h"}))
	if m4peer(n.netmap("ci"), "router") == nil {
		t.Fatal("no route")
	}
	e.clock.Advance(time.Hour + time.Second)
	n.poll("router")
	e.sweep()
	if p := m4peer(n.netmap("ci"), "router"); p != nil {
		t.Fatalf("after expiry %+v", p)
	}
	// The host disappears from the ACL: the grant reaches nothing.
	g3 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "host:billing-db", Ports: []int{5432}}))
	n.acl(`{}`)
	if p := m4peer(n.netmap("ci"), "router"); p != nil {
		t.Fatalf("grant %s to a removed host still routes: %+v", g3.ID, p)
	}
	// An identity's grant to a host (the AI agent case): its node gets it.
	n.acl(`{"hosts": {"host:billing-db": "10.20.0.5/32"}}`)
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "host:billing-db", Ports: []int{5432}}))
	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Capabilities: []string{"routes"}}))
	m := must[*cc.NetMap](t)(e.client(bot.NodeKey).NetMap(ctx, -1, 0))
	if p := m4peer(m, "router"); p == nil || !slices.Equal(p.Routes, []string{"10.20.0.5/32"}) || len(m.Peers) != 1 {
		t.Fatalf("identity %+v", m.Peers)
	}
	if r := n.check("agent:bot", "host:billing-db", 5432); !r.Allowed || *r.Via != "router" {
		t.Fatalf("check identity %+v", r)
	}
}

// A host name may not be a node's name or a DNS alias (422 name_taken).
func TestRT_HostNameTaken(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("db", "db")
	_, err := putACL(t, e, "lab", `{"hosts": {"host:db": "10.20.0.5/32"}}`)
	wantCode(t, err, "name_taken")
	must[*cc.DNSConfig](t)(e.admin.PutDNS(context.Background(), "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{{Name: "pg", Target: "node:db"}}}))
	_, err = putACL(t, e, "lab", `{"hosts": {"host:pg": "10.20.0.5/32"}}`)
	wantCode(t, err, "name_taken")
	must[*cc.ACL](t)(putACL(t, e, "lab", `{"hosts": {"host:billing-db": "10.20.0.5/32"}}`))
	// The same hosts again: the stored ACL's own names do not clash.
	must[*cc.ACL](t)(putACL(t, e, "lab", `{"hosts": {"host:billing-db": "10.20.0.5/32", "host:hr": "10.30.0.0/24"}}`))
	// The other way round: a node or an alias cannot take an ACL host's name.
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(context.Background(), "lab", cc.AuthKeyCreate{}))
	_, err = e.client(k.Key).Register(context.Background(), cc.RegisterRequest{PublicKey: wgKey(t), Name: "billing-db"})
	wantCode(t, err, "name_taken")
	_, err = e.admin.UpdateNode(context.Background(), "lab", n.id("db"), cc.NodeUpdate{Name: ptr("billing-db")})
	wantCode(t, err, "name_taken")
	_, err = e.admin.PutDNS(context.Background(), "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{{Name: "billing-db", Target: "node:db"}}})
	wantCode(t, err, "name_taken")
}

// The relay follows the routes exactly like the maps (it computes them
// with the same policy input): client ↔ router only while a rule and an
// approved route connect them, and never for an M4 node.
func TestRT_RelayFollowsRoutes(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	n := rtNet(t, e, "grants")
	var peers []*relayPeer
	for _, nd := range []struct {
		name string
		tag  string
		caps bool
	}{{"router", "router", true}, {"ci", "ci", true}, {"old", "ci", false}, {"web", "web", true}} {
		k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: []string{nd.tag}}))
		wg := wgKey(t)
		req := cc.RegisterRequest{PublicKey: wg, Name: nd.name}
		if nd.caps {
			req.Capabilities = []string{"routes"}
		}
		r := must[*cc.RegisterResponse](t)(e.client(k.Key).Register(ctx, req))
		n.nodes[nd.name] = r
		p := &relayPeer{name: nd.name, reg: r, wg: mustKey(t, wg), in: make(chan relayPkt, 1024), closed: make(chan struct{})}
		p.conn = e.relayDial(r.NodeKey)
		go func() {
			defer close(p.closed)
			for {
				src, pkt, err := p.conn.Recv()
				if err != nil {
					return
				}
				p.in <- relayPkt{src, string(pkt)}
			}
		}()
		peers = append(peers, p)
	}
	e.relayMatchesNetmaps("no routes", peers)
	n.announce("router", "10.20.0.0/24")
	n.acl(hostACL)
	e.relayMatchesNetmaps("advertised, not approved", peers)
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	if m4peer(n.netmap("ci"), "router") == nil {
		t.Fatal("ci does not see the router")
	}
	e.relayMatchesNetmaps("approved", peers)
	must[*cc.Node](t)(n.approve("router"))
	e.relayMatchesNetmaps("unapproved", peers)
}
