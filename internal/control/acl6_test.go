package control_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// M6 stream A (A3): IPv6 routes, lan_ingress, LAN sources in the ACL,
// access/check from a LAN and with IPv6.

// regA6 registers name as an M6 agent (every capability).
func (n *m4net) regA6(name string, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: agent.Capabilities}))
	n.nodes[name] = r
	return r
}

func (n *m4net) lanIngress(name string, prefixes ...string) (*cc.Node, error) {
	if prefixes == nil {
		prefixes = []string{}
	}
	return n.e.client(n.nodes[name].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{LANIngress: prefixes})
}

func hasRule(rs []cc.Rule, f func(cc.Rule) bool) bool { return slices.ContainsFunc(rs, f) }

func srcLAN(rs []cc.Rule) [][]string {
	var out [][]string
	for _, r := range rs {
		if len(r.SrcLAN) > 0 {
			out = append(out, r.SrcLAN)
		}
	}
	return out
}

// a6Net: router (M6, tag:router) advertising 10.20.0.0/24 approved and
// offering it as LAN ingress; db (M6, tag:db).
func a6Net(t *testing.T, e *env) *m4net {
	t.Helper()
	n := rtNet(t, e, "grants")
	n.regA6("router", "router")
	n.regA6("db", "db")
	n.announce("router", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	must[*cc.Node](t)(n.lanIngress("router", "10.20.0.0/24"))
	return n
}

const printerACL = `{"hosts": {"host:printer": "10.20.0.7/32"},
 "rules": [{"id": "print", "src": ["host:printer"], "dst": ["tag:db"], "ports": [514]}]}`

func TestACL6_AdvertiseIPv6(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regRT("m5", "router")
	n.regA6("m6", "router")
	ctx := context.Background()
	m5, m6 := e.client(n.nodes["m5"].NodeKey), e.client(n.nodes["m6"].NodeKey)
	_, err := m5.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{"fd00:20::/64"}})
	wantCode(t, err, "route_invalid") // no "ipv6" capability
	_, err = m5.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{"::/0"}})
	wantCode(t, err, "route_invalid")
	ula := netip.MustParsePrefix(must[string](t)(control.ULA48(e.db)))
	inULA := netip.PrefixFrom(ula.Addr(), 64).String()
	for _, bad := range []string{"fd52:4c4e:6574::/64", "fe80::/64", "ff00::/8", "::1/128", "::ffff:0:0/96", "fd00::1/64", inULA, ula.String()} {
		_, err := m6.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{bad}})
		wantCode(t, err, "route_invalid")
	}
	r := must[*cc.Node](t)(m6.PatchSelf(ctx, cc.SelfUpdate{AdvertisedRoutes: []string{"fd00:20::/64", "::/0", "0.0.0.0/0", "10.20.0.0/24"}}))
	if !slices.Equal(r.Routes.Advertised, []string{"0.0.0.0/0", "10.20.0.0/24", "::/0", "fd00:20::/64"}) {
		t.Fatalf("advertised %v", r.Routes.Advertised)
	}
	must[*cc.Node](t)(n.approve("m6", "::/0", "0.0.0.0/0", "fd00:20::/64"))
	n.poll("m6")
	exits := map[string]bool{}
	for _, rt := range must[[]cc.Route](t)(e.admin.ListRoutes(ctx, "lab")) {
		exits[rt.Prefix] = rt.ExitNode
	}
	if !exits["::/0"] || !exits["0.0.0.0/0"] || exits["fd00:20::/64"] || exits["10.20.0.0/24"] {
		t.Fatalf("exit_node per prefix %v", exits)
	}
	// Both exits are primary at once (no single primary, like 0.0.0.0/0).
	if p := n.routesOf("m6").Primary; !slices.Contains(p, "::/0") || !slices.Contains(p, "0.0.0.0/0") {
		t.Fatalf("primary %v", p)
	}
}

// While the network has IPv6 off, IPv6 routes reach nobody; an M5.1 client
// never sees an IPv6 prefix.
func TestACL6_IPv6RoutesNeedNetworkIPv6(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regA6("router", "router")
	n.regA6("laptop", "laptop")
	n.regRT("old", "laptop")
	n.announce("router", "10.20.0.0/24", "fd00:20::/64", "0.0.0.0/0", "::/0")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24", "fd00:20::/64", "0.0.0.0/0", "::/0"))
	n.acl(`{"hosts": {"host:v6net": "fd00:20::/64"}, "rules": [
	 {"id": "v4", "src": ["tag:laptop"], "dst": ["10.20.0.0/24"], "ports": [443]},
	 {"id": "v6", "src": ["tag:laptop"], "dst": ["host:v6net"], "ports": [443]},
	 {"id": "web", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`)
	for _, who := range []string{"laptop", "old"} {
		p := m4peer(n.netmap(who), "router")
		if p == nil || !slices.Equal(p.Routes, []string{"10.20.0.0/24"}) || !p.ExitNode || p.ExitNodeV6 {
			t.Fatalf("%s's router %+v", who, p)
		}
	}
	if c := n.check("laptop", "fd00:20::5", 443); c.Allowed {
		t.Fatalf("IPv6 route with the network's IPv6 off: %+v", c)
	}
	if c := n.check("laptop", "10.20.0.5", 443); !c.Allowed || c.Via == nil || *c.Via != "router" {
		t.Fatalf("IPv4 route: %+v", c)
	}
}

func TestACL6_LANIngressAdvertise(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regA6("router", "router")
	n.regRT("m5", "router")
	n.announce("router", "10.20.0.0/24", "10.30.0.0/16", "0.0.0.0/0")
	n.announce("m5", "10.40.0.0/24")
	for _, bad := range [][]string{{"10.20.0.7/32"}, {"10.50.0.0/24"}, {"0.0.0.0/0"}, {"fd00::/64"}, {"10.20.0.1/24"}, {"x"}} {
		_, err := n.lanIngress("router", bad...)
		wantCode(t, err, "lan_ingress_not_advertised")
	}
	_, err := n.lanIngress("m5", "10.40.0.0/24")
	wantCode(t, err, "lan_ingress_not_advertised") // no "lan_ingress" capability
	seq := e.lastSeq()
	r := must[*cc.Node](t)(n.lanIngress("router", "10.30.0.0/16", "10.20.0.0/24", "10.20.0.0/24"))
	if !slices.Equal(r.Routes.LANIngress, []string{"10.20.0.0/24", "10.30.0.0/16"}) {
		t.Fatalf("lan_ingress %v", r.Routes.LANIngress)
	}
	if !hasEvent(e, seq, "node.routes_changed") {
		t.Fatal("no node.routes_changed")
	}
	seq = e.lastSeq()
	must[*cc.Node](t)(n.lanIngress("router", "10.30.0.0/16", "10.20.0.0/24"))
	if hasEvent(e, seq, "node.routes_changed") {
		t.Fatal("an identical offer emitted node.routes_changed")
	}
	lan := map[string]bool{}
	for _, rt := range must[[]cc.Route](t)(e.admin.ListRoutes(context.Background(), "lab")) {
		lan[rt.Prefix] = rt.LANIngress
	}
	if !lan["10.20.0.0/24"] || !lan["10.30.0.0/16"] || lan["0.0.0.0/0"] || lan["10.40.0.0/24"] {
		t.Fatalf("routes lan_ingress %v", lan)
	}
	// Withdrawing a route withdraws its LAN ingress; [] withdraws all.
	n.announce("router", "10.20.0.0/24", "0.0.0.0/0")
	if got := n.routesOf("router").LANIngress; !slices.Equal(got, []string{"10.20.0.0/24"}) {
		t.Fatalf("after withdrawing 10.30.0.0/16: %v", got)
	}
	r = must[*cc.Node](t)(n.lanIngress("router"))
	if len(r.Routes.LANIngress) != 0 {
		t.Fatalf("after []: %v", r.Routes.LANIngress)
	}
}

func TestACL6_LANSourceUnroutable(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regA6("router", "router")
	n.regA6("db", "db")
	n.announce("router", "10.20.0.0/24")
	_, err := putACL(t, e, "lab", printerACL)
	wantCode(t, err, "lan_src_unroutable") // nothing offered
	must[*cc.Node](t)(n.lanIngress("router", "10.20.0.0/24"))
	_, err = putACL(t, e, "lab", printerACL)
	wantCode(t, err, "lan_src_unroutable") // offered but not approved
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	for _, doc := range []string{
		`{"rules": [{"src": ["10.20.0.0/23"], "dst": ["tag:db"], "ports": [514]}]}`, // wider than the offer
		`{"rules": [{"src": ["10.21.0.7/32"], "dst": ["tag:db"], "ports": [514]}]}`,
	} {
		_, err = putACL(t, e, "lab", doc)
		wantCode(t, err, "lan_src_unroutable")
	}
	_, err = putACL(t, e, "lab", `{"hosts": {"host:printer": "10.20.0.7/32", "host:q": "10.20.0.8/32"}, "rules": [{"src": ["host:printer"], "dst": ["host:q"], "ports": [514]}]}`)
	wantCode(t, err, "lan_src_unroutable") // M7: LAN → LAN only behind another router (Q20 in M6)
	n.acl(printerACL)
	n.acl(`{"rules": [{"src": ["10.20.0.0/24"], "dst": ["tag:db"], "ports": [514]}]}`)
	// The mesh's own ULA is never a host or a destination.
	ula := must[string](t)(control.ULA48(e.db))
	_, err = putACL(t, e, "lab", `{"hosts": {"host:x": "`+netip.PrefixFrom(netip.MustParsePrefix(ula).Addr(), 64).String()+`"}}`)
	wantCode(t, err, "acl_invalid")
}

func TestACL6_LANSourceMaps(t *testing.T) {
	e := newEnv(t)
	n := a6Net(t, e)
	n.regA6("web", "web")
	n.regRT("old", "db") // M5.1 destination
	n.acl(printerACL)
	rp := m4peer(n.netmap("router"), "db")
	if rp == nil || !hasRule(rp.AllowedOut, func(r cc.Rule) bool {
		return slices.Equal(r.SrcLAN, []string{"10.20.0.7/32"}) && slices.Equal(r.Ports, []int{514}) && r.Source == "acl" && r.ACLRule != nil
	}) {
		t.Fatalf("router's db %+v", rp)
	}
	if p := m4peer(n.netmap("router"), "web"); p != nil {
		t.Fatalf("router sees web %+v", p)
	}
	dp := m4peer(n.netmap("db"), "router")
	if dp == nil || !hasRule(dp.AllowedIn, func(r cc.Rule) bool { return slices.Equal(r.Ports, []int{514}) && r.SrcLAN == nil && r.Dst == nil }) ||
		len(srcLAN(dp.AllowedIn))+len(srcLAN(dp.AllowedOut)) != 0 {
		t.Fatalf("db's router %+v", dp)
	}
	// An M5.1 destination gets the plain In rule (it sees the router's
	// mesh IP, SNAT) and no src_lan anywhere.
	if op := m4peer(n.netmap("old"), "router"); op == nil || !hasRule(op.AllowedIn, func(r cc.Rule) bool { return slices.Equal(r.Ports, []int{514}) }) {
		t.Fatalf("old's router %+v", op)
	}
	// The relay follows: router and db see each other both ways.
	vis := must[map[[32]byte]map[[32]byte]bool](t)(e.srv.VisibleTo(context.Background(), "lab"))
	rk, dk := mustKey(t, n.nodes["router"].Node.PublicKey), mustKey(t, n.nodes["db"].Node.PublicKey)
	if !vis[rk][dk] || !vis[dk][rk] {
		t.Fatal("relay: router and db do not see each other")
	}
	// The router drops lan_ingress: the rule produces nothing.
	must[*cc.Node](t)(n.lanIngress("router"))
	if p := m4peer(n.netmap("router"), "db"); p != nil && len(srcLAN(p.AllowedOut)) > 0 {
		t.Fatalf("src_lan without lan_ingress %+v", p)
	}
	if p := m4peer(n.netmap("db"), "router"); p != nil {
		t.Fatalf("db still sees the router %+v", p)
	}
}

// The router's agent goes back to M5.1 (no lan_ingress capability): no
// LAN rule anywhere, even though node_routes keeps the offer.
func TestACL6_LANNeedsCapability(t *testing.T) {
	e := newEnv(t)
	n := a6Net(t, e)
	n.acl(printerACL)
	must[*cc.Node](t)(e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{Capabilities: []string{"routes"}}))
	if p := m4peer(n.netmap("router"), "db"); p != nil {
		t.Fatalf("router %+v", p)
	}
	if p := m4peer(n.netmap("db"), "router"); p != nil {
		t.Fatalf("db %+v", p)
	}
}

// Failover: the LAN rules follow the new primary when it offers the LAN
// too, and vanish when it does not.
func TestACL6_LANFollowsPrimary(t *testing.T) {
	e := newEnv(t)
	n := a6Net(t, e)
	n.regA6("r2", "router")
	n.announce("r2", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("r2", "10.20.0.0/24"))
	must[*cc.Node](t)(n.lanIngress("r2", "10.20.0.0/24"))
	n.acl(printerACL)
	if p := m4peer(n.netmap("db"), "router"); p == nil {
		t.Fatal("db does not see the primary")
	}
	if p := m4peer(n.netmap("db"), "r2"); p != nil {
		t.Fatalf("db sees the standby %+v", p)
	}
	for range 3 { // router goes silent
		e.clock.Advance(10 * time.Second)
		n.poll("r2")
		n.poll("db")
		e.sweep()
	}
	if p := m4peer(n.netmap("db"), "r2"); p == nil || !hasRule(p.AllowedIn, func(r cc.Rule) bool { return slices.Equal(r.Ports, []int{514}) }) {
		t.Fatalf("db's new primary %+v", p)
	}
	if p := m4peer(n.netmap("r2"), "db"); p == nil || len(srcLAN(p.AllowedOut)) != 1 {
		t.Fatalf("r2's db %+v", p)
	}
	if c := n.check("host:printer", "db", 514); !c.Allowed || c.Via == nil || *c.Via != "r2" {
		t.Fatalf("access/check after failover %+v", c)
	}
}

func TestACL6_AccessCheckLAN(t *testing.T) {
	e := newEnv(t)
	n := a6Net(t, e)
	n.regA6("web", "web")
	n.acl(`{"hosts": {"host:printer": "10.20.0.7/32", "host:far": "10.99.0.7/32"},
	 "rules": [{"id": "print", "src": ["host:printer"], "dst": ["tag:db"], "ports": [514]}, {"id": "ssh", "src": ["tag:web"], "dst": ["tag:db"], "ports": [22]}]}`)
	cases := []struct {
		from, to string
		port     int
		allowed  bool
		via      string
	}{
		{"host:printer", "db", 514, true, "router"},
		{"10.20.0.7", "node:db", 514, true, "router"},
		{"host:printer", n.nodes["db"].Node.IP, 514, true, "router"},
		{"host:printer", "db", 22, false, ""},
		{"10.20.0.8", "db", 514, false, ""},
		{"host:printer", "web", 514, false, ""},
		{"host:far", "db", 514, false, ""},
		{"web", "db", 22, true, ""},                  // bare names
		{n.nodes["web"].Node.IP, "db", 22, true, ""}, // a mesh IP is its node
		{n.nodes["web"].Node.IP, "db", 514, false, ""},
	}
	for _, c := range cases {
		r := n.check(c.from, c.to, c.port)
		via := ""
		if r.Via != nil {
			via = *r.Via
		}
		if r.Allowed != c.allowed || via != c.via {
			t.Errorf("%s → %s:%d: %+v (via %q)", c.from, c.to, c.port, r, via)
		}
		if c.allowed && c.via != "" && (r.Reason != "acl" || !slices.Equal(r.ACLRules, []string{"v1:print"})) {
			t.Errorf("%s → %s:%d reason %s rules %v", c.from, c.to, c.port, r.Reason, r.ACLRules)
		}
	}
	// M7: LAN → LAN is a site-to-site question (no rule here: not allowed).
	if r := n.check("host:printer", "10.20.0.8", 514); r.Allowed || r.Reason != "no_grant" {
		t.Errorf("host:printer → 10.20.0.8: %+v", r)
	}
	// M8: so is an IPv6 LAN machine (no rule here).
	if r := n.check("fd00::7", "db", 514); r.Allowed || r.Reason != "no_grant" {
		t.Errorf("fd00::7 → db: %+v", r)
	}
	for _, bad := range []struct{ from, to string }{{"host:printer", "autogroup:internet"}, {"host:nope", "db"}} {
		if _, err := e.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: bad.from, To: bad.to, Port: 514}); err == nil {
			t.Errorf("%s → %s accepted", bad.from, bad.to)
		}
	}
}

// Integration decision (M6): a LAN source inside an approved route that no
// router offers right now (router down, not primary, lan_ingress dropped)
// is a lan_src_unroutable warning, not a 422, so the ACL stays editable in
// an incident; outside every approved route it is still a 422.
func TestACL6_LANSourceUnroutableWarns(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := rtNet(t, e, "grants")
	n.regA6("router", "router")
	n.regA6("db", "db")
	n.announce("router", "10.20.0.0/24")
	must[*cc.Node](t)(n.lanIngress("router", "10.20.0.0/24"))
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	n.acl(printerACL)
	must[*cc.Node](t)(n.lanIngress("router")) // the router stops offering it
	hasWarn := func(ws []cc.Warning) bool {
		return slices.ContainsFunc(ws, func(w cc.Warning) bool { return w.Code == "lan_src_unroutable" })
	}
	for _, doc := range []string{
		printerACL, // in force
		`{"rules": [{"src": ["10.20.0.9/32"], "dst": ["tag:db"], "ports": [22]}]}`, // new, inside the approved route
	} {
		v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(doc)))
		if !v.Valid || !hasWarn(v.Warnings) {
			t.Fatalf("validate %s: %+v", doc, v)
		}
		a, err := putACL(t, e, "lab", doc)
		if err != nil || !hasWarn(a.Warnings) {
			t.Fatalf("put %s: %+v %v", doc, a, err)
		}
	}
	_, err := putACL(t, e, "lab", `{"rules": [{"src": ["10.21.0.7/32"], "dst": ["tag:db"], "ports": [514]}]}`)
	wantCode(t, err, "lan_src_unroutable") // never approved
	// Offered again: no warning.
	must[*cc.Node](t)(n.lanIngress("router", "10.20.0.0/24"))
	if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(ctx, "lab", []byte(printerACL))); !v.Valid || hasWarn(v.Warnings) {
		t.Fatalf("validate with the offer back: %+v", v)
	}
}
