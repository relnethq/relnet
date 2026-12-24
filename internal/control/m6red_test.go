//go:build m6red

package control_test

// M6 contract tests written at F0, red until each stream
// lands; the integrator drops the build tag when they are all green.
// Filter by stream: go test -tags m6red ./internal/control -run 'TestM6Red_<K|G|A|D|V>_'.
// Stream M's (relay mesh, PostgreSQL) are in m6red_mesh_test.go.

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// ---- helpers ----

// regM6 registers name as an M6 agent (every capability).
func (n *m4net) regM6(name string, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: agent.Capabilities}))
	n.nodes[name] = r
	return r
}

func ruleWith(rs []cc.Rule, f func(cc.Rule) bool) bool { return slices.ContainsFunc(rs, f) }

func withRefresh(o *control.OIDCConfig, _ *control.Config) { o.GroupsRefresh = time.Hour }

// ---- K: auth key rotation ----

// rotate keeps the configuration, mints a new secret and makes the old one
// expire after grace; auth_key.rotated.
func TestM6Red_K_RotateKeepsConfig(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "lab", "grants")
	old := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"ci"}, TTL: "30d", NodeTTL: "1h", Description: "ci runners"}))
	seq := e.lastSeq()
	nw := must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", old.ID, cc.AuthKeyRotate{Grace: "1h"}))
	if nw.ID == old.ID || nw.Key == "" || nw.Key == old.Key || !nw.Reusable || nw.Ephemeral != old.Ephemeral ||
		!slices.Equal(nw.Tags, old.Tags) || nw.NodeTTL == nil || *nw.NodeTTL != *old.NodeTTL || nw.Description != old.Description {
		t.Fatalf("rotated %+v from %+v", nw, old)
	}
	if g := must[*cc.AuthKey](t)(e.admin.GetAuthKey(ctx, "lab", old.ID)); !g.ExpiresAt.Equal(e.clock.Now().Add(time.Hour)) {
		t.Fatalf("old key expires %v, want now+1h", g.ExpiresAt)
	}
	if !hasEvent(e, seq, "auth_key.rotated") {
		t.Fatal("no auth_key.rotated")
	}
	must[*cc.RegisterResponse](t)(e.client(old.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "during-grace"}))
	e.clock.Advance(time.Hour + time.Second)
	if _, err := e.client(old.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "late"}); err == nil {
		t.Fatal("old key still registers after the grace")
	}
	must[*cc.RegisterResponse](t)(e.client(nw.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "new"}))
	// grace 0: the old one is gone at once.
	nw2 := must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", nw.ID, cc.AuthKeyRotate{}))
	if _, err := e.client(nw.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "x"}); err == nil {
		t.Fatal("grace 0 kept the old key")
	}
	must[*cc.RegisterResponse](t)(e.client(nw2.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "y"}))
}

// ---- G: identity provider group refresh ----

// grpRefreshNet: alice (provider group eng) enrolled "laptop" in a network
// whose members are group:eng (idp:eng) and bob; the control asks for
// refresh tokens.
func grpRefreshNet(t *testing.T) (*ssoT, *cc.User) {
	s := newSSO(t, false, withRefresh)
	ctx := context.Background()
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	s.grpPutACL("lab", `{"groups": {"group:eng": ["idp:eng"]}, "members": ["group:eng", "user:bob@x.com"]}`)
	if st, _ := s.grpEnrol("alice@x.com", "sub-alice", []string{"eng"}, cc.InteractiveRegister{Name: "laptop"}); st != http.StatusOK {
		t.Fatalf("alice enrols: %d", st)
	}
	u := s.grpUser("alice@x.com")
	if u.Refresh == nil || !u.Refresh.Enabled || u.Refresh.NextAt == nil || u.GroupsSource != "login" {
		t.Fatalf("alice after login: refresh %+v source %q", u.Refresh, u.GroupsSource)
	}
	return s, u
}

// A group removed at the provider: the refresh sees it, the laptop is
// disabled with idp_group_removed, source = refresh.
func TestM6Red_G_RefreshGroupRemoved(t *testing.T) {
	s, alice := grpRefreshNet(t)
	ctx := context.Background()
	seq := s.lastSeq()
	s.idp.SetGroups()
	u := must[*cc.User](t)(s.admin.RefreshUser(ctx, alice.ID))
	if len(u.Groups) != 0 || u.GroupsSource != "refresh" || u.GroupsRefreshedAt == nil {
		t.Fatalf("after refresh: %+v", u)
	}
	if d := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", "laptop")).Disabled; d == nil || d.Reason != "idp_group_removed" || d.By != "idp" {
		t.Fatalf("laptop disabled %+v", d)
	}
	if ev := disEvents(s.env, seq, "node.disabled"); !slices.Equal(ev, []string{"node.disabled:laptop:idp_group_removed"}) {
		t.Fatalf("events %q", ev)
	}
}

// invalid_grant: the person is inactive at the provider.
func TestM6Red_G_InvalidGrantInactive(t *testing.T) {
	s, alice := grpRefreshNet(t)
	ctx := context.Background()
	s.idp.DisableUser("sub-alice")
	if _, err := s.admin.RefreshUser(ctx, alice.ID); err != nil {
		t.Fatalf("refresh of an inactive user: %v", err)
	}
	u := s.grpUser("alice@x.com")
	if len(u.Groups) != 0 || (u.Refresh != nil && u.Refresh.Enabled) {
		t.Fatalf("inactive user %+v", u)
	}
	if d := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", "laptop")).Disabled; d == nil || d.Reason != "idp_user_inactive" || d.By != "idp" {
		t.Fatalf("laptop disabled %+v", d)
	}
	_, err := s.admin.RefreshUser(ctx, alice.ID)
	wantCode(t, err, "no_refresh_token")
}

// A temporary provider error (5xx) changes nothing but the failure count.
func TestM6Red_G_TransientChangesNothing(t *testing.T) {
	s, alice := grpRefreshNet(t)
	ctx := context.Background()
	s.idp.SetGroups()
	s.idp.SetRefreshFailure(http.StatusServiceUnavailable)
	_, err := s.admin.RefreshUser(ctx, alice.ID)
	wantCode(t, err, "idp_unavailable")
	u := s.grpUser("alice@x.com")
	if !slices.Equal(u.Groups, []string{"eng"}) || u.Refresh == nil || !u.Refresh.Enabled || u.Refresh.Failures != 1 || u.Refresh.Error == nil {
		t.Fatalf("after a 503: %+v %+v", u, u.Refresh)
	}
	if d := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", "laptop")).Disabled; d != nil {
		t.Fatalf("laptop disabled by a 503: %+v", d)
	}
}

// ---- A: LAN ingress ----

// lanNet: router (tag:router, M6) advertising 10.20.0.0/24, approved; db
// (tag:db, M6).
func lanNet(t *testing.T, e *env) *m4net {
	n := rtNet(t, e, "grants")
	n.regM6("router", "router")
	n.regM6("db", "db")
	n.announce("router", "10.20.0.0/24")
	must[*cc.Node](t)(n.approve("router", "10.20.0.0/24"))
	return n
}

func TestM6Red_A_LANIngressNotAdvertised(t *testing.T) {
	e := newEnv(t)
	n := lanNet(t, e)
	_, err := e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{LANIngress: []string{"10.30.0.0/24"}})
	wantCode(t, err, "lan_ingress_not_advertised")
	r := must[*cc.Node](t)(e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{LANIngress: []string{"10.20.0.0/24"}}))
	if !slices.Equal(r.Routes.LANIngress, []string{"10.20.0.0/24"}) {
		t.Fatalf("routes %+v", r.Routes)
	}
}

// src: host:printer → the router gets Rule.src_lan in its view of db, db
// gets In from the router; an unroutable LAN source is refused; a router
// without the capability gets no src_lan.
func TestM6Red_A_LANSourceRule(t *testing.T) {
	e := newEnv(t)
	n := lanNet(t, e)
	must[*cc.Node](t)(e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{LANIngress: []string{"10.20.0.0/24"}}))
	_, err := putACL(t, e, "lab", `{"hosts": {"host:x": "10.99.0.1/32"}, "rules": [{"src": ["host:x"], "dst": ["tag:db"], "ports": [514]}]}`)
	wantCode(t, err, "lan_src_unroutable")
	n.acl(`{"hosts": {"host:printer": "10.20.0.7/32"}, "rules": [{"id": "print", "src": ["host:printer"], "dst": ["tag:db"], "ports": [514]}]}`)
	p := m4peer(n.netmap("router"), "db")
	if p == nil || !ruleWith(p.AllowedOut, func(r cc.Rule) bool {
		return slices.Equal(r.SrcLAN, []string{"10.20.0.7/32"}) && slices.Equal(r.Ports, []int{514})
	}) {
		t.Fatalf("router's db %+v", p)
	}
	q := m4peer(n.netmap("db"), "router")
	if q == nil || !ruleWith(q.AllowedIn, func(r cc.Rule) bool { return slices.Equal(r.Ports, []int{514}) && r.SrcLAN == nil && r.Dst == nil }) {
		t.Fatalf("db's router %+v", q)
	}
	if c := n.check("host:printer", "db", 514); !c.Allowed || c.Via == nil {
		t.Fatalf("access/check from the LAN: %+v", c)
	}
	must[*cc.Node](t)(e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{Capabilities: []string{"routes"}}))
	if p := m4peer(n.netmap("router"), "db"); p != nil && ruleWith(p.AllowedOut, func(r cc.Rule) bool { return len(r.SrcLAN) > 0 }) {
		t.Fatalf("src_lan to a router without lan_ingress: %+v", p)
	}
}

// ---- D: DNS forwarding ----

// Split DNS: only a node the ACL lets reach the server's :53 gets
// dns.forward via the router; the router gets dns.serve and an In rule
// for port 53 from it.
func TestM6Red_D_ForwardNeedsPort53(t *testing.T) {
	e := newEnv(t)
	n := lanNet(t, e)
	n.regM6("ci", "ci")
	n.regM6("other", "other")
	ctx := context.Background()
	_, err := e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Upstreams: []cc.DNSUpstream{{Domain: "mesh", Servers: []string{"10.20.0.53"}}}})
	wantCode(t, err, "dns_upstream_invalid")
	must[*cc.DNSConfig](t)(e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{},
		Upstreams: []cc.DNSUpstream{{Domain: "corp.example.com", Servers: []string{"10.20.0.53"}}}}))
	n.acl(`{"hosts": {"host:corp-dns": "10.20.0.53/32"}, "rules": [{"id": "dns", "src": ["tag:ci"], "dst": ["host:corp-dns"], "ports": [53]}]}`)
	router := n.nodes["router"].Node.IP
	if m := n.netmap("ci"); m.DNS == nil || len(m.DNS.Forward) != 1 || m.DNS.Forward[0].Domain != "corp.example.com" ||
		!slices.Equal(m.DNS.Forward[0].Via, []string{router}) {
		t.Fatalf("ci dns %+v", m.DNS)
	}
	if m := n.netmap("other"); m.DNS != nil && len(m.DNS.Forward) != 0 {
		t.Fatalf("other (no right to :53) gets forward %+v", m.DNS.Forward)
	}
	m := n.netmap("router")
	if m.DNS == nil || len(m.DNS.Serve) != 1 || !slices.Equal(m.DNS.Serve[0].Servers, []string{"10.20.0.53"}) {
		t.Fatalf("router dns %+v", m.DNS)
	}
	if p := m4peer(m, "ci"); p == nil || !ruleWith(p.AllowedIn, func(r cc.Rule) bool { return slices.Equal(r.Ports, []int{53}) && r.Source == "dns" }) {
		t.Fatalf("router's ci %+v", p)
	}
}

// An exit with dns_forward (and the network's exit_dns on) is a
// dns_forwarder for the nodes that may use it; exit_dns off clears it.
func TestM6Red_D_ExitDNSForwarder(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.regM6("exit", "exit")
	n.regM6("laptop", "laptop")
	n.announce("exit", "0.0.0.0/0")
	must[*cc.Node](t)(n.approve("exit", "0.0.0.0/0"))
	n.acl(`{"rules": [{"id": "web", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`)
	if p := m4peer(n.netmap("laptop"), "exit"); p == nil || !p.ExitNode || !p.DNSForwarder {
		t.Fatalf("laptop's exit %+v", p)
	}
	off := false
	must[*cc.DNSConfig](t)(e.admin.PutDNS(context.Background(), "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, ExitDNS: &off}))
	if p := m4peer(n.netmap("laptop"), "exit"); p == nil || p.DNSForwarder {
		t.Fatalf("exit_dns off: %+v", p)
	}
}

// ---- V: IPv6 ----

func TestM6Red_V_IPv6Map(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	n.regM6("a")
	n.regM6("b")
	n.regRT("old")
	ctx := context.Background()
	before := withoutVersion(t, rawNetMap(t, e, n.nodes["old"].NodeKey))
	on := true
	nw := must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{IPv6: &on}))
	ula, err := control.ULA48(e.db)
	if err != nil {
		t.Fatal(err)
	}
	if nw.IPv6 == nil || !nw.IPv6.Enabled || nw.IPv6.Prefix == nil {
		t.Fatalf("network ipv6 %+v", nw.IPv6)
	}
	p64 := netip.MustParsePrefix(*nw.IPv6.Prefix)
	if p64.Bits() != 64 || !netip.MustParsePrefix(ula).Contains(p64.Addr()) {
		t.Fatalf("prefix %s not a /64 of %s", p64, ula)
	}
	b := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", n.id("b")))
	v4 := netip.MustParseAddr(b.IP).As4()
	want := p64.Addr().As16()
	copy(want[12:], v4[:])
	if b.IP6 == nil || *b.IP6 != netip.AddrFrom16(want).String() {
		t.Fatalf("b ip6 %v, want %s", b.IP6, netip.AddrFrom16(want))
	}
	m := n.netmap("a")
	pb, po := m4peer(m, "b"), m4peer(m, "old")
	if m.Self.IP6 == nil || pb == nil || pb.IP6 == nil || !slices.Contains(pb.AllowedIPs, *b.IP6+"/128") {
		t.Fatalf("a's map: self %v b %+v", m.Self.IP6, pb)
	}
	if po == nil || po.IP6 != nil || slices.ContainsFunc(po.AllowedIPs, func(s string) bool { return strings.Contains(s, ":") }) {
		t.Fatalf("a's old (no ipv6 capability) %+v", po)
	}
	if v, ok := dnsRecord(m, "b.mesh", "AAAA"); !ok || v != *b.IP6 {
		t.Fatalf("AAAA b.mesh %q %v", v, ok)
	}
	if _, ok := dnsRecord(m, "old.mesh", "AAAA"); ok {
		t.Fatal("AAAA for a node without ipv6")
	}
	// The M5.1 node's map is the same as before, version aside.
	if after := withoutVersion(t, rawNetMap(t, e, n.nodes["old"].NodeKey)); !bytes.Equal(before, after) {
		t.Fatalf("M5.1 map changed:\n%s\n%s", before, after)
	}
	if c := n.check("a", *b.IP6, 22); !c.Allowed {
		t.Fatalf("access/check to an IPv6: %+v", c)
	}
	// Off: ip6 gone from every map.
	off := false
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{IPv6: &off}))
	if m := n.netmap("a"); m.Self.IP6 != nil || m4peer(m, "b").IP6 != nil {
		t.Fatalf("ipv6 off: %+v", m.Self)
	}
}

// IPv6 routes: a prefix and ::/0 (IPv6 exit); forbidden ranges refused.
func TestM6Red_V_IPv6Routes(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	on := true
	must[*cc.Network](t)(e.admin.UpdateNetwork(context.Background(), "lab", cc.NetworkUpdate{IPv6: &on}))
	n.regM6("router", "router")
	n.regM6("laptop", "laptop")
	for _, bad := range []string{"fd52:4c4e:6574::/64", "fe80::/64", "ff00::/8", "::1/128", "::ffff:0:0/96"} {
		_, err := e.client(n.nodes["router"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{AdvertisedRoutes: []string{bad}})
		wantCode(t, err, "route_invalid")
	}
	n.announce("router", "fd00:20::/64", "0.0.0.0/0", "::/0")
	must[*cc.Node](t)(n.approve("router", "fd00:20::/64", "0.0.0.0/0", "::/0"))
	n.acl(`{"hosts": {"host:v6net": "fd00:20::/64"}, "rules": [
	 {"id": "v6", "src": ["tag:laptop"], "dst": ["host:v6net"], "ports": [443]},
	 {"id": "web", "src": ["tag:laptop"], "dst": ["autogroup:internet"], "all_ports": true}]}`)
	p := m4peer(n.netmap("laptop"), "router")
	if p == nil || !slices.Contains(p.Routes, "fd00:20::/64") || !p.ExitNode || !p.ExitNodeV6 {
		t.Fatalf("laptop's router %+v", p)
	}
	if c := n.check("laptop", "fd00:20::5", 443); !c.Allowed || c.Via == nil {
		t.Fatalf("access/check via the router to IPv6: %+v", c)
	}
}
