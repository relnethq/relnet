package control_test

// M6 stream V1: IPv6 addresses in the control (ipv6_glue.go).

import (
	"bytes"
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// v6Reg registers name as an M6 agent (every capability).
func v6Reg(n *m4net, name string) {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{}))
	n.nodes[name] = must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t),
		Name: name, Capabilities: agent.Capabilities}))
}

func v6Set(t *testing.T, e *env, network string, on bool) *cc.Network {
	t.Helper()
	return must[*cc.Network](t)(e.admin.UpdateNetwork(context.Background(), network, cc.NetworkUpdate{IPv6: &on}))
}

// v6Want is the address of IPv4 ip4 inside p64 (Q11).
func v6Want(p64 netip.Prefix, ip4 string) string {
	a, b := p64.Addr().As16(), netip.MustParseAddr(ip4).As4()
	copy(a[12:], b[:])
	return netip.AddrFrom16(a).String()
}

func hasV6(ss []string) bool {
	return slices.ContainsFunc(ss, func(s string) bool { return strings.Contains(s, ":") })
}

// Off by default (Q12): no address stored, nothing IPv6 in any map.
func TestV6_OffByDefault(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	v6Reg(n, "a")
	v6Reg(n, "b")
	nw := must[*cc.Network](t)(e.admin.GetNetwork(context.Background(), "lab"))
	if nw.IPv6 == nil || nw.IPv6.Enabled || nw.IPv6.Prefix != nil {
		t.Fatalf("new network ipv6 %+v", nw.IPv6)
	}
	m := n.netmap("a")
	if m.Self.IP6 != nil || hasV6(m4peer(m, "b").AllowedIPs) || m4peer(m, "b").IP6 != nil {
		t.Fatalf("IPv6 in the map of a network without it: %+v", m)
	}
	var c int
	if err := e.db.QueryRow(`SELECT count(*) FROM nodes WHERE ip6 IS NOT NULL`).Scan(&c); err != nil || c != 0 {
		t.Fatalf("stored ip6: %d %v", c, err)
	}
}

// On: /64 inside meta.ula48, IPv4 embedded, double gating; an M5.1 node
// keeps its map byte for byte; off keeps nodes.ip6 and on brings the same
// addresses back.
func TestV6_OnOffAndGating(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	v6Reg(n, "a")
	v6Reg(n, "b")
	n.regRT("old")
	before := withoutVersion(t, rawNetMap(t, e, n.nodes["old"].NodeKey))
	seq := e.lastSeq()

	nw := v6Set(t, e, "lab", true)
	if !hasEvent(e, seq, "network.updated") {
		t.Fatal("no network.updated")
	}
	ula := netip.MustParsePrefix(must[string](t)(control.ULA48(e.db)))
	if nw.IPv6 == nil || !nw.IPv6.Enabled || nw.IPv6.Prefix == nil {
		t.Fatalf("network ipv6 %+v", nw.IPv6)
	}
	p64 := netip.MustParsePrefix(*nw.IPv6.Prefix)
	if p64.Bits() != 64 || !ula.Contains(p64.Addr()) || p64.Overlaps(netip.MustParsePrefix("fd52:4c4e:6574::/48")) {
		t.Fatalf("prefix %s, ula %s", p64, ula)
	}
	if g := must[*cc.Network](t)(e.admin.GetNetwork(context.Background(), "lab")); g.IPv6.Prefix == nil || *g.IPv6.Prefix != p64.String() {
		t.Fatalf("GET network ipv6 %+v", g.IPv6)
	}
	addr := map[string]string{}
	for _, name := range []string{"a", "b", "old"} {
		nd := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", n.id(name)))
		if nd.IP6 == nil || *nd.IP6 != v6Want(p64, nd.IP) {
			t.Fatalf("%s ip6 %v, want %s", name, nd.IP6, v6Want(p64, nd.IP))
		}
		addr[name] = *nd.IP6
	}

	m := n.netmap("a")
	if m.Network.IPv6 == nil || m.Network.IPv6.Prefix == nil || *m.Network.IPv6.Prefix != p64.String() {
		t.Fatalf("map network ipv6 %+v", m.Network.IPv6)
	}
	pb, po := m4peer(m, "b"), m4peer(m, "old")
	if m.Self.IP6 == nil || *m.Self.IP6 != addr["a"] || pb.IP6 == nil || *pb.IP6 != addr["b"] ||
		!slices.Contains(pb.AllowedIPs, addr["b"]+"/128") || pb.AllowedIPs[0] != pb.IP+"/32" {
		t.Fatalf("a's map: self %v, b %+v", m.Self.IP6, pb)
	}
	if po.IP6 != nil || hasV6(po.AllowedIPs) {
		t.Fatalf("a sees the M5.1 node with IPv6: %+v", po)
	}
	if after := withoutVersion(t, rawNetMap(t, e, n.nodes["old"].NodeKey)); !bytes.Equal(before, after) {
		t.Fatalf("M5.1 map changed:\n%s\n%s", before, after)
	}

	// A node registered while on gets its address at once.
	v6Reg(n, "c")
	nc := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", n.id("c")))
	if nc.IP6 == nil || *nc.IP6 != v6Want(p64, nc.IP) {
		t.Fatalf("c ip6 %v", nc.IP6)
	}

	// Off: out of every map and of Node.ip6; the column stays.
	if nw := v6Set(t, e, "lab", false); nw.IPv6.Enabled || nw.IPv6.Prefix != nil {
		t.Fatalf("off: %+v", nw.IPv6)
	}
	m = n.netmap("a")
	if m.Self.IP6 != nil || m4peer(m, "b").IP6 != nil || hasV6(m4peer(m, "b").AllowedIPs) {
		t.Fatalf("ipv6 off, map %+v", m)
	}
	if nd := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", n.id("b"))); nd.IP6 != nil {
		t.Fatalf("off, Node.ip6 %v", *nd.IP6)
	}
	var kept sql.NullString
	if err := e.db.QueryRow(`SELECT ip6 FROM nodes WHERE id = ?`, n.id("b")).Scan(&kept); err != nil || kept.String != addr["b"] {
		t.Fatalf("nodes.ip6 after off %v %v", kept, err)
	}
	// A node registered while off gets one when it comes back on.
	v6Reg(n, "d")
	nw = v6Set(t, e, "lab", true)
	if *nw.IPv6.Prefix != p64.String() {
		t.Fatalf("prefix changed: %s", *nw.IPv6.Prefix)
	}
	for _, name := range []string{"b", "d"} {
		nd := must[*cc.Node](t)(e.admin.GetNode(context.Background(), "lab", n.id(name)))
		if nd.IP6 == nil || *nd.IP6 != v6Want(p64, nd.IP) {
			t.Fatalf("back on, %s ip6 %v", name, nd.IP6)
		}
	}
}

// Every network gets its own /64; an identical patch changes nothing.
func TestV6_SubnetsPerNetwork(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	seen := map[string]bool{}
	for _, name := range []string{"n1", "n2", "n3"} {
		must[*cc.Network](t)(e.admin.CreateNetwork(ctx, name))
		p := *v6Set(t, e, name, true).IPv6.Prefix
		if seen[p] {
			t.Fatalf("two networks share %s", p)
		}
		seen[p] = true
	}
	seq := e.lastSeq()
	v6Set(t, e, "n1", true)
	if hasEvent(e, seq, "network.updated") {
		t.Fatal("identical patch emitted network.updated")
	}
}

// A network-scoped token cannot turn IPv6 on (server-scoped only).
func TestV6_NetworkTokenForbidden(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Description: "x"}))
	on := true
	_, err := e.client(tok.Token).UpdateNetwork(ctx, "lab", cc.NetworkUpdate{IPv6: &on})
	if err == nil {
		t.Fatal("network token turned IPv6 on")
	}
}
