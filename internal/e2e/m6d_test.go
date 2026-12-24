package e2e

// M6d scenarios (§0 goal 6): IPv6 inside the
// mesh (streams V, A, F3, D4). The network gets -ipv6 on before its nodes
// come up: a netstack node's IPv6 is DataplaneConfig.Self6.

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ipv6Lab: network lab with IPv6 on and ciDB; runner (ci) and db (db) are
// dual-stack M6 agents with DNS; old (db) is an M5.1 agent.
func ipv6Lab(t *testing.T) (m *m6env, runner, db, old *m6node, prefix netip.Prefix) {
	m = newM6(t)
	m.requireM6(m6dIPv6...)
	m.network("lab", "grants")
	n := m.ipv6("lab", true)
	if n.IPv6 == nil || !n.IPv6.Enabled || n.IPv6.Prefix == nil {
		m.need6("V1", false, "network lab ipv6 %+v", n.IPv6)
	}
	prefix = netip.MustParsePrefix(*n.IPv6.Prefix)
	m.putACL("lab", ciDBTagged())
	dnsOn := m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}}}
	runner = m.up6("runner", m.authKey("lab", "ci"), dnsOn)
	db = m.up6("db", m.authKey("lab", "db"), dnsOn)
	old = m.up6("old", m.authKey("lab", "db"), m6Opts{caps51: true})
	for _, x := range []*m6node{runner, db, old} {
		x.waitRunning()
	}
	return
}

// TestM6dDualStack (§0.6): runner and db get /128s inside the network's
// /64 (the IPv4 embedded, Q11) and talk over IPv6 with the same ACL as
// over IPv4 (5432 yes, 22 no); db.mesh has an AAAA; the M5.1 node in the
// same network has no IPv6 at all and still works over IPv4.
func TestM6dDualStack(t *testing.T) {
	t.Parallel()
	m, runner, db, old, prefix := ipv6Lab(t)
	r6, d6 := m.waitIP6(runner), m.waitIP6(db)
	if !prefix.Contains(r6) || !prefix.Contains(d6) {
		t.Fatalf("runner %s, db %s, want inside %s", r6, d6, prefix)
	}
	if a := d6.As16(); netip.AddrFrom4([4]byte(a[12:])) != db.IP() {
		t.Errorf("db's IPv6 %s does not embed its IPv4 %s (Q11)", d6, db.IP())
	}
	db.listen(5432)
	db.listen6(5432)
	db.listen6(22)
	runner.connect(db.node, 5432)
	runner.reach(d6, 5432)
	runner.unreachable(d6, 22)

	msg, err := runner.resolver().query("db.mesh", dnsmessage.TypeAAAA)
	if err != nil || !slices.ContainsFunc(msg.Answers, func(r dnsmessage.Resource) bool {
		a, ok := r.Body.(*dnsmessage.AAAAResource)
		return ok && netip.AddrFrom16(a.AAAA) == d6
	}) {
		m.need6("D4", false, "runner: AAAA db.mesh = %+v %v, want %s", msg, err, d6)
	}

	// The M5.1 node: no ip6 in its map or anyone's view of it, IPv4 works.
	if a := m.selfIP6(old); a.IsValid() {
		t.Fatalf("M5.1 node got an IPv6 %s", a)
	}
	if p := peerIn(m.netmap(runner.m5node), "old"); p == nil || p.IP6 != nil {
		t.Fatalf("runner's view of old %+v, want it without ip6", p)
	}
	if p := peerIn(m.netmap(old.m5node), "runner"); p == nil || p.IP6 != nil {
		t.Fatalf("old's view of runner %+v, want it without ip6", p)
	}
	old.listen(5432)
	runner.connect(old.node, 5432)
}

// TestM6dIPv6Off: turning IPv6 off takes it out of every map at once
// (Q29: the admin's way back) and IPv4 keeps working.
func TestM6dIPv6Off(t *testing.T) {
	t.Parallel()
	m, runner, db, _, _ := ipv6Lab(t)
	m.waitIP6(db)
	db.listen(5432)
	runner.connect(db.node, 5432)
	m.ipv6("lab", false)
	deadline := time.Now().Add(convergeTimeout)
	for {
		if p := peerIn(m.netmap(runner.m5node), "db"); p != nil && p.IP6 == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("db's ip6 still in runner's map after -ipv6 off")
		}
		time.Sleep(50 * time.Millisecond)
	}
	runner.connect(db.node, 5432)
}

// TestM6dExitNAT66 (§0.6, Q27): through an exit node with public IPv6 the
// traveller's IPv6 to the Internet leaves masqueraded as the exit's.
func TestM6dExitNAT66(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.requireM6(m6dIPv6...)
	m.network("lab", "grants")
	m.ipv6("lab", true)
	m.putACL("lab", dnsACL()) // tag:ci → autogroup:internet
	_, s := m.upRouter6("router1", true, m6Opts{})
	trav := m.up6("traveller", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{exitNode: "router1"}})
	trav.waitRunning()
	m.waitIP6(trav)
	if p := peerIn(m.netmap(trav.m5node), "router1"); p == nil || !p.ExitNodeV6 {
		m.need6("V3", false, "traveller's map: router1 %+v, want exit_node_v6", p)
	}
	trav.reach(internetIP6, 80)
	s.host("web").waitSource(t, s.seg("wan").router[1])
	if on, cfg, _ := s.fwd.state(); !on || !cfg.IPv6 {
		t.Fatalf("exit forwarding on=%v %+v, want IPv6 (NAT66)", on, cfg)
	}
}
