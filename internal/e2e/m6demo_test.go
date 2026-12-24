package e2e

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/pathsel"
	"relnet/internal/pgdb/pgdbtest"
)

// demoACL6 is the ACL of the M6 demo; without
// printer, minus the host:printer rule (valid only once router1 offers
// lan_ingress). Two changes from the plan's text, both for its own
// checks: tag_owners declares the lab's tags, and tag:ci also reaches
// tag:db on 5432 through its all_ports rule (as written).
func demoACL6(printer bool) m6ACL {
	d := m6ACL{
		TagOwners: m6Tags(),
		Hosts: map[string]string{"host:billing-db": "10.20.0.5/32", "host:corp-dns": "10.20.0.53/32",
			"host:printer": "10.20.0.7/32"},
		Groups:        map[string][]string{"group:dbas": {"idp:dba-team"}},
		Members:       []string{"group:dbas"},
		AutoApprovers: m6Approvers(),
		Rules: []aclRule{
			{ID: "db", Src: []string{"group:dbas", "tag:ci"}, Dst: []string{"host:billing-db"}, Ports: []int{5432}},
			{ID: "dns", Src: []string{"tag:ci"}, Dst: []string{"host:corp-dns"}, Ports: []int{53}},
			{ID: "ci", Src: []string{"tag:ci"}, Dst: []string{"autogroup:internet", "tag:db"}, AllPorts: true},
		},
	}
	if printer {
		d.Rules = append(d.Rules, aclRule{ID: "printer", Src: []string{"host:printer"}, Dst: []string{"tag:syslog"}, Ports: []int{514}})
	}
	return d
}

// TestDemoM6 is the rootless twin of scripts/demo-m6.sh (§7): the same
// nodes, ACL and steps with netstack agents, an office site in gVisor, a
// fake clock and oidctest with refresh. With RELNET_TEST_PG it runs on
// three controls with the relay mesh and kills the leader and an
// instance; without it, on one control (SQLite) and those steps are
// skipped.
func TestDemoM6(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ha := pgdbtest.Enabled()
	opts := []m6Option{m6SSO, m6Relay}
	blocks := slices.Concat(m6aCLI, m6aRefresh, m6cDNS, m6dIPv6)
	if ha {
		opts = append(opts, m6HA3)
		blocks = append(blocks, m6bMesh...)
	}
	m := newM6(t, opts...)
	m.requireM6(blocks...)
	m.needDNSDial()
	if ha {
		// Mesh mode needs every instance's heartbeat first (meshSettle):
		// the agents connect once the links are up, as in meshLab.
		m.waitLinks(leaderWithin)
	}

	m.network("lab", "grants")
	m.ipv6("lab", true)
	m.dnsUpstream("lab", cc.DNSUpstream{Domain: "corp.example.com", Servers: []string{"10.20.0.53"}})
	m.putACL("lab", demoACL6(false))

	// router1 through c1 (with HA), the rest through the balancer.
	var r1url string
	if ha {
		r1url = m.pinTo(m.ctl("c1"))
	}
	r1, s := m.upRouter6("router1", true, m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}},
		lanIngress: []netip.Prefix{netip.MustParsePrefix("10.20.0.7/32")},
		exitDNSUp:  []netip.AddrPort{netip.AddrPortFrom(inetDNS, 53)}, controlURL: r1url})
	m.waitPrimary("lab", "router1", officePrefix, convergeTimeout)
	runner := m.up6("runner", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true, acceptRoutes: true},
		forcePath: "relay"}})
	db1 := m.up6("db1", m.authKey("lab", "db"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}, forcePath: "relay"}})
	logs := m.up6("logs", m.authKey("lab", "syslog"), m6Opts{})
	for _, n := range []*m6node{runner, db1, logs} {
		n.waitRunning()
	}
	m.putACL6("A1", "lab", demoACL6(true))

	// Dual stack over the relay.
	db1.listen(22)
	db1.listen6(22)
	runner.connect(db1.node, 22)
	runner.waitPath(db1.node, pathsel.Relay, pathTimeout)
	runner.reach(m.waitIP6(db1), 22)
	if ha {
		rs := m.relayStatus()
		if rs.Mode != "mesh" {
			t.Fatalf("relay mode %q, want mesh", rs.Mode)
		}
	}

	// Office: billing-db through router1, the printer into the mesh.
	m.waitAllowed(runner.m5node, netip.MustParsePrefix("10.20.0.5/32"))
	runner.reach(billingDB, 5432)
	runner.unreachable(billingDB, 22)
	seen := logs.udpListen(514)
	logs.listen(22)
	m.waitLANRules(s, printerIP, logs.IP(), 514)
	printer := s.host("printer")
	deadline := time.Now().Add(convergeTimeout)
	for printer.udpEcho(logs.IP(), 514, echoTimeout) != nil {
		if time.Now().After(deadline) {
			m.need6("A2", false, "printer → logs:514 never got through")
		}
	}
	if !slices.Contains(seen.all(), r1.IP()) {
		t.Fatalf("logs saw %v, want router1 %s", seen.all(), r1.IP())
	}
	if c, err := printer.dialTCP(logs.IP(), 22, blockedDial); err == nil {
		c.Close()
		t.Fatal("printer → logs:22 got through")
	}

	// Split DNS: runner yes, db1 no. Skipped under -race: runner is forced
	// onto the relay, and the chain runner → relay → router1 → LAN DNS
	// exceeds the forwarder's fixed per-query deadlines (fwdTry/fwdTotal)
	// with the race detector; TestM6cSplitDNS covers split DNS under -race.
	if raceSlowdown > 1 {
		t.Log("split DNS section skipped under -race (TestM6cSplitDNS covers it)")
	} else {
		m.waitResolvesA(runner, "D2", "git.corp.example.com", gitCorp)
		if got, _, err := db1.resolveA("git.corp.example.com"); err == nil && slices.Contains(got, gitCorp) {
			t.Fatal("db1 resolves git.corp.example.com without the right to corp-dns:53")
		}
	}

	// Exit node with DNS: a traveller.
	trav := m.up6("traveller", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{dns: true}, exitNode: "router1"}})
	trav.waitRunning()
	m.waitResolvesA(trav, "D1", "example.org", internetIP)
	trav.reach(internetIP6, 80)
	s.host("web").waitSource(t, s.seg("wan").router[1])

	// HA: kill the leader (the mesh keeps runner ↔ db1), then c1.
	if ha {
		leader := m.waitLeader(nil, leaderWithin)
		leader.kill()
		runner.reachWithin(db1.node, 22, reconnectWithin, "relay without the leader")
		if c1 := m.ctl("c1"); !c1.dead.Load() {
			c1.kill()
		}
		runner.reachWithin(db1.node, 22, reconnectWithin, "reconnect after c1 died")
		// router1 was pinned to c1: its netmap retry waits on Deps.Clock
		// (the fake clock), which only the test moves.
		for range 5 {
			m.clk.Advance(time.Second)
			time.Sleep(200 * time.Millisecond)
		}
	}

	// alice in dba-team, then out of it at the IdP: users refresh.
	lap := m.enroll6("laptop", newBrowser(t), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{acceptRoutes: true}}})
	m.waitAllowed(lap.m5node, netip.MustParsePrefix("10.20.0.5/32"))
	lap.reach(billingDB, 5432)
	m.idp.SetGroups()
	m.refresh("alice@example.com")
	lap.eventuallyUnreachable(billingDB, 5432, refreshWithin)
	m.waitDisabled("lab", "laptop", "idp_group_removed", refreshWithin)

	// CLI: rotate the auth key, list tokens, remove a node and the network.
	ks, err := m.admin.ListAuthKeys(ctx, "lab")
	if err != nil || len(ks) == 0 {
		t.Fatalf("authkey list: %v %v", ks, err)
	}
	if _, err := m.admin.RotateAuthKey(ctx, "lab", ks[0].ID, cc.AuthKeyRotate{Grace: "0s"}); err != nil {
		m.need6("K1", false, "authkey rotate: %v", err)
	}
	if _, err := m.admin.CreateAPIToken(ctx, cc.APITokenCreate{Description: "relnet-demo"}); err != nil {
		t.Fatal(err)
	}
	if err := m.admin.DeleteNode(ctx, "lab", m.nodeID("lab", "db1")); err != nil {
		t.Fatalf("nodes rm db1: %v", err)
	}
	if err := m.admin.DeleteNetwork(ctx, "lab"); err != nil {
		t.Fatalf("network rm lab: %v", err)
	}
}
