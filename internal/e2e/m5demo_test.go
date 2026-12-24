package e2e

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/acl"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

// demoACL is the ACL of the M5 demo. Two changes from
// the plan's text, both needed for its own checks: ci-db also names tag:db
// (the runner must see db1 and db2 to resolve db.tag.mesh), and members
// names alice besides group:dbas (once out of dba-team she may still sign
// in, which is how relnet learns her new groups).
func demoACL() m5ACL {
	return m5ACL{
		TagOwners: labTags(),
		Hosts:     map[string]string{"host:billing-db": "10.20.0.5/32"},
		Groups:    map[string][]string{"group:dbas": {"idp:dba-team"}},
		Members:   []string{"group:dbas", "user:alice@example.com"},
		AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{"10.20.0.0/16": {"tag:router"}},
			ExitNode: []string{"tag:router"}},
		Rules: []aclRule{
			{ID: "ci-db", Src: []string{"tag:ci"}, Dst: []string{"host:billing-db", "tag:db"}, Ports: []int{5432}},
			{ID: "dbas", Src: []string{"group:dbas"}, Dst: []string{"host:billing-db", "tag:db"}, Ports: []int{5432}},
			{ID: "web", Src: []string{"tag:ci"}, Dst: []string{"autogroup:internet"}, AllPorts: true},
		},
		Tests: []aclTest{
			{From: "tag:ci", To: "host:billing-db", Port: 5432, Expect: "allow"},
			{From: "tag:ci", To: "10.20.0.5", Port: 22, Expect: "deny"},
		},
	}
}

// TestDemoM5 is the rootless twin of scripts/demo-m5.sh (§7): the same
// nodes, ACL and steps, with netstack agents, router sites in gVisor, a
// fake clock and oidctest. With RELNET_TEST_PG it runs on two controls
// behind the balancer and ends killing the leader; without it, on one
// control (SQLite) and that last step is skipped.
func TestDemoM5(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ha := pgdbtest.Enabled()
	opts := []m5Option{m5SSO, m5Relay}
	if ha {
		opts = append(opts, m5HA)
	}
	m := newM5(t, opts...)
	blocks := slices.Concat(m5aGroups, m5aDNS, m5bRoutes)
	if ha {
		blocks = append(blocks, m5cHA...)
	}
	m.network("lab", "grants") // relnet network create lab -policy grants
	m.requireM5(blocks...)
	m.putACL("lab", demoACL()) // relnet acl set -network lab -yes

	r1, s1 := m.upRouter("router1", true) // -advertise-routes 10.20.0.0/24 -advertise-exit-node
	m.waitPrimary("lab", "router1", officePrefix, convergeTimeout)
	_, s2 := m.upRouter("router2", true)
	runner := m.up5("runner", m.authKey("lab", "ci"), m5Opts{m4Opts: m4Opts{acceptRoutes: true, dns: true}})
	db1 := m.up5("db1", m.authKey("lab", "db"), m5Opts{})
	db2 := m.up5("db2", m.authKey("lab", "db"), m5Opts{})

	// relnet routes list: router1 approved by auto_approvers, primary.
	if r := m.route("lab", "router1", officePrefix); r == nil || !r.Primary || r.ApprovedBy == nil || *r.ApprovedBy != "auto:tag:router" {
		t.Fatalf("routes list: router1 %+v, want primary, approved by auto:tag:router", r)
	}
	m.waitAllowed(runner, netip.MustParsePrefix("10.20.0.5/32"))
	runner.reach(billingDB, 5432)
	runner.unreachable(billingDB, 22)
	m.waitHostName(runner, "billing-db.mesh", billingDB)

	// relnet dns set -network lab -search on; db.tag.mesh has two A.
	on := true
	if _, err := m.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{}, Search: &on}); err != nil {
		t.Fatalf("dns set -search on: %v", err)
	}
	m.waitSearch(runner, []string{"mesh"})
	want := []netip.Addr{db1.IP(), db2.IP()}
	slices.SortFunc(want, netip.Addr.Compare)
	runner.waitTagAs("db.tag.mesh", want)

	// relnet down on router1: router2 takes the route at once.
	key := r1.state().NodeKey
	if err := r1.stop(); err != nil {
		t.Errorf("router1: %v", err)
	}
	m.leave(key)
	m.waitPrimary("lab", "router2", officePrefix, cutWithin)
	runner.reach(billingDB, 5432)
	s2.seg("lan").waitSeen(t, s2.seg("lan").router)
	if on, _, _ := s1.fwd.state(); on {
		t.Error("router1's forwarding still on after relnet down")
	}

	// relnet up -exit-node router2: the Internet sees router2, its LAN is shut.
	trav := m.up5("traveller", m.authKey("lab", "ci"), m5Opts{exitNode: "router2"})
	m.waitPeerExit(trav, "router2")
	trav.reach(internetIP, 80)
	s2.seg("wan").waitSeen(t, s2.seg("wan").router)
	trav.unreachable(billingDB, 22)

	// alice enrolls her laptop by SSO, in dba-team: billing-db through group:dbas.
	br := newBrowser(t)
	lap := m.enroll5("laptop", br, m5Opts{m4Opts: m4Opts{acceptRoutes: true}})
	lap.reach(billingDB, 5432)
	m.idp.SetGroups() // the provider takes her out of every group
	m.enroll5("laptop2", br, m5Opts{})
	took := lap.eventuallyUnreachable(billingDB, 5432, cutWithin)
	t.Logf("laptop lost billing-db %s after alice signed in without dba-team", took.Round(time.Millisecond))

	if ha {
		leader := m.waitLeader(nil, leaderWithin)
		leader.kill()
		m.waitLeader(leader, leaderWithin)
		doc := demoACL()
		doc.Rules, doc.Tests = doc.Rules[1:], nil // ci-db goes, through the survivor
		m.putACL("lab", doc)
		took := runner.eventuallyUnreachable(billingDB, 5432, aclWithin)
		t.Logf("ACL change after the leader died reached runner in %s", took.Round(time.Millisecond))
	} else {
		t.Log("one control (no RELNET_TEST_PG): the kill-the-leader step is skipped")
	}

	// relnet down everywhere: no forwarding, no exit routing left.
	for _, n := range []*m5node{trav, runner, lap} {
		if err := n.stop(); err != nil {
			t.Errorf("%s: agent.Run: %v", n.name, err)
		}
	}
	if i, _ := trav.netcfg.Get("netstack-traveller"); i.Exit {
		t.Error("traveller: exit routing left after down")
	}
}

// waitHostName waits until name resolves to want on n: a /32 host of the
// ACL that n may reach (stream N, N3).
func (m *m5env) waitHostName(n *m5node, name string, want netip.Addr) {
	m.t.Helper()
	r := n.resolver()
	deadline := time.Now().Add(convergeTimeout)
	var (
		got []netip.Addr
		err error
	)
	for !slices.Contains(got, want) {
		if time.Now().After(deadline) {
			m.need("N3", false, "%s: %s resolves to %v (%v), want %s", n.name, name, got, err, want)
		}
		got, err = r.lookup(name)
		time.Sleep(50 * time.Millisecond)
	}
}
