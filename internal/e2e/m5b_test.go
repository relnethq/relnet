package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// M5b scenarios (§0 goals 2 and 3): subnet
// routers and exit nodes, rootless: each router agent forwards in its own
// gVisor stack to a LAN (and a WAN) of netstack hosts (SP8). They need
// streams R (control, policy, ACL), F (forwarding filter, routerStart) and
// C (translate, routesOnMap).

const officePrefix = "10.20.0.0/24"

// officeACL: billing-db is 10.20.0.5 behind the routers, tag:router
// routers are auto-approved for 10.20.0.0/16 and as exit nodes, tag:ci
// reaches billing-db:5432 only.
// labTags declares the tags of the M5 labs (an ACL may only name a tag
// that a node carries or tag_owners defines, M4), owned by nobody: they
// come from auth keys, never from SSO enrolment.
func labTags() map[string][]string {
	return map[string][]string{"tag:ci": {}, "tag:db": {}, "tag:router": {}, "tag:nothing": {}}
}

func officeACL() m5ACL {
	return m5ACL{
		TagOwners: labTags(),
		Hosts:     map[string]string{"host:billing-db": "10.20.0.5/32"},
		AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{"10.20.0.0/16": {"tag:router"}},
			ExitNode: []string{"tag:router"}},
		Rules: []aclRule{{ID: "ci-db", Src: []string{"tag:ci"}, Dst: []string{"host:billing-db"}, Ports: []int{5432}}},
		Tests: []aclTest{
			{From: "tag:ci", To: "host:billing-db", Port: 5432, Expect: "allow"},
			{From: "tag:ci", To: "10.20.0.5", Port: 22, Expect: "deny"},
		},
	}
}

// upRouter starts a router of the office (tag:router, -advertise-routes
// 10.20.0.0/24, plus -advertise-exit-node and a WAN with exit) and waits
// until it runs.
func (m *m5env) upRouter(name string, exit bool) (*m5node, *site) {
	m.t.Helper()
	s := m.office(exit)
	r := m.up5(name, m.authKey("lab", "router"), m5Opts{
		m4Opts: m4Opts{advertise: []netip.Prefix{officeLAN}}, exit: exit, site: s})
	m.waitRouter(r)
	return r, s
}

// TestM5bSubnetRouter (§0.2): a router advertising 10.20.0.0/24 is
// approved by auto_approvers and becomes primary; a runner with the rule
// tag:ci → host:billing-db:5432 and -accept-routes reaches 10.20.0.5:5432
// (masqueraded: the LAN sees the router) and not :22; a node without the
// rule gets no route; one with the rule but without -accept-routes does
// not install it. Taking the rule away cuts the open connection.
func TestM5bSubnetRouter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM5(t)
	m.network("lab", "grants")
	m.requireM5(m5bRoutes...)
	m.putACL("lab", officeACL())
	router, s := m.upRouter("router", false)
	runner := m.up5("runner", m.authKey("lab", "ci"), m5Opts{m4Opts: m4Opts{acceptRoutes: true}})
	lazy := m.up5("lazy", m.authKey("lab", "ci"), m5Opts{})
	other := m.up5("other", m.authKey("lab"), m5Opts{m4Opts: m4Opts{acceptRoutes: true}})

	r := m.waitPrimary("lab", "router", officePrefix, convergeTimeout)
	if !r.Approved || r.ApprovedBy == nil || *r.ApprovedBy != "auto:tag:router" || r.ExitNode {
		t.Errorf("route %+v, want approved by auto:tag:router, not an exit node", *r)
	}
	if n := m.apiNode("lab", "router"); !slices.Equal(n.Routes.Primary, []string{officePrefix}) {
		t.Errorf("router node routes %+v, want primary [%s]", n.Routes, officePrefix)
	}
	m.waitPeerRoute(runner, "router", "10.20.0.5/32") // the intersection, not the whole /24
	m.waitAllowed(runner, netip.MustParsePrefix("10.20.0.5/32"))
	conn := runner.reach(billingDB, 5432)
	lan := s.seg("lan")
	lan.waitSeen(t, lan.router) // SNAT on by default (Q13)
	runner.unreachable(billingDB, 22)
	if on, snat, _ := s.fwd.state(); !on || !snat {
		t.Errorf("router forwarder: on=%v snat=%v, want both", on, snat)
	}
	m.routesStatus(runner, "10.20.0.5/32 accepted", func(r *agent.StatusRoutes) bool {
		return slices.Contains(r.Accepted, "10.20.0.5/32")
	})
	m.routesStatus(router, "10.20.0.0/24 primary", func(r *agent.StatusRoutes) bool {
		return slices.Contains(r.Primary, officePrefix)
	})

	if p := peerIn(m.netmap(other), "router"); p != nil && (len(p.Routes) > 0 || slices.ContainsFunc(p.AllowedIPs, notMesh)) {
		t.Errorf("other (no rule) sees routes through router: %+v %v", p.Routes, p.AllowedIPs)
	}
	other.unreachable(billingDB, 5432)
	lazy.unreachable(billingDB, 5432)
	if slices.ContainsFunc(lazy.allowed(), func(p netip.Prefix) bool { return p.Overlaps(officeLAN) }) {
		t.Errorf("lazy (no -accept-routes) installed %v", lazy.allowed())
	}

	res, err := m.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:runner", To: "10.20.0.5", Port: 5432})
	if err != nil || !res.Allowed || res.Via == nil || *res.Via != "router" {
		t.Errorf("access check runner → 10.20.0.5:5432: %+v %v, want allowed via router", res, err)
	}
	if res, err := m.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:runner", To: "host:billing-db", Port: 22}); err != nil || res.Allowed {
		t.Errorf("access check runner → host:billing-db:22: %+v %v, want denied", res, err)
	}

	// A grant to host:billing-db (Q14) opens it for other, temporarily.
	a := m.grant("lab", cc.AccessCreate{Subject: "node:other", Target: "host:billing-db", Ports: []int{5432}, TTL: "1h"})
	other.reach(billingDB, 5432)
	m.revoke("lab", a.ID)
	other.eventuallyUnreachable(billingDB, 5432, cutWithin)

	// The rule goes: the forwarded connection is cut on the router.
	doc := officeACL()
	doc.Rules, doc.Tests = []aclRule{{ID: "none", Src: []string{"tag:ci"}, Dst: []string{"tag:nothing"}, Ports: []int{1}}}, nil
	m.putACL("lab", doc)
	waitCut(t, conn, "runner → billing-db:5432 after the rule went")

	if err := router.stop(); err != nil {
		t.Errorf("router: agent.Run: %v", err)
	}
	if on, snat, calls := s.fwd.state(); on || snat {
		t.Errorf("router forwarder after down: on=%v snat=%v (%q), want off", on, snat, calls)
	}
}

// notMesh: an allowed IP outside 100.64.0.0/10.
func notMesh(p string) bool {
	pp, err := netip.ParsePrefix(p)
	return err != nil || !netip.MustParsePrefix("100.64.0.0/10").Contains(pp.Addr()) || pp.Bits() != 32
}

// failoverPair starts router1 (primary) and router2 with the same route,
// and a runner that reaches billing-db through router1.
func failoverPair(t *testing.T) (m *m5env, r1, r2, runner *m5node, s1, s2 *site) {
	m = newM5(t)
	m.network("lab", "grants")
	m.requireM5(m5bRoutes...)
	m.putACL("lab", officeACL())
	r1, s1 = m.upRouter("router1", false)
	m.waitPrimary("lab", "router1", officePrefix, convergeTimeout)
	r2, s2 = m.upRouter("router2", false)
	runner = m.up5("runner", m.authKey("lab", "ci"), m5Opts{m4Opts: m4Opts{acceptRoutes: true}})
	runner.reach(billingDB, 5432)
	s1.seg("lan").waitSeen(t, s1.seg("lan").router)
	if r := m.route("lab", "router2", officePrefix); r == nil || !r.Approved || r.Primary {
		t.Fatalf("router2's route %+v, want approved and not primary (router1 stays)", r)
	}
	return
}

// TestM5bFailover (§0.2, Q12): router1 dies without a word; once its
// last_seen_at is older than 25 s router2 is the primary, with a
// node.routes_changed (failover) event, and the runner reaches
// billing-db through router2. router1 coming back does not take it back.
func TestM5bFailover(t *testing.T) {
	t.Parallel()
	m, r1, _, runner, _, s2 := failoverPair(t)
	r1.cancel() // kill: no relnet down, no leave
	_ = r1.waitExit()
	m.clk.Advance(livenessWindow + 5*time.Second)
	m.wake("lab") // router2's long-poll returns: seen at the new time
	m.waitPrimary("lab", "router2", officePrefix, convergeTimeout)
	if r := m.route("lab", "router1", officePrefix); r != nil && r.Primary {
		t.Errorf("router1 still primary: %+v", *r)
	}
	m.waitRoutesEvent("failover")
	runner.reach(billingDB, 5432)
	s2.seg("lan").waitSeen(t, s2.seg("lan").router)
}

// TestM5bFailoverLeave: relnet down on router1 (DELETE /v1/self) hands
// the prefix to router2 at once, without waiting for liveness.
func TestM5bFailoverLeave(t *testing.T) {
	t.Parallel()
	m, r1, _, runner, _, s2 := failoverPair(t)
	key := r1.state().NodeKey
	if err := r1.stop(); err != nil {
		t.Fatalf("router1: %v", err)
	}
	m.leave(key)
	m.waitPrimary("lab", "router2", officePrefix, cutWithin)
	runner.reach(billingDB, 5432)
	s2.seg("lan").waitSeen(t, s2.seg("lan").router)
}

// waitRoutesEvent waits for node.routes_changed with reason in lab.
func (m *m5env) waitRoutesEvent(reason string) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		l, err := m.admin.Events(context.Background(), cc.EventsQuery{Network: "lab", Types: []string{"node.routes_changed"}})
		if err != nil {
			m.t.Fatal(err)
		}
		for _, e := range l.Data {
			var d struct {
				Reason string `json:"reason"`
			}
			if json.Unmarshal(e.Data, &d) == nil && d.Reason == reason {
				return
			}
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("no node.routes_changed (%s) in lab after %s (%d of that type)", reason, convergeTimeout, len(l.Data))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestM5bExitNode (§0.3): exit1 advertises an exit node, auto-approved;
// with the rule tag:ci → autogroup:internet a laptop with -exit-node exit1
// reaches the Internet host, which sees exit1's public address; the
// exit's LAN stays closed (Q7). A node without the rule is not offered
// the exit. When exit1 leaves, the laptop goes back to its normal
// connection with a warning (Q32).
func TestM5bExitNode(t *testing.T) {
	t.Parallel()
	m := newM5(t)
	m.network("lab", "grants")
	m.requireM5(m5bRoutes...)
	doc := officeACL()
	doc.Rules = append(doc.Rules, aclRule{ID: "web", Src: []string{"tag:ci"}, Dst: []string{"autogroup:internet"}, AllPorts: true})
	m.putACL("lab", doc)
	exit, s := m.upRouter("exit1", true)
	m.waitPrimary("lab", "exit1", "0.0.0.0/0", convergeTimeout)
	lap := m.up5("laptop", m.authKey("lab", "ci"), m5Opts{exitNode: "exit1"})
	other := m.up5("other", m.authKey("lab"), m5Opts{exitNode: "exit1"})

	m.waitPeerExit(lap, "exit1")
	m.waitAllowed(lap, netip.MustParsePrefix("0.0.0.0/0"))
	m.routesStatus(lap, "exit node exit1 in use", func(r *agent.StatusRoutes) bool { return r.ExitNodeInUse == "exit1" })
	if i, ok := lap.netcfg.Get("netstack-laptop"); !ok || !i.Exit || i.ExitMark == 0 {
		t.Errorf("laptop netcfg %+v, want exit routing on with a mark", i)
	}
	lap.reach(internetIP, 80)
	wan := s.seg("wan")
	wan.waitSeen(t, wan.router)    // the Internet sees exit1's public IP
	lap.unreachable(billingDB, 22) // the exit's LAN is not Internet
	if res, err := m.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: "node:laptop", To: "autogroup:internet", Port: 443}); err != nil || !res.Allowed || res.Via == nil || *res.Via != "exit1" {
		t.Errorf("access check laptop → autogroup:internet: %+v %v, want allowed via exit1", res, err)
	}

	if p := peerIn(m.netmap(other), "exit1"); p != nil && p.ExitNode {
		t.Errorf("other (no rule) is offered exit1 as exit node")
	}
	if slices.Contains(other.allowed(), netip.MustParsePrefix("0.0.0.0/0")) {
		t.Errorf("other installed 0.0.0.0/0 without the rule")
	}

	key := exit.state().NodeKey
	if err := exit.stop(); err != nil {
		t.Errorf("exit1: agent.Run: %v", err)
	}
	m.leave(key)
	st := m.routesStatus(lap, "no exit node in use, with a warning", func(r *agent.StatusRoutes) bool {
		return r.ExitNodeInUse == "" && r.Warning != ""
	})
	t.Logf("laptop after exit1 left: %q", st.Warning)
	if i, _ := lap.netcfg.Get("netstack-laptop"); i.Exit {
		t.Error("laptop still routes through an exit node that is gone")
	}
	if on, _, _ := s.fwd.state(); on {
		t.Error("exit1's forwarder still on after down")
	}
}

// waitPeerExit waits until n's map offers via as exit node.
func (m *m5env) waitPeerExit(n *m5node, via string) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		if p := peerIn(m.netmap(n), via); p != nil && p.ExitNode {
			return
		}
		if time.Now().After(deadline) {
			m.need("R2", false, "%s: %s is not offered as exit node (Peer.exit_node) after %s", n.name, via, convergeTimeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// leave is relnet down's DELETE /v1/self with node key key (already gone
// = fine: the agent may have left on its own).
func (m *m5env) leave(key string) {
	m.t.Helper()
	if err := m.client(key).Leave(context.Background()); err != nil {
		if ae := apiErr(err); ae == nil || ae.Status != http.StatusUnauthorized {
			m.t.Fatalf("leave: %v", err)
		}
	}
}

// allowed is every WireGuard allowed IP n applied last (waits for its
// dataplane).
func (n *m5node) allowed() []netip.Prefix {
	n.net()
	n.mu.Lock()
	rec := n.wgrec
	n.mu.Unlock()
	return rec.allowedIPs()
}
