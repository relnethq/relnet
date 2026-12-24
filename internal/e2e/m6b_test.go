package e2e

// M6b scenarios (§0 goal 1): relays in a
// mesh between instances (stream M). Three `relnet control` on one
// PostgreSQL behind the balancer; each agent pinned to an instance so the
// pairs cross instances. Skipped without RELNET_TEST_PG.

import (
	"context"
	"slices"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/pathsel"
)

// meshLab: three instances, mesh mode and links up; lab with ciDB; db on
// one non-leader instance, runner on the other, both forced to the relay,
// runner → db:5432 flowing. It returns the leader and the instances of
// runner and db.
func meshLab(t *testing.T) (m *m6env, runner, db *m6node, leader, cr, cd *m5ctl) {
	m = newM6(t, m6HA3)
	m.requireM6(m6bMesh...)
	leader = m.waitLeader(nil, leaderWithin)
	m.waitRelayMode("mesh", leaderWithin)
	m.waitLinks(leaderWithin)
	o := m.others(leader)
	cr, cd = o[0], o[1]
	m.network("lab", "grants")
	m.putACL("lab", ciDBTagged())
	db = m.up6("db", m.authKey("lab", "db"), m6Opts{m5Opts: m5Opts{forcePath: "relay"}, controlURL: m.pinTo(cd)})
	runner = m.up6("runner", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{forcePath: "relay"}, controlURL: m.pinTo(cr)})
	db.listen(5432)
	runner.connect(db.node, 5432)
	runner.waitPath(db.node, pathsel.Relay, pathTimeout)
	return
}

// TestM6bCrossInstances (§0.1): runner on one instance and db on another
// talk through the relay without the leader: the relay status shows a
// connection on each of their instances and none on the leader, links up.
func TestM6bCrossInstances(t *testing.T) {
	t.Parallel()
	m, _, _, leader, cr, cd := meshLab(t)
	// The other instances' conns are those of their last heartbeat: wait
	// for one after the agents connected.
	deadline := time.Now().Add(convergeTimeout)
	for {
		rs := m.relayStatus()
		if rs.Mode != "mesh" {
			t.Fatalf("relay mode %q, want mesh", rs.Mode)
		}
		conns := map[string]int{}
		for _, in := range rs.Instances {
			conns[in.ID] = in.Conns
		}
		if conns[cr.id] >= 1 && conns[cd.id] >= 1 && conns[leader.id] == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay conns %v: want runner on %s, db on %s, none on the leader %s", conns, cr.id, cd.id, leader.id)
		}
		m.clk.Advance(time.Second) // heartbeats may run on the domain clock
		time.Sleep(200 * time.Millisecond)
	}
	is, err := m.admin.ListInstances(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range is {
		if in.Relay == nil || in.Relay.Links != 2 {
			t.Errorf("instance %s relay %+v, want 2 links", in.ID, in.Relay)
		}
	}
}

// TestM6bKillLeader (§0.1): killing the leader does not cut the relay
// between the other two (an open stream keeps flowing; the leader never
// carried it).
func TestM6bKillLeader(t *testing.T) {
	t.Parallel()
	m, runner, db, leader, _, _ := meshLab(t)
	s := startStream(t, "runner → db (relay mesh)", runner.connect(db.node, 5432))
	s.waitFlowing(t, 10, convergeTimeout)
	leader.kill()
	m.waitLeader(leader, leaderWithin)
	s.waitFlowing(t, 40, convergeTimeout)
	if gap := s.finish(t); gap > 2*time.Second*raceSlowdown {
		t.Errorf("the relay between two non-leaders stalled %s when the leader died", gap)
	}
}

// TestM6bKillInstance (§0.1): killing runner's instance, runner reconnects
// through another one and reaches db again in < 10 s.
func TestM6bKillInstance(t *testing.T) {
	t.Parallel()
	_, runner, db, _, cr, _ := meshLab(t)
	start := time.Now()
	cr.kill()
	runner.reachWithin(db.node, 5432, reconnectWithin, "reconnect through another instance")
	t.Logf("runner back %s after its instance died", time.Since(start).Round(time.Millisecond))
}

// TestM6bMixedMode (Q2; compat): one instance without -relay-mesh (an
// M6 binary with the mesh off stands for an M5.1 one): every instance is
// in leader mode, the relay works through the leader as in M5.
func TestM6bMixedMode(t *testing.T) {
	t.Parallel()
	m := newM6(t, m6HA3, m6Mixed)
	m.requireM6(m6bMesh...)
	leader := m.waitLeader(nil, leaderWithin)
	m.waitRelayMode("leader", leaderWithin)
	m.network("lab", "grants")
	m.putACL("lab", ciDBTagged())
	live := m.live()
	db := m.up6("db", m.authKey("lab", "db"), m6Opts{m5Opts: m5Opts{forcePath: "relay"}, controlURL: m.pinTo(live[2])})
	runner := m.up6("runner", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{forcePath: "relay"}, controlURL: m.pinTo(live[0])})
	db.listen(5432)
	runner.connect(db.node, 5432)
	runner.waitPath(db.node, pathsel.Relay, pathTimeout)
	rs := m.relayStatus()
	if rs.Mode != "leader" || slices.ContainsFunc(rs.Instances, func(in cc.RelayStatusInstance) bool {
		return in.ID != leader.id && in.Conns > 0
	}) {
		t.Fatalf("relay status %+v: want leader mode, every relay connection on %s", rs, leader.id)
	}
}
