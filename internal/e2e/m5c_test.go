package e2e

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/pathsel"
)

// M5c scenarios (§0 goal 1): two `relnet
// control` on one PostgreSQL behind a balancer without sticky sessions
// (stream H on top of P). Skipped without RELNET_TEST_PG.

// TestM5cKillLeader (§0.1): of two instances exactly one leads. Agents go
// through the balancer (round robin: their long-polls land on either);
// one pair talks directly, the other only through the relay (the leader
// serves it, the other instance proxies to it). The leader is killed like
// kill -9: the direct pair never notices, the other instance takes the
// lease, the relay pair is back in < 15 s, an ACL change made then
// reaches the agents in < 2 s and the webhook receiver gets every event,
// a duplicate allowed (at least once, Q23).
func TestM5cKillLeader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM5(t, m5HA, m5Relay)
	m.requireM5(m5cHA...)
	leader := m.waitLeader(nil, leaderWithin)
	is, err := m.admin.ListInstances(ctx)
	if err != nil || len(is) != 2 {
		t.Fatalf("instances %+v %v, want c1 and c2", is, err)
	}
	for _, in := range is {
		if in.Leader != (in.ID == leader.id) {
			t.Errorf("instances: %s leader=%v, but /healthz says %s leads", in.ID, in.Leader, leader.id)
		}
	}
	t.Logf("leader %s", leader.id)

	m.network("lab", "grants")
	m.putACL("lab", ciDBTagged())
	preHook := m.eventIDs() // a webhook gets the events after its creation
	rcv := newReceiver(t)
	wh, err := m.admin.CreateWebhook(ctx, "lab", cc.WebhookCreate{URL: rcv.URL()})
	if err != nil {
		t.Fatalf("webhook create: %v", err)
	}
	rcv.setSecret(wh.Secret)

	db := m.up5("db", m.authKey("lab", "db"), m5Opts{})
	runner := m.up5("runner", m.authKey("lab", "ci"), m5Opts{})
	rdb := m.up5("rdb", m.authKey("lab", "db"), m5Opts{forcePath: "relay"})
	rrun := m.up5("rrun", m.authKey("lab", "ci"), m5Opts{forcePath: "relay"})
	db.listen(5432)
	rdb.listen(5432)
	conn := runner.connect(db.node, 5432)
	rrun.connect(rdb.node, 5432)
	rrun.waitPath(rdb.node, pathsel.Relay, pathTimeout)

	// A change made through one instance reaches long-polls held by the
	// other (the bus, H3): the agents poll through the balancer, so
	// whichever instance they wait on, the cut must come fast.
	other := m.live()[0]
	if other == leader {
		other = m.live()[1]
	}
	m.aclVia(m.direct(other), aclNoCI())
	took, ok := runner.tryUnreachable(db.IP(), 5432, aclWithin)
	m.need("H3", ok, "an ACL change on %s did not reach the agents in %s (bus)", other.id, took)
	m.aclVia(m.direct(leader), ciDBTagged())
	conn = runner.connect(db.node, 5432)

	// kill -9 of the leader, with a stream on the direct pair.
	s := startStream(t, "runner → db (direct)", conn)
	s.waitFlowing(t, 10, convergeTimeout)
	before := m.eventIDs()
	start := time.Now()
	leader.kill()
	next := m.waitLeader(leader, leaderWithin)
	t.Logf("%s leads %s after %s was killed", next.id, time.Since(start).Round(time.Millisecond), leader.id)
	s.waitFlowing(t, 20, convergeTimeout)
	if gap := s.finish(t); gap > 2*time.Second*raceSlowdown {
		t.Errorf("the direct pair stalled %s while the leader died", gap)
	}

	rrun.reachWithin(rdb.node, 5432, relayBack, "the relay (H4: served by the new leader)")
	t.Logf("relay pair back %s after the kill", time.Since(start).Round(time.Millisecond))

	m.aclVia(m.admin, aclNoCI()) // through the balancer: the survivor
	took = runner.eventuallyUnreachableNode(db.node, 5432, aclWithin)
	t.Logf("ACL change on the survivor reached runner in %s", took.Round(time.Millisecond))

	// Webhooks: every event of lab, the ones from before the kill too.
	var want []string
	for _, id := range append(before, m.eventIDs()...) {
		if !slices.Contains(preHook, id) && !slices.Contains(want, id) {
			want = append(want, id)
		}
	}
	deadline := time.Now().Add(leaderWithin)
	for {
		got := map[string]bool{}
		for _, e := range rcv.accepted() {
			got[e.ID] = true
		}
		var lost []string
		for _, id := range want {
			if !got[id] {
				lost = append(lost, id)
			}
		}
		if len(lost) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("webhook: %d of %d events never delivered after the leader died: %v", len(lost), len(want), lost)
		}
		m.clk.Advance(time.Second) // retries back off on the domain clock
		time.Sleep(200 * time.Millisecond)
	}
	rcv.checkSignatures()
	t.Logf("webhook: %d events, %d deliveries", len(want), len(rcv.deliveries()))
}

// ciDBTagged is ciDB with the lab's tags declared: set before any node
// carries them.
func ciDBTagged() aclDoc {
	d := ciDB()
	d.TagOwners = labTags()
	return d
}

// aclNoCI is ciDB without its rule: tag:ci reaches nothing.
func aclNoCI() aclDoc {
	return aclDoc{TagOwners: labTags(), Rules: []aclRule{{ID: "none", Src: []string{"tag:ci"}, Dst: []string{"tag:nothing"}, Ports: []int{1}}}}
}

// aclVia replaces lab's ACL through client c (an instance or the
// balancer).
func (m *m5env) aclVia(c *cc.Client, doc any) {
	m.t.Helper()
	if _, err := c.PutACL(context.Background(), "lab", aclJSON2(m.t, doc), 0); err != nil {
		m.t.Fatalf("PUT acl via %s: %v", c.BaseURL, err)
	}
}

// eventIDs are the IDs of lab's events so far, oldest first.
func (m *m5env) eventIDs() []string {
	m.t.Helper()
	var out []string
	q := cc.EventsQuery{Network: "lab", Limit: 200}
	for {
		l, err := m.admin.Events(context.Background(), q)
		if err != nil {
			m.t.Fatalf("events: %v", err)
		}
		for _, e := range l.Data {
			out = append(out, e.ID)
		}
		if len(l.Data) == 0 || l.NextCursor == "" || l.NextCursor == q.Cursor {
			return out
		}
		q.Cursor = l.NextCursor
	}
}

// echoFresh is echo for the first bytes of a connection that must work.
// Under -race it waits 4 × echoTimeout, as connect and reach do: over the
// relay that echo was measured at 4.4-5.5 s, so with echoTimeout (3 s) every
// retry with a new connection failed too (TestDemoM6, TestDemoM7). Without
// -race it is echo. Never use it to show that something is blocked: there a
// longer wait would only be a slower way to run out of time.
func echoFresh(c net.Conn) error {
	if raceSlowdown > 1 {
		return echoWithin(c, 4*echoTimeout)
	}
	return echo(c)
}

// reachWithin is connect with its own bound (a path that has to come
// back), failing with what. Only for paths that must work: it proves nothing
// about one that must not.
func (n *m5node) reachWithin(peer *node, port uint16, within time.Duration, what string) {
	n.e.t.Helper()
	ip := peer.IP()
	deadline := time.Now().Add(within)
	var last error
	for time.Now().Before(deadline) {
		c, err := n.dial(ip, port, 2*time.Second*raceSlowdown)
		if err == nil {
			if err = echoFresh(c); err == nil {
				c.Close()
				return
			}
			c.Close()
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	n.e.t.Fatalf("%s → %s:%d not back in %s: %s: %v", n.name, peer.name, port, within, what, last)
}

// aclJSON2 is aclJSON for any document (an aclDoc or an m5ACL).
func aclJSON2(t *testing.T, doc any) []byte {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
