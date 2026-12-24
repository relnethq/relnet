package e2e

import (
	"context"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestDemoM4 is the rootless twin of scripts/demo-m4.sh: the same nodes, ACL, rotation and sign-in, with netstack agents and
// a fake clock instead of network namespaces.
func TestDemoM4(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t, m4SSO)
	m.network("lab", "grants") // relnet network create lab -policy grants
	m.requireM4(append(append(append(m4aDNS, m4aACL...), m4bRot...), m4cSSO...)...)

	pg := m.up4("postgres-prod", m.authKey("lab", "db"), m4Opts{dns: true})
	runner := m.up4("runner", m.authKey("lab", "ci"), m4Opts{dns: true})
	other := m.up4("other", m.authKey("lab"), m4Opts{dns: true})
	pg.listen(5432)
	pg.listen(22)

	doc := ciDB()
	doc.Groups = map[string][]string{"group:dbas": {"user:alice@example.com"}}
	doc.Members = []string{"group:dbas"}
	doc.Rules = append(doc.Rules, aclRule{ID: "dbas", Src: []string{"group:dbas"}, Dst: []string{"tag:db"}, Ports: []int{5432}})

	bad := doc
	bad.Tests = append(append([]aclTest(nil), doc.Tests...), aclTest{From: "tag:ci", To: "tag:db", Port: 22, Expect: "allow"})
	if _, err := m.admin.PutACL(ctx, "lab", aclJSON(t, bad), 0); apiErr(err) == nil || apiErr(err).Status != http.StatusUnprocessableEntity {
		t.Fatalf("acl set with a failing test: %v, want 422", err)
	}
	v, err := m.admin.ValidateACL(ctx, "lab", aclJSON(t, doc)) // relnet acl validate
	if err != nil || !hasPair(v.Diff.Added, m.apiNode("lab", "runner"), m.apiNode("lab", "postgres-prod"), 5432) {
		t.Fatalf("acl validate: %+v %v, want +runner → postgres-prod:5432", v, err)
	}
	if a := m.putACL("lab", doc); a.Version != 1 { // relnet acl set -yes
		t.Fatalf("acl set: version %d, want 1", a.Version)
	}

	runner.waitResolves("postgres-prod.mesh", pg.IP())
	runner.waitResolves("postgres-prod.lab.mesh", pg.IP())
	other.waitRcode("postgres-prod.mesh", dnsmessage.RCodeNameError)
	conn := runner.connectName("postgres-prod.mesh:5432")
	runner.blocked(pg.node, 22)

	// Rotation with the connection open (tcp_echo_loop + rn nodes rotate).
	s := startStream(t, "runner → postgres-prod", conn)
	s.waitFlowing(t, 10, convergeTimeout)
	s.resetGap()
	before := m.apiNode("lab", "postgres-prod")
	oldRLN := pg.state().NodeKey
	if _, err := m.admin.RotateNode(ctx, "lab", before.ID); err != nil {
		t.Fatalf("nodes rotate: %v", err)
	}
	pg.needKeyRot(convergeTimeout)
	after := m.waitRotated("lab", "postgres-prod", before.PublicKey, convergeTimeout)
	if after.IP != before.IP || after.Name != before.Name {
		t.Fatalf("postgres-prod changed after rotation: %s %s → %s %s", before.Name, before.IP, after.Name, after.IP)
	}
	s.waitFlowing(t, 40, convergeTimeout)
	if gap := s.finish(t); gap >= rotationGap {
		t.Errorf("rotation gap %s, want < %s", gap.Round(time.Millisecond), rotationGap)
	}
	// The old rln_, after the overlap: 401 key_reused + event.
	deadline := time.Now().Add(convergeTimeout)
	for pg.state().NodeKey == oldRLN {
		if time.Now().After(deadline) {
			t.Fatal("postgres-prod never switched to its new node key")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := m.client(pg.state().NodeKey).Self(ctx); err != nil {
		t.Fatal(err)
	}
	m.clk.Advance(6 * time.Minute)
	m.sweep()
	if _, err := m.client(oldRLN).Self(ctx); apiErr(err) == nil || apiErr(err).Code != "key_reused" {
		t.Fatalf("old node key: %v, want 401 key_reused", err)
	}
	m.waitEvent("lab", "node.key_reuse_detected", 2*time.Second)

	// A person enrolls a laptop (relnet up -login) and reaches the database
	// through group:dbas.
	lap := m.enroll("laptop", newBrowser(t), m4Opts{dns: true})
	if n := m.apiNode("lab", "laptop"); n.Owner == nil || *n.Owner != "user:alice@example.com" {
		t.Fatalf("laptop owner %v, want user:alice@example.com", n.Owner)
	}
	lap.connectName("postgres-prod.mesh:5432")

	// relnet down: the OS resolver configuration goes with the agent.
	for _, n := range []*m4node{pg, runner, other, lap} {
		if err := n.stop(); err != nil {
			t.Errorf("%s: agent.Run: %v", n.name, err)
		}
		if s := n.dnscfg.Current(); s != nil {
			t.Errorf("%s: dnscfg still set after down: %+v", n.name, *s)
		}
	}
}
