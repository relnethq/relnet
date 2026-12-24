package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
)

// M4a scenarios (§0 goals 1-2): internal DNS
// (stream D) and the tag ACL (stream A). Every test builds its own control
// server, so they run in parallel.

// ---- DNS ----

// TestM4aDNSResolve: an agent resolves the name of the node its grant
// targets (Access.address, also <n>.<network>.<suffix>) and connects by
// name; a node that does not see it gets NXDOMAIN; outside the suffix the
// resolver refuses; AAAA is NODATA; PTR names mesh IPs; an alias resolves
// only where its target is visible; revoking the grant takes the name away;
// the OS resolver points at the node's resolver (dnscfg) and is cleared
// when the agent stops.
func TestM4aDNSResolve(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t)
	m.network("lab", "grants")
	m.requireM4(m4aDNS...)
	pg := m.up4("postgres-prod", m.authKey("lab", "db"), m4Opts{dns: true})
	runner := m.up4("runner", m.authKey("lab", "ci"), m4Opts{dns: true})
	other := m.up4("other", m.authKey("lab"), m4Opts{dns: true})
	pg.listen(5432)

	acc := m.grant("lab", cc.AccessCreate{Subject: "node:runner", Target: "node:postgres-prod", Ports: []int{5432}, TTL: "10m"})
	if acc.Address == nil || *acc.Address != "postgres-prod.mesh:5432" {
		t.Fatalf("access address %v, want postgres-prod.mesh:5432", acc.Address)
	}
	runner.waitResolves("postgres-prod.mesh", pg.IP())
	runner.waitResolves("postgres-prod.lab.mesh", pg.IP())
	runner.connectName(*acc.Address) // the agent's whole job: Access.address, no IPs
	runner.waitResolves("runner.mesh", runner.IP())
	other.waitResolves("other.lab.mesh", other.IP())
	other.waitRcode("postgres-prod.mesh", dnsmessage.RCodeNameError) // not visible to it
	runner.waitRcode("nope.mesh", dnsmessage.RCodeNameError)
	runner.waitRcode("example.com", dnsmessage.RCodeRefused) // no recursion, no forwarding

	r := runner.resolver()
	msg, err := r.query("postgres-prod.mesh", dnsmessage.TypeAAAA)
	if err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 0 {
		t.Errorf("AAAA postgres-prod.mesh = %v, %v; want NOERROR without answers (NODATA)", msg, err)
	}
	if msg != nil && msg.RecursionAvailable {
		t.Error("the resolver says recursion is available (RA=1)")
	}
	msg, err = r.query(reverseName(pg.IP()), dnsmessage.TypePTR)
	if err != nil || !hasPTR(msg, "postgres-prod.mesh.") && !hasPTR(msg, "postgres-prod.lab.mesh.") {
		t.Errorf("PTR %s = %v, %v; want postgres-prod's name", reverseName(pg.IP()), msg, err)
	}

	if _, err := m.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{{Name: "pg", Target: "node:postgres-prod"}}}); err != nil {
		t.Fatalf("PUT dns: %v", err)
	}
	runner.waitResolves("pg.mesh", pg.IP())
	runner.waitResolves("pg.lab.mesh", pg.IP())
	other.waitRcode("pg.mesh", dnsmessage.RCodeNameError) // its target is hidden from other

	if s := runner.dnscfg.Current(); s == nil {
		t.Error("the agent never configured the OS resolver (dnscfg Set)")
	} else {
		srv := runner.needDNS()
		if s.Server != srv || !slices.Contains(s.Domains, "mesh") || !slices.Contains(s.Domains, "lab.mesh") {
			t.Errorf("dnscfg settings %+v, want server %s and domains mesh, lab.mesh", *s, srv)
		}
	}
	if st := runner.status().DNS; st == nil || st.Server == "" {
		t.Errorf("relnet status has no dns block: %+v", st)
	}

	m.revoke("lab", acc.ID)
	runner.waitRcode("postgres-prod.mesh", dnsmessage.RCodeNameError)

	if err := runner.stop(); err != nil {
		t.Fatalf("runner: agent.Run: %v", err)
	}
	if s := runner.dnscfg.Current(); s != nil {
		t.Errorf("dnscfg still set after the agent stopped: %+v", *s)
	}
	if l := runner.dnscfg.Log(); len(l) == 0 || l[len(l)-1] != "clear" {
		t.Errorf("dnscfg calls %v, want a final clear", l)
	}
}

func reverseName(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
}

func hasPTR(m *dnsmessage.Message, name string) bool {
	if m == nil {
		return false
	}
	for _, a := range m.Answers {
		if p, ok := a.Body.(*dnsmessage.PTRResource); ok && strings.EqualFold(p.PTR.String(), name) {
			return true
		}
	}
	return false
}

// ---- ACL ----

// aclNodes starts the ACL lab of the demo: postgres-prod (tag db, 5432 and
// 22 listening), runner (tag ci) and other (no tag). up is up4 or the
// frozen harness's M3-shaped agent.
func aclNodes(m *m4env, up func(name, key string) *node) (pg, runner, other *node) {
	m.t.Helper()
	pg = up("postgres-prod", m.authKey("lab", "db"))
	runner = up("runner", m.authKey("lab", "ci"))
	other = up("other", m.authKey("lab"))
	// Registered before tests name them (grants check node:<name>; on
	// PostgreSQL registration takes longer, M5 F0).
	for _, n := range []*node{pg, runner, other} {
		n.waitRunning()
	}
	pg.listen(5432)
	pg.listen(22)
	return pg, runner, other
}

func (m *m4env) up4Plain(name, key string) *node { return m.up4(name, key, m4Opts{}).node }

func aclJSON(t *testing.T, d aclDoc) []byte {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// hasPair reports whether pairs has from → to (names or IDs) with port.
func hasPair(pairs []cc.ACLPair, from, to cc.Node, port int) bool {
	for _, p := range pairs {
		if (p.From == from.Name || p.From == from.ID) && (p.To == to.Name || p.To == to.ID) && (p.All || slices.Contains(p.Ports, port)) {
			return true
		}
	}
	return false
}

func apiErr(err error) *cc.Error {
	var ce *cc.Error
	if errors.As(err, &ce) {
		return ce
	}
	return nil
}

// TestM4aACLTags: PUT of a tag ACL whose embedded test fails is refused
// (422) and changes nothing; validate shows the diff before applying; the
// applied ACL lets ci reach db:5432 and nothing else, and access/check
// agrees; a stale If-Match is 412, an identical document no new version;
// rules: [] closes everything again and rollback restores it.
func TestM4aACLTags(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t)
	m.network("lab", "grants")
	m.requireM4(m4aACL...)
	pg, runner, other := aclNodes(m, m.up4Plain)
	runner.listen(5432) // for the reverse direction, which the rule does not open

	bad := ciDB()
	bad.Tests = append(bad.Tests, aclTest{From: "tag:ci", To: "tag:db", Port: 22, Expect: "allow"})
	_, err := m.admin.PutACL(ctx, "lab", aclJSON(t, bad), 0)
	if ce := apiErr(err); ce == nil || ce.Status != http.StatusUnprocessableEntity || ce.Code != "acl_test_failed" || ce.Validation == nil {
		t.Fatalf("PUT acl with a failing test: %v, want 422 acl_test_failed with the validation", err)
	} else if !slices.ContainsFunc(ce.Validation.Tests, func(r cc.ACLTestResult) bool { return !r.Passed && r.Index == 2 }) {
		t.Errorf("validation tests %+v, want test 2 failed", ce.Validation.Tests)
	}
	if a, err := m.admin.GetACL(ctx, "lab"); err != nil || a.Version != 0 {
		t.Fatalf("ACL after a refused PUT: %+v %v, want version 0", a, err)
	}
	runner.blocked(pg, 5432)

	good := aclJSON(t, ciDB())
	v, err := m.admin.ValidateACL(ctx, "lab", good)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	pgAPI, runnerAPI := m.apiNode("lab", "postgres-prod"), m.apiNode("lab", "runner")
	if !v.Valid || !hasPair(v.Diff.Added, runnerAPI, pgAPI, 5432) || len(v.Diff.Removed) != 0 {
		t.Errorf("validate: %+v, want valid with runner → postgres-prod:5432 added", v)
	}
	a, err := m.admin.PutACL(ctx, "lab", good, 0)
	if err != nil || a.Version != 1 {
		t.Fatalf("PUT acl: %+v %v, want version 1", a, err)
	}
	m.waitEvent("lab", "acl.updated", 2*time.Second)

	runner.connect(pg, 5432)
	runner.blocked(pg, 22)
	other.blocked(pg, 5432)
	pg.blocked(runner, 5432) // one-way: src opens towards dst

	res, err := m.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:runner", To: "node:postgres-prod", Port: 5432})
	if err != nil || !res.Allowed || res.Reason != "acl" || !slices.Contains(res.ACLRules, "v1:ci-db") {
		t.Errorf("access/check runner → postgres-prod:5432 = %+v %v, want allowed by acl v1:ci-db", res, err)
	}
	if res, err := m.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:runner", To: "node:postgres-prod", Port: 22}); err != nil || res.Allowed {
		t.Errorf("access/check runner → postgres-prod:22 = %+v %v, want denied", res, err)
	}

	if _, err := m.admin.PutACL(ctx, "lab", good, 7); apiErr(err) == nil || apiErr(err).Status != http.StatusPreconditionFailed {
		t.Errorf("PUT with If-Match v7 (current v1): %v, want 412", err)
	}
	if a, err := m.admin.PutACL(ctx, "lab", good, 1); err != nil || a.Version != 1 {
		t.Errorf("PUT of the same document: %+v %v, want version 1 again", a, err)
	}

	if a := m.putACL("lab", aclDoc{Rules: []aclRule{}}); a.Version != 2 {
		t.Fatalf("PUT rules: [] → version %d, want 2", a.Version)
	}
	runner.eventuallyBlocked(pg, 5432)
	if a, err := m.admin.RollbackACL(ctx, "lab", 1); err != nil || a.Version != 3 {
		t.Fatalf("rollback to 1: %+v %v, want version 3", a, err)
	}
	runner.connect(pg, 5432)
	if vs, err := m.admin.ACLVersions(ctx, "lab"); err != nil || len(vs) != 3 {
		t.Errorf("ACL versions: %d %v, want 3", len(vs), err)
	}
}

// TestM4aM3AgentACL: an agent that knows nothing of M4 (the frozen M3
// harness: no DNS, no rotation) enforces ACL rules: they reach it as
// ordinary rules of its network map (H9).
func TestM4aM3AgentACL(t *testing.T) {
	t.Parallel()
	m := newM4(t)
	m.network("lab", "grants")
	m.requireM4(m4aACL...)
	pg, runner, other := aclNodes(m, m.up)
	m.putACL("lab", ciDB())
	runner.connect(pg, 5432)
	runner.blocked(pg, 22)
	other.blocked(pg, 5432)
}

// TestM4aGrantAndACL: ACL and grants add up (Q2 a): a temporary grant opens
// what the ACL does not, and when it expires only the grant's traffic stops.
func TestM4aGrantAndACL(t *testing.T) {
	t.Parallel()
	m := newM4(t)
	m.network("lab", "grants")
	m.requireM4(m4aACL...)
	pg, runner, other := aclNodes(m, m.up4Plain)
	m.putACL("lab", ciDB())
	m.grant("lab", cc.AccessCreate{Subject: "node:other", Target: "node:postgres-prod", Ports: []int{22}, TTL: "2m"})

	conn := other.connect(pg, 22)
	other.blocked(pg, 5432)
	runner.connect(pg, 5432)
	runner.blocked(pg, 22)

	m.clk.Advance(3 * time.Minute)
	m.sweep()
	waitCut(t, conn, "grant expiry")
	other.eventuallyBlocked(pg, 22)
	runner.connect(pg, 5432) // permanent: time does not touch the ACL
}
