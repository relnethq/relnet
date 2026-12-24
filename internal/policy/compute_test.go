package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

func node(name string, tags ...string) Node {
	return Node{ID: "node_" + name, Name: name, IP: netip.MustParseAddr("100.64.0.1"), Tags: tags}
}

// identity is a node that joined with grant accessID's join key.
func identity(name, subject, accessID string) Node {
	n := node(name)
	n.Subject, n.AccessID = &subject, &accessID
	return n
}

func grant(id, subject, target string, ports ...int) Grant {
	return Grant{ID: id, Subject: subject, Target: target, Ports: ports, ExpiresAt: now.Add(time.Hour), Active: true}
}

func rulesString(rs []Rule) string {
	if len(rs) == 0 {
		return "-"
	}
	var parts []string
	for _, r := range rs {
		if r.All {
			parts = append(parts, "all")
			continue
		}
		parts = append(parts, fmt.Sprintf("%s%v", *r.AccessID, r.Ports))
	}
	return strings.Join(parts, ",")
}

// summary renders self's views as "peer in=... out=..." lines.
func summary(self Node, nodes []Node, grants []Grant, policy string) []string {
	views, _ := Compute(policy, self, nodes, grants, now)
	byID := map[string]string{}
	for _, n := range nodes {
		byID[n.ID] = n.Name
	}
	out := []string{}
	for _, v := range views {
		out = append(out, fmt.Sprintf("%s in=%s out=%s", byID[v.PeerID], rulesString(v.In), rulesString(v.Out)))
	}
	return out
}

func TestComputeTable(t *testing.T) {
	a, b, c := node("a"), node("b"), node("c")
	ci, db1, db2 := node("ci", "ci"), node("db1", "db"), node("db2", "db")
	bot := identity("bot", "agent:bot", "g1")
	bot2 := identity("bot2", "agent:bot", "g2")
	expired := grant("g1", "agent:bot", "node:b", 5432)
	expired.ExpiresAt = now.Add(-time.Second)
	revoked := grant("g1", "agent:bot", "node:b", 5432)
	revoked.Active = false
	nodeExpired := grant("g1", "node:a", "node:b", 5432)
	nodeExpired.ExpiresAt = now
	nodeRevoked := grant("g1", "node:a", "node:b", 5432)
	nodeRevoked.Active = false
	gone := node("gone")
	gone.ExpiresAt = ptr(now.Add(-time.Minute))

	cases := []struct {
		name   string
		policy string
		self   Node
		nodes  []Node
		grants []Grant
		want   []string
	}{
		{"open mesh", Open, a, []Node{a, b, c}, nil,
			[]string{"b in=all out=all", "c in=all out=all"}},
		{"open ignores node grants (P26)", Open, a, []Node{a, b}, []Grant{grant("g1", "node:a", "node:b", 22)},
			[]string{"b in=all out=all"}},
		{"open ignores tag grants (P26)", Open, db1, []Node{ci, db1}, []Grant{grant("g1", "tag:ci", "tag:db", 5432)},
			[]string{"ci in=all out=all"}},
		{"open: expired peers are not seen", Open, a, []Node{a, b, gone}, nil,
			[]string{"b in=all out=all"}},
		{"open: identity node sees only its target (P2)", Open, bot, []Node{a, b, bot}, []Grant{grant("g1", "agent:bot", "node:b", 5432)},
			[]string{"b in=- out=g1[5432]"}},
		{"open: target sees the identity node with In", Open, b, []Node{a, b, bot}, []Grant{grant("g1", "agent:bot", "node:b", 5432)},
			[]string{"a in=all out=all", "bot in=g1[5432] out=-"}},
		{"open: others do not see the identity node", Open, a, []Node{a, b, bot}, []Grant{grant("g1", "agent:bot", "node:b", 5432)},
			[]string{"b in=all out=all"}},
		{"open: identity grant expired", Open, b, []Node{b, bot}, []Grant{expired}, []string{}},
		{"open: identity grant revoked", Open, bot, []Node{b, bot}, []Grant{revoked}, []string{}},
		{"grants: nothing without grants", Grants, a, []Node{a, b, c}, nil, []string{}},
		{"grants: node grant, subject sees Out", Grants, a, []Node{a, b, c}, []Grant{grant("g1", "node:a", "node:b", 5432)},
			[]string{"b in=- out=g1[5432]"}},
		{"grants: node grant, target sees In", Grants, b, []Node{a, b, c}, []Grant{grant("g1", "node:a", "node:b", 5432)},
			[]string{"a in=g1[5432] out=-"}},
		{"grants: node grant, bystander sees nothing", Grants, c, []Node{a, b, c}, []Grant{grant("g1", "node:a", "node:b", 5432)},
			[]string{}},
		{"grants: node grant expired", Grants, a, []Node{a, b}, []Grant{nodeExpired}, []string{}},
		{"grants: node grant revoked", Grants, b, []Node{a, b}, []Grant{nodeRevoked}, []string{}},
		{"grants: tag grant from the subject side", Grants, ci, []Node{ci, db1, db2, a}, []Grant{grant("g1", "tag:ci", "tag:db", 5432)},
			[]string{"db1 in=- out=g1[5432]", "db2 in=- out=g1[5432]"}},
		{"grants: tag grant from the target side", Grants, db2, []Node{ci, db1, db2}, []Grant{grant("g1", "tag:ci", "tag:db", 5432)},
			[]string{"ci in=g1[5432] out=-"}},
		{"grants: tag grant, expired", Grants, db2, []Node{ci, db2}, []Grant{func() Grant {
			g := grant("g1", "tag:ci", "tag:db", 5432)
			g.ExpiresAt = now.Add(-time.Hour)
			return g
		}()}, []string{}},
		{"grants: identity node", Grants, bot, []Node{a, b, bot}, []Grant{grant("g1", "agent:bot", "node:b", 5432)},
			[]string{"b in=- out=g1[5432]"}},
		{"grants: identity target side", Grants, b, []Node{a, b, bot}, []Grant{grant("g1", "agent:bot", "node:b", 5432)},
			[]string{"bot in=g1[5432] out=-"}},
		{"same subject, 2 grants: node sees only its own grant's target (P27)", Grants, bot, []Node{b, c, bot, bot2},
			[]Grant{grant("g1", "agent:bot", "node:b", 5432), grant("g2", "agent:bot", "node:c", 22)},
			[]string{"b in=- out=g1[5432]"}},
		{"same subject, 2 grants: the other target does not see it (P27)", Grants, c, []Node{b, c, bot, bot2},
			[]Grant{grant("g1", "agent:bot", "node:b", 5432), grant("g2", "agent:bot", "node:c", 22)},
			[]string{"bot2 in=g2[22] out=-"}},
		{"same subject, 2 grants: open network too (P27)", Open, bot2, []Node{b, c, bot, bot2},
			[]Grant{grant("g1", "agent:bot", "node:b", 5432), grant("g2", "agent:bot", "node:c", 22)},
			[]string{"c in=- out=g2[22]"}},
		{"two grants on one pair: two rules, sorted by grant", Grants, b, []Node{a, b},
			[]Grant{grant("g2", "node:a", "node:b", 22), grant("g1", "tag:x", "node:b", 1), grant("g0", "node:a", "node:b", 5432, 5433)},
			[]string{"a in=g0[5432 5433],g2[22] out=-"}},
		{"both directions", Grants, a, []Node{a, b},
			[]Grant{grant("g1", "node:a", "node:b", 22), grant("g2", "node:b", "node:a", 80)},
			[]string{"b in=g2[80] out=g1[22]"}},
		{"identity nodes are never selected by node:/tag: (P2)", Grants, a, []Node{a, bot},
			[]Grant{grant("g9", "node:a", "node:bot", 22), grant("g8", "node:bot", "node:a", 22)}, []string{}},
		{"a node does not see itself", Grants, a, []Node{a}, []Grant{grant("g1", "node:a", "node:a", 22)}, []string{}},
		{"unknown policy fails closed", "bogus", a, []Node{a, b}, nil, []string{}},
		{"expired self sees nothing", Open, gone, []Node{a, gone}, nil, []string{}},
		{"open: regular node grants to identity target are ignored", Open, a, []Node{a, b}, []Grant{grant("g1", "agent:x", "node:b", 1)},
			[]string{"b in=all out=all"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := summary(tc.self, tc.nodes, tc.grants, tc.policy)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestComputeNextChange(t *testing.T) {
	a, b, c := node("a"), node("b"), node("c")
	b.ExpiresAt = ptr(now.Add(30 * time.Minute))
	c.ExpiresAt = ptr(now.Add(5 * time.Minute)) // not visible in grants: must not count
	g := grant("g1", "node:a", "node:b", 22)
	g.ExpiresAt = now.Add(time.Hour)
	_, next := Compute(Grants, a, []Node{a, b, c}, []Grant{g}, now)
	if next == nil || !next.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("next change %v, want the peer's expiry", next)
	}
	g.ExpiresAt = now.Add(10 * time.Minute)
	_, next = Compute(Grants, a, []Node{a, b, c}, []Grant{g}, now)
	if next == nil || !next.Equal(g.ExpiresAt) {
		t.Fatalf("next change %v, want the rule's expiry", next)
	}
	if _, next := Compute(Open, a, []Node{a, node("d")}, nil, now); next != nil {
		t.Fatalf("open mesh without expiries: next %v", next)
	}
	views, _ := Compute(Open, a, []Node{a, b}, nil, now)
	if views[0].In == nil || views[0].Out == nil || views[0].In[0].Ports == nil {
		t.Fatal("rules and ports must be non-nil (JSON arrays)")
	}
}

// FuzzCompute: in a grants network every view comes from an active,
// unexpired grant; nobody sees itself; output is sorted; identity nodes see
// only targets of their own grant.
func FuzzCompute(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}, uint8(0), true)
	f.Add([]byte("some arbitrary seed bytes for nodes and grants"), uint8(3), false)
	f.Fuzz(func(t *testing.T, data []byte, selfIdx uint8, grantsPolicy bool) {
		next := func() byte {
			if len(data) == 0 {
				return 0
			}
			b := data[0]
			data = data[1:]
			return b
		}
		names := []string{"a", "b", "c", "d", "e"}
		tags := []string{"x", "y"}
		nGrants := int(next() % 6)
		var grants []Grant
		for i := range nGrants {
			var subj string
			switch next() % 3 {
			case 0:
				subj = "node:" + names[next()%5]
			case 1:
				subj = "tag:" + tags[next()%2]
			default:
				subj = "agent:" + names[next()%5]
			}
			tgt := "node:" + names[next()%5]
			if next()%2 == 0 {
				tgt = "tag:" + tags[next()%2]
			}
			g := grant(fmt.Sprintf("g%d", i), subj, tgt, int(next())+1)
			g.Active = next()%4 != 0
			g.ExpiresAt = now.Add(time.Duration(int(next())-64) * time.Minute)
			grants = append(grants, g)
		}
		var nodes []Node
		for i := range int(next()%6) + 1 {
			n := node(fmt.Sprintf("%s%d", names[next()%5], i%2))
			n.ID = fmt.Sprintf("node_%d", i)
			if next()%2 == 0 {
				n.Tags = []string{tags[next()%2]}
			}
			if k := next(); k%3 == 0 && nGrants > 0 {
				g := grants[int(k)%nGrants]
				n = identity(n.Name, g.Subject, g.ID)
				n.ID = fmt.Sprintf("node_%d", i)
			}
			if next()%5 == 0 {
				n.ExpiresAt = ptr(now.Add(time.Duration(int(next())-128) * time.Minute))
			}
			nodes = append(nodes, n)
		}
		self := nodes[int(selfIdx)%len(nodes)]
		policy := Open
		if grantsPolicy {
			policy = Grants
		}
		views, nextChange := Compute(policy, self, nodes, grants, now)
		if nextChange != nil && !nextChange.After(now) {
			t.Fatalf("next change %v not after now", nextChange)
		}
		live := map[string]Grant{}
		for _, g := range grants {
			if g.Active && g.ExpiresAt.After(now) {
				live[g.ID] = g
			}
		}
		byID := map[string]Node{}
		for _, n := range nodes {
			byID[n.ID] = n
		}
		for i, v := range views {
			if v.PeerID == self.ID {
				t.Fatal("self in its own views")
			}
			if v.In == nil || v.Out == nil || len(v.In)+len(v.Out) == 0 {
				t.Fatalf("view without rules: %+v", v)
			}
			if i > 0 && byID[views[i-1].PeerID].Name > byID[v.PeerID].Name {
				t.Fatal("views not sorted by name")
			}
			for _, r := range append(slices.Clone(v.In), v.Out...) {
				if r.AccessID == nil {
					if policy == Grants || self.Subject != nil || byID[v.PeerID].Subject != nil || !r.All {
						t.Fatalf("mesh rule where there must be none: %+v", v)
					}
					continue
				}
				g, ok := live[*r.AccessID]
				if !ok {
					t.Fatalf("rule from inactive grant %s", *r.AccessID)
				}
				if self.Subject != nil && *self.AccessID != g.ID {
					t.Fatalf("identity node %s sees through grant %s (P27)", self.Name, g.ID)
				}
			}
		}
	})
}

// ---- M4 (stream A, A2): ACL grants, "*", user: (Q3), the index and its cache ----

func aclGrant(id, subject, target string, ports ...int) Grant {
	return Grant{ID: id, Subject: subject, Target: target, Ports: ports, Active: true, Permanent: true, Source: SourceACL}
}

func allPorts(g Grant) Grant { g.All, g.Ports = true, nil; return g }

func owned(name, email string, tags ...string) Node {
	n := node(name, tags...)
	n.Owner = ptr("user:" + email)
	return n
}

// rulesStr renders rules with their source: m=mesh, a:<access id>, l:<acl rule>.
func rulesStr(rs []Rule) string {
	if len(rs) == 0 {
		return "-"
	}
	var parts []string
	for _, r := range rs {
		var s string
		switch r.Source {
		case SourceMesh:
			s = "m"
		case SourceACL:
			s = "l:" + *r.ACLRule
		default:
			s = "a:" + *r.AccessID
		}
		if r.All {
			s += "[all]"
		} else {
			s += fmt.Sprint(r.Ports)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ",")
}

func aclSummary(policy string, self Node, nodes []Node, grants []Grant) []string {
	views, _ := Compute(policy, self, nodes, grants, now)
	byID := map[string]string{}
	for _, n := range nodes {
		byID[n.ID] = n.Name
	}
	out := []string{}
	for _, v := range views {
		out = append(out, fmt.Sprintf("%s in=%s out=%s", byID[v.PeerID], rulesStr(v.In), rulesStr(v.Out)))
	}
	return out
}

// TestComputeQ3UserCases is PROTOCOL-M4 §2.3 at the policy level: user:
// is a person and selects their untagged SSO nodes, in ACL rules and in
// grants alike; identities are never selected.
func TestComputeQ3UserCases(t *testing.T) {
	lapA, lapADB, lapB := owned("lap-a", "alice@x.com"), owned("lap-a-db", "alice@x.com", "db"), owned("lap-b", "bob@x.com")
	srv, db1 := node("srv"), node("db1", "db")
	bot := identity("bot", "agent:alice@x.com", "acc7")
	all := []Node{lapA, lapADB, lapB, srv, db1, bot}
	userDB := aclGrant("v1:r", "user:alice@x.com", "tag:db", 5432)
	star := allPorts(aclGrant("v1:s", "*", "tag:db"))
	toUser := aclGrant("v1:t", "node:srv", "user:alice@x.com", 22)
	accUser := grant("acc1", "user:alice@x.com", "tag:db", 5432)
	accAgent := grant("acc7", "agent:alice@x.com", "node:srv", 22)

	cases := []struct {
		name   string
		policy string
		self   Node
		grants []Grant
		want   []string
	}{
		{"1: user: src reaches tag:db from lap-a", Grants, lapA, []Grant{userDB}, []string{"db1 in=- out=l:v1:r[5432]", "lap-a-db in=- out=l:v1:r[5432]"}},
		{"1: db1 sees lap-a only", Grants, db1, []Grant{userDB}, []string{"lap-a in=l:v1:r[5432] out=-"}},
		{"1: tagged lap-a-db is not alice as src", Grants, lapADB, []Grant{userDB}, []string{"lap-a in=l:v1:r[5432] out=-"}},
		{"1: bob's laptop no", Grants, lapB, []Grant{userDB}, []string{}},
		{"1: srv no", Grants, srv, []Grant{userDB}, []string{}},
		{"1: identity of the same email no", Grants, bot, []Grant{userDB}, []string{}},
		{"3: * reaches db1 from everyone regular", Grants, db1, []Grant{star},
			[]string{"lap-a in=l:v1:s[all] out=-", "lap-a-db in=l:v1:s[all] out=l:v1:s[all]", "lap-b in=l:v1:s[all] out=-", "srv in=l:v1:s[all] out=-"}},
		{"3: * never matches an identity", Grants, bot, []Grant{star}, []string{}},
		{"4: user: as dst is lap-a only", Grants, srv, []Grant{toUser}, []string{"lap-a in=- out=l:v1:t[22]"}},
		{"5: user: grant is temporal and from lap-a", Grants, db1, []Grant{accUser}, []string{"lap-a in=a:acc1[5432] out=-"}},
		{"5: user: grant ignored by lap-b", Grants, lapB, []Grant{accUser}, []string{}},
		{"7: agent: grant is the identity's", Grants, srv, []Grant{accAgent}, []string{"bot in=a:acc7[22] out=-"}},
		{"7: agent: grant is not alice's laptop", Grants, lapA, []Grant{accAgent}, []string{}},
		{"9: user: grant not enforced in open (P26)", Open, db1, []Grant{accUser},
			[]string{"lap-a in=m[all] out=m[all]", "lap-a-db in=m[all] out=m[all]", "lap-b in=m[all] out=m[all]", "srv in=m[all] out=m[all]"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := aclSummary(tc.policy, tc.self, all, tc.grants); !slices.Equal(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestComputeACLGrants(t *testing.T) {
	a, b, c := node("a"), node("b"), node("c")
	ci, db := node("ci", "ci"), node("db", "db", "pg")
	bot := identity("bot", "agent:bot", "v1:x") // an AccessID equal to an ACL rule ID must not matter
	old := aclGrant("v1:o", "tag:ci", "tag:db", 22)
	old.ExpiresAt = now.Add(-time.Hour) // permanent: the date is ignored
	temp := aclGrant("v1:t", "tag:ci", "tag:db", 23)
	temp.Permanent, temp.ExpiresAt = false, now.Add(-time.Second) // not permanent: expired
	inactive := aclGrant("v1:i", "tag:ci", "tag:db", 24)
	inactive.Active = false
	notPermAccess := grant("acc1", "tag:ci", "tag:db", 25)
	notPermAccess.Permanent, notPermAccess.ExpiresAt = true, now.Add(-time.Second) // Permanent only counts for acl
	cases := []struct {
		name   string
		policy string
		self   Node
		nodes  []Node
		grants []Grant
		want   []string
	}{
		{"acl rule both ways", Grants, ci, []Node{ci, db, a}, []Grant{aclGrant("v1:ci-db", "tag:ci", "tag:db", 5432)},
			[]string{"db in=- out=l:v1:ci-db[5432]"}},
		{"acl rule, target side", Grants, db, []Node{ci, db, a}, []Grant{aclGrant("v1:ci-db", "tag:ci", "tag:db", 5432)},
			[]string{"ci in=l:v1:ci-db[5432] out=-"}},
		{"all_ports", Grants, db, []Node{ci, db}, []Grant{allPorts(aclGrant("v1:0", "tag:ci", "tag:db"))},
			[]string{"ci in=l:v1:0[all] out=-"}},
		{"permanent ignores expires_at; non-permanent expires; inactive skipped; Permanent only for acl", Grants, db, []Node{ci, db},
			[]Grant{old, temp, inactive, notPermAccess}, []string{"ci in=l:v1:o[22] out=-"}},
		{"open: acl not enforced (Q2)", Open, db, []Node{ci, db}, []Grant{aclGrant("v1:r", "tag:ci", "tag:db", 5432)},
			[]string{"ci in=m[all] out=m[all]"}},
		{"identity never matched, not even by AccessID == rule ID (Q29)", Grants, bot, []Node{a, bot},
			[]Grant{aclGrant("v1:x", "agent:bot", "node:a", 1), aclGrant("v1:x", "*", "*", 2)}, []string{}},
		{"identity never matched from the other side", Grants, a, []Node{a, bot},
			[]Grant{aclGrant("v1:x", "agent:bot", "node:a", 1), aclGrant("v1:x", "*", "*", 2)}, []string{}},
		{"group: never reaches Compute: matches nothing", Grants, a, []Node{a, b}, []Grant{aclGrant("v1:g", "group:x", "*", 1)}, []string{}},
		{"* as access grant subject matches nothing", Grants, b, []Node{a, b}, []Grant{grant("acc1", "*", "node:b", 1)}, []string{}},
		{"union with access grants, sorted mesh/access/acl", Grants, db, []Node{ci, db},
			[]Grant{aclGrant("v1:b", "tag:ci", "tag:db", 2), grant("acc2", "tag:ci", "tag:db", 9), aclGrant("v1:a", "node:ci", "tag:pg", 3), grant("acc1", "node:ci", "node:db", 1)},
			[]string{"ci in=a:acc1[1],a:acc2[9],l:v1:a[3],l:v1:b[2] out=-"}},
		{"one acl rule matched twice (src × dst) gives one rule", Grants, db, []Node{ci, db},
			[]Grant{aclGrant("v1:r", "tag:ci", "tag:db", 5432), aclGrant("v1:r", "node:ci", "tag:db", 5432), aclGrant("v1:r", "tag:ci", "tag:pg", 5432)},
			[]string{"ci in=l:v1:r[5432] out=-"}},
		{"* both sides", Grants, c, []Node{a, b, c}, []Grant{aclGrant("v1:all", "*", "*", 80)},
			[]string{"a in=l:v1:all[80] out=l:v1:all[80]", "b in=l:v1:all[80] out=l:v1:all[80]"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := aclSummary(tc.policy, tc.self, tc.nodes, tc.grants); !slices.Equal(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestComputeACLRuleFields(t *testing.T) {
	ci, db := node("ci", "ci"), node("db", "db")
	views, next := Compute(Grants, db, []Node{ci, db}, []Grant{aclGrant("v3:ci-db", "tag:ci", "tag:db", 5432)}, now)
	if len(views) != 1 || len(views[0].In) != 1 || next != nil {
		t.Fatalf("views %+v next %v", views, next)
	}
	r := views[0].In[0]
	if r.Source != SourceACL || r.AccessID != nil || r.ACLRule == nil || *r.ACLRule != "v3:ci-db" || r.ExpiresAt != nil || r.All ||
		!slices.Equal(r.Ports, []int{5432}) {
		t.Fatalf("rule %+v", r)
	}
	views, _ = Compute(Grants, db, []Node{ci, db}, []Grant{allPorts(aclGrant("v3:x", "tag:ci", "tag:db"))}, now)
	if r := views[0].In[0]; !r.All || r.Ports == nil || len(r.Ports) != 0 {
		t.Fatalf("all_ports rule %+v", r)
	}
	views, _ = Compute(Grants, db, []Node{ci, db}, []Grant{grant("acc1", "tag:ci", "tag:db", 1)}, now)
	if r := views[0].In[0]; r.Source != SourceAccess || r.AccessID == nil || r.ACLRule != nil {
		t.Fatalf("access rule %+v", r)
	}
}

// ---- reference implementation: the semantics written plainly, O(n·g) ----

func refMatch(sel string, acl bool, n Node) bool {
	if n.Subject != nil {
		return false
	}
	switch {
	case sel == "*":
		return acl
	case strings.HasPrefix(sel, "node:"):
		return n.Name == sel[5:]
	case strings.HasPrefix(sel, "tag:"):
		return slices.Contains(n.Tags, sel[4:])
	case strings.HasPrefix(sel, "user:"):
		return len(n.Tags) == 0 && n.Owner != nil && *n.Owner == sel
	}
	return false
}

func refSelector(g Grant) bool {
	return g.Source == SourceACL || strings.HasPrefix(g.Subject, "node:") || strings.HasPrefix(g.Subject, "tag:") ||
		strings.HasPrefix(g.Subject, "user:")
}

func refSubject(g Grant, n Node) bool {
	if refSelector(g) {
		return refMatch(g.Subject, g.Source == SourceACL, n)
	}
	return n.Subject != nil && n.AccessID != nil && *n.AccessID == g.ID
}

func refCompute(pol string, self Node, nodes []Node, grants []Grant, now time.Time) ([]View, *time.Time) {
	alive := func(n Node) bool { return n.ExpiresAt == nil || n.ExpiresAt.After(now) }
	if !alive(self) {
		return []View{}, nil
	}
	peers := map[string]Node{}
	for _, n := range nodes {
		if n.ID != self.ID && alive(n) {
			peers[n.ID] = n
		}
	}
	type acc struct{ in, out []Rule }
	views := map[string]*acc{}
	view := func(id string) *acc {
		if views[id] == nil {
			views[id] = &acc{}
		}
		return views[id]
	}
	ids := make([]string, 0, len(peers))
	for id := range peers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if pol == Open && self.Subject == nil {
		for _, id := range ids {
			if peers[id].Subject == nil {
				view(id).in = append(view(id).in, Rule{All: true, Ports: []int{}, Source: SourceMesh})
				view(id).out = append(view(id).out, Rule{All: true, Ports: []int{}, Source: SourceMesh})
			}
		}
	}
	has := func(rs []Rule, r Rule) bool {
		for _, x := range rs {
			if x.Source == SourceACL && reflect.DeepEqual(x, r) {
				return true
			}
		}
		return false
	}
	for _, g := range grants {
		acl := g.Source == SourceACL
		if !g.Active || !((g.Permanent && acl) || g.ExpiresAt.After(now)) {
			continue
		}
		if pol == Open && refSelector(g) {
			continue
		}
		mk := func() Rule {
			if acl {
				id := g.ID
				ports := slices.Clone(g.Ports)
				if ports == nil {
					ports = []int{}
				}
				r := Rule{All: g.All, Ports: ports, Source: SourceACL, ACLRule: &id}
				if !g.Permanent {
					e := g.ExpiresAt
					r.ExpiresAt = &e
				}
				return r
			}
			id, e := g.ID, g.ExpiresAt
			return Rule{AccessID: &id, All: g.All, Ports: slices.Clone(g.Ports), ExpiresAt: &e, Source: SourceAccess}
		}
		for _, id := range ids {
			p := peers[id]
			if refSubject(g, self) && refMatch(g.Target, acl, p) {
				if r := mk(); !has(view(id).out, r) {
					view(id).out = append(view(id).out, r)
				}
			}
			if refMatch(g.Target, acl, self) && refSubject(g, p) {
				if r := mk(); !has(view(id).in, r) {
					view(id).in = append(view(id).in, r)
				}
			}
		}
	}
	rank := func(r Rule) int {
		switch r.Source {
		case SourceMesh:
			return 0
		case SourceACL:
			return 2
		}
		return 1
	}
	key := func(r Rule) string {
		if r.ACLRule != nil {
			return *r.ACLRule
		}
		if r.AccessID != nil {
			return *r.AccessID
		}
		return ""
	}
	sortR := func(rs []Rule) {
		slices.SortStableFunc(rs, func(a, b Rule) int {
			if rank(a) != rank(b) {
				return rank(a) - rank(b)
			}
			return strings.Compare(key(a), key(b))
		})
	}
	out := []View{}
	var next *time.Time
	consider := func(t *time.Time) {
		if t != nil && t.After(now) && (next == nil || t.Before(*next)) {
			c := *t
			next = &c
		}
	}
	for id, v := range views {
		sortR(v.in)
		sortR(v.out)
		if v.in == nil {
			v.in = []Rule{}
		}
		if v.out == nil {
			v.out = []Rule{}
		}
		out = append(out, View{PeerID: id, In: v.in, Out: v.out})
		consider(peers[id].ExpiresAt)
		for _, r := range append(slices.Clone(v.in), v.out...) {
			consider(r.ExpiresAt)
		}
	}
	slices.SortFunc(out, func(a, b View) int {
		if c := strings.Compare(peers[a.PeerID].Name, peers[b.PeerID].Name); c != 0 {
			return c
		}
		return strings.Compare(a.PeerID, b.PeerID)
	})
	return out, next
}

// randomNet is a random network: regular, owned and identity nodes, access
// and ACL grants with every selector, some expired or inactive.
func randomNet(r *rand.Rand, nNodes, nGrants int) ([]Node, []Grant) {
	names := []string{"a", "b", "c", "d", "e", "f"}
	tags := []string{"x", "y", "z"}
	emails := []string{"user:al@x.com", "user:bo@x.com"}
	sel := func(acl bool) string {
		switch r.IntN(5) {
		case 0:
			return "node:" + names[r.IntN(len(names))]
		case 1, 2:
			return "tag:" + tags[r.IntN(len(tags))]
		case 3:
			return emails[r.IntN(len(emails))]
		}
		if acl {
			return "*"
		}
		return "tag:" + tags[r.IntN(len(tags))]
	}
	var grants []Grant
	for i := range nGrants {
		acl := r.IntN(2) == 0
		var g Grant
		ports := []int{1 + r.IntN(4)}
		if r.IntN(3) == 0 {
			ports = append(ports, 10+r.IntN(3))
		}
		if acl {
			g = aclGrant(fmt.Sprintf("v1:r%d", r.IntN(nGrants/2+1)), sel(true), sel(true), ports...)
			if r.IntN(4) == 0 {
				g = allPorts(g)
			}
			if r.IntN(6) == 0 {
				g.Permanent, g.ExpiresAt = false, now.Add(time.Duration(r.IntN(120)-60)*time.Minute)
			}
		} else {
			subj := sel(false)
			if r.IntN(3) == 0 {
				subj = "agent:" + names[r.IntN(len(names))]
			}
			g = grant(fmt.Sprintf("acc%d", i), subj, sel(false), ports...)
			g.ExpiresAt = now.Add(time.Duration(r.IntN(120)-30) * time.Minute)
			if r.IntN(2) == 0 {
				g.Source = SourceAccess
			}
		}
		g.Active = r.IntN(8) != 0
		grants = append(grants, g)
	}
	var nodes []Node
	for i := range nNodes {
		n := node(names[r.IntN(len(names))])
		n.ID = fmt.Sprintf("node_%d", i)
		for _, t := range tags {
			if r.IntN(3) == 0 {
				n.Tags = append(n.Tags, t)
			}
		}
		if r.IntN(3) == 0 {
			n.Owner = &emails[r.IntN(len(emails))]
		}
		if r.IntN(5) == 0 && nGrants > 0 {
			g := grants[r.IntN(nGrants)]
			subj, id := g.Subject, g.ID
			n.Subject, n.AccessID, n.Tags, n.Owner = &subj, &id, nil, nil
		}
		if r.IntN(6) == 0 {
			n.ExpiresAt = ptr(now.Add(time.Duration(r.IntN(120)-60) * time.Minute))
		}
		nodes = append(nodes, n)
	}
	return nodes, grants
}

// TestComputeMatchesReference: the indexed, cached Compute gives exactly
// what the plain O(n·g) reference gives, for every node of random networks
// small (no cache) and big (cache), and for hypothetical selves (not in
// nodes, or different from their entry).
func TestComputeMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for iter := range 150 {
		nNodes, nGrants := 1+r.IntN(8), r.IntN(10)
		if iter%10 == 0 {
			nNodes, nGrants = 30+r.IntN(20), 34+r.IntN(30)
		}
		nodes, grants := randomNet(r, nNodes, nGrants)
		for _, pol := range []string{Open, Grants} {
			selves := slices.Clone(nodes)
			hyp := owned("~check", "al@x.com")
			hyp.ID = "check:x"
			changed := cloneNode(nodes[0])
			changed.Tags = append(changed.Tags, "x")
			selves = append(selves, hyp, changed)
			for _, self := range selves {
				got, gotNext := Compute(pol, self, nodes, grants, now)
				want, wantNext := refCompute(pol, self, nodes, grants, now)
				if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotNext, wantNext) {
					t.Fatalf("iter %d %s self %s:\ngot  %s next %v\nwant %s next %v", iter, pol, self.ID,
						viewsStr(got), gotNext, viewsStr(want), wantNext)
				}
			}
		}
	}
}

func viewsStr(vs []View) string {
	var b strings.Builder
	for _, v := range vs {
		fmt.Fprintf(&b, "\n  %s in=%s out=%s", v.PeerID, rulesStr(v.In), rulesStr(v.Out))
	}
	return b.String()
}

// TestComputeCacheFollowsContent: the cache is keyed by content, so
// changing an input in place (same slices) gives the new answer, and a
// caller modifying a result cannot corrupt later answers.
func TestComputeCacheFollowsContent(t *testing.T) {
	nodes, grants := spikeNetTags(100, 100, 10)
	self := nodes[0]
	before, _ := Compute(Grants, self, nodes, grants, now)
	if len(before) == 0 {
		t.Fatal("empty map")
	}
	// Mutate in place: a tag of a peer, the ports and the target of a grant.
	nodes[1].Tags[0] = "nope"
	grants[0].Ports[0] = 9
	grants[1].Target = "node:n2"
	got, gotNext := Compute(Grants, self, nodes, grants, now)
	want, wantNext := refCompute(Grants, self, nodes, grants, now)
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotNext, wantNext) {
		t.Fatal("stale answer after changing the input in place")
	}
	// Scribbling on a result does not leak into the next one.
	for i := range got {
		for j := range got[i].In {
			got[i].In[j].Ports = append(got[i].In[j].Ports[:0], 1)
			*got[i].In[j].ACLRule = "x"
		}
	}
	again, _ := Compute(Grants, self, nodes, grants, now)
	if !reflect.DeepEqual(again, want) {
		t.Fatal("a caller's change to a result leaked into the cache")
	}
}

// TestComputeConcurrent runs Compute from many goroutines over a few
// networks (run with -race): one build per content, same answers.
func TestComputeConcurrent(t *testing.T) {
	type net struct {
		nodes  []Node
		grants []Grant
	}
	var nets []net
	for i := range 3 {
		n, g := spikeNetTags(40+i, 40, 8)
		nets = append(nets, net{n, g})
	}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 12 {
				nt := nets[(w+i)%len(nets)]
				self := nt.nodes[i%len(nt.nodes)]
				got, _ := Compute(Grants, self, nt.nodes, nt.grants, now)
				want, _ := refCompute(Grants, self, nt.nodes, nt.grants, now)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("worker %d: wrong answer", w)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// ---- benchmark: applying an ACL change ----

// deepCopy is what a fresh read of the network gives (loadPolicyInput per
// long-poll): equal content, different memory.
func deepCopy(nodes []Node, grants []Grant) ([]Node, []Grant) {
	ns := make([]Node, len(nodes))
	for i, n := range nodes {
		n = cloneNode(n)
		n.ID, n.Name = strings.Clone(n.ID), strings.Clone(n.Name)
		for j := range n.Tags {
			n.Tags[j] = strings.Clone(n.Tags[j])
		}
		ns[i] = n
	}
	gs := make([]Grant, len(grants))
	for i, g := range grants {
		g = cloneGrant(g)
		g.ID, g.Subject, g.Target = strings.Clone(g.ID), strings.Clone(g.Subject), strings.Clone(g.Target)
		gs[i] = g
	}
	return ns, gs
}

// benchACLChange: every iteration is a new ACL version (all rule IDs
// change, one rule moves), after which every node of the network gets its
// map recomputed, each from its own fresh copy of the input as the control
// reads it per long-poll. Reported: wall ns/op and cpu-ms/op (process CPU,
// GC included) for the whole network.
func benchACLChange(b *testing.B, nNodes, nGrants, tags int) {
	nodes, base := spikeNetTags(nNodes, nGrants, tags)
	const copies = 4
	var cpu time.Duration
	v := 0
	for b.Loop() {
		b.StopTimer()
		v++
		grants := slices.Clone(base)
		for i := range grants {
			grants[i].ID = fmt.Sprintf("v%d:r%d", v, i)
		}
		grants[v%len(grants)].Target = fmt.Sprintf("tag:t%d", v%tags)
		var ins [copies]struct {
			n []Node
			g []Grant
		}
		for i := range ins {
			ins[i].n, ins[i].g = deepCopy(nodes, grants)
		}
		runtime.GC()
		b.StartTimer()
		start := cpuTime()
		for i := range nodes {
			in := ins[i%copies]
			Compute(Grants, in.n[i], in.n, in.g, now)
		}
		cpu += cpuTime() - start
	}
	b.ReportMetric(float64(cpu.Milliseconds())/float64(b.N), "cpu-ms/op")
}

// BenchmarkACLChangeDense is SP6's dense network (1000 nodes, 1000 rules,
// 50 tags: ~1500-3000 rules per map), which took 1.9 s at F0.
func BenchmarkACLChangeDense(b *testing.B) { benchACLChange(b, 1000, 1000, 50) }

// BenchmarkACLChangeSparse is SP6's sparse network (500 tags, ~12 rules
// per map), 0.19 s at F0.
func BenchmarkACLChangeSparse(b *testing.B) { benchACLChange(b, 1000, 1000, 500) }

// BenchmarkACLChangeOpen is a 1000-node open network: the mesh rule both
// ways for every pair (the output alone is 2·10⁶ rules).
func BenchmarkACLChangeOpen(b *testing.B) {
	nodes, grants := spikeNetTags(1000, 1000, 500)
	var cpu time.Duration
	for b.Loop() {
		start := cpuTime()
		for i := range nodes {
			Compute(Open, nodes[i], nodes, grants, now)
		}
		cpu += cpuTime() - start
	}
	b.ReportMetric(float64(cpu.Milliseconds())/float64(b.N), "cpu-ms/op")
}
