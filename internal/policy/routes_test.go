package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// M5 (stream R, R2): subnet routes and exit nodes in Compute.

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func router(name string, routes ...string) Node {
	n := node(name, "router")
	n.Routes = pfx(routes...)
	return n
}

func exitNode(name string, routes ...string) Node {
	n := router(name, routes...)
	n.ExitNode = true
	return n
}

// rgrant is an access grant towards prefixes; igrant towards the Internet.
func rgrant(id, subject string, ports []int, dst ...string) Grant {
	g := grant(id, subject, "", ports...)
	g.Dst = pfx(dst...)
	return g
}

func igrant(id, subject string, ports ...int) Grant {
	g := grant(id, subject, "", ports...)
	g.Internet = true
	return g
}

func aclRoute(id, subject string, dst ...string) Grant {
	return Grant{ID: id, Subject: subject, Dst: pfx(dst...), All: true, Active: true, Permanent: true, Source: SourceACL}
}

func routeRuleString(r Rule) string {
	id := "mesh"
	switch {
	case r.AccessID != nil:
		id = *r.AccessID
	case r.ACLRule != nil:
		id = *r.ACLRule
	}
	s := id + fmt.Sprint(r.Ports)
	if r.All {
		s = id + "[all]"
	}
	if len(r.Dst) > 0 {
		var ds []string
		for _, d := range r.Dst {
			ds = append(ds, d.String())
		}
		s += ">" + strings.Join(ds, "+")
	}
	if r.Internet {
		s += ">internet"
	}
	return s
}

func routeRulesString(rs []Rule) string {
	if len(rs) == 0 {
		return "-"
	}
	var parts []string
	for _, r := range rs {
		parts = append(parts, routeRuleString(r))
	}
	return strings.Join(parts, ",")
}

// routeSummary renders self's views with routes: "peer in=… out=…
// [routes=…] [exit]".
func routeSummary(policy string, self Node, nodes []Node, grants []Grant, at time.Time) []string {
	views, _ := Compute(policy, self, nodes, grants, at)
	byID := map[string]string{}
	for _, n := range nodes {
		byID[n.ID] = n.Name
	}
	out := []string{}
	for _, v := range views {
		s := fmt.Sprintf("%s in=%s out=%s", byID[v.PeerID], routeRulesString(v.In), routeRulesString(v.Out))
		if len(v.Routes) > 0 {
			var rs []string
			for _, p := range v.Routes {
				rs = append(rs, p.String())
			}
			s += " routes=" + strings.Join(rs, "+")
		}
		if v.ExitNode {
			s += " exit"
		}
		out = append(out, s)
	}
	return out
}

func TestComputeRoutesTable(t *testing.T) {
	ci, web, db := node("ci", "ci"), node("web", "web"), node("db", "db")
	r1, r2, r3 := router("r1", "10.20.0.0/24"), router("r2", "10.20.0.0/16"), router("r3", "10.30.0.0/24")
	r1b := router("r1b", "10.20.0.0/24")
	ex1, ex2 := exitNode("ex1"), exitNode("ex2")
	exr := exitNode("exr", "10.40.0.0/24") // exit node and subnet router
	r1gone := r1
	r1gone.ExpiresAt = ptr(now.Add(-time.Minute))
	r1later := r1
	r1later.ExpiresAt = ptr(now.Add(time.Hour))
	bot := identity("bot", "agent:bot", "g1")
	bot2 := identity("bot2", "agent:bot", "g2")
	botRouter := identity("botr", "agent:r", "g9")
	botRouter.Routes, botRouter.ExitNode = pfx("10.20.0.0/24"), true
	r1noRoutes := r1
	r1noRoutes.Routes = nil
	r1v6 := router("r6", "fd00::/64")
	expired := rgrant("g1", "tag:ci", []int{5432}, "10.20.0.5/32")
	expired.ExpiresAt = now.Add(-time.Second)
	revoked := rgrant("g1", "tag:ci", []int{5432}, "10.20.0.5/32")
	revoked.Active = false
	withTarget := rgrant("g1", "tag:ci", []int{5432}, "10.20.0.5/32")
	withTarget.Target = "tag:db"
	p5432 := []int{5432}
	host := rgrant("g1", "tag:ci", p5432, "10.20.0.5/32")

	cases := []struct {
		name   string
		policy string
		self   Node
		nodes  []Node
		grants []Grant
		want   []string
	}{
		// a /32 inside an approved /24
		{"client: /32 inside the router's /24", Grants, ci, []Node{ci, r1, web}, []Grant{host},
			[]string{"r1 in=- out=g1[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"router: In rule with dst", Grants, r1, []Node{ci, r1, web}, []Grant{host},
			[]string{"ci in=g1[5432]>10.20.0.5/32 out=-"}},
		{"bystander sees nothing", Grants, web, []Node{ci, r1, web}, []Grant{host}, []string{}},
		{"unrelated router sees nothing", Grants, r3, []Node{ci, r1, r3}, []Grant{host}, []string{}},
		{"dst wider than the route: the route", Grants, ci, []Node{ci, r1}, []Grant{rgrant("g1", "tag:ci", p5432, "10.20.0.0/16")},
			[]string{"r1 in=- out=g1[5432]>10.20.0.0/24 routes=10.20.0.0/24"}},
		{"dst equal to the route", Grants, ci, []Node{ci, r1}, []Grant{rgrant("g1", "tag:ci", p5432, "10.20.0.0/24")},
			[]string{"r1 in=- out=g1[5432]>10.20.0.0/24 routes=10.20.0.0/24"}},
		{"dst disjoint from every route", Grants, ci, []Node{ci, r1}, []Grant{rgrant("g1", "tag:ci", p5432, "10.21.0.0/24")}, []string{}},
		{"router side of a disjoint dst", Grants, r1, []Node{ci, r1}, []Grant{rgrant("g1", "tag:ci", p5432, "10.21.0.0/24")}, []string{}},
		// two routers, overlapping routes: the most specific wins
		{"most specific router gets the /32", Grants, ci, []Node{ci, r1, r2}, []Grant{host},
			[]string{"r1 in=- out=g1[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"less specific router: nothing for that /32", Grants, r2, []Node{ci, r1, r2}, []Grant{host}, []string{}},
		{"wide dst: each router its own part", Grants, ci, []Node{ci, r1, r2}, []Grant{rgrant("g1", "tag:ci", p5432, "10.20.0.0/16")},
			[]string{"r1 in=- out=g1[5432]>10.20.0.0/24 routes=10.20.0.0/24", "r2 in=- out=g1[5432]>10.20.0.0/16 routes=10.20.0.0/16"}},
		{"wide dst, router side of the /16", Grants, r2, []Node{ci, r1, r2}, []Grant{rgrant("g1", "tag:ci", p5432, "10.20.0.0/16")},
			[]string{"ci in=g1[5432]>10.20.0.0/16 out=-"}},
		{"most specific router expired: the next one", Grants, ci, []Node{ci, r1gone, r2}, []Grant{host},
			[]string{"r2 in=- out=g1[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"next one's side when the specific one is gone", Grants, r2, []Node{ci, r1gone, r2}, []Grant{host},
			[]string{"ci in=g1[5432]>10.20.0.5/32 out=-"}},
		{"same prefix on two routers: one of them (by name)", Grants, ci, []Node{ci, r1b, r1}, []Grant{host},
			[]string{"r1 in=- out=g1[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"same prefix: the other one gets nothing", Grants, r1b, []Node{ci, r1b, r1}, []Grant{host}, []string{}},
		// several prefixes and grants
		{"several dsts: one rule", Grants, ci, []Node{ci, r1, r3}, []Grant{rgrant("g1", "tag:ci", p5432, "10.20.0.5/32", "10.20.0.6/32", "10.30.0.0/24")},
			[]string{"r1 in=- out=g1[5432]>10.20.0.5/32+10.20.0.6/32 routes=10.20.0.5/32+10.20.0.6/32",
				"r3 in=- out=g1[5432]>10.30.0.0/24 routes=10.30.0.0/24"}},
		{"two grants: two rules, routes merged", Grants, ci, []Node{ci, r1},
			[]Grant{rgrant("g2", "tag:ci", []int{22}, "10.20.0.5/32"), rgrant("g1", "node:ci", p5432, "10.20.0.0/24")},
			[]string{"r1 in=- out=g1[5432]>10.20.0.0/24,g2[22]>10.20.0.5/32 routes=10.20.0.0/24"}},
		{"two grants, router side", Grants, r1, []Node{ci, r1},
			[]Grant{rgrant("g2", "tag:ci", []int{22}, "10.20.0.5/32"), rgrant("g1", "node:ci", p5432, "10.20.0.0/24")},
			[]string{"ci in=g1[5432]>10.20.0.0/24,g2[22]>10.20.0.5/32 out=-"}},
		{"route rule and node rule on one pair, sorted by grant", Grants, ci, []Node{ci, r1},
			[]Grant{rgrant("g2", "tag:ci", p5432, "10.20.0.5/32"), grant("g1", "tag:ci", "tag:router", 22)},
			[]string{"r1 in=- out=g1[22],g2[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"route rule and node rule, router side", Grants, r1, []Node{ci, r1},
			[]Grant{rgrant("g2", "tag:ci", p5432, "10.20.0.5/32"), grant("g3", "tag:ci", "tag:router", 22)},
			[]string{"ci in=g2[5432]>10.20.0.5/32,g3[22] out=-"}},
		// exit nodes
		{"internet: every live exit node", Grants, ci, []Node{ci, ex1, ex2, r1}, []Grant{igrant("g1", "tag:ci", 443)},
			[]string{"ex1 in=- out=g1[443]>internet exit", "ex2 in=- out=g1[443]>internet exit"}},
		{"exit side", Grants, ex1, []Node{ci, ex1, ex2}, []Grant{igrant("g1", "tag:ci", 443)},
			[]string{"ci in=g1[443]>internet out=-"}},
		{"a router that is not an exit node gives no Internet", Grants, r1, []Node{ci, r1}, []Grant{igrant("g1", "tag:ci", 443)}, []string{}},
		{"internet without exit nodes: nothing", Grants, ci, []Node{ci, r1}, []Grant{igrant("g1", "tag:ci", 443)}, []string{}},
		{"exit node is not its own exit", Grants, ex1, []Node{ex1, ex2}, []Grant{igrant("g1", "tag:router", 443)},
			[]string{"ex2 in=g1[443]>internet out=g1[443]>internet exit"}},
		{"exit + subnet on one node", Grants, ci, []Node{ci, exr},
			[]Grant{igrant("g2", "tag:ci", 443), rgrant("g1", "tag:ci", p5432, "10.40.0.9/32")},
			[]string{"exr in=- out=g1[5432]>10.40.0.9/32,g2[443]>internet routes=10.40.0.9/32 exit"}},
		{"exit + subnet, node side", Grants, exr, []Node{ci, exr},
			[]Grant{igrant("g2", "tag:ci", 443), rgrant("g1", "tag:ci", p5432, "10.40.0.9/32")},
			[]string{"ci in=g1[5432]>10.40.0.9/32,g2[443]>internet out=-"}},
		// open networks: a route needs a rule that names it (Q5)
		{"open: the mesh gives no routes", Open, ci, []Node{ci, r1, ex1}, nil,
			[]string{"ex1 in=mesh[all] out=mesh[all]", "r1 in=mesh[all] out=mesh[all]"}},
		{"open: an explicit route rule does", Open, ci, []Node{ci, r1}, []Grant{aclRoute("v1:r", "tag:ci", "10.20.0.0/24")},
			[]string{"r1 in=mesh[all] out=mesh[all],v1:r[all]>10.20.0.0/24 routes=10.20.0.0/24"}},
		{"open: router side", Open, r1, []Node{ci, r1}, []Grant{aclRoute("v1:r", "tag:ci", "10.20.0.0/24")},
			[]string{"ci in=mesh[all],v1:r[all]>10.20.0.0/24 out=mesh[all]"}},
		{"open: internet only with a rule", Open, ci, []Node{ci, ex1}, []Grant{igrant("g1", "tag:ci", 443)},
			[]string{"ex1 in=mesh[all] out=mesh[all],g1[443]>internet exit"}},
		// identities (P27)
		{"identity reaches its grant's prefixes", Grants, bot, []Node{bot, bot2, r1}, []Grant{rgrant("g1", "agent:bot", p5432, "10.20.0.5/32")},
			[]string{"r1 in=- out=g1[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"identity of another grant of the same subject does not (P27)", Grants, bot2, []Node{bot, bot2, r1},
			[]Grant{rgrant("g1", "agent:bot", p5432, "10.20.0.5/32")}, []string{}},
		{"router side of an identity's grant", Grants, r1, []Node{bot, bot2, r1}, []Grant{rgrant("g1", "agent:bot", p5432, "10.20.0.5/32")},
			[]string{"bot in=g1[5432]>10.20.0.5/32 out=-"}},
		{"an identity node is never a router", Grants, ci, []Node{ci, botRouter}, []Grant{host, igrant("g2", "tag:ci", 443)}, []string{}},
		{"ACL route rules never reach identities (Q29)", Grants, bot, []Node{bot, r1}, []Grant{aclRoute("v1:r", "*", "10.20.0.0/24")}, []string{}},
		// self
		// r1 and r2 are both subjects: r1 serves 10.20.0.5 (most specific),
		// so r2 reaches it through r1 and r1 does not route to itself.
		{"a subject router skips its own LAN", Grants, r1, []Node{r1, r2}, []Grant{rgrant("g1", "tag:router", p5432, "10.20.0.5/32")},
			[]string{"r2 in=g1[5432]>10.20.0.5/32 out=-"}},
		{"a subject router skips its own LAN (alone)", Grants, r1, []Node{r1, ci}, []Grant{rgrant("g1", "tag:router", p5432, "10.20.0.5/32")},
			[]string{}},
		{"self passed without routes is still the router of its entry", Grants, r1noRoutes, []Node{ci, r1}, []Grant{host},
			[]string{"ci in=g1[5432]>10.20.0.5/32 out=-"}},
		{"a self not in nodes routes nothing", Grants, r1, []Node{ci, r3}, []Grant{host}, []string{}},
		// what does not count
		{"expired grant", Grants, ci, []Node{ci, r1}, []Grant{expired}, []string{}},
		{"revoked grant", Grants, r1, []Node{ci, r1}, []Grant{revoked}, []string{}},
		{"expired router", Grants, ci, []Node{ci, r1gone}, []Grant{host}, []string{}},
		{"Target of a route grant is ignored", Grants, ci, []Node{ci, r1, db}, []Grant{withTarget},
			[]string{"r1 in=- out=g1[5432]>10.20.0.5/32 routes=10.20.0.5/32"}},
		{"IPv6 routes and dsts are ignored", Grants, ci, []Node{ci, r1v6}, []Grant{rgrant("g1", "tag:ci", p5432, "fd00::1/128")}, []string{}},
		{"no routers at all", Grants, ci, []Node{ci, web}, []Grant{host}, []string{}},
		{"ACL duplicates of one rule: one rule", Grants, r1, []Node{ci, r1},
			[]Grant{aclRoute("v1:r", "tag:ci", "10.20.0.0/24"), aclRoute("v1:r", "node:ci", "10.20.0.0/24")},
			[]string{"ci in=v1:r[all]>10.20.0.0/24 out=-"}},
		{"ACL rule with a node dst and a prefix dst", Grants, ci, []Node{ci, r1, db},
			[]Grant{{ID: "v1:r", Subject: "tag:ci", Target: "tag:db", All: true, Active: true, Permanent: true, Source: SourceACL},
				aclRoute("v1:r", "tag:ci", "10.20.0.0/24")},
			[]string{"db in=- out=v1:r[all]", "r1 in=- out=v1:r[all]>10.20.0.0/24 routes=10.20.0.0/24"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := routeSummary(tc.policy, tc.self, tc.nodes, tc.grants, now)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
	_ = r1later
}

func TestComputeRoutesNextChange(t *testing.T) {
	ci := node("ci", "ci")
	r1, r2 := router("r1", "10.20.0.0/24"), router("r2", "10.20.0.0/16")
	r1.ExpiresAt = ptr(now.Add(time.Hour))
	g := rgrant("g1", "tag:ci", []int{5432}, "10.20.0.5/32")
	g.ExpiresAt = now.Add(2 * time.Hour)
	// The client: the router peer expires first.
	if _, next := Compute(Grants, ci, []Node{ci, r1, r2}, []Grant{g}, now); next == nil || !next.Equal(now.Add(time.Hour)) {
		t.Fatalf("client next %v", next)
	}
	// The fallback router has no rule yet, but takes over when r1 expires.
	if views, next := Compute(Grants, r2, []Node{ci, r1, r2}, []Grant{g}, now); len(views) != 0 || next == nil || !next.Equal(now.Add(time.Hour)) {
		t.Fatalf("fallback router: %+v next %v", views, next)
	}
	if views, next := Compute(Grants, r2, []Node{ci, r1, r2}, []Grant{g}, now.Add(time.Hour)); len(views) != 1 || next == nil || !next.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("after the takeover: %+v next %v", views, next)
	}
}

// TestComputeRoutesCacheFollowsContent: the cached index changes with
// Routes, ExitNode, Dst and Internet (never stale routes).
func TestComputeRoutesCacheFollowsContent(t *testing.T) {
	var nodes []Node
	for i := range 70 {
		nodes = append(nodes, node(fmt.Sprintf("n%d", i), "ci"))
	}
	nodes = append(nodes, router("r1", "10.20.0.0/24"))
	grants := []Grant{rgrant("g1", "tag:ci", []int{1}, "10.20.0.0/16")}
	ci := nodes[0]
	if got := routeSummary(Grants, ci, nodes, grants, now); len(got) != 1 {
		t.Fatalf("before: %q", got)
	}
	nodes[len(nodes)-1].Routes = pfx("10.99.0.0/24")
	if got := routeSummary(Grants, ci, nodes, grants, now); len(got) != 0 {
		t.Fatalf("routes changed: %q", got)
	}
	nodes[len(nodes)-1].Routes = pfx("10.20.0.0/24")
	grants[0].Dst = pfx("10.21.0.0/16")
	if got := routeSummary(Grants, ci, nodes, grants, now); len(got) != 0 {
		t.Fatalf("dst changed: %q", got)
	}
	grants[0].Dst, grants[0].Internet = nil, true
	if got := routeSummary(Grants, ci, nodes, grants, now); len(got) != 0 {
		t.Fatalf("internet without exit: %q", got)
	}
	nodes[len(nodes)-1].ExitNode = true
	if got := routeSummary(Grants, ci, nodes, grants, now); len(got) != 1 || !strings.HasSuffix(got[0], " exit") {
		t.Fatalf("exit node: %q", got)
	}
}

// TestComputeRoutesSymmetric (property): on random networks, a client's
// Out rules towards a router are exactly the router's In rules for it,
// View.Routes is what those rules' Dst cover, no prefix goes to two
// routers of one client, and nobody without a rule gets a route.
func TestComputeRoutesSymmetric(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	prefixes := []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.0/25", "10.1.2.5/32", "10.2.0.0/16", "192.168.0.0/24"}
	for iter := range 300 {
		var nodes []Node
		for i := range 8 {
			n := node(fmt.Sprintf("n%d", i), []string{"a", "b", "c"}[r.IntN(3)])
			if r.IntN(2) == 0 {
				for range 1 + r.IntN(2) {
					n.Routes = append(n.Routes, netip.MustParsePrefix(prefixes[r.IntN(len(prefixes))]))
				}
				n.ExitNode = r.IntN(3) == 0
			}
			if r.IntN(8) == 0 {
				n.ExpiresAt = ptr(now.Add(-time.Second))
			}
			nodes = append(nodes, n)
		}
		var grants []Grant
		for i := range 1 + r.IntN(4) {
			subj := []string{"tag:a", "tag:b", "tag:c", "node:n1"}[r.IntN(4)]
			if r.IntN(4) == 0 {
				grants = append(grants, igrant(fmt.Sprintf("g%d", i), subj, 1))
				continue
			}
			var dst []string
			for range 1 + r.IntN(2) {
				dst = append(dst, prefixes[r.IntN(len(prefixes))])
			}
			grants = append(grants, rgrant(fmt.Sprintf("g%d", i), subj, []int{1 + r.IntN(2)}, dst...))
		}
		pol := []string{Open, Grants}[r.IntN(2)]
		views := map[string]map[string]View{}
		for _, n := range nodes {
			vs, _ := Compute(pol, n, nodes, grants, now)
			views[n.ID] = map[string]View{}
			for _, v := range vs {
				views[n.ID][v.PeerID] = v
			}
		}
		routeRules := func(rs []Rule) []string {
			var out []string
			for _, x := range rs {
				if len(x.Dst) > 0 || x.Internet {
					out = append(out, routeRuleString(x))
				}
			}
			return out
		}
		for a, vs := range views {
			owned := map[netip.Prefix]string{}
			for b, v := range vs {
				back := views[b][a]
				if !slices.Equal(routeRules(v.Out), routeRules(back.In)) {
					t.Fatalf("iter %d: %s→%s out %v, in %v", iter, a, b, routeRules(v.Out), routeRules(back.In))
				}
				var dsts []netip.Prefix
				internet := false
				for _, x := range v.Out {
					dsts = append(dsts, x.Dst...)
					internet = internet || x.Internet
				}
				if !slices.Equal(v.Routes, outermost(slices.Clone(dsts))) || v.ExitNode != internet {
					t.Fatalf("iter %d: %s→%s routes %v exit %v, rules %v", iter, a, b, v.Routes, v.ExitNode, routeRules(v.Out))
				}
				for _, d := range dsts {
					if o, ok := owned[d]; ok && o != b {
						t.Fatalf("iter %d: %s reaches %s through %s and %s", iter, a, d, o, b)
					}
					owned[d] = b
				}
			}
		}
	}
}

// BenchmarkACLChangeDenseRoutes is BenchmarkACLChangeDense (1000 nodes,
// 1000 tag→tag rules, 50 tags) plus SP11's routes: 50 routers × 200
// approved /24 (and a /16 on every 5th) and 200 more rules towards
// /32, /24 and /20 prefixes. Objective: < 200 ms of CPU per change.
func BenchmarkACLChangeDenseRoutes(b *testing.B) {
	const tags = 50
	nodes, base := spikeNetTags(1000, 1000, tags)
	for r := range 50 {
		for j := range 200 {
			nodes[r].Routes = append(nodes[r].Routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(j), 0}), 24))
		}
		if r%5 == 0 && r+1 < 50 {
			nodes[r].Routes = append(nodes[r].Routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r + 1), 0, 0}), 16))
		}
		slices.SortFunc(nodes[r].Routes, comparePrefix)
	}
	for i := range 200 {
		r := i % 50
		var dst netip.Prefix
		switch i % 3 {
		case 0:
			dst = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(i % 200), 5}), 32)
		case 1:
			dst = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(i % 200), 0}), 24)
		default:
			dst = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(i % 12 * 16), 0}), 20)
		}
		base = append(base, Grant{ID: fmt.Sprintf("c%d", i), Subject: fmt.Sprintf("tag:t%d", (i*13)%tags), Dst: []netip.Prefix{dst},
			Ports: []int{5432}, Active: true, Permanent: true, Source: SourceACL})
	}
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
		var ins [copies]struct {
			n []Node
			g []Grant
		}
		for i := range ins {
			ins[i].n, ins[i].g = deepCopy(nodes, grants)
		}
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
