package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// M8 stream A (A2): IPv6 LANs (site6, keep6) and the networks of a site
// (4via6) in Compute (docs/PROTOCOL-M8.md §7, §8.2-§8.4).

// viaGrant is an ACL grant towards prefix of site, as acl.Compile gives it.
func viaGrant(id, subject string, site uint32, prefix string, ports ...int) Grant {
	return Grant{ID: id, Subject: subject, DstSite: []SitePrefix{{site, netip.MustParsePrefix(prefix)}}, Ports: ports,
		Active: true, Permanent: true, Source: SourceACL}
}

// m8Node is n with everything an M8 agent announces and IPv6.
func m8Node(n Node) Node {
	n.LANSrc, n.LANSrc6, n.Via6 = true, true, true
	n.IP6 = netip.MustParseAddr("fd8a:1b2c:3d4e:1::1")
	return n
}

// m8Router is a router of site (0 = none) that is primary of routes: in its
// site (site != 0) or plain, as the control gives them when nobody else
// offers them.
func m8Router(name string, site uint32, routes ...string) Node {
	n := m8Node(m7Router(name, nil, pfx(routes...), nil))
	n.Site = site
	if site != 0 {
		for _, p := range n.Routes {
			if p.Addr().Is4() {
				n.SiteRoutes = append(n.SiteRoutes, p)
			}
		}
	}
	return n
}

func TestVIA_ComputeTable(t *testing.T) {
	const L, A6, B6 = "192.168.1.0/24", "fd10:a::/64", "fd10:b::/64"
	f := ptr(false)
	via8 := viaGrant("v1:via", "tag:laptop", 8, L, 22)
	plain := siteGrant("v1:plain", "tag:laptop", "", pfx(L), 80)
	s2s6 := siteGrant("v1:s6", "lan:"+A6, "", pfx(B6), 443)
	log6 := siteGrant("v1:log6", "lan:fd10:a::8/128", "tag:syslog", nil, 514)
	log4 := siteGrant("v1:log6", "lan:10.1.0.8/32", "tag:syslog", nil, 514)
	// Two offices with the same LAN: the control leaves it out of Routes.
	two := func() []Node {
		r7, r8 := m8Router("r7", 7, L), m8Router("r8", 8, L)
		r7.Routes, r8.Routes = nil, nil
		return []Node{r7, r8, m8Node(node("laptop", "laptop")), node("old", "laptop")}
	}
	// Two offices with IPv6 LANs that keep the source or not.
	six := func(snat *bool) []Node {
		r1, r2 := m8Router("r1", 0, A6, "10.1.0.0/24"), m8Router("r2", 0, B6)
		r1.LANIngress = slices.Clone(r1.Routes)
		r1.SNATRoutes, r2.SNATRoutes = snat, snat
		return []Node{r1, r2, m8Node(node("logs", "syslog"))}
	}
	with := func(ns []Node, name string, f func(*Node)) func() []Node {
		return func() []Node {
			for i := range ns {
				if ns[i].Name == name {
					f(&ns[i])
				}
			}
			return ns
		}
	}
	expired := func(n *Node) { n.ExpiresAt = ptr(now.Add(-time.Minute)) }
	add := func(ns []Node, more ...Node) func() []Node { return func() []Node { return append(ns, more...) } }
	const s6out = "in: out:src=fd10:a::/64 dst=fd10:b::/64 [443]"
	cases := []struct {
		name, self, peer, pol string
		nodes                 func() []Node
		grants                []Grant
		want                  string
	}{
		// ---- two sites with the same prefix ----
		{"via client sees site 8", "laptop", "r8", Grants, two, []Grant{via8}, "in: out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
		{"via client does not see site 7", "laptop", "r7", Grants, two, []Grant{via8}, "-"},
		{"via router of site 8", "r8", "laptop", Grants, two, []Grant{via8}, "in:via=192.168.1.0/24@8 [22] out:"},
		{"via router of site 7", "r7", "laptop", Grants, two, []Grant{via8}, "-"},
		{"via in an open network", "r8", "laptop", Open, two, []Grant{via8}, "in:all; via=192.168.1.0/24@8 [22] out:all"},
		{"plain rule: nobody (r7)", "laptop", "r7", Grants, two, []Grant{plain}, "-"},
		{"plain rule: nobody (r8)", "laptop", "r8", Grants, two, []Grant{plain}, "-"},
		{"plain rule does not open the site", "r8", "laptop", Grants, two, []Grant{plain}, "-"},
		{"plain next to via: only via", "laptop", "r8", Grants, two, []Grant{plain, via8}, "in: out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
		{"both sites, each its own (8)", "laptop", "r8", Grants, two, []Grant{via8, viaGrant("v1:seven", "tag:laptop", 7, L, 80)},
			"in: out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
		{"both sites, each its own (7)", "laptop", "r7", Grants, two, []Grant{via8, viaGrant("v1:seven", "tag:laptop", 7, L, 80)},
			"in: out:via=192.168.1.0/24@7 [80] via:192.168.1.0/24@7"},
		{"one host of the site", "laptop", "r8", Grants, two, []Grant{viaGrant("v1:h", "tag:laptop", 8, "192.168.1.10/32", 631)},
			"in: out:via=192.168.1.10/32@8 [631] via:192.168.1.10/32@8"},
		{"a rule wider than the site's routes is cut", "laptop", "r8", Grants, two, []Grant{viaGrant("v1:w", "tag:laptop", 8, "192.168.0.0/16", 22)},
			"in: out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
		{"outside the site's routes", "laptop", "r8", Grants, two, []Grant{viaGrant("v1:o", "tag:laptop", 8, "192.168.2.0/24", 22)}, "-"},
		{"a site nobody has", "laptop", "r8", Grants, two, []Grant{viaGrant("v1:n", "tag:laptop", 9, L, 22)}, "-"},
		{"site 0 is nothing", "laptop", "r8", Grants, two, []Grant{viaGrant("v1:z", "tag:laptop", 0, L, 22)}, "-"},
		{"host inside the prefix: routes outermost", "laptop", "r8", Grants, two,
			[]Grant{via8, viaGrant("v1:h", "tag:laptop", 8, "192.168.1.10/32", 631)},
			"in: out:via=192.168.1.10/32@8 [631]; via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
		{"one ACL rule, two selectors of the same node: once", "r8", "laptop", Grants, two, []Grant{via8, viaGrant("v1:via", "*", 8, L, 22)},
			"in:via=192.168.1.0/24@8 [22] out:"},
		// If the control did put the shared prefix in Routes, still nobody.
		{"shared prefix in Routes fails closed", "laptop", "r7", Grants, func() []Node {
			ns := two()
			ns[0].Routes, ns[1].Routes = pfx(L), pfx(L)
			return ns
		}, []Grant{plain}, "-"},
		{"site and no site in Routes fails closed", "laptop", "r8", Grants, func() []Node {
			ns := two()
			ns[0].Site, ns[0].Routes, ns[1].Routes = 0, pfx(L), pfx(L)
			return ns
		}, []Grant{plain}, "-"},
		// acl refuses a rule from a LAN to a site (only nodes use 4via6); even
		// so, no map may carry one: the router could not serve it.
		{"LAN source to a site: nothing (origin)", "r1", "r8", Grants, add(two(), six(f)[0]), []Grant{viaGrant("v1:l", "lan:10.1.0.0/24", 8, L, 22)}, "-"},
		{"LAN source to a site: nothing (site's router)", "r8", "r1", Grants, add(two(), six(f)[0]), []Grant{viaGrant("v1:l", "lan:10.1.0.0/24", 8, L, 22)}, "-"},
		// ---- liveness and HA inside a site ----
		{"site without a live router", "laptop", "r8", Grants, with(two(), "r8", expired), []Grant{via8}, "-"},
		{"site without a live router never falls to the other", "laptop", "r7", Grants, with(two(), "r8", expired), []Grant{via8}, "-"},
		{"HA in the site: the standby takes over", "laptop", "r8b", Grants,
			add(with(two(), "r8", expired)(), m8Router("r8b", 8, L)), []Grant{via8}, "in: out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
		{"HA in the site: the standby waits", "laptop", "r8b", Grants, add(two(), m8Router("r8b", 8, L)), []Grant{via8}, "-"},
		{"only one site: plain and via from the same router", "laptop", "r9", Grants,
			func() []Node { return []Node{m8Router("r9", 9, L), m8Node(node("laptop", "laptop"))} },
			[]Grant{plain, viaGrant("v1:nine", "tag:laptop", 9, L, 22)},
			"in: out:via=192.168.1.0/24@9 [22]; dst=192.168.1.0/24 [80] routes:[192.168.1.0/24] via:192.168.1.0/24@9"},
		{"no site: HA as in M7", "laptop", "ra", Grants,
			func() []Node {
				return []Node{m8Router("ra", 0, L), m8Router("rb", 0, L), m8Node(node("laptop", "laptop"))}
			},
			[]Grant{plain}, "in: out:dst=192.168.1.0/24 [80]"},
		{"no site: nothing to reach by @site", "laptop", "ra", Grants,
			func() []Node { return []Node{m8Router("ra", 0, L), m8Node(node("laptop", "laptop"))} }, []Grant{via8}, "-"},
		{"most specific route inside the site", "laptop", "r8b", Grants, add(two(), m8Router("r8b", 8, "192.168.1.0/28")),
			[]Grant{viaGrant("v1:h", "tag:laptop", 8, "192.168.1.10/32", 22)}, "in: out:via=192.168.1.10/32@8 [22] via:192.168.1.10/32@8"},
		{"its own LAN", "r8", "r8", Grants, two, []Grant{viaGrant("v1:self", "tag:router", 8, L, 22)}, "-"},
		{"a router of another site is a client like any other", "r8", "r7", Grants, two, []Grant{viaGrant("v1:self", "tag:router", 8, L, 22)},
			"in:via=192.168.1.0/24@8 [22] out:"},
		// ---- without the capability ----
		{"M7 client sees nothing", "old", "r8", Grants, two, []Grant{via8}, "-"},
		{"the router gives an M7 client nothing", "r8", "old", Grants, two, []Grant{via8}, "-"},
		{"M7 client keeps its plain rule", "old", "r9", Grants,
			func() []Node { return []Node{m8Router("r9", 9, L), node("old", "laptop")} },
			[]Grant{plain, viaGrant("v1:nine", "tag:laptop", 9, L, 22)}, "in: out:dst=192.168.1.0/24 [80]"},
		{"M7 router of a site serves no via", "laptop", "r8", Grants, with(two(), "r8", func(n *Node) { n.Via6 = false }), []Grant{via8}, "-"},
		// ---- 4via6 is mesh → site only ----
		{"LAN source never reaches a site", "r1", "r8", Grants, add(two(), six(nil)...), []Grant{viaGrant("v1:lan", "lan:10.1.0.0/24", 8, L, 22)}, "-"},
		// ---- site-to-site with IPv6 LANs ----
		{"site6 r1", "r1", "r2", Grants, func() []Node { return six(nil) }, []Grant{s2s6}, s6out + " site:[fd10:b::/64]"},
		{"site6 r2 masquerade", "r2", "r1", Grants, func() []Node { return six(nil) }, []Grant{s2s6}, "in:dst=fd10:b::/64 [443] out:"},
		{"site6 r1 keep", "r1", "r2", Grants, func() []Node { return six(f) }, []Grant{s2s6}, s6out + " keep site:[fd10:b::/64]"},
		{"site6 r2 keep", "r2", "r1", Grants, func() []Node { return six(f) }, []Grant{s2s6},
			"in:src=fd10:a::/64 dst=fd10:b::/64 [443] keep out: ret:[fd10:a::/64]"},
		{"site6 the other way: nothing", "r2", "r1", Grants, func() []Node { return six(f) }, []Grant{siteGrant("v1:x", "lan:"+B6, "", pfx(A6), 443)}, "-"},
		{"site6 M7 origin (r1)", "r1", "r2", Grants, with(six(f), "r1", func(n *Node) { n.LANSrc6 = false }), []Grant{s2s6}, "-"},
		{"site6 M7 origin (r2)", "r2", "r1", Grants, with(six(f), "r1", func(n *Node) { n.LANSrc6 = false }), []Grant{s2s6}, "-"},
		{"site6 M7 destination (r1)", "r1", "r2", Grants, with(six(f), "r2", func(n *Node) { n.LANSrc6 = false }), []Grant{s2s6}, "-"},
		{"site6 M7 destination (r2)", "r2", "r1", Grants, with(six(f), "r2", func(n *Node) { n.LANSrc6 = false }), []Grant{s2s6}, "-"},
		{"site6 destination without IPv6", "r1", "r2", Grants, with(six(f), "r2", func(n *Node) { n.IP6 = netip.Addr{} }), []Grant{s2s6}, "-"},
		{"families never cross (r1)", "r1", "r2", Grants, func() []Node { return six(f) }, []Grant{siteGrant("v1:c", "lan:10.1.0.0/24", "", pfx(B6), 443)}, "-"},
		{"families never cross (r2)", "r2", "r1", Grants, func() []Node { return six(f) }, []Grant{siteGrant("v1:c", "lan:10.1.0.0/24", "", pfx(B6), 443)}, "-"},
		// ---- LAN6 → mesh ----
		{"keep6 router", "r1", "logs", Grants, func() []Node { return six(f) }, []Grant{log6}, "in: out:src=fd10:a::8/128 [514] keep"},
		{"keep6 node", "logs", "r1", Grants, func() []Node { return six(f) }, []Grant{log6}, "in:src=fd10:a::8/128 [514] keep out: ret:[fd10:a::8/128]"},
		{"lan6 masquerade", "logs", "r1", Grants, func() []Node { return six(nil) }, []Grant{log6}, "in:[514] out:"},
		{"lan6 and lan4 of one ACL rule merge", "logs", "r1", Grants, func() []Node { return six(f) }, []Grant{log6, log4},
			"in:src=10.1.0.8/32,fd10:a::8/128 [514] keep out: ret:[10.1.0.8/32 fd10:a::8/128]"},
		{"lan6 to an M7 node: nothing (logs)", "logs", "r1", Grants, with(six(f), "logs", func(n *Node) { n.LANSrc6 = false }), []Grant{log6}, "-"},
		{"lan6 to an M7 node: nothing (r1)", "r1", "logs", Grants, with(six(f), "logs", func(n *Node) { n.LANSrc6 = false }), []Grant{log6}, "-"},
		{"lan6 to an M7 node: IPv4 stays", "logs", "r1", Grants, with(six(f), "logs", func(n *Node) { n.LANSrc6 = false }), []Grant{log6, log4},
			"in:src=10.1.0.8/32 [514] keep out: ret:[10.1.0.8/32]"},
		{"lan6 from an M7 router", "logs", "r1", Grants, with(six(f), "r1", func(n *Node) { n.LANSrc6 = false }), []Grant{log6}, "-"},
		{"lan6 M7 router first, M8 standby serves", "logs", "r1b", Grants, func() []Node {
			ns := with(six(f), "r1", func(n *Node) { n.LANSrc6 = false })()
			b := m8Router("r1b", 0, A6)
			b.LANIngress = pfx(A6)
			return append(ns, b)
		}, []Grant{log6}, "in:[514] out:"},
		// A LAN that two sites let in could be either office.
		{"same LAN source in two sites", "logs", "r7", Grants, func() []Node {
			ns := append(two(), m8Node(node("logs", "syslog")))
			ns[0].LANIngress, ns[1].LANIngress = pfx(L), pfx(L)
			return ns
		}, []Grant{siteGrant("v1:amb", "lan:192.168.1.8/32", "tag:syslog", nil, 514)}, "-"},
	}
	if len(cases) < 40 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nodes := c.nodes()
			i := slices.IndexFunc(nodes, func(n Node) bool { return n.Name == c.self })
			if i < 0 || (c.peer != c.self && !slices.ContainsFunc(nodes, func(n Node) bool { return n.Name == c.peer })) {
				t.Fatalf("no %s or %s", c.self, c.peer)
			}
			if got := viewStr(nodes[i], nodes, c.grants, c.pol, c.peer); got != c.want {
				t.Fatalf("%s's view of %s:\n got %s\nwant %s", c.self, c.peer, got, c.want)
			}
		})
	}
}

// The index cache compares every M8 field: in a network big enough to be
// cached, changing one of them changes the answer, and back.
func TestVIA_CacheFollowsContent(t *testing.T) {
	base := func() []Node {
		r8 := m8Router("r8", 8, "192.168.1.0/24", "fd10:a::/64")
		r8.LANIngress = pfx("fd10:a::/64")
		ns := []Node{r8}
		for i := range 80 {
			ns = append(ns, m8Node(node(fmt.Sprintf("n%02d", i), "laptop")))
		}
		return ns
	}
	grants := []Grant{viaGrant("v1:via", "tag:laptop", 8, "192.168.1.0/24", 22), siteGrant("v1:l6", "lan:fd10:a::8/128", "tag:laptop", nil, 514)}
	const full = "in:[514] out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"
	view := func(ns []Node, gs []Grant) string { return viewStr(ns[1], ns, gs, Grants, "r8") }
	for name, c := range map[string]struct {
		f    func([]Node)
		want string
	}{
		"site":        {func(ns []Node) { ns[0].Site = 9 }, "in:[514] out:"},
		"via6 router": {func(ns []Node) { ns[0].Via6 = false }, "in:[514] out:"},
		"via6 self":   {func(ns []Node) { ns[1].Via6 = false }, "in:[514] out:"},
		"site routes": {func(ns []Node) { ns[0].SiteRoutes = pfx("192.168.1.0/25") }, "in:[514] out:via=192.168.1.0/25@8 [22] via:192.168.1.0/25@8"},
		"lan_src6":    {func(ns []Node) { ns[1].LANSrc6 = false }, "in: out:via=192.168.1.0/24@8 [22] via:192.168.1.0/24@8"},
	} {
		if got := view(base(), grants); got != full {
			t.Fatalf("base: %s", got)
		}
		ns := base()
		c.f(ns)
		if got := view(ns, grants); got != c.want {
			t.Errorf("%s: got %s want %s", name, got, c.want)
		}
	}
	gs := slices.Clone(grants)
	gs[0] = viaGrant("v1:via", "tag:laptop", 8, "192.168.1.10/32", 22)
	if got := view(base(), gs); got != "in:[514] out:via=192.168.1.10/32@8 [22] via:192.168.1.10/32@8" {
		t.Errorf("grant's DstSite: %s", got)
	}
}

// The standby of a site learns when it may take over.
func TestVIA_NextChangeOnFailover(t *testing.T) {
	r8, b := m8Router("r8", 8, "192.168.1.0/24"), m8Router("r8b", 8, "192.168.1.0/24")
	r8.ExpiresAt = ptr(now.Add(time.Hour))
	nodes := []Node{r8, b, m8Node(node("laptop", "laptop"))}
	grants := []Grant{viaGrant("v1:via", "tag:laptop", 8, "192.168.1.0/24", 22)}
	if views, next := Compute(Grants, b, nodes, grants, now); len(views) != 0 || next == nil || !next.Equal(*r8.ExpiresAt) {
		t.Fatalf("standby: %+v next %v", views, next)
	}
	if views, _ := Compute(Grants, b, nodes, grants, now.Add(2*time.Hour)); len(views) != 1 || len(views[0].In) != 1 {
		t.Fatalf("after: %+v", views)
	}
}

// Against a plain reading of the rules, on random small networks: the
// client's via routes and the routers' In rules let through exactly the
// (site, address, port) some rule names and the site's router serves; a
// plain address is reached only where one group of routers offers it; and
// what the client may send is what the router accepts.
func TestVIA_ComputeMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(80, 81))
	prefixes := []string{"192.168.1.0/29", "192.168.1.0/30", "192.168.1.4/30", "192.168.1.2/32"}
	reached := 0
	for range 1500 {
		nodes := []Node{m8Node(node("laptop", "laptop")), node("old", "laptop")}
		offers := map[int]netip.Prefix{}
		for i := range 2 + r.IntN(3) {
			rt := m8Router(fmt.Sprintf("r%d", i), uint32(r.IntN(3)), prefixes[r.IntN(len(prefixes))])
			offers[len(nodes)] = rt.Routes[0]
			nodes = append(nodes, rt)
		}
		// What the control elects: in each (prefix, site), the first one; the
		// plain prefix only when all its routers are in one group.
		for i, p := range offers {
			first, alone := true, true
			for j, q := range offers {
				if j != i && q == p && nodes[j].Site != nodes[i].Site {
					alone = false
				} else if j < i && q == p {
					first = false
				}
			}
			if !first {
				nodes[i].SiteRoutes = nil
			}
			if !first || !alone {
				nodes[i].Routes = nil
			}
		}
		var grants []Grant
		for i := range 1 + r.IntN(4) {
			p, port := prefixes[r.IntN(len(prefixes))], 1+r.IntN(2)
			if r.IntN(2) == 0 {
				grants = append(grants, siteGrant(fmt.Sprintf("v1:g%d", i), "tag:laptop", "", pfx(p), port))
			} else {
				grants = append(grants, viaGrant(fmt.Sprintf("v1:g%d", i), "tag:laptop", uint32(1+r.IntN(2)), p, port))
			}
		}
		cover := func(ps []netip.Prefix, a netip.Addr) bool {
			return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
		}
		for _, self := range nodes[:2] {
			views, _ := Compute(Grants, self, nodes, grants, now)
			for a := netip.MustParseAddr("192.168.1.0"); a.Compare(netip.MustParseAddr("192.168.1.8")) < 0; a = a.Next() {
				for port := 1; port <= 2; port++ {
					for site := uint32(0); site <= 2; site++ { // 0 = the plain address
						want := false
						for _, g := range grants {
							if !slices.Contains(g.Ports, port) {
								continue
							}
							if site == 0 {
								want = want || cover(g.Dst, a)
							} else if self.Via6 && len(g.DstSite) > 0 && g.DstSite[0].Site == site {
								want = want || g.DstSite[0].Prefix.Contains(a)
							}
						}
						served := slices.ContainsFunc(nodes[2:], func(n Node) bool {
							if site == 0 {
								return cover(n.Routes, a)
							}
							return n.Site == site && cover(n.SiteRoutes, a)
						})
						want = want && served
						one := netip.PrefixFrom(a, 32)
						out, in := 0, 0
						for _, v := range views {
							if m8Lets(v.Out, port, site, one) {
								out++
								routed := cover(v.Routes, a)
								if site != 0 {
									routed = slices.ContainsFunc(v.ViaRoutes, func(p SitePrefix) bool { return p.Site == site && p.Prefix.Contains(a) })
								}
								if !routed {
									t.Fatalf("%s may reach %s@%d through %s but does not route it", self.Name, a, site, v.PeerID)
								}
							}
						}
						for _, rt := range nodes[2:] {
							rv, _ := Compute(Grants, rt, nodes, grants, now)
							for _, v := range rv {
								if v.PeerID == self.ID && m8Lets(v.In, port, site, one) {
									in++
								}
							}
						}
						if (out > 0) != want || in != out { // nested routes give two, the most specific wins (M5)
							t.Fatalf("%s → %s@%d:%d: out %d in %d, want %v\nnodes %+v\ngrants %+v", self.Name, a, site, port, out, in, want, nodes, grants)
						}
						if want && site != 0 {
							reached++
						}
					}
				}
			}
		}
	}
	if reached < 1000 {
		t.Fatalf("only %d reached: the generator is too sparse", reached)
	}
}

// m8Lets: rules allow one (an address) of site (0 = plain) on port.
func m8Lets(rs []Rule, port int, site uint32, one netip.Prefix) bool {
	if site != 0 {
		return ViaCovers(rs, port, SitePrefix{site, one})
	}
	return slices.ContainsFunc(rs, func(r Rule) bool {
		return slices.Contains(r.Ports, port) && slices.ContainsFunc(r.Dst, func(p netip.Prefix) bool { return p.Contains(one.Addr()) })
	})
}
