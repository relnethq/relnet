package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// M7 stream A (A2): source IP (KeepSrc, ReturnRoutes) and site-to-site
// (SrcLAN with Dst, SiteRoutes) in Compute (docs/PROTOCOL-M7.md §4.3,
// §5.2).

// siteGrant is an ACL grant as acl.Compile gives it (permanent), with Dst.
func siteGrant(id, subject, target string, dst []netip.Prefix, ports ...int) Grant {
	return Grant{ID: id, Subject: subject, Target: target, Dst: dst, Ports: ports, Active: true, Permanent: true, Source: SourceACL}
}

// m7Router is an M7 router: LANSrc, the given snat (nil = not reported),
// routes and LAN ingress.
func m7Router(name string, snat *bool, routes, lan []netip.Prefix) Node {
	n := node(name, "router")
	n.IP = netip.MustParseAddr("100.64.1." + fmt.Sprint(len(name)+int(name[len(name)-1])))
	n.Routes, n.LANIngress, n.SNATRoutes, n.LANSrc = routes, lan, snat, true
	return n
}

// ruleStr renders a rule as "src=… dst=… ports [keep] [inet]".
func ruleStr(r Rule) string {
	var parts []string
	join := func(ps []netip.Prefix) string {
		var s []string
		for _, p := range ps {
			s = append(s, p.String())
		}
		return strings.Join(s, ",")
	}
	if len(r.SrcLAN) > 0 {
		parts = append(parts, "src="+join(r.SrcLAN))
	}
	if len(r.Dst) > 0 {
		parts = append(parts, "dst="+join(r.Dst))
	}
	if len(r.DstSite) > 0 { // M8
		var s []string
		for _, p := range r.DstSite {
			s = append(s, fmt.Sprintf("%s@%d", p.Prefix, p.Site))
		}
		parts = append(parts, "via="+strings.Join(s, ","))
	}
	if r.All {
		parts = append(parts, "all")
	} else {
		parts = append(parts, fmt.Sprint(r.Ports))
	}
	if r.KeepSrc {
		parts = append(parts, "keep")
	}
	if r.Internet {
		parts = append(parts, "inet")
	}
	return strings.Join(parts, " ")
}

// viewStr renders self's view of peer ("-" = no view).
func viewStr(self Node, nodes []Node, grants []Grant, pol, peer string) string {
	views, _ := Compute(pol, self, nodes, grants, now)
	for _, v := range views {
		if v.PeerID != "node_"+peer {
			continue
		}
		var in, out []string
		for _, r := range v.In {
			in = append(in, ruleStr(r))
		}
		for _, r := range v.Out {
			out = append(out, ruleStr(r))
		}
		s := fmt.Sprintf("in:%s out:%s", strings.Join(in, "; "), strings.Join(out, "; "))
		if len(v.ReturnRoutes) > 0 {
			s += fmt.Sprintf(" ret:%v", v.ReturnRoutes)
		}
		if len(v.SiteRoutes) > 0 {
			s += fmt.Sprintf(" site:%v", v.SiteRoutes)
		}
		if len(v.Routes) > 0 && len(v.ViaRoutes) > 0 { // M8
			s += fmt.Sprintf(" routes:%v", v.Routes)
		}
		for _, p := range v.ViaRoutes {
			s += fmt.Sprintf(" via:%s@%d", p.Prefix, p.Site)
		}
		if v.ExitNode {
			s += " exit"
		}
		return s
	}
	return "-"
}

// TestSITE_ComputeTable: site-to-site and source IP, case by case.
func TestSITE_ComputeTable(t *testing.T) {
	A, B := "10.1.0.0/24", "10.2.0.0/24"
	s2s := siteGrant("v1:s2s", "lan:"+A, "", pfx(B), 443)
	syslog := siteGrant("v1:syslog", "lan:10.1.0.8/32", "tag:syslog", nil, 514)
	base := func(snat1, snat2 *bool) []Node {
		logs := node("logs", "syslog")
		logs.IP, logs.LANSrc = netip.MustParseAddr("100.64.0.9"), true
		r2 := m7Router("r2", snat2, pfx(B), nil)
		r2.ExitNode = true
		return []Node{m7Router("r1", snat1, pfx(A), pfx(A)), r2, logs}
	}
	type tc struct {
		name, self, peer string
		pol              string
		nodes            func() []Node
		grants           []Grant
		want             string
	}
	f, tr := ptr(false), ptr(true)
	with := func(ns []Node, f func(map[string]*Node)) []Node {
		m := map[string]*Node{}
		for i := range ns {
			m[ns[i].Name] = &ns[i]
		}
		f(m)
		return ns
	}
	expired := ptr(now.Add(-time.Minute))
	cases := []tc{
		// Site-to-site with masquerade (default).
		{"s2s r1 sees r2", "r1", "r2", Grants, func() []Node { return base(nil, nil) }, []Grant{s2s},
			"in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443] site:[10.2.0.0/24]"},
		{"s2s r2 sees r1", "r2", "r1", Grants, func() []Node { return base(nil, nil) }, []Grant{s2s},
			"in:dst=10.2.0.0/24 [443] out:"},
		{"s2s open network too", "r2", "r1", Open, func() []Node { return base(nil, nil) }, []Grant{s2s},
			"in:all; dst=10.2.0.0/24 [443] out:all"},
		{"s2s not to the LAN source's other peers", "logs", "r1", Grants, func() []Node { return base(nil, nil) }, []Grant{s2s}, "-"},
		// KeepSrc needs both routers with snat_routes=false and lan_src.
		{"s2s keep r1", "r1", "r2", Grants, func() []Node { return base(f, f) }, []Grant{s2s},
			"in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443] keep site:[10.2.0.0/24]"},
		{"s2s keep r2", "r2", "r1", Grants, func() []Node { return base(f, f) }, []Grant{s2s},
			"in:src=10.1.0.0/24 dst=10.2.0.0/24 [443] keep out: ret:[10.1.0.0/24]"},
		{"s2s only r1 keeps", "r2", "r1", Grants, func() []Node { return base(f, tr) }, []Grant{s2s},
			"in:dst=10.2.0.0/24 [443] out:"},
		{"s2s only r2 keeps", "r1", "r2", Grants, func() []Node { return base(tr, f) }, []Grant{s2s},
			"in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443] site:[10.2.0.0/24]"},
		{"s2s r2 not reported", "r2", "r1", Grants, func() []Node { return base(f, nil) }, []Grant{s2s},
			"in:dst=10.2.0.0/24 [443] out:"},
		{"s2s M6 r2 masquerades and works", "r2", "r1", Grants, func() []Node {
			return with(base(f, f), func(m map[string]*Node) { m["r2"].LANSrc = false })
		}, []Grant{s2s}, "in:dst=10.2.0.0/24 [443] out:"},
		{"s2s M6 r2: r1 without keep", "r1", "r2", Grants, func() []Node {
			return with(base(f, f), func(m map[string]*Node) { m["r2"].LANSrc = false })
		}, []Grant{s2s}, "in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443] site:[10.2.0.0/24]"},
		{"s2s M6 r1 opens nothing (r1)", "r1", "r2", Grants, func() []Node {
			return with(base(nil, nil), func(m map[string]*Node) { m["r1"].LANSrc = false })
		}, []Grant{s2s}, "-"},
		{"s2s M6 r1 opens nothing (r2)", "r2", "r1", Grants, func() []Node {
			return with(base(nil, nil), func(m map[string]*Node) { m["r1"].LANSrc = false })
		}, []Grant{s2s}, "-"},
		{"s2s R1 = R2", "r1", "r2", Grants, func() []Node {
			return with(base(nil, nil), func(m map[string]*Node) { m["r1"].Routes = pfx(A, B); m["r2"].Routes = nil })
		}, []Grant{s2s}, "-"},
		{"s2s destination outside every route", "r1", "r2", Grants, func() []Node { return base(nil, nil) },
			[]Grant{siteGrant("v1:x", "lan:"+A, "", pfx("10.9.0.0/24"), 443)}, "-"},
		{"s2s no router lets the LAN in", "r2", "r1", Grants, func() []Node {
			return with(base(nil, nil), func(m map[string]*Node) { m["r1"].LANIngress = nil })
		}, []Grant{s2s}, "-"},
		{"s2s LAN source wider than the ingress", "r1", "r2", Grants, func() []Node { return base(nil, nil) },
			[]Grant{siteGrant("v1:w", "lan:10.1.0.0/23", "", pfx(B), 443)}, "-"},
		{"s2s inactive grant", "r1", "r2", Grants, func() []Node { return base(nil, nil) },
			[]Grant{func() Grant { g := s2s; g.Active = false; return g }()}, "-"},
		{"s2s r2 down", "r1", "r2", Grants, func() []Node {
			return with(base(nil, nil), func(m map[string]*Node) { m["r2"].ExpiresAt = expired })
		}, []Grant{s2s}, "-"},
		{"s2s r2 down, standby takes over", "r1", "r2b", Grants, func() []Node {
			ns := with(base(nil, nil), func(m map[string]*Node) { m["r2"].ExpiresAt = expired })
			return append(ns, m7Router("r2b", nil, pfx(B), nil))
		}, []Grant{s2s}, "in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443] site:[10.2.0.0/24]"},
		{"s2s standby while r2 is up", "r1", "r2b", Grants, func() []Node {
			return append(base(nil, nil), m7Router("r2b", nil, pfx(B), nil))
		}, []Grant{s2s}, "-"},
		{"s2s r1 down, standby origin", "r2", "r1b", Grants, func() []Node {
			ns := with(base(nil, nil), func(m map[string]*Node) { m["r1"].ExpiresAt = expired })
			return append(ns, m7Router("r1b", nil, pfx(A), pfx(A)))
		}, []Grant{s2s}, "in:dst=10.2.0.0/24 [443] out:"},
		{"s2s split destination (r2 part)", "r1", "r2", Grants, func() []Node {
			return append(base(nil, nil), m7Router("r3", nil, pfx("10.2.1.0/24"), nil))
		}, []Grant{siteGrant("v1:wide", "lan:"+A, "", pfx("10.2.0.0/16"), 443)},
			"in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443] site:[10.2.0.0/24]"},
		{"s2s split destination (r3 part)", "r1", "r3", Grants, func() []Node {
			return append(base(nil, nil), m7Router("r3", nil, pfx("10.2.1.0/24"), nil))
		}, []Grant{siteGrant("v1:wide", "lan:"+A, "", pfx("10.2.0.0/16"), 443)},
			"in: out:src=10.1.0.0/24 dst=10.2.1.0/24 [443] site:[10.2.1.0/24]"},
		{"s2s one ACL rule, two LAN sources merge", "r1", "r2", Grants, func() []Node { return base(nil, nil) },
			[]Grant{siteGrant("v1:m", "lan:10.1.0.128/25", "", pfx(B), 443), siteGrant("v1:m", "lan:10.1.0.0/25", "", pfx(B), 443)},
			"in: out:src=10.1.0.0/25,10.1.0.128/25 dst=10.2.0.0/24 [443] site:[10.2.0.0/24]"},
		{"s2s one ACL rule, masquerade: one In", "r2", "r1", Grants, func() []Node { return base(nil, nil) },
			[]Grant{siteGrant("v1:m", "lan:10.1.0.128/25", "", pfx(B), 443), siteGrant("v1:m", "lan:10.1.0.0/25", "", pfx(B), 443)},
			"in:dst=10.2.0.0/24 [443] out:"},
		{"s2s one ACL rule, keep: merged In and return routes", "r2", "r1", Grants, func() []Node { return base(f, f) },
			[]Grant{siteGrant("v1:m", "lan:10.1.0.128/25", "", pfx(B), 443), siteGrant("v1:m", "lan:10.1.0.0/25", "", pfx(B), 443)},
			"in:src=10.1.0.0/25,10.1.0.128/25 dst=10.2.0.0/24 [443] keep out: ret:[10.1.0.0/25 10.1.0.128/25]"},
		{"s2s two ACL rules", "r1", "r2", Grants, func() []Node { return base(nil, nil) },
			[]Grant{s2s, siteGrant("v1:t", "lan:10.1.0.7/32", "", pfx("10.2.0.5/32"), 22)},
			"in: out:src=10.1.0.0/24 dst=10.2.0.0/24 [443]; src=10.1.0.7/32 dst=10.2.0.5/32 [22] site:[10.2.0.0/24]"},
		// LAN → mesh (M6) with the source IP.
		{"lan keep r1", "r1", "logs", Grants, func() []Node { return base(f, nil) }, []Grant{syslog},
			"in: out:src=10.1.0.8/32 [514] keep"},
		{"lan keep logs", "logs", "r1", Grants, func() []Node { return base(f, nil) }, []Grant{syslog},
			"in:src=10.1.0.8/32 [514] keep out: ret:[10.1.0.8/32]"},
		{"lan r1 masquerades", "logs", "r1", Grants, func() []Node { return base(tr, nil) }, []Grant{syslog},
			"in:[514] out:"},
		{"lan r1 not reported", "r1", "logs", Grants, func() []Node { return base(nil, nil) }, []Grant{syslog},
			"in: out:src=10.1.0.8/32 [514]"},
		{"lan M6 destination: SNAT (r1)", "r1", "logs", Grants, func() []Node {
			return with(base(f, nil), func(m map[string]*Node) { m["logs"].LANSrc = false })
		}, []Grant{syslog}, "in: out:src=10.1.0.8/32 [514]"},
		{"lan M6 destination: SNAT (logs)", "logs", "r1", Grants, func() []Node {
			return with(base(f, nil), func(m map[string]*Node) { m["logs"].LANSrc = false })
		}, []Grant{syslog}, "in:[514] out:"},
		{"lan M6 router: SNAT", "logs", "r1", Grants, func() []Node {
			return with(base(f, nil), func(m map[string]*Node) { m["r1"].LANSrc = false })
		}, []Grant{syslog}, "in:[514] out:"},
		{"lan keep, one ACL rule merges", "logs", "r1", Grants, func() []Node { return base(f, nil) },
			[]Grant{syslog, siteGrant("v1:syslog", "lan:10.1.0.9/32", "tag:syslog", nil, 514)},
			"in:src=10.1.0.8/32,10.1.0.9/32 [514] keep out: ret:[10.1.0.8/32 10.1.0.9/32]"},
		{"lan keep, return routes outermost", "logs", "r1", Grants, func() []Node { return base(f, nil) },
			[]Grant{syslog, siteGrant("v1:all", "lan:"+A, "tag:syslog", nil, 22)},
			"in:src=10.1.0.0/24 [22] keep; src=10.1.0.8/32 [514] keep out: ret:[10.1.0.0/24]"}, // by ACL rule ID
		// Both at once: r2 is also a LAN destination of r1.
		{"site and lan towards the same router", "r2", "r1", Grants, func() []Node {
			return with(base(f, f), func(m map[string]*Node) { m["r2"].Tags = []string{"router", "syslog"} })
		}, []Grant{s2s, syslog},
			"in:src=10.1.0.0/24 dst=10.2.0.0/24 [443] keep; src=10.1.0.8/32 [514] keep out: ret:[10.1.0.0/24]"},
		// The exit always masquerades: snat_routes=false changes nothing.
		{"exit with snat_routes=false", "laptop", "r2", Grants, func() []Node {
			return append(base(nil, f), node("laptop", "laptop"))
		}, []Grant{{ID: "v1:inet", Subject: "tag:laptop", Internet: true, All: true, Active: true, Permanent: true, Source: SourceACL}},
			"in: out:all inet exit"},
	}
	if len(cases) < 30 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nodes := c.nodes()
			var self Node
			for _, n := range nodes {
				if n.Name == c.self {
					self = n
				}
			}
			if got := viewStr(self, nodes, c.grants, c.pol, c.peer); got != c.want {
				t.Fatalf("%s's view of %s:\n got %s\nwant %s", c.self, c.peer, got, c.want)
			}
		})
	}
}

// With LANSrc false everywhere Compute is M6's: no KeepSrc, no return or
// site routes and no site rule, whatever the routers report.
func TestSITE_NoLANSrcIsM6(t *testing.T) {
	f := ptr(false)
	nodes := []Node{m7Router("r1", f, pfx("10.1.0.0/24"), pfx("10.1.0.0/24")), m7Router("r2", f, pfx("10.2.0.0/24"), nil), node("logs", "syslog")}
	grants := []Grant{siteGrant("v1:s2s", "lan:10.1.0.0/24", "", pfx("10.2.0.0/24"), 443), siteGrant("v1:syslog", "lan:10.1.0.8/32", "tag:syslog", nil, 514)}
	for i := range nodes {
		nodes[i].LANSrc = false
	}
	for _, self := range nodes {
		views, _ := Compute(Grants, self, nodes, grants, now)
		for _, v := range views {
			if len(v.ReturnRoutes)+len(v.SiteRoutes) > 0 {
				t.Fatalf("%s: %+v", self.Name, v)
			}
			for _, r := range slices.Concat(v.In, v.Out) {
				if r.KeepSrc || (len(r.SrcLAN) > 0 && len(r.Dst) > 0) {
					t.Fatalf("%s: rule %+v", self.Name, r)
				}
			}
		}
	}
}

// The index cache compares SNATRoutes and LANSrc: a big network that only
// changes them gets a new result.
func TestSITE_CacheSeesSNATAndLANSrc(t *testing.T) {
	var nodes []Node
	for i := range 80 {
		nodes = append(nodes, node(fmt.Sprintf("n%02d", i), "syslog"))
		nodes[i].LANSrc = true
	}
	r1 := m7Router("r1", nil, pfx("10.1.0.0/24"), pfx("10.1.0.0/24"))
	nodes = append(nodes, r1)
	grants := []Grant{siteGrant("v1:syslog", "lan:10.1.0.8/32", "tag:syslog", nil, 514)}
	keep := func() bool {
		views, _ := Compute(Grants, nodes[0], slices.Clone(nodes), grants, now)
		return len(views) == 1 && views[0].In[0].KeepSrc
	}
	if keep() {
		t.Fatal("keep with snat not reported")
	}
	nodes[len(nodes)-1].SNATRoutes = ptr(false)
	if !keep() {
		t.Fatal("cache ignored snat_routes=false")
	}
	nodes[0].LANSrc = false
	if keep() {
		t.Fatal("cache ignored LANSrc")
	}
	// Same content, new pointers: same answer.
	nodes[0].LANSrc = true
	nodes[len(nodes)-1].SNATRoutes = ptr(false)
	if !keep() {
		t.Fatal("equal content, different answer")
	}
}

// A standby origin router takes over when the primary expires: the next
// change is reported at that instant.
func TestSITE_NextChangeOnFailover(t *testing.T) {
	r1 := m7Router("r1", nil, pfx("10.1.0.0/24"), pfx("10.1.0.0/24"))
	r1.ExpiresAt = ptr(now.Add(time.Hour))
	r1b := m7Router("r1b", nil, pfx("10.1.0.0/24"), pfx("10.1.0.0/24"))
	r2 := m7Router("r2", nil, pfx("10.2.0.0/24"), nil)
	nodes := []Node{r1, r1b, r2}
	grants := []Grant{siteGrant("v1:s2s", "lan:10.1.0.0/24", "", pfx("10.2.0.0/24"), 443)}
	views, next := Compute(Grants, r1b, nodes, grants, now)
	if len(views) != 0 || next == nil || !next.Equal(*r1.ExpiresAt) {
		t.Fatalf("standby: %+v next %v", views, next)
	}
	views, _ = Compute(Grants, r1b, nodes, grants, now.Add(2*time.Hour))
	if len(views) != 1 || len(views[0].SiteRoutes) != 1 {
		t.Fatalf("after failover: %+v", views)
	}
}

func TestSITE_SiteCovers(t *testing.T) {
	rs := []Rule{
		{Ports: []int{443}, SrcLAN: pfx("10.1.0.0/25"), Dst: pfx("10.2.0.0/24")},
		{Ports: []int{443}, SrcLAN: pfx("10.1.0.128/25"), Dst: pfx("10.2.0.0/25")},
		{Ports: []int{443}, SrcLAN: pfx("10.1.0.128/25"), Dst: pfx("10.2.0.128/25")},
		{All: true, SrcLAN: pfx("10.9.0.0/24"), Dst: pfx("10.3.0.0/24")},
		{Ports: []int{22}, Dst: pfx("10.4.0.0/24")}, // no SrcLAN: not site
	}
	for _, c := range []struct {
		port     int
		src, dst string
		want     bool
	}{
		{443, "10.1.0.0/24", "10.2.0.0/24", true}, // two rules per half of dst
		{443, "10.1.0.7/32", "10.2.0.200/32", true},
		{443, "10.1.0.0/23", "10.2.0.0/24", false},
		{443, "10.1.0.0/24", "10.2.0.0/23", false},
		{22, "10.1.0.0/24", "10.2.0.0/24", false},
		{80, "10.9.0.1/32", "10.3.0.0/24", true},
		{22, "10.9.0.1/32", "10.4.0.1/32", false},
	} {
		if got := SiteCovers(rs, c.port, netip.MustParsePrefix(c.src), netip.MustParsePrefix(c.dst)); got != c.want {
			t.Errorf("%d %s → %s: %v", c.port, c.src, c.dst, got)
		}
	}
	if SiteCovers(rs, 443, netip.Prefix{}, netip.MustParsePrefix("10.2.0.0/24")) {
		t.Fatal("invalid src")
	}
}

// Split DNS never goes through a site-to-site rule: it lets the LAN
// behind self reach the server, not self. (DNSClients on r2 still counts
// the masquerade In rule, which cannot be told from an M5 one.)
func TestSITE_DNSIgnoresSiteRules(t *testing.T) {
	r1 := m7Router("r1", nil, pfx("10.1.0.0/24"), pfx("10.1.0.0/24"))
	r2 := m7Router("r2", nil, pfx("10.2.0.0/24"), nil)
	nodes := []Node{r1, r2}
	grants := []Grant{siteGrant("v1:dns", "lan:10.1.0.0/24", "", pfx("10.2.0.0/24"), 53)}
	up := []DNSUpstream{{Domain: "corp.internal", Servers: []netip.Addr{netip.MustParseAddr("10.2.0.53")}}}
	views, _ := Compute(Grants, r1, nodes, grants, now)
	if len(views) != 1 {
		t.Fatalf("r1 views %+v", views)
	}
	if fwd, _ := ComputeDNS(r1, views, up, nodes); len(fwd) != 0 {
		t.Fatalf("forward through a site rule: %+v", fwd)
	}
}
