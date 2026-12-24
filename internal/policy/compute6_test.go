package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// M6 (stream A, A2): IPv6 routes and exits, LAN → mesh (SrcLAN) and split
// DNS rights in Compute / ComputeDNS.

func v6router(name string, routes ...string) Node {
	n := router(name, routes...)
	n.IP6 = netip.MustParseAddr("fd8a:1b2c:3d4e:7::" + fmt.Sprint(len(name)))
	return n
}

func lanRouter(name string, routes []string, lan ...string) Node {
	n := router(name, routes...)
	n.LANIngress = pfx(lan...)
	return n
}

// lanGrant is an ACL grant from a LAN prefix (acl.Compile's "lan:<p>").
func lanGrant(id, src, target string, ports ...int) Grant {
	return Grant{ID: id, Subject: LANSubject(netip.MustParsePrefix(src)), Target: target, Ports: ports,
		Active: true, Permanent: true, Source: SourceACL}
}

func lanRuleString(r Rule) string {
	s := routeRuleString(r)
	if len(r.SrcLAN) > 0 {
		var ps []string
		for _, p := range r.SrcLAN {
			ps = append(ps, p.String())
		}
		s += "<" + strings.Join(ps, "+")
	}
	return s
}

// m6Summary is routeSummary with SrcLAN, ExitNodeV6 and DNSForwarder.
func m6Summary(policy string, self Node, nodes []Node, grants []Grant, at time.Time) []string {
	views, _ := Compute(policy, self, nodes, grants, at)
	byID := map[string]string{}
	for _, n := range nodes {
		byID[n.ID] = n.Name
	}
	rules := func(rs []Rule) string {
		if len(rs) == 0 {
			return "-"
		}
		var ps []string
		for _, r := range rs {
			ps = append(ps, lanRuleString(r))
		}
		return strings.Join(ps, ",")
	}
	out := []string{}
	for _, v := range views {
		s := fmt.Sprintf("%s in=%s out=%s", byID[v.PeerID], rules(v.In), rules(v.Out))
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
		if v.ExitNodeV6 {
			s += " exit6"
		}
		if v.DNSForwarder {
			s += " dns"
		}
		out = append(out, s)
	}
	return out
}

func TestACL6_ComputeTable(t *testing.T) {
	ci, db, web := node("ci", "ci"), node("db", "db"), node("web", "web")
	r6 := v6router("r6", "fd00:20::/64")
	r6wide := v6router("r6w", "fd00::/16")
	r6noIP := router("r6x", "fd00:20::/64")
	mixed := v6router("rmix", "10.20.0.0/24", "fd00:20::/64")
	ex := exitNode("ex")
	ex.IP6, ex.ExitNodeV6, ex.DNSForwarder = netip.MustParseAddr("fd8a::9"), true, true
	exNoIP := exitNode("exn")
	exNoIP.ExitNodeV6 = true
	only6 := v6router("only6")
	only6.ExitNodeV6 = true // ::/0 alone is no exit
	lr := lanRouter("lr", []string{"10.20.0.0/24"}, "10.20.0.0/24")
	lr2 := lanRouter("lr2", []string{"10.20.0.0/16"}, "10.20.0.0/16")
	lrNarrow := lanRouter("lrn", []string{"10.20.0.0/24"}, "10.20.0.16/28")
	lrGone := lr
	lrGone.ExpiresAt = ptr(now.Add(-time.Minute))
	bot := identity("bot", "agent:bot", "g1")
	p443 := []int{443}
	printer := lanGrant("v1:print", "10.20.0.7/32", "tag:db", 514)
	scanner := lanGrant("v1:print", "10.20.0.8/32", "tag:db", 514)
	cases := []struct {
		name   string
		policy string
		self   Node
		nodes  []Node
		grants []Grant
		want   []string
	}{
		// IPv6 routes.
		{"v6: client reaches a /128 behind the router", Grants, ci, []Node{ci, r6}, []Grant{rgrant("g1", "tag:ci", p443, "fd00:20::5/128")},
			[]string{"r6 in=- out=g1[443]>fd00:20::5/128 routes=fd00:20::5/128"}},
		{"v6: router side", Grants, r6, []Node{ci, r6}, []Grant{rgrant("g1", "tag:ci", p443, "fd00:20::5/128")},
			[]string{"ci in=g1[443]>fd00:20::5/128 out=-"}},
		{"v6: most specific router wins", Grants, ci, []Node{ci, r6, r6wide}, []Grant{rgrant("g1", "tag:ci", p443, "fd00::/16")},
			[]string{"r6 in=- out=g1[443]>fd00:20::/64 routes=fd00:20::/64", "r6w in=- out=g1[443]>fd00::/16 routes=fd00::/16"}},
		{"v6: route ignored without the router's IPv6", Grants, ci, []Node{ci, r6noIP}, []Grant{rgrant("g1", "tag:ci", p443, "fd00:20::/64")}, []string{}},
		{"v6 and v4 of one grant on one router", Grants, ci, []Node{ci, mixed}, []Grant{rgrant("g1", "tag:ci", p443, "10.20.0.5/32", "fd00:20::5/128")},
			[]string{"rmix in=- out=g1[443]>10.20.0.5/32+fd00:20::5/128 routes=10.20.0.5/32+fd00:20::5/128"}},
		{"v6 dst never reaches a v4 route", Grants, ci, []Node{ci, lr}, []Grant{rgrant("g1", "tag:ci", p443, "::ffff:10.20.0.5/128")}, []string{}},
		// Exits.
		{"exit with IPv6 and DNS", Grants, ci, []Node{ci, ex}, []Grant{igrant("g1", "tag:ci", 443)},
			[]string{"ex in=- out=g1[443]>internet exit exit6 dns"}},
		{"exit v6 without its IPv6: v4 only", Grants, ci, []Node{ci, exNoIP}, []Grant{igrant("g1", "tag:ci", 443)},
			[]string{"exn in=- out=g1[443]>internet exit"}},
		{"::/0 alone is no exit", Grants, ci, []Node{ci, only6}, []Grant{igrant("g1", "tag:ci", 443)}, []string{}},
		{"no Internet rule: no exit, no dns", Grants, ci, []Node{ci, ex}, nil, []string{}},
		// LAN → mesh.
		{"lan: router gets Out with src_lan", Grants, lr, []Node{lr, db, web}, []Grant{printer},
			[]string{"db in=- out=v1:print[514]<10.20.0.7/32"}},
		{"lan: destination gets In from the router", Grants, db, []Node{lr, db, web}, []Grant{printer},
			[]string{"lr in=v1:print[514] out=-"}},
		{"lan: bystander sees nothing", Grants, web, []Node{lr, db, web}, []Grant{printer}, []string{}},
		{"lan: two sources of one rule merge", Grants, lr, []Node{lr, db}, []Grant{printer, scanner},
			[]string{"db in=- out=v1:print[514]<10.20.0.7/32+10.20.0.8/32"}},
		{"lan: one In for two sources", Grants, db, []Node{lr, db}, []Grant{printer, scanner},
			[]string{"lr in=v1:print[514] out=-"}},
		{"lan: most specific lan_ingress wins", Grants, db, []Node{lr, lr2, db}, []Grant{printer},
			[]string{"lr in=v1:print[514] out=-"}},
		{"lan: the less specific router gets nothing", Grants, lr2, []Node{lr, lr2, db}, []Grant{printer}, []string{}},
		{"lan: relay to the next router when the first expired", Grants, db, []Node{lrGone, lr2, db}, []Grant{printer},
			[]string{"lr2 in=v1:print[514] out=-"}},
		{"lan: source outside lan_ingress", Grants, db, []Node{lrNarrow, db}, []Grant{printer}, []string{}},
		{"lan: source wider than lan_ingress", Grants, lr, []Node{lr, db}, []Grant{lanGrant("v1:x", "10.20.0.0/16", "tag:db", 514)}, []string{}},
		{"lan: router without lan_ingress", Grants, db, []Node{router("plain", "10.20.0.0/24"), db}, []Grant{printer}, []string{}},
		{"lan: never towards the router itself", Grants, lr, []Node{lr}, []Grant{lanGrant("v1:x", "10.20.0.7/32", "tag:router", 514)}, []string{}},
		{"lan: never towards an identity", Grants, lr, []Node{lr, bot}, []Grant{lanGrant("v1:x", "10.20.0.7/32", "*", 514)}, []string{}},
		{"lan: * reaches every regular node", Grants, lr, []Node{lr, db, web}, []Grant{lanGrant("v1:x", "10.20.0.7/32", "*", 514)},
			[]string{"db in=- out=v1:x[514]<10.20.0.7/32", "web in=- out=v1:x[514]<10.20.0.7/32"}},
		{"lan: open network adds the rules to the mesh", Open, lr, []Node{lr, db}, []Grant{printer},
			[]string{"db in=mesh[all] out=mesh[all],v1:print[514]<10.20.0.7/32"}},
		{"lan: an access grant with a lan: subject is no LAN rule", Grants, lr, []Node{lr, db},
			[]Grant{grant("a1", "lan:10.20.0.7/32", "tag:db", 514)}, []string{}},
		{"lan: revoked", Grants, lr, []Node{lr, db}, []Grant{func() Grant { g := printer; g.Active = false; return g }()}, []string{}},
		{"lan and a node rule of the same ACL rule", Grants, db, []Node{lr, ci, db},
			[]Grant{printer, {ID: "v1:print", Subject: "tag:ci", Target: "tag:db", Ports: []int{514}, Active: true, Permanent: true, Source: SourceACL}},
			[]string{"ci in=v1:print[514] out=-", "lr in=v1:print[514] out=-"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := m6Summary(tc.policy, tc.self, tc.nodes, tc.grants, now)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// The relay follows Compute: a LAN rule makes router and destination see
// each other both ways; the router's primary moving moves the rules.
func TestACL6_LANFollowsPrimary(t *testing.T) {
	lr, lr2, db := lanRouter("lr", []string{"10.20.0.0/24"}, "10.20.0.0/24"), lanRouter("lr2", []string{"10.20.0.0/24"}), node("db", "db")
	g := lanGrant("v1:p", "10.20.0.7/32", "tag:db", 514)
	if got := m6Summary(Grants, db, []Node{lr, lr2, db}, []Grant{g}, now); !slices.Equal(got, []string{"lr in=v1:p[514] out=-"}) {
		t.Fatalf("before: %q", got)
	}
	// Failover: lr2 is the primary now and offers the LAN (the control
	// gives LANIngress only to the primary).
	lr.LANIngress, lr2.LANIngress = nil, pfx("10.20.0.0/24")
	if got := m6Summary(Grants, db, []Node{lr, lr2, db}, []Grant{g}, now); !slices.Equal(got, []string{"lr2 in=v1:p[514] out=-"}) {
		t.Fatalf("after: %q", got)
	}
	if got := m6Summary(Grants, lr, []Node{lr, lr2, db}, []Grant{g}, now); len(got) != 0 {
		t.Fatalf("old router keeps %q", got)
	}
}

func TestACL6_LANNextChange(t *testing.T) {
	lr, lr2, db := lanRouter("lr", []string{"10.20.0.0/24"}, "10.20.0.0/24"), lanRouter("lr2", []string{"10.20.0.0/16"}, "10.20.0.0/16"), node("db", "db")
	lr.ExpiresAt = ptr(now.Add(time.Hour))
	g := lanGrant("v1:p", "10.20.0.7/32", "tag:db", 514)
	if views, next := Compute(Grants, lr2, []Node{lr, lr2, db}, []Grant{g}, now); len(views) != 0 || next == nil || !next.Equal(now.Add(time.Hour)) {
		t.Fatalf("standby router: %+v next %v", views, next)
	}
	if got := m6Summary(Grants, lr2, []Node{lr, lr2, db}, []Grant{g}, now.Add(time.Hour)); !slices.Equal(got, []string{"db in=- out=v1:p[514]<10.20.0.7/32"}) {
		t.Fatalf("after the takeover: %q", got)
	}
}

// The cached index follows the M6 fields (never stale LAN or IPv6).
func TestACL6_CacheFollowsContent(t *testing.T) {
	var nodes []Node
	for i := range 70 {
		nodes = append(nodes, node(fmt.Sprintf("n%d", i), "db"))
	}
	nodes = append(nodes, lanRouter("lr", []string{"10.20.0.0/24"}, "10.20.0.0/24"), router("r6", "fd00:20::/64"))
	lr, r6 := len(nodes)-2, len(nodes)-1
	grants := []Grant{lanGrant("v1:p", "10.20.0.7/32", "node:n0", 514), rgrant("g1", "tag:db", []int{1}, "fd00:20::/64")}
	count := func() int { return len(m6Summary(Grants, nodes[0], nodes, grants, now)) }
	if c := count(); c != 1 {
		t.Fatalf("before: %d", c)
	}
	nodes[r6].IP6 = netip.MustParseAddr("fd8a::6")
	if c := count(); c != 2 {
		t.Fatalf("router got its IPv6: %d", c)
	}
	nodes[lr].LANIngress = nil
	if c := count(); c != 1 {
		t.Fatalf("lan_ingress withdrawn: %d", c)
	}
	nodes[lr].LANIngress = pfx("10.20.0.0/24")
	nodes[lr].ExitNode = true
	grants = append(grants, igrant("g2", "tag:db", 443))
	views, _ := Compute(Grants, nodes[0], nodes, grants, now)
	if v := views[slices.IndexFunc(views, func(v View) bool { return v.PeerID == nodes[lr].ID })]; !v.ExitNode || v.DNSForwarder {
		t.Fatalf("exit %+v", v)
	}
	nodes[lr].DNSForwarder = true
	views, _ = Compute(Grants, nodes[0], nodes, grants, now)
	if v := views[slices.IndexFunc(views, func(v View) bool { return v.PeerID == nodes[lr].ID })]; !v.DNSForwarder {
		t.Fatalf("dns forwarder not seen %+v", v)
	}
}

func TestACL6_Covers(t *testing.T) {
	p := netip.MustParsePrefix
	cases := []struct {
		ps   []netip.Prefix
		p    string
		want bool
	}{
		{pfx("fd00::/64"), "fd00::5/128", true},
		{pfx("fd00::/65", "fd00::8000:0:0:0/65"), "fd00::/64", true},
		{pfx("fd00::/65"), "fd00::/64", false},
		{pfx("fd00::/66", "fd00::8000:0:0:0/65"), "fd00::/64", false},
		{pfx("10.0.0.0/8"), "fd00::/64", false},
		{pfx("::/1", "8000::/1"), "::/0", true},
		{pfx("10.0.0.0/9", "10.128.0.0/9"), "10.0.0.0/8", true},
		{pfx("10.0.0.0/9", "10.128.0.0/10"), "10.0.0.0/8", false},
		{nil, "10.0.0.0/8", false},
		{pfx("0.0.0.0/1", "128.0.0.0/1"), "0.0.0.0/0", true},
	}
	for _, c := range cases {
		if got := Covers(c.ps, p(c.p)); got != c.want {
			t.Errorf("Covers(%v, %s) = %v", c.ps, c.p, got)
		}
	}
}

func TestACL6_ComputeDNS(t *testing.T) {
	ci, other := node("ci", "ci"), node("other", "other")
	r1 := router("r1", "10.20.0.0/24")
	r2 := router("r2", "10.20.0.0/16")
	r6 := v6router("r6", "fd00:20::/64")
	r1.IP, r2.IP, r6.IP = netip.MustParseAddr("100.64.0.11"), netip.MustParseAddr("100.64.0.12"), netip.MustParseAddr("100.64.0.16")
	nodes := []Node{ci, other, r1, r2, r6}
	routers := []Node{r1, r2, r6}
	up := []DNSUpstream{
		{Domain: "corp.example.com", Servers: []netip.Addr{netip.MustParseAddr("10.20.0.53"), netip.MustParseAddr("10.20.9.53")}},
		{Domain: "v6.example.com", Servers: []netip.Addr{netip.MustParseAddr("fd00:20::53")}},
		{Domain: "nowhere.example.com", Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
	}
	grants := []Grant{
		aclRoute("v1:dns", "tag:ci", "10.20.0.53/32", "10.20.9.53/32", "fd00:20::53/128"),
		rgrant("a1", "tag:other", []int{5432}, "10.20.0.53/32"), // not :53
	}
	grants[0].All, grants[0].Ports = false, []int{53}
	show := func(self Node) (string, string) {
		views, _ := Compute(Grants, self, nodes, grants, now)
		fw, sv := ComputeDNS(self, views, up, routers)
		var f, s []string
		for _, x := range fw {
			f = append(f, fmt.Sprint(x.Domain, x.Via))
		}
		for _, x := range sv {
			s = append(s, fmt.Sprint(x.Domain, x.Servers))
		}
		return strings.Join(f, ";"), strings.Join(s, ";")
	}
	if f, s := show(ci); f != "corp.example.com["+r1.IP.String()+" "+r2.IP.String()+"];v6.example.com["+r6.IP.String()+"]" || s != "" {
		t.Fatalf("ci: forward %q serve %q", f, s)
	}
	if f, s := show(other); f != "" || s != "" {
		t.Fatalf("other (no :53): forward %q serve %q", f, s)
	}
	if f, s := show(r1); f != "" || s != "corp.example.com[10.20.0.53]" {
		t.Fatalf("r1: forward %q serve %q", f, s)
	}
	if f, s := show(r2); f != "" || s != "corp.example.com[10.20.9.53]" {
		t.Fatalf("r2: forward %q serve %q", f, s)
	}
	views, _ := Compute(Grants, r1, nodes, grants, now)
	if c := DNSClients(r1, views, up, routers); !slices.Equal(c, []string{ci.ID}) {
		t.Fatalf("r1's DNS clients %q", c)
	}
	views, _ = Compute(Grants, ci, nodes, grants, now)
	if c := DNSClients(ci, views, up, routers); len(c) != 0 {
		t.Fatalf("ci serves nobody: %q", c)
	}
	// A router without its IPv6 does not route the v6 server.
	r6.IP6 = netip.Addr{}
	if f, _ := ComputeDNS(ci, views, up, []Node{r1, r2, r6}); len(f) != 1 {
		t.Fatalf("v6 server without the router's IPv6: %+v", f)
	}
	if f, s := ComputeDNS(ci, nil, nil, nil); f != nil || s != nil {
		t.Fatal("nothing in, nothing out")
	}
}
