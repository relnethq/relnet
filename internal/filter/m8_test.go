package filter

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

// M8 stream F (docs/PROTOCOL-M8.md §7, §8.5): LAN sources and site-to-site
// with IPv6 (F2 nft, F3 engine) and the router's own 4via6 site.

var (
	office6A  = netip.MustParsePrefix("fd10:a::/64")
	office6B  = netip.MustParsePrefix("fd10:b::/64")
	host6A1   = netip.MustParseAddr("fd10:a::7")
	printer6A = netip.MustParsePrefix("fd10:a::8/128")
	host6B1   = netip.MustParseAddr("fd10:b::5")
	mesh6Own  = netip.MustParsePrefix("fd8a:1b2c:3d4e::/48")
	site8     = netip.MustParsePrefix("fd8a:1b2c:3d4e:ffff:0:8::/96")
	printerV8 = netip.MustParseAddr("fd8a:1b2c:3d4e:ffff:0:8:c0a8:10a") // 192.168.1.10
)

// router6Engine is a router with an IPv6 address (and site 8 if via).
func router6Engine(t *testing.T, c ForwardConfig, via netip.Prefix, rules ...Rule) (*engine, *fakeNow) {
	t.Helper()
	e, clk := routerEngine(t, c)
	if err := e.SetSelf(Self{V4: self, V6: self6, Via: via}, rules); err != nil {
		t.Fatal(err)
	}
	return e, clk
}

type pktCase struct {
	name string
	pkt  []byte
	want bool
}

func runPkts(t *testing.T, dir string, f func([]byte) bool, cs []pktCase) {
	t.Helper()
	for _, c := range cs {
		if got := f(c.pkt); got != c.want {
			t.Errorf("%s %s: %v, want %v", dir, c.name, got, c.want)
		}
	}
}

// To self from a LAN behind a router (return routes).
func TestSITE6_EngineLANSource(t *testing.T) {
	e, clk := newTestEngine(t)
	if err := e.SetSelf(Self{V4: self, V6: self6}, []Rule{
		{Src: peerA6, SrcPrefix: office6A, Ports: []uint16{514}, Expires: clk.now().Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	open := udp6(host6A1, self6, 4000, 514)
	runPkts(t, "in", e.inbound, []pktCase{
		{"udp 514 from the LAN", open, true},
		{"tcp 514 from the LAN", tcp6(host6A1, self6, 4000, 514, tcpSYN), true},
		{"other port", tcp6(host6A1, self6, 4001, 22, tcpSYN), false},
		{"outside the prefix", udp6(netip.MustParseAddr("fd10:a:0:1::7"), self6, 4000, 514), false},
		{"echo", icmp6(host6A1, self6, icmp6EchoRequest, 1), false},
		{"the router's own address", udp6(peerA6, self6, 4000, 514), false},
		{"not for self", udp6(host6A1, host6B1, 4000, 514), false},
		{"IPv4 of the same rule", udp(hostA1, self, 4000, 514), false},
	})
	clk.add(2 * time.Minute)
	if e.inbound(open) {
		t.Fatal("expired LAN-source rule still lets packets in")
	}
}

// R1: LAN → mesh keeping the source.
func TestSITE6_EngineKeepSource(t *testing.T) {
	e, _ := router6Engine(t, ForwardConfig{}, netip.Prefix{})
	syn := tcp6(host6A1, host6B1, 40000, 443, tcpSYN)
	if e.outbound(syn) {
		t.Fatal("LAN source left without a keep rule")
	}
	keep := []Rule{
		{FromLAN: true, Src: peerB6, SrcPrefix: office6A, DstPrefix: office6B, Ports: []uint16{443}, KeepSrc: true},
		{FromLAN: true, Src: peerA6, SrcPrefix: printer6A, Ports: []uint16{514}, KeepSrc: true},
	}
	e.setLAN(&keep, nil)
	runPkts(t, "out", e.outbound, []pktCase{
		{"site 443", syn, true},
		{"site :22", tcp6(host6A1, host6B1, 40001, 22, tcpSYN), false},
		{"another office", tcp6(host6A1, netip.MustParseAddr("fd10:c::5"), 40002, 443, tcpSYN), false},
		{"printer to the node", udp6(printer6A.Addr(), peerA6, 5000, 514), true},
		{"other host to the node", udp6(host6A1, peerA6, 5000, 514), false},
		{"printer to another node", udp6(printer6A.Addr(), peerB6, 5000, 514), false},
		{"echo", icmp6(host6A1, host6B1, icmp6EchoRequest, 3), false},
		{"IPv4 LAN host", tcp(hostA1, hostB1, 40003, 443, tcpSYN), false},
	})
	reply := tcp6(host6B1, host6A1, 443, 40000, tcpSYN|tcpACK)
	runPkts(t, "in", e.inbound, []pktCase{
		{"reply", reply, true},
		{"new from the other office", tcp6(host6B1, host6A1, 5555, 22, tcpSYN), false},
		{"reply to a port nobody used", tcp6(host6B1, host6A1, 443, 40009, tcpSYN|tcpACK), false},
	})
	e.setLAN(&[]Rule{}, nil)
	if e.inbound(reply) || e.outbound(tcp6(host6A1, host6B1, 40000, 443, tcpACK)) {
		t.Fatal("kept flow survives the revocation")
	}
}

// R2: mesh → LAN with a LAN source.
func TestSITE6_EngineSite(t *testing.T) {
	local := netip.MustParsePrefix("fd10:b::1/128")
	e, clk := router6Engine(t, ForwardConfig{Local: []netip.Prefix{local}}, netip.Prefix{})
	syn := tcp6(host6A1, host6B1, 40000, 443, tcpSYN)
	if e.inbound(syn) {
		t.Fatal("LAN source forwarded without a site rule")
	}
	rules := []Rule{{Src: peerA6, SrcPrefix: office6A, Dst: office6B, Ports: []uint16{443}, Expires: clk.now().Add(time.Minute)}}
	e.setLAN(nil, &rules)
	runPkts(t, "in", e.inbound, []pktCase{
		{"site 443", syn, true},
		{"udp 443", udp6(host6A1, host6B1, 40002, 443), true},
		{"site :22", tcp6(host6A1, host6B1, 40001, 22, tcpSYN), false},
		{"source outside office A", tcp6(netip.MustParseAddr("fd10:9::7"), host6B1, 40003, 443, tcpSYN), false},
		{"destination outside office B", tcp6(host6A1, netip.MustParseAddr("fd10:c::5"), 40004, 443, tcpSYN), false},
		{"the router's own LAN address", tcp6(host6A1, local.Addr(), 40005, 443, tcpSYN), false},
		{"echo", icmp6(host6A1, host6B1, icmp6EchoRequest, 9), false},
		{"into the mesh", tcp6(host6A1, peerB6, 40006, 443, tcpSYN), false},
		{"the mesh address of the router", tcp6(peerA6, host6B1, 40007, 443, tcpSYN), false},
		{"IPv4", tcp(hostA1, hostB1, 40008, 443, tcpSYN), false},
	})
	reply := tcp6(host6B1, host6A1, 443, 40000, tcpSYN|tcpACK)
	runPkts(t, "out", e.outbound, []pktCase{
		{"reply", reply, true},
		{"office B opens towards office A", tcp6(host6B1, host6A1, 5555, 22, tcpSYN), false},
		{"office B opens towards a node", tcp6(host6B1, peerA6, 5555, 22, tcpSYN), false},
	})
	clk.add(2 * time.Minute)
	if e.inbound(tcp6(host6A1, host6B1, 40000, 443, tcpACK)) || e.outbound(reply) {
		t.Fatal("site flow survives its rule")
	}
	rules[0].Expires = time.Time{}
	e.setLAN(nil, &rules)
	if err := e.SetForward(ForwardConfig{}); err != nil {
		t.Fatal(err)
	}
	if e.inbound(syn) {
		t.Fatal("site rule honoured on a node that does not forward")
	}
}

// Without an IPv6 address nothing of IPv6 passes, whatever the LAN rules.
func TestSITE6_EngineNeedsSelf6(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{})
	keep := []Rule{{FromLAN: true, Src: peerB6, SrcPrefix: office6A, DstPrefix: office6B, All: true, KeepSrc: true}}
	site := []Rule{{Src: peerA6, SrcPrefix: office6B, Dst: office6A, All: true}}
	e.setLAN(&keep, &site)
	if e.outbound(tcp6(host6A1, host6B1, 1, 443, tcpSYN)) || e.inbound(tcp6(host6B1, host6A1, 1, 443, tcpSYN)) {
		t.Fatal("IPv6 without an IPv6 self")
	}
}

// The engine opens its own site's /96 and nothing else of the /48.
func TestVIA_EngineOwnSite(t *testing.T) {
	p10 := netip.PrefixFrom(printerV8, 128)
	rules := []Rule{{Src: peerA6, Dst: p10, Ports: []uint16{631}}, {Src: peerB6, All: true, Internet: true}}
	e, _ := router6Engine(t, ForwardConfig{AllowLAN: true}, site8, rules...)
	syn := tcp6(peerA6, printerV8, 40000, 631, tcpSYN)
	other7 := netip.MustParseAddr("fd8a:1b2c:3d4e:ffff:0:7:c0a8:10a")
	runPkts(t, "in", e.inbound, []pktCase{
		{"printer", syn, true},
		{"echo", icmp6(peerA6, printerV8, icmp6EchoRequest, 1), true},
		{"printer, another port", tcp6(peerA6, printerV8, 40001, 22, tcpSYN), false},
		{"another host of the site", tcp6(peerA6, printerV8.Next(), 40002, 631, tcpSYN), false},
		{"the same host of another site", tcp6(peerA6, other7, 40003, 631, tcpSYN), false},
		{"a peer without the rule", tcp6(peerB6, printerV8, 40004, 631, tcpSYN), false}, // the exit (with its LAN) is not a site
		{"another network", tcp6(peerB6, netip.MustParseAddr("fd8a:1b2c:3d4e:9::1"), 40005, 631, tcpSYN), false},
		{"another peer", tcp6(peerA6, peerB6, 40006, 631, tcpSYN), false},
	})
	reply := tcp6(printerV8, peerA6, 631, 40000, tcpSYN|tcpACK)
	runPkts(t, "out", e.outbound, []pktCase{
		{"reply", reply, true},
		{"the site opens into the mesh", tcp6(printerV8, peerA6, 5555, 22, tcpSYN), false},
	})
	// The site goes: the rule with it (a Set with both is refused), and
	// with the rules alone nothing of the /48 is left.
	if err := e.SetSelf(Self{V4: self, V6: self6}, rules); err == nil {
		t.Fatal("a site's rule without the site")
	}
	if err := e.SetSelf(Self{V4: self, V6: self6}, rules[1:]); err != nil {
		t.Fatal(err)
	}
	if e.inbound(syn) || e.outbound(reply) {
		t.Fatal("the site is still open")
	}
}

func TestVIA_CheckSelf(t *testing.T) {
	for _, s := range []string{"fd8a:1b2c:3d4e:ffff::/64", "fd8a:1b2c:3d4e:ffff:0:8:c0a8:0/112", "fd8a:1b2c:3d4e:7::/96",
		"fd8a:1b2c:3d4f:ffff:0:8::/96", "fd10:a::/96", "192.168.1.0/24"} {
		if err := checkRules(Self{V4: self, V6: self6, Via: netip.MustParsePrefix(s)}, nil); err == nil {
			t.Errorf("site %s accepted", s)
		}
	}
	if err := checkRules(Self{V4: self, V6: self6, Via: site8}, []Rule{{Src: peerA6, Dst: site8, All: true}}); err != nil {
		t.Fatal(err)
	}
}

// Prefixes no IPv6 LAN rule may have, in each of the three sets.
func TestSITE6_CheckRules(t *testing.T) {
	bad := map[string]string{
		"everything": "::/0", "the mesh": "fd8a:1b2c:3d4e::/48", "around the mesh": "fd8a::/16", "a peer": "fd8a:1b2c:3d4e:7::6440:3/128",
		"link-local": "fe80::/64", "multicast": "ff00::/8", "IPv4-mapped": "::ffff:10.1.0.0/112", "pathbind": "fd52:4c4e:6574::/64",
		"another family": "10.1.0.0/24",
	}
	self := Self{V4: self, V6: self6}
	good := []Rule{{Src: peerA6, SrcPrefix: office6A, All: true}}
	if err := checkRules(self, good); err != nil {
		t.Fatal(err)
	}
	for name, s := range bad {
		p := netip.MustParsePrefix(s)
		if checkRules(self, []Rule{{Src: peerA6, SrcPrefix: p, All: true}}) == nil {
			t.Errorf("source to self: %s accepted", name)
		}
		if checkLANRules([]Rule{{FromLAN: true, Src: peerA6, SrcPrefix: office6A, DstPrefix: p, All: true}}) == nil {
			t.Errorf("LAN site destination: %s accepted", name)
		}
		if checkSiteRules([]Rule{{Src: peerA6, SrcPrefix: office6A, Dst: p, All: true}}) == nil ||
			checkSiteRules([]Rule{{Src: peerA6, SrcPrefix: p, Dst: office6B, All: true}}) == nil {
			t.Errorf("site: %s accepted", name)
		}
	}
	if checkLANRules([]Rule{{FromLAN: true, Src: peerA6, SrcPrefix: mesh6Own, All: true}}) == nil {
		t.Error("LAN source: the mesh accepted")
	}
	if checkSiteRules([]Rule{{Src: peerA6, SrcPrefix: office6A, Dst: netip.MustParsePrefix("fd10:a::/32"), All: true}}) == nil {
		t.Error("site: overlap accepted")
	}
}

func site6Rules(t0 time.Time) []Rule {
	return append(siteRules(t0)[:1],
		Rule{Src: peerA6, SrcPrefix: office6A, Dst: office6B, Ports: []uint16{443}},
		Rule{Src: peerA6, SrcPrefix: office6A, Dst: netip.PrefixFrom(host6B1, 128), Ports: []uint16{443, 8443}, Expires: t0.Add(time.Minute)}, // nested
		Rule{Src: peerB6, SrcPrefix: netip.MustParsePrefix("fd10:c::/64"), Dst: office6B, All: true})
}

// Golden: the kernel backend's whole table with every IPv6 part.
func TestSITE6_KernelGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	st := nftState{
		self: Self{V4: self, V6: self6, Via: site8},
		rules: []Rule{
			{Src: peerA, Ports: []uint16{22}},
			{Src: peerA6, SrcPrefix: office6A, Ports: []uint16{514, 22}},
			{Src: peerA6, SrcPrefix: printer6A, All: true, Expires: t0.Add(time.Minute)},
			{Src: peerA6, Dst: netip.PrefixFrom(printerV8, 128), Ports: []uint16{631}},
			{Src: peerB6, Dst: office6B, All: true},
		},
		fwd:   &ForwardConfig{On: true, Exit: true, Routes: allRoutes},
		lanOn: true,
		lan: []Rule{
			{FromLAN: true, SrcPrefix: office6B, Src: peerA6, DstPrefix: office6A, Ports: []uint16{443}, KeepSrc: true},
			{FromLAN: true, SrcPrefix: netip.PrefixFrom(host6B1, 128), Src: peerB6, Ports: []uint16{514}},
		},
		siteOn: true, site: site6Rules(t0), clamp: true,
	}
	got := nftRender("relnet_relnet0", "relnet0", st, t0)
	golden(t, "nft_site6.golden", got)
	fwd := got[strings.Index(got, "chain forward"):]
	last := -1
	for _, s := range []string{`iifname "relnet0" oifname "relnet0" drop`, "ct direction reply accept", "@lan6_port", "\t\toifname \"relnet0\" drop",
		`oifname "relnet-via" ip6 daddr ` + site8.String(), "ip6 daddr " + mesh6Own.String() + " drop", "@site6_port", "\t\tmeta l4proto { tcp, udp } ip6 saddr . ip6 daddr . th dport @fwd6_port"} {
		i := strings.Index(fwd, s)
		if i <= last {
			t.Fatalf("%q at %d, after %d:\n%s", s, i, last, fwd)
		}
		last = i
	}
	// No IPv6 address: IPv6 dropped wholesale, none of it rendered.
	st.self.V6 = netip.Addr{}
	if got := nftRender("t", "relnet0", st, t0); strings.Contains(got, "ip6") || strings.Contains(got, "fd10") || strings.Contains(got, "6_") {
		t.Fatalf("IPv6 without an address:\n%s", got)
	}
	// Not a router: only the rules to self.
	st.self.V6, st.fwd = self6, nil
	if got := nftRender("t", "relnet0", st, t0); strings.Contains(got, "site6") || strings.Contains(got, "set lan6") || strings.Contains(got, "relnet-via") || !strings.Contains(got, "@allow_lan6_port") {
		t.Fatalf("router parts on a plain node:\n%s", got)
	}
}

// Golden: the userspace router's own two tables.
func TestSITE6_OwnTablesGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	golden(t, "lan6_keep.golden", lanTableScript("relnet_lan_relnet0", "relnet0", []Rule{
		{FromLAN: true, SrcPrefix: office6A, Src: peerB6, DstPrefix: office6B, Ports: []uint16{443}, KeepSrc: true},
		{FromLAN: true, SrcPrefix: printer6A, Src: peerA6, Ports: []uint16{514}},
	}, t0))
	golden(t, "site6_own.golden", siteTableScript("relnet_site_relnet0", "relnet0", site6Rules(t0), true, mesh6Own, t0))
}

// H23: the site table of a userspace router never accepts IPv6 from the
// mesh blindly once there is something to tell apart.
func TestSITE6_OwnTableNoBlanketAccept(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const blanket = "meta nfproto ipv6 accept"
	for name, c := range map[string]struct {
		rules   []Rule
		mesh    netip.Prefix
		blanket bool
	}{
		"M7: no IPv6 at all":         {siteRules(t0), netip.Prefix{}, true},
		"IPv6 rules":                 {site6Rules(t0), mesh6Own, false},
		"IPv6 mesh, no rule left":    {nil, mesh6Own, false},
		"IPv6 rules, mesh not known": {site6Rules(t0), netip.Prefix{}, false},
	} {
		got := siteTableScript("t", "relnet0", c.rules, true, c.mesh, t0)
		if strings.Contains(got, blanket) != c.blanket {
			t.Errorf("%s: blanket accept %v:\n%s", name, !c.blanket, got)
		}
		if c.mesh.IsValid() != strings.Contains(got, "ip6 saddr "+mesh6Own.String()+" accept") {
			t.Errorf("%s: mesh sources:\n%s", name, got)
		}
	}
	// Set takes the mesh from the TUN's engine.
	dev, f := Wrap(&namedTun{name: "relnets6"}, nil)
	defer dev.Close()
	r := &fake.Runner{}
	s, remove, err := NewSite(context.Background(), r, "relnets6", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := f.(DualStack).SetSelf(Self{V4: self, V6: self6}, nil); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := s.Set(site6Rules(t0), true); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); !strings.Contains(got, "ip6 saddr "+mesh6Own.String()+" accept") || strings.Contains(got, blanket) {
		t.Fatalf("site table:\n%s", got)
	}
	if got := f.(*engine).rules.Load().site; len(got) != 4 {
		t.Fatalf("engine site rules %+v", got)
	}
	// Revoking cuts the open IPv6 flows by source and destination.
	r.Reset()
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	want := "conntrack -D -f ipv6 -s fd10:a:: --mask-src ffff:ffff:ffff:ffff:: -d fd10:b:: --mask-dst ffff:ffff:ffff:ffff::"
	if !slices.Contains(r.Argvs(), want) {
		t.Fatalf("remove: %q", r.Argvs())
	}
}

// The userspace LAN ingress hands the engine its IPv6 keep rules.
func TestSITE6_LANIngressKeepReachesEngine(t *testing.T) {
	dev, f := Wrap(&namedTun{name: "relnetk6"}, nil)
	defer dev.Close()
	l, _, err := NewLANIngress(context.Background(), &fake.Runner{}, "relnetk6", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Set([]Rule{
		{FromLAN: true, SrcPrefix: office6A, Src: peerB6, DstPrefix: office6B, Ports: []uint16{443}, KeepSrc: true},
		{FromLAN: true, SrcPrefix: printer6A, Src: peerA6, Ports: []uint16{514}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.(*engine).rules.Load().keep; len(got) != 1 || got[0].DstPrefix != office6B {
		t.Fatalf("engine keep rules %+v", got)
	}
}

// A router of a 4via6 site forwards IPv6 (fwd.SetVia) whatever its routes:
// that alone opens nothing, mesh → LAN, mesh → Internet nor LAN → mesh.
func TestVIA_ForwardingOpensNothing(t *testing.T) {
	rules := []Rule{{Src: peerA6, Dst: netip.PrefixFrom(printerV8, 128), Ports: []uint16{631}}}
	golden(t, "nft_via_only.golden", nftRender("relnet_relnet0", "relnet0",
		nftState{self: Self{V4: self, V6: self6, Via: site8}, rules: rules, fwd: &ForwardConfig{On: true, Exit: true, Routes: allRoutes}}, time.Time{}))
	e, _ := router6Engine(t, ForwardConfig{}, site8, rules...)
	inet := netip.MustParseAddr("2a00:1::10")
	runPkts(t, "in", e.inbound, []pktCase{
		{"the site", tcp6(peerA6, printerV8, 1, 631, tcpSYN), true},
		{"mesh → LAN", tcp6(peerA6, host6B1, 2, 631, tcpSYN), false},
		{"LAN → LAN", tcp6(host6A1, host6B1, 3, 631, tcpSYN), false},
		{"mesh → Internet", tcp6(peerA6, inet, 4, 631, tcpSYN), false},
	})
	runPkts(t, "out", e.outbound, []pktCase{
		{"LAN → mesh", tcp6(host6B1, peerA6, 5, 22, tcpSYN), false},
		{"LAN → another LAN", tcp6(host6B1, host6A1, 6, 22, tcpSYN), false},
		{"Internet → mesh", tcp6(inet, peerA6, 7, 22, tcpSYN), false},
	})
}
