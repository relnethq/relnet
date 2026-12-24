package filter

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

// M7 stream F (docs/PROTOCOL-M7.md §4-§5): LAN sources that keep their
// address, site-to-site destinations, @lan_keep.

var (
	officeA = netip.MustParsePrefix("10.1.0.0/24")
	officeB = netip.MustParsePrefix("10.2.0.0/24")
	hostA1  = netip.MustParseAddr("10.1.0.7")
	hostB1  = netip.MustParseAddr("10.2.0.5")
)

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := "testdata/" + name
	if os.Getenv("RELNET_UPDATE_GOLDEN") != "" {
		_ = os.WriteFile(path, []byte(got), 0o644)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil || got != string(want) {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func siteKeepRules(t0 time.Time) []Rule {
	return []Rule{
		{FromLAN: true, SrcPrefix: officeA, Src: peerA, DstPrefix: officeB, Ports: []uint16{443}, KeepSrc: true},
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.1.0.8/32"), Src: peerB, Ports: []uint16{514}, KeepSrc: true, Expires: t0.Add(time.Minute)},
		// wider source, narrower destination: overlaps the first one
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.1.0.0/16"), Src: peerA, DstPrefix: netip.MustParsePrefix("10.2.0.0/25"), Ports: []uint16{443}},
		{FromLAN: true, SrcPrefix: officeA, Src: other, All: true},
	}
}

// Golden: site destinations as prefixes, overlapping elements made
// disjoint, @lan_keep and its accept before the masquerade (SP2).
func TestSRC_LANSiteKeepGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	golden(t, "lan_site_keep.golden", lanTableScript("relnet_lan_relnet0", "relnet0", siteKeepRules(t0), t0))
	// Kernel backend: the same sets and postrouting in the filter's table.
	got := nftRender("relnet_relnet0", "relnet0", nftState{self: Self{V4: self}, fwd: &ForwardConfig{On: true, Exit: true, Routes: allRoutes}, lanOn: true, lan: siteKeepRules(t0)}, t0)
	for _, want := range []string{
		"elements = { 10.1.0.0/24 . 10.2.0.0/24, 10.1.0.8/32 . 100.64.0.3 }",
		"oifname \"relnet0\" ip saddr . ip daddr @lan_keep accept\n\t\toifname \"relnet0\" ip saddr @lan_src masquerade",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("kernel table without %q:\n%s", want, got)
		}
	}
	// No KeepSrc: the M6 table, without @lan_keep.
	if got := lanTableScript("t", "relnet0", siteKeepRules(t0)[3:], t0); strings.Contains(got, "lan_keep") {
		t.Fatalf("lan_keep without KeepSrc:\n%s", got)
	}
}

// Golden: rules to self from a LAN prefix (return routes) in the input
// chain, TCP/UDP only; the router's own mesh IP gets nothing from them.
func TestSRC_NFTLANSourceGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	rules := []Rule{
		{Src: peerA, SrcPrefix: officeA, Ports: []uint16{514, 22}},
		{Src: peerA, SrcPrefix: netip.MustParsePrefix("10.1.0.8/32"), All: true, Expires: t0.Add(time.Minute)},
		{Src: peerA, Ports: []uint16{22}},
	}
	got := nftRender("relnet_relnet0", "relnet0", nftState{self: Self{V4: self}, rules: rules}, t0)
	golden(t, "nft_lan_src.golden", got)
	if strings.Contains(got, "100.64.0.2 . 514") {
		t.Fatal("a LAN-source rule opened the router's own mesh IP")
	}
	// Without such rules the table is M6's (no allow_lan sets).
	if got := nftRender("t", "relnet0", nftState{self: Self{V4: self}, rules: rules[2:]}, t0); strings.Contains(got, "allow_lan") {
		t.Fatalf("allow_lan without LAN-source rules:\n%s", got)
	}
}

func TestSRC_CheckRules(t *testing.T) {
	ok := []Rule{
		{Src: peerA, SrcPrefix: officeA, Ports: []uint16{443}},
		{Src: peerA, SrcPrefix: netip.MustParsePrefix("10.1.0.8/32"), All: true},
	}
	if err := checkRules(Self{V4: self}, ok); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]Rule{
		"forwarded":      {Src: peerA, SrcPrefix: officeA, Ports: []uint16{443}, Dst: officeB},
		"internet":       {Src: peerA, SrcPrefix: officeA, Ports: []uint16{443}, Internet: true},
		"ipv6 prefix":    {Src: peerA, SrcPrefix: netip.MustParsePrefix("fd00::/64"), Ports: []uint16{443}},
		"mesh prefix":    {Src: peerA, SrcPrefix: netip.MustParsePrefix("100.64.0.0/24"), Ports: []uint16{443}},
		"everything":     {Src: peerA, SrcPrefix: netip.MustParsePrefix("0.0.0.0/0"), Ports: []uint16{443}},
		"loopback":       {Src: peerA, SrcPrefix: netip.MustParsePrefix("127.0.0.0/8"), Ports: []uint16{443}},
		"keep src":       {Src: peerA, SrcPrefix: officeA, Ports: []uint16{443}, KeepSrc: true},
		"dst prefix":     {Src: peerA, Ports: []uint16{443}, DstPrefix: officeB},
		"keep no prefix": {Src: peerA, Ports: []uint16{443}, KeepSrc: true},
	} {
		if err := checkRules(Self{V4: self}, []Rule{r}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSRC_CheckLANSiteRules(t *testing.T) {
	if err := checkLANRules(siteKeepRules(time.Now())); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]string{
		"mesh":      "100.64.0.0/24",
		"overlap":   "10.1.0.0/25",
		"ipv6":      "fd00::/64",
		"default":   "0.0.0.0/0",
		"multicast": "224.0.0.0/8",
	} {
		r := Rule{FromLAN: true, SrcPrefix: officeA, Src: peerA, DstPrefix: netip.MustParsePrefix(d), All: true}
		if err := checkLANRules([]Rule{r}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSRC_ConntrackSitePair(t *testing.T) {
	got := conntrackArgs(lanPair{officeA, officeB})
	want := []string{"-D", "-s", "10.1.0.0", "--mask-src", "255.255.255.0", "-d", "10.2.0.0", "--mask-dst", "255.255.255.0"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// disjointRects: a table of the overlaps that nft refuses, and a property
// check (the union is kept, no two elements overlap) on random rects.
func TestSRC_DisjointRects(t *testing.T) {
	p := netip.MustParsePrefix
	for _, c := range []struct {
		name string
		in   []rect
		want []rect
	}{
		{"nested in both", []rect{{p("10.1.0.0/24"), p("10.2.0.0/24"), 5}, {p("10.1.0.0/16"), p("10.2.0.0/16"), 0}},
			[]rect{{p("10.1.0.0/16"), p("10.2.0.0/16"), 0}}},
		{"equal: longest lifetime", []rect{{p("10.1.0.0/24"), p("10.2.0.0/24"), 5}, {p("10.1.0.0/24"), p("10.2.0.0/24"), 9}},
			[]rect{{p("10.1.0.0/24"), p("10.2.0.0/24"), 9}}},
		{"crossed", []rect{{p("10.1.0.0/24"), p("10.2.0.0/16"), 0}, {p("10.1.0.0/16"), p("10.2.0.0/24"), 0}},
			// equal size: the first one stays, the other is cut on its wider side
			[]rect{{p("10.1.0.0/24"), p("10.2.0.0/16"), 0}, {p("10.1.1.0/24"), p("10.2.0.0/24"), 0}, {p("10.1.2.0/23"), p("10.2.0.0/24"), 0},
				{p("10.1.4.0/22"), p("10.2.0.0/24"), 0}, {p("10.1.8.0/21"), p("10.2.0.0/24"), 0}, {p("10.1.16.0/20"), p("10.2.0.0/24"), 0},
				{p("10.1.32.0/19"), p("10.2.0.0/24"), 0}, {p("10.1.64.0/18"), p("10.2.0.0/24"), 0}, {p("10.1.128.0/17"), p("10.2.0.0/24"), 0}}},
		{"disjoint", []rect{{p("10.1.0.0/24"), p("10.2.0.0/24"), 0}, {p("10.3.0.0/24"), p("10.2.0.0/24"), 0}},
			[]rect{{p("10.1.0.0/24"), p("10.2.0.0/24"), 0}, {p("10.3.0.0/24"), p("10.2.0.0/24"), 0}}},
	} {
		got := disjointRects(c.in)
		slices.SortFunc(got, cmpRect)
		slices.SortFunc(c.want, cmpRect)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s:\n%v\nwant\n%v", c.name, got, c.want)
		}
	}
	rnd := rand.New(rand.NewPCG(7, 7))
	pfx := func() netip.Prefix {
		bits := 24 + rnd.IntN(9)
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(rnd.IntN(256))}), bits).Masked()
	}
	for range 300 {
		var in []rect
		for range 1 + rnd.IntN(6) {
			in = append(in, rect{pfx(), pfx(), 0})
		}
		out := disjointRects(in)
		for i := range out {
			for j := i + 1; j < len(out); j++ {
				if out[i].src.Overlaps(out[j].src) && out[i].dst.Overlaps(out[j].dst) {
					t.Fatalf("%v → overlap %v %v", in, out[i], out[j])
				}
			}
		}
		for range 50 {
			s := netip.AddrFrom4([4]byte{10, 0, 0, byte(rnd.IntN(256))})
			d := netip.AddrFrom4([4]byte{10, 0, 0, byte(rnd.IntN(256))})
			in1 := slices.ContainsFunc(in, func(r rect) bool { return r.src.Contains(s) && r.dst.Contains(d) })
			in2 := slices.ContainsFunc(out, func(r rect) bool { return r.src.Contains(s) && r.dst.Contains(d) })
			if in1 != in2 {
				t.Fatalf("%v → %v: (%v, %v) %v vs %v", in, out, s, d, in1, in2)
			}
		}
	}
}

func cmpRect(a, b rect) int {
	if c := a.src.Addr().Compare(b.src.Addr()); c != 0 {
		return c
	}
	if c := a.src.Bits() - b.src.Bits(); c != 0 {
		return c
	}
	if c := a.dst.Addr().Compare(b.dst.Addr()); c != 0 {
		return c
	}
	return a.dst.Bits() - b.dst.Bits()
}

// Engine, any node: a LAN source behind router peerA reaches self only
// through a SrcPrefix rule (TCP/UDP, its ports), never opens peerA's own
// address, and is cut when the rule goes.
func TestSRC_EngineLANSource(t *testing.T) {
	e, clk := newTestEngine(t, Rule{Src: peerA, SrcPrefix: officeA, Ports: []uint16{514}, Expires: time.Date(2026, 12, 5, 12, 1, 0, 0, time.UTC)})
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"udp 514 from the LAN", udp(hostA1, self, 4000, 514), true},
		{"tcp 514 from the LAN", tcp(hostA1, self, 4000, 514, tcpSYN), true},
		{"other port", tcp(hostA1, self, 4001, 22, tcpSYN), false},
		{"outside the prefix", udp(netip.MustParseAddr("10.1.1.7"), self, 4000, 514), false},
		{"icmp echo", icmp(hostA1, self, icmpEchoRequest, 1), false},
		{"the router's own address", udp(peerA, self, 4000, 514), false},
	} {
		if got := e.inbound(c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// self never opens anything towards the LAN: a reply to it is a new
	// outbound flow, and an unrelated inbound packet from it stays out.
	if !e.outbound(udp(self, hostA1, 514, 4000)) {
		t.Fatal("reply to the LAN host dropped")
	}
	// The rule expires: the open flow is cut on the next packet.
	clk.add(2 * time.Minute)
	if e.inbound(udp(hostA1, self, 4000, 514)) {
		t.Fatal("expired LAN-source rule still lets packets in")
	}
}

// Engine on a userspace router (R1): a LAN → mesh flow that keeps its
// source leaves only with a keep rule (to a node or a site prefix); its
// replies come back while the rule lasts; nothing new comes in.
func TestSRC_EngineKeepSource(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{})
	syn := tcp(hostA1, hostB1, 40000, 443, tcpSYN)
	if e.outbound(syn) {
		t.Fatal("LAN source left without a keep rule")
	}
	keep := []Rule{
		{FromLAN: true, Src: peerB, SrcPrefix: officeA, DstPrefix: officeB, Ports: []uint16{443}, KeepSrc: true},
		{FromLAN: true, Src: other, SrcPrefix: netip.MustParsePrefix("10.1.0.8/32"), Ports: []uint16{514}, KeepSrc: true},
	}
	e.setLAN(&keep, nil)
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"site 443", syn, true},
		{"site :22", tcp(hostA1, hostB1, 40001, 22, tcpSYN), false},
		{"site, other office", tcp(hostA1, netip.MustParseAddr("10.3.0.5"), 40002, 443, tcpSYN), false},
		{"printer to the node", udp(netip.MustParseAddr("10.1.0.8"), other, 5000, 514), true},
		{"other host to the node", udp(hostA1, other, 5000, 514), false},
		{"icmp", icmp(hostA1, hostB1, icmpEchoRequest, 3), false},
	} {
		if got := e.outbound(c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	reply := tcp(hostB1, hostA1, 443, 40000, tcpSYN|tcpACK)
	if !e.inbound(reply) {
		t.Fatal("reply of a kept flow dropped")
	}
	// The other office cannot open anything new towards office A.
	if e.inbound(tcp(hostB1, hostA1, 5555, 22, tcpSYN)) {
		t.Fatal("office B opened a connection into office A")
	}
	// Revoked: neither direction passes any more.
	e.setLAN(&[]Rule{}, nil)
	if e.inbound(reply) || e.outbound(tcp(hostA1, hostB1, 40000, 443, tcpACK)) {
		t.Fatal("kept flow survives the revocation")
	}
}

// The registry: Wrap registers the engine under the TUN's name and Close
// unregisters it; NewLANIngress (userspace) hands it the keep rules.
func TestSRC_EngineRegistryAndLANIngress(t *testing.T) {
	dev, f := Wrap(&namedTun{name: "relnetx"}, nil)
	e := f.(*engine)
	if lookupEngine("relnetx") != e {
		t.Fatal("engine not registered")
	}
	r := &fake.Runner{}
	l, remove, err := NewLANIngress(context.Background(), r, "relnetx", nil)
	if err != nil {
		t.Fatal(err)
	}
	keep := siteKeepRules(time.Now())[:2]
	if err := l.Set(keep); err != nil {
		t.Fatal(err)
	}
	if got := e.rules.Load().keep; len(got) != 2 || got[0].DstPrefix != officeB {
		t.Fatalf("engine keep rules %+v", got)
	}
	if err := l.Set(siteKeepRules(time.Now())[2:]); err != nil {
		t.Fatal(err)
	}
	if got := e.rules.Load().keep; len(got) != 0 {
		t.Fatalf("keep rules left after a Set without KeepSrc: %+v", got)
	}
	_ = l.Set(keep)
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if got := e.rules.Load().keep; len(got) != 0 {
		t.Fatalf("keep rules left after remove: %+v", got)
	}
	_ = dev.Close()
	if lookupEngine("relnetx") != nil {
		t.Fatal("engine still registered after Close")
	}
}

// The keep and site rules survive Set and SetForward (both rebuild the
// ruleset).
func TestSRC_EngineLANRulesSurviveSet(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{})
	keep := siteKeepRules(time.Now())[:1]
	e.setLAN(&keep, nil)
	if err := e.Set(self, []Rule{{Src: peerA, Ports: []uint16{22}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes, AllowLAN: true}); err != nil {
		t.Fatal(err)
	}
	if got := e.rules.Load().keep; len(got) != 1 {
		t.Fatalf("keep rules lost: %+v", got)
	}
}

// namedTun is a recTUN with a chosen name.
type namedTun struct {
	recTUN
	name string
}

func (n *namedTun) Name() (string, error) { return n.name, nil }
