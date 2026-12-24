package filter

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

// M7 F3: filter.Site (mesh → LAN with a LAN source, MSS clamp) and the
// router's anti-transit rule.

func siteRules(t0 time.Time) []Rule {
	return []Rule{
		{Src: peerA, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{443}},
		{Src: peerA, SrcPrefix: officeA, Dst: netip.MustParsePrefix("10.2.0.5/32"), Ports: []uint16{443, 8443}, Expires: t0.Add(time.Minute)}, // nested
		{Src: peerB, SrcPrefix: netip.MustParsePrefix("10.3.0.0/16"), Dst: officeB, All: true},
		{Src: peerB, SrcPrefix: netip.MustParsePrefix("10.4.0.0/16"), Dst: officeB, All: true, Expires: t0}, // expired
	}
}

// Userspace: a table of its own; mesh sources are the engine's, LAN
// sources need a site rule; the clamp only with clampMSS; the engine of
// the TUN gets the rules.
func TestSRC_SiteOwnTableGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	// A name no other test's nft filter is registered under.
	dev, f := Wrap(&namedTun{name: "relnetst"}, nil)
	defer dev.Close()
	r := &fake.Runner{}
	s, remove, err := NewSite(context.Background(), r, "relnetst", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Calls(); len(c) != 1 || c[0].Argv() != "nft -f -" || strings.Contains(string(c[0].Stdin), "chain mss") {
		t.Fatalf("initial table: %q\n%s", r.Argvs(), c[0].Stdin)
	}
	r.Reset()
	if err := s.Set(siteRules(t0), true); err != nil {
		t.Fatal(err)
	}
	golden(t, "site_own.golden", string(r.Calls()[0].Stdin))
	if got := f.(*engine).rules.Load().site; len(got) != 4 {
		t.Fatalf("engine site rules %+v", got)
	}
	r.Reset()
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"nft delete table inet relnet_site_relnetst",
		"conntrack -D -s 10.1.0.0 --mask-src 255.255.255.0 -d 10.2.0.0 --mask-dst 255.255.255.0",
		"conntrack -D -s 10.1.0.0 --mask-src 255.255.255.0 -d 10.2.0.5",
		"conntrack -D -s 10.3.0.0 --mask-src 255.255.0.0 -d 10.2.0.0 --mask-dst 255.255.255.0",
		"conntrack -D -s 10.4.0.0 --mask-src 255.255.0.0 -d 10.2.0.0 --mask-dst 255.255.255.0",
	}
	got := r.Argvs()
	slices.Sort(got[1:])
	if !slices.Equal(got, want) {
		t.Fatalf("remove:\n%q\nwant\n%q", got, want)
	}
	if got := f.(*engine).rules.Load().site; len(got) != 0 {
		t.Fatalf("engine site rules left: %+v", got)
	}
}

// Kernel: the site sets and accepts go into the filter's router table
// after the drops of mesh-bound traffic and before the M5 sets; the clamp
// is a chain of that table; the anti-transit drop comes first.
func TestSRC_SiteKernelTable(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	now := func() time.Time { return t0 }
	f, cleanup, err := NewNFT(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		t.Fatal(err)
	}
	s, remove, err := NewSite(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := s.Set(siteRules(t0), true); err != nil {
		t.Fatal(err)
	}
	got := string(r.Calls()[0].Stdin)
	fwd := got[strings.Index(got, "chain forward"):]
	idx := func(s string) int {
		i := strings.Index(fwd, s)
		if i < 0 {
			t.Fatalf("forward chain without %q:\n%s", s, got)
		}
		return i
	}
	if !(idx(`iifname "relnet0" oifname "relnet0" drop`) < idx("ct direction reply accept") &&
		idx("\t\toifname \"relnet0\" drop") < idx("ip daddr 100.64.0.0/10 drop") &&
		idx("ip daddr 100.64.0.0/10 drop") < idx("@site_port") && idx("@site_all") < idx("@fwd_port")) {
		t.Fatalf("order:\n%s", fwd)
	}
	for _, want := range []string{
		"elements = { 10.1.0.0/24 . 10.2.0.0/24 . 443, 10.1.0.0/24 . 10.2.0.5 . 8443 timeout 60s }",
		"elements = { 10.3.0.0/16 . 10.2.0.0/24 }",
		"chain mss {\n\t\ttype filter hook forward priority mangle; policy accept;\n" +
			"\t\tiifname \"relnet0\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n" +
			"\t\toifname \"relnet0\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n\t}",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("table without %q:\n%s", want, got)
		}
	}
	// Set and SetForward keep the site part.
	r.Reset()
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.Calls()[0].Stdin), "@site_port") || !strings.Contains(string(r.Calls()[0].Stdin), "chain mss") {
		t.Fatal("Set dropped the site part")
	}
	// clampMSS false: no clamp chain.
	r.Reset()
	if err := s.Set(nil, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r.Calls()[0].Stdin), "chain mss") {
		t.Fatal("clamp without clampMSS")
	}
	r.Reset()
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); strings.Contains(got, "site_") || strings.Contains(got, "chain mss") {
		t.Fatalf("site part left after remove:\n%s", got)
	}
	// Not a router: nothing of it is rendered.
	if got := nftRender("t", "relnet0", nftState{self: Self{V4: self}, siteOn: true, site: siteRules(t0), clamp: true}, t0); strings.Contains(got, "site_") || strings.Contains(got, "mss") || strings.Contains(got, `iifname "relnet0" oifname "relnet0" drop`) {
		t.Fatalf("site part on a non-router:\n%s", got)
	}
}

func TestSRC_SiteSetErrorKeepsOld(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	s, _, err := NewSite(context.Background(), r, "relnetse", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(siteRules(t0)[:1], true); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	r.Responses = map[string]fake.Response{"nft -f -": {Err: errors.New("boom")}}
	if err := s.Set(nil, true); err == nil {
		t.Fatal("failed Set reported nil")
	}
	if len(r.Calls()) != 1 {
		t.Fatalf("conntrack after a failed Set: %q", r.Argvs())
	}
	if got := s.(*site).rules; len(got) != 1 {
		t.Fatalf("rules after a failed Set %+v", got)
	}
}

func TestSRC_CheckSiteRules(t *testing.T) {
	if err := checkSiteRules(siteRules(time.Now())); err != nil {
		t.Fatal(err)
	}
	base := Rule{Src: peerA, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{443}}
	for name, mod := range map[string]func(*Rule){
		"from LAN":       func(r *Rule) { r.FromLAN = true },
		"internet":       func(r *Rule) { r.Internet = true },
		"keep":           func(r *Rule) { r.KeepSrc = true },
		"no prefix":      func(r *Rule) { r.SrcPrefix = netip.Prefix{} },
		"no dst":         func(r *Rule) { r.Dst = netip.Prefix{} },
		"mesh dst":       func(r *Rule) { r.Dst = netip.MustParsePrefix("100.64.0.0/24") },
		"mesh src":       func(r *Rule) { r.SrcPrefix = netip.MustParsePrefix("100.64.0.0/24") },
		"overlap":        func(r *Rule) { r.Dst = netip.MustParsePrefix("10.1.0.0/16") },
		"ipv6":           func(r *Rule) { r.Dst = netip.MustParsePrefix("fd00::/64") },
		"default":        func(r *Rule) { r.Dst = netip.MustParsePrefix("0.0.0.0/0") },
		"non-mesh peer":  func(r *Rule) { r.Src = netip.MustParseAddr("10.9.9.9") },
		"no ports":       func(r *Rule) { r.Ports = nil },
		"port 0":         func(r *Rule) { r.Ports = []uint16{0} },
		"ipv6 peer":      func(r *Rule) { r.Src = netip.MustParseAddr("fd8a::2") },
		"dst prefix set": func(r *Rule) { r.DstPrefix = officeB },
	} {
		r := base
		mod(&r)
		if err := checkSiteRules([]Rule{r}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Engine on a userspace router (R2): a packet from the mesh with a LAN
// source is forwarded only by a site rule (source prefix, destination
// prefix, port); its replies go back; nothing to the router itself, and
// nothing once forwarding is off or the rule is revoked.
func TestSRC_EngineSite(t *testing.T) {
	local := netip.MustParsePrefix("10.2.0.1/32")
	e, clk := routerEngine(t, ForwardConfig{Local: []netip.Prefix{local}})
	syn := tcp(hostA1, hostB1, 40000, 443, tcpSYN)
	if e.inbound(syn) {
		t.Fatal("LAN source forwarded without a site rule")
	}
	rules := []Rule{{Src: peerA, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{443}, Expires: clk.now().Add(time.Minute)}}
	e.setLAN(nil, &rules)
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"site 443", syn, true},
		{"site :22", tcp(hostA1, hostB1, 40001, 22, tcpSYN), false},
		{"udp 443", udp(hostA1, hostB1, 40002, 443), true},
		{"source outside office A", tcp(netip.MustParseAddr("10.9.0.7"), hostB1, 40003, 443, tcpSYN), false},
		{"destination outside office B", tcp(hostA1, netip.MustParseAddr("10.5.0.5"), 40004, 443, tcpSYN), false},
		{"the router's own LAN address", tcp(hostA1, local.Addr(), 40005, 443, tcpSYN), false},
		{"icmp echo", icmp(hostA1, hostB1, icmpEchoRequest, 9), false},
		{"to the mesh", tcp(hostA1, other, 40006, 443, tcpSYN), false},
	} {
		if got := e.inbound(c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	reply := tcp(hostB1, hostA1, 443, 40000, tcpSYN|tcpACK)
	if !e.outbound(reply) {
		t.Fatal("reply of a site flow dropped")
	}
	// Office B never opens anything towards office A through R2.
	if e.outbound(tcp(hostB1, hostA1, 5555, 22, tcpSYN)) {
		t.Fatal("office B opened a flow into office A")
	}
	// Expired: cut both ways.
	clk.add(2 * time.Minute)
	if e.inbound(tcp(hostA1, hostB1, 40000, 443, tcpACK)) || e.outbound(reply) {
		t.Fatal("site flow survives its rule")
	}
	// Forwarding off: nothing at all.
	rules[0].Expires = time.Time{}
	e.setLAN(nil, &rules)
	if err := e.SetForward(ForwardConfig{}); err != nil {
		t.Fatal(err)
	}
	if e.inbound(syn) {
		t.Fatal("site rule honoured on a node that does not forward")
	}
}
