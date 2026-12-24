package agent

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	"relnet/internal/fwd"
	fwdfake "relnet/internal/fwd/fake"
)

// M7 stream F (docs/PROTOCOL-M7.md §4-§5): the router side of the real
// source IP and site-to-site.

// startRouter runs a router agent with the fake filter and forwarder.
func startRouter(t *testing.T, o Options, opts ...startOpt) (*node, *stub, *fwdfake.Forwarder) {
	t.Helper()
	s := newStub(t)
	o.ControlURL = s.hs.URL
	fw := &fwdfake.Forwarder{}
	opts = append([]startOpt{withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}), withForwarder(fw)}, opts...)
	n := newNode(t, o).start(fake.New(epoch), opts...)
	return n, s, fw
}

func forwardingOn(t *testing.T, fw *fwdfake.Forwarder) fwd.Config {
	t.Helper()
	eventually(t, 2*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	return fw.Config()
}

func dstPeer() cc.NetMapPeer {
	b, _ := mkPeer("node_b", "100.64.0.2")
	b.AllowedIn = []cc.Rule{{Ports: []int{443}, Source: "acl", Dst: []string{"10.20.0.5/32"}}}
	return b
}

// Default (-snat-subnet-routes=true): exactly M6's Up, one masquerade.
func TestSRC_RouterDefaultMasquerades(t *testing.T) {
	o := routerOpts("")
	o.SNATSubnetRoutes = true
	_, s, fw := startRouter(t, o)
	s.set(1, dstPeer())
	forwardingOn(t, fw)
	if got := fw.Log(); !slices.Equal(got, []string{"up " + ifname + " snat=true"}) {
		t.Fatalf("log %q", got)
	}
}

// -snat-subnet-routes=false also through the M5 alias alone (-snat=false,
// SNATSubnetRoutes left false by an M5/M6 caller): the split masquerade.
func TestSRC_RouterKeepSourceSplit(t *testing.T) {
	o := routerOpts("")
	o.SNAT = false
	_, s, fw := startRouter(t, o)
	s.set(1, dstPeer())
	c := forwardingOn(t, fw)
	want := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.0/16")}
	if !c.SNAT || c.SNATRoutes || !slices.Equal(c.Routes, want) || c.IPv6 {
		t.Fatalf("config %+v", c)
	}
}

// An exit node with -snat-subnet-routes=false and no subnet route still
// masquerades everything (H6: the exit always masquerades).
func TestSRC_ExitKeepsMasquerade(t *testing.T) {
	o := Options{AuthKey: "rla_x", AdvertiseExit: true}
	_, s, fw := startRouter(t, o, func(d *Deps) { d.HostIPv6 = func() bool { return false } })
	b, _ := mkPeer("node_b", "100.64.0.2")
	b.AllowedIn = []cc.Rule{{All: true, Source: "acl", Internet: true}}
	s.set(1, b)
	c := forwardingOn(t, fw)
	if !c.SNAT || len(c.Routes) != 0 {
		t.Fatalf("config %+v", c)
	}
}

// A forwarder without SetRoutes (an M6 double) keeps M6's single switch.
func TestSRC_RouterOldForwarder(t *testing.T) {
	ev := &events{}
	o := routerOpts("")
	o.SNAT = false
	fw := &fwdfake.Forwarder{}
	s := newStub(t)
	o.ControlURL = s.hs.URL
	newNode(t, o).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}), withForwarder(m5Forwarder{fw}))
	s.set(1, dstPeer())
	eventually(t, 2*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	if _, snat, _ := fw.State(); snat {
		t.Fatal("an M6 forwarder masquerades with -snat=false")
	}
}

// m5Forwarder hides everything but Up and Down.
type m5Forwarder struct{ fwd.Forwarder }

func TestSRC_StatusSNAT(t *testing.T) {
	for _, snat := range []bool{true, false} {
		o := routerOpts("")
		o.SNAT, o.SNATSubnetRoutes = snat, snat
		n, s, fw := startRouter(t, o)
		s.set(1, dstPeer())
		forwardingOn(t, fw)
		var got *bool
		eventually(t, 2*time.Second, "status", func() bool {
			st, _, _ := ReadStatus(n.opts.StateDir)
			if st != nil && st.Routes != nil {
				got = st.Routes.SNAT
			}
			return got != nil
		})
		if *got != snat {
			t.Fatalf("snat %v: status %v", snat, *got)
		}
	}
}

// lanRulesOf, M7: a src_lan rule with dst is site-to-site (DstPrefix
// behind the peer router, never the router itself); keep_src only when
// this router keeps sources; a site destination that
// overlaps the LAN prefix or the mesh, or does not parse, spoils the rule.
func TestSRC_LANRulesOfSiteAndKeep(t *testing.T) {
	ip6 := "fd8a:1b2c:3d4e:7::6440:2"
	m := &cc.NetMap{Peers: []cc.NetMapPeer{
		{Peer: cc.Peer{ID: "r2", IP: "100.64.0.2", IP6: &ip6}, AllowedOut: []cc.Rule{
			{Ports: []int{443}, SrcLAN: []string{"10.20.0.0/24"}, Dst: []string{"10.2.0.0/24", "10.3.0.0/16"}, KeepSrc: true},
			{Ports: []int{22}, SrcLAN: []string{"10.20.0.0/24"}, Dst: []string{"10.20.0.0/25"}},  // overlaps the LAN
			{Ports: []int{22}, SrcLAN: []string{"10.20.0.0/24"}, Dst: []string{"100.64.0.0/24"}}, // the mesh
			{Ports: []int{22}, SrcLAN: []string{"10.20.0.0/24"}, Dst: []string{"10.2.0.1/24"}},   // not canonical
		}},
		{Peer: cc.Peer{ID: "logs", IP: "100.64.0.20", IP6: &ip6}, AllowedOut: []cc.Rule{
			{Ports: []int{514}, SrcLAN: []string{"10.20.0.8/32", "fd00:20::7/128"}, KeepSrc: true},
		}},
	}}
	offered := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}
	r2, logs, logs6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr(ip6)
	lan, printer := netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.20.0.8/32")
	for _, keep := range []bool{false, true} {
		rules, skipped := lanRulesOf(m, offered, netip.MustParseAddr("100.64.0.1"), epoch, keep)
		want := []filter.Rule{
			{FromLAN: true, SrcPrefix: lan, Src: r2, DstPrefix: netip.MustParsePrefix("10.2.0.0/24"), Ports: []uint16{443}, KeepSrc: keep},
			{FromLAN: true, SrcPrefix: lan, Src: r2, DstPrefix: netip.MustParsePrefix("10.3.0.0/16"), Ports: []uint16{443}, KeepSrc: keep},
			{FromLAN: true, SrcPrefix: printer, Src: logs, Ports: []uint16{514}, KeepSrc: keep},
			{FromLAN: true, SrcPrefix: netip.MustParsePrefix("fd00:20::7/128"), Src: logs6, Ports: []uint16{514}, KeepSrc: keep}, // M8
		}
		if !slices.EqualFunc(rules, want, ruleEq) || skipped != 3 {
			t.Fatalf("keep %v: rules %+v skipped %d", keep, rules, skipped)
		}
	}
}

// The clamp is on from the first map, with no site rule; site rules whose
// destination is not one of this router's routes are left out; the site
// rules go at stop.
func TestSRC_SiteOnMap(t *testing.T) {
	site := &filterfake.Site{}
	n, s, fw := startRouter(t, routerOpts(""), withSite(site.New()))
	s.set(1, dstPeer())
	forwardingOn(t, fw)
	eventually(t, 2*time.Second, "clamp", func() bool { return len(site.Sets()) > 0 })
	if got := site.Sets()[0]; !got.ClampMSS || len(got.Rules) != 0 {
		t.Fatalf("first set %+v", got)
	}
	r1, _ := mkPeer("node_r1", "100.64.0.3")
	r1.AllowedIn = []cc.Rule{{Ports: []int{443}, Source: "acl", SrcLAN: []string{"10.1.0.0/24"}, Dst: []string{"10.20.0.0/24", "10.99.0.0/24"}, KeepSrc: true}}
	r1.ReturnRoutes = []string{"10.1.0.0/24"}
	s.set(2, dstPeer(), r1)
	eventually(t, 2*time.Second, "site rules", func() bool { return len(site.Sets()) > 1 })
	got := site.Sets()[1]
	if len(got.Rules) != 1 || got.Rules[0].Dst != netip.MustParsePrefix("10.20.0.0/24") || !got.ClampMSS {
		t.Fatalf("site %+v", got)
	}
	if !strings.Contains(n.logs.String(), "ignored 1 site-to-site grants") {
		t.Fatalf("logs:\n%s", n.logs)
	}
	// Same map again: no reload.
	s.set(3, dstPeer(), r1)
	time.Sleep(100 * time.Millisecond)
	if len(site.Sets()) != 2 {
		t.Fatalf("reloaded: %d sets", len(site.Sets()))
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if !site.Removed() {
		t.Fatal("site rules left after stop")
	}
}

// Without Deps.Site and with a test double forwarder, no Site is opened
// (nothing runs nft); the router works.
func TestSRC_NoSiteWithDoubleForwarder(t *testing.T) {
	_, s, fw := startRouter(t, routerOpts(""))
	s.set(1, dstPeer())
	forwardingOn(t, fw)
}
