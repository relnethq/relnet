package agent

// M8 F4 (docs/PROTOCOL-M8.md §7): IPv6 LANs in translate and in the
// router's glue.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	"relnet/internal/fwd"
	fwdfake "relnet/internal/fwd/fake"
)

// Return and site routes of both families, without -accept-routes.
func TestSITE6_TranslateRoutes(t *testing.T) {
	mk := func() *cc.NetMap {
		return v6Map(peer(2, "100.64.0.2", all, none, withIP6, withReturn("10.1.0.0/24", "fd10:a::/64"), withSiteRoutes("fd10:b::/64")))
	}
	rid := tid
	rid.Router = true // site routes are for the source router (audit 1.4)
	d, err := translate(mk(), rid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pfx("fd10:a::/64", "fd10:b::/64", "10.1.0.0/24") {
		if !slices.Contains(d.Config.Peers[0].AllowedIPs, p) || !slices.Contains(d.Routes, p) {
			t.Errorf("%s not installed: %v, %v", p, d.Config.Peers[0].AllowedIPs, d.Routes)
		}
	}
	if len(d.Accepted) != 0 || !slices.Equal(d.Return, pfx("10.1.0.0/24", "fd10:a::/64")) || !slices.Equal(d.Site, pfx("fd10:b::/64")) {
		t.Fatalf("accepted %v return %v site %v", d.Accepted, d.Return, d.Site)
	}

	// Over a connected IPv6 network: not installed, and said.
	id := rid
	id.Connected6 = pfx("fd10:a::/48", "fd10:b::/72")
	if d, err = translate(mk(), id, now, firstEP); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.ReturnSkipped, pfx("fd10:a::/64")) || !slices.Equal(d.Skipped, pfx("fd10:b::/64")) || len(d.Site) != 0 {
		t.Fatalf("return skipped %v, skipped %v, site %v", d.ReturnSkipped, d.Skipped, d.Site)
	}

	// A return route over another peer's IPv6 route: not installed.
	m := mk()
	m.Peers = append(m.Peers, peer(3, "100.64.0.3", all, all, withIP6, withRoutes("fd10:a::/65")))
	if d, err = translate(m, tid, now, firstEP); err != nil || !slices.Equal(d.ReturnSkipped, pfx("fd10:a::/64")) {
		t.Fatalf("%v: return skipped %v", err, d.ReturnSkipped)
	}

	// This node without IPv6: the map holds, IPv4 works, no IPv6.
	m = baseMap(peer(2, "100.64.0.2", []cc.Rule{{All: true, SrcLAN: []string{"fd10:a::/64"}}, {All: true}}, none,
		withReturn("10.1.0.0/24", "fd10:a::/64"), withSiteRoutes("fd10:b::/64")))
	if d, err = translate(m, tid, now, firstEP); err != nil {
		t.Fatal(err)
	}
	is6 := func(p netip.Prefix) bool { return p.Addr().Is6() }
	if slices.ContainsFunc(d.Routes, is6) || len(d.Site) != 0 || !slices.Equal(d.Return, pfx("10.1.0.0/24")) ||
		slices.ContainsFunc(d.Rules, func(r filter.Rule) bool { return r.SrcPrefix.IsValid() }) {
		t.Fatalf("IPv6 without an address: routes %v site %v return %v rules %+v", d.Routes, d.Site, d.Return, d.Rules)
	}
}

// src_lan rules by family: the peer's address of each, and a dst only for
// the sources of its family.
func TestSITE6_TranslateSrcLAN(t *testing.T) {
	m := v6Map(peer(2, "100.64.0.2", []cc.Rule{
		{Ports: []int{514}, SrcLAN: []string{"10.1.0.0/24", "fd10:a::/64"}},
		{Ports: []int{443}, SrcLAN: []string{"10.1.0.0/24", "fd10:a::/64"}, Dst: []string{"10.2.0.0/24", "fd10:b::/64"}, KeepSrc: true},
	}, none, withIP6))
	d, err := translate(m, tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	p4, p6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr(v6("100.64.0.2"))
	a4, a6 := pfx("10.1.0.0/24")[0], pfx("fd10:a::/64")[0]
	want := []filter.Rule{{Src: p4, SrcPrefix: a4, Ports: []uint16{514}}, {Src: p6, SrcPrefix: a6, Ports: []uint16{514}}}
	if !reflect.DeepEqual(d.Rules, want) {
		t.Errorf("rules\n got %+v\nwant %+v", d.Rules, want)
	}
	want = []filter.Rule{
		{Src: p4, SrcPrefix: a4, Ports: []uint16{443}, Dst: pfx("10.2.0.0/24")[0]},
		{Src: p6, SrcPrefix: a6, Ports: []uint16{443}, Dst: pfx("fd10:b::/64")[0]},
	}
	if !reflect.DeepEqual(d.SiteRules, want) {
		t.Errorf("site rules\n got %+v\nwant %+v", d.SiteRules, want)
	}
	// The peer has no IPv6 address: only the IPv4 half.
	m = v6Map(peer(2, "100.64.0.2", m.Peers[0].AllowedIn, none))
	if d, err = translate(m, tid, now, firstEP); err != nil || len(d.Rules) != 1 || len(d.SiteRules) != 1 {
		t.Fatalf("%v: rules %+v site %+v", err, d.Rules, d.SiteRules)
	}
}

func TestSITE6_TranslateRejects(t *testing.T) {
	for _, s := range []string{"fd10:a::1/64", "::/0", "fe80::/64", "ff02::/16", "::ffff:10.1.0.0/112", "fd52:4c4e:6574::/64",
		"fd8a:1b2c:3d4e:7::/64", "fd8a:1b2c:3d4e:ffff:0:8::/96", "fd8a:1b2c::/32"} {
		for name, f := range map[string]func(*cc.NetMapPeer){
			"return":  withReturn(s),
			"site":    withSiteRoutes(s),
			"src_lan": func(p *cc.NetMapPeer) { p.AllowedIn = []cc.Rule{{All: true, SrcLAN: []string{s}}} },
		} {
			if _, err := translate(v6Map(peer(2, "100.64.0.2", all, all, withIP6, f)), tid, now, firstEP); !errors.Is(err, errBadMap) {
				t.Errorf("%s %s: %v", name, s, err)
			}
		}
	}
}

// LAN → another office and → nodes with IPv6, keeping the source or not;
// 4via6 destinations are not for LANs.
func TestSITE6_LANRulesOf(t *testing.T) {
	ip6 := "fd8a:1b2c:3d4e:7::6440:2"
	m := &cc.NetMap{
		Network: cc.Network{IPv6: &cc.NetworkIPv6{Enabled: true, Prefix: new("fd8a:1b2c:3d4e:7::/64")}},
		Peers: []cc.NetMapPeer{
			{Peer: cc.Peer{ID: "r2", IP: "100.64.0.2", IP6: &ip6}, AllowedOut: []cc.Rule{
				{Ports: []int{443}, SrcLAN: []string{"10.20.0.0/24", "fd10:a::/64"}, Dst: []string{"10.2.0.0/24", "fd10:b::/64"}, KeepSrc: true},
				{Ports: []int{22}, SrcLAN: []string{"fd10:a::/64"}, Dst: []string{"fd10:a:0:0:1::/80"}},                           // overlaps the LAN
				{Ports: []int{22}, SrcLAN: []string{"fd10:a::/64"}, Dst: []string{"fd8a:1b2c:3d4e:ffff:0:8::/96", "fd10:c::/64"}}, // the site is left out
				{Ports: []int{22}, SrcLAN: []string{"fd10:a::/64"}, Dst: []string{"10.2.0.0/24"}},                                 // nothing of its family
				{Ports: []int{22}, SrcLAN: []string{"fd10:f::/64"}, Dst: []string{"fd10:b::/64"}},                                 // not offered
				{Ports: []int{514}, SrcLAN: []string{"fd10:a::8/128"}, KeepSrc: true},
			}},
			{Peer: cc.Peer{ID: "old", IP: "100.64.0.3"}, AllowedOut: []cc.Rule{ // no IPv6 address
				{Ports: []int{22}, SrcLAN: []string{"fd10:a::/64"}, Dst: []string{"fd10:d::/64"}},
			}},
		},
	}
	offered := pfx("10.20.0.0/24", "fd10:a::/64")
	r4, r6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr(ip6)
	for _, keep := range []bool{false, true} {
		rules, skipped := lanRulesOf(m, offered, netip.MustParseAddr("100.64.0.1"), epoch, keep)
		want := []filter.Rule{
			{FromLAN: true, SrcPrefix: offered[0], Src: r4, DstPrefix: pfx("10.2.0.0/24")[0], Ports: []uint16{443}, KeepSrc: keep},
			{FromLAN: true, SrcPrefix: offered[1], Src: r6, DstPrefix: pfx("fd10:b::/64")[0], Ports: []uint16{443}, KeepSrc: keep},
			{FromLAN: true, SrcPrefix: offered[1], Src: r6, DstPrefix: pfx("fd10:c::/64")[0], Ports: []uint16{22}},
			{FromLAN: true, SrcPrefix: pfx("fd10:a::8/128")[0], Src: r6, Ports: []uint16{514}, KeepSrc: keep},
		}
		if !slices.EqualFunc(rules, want, ruleEq) || skipped != 5 {
			t.Fatalf("keep %v: rules %+v skipped %d", keep, rules, skipped)
		}
	}
}

func router6(fw fwd.Forwarder, o Options) (*agent, *strings.Builder) {
	logs := &strings.Builder{}
	a := &agent{o: o, logf: func(f string, args ...any) { fmt.Fprintf(logs, f+"\n", args...) }}
	a.dp, a.rules = &Dataplane{Ifname: "relnet0"}, []filter.Rule{}
	a.router.active, a.router.fwd = true, fw
	return a, logs
}

// What the forwarder is told, by what the router offers and its SNAT mode.
func TestSITE6_RouterForwarding(t *testing.T) {
	ip6 := "fd8a:1b2c:3d4e:7::6440:1"
	m6 := &cc.NetMap{Self: cc.Peer{IP: "100.64.0.1", IP6: &ip6}}
	both := pfx("10.20.0.0/24", "fd10:a::/64")
	for name, c := range map[string]struct {
		o    Options
		want fwd.Config
	}{
		"IPv4 only": {Options{SNAT: true, AdvertiseRoutes: both[:1]}, fwd.Config{Ifname: "relnet0", SNAT: true}},
		"masquerade": {Options{SNAT: true, AdvertiseRoutes: both},
			fwd.Config{Ifname: "relnet0", SNAT: true, SNATRoutes: true, Forward6: true, Routes: both[1:]}},
		"real source": {Options{AdvertiseRoutes: both},
			fwd.Config{Ifname: "relnet0", SNAT: true, Forward6: true, Routes: both}},
		"real source, exit of both": {Options{AdvertiseRoutes: append(pfx("::/0"), both...), AdvertiseExit: true},
			fwd.Config{Ifname: "relnet0", SNAT: true, IPv6: true, Forward6: true, Routes: both}},
	} {
		fw := &fwdfake.Forwarder{}
		a, logs := router6(fw, c.o)
		a.exit6Auto.Store(2)
		a.routerOnMap(m6)
		a.routerOnMap(m6)
		if got := fw.Config(); !reflect.DeepEqual(got, c.want) || len(fw.Log()) != 1 {
			t.Errorf("%s:\n got %+v\nwant %+v\nlog %q", name, got, c.want, fw.Log())
		}
		if strings.Contains(logs.String(), "NAT66") != c.want.IPv6 {
			t.Errorf("%s: logs %s", name, logs)
		}
	}
}

// noUplink6 is a forwarder of a host without IPv6 Internet.
type noUplink6 struct{ *fwdfake.Forwarder }

func (f noUplink6) UpWith(ctx context.Context, c fwd.Config) error {
	if c.IPv6 {
		return errors.New("fwd: no IPv6 default route")
	}
	return f.Forwarder.UpWith(ctx, c)
}

// An exit without an IPv6 uplink still forwards its IPv6 routes.
func TestSITE6_ExitFailureKeepsRoutes(t *testing.T) {
	ip6 := "fd8a:1b2c:3d4e:7::6440:1"
	fw := noUplink6{&fwdfake.Forwarder{}}
	a, logs := router6(fw, Options{AdvertiseRoutes: pfx("::/0", "fd10:a::/64"), AdvertiseExit: true})
	m6 := &cc.NetMap{Self: cc.Peer{IP: "100.64.0.1", IP6: &ip6}}
	a.routerOnMap(m6)
	a.routerOnMap(m6)
	if c := fw.Config(); len(fw.Log()) != 1 || !c.Forward6 || c.IPv6 || !c.SNAT || !slices.Equal(c.Routes, pfx("fd10:a::/64")) {
		t.Fatalf("config %+v, log %q", c, fw.Log())
	}
	if !strings.Contains(logs.String(), "the IPv6 exit stays off: fwd: no IPv6 default route") || strings.Contains(logs.String(), "NAT66") {
		t.Fatalf("logs: %s", logs)
	}
}

// Site rules of both families reach the Site filter, only towards this
// router's own routes; loaded again when the node gains its IPv6.
func TestSITE6_SiteOnMap(t *testing.T) {
	setConnected6(t)
	site := &filterfake.Site{}
	o := routerOpts("")
	o.AdvertiseRoutes = pfx("10.20.0.0/24", "fd10:b::/64")
	_, s, fw := startRouter(t, o, withSite(site.New()))
	s.set(1, dstPeer())
	forwardingOn(t, fw)
	eventually(t, 3*time.Second, "clamp", func() bool { return len(site.Sets()) == 1 })
	s.set6(2, true, dstPeer())
	eventually(t, 3*time.Second, "loaded again with IPv6", func() bool { return len(site.Sets()) == 2 })
	r1, _ := mkPeer("node_r1", "100.64.0.3")
	r1.IP6 = new(v6Of("100.64.0.3"))
	r1.AllowedIPs = append(r1.AllowedIPs, *r1.IP6+"/128")
	r1.AllowedIn = []cc.Rule{{Ports: []int{443}, Source: "acl", SrcLAN: []string{"fd10:a::/64"}, Dst: []string{"fd10:b::/64", "fd10:9::/64", "10.20.0.0/24"}, KeepSrc: true}}
	s.set6(3, true, dstPeer(), r1)
	eventually(t, 3*time.Second, "site rules", func() bool { return len(site.Sets()) == 3 })
	want := []filter.Rule{{Src: netip.MustParseAddr(*r1.IP6), SrcPrefix: pfx("fd10:a::/64")[0], Dst: pfx("fd10:b::/64")[0], Ports: []uint16{443}}}
	if got := site.Sets()[2]; !slices.EqualFunc(got.Rules, want, ruleEq) || !got.ClampMSS {
		t.Fatalf("site %+v", got)
	}
}
