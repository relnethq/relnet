package agent

// M8 F0 contract tests: what translate does with 4via6 (validated here, so
// streams F and T never see a bad prefix), the filter's Self.Via and the
// capabilities.

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	"relnet/internal/via"
)

// v48 is the installation's /48 of v6net; via64 its via /64.
var (
	v48   = netip.PrefixFrom(netip.MustParsePrefix(v6net).Addr(), 48).Masked()
	via64 = func() netip.Prefix {
		a := v48.Addr().As16()
		a[6], a[7] = 0xff, 0xff
		return netip.PrefixFrom(netip.AddrFrom16(a), 64)
	}()
)

func viaR(site uint32, p string) string {
	return via.Route(via64, site, netip.MustParsePrefix(p)).String()
}

func viaMap(peers ...cc.NetMapPeer) *cc.NetMap {
	m := v6Map(peers...)
	m.Via = &cc.NetMapVia{Prefix: via64.String(), Site: 9, Route: via.SitePrefix(via64, 9).String()}
	return m
}

func TestM8TranslateVia(t *testing.T) {
	r8 := viaR(8, "192.168.1.0/24")
	mk := func() *cc.NetMap {
		m := viaMap(peer(2, "100.64.0.2", []cc.Rule{{Ports: []int{80}, Source: "acl", Dst: []string{viaR(9, "192.168.1.10/32")}}}, none, withIP6))
		m.Peers[0].ViaRoutes = []string{r8}
		return m
	}
	// Without -accept-routes: only our own site.
	d, err := translate(mk(), tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if d.Via != via.SitePrefix(via64, 9) || slices.Contains(d.Routes, netip.MustParsePrefix(r8)) {
		t.Fatalf("via %v routes %v", d.Via, d.Routes)
	}
	if !slices.ContainsFunc(d.Rules, func(r filter.Rule) bool { return r.Dst == netip.MustParsePrefix(viaR(9, "192.168.1.10/32")) }) {
		t.Fatalf("rules %+v: no forwarding rule into our site", d.Rules)
	}
	// With it, like any route of the peer.
	id := tid
	id.AcceptRoutes = true
	if d, err = translate(mk(), id, now, firstEP); err != nil {
		t.Fatal(err)
	}
	if p := netip.MustParsePrefix(r8); !slices.Contains(d.Accepted, p) || !slices.Contains(d.Routes, p) || !slices.Contains(d.Config.Peers[0].AllowedIPs, p) {
		t.Fatalf("accepted %v routes %v", d.Accepted, d.Routes)
	}
}

// A map that would open or route anything else of the /48 is rejected whole.
func TestM8TranslateRejects(t *testing.T) {
	base := func() *cc.NetMap {
		return viaMap(peer(2, "100.64.0.2", none, none, withIP6), peer(3, "100.64.0.3", none, none, withIP6))
	}
	if _, err := translate(base(), tid, now, firstEP); err != nil {
		t.Fatal(err)
	}
	inner := func(hi string) string { // a /64 of the /48 that is neither the network's nor via's
		return strings.Replace(v48.String(), "::/48", ":"+hi+"::/64", 1)
	}
	for name, f := range map[string]func(m *cc.NetMap){
		"via route of site 0":        func(m *cc.NetMap) { m.Peers[0].ViaRoutes = []string{viaR(0, "10.0.0.0/8")} },
		"via route shorter than /96": func(m *cc.NetMap) { m.Peers[0].ViaRoutes = []string{via64.String()} },
		"via route not canonical": func(m *cc.NetMap) {
			m.Peers[0].ViaRoutes = []string{strings.Replace(viaR(8, "10.0.0.1/32"), "/128", "/120", 1)}
		},
		"via route in the network":   func(m *cc.NetMap) { m.Peers[0].ViaRoutes = []string{*m.Peers[0].IP6 + "/128"} },
		"via route of another /64":   func(m *cc.NetMap) { m.Peers[0].ViaRoutes = []string{strings.Replace(inner("abcd"), "/64", "/96", 1)} },
		"via route outside the mesh": func(m *cc.NetMap) { m.Peers[0].ViaRoutes = []string{"fd00:20::8:a00:0/104"} },
		"via route twice":            func(m *cc.NetMap) { r := viaR(8, "10.0.0.0/8"); m.Peers[0].ViaRoutes = []string{r, r} },
		"via route of two peers": func(m *cc.NetMap) {
			r := []string{viaR(8, "10.0.0.0/8")}
			m.Peers[0].ViaRoutes, m.Peers[1].ViaRoutes = r, r
		},
		"subnet route in via":      func(m *cc.NetMap) { m.Peers[0].Routes = []string{viaR(8, "10.0.0.0/8")} },
		"subnet route in the /48":  func(m *cc.NetMap) { m.Peers[0].Routes = []string{inner("abcd")} },
		"the whole /48 as a route": func(m *cc.NetMap) { m.Peers[0].Routes = []string{v48.String()} },
		"dst in the /48, not via": func(m *cc.NetMap) {
			m.Peers[0].AllowedIn = []cc.Rule{{All: true, Source: "acl", Dst: []string{inner("abcd")}}}
		},
		"dst the whole via /64": func(m *cc.NetMap) {
			m.Peers[0].AllowedIn = []cc.Rule{{All: true, Source: "acl", Dst: []string{via64.String()}}}
		},
		"own route of another site":   func(m *cc.NetMap) { m.Via.Route = via.SitePrefix(via64, 8).String() },
		"own site 0":                  func(m *cc.NetMap) { m.Via.Site, m.Via.Route = 0, via.SitePrefix(via64, 0).String() },
		"via prefix is the network's": func(m *cc.NetMap) { m.Via.Prefix = v6net },
		"via prefix outside the /48":  func(m *cc.NetMap) { m.Via.Prefix = "fd00:20::/64" },
		"dns.via disagrees": func(m *cc.NetMap) {
			m.DNS = &cc.NetMapDNS{Suffix: "mesh", Via: &cc.NetMapDNSVia{Prefix: inner("abcd"), Suffix: "mesh"}}
		},
		"a site without IPv6": func(m *cc.NetMap) { m.Self.IP6 = nil; m.Peers = nil },
	} {
		m := base()
		f(m)
		if _, err := translate(m, tid, now, firstEP); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The filter learns its own site with the rules, and forgets it.
func TestM8FilterSelfVia(t *testing.T) {
	setConnected6(t)
	s := newStub(t)
	f := &filterfake.Filter{}
	startV6(t, s, Options{}, f)
	own := via.SitePrefix(via64, 9)
	s.setVia(1, &cc.NetMapVia{Prefix: via64.String(), Site: 9, Route: own.String()})
	eventually(t, 3*time.Second, "own site in the filter", func() bool { c, ok := f.Last(); return ok && c.Self6.Via == own })
	s.setVia(2, nil)
	eventually(t, 3*time.Second, "site forgotten", func() bool { c, _ := f.Last(); return !c.Self6.Via.IsValid() && c.Self6.V6.IsValid() })
}
