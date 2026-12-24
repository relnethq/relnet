package agent

import (
	"net/netip"
	"reflect"
	"testing"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
)

// M7 F0 (PROTOCOL-M7 "Rutas de vuelta", "Site-to-site"): return_routes
// and site_routes in translate, and allowed_in rules with src_lan.

func withReturn(r ...string) func(*cc.NetMapPeer) {
	return func(p *cc.NetMapPeer) { p.ReturnRoutes = r }
}

func withSiteRoutes(r ...string) func(*cc.NetMapPeer) {
	return func(p *cc.NetMapPeer) { p.SiteRoutes = r }
}

func TestTranslateReturnAndSiteRoutes(t *testing.T) {
	type want struct {
		allowed       map[[32]byte][]netip.Prefix
		routes        []netip.Prefix
		ret, retSkip  []netip.Prefix
		site, skipped []netip.Prefix
	}
	cases := []struct {
		name string
		m    *cc.NetMap
		id   func(*identity)
		want want
	}{
		{
			name: "return routes: allowed ips and OS routes, without -accept-routes",
			m:    baseMap(peer(2, "100.64.0.2", all, none, withReturn("10.1.0.0/24"))),
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("10.1.0.0/24", "100.64.0.2/32")},
				routes:  pfxs("10.1.0.0/24", "100.64.0.2/32"),
				ret:     pfxs("10.1.0.0/24"),
			},
		},
		{
			name: "a return route over a connected network is not installed",
			m:    baseMap(peer(2, "100.64.0.2", all, none, withReturn("192.168.1.0/24", "10.1.0.0/24"))),
			id:   func(i *identity) { i.Connected = pfxs("192.168.1.0/25") },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("10.1.0.0/24", "100.64.0.2/32")},
				routes:  pfxs("10.1.0.0/24", "100.64.0.2/32"),
				ret:     pfxs("10.1.0.0/24"),
				retSkip: pfxs("192.168.1.0/24"),
			},
		},
		{
			name: "a return route over another peer's route is not installed",
			m: baseMap(peer(2, "100.64.0.2", all, none, withReturn("10.20.0.0/25")),
				peer(3, "100.64.0.3", all, all, withRoutes("10.20.0.0/24"))),
			id: func(i *identity) { i.AcceptRoutes = true },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32"), key(3): pfxs("10.20.0.0/24", "100.64.0.3/32")},
				routes:  pfxs("100.64.0.2/32", "10.20.0.0/24", "100.64.0.3/32"),
				retSkip: pfxs("10.20.0.0/25"),
			},
		},
		{
			name: "the same return prefix from two peers: neither",
			m: baseMap(peer(2, "100.64.0.2", all, none, withReturn("10.1.0.0/24")),
				peer(3, "100.64.0.3", all, none, withReturn("10.1.0.0/24"))),
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32"), key(3): pfxs("100.64.0.3/32")},
				routes:  pfxs("100.64.0.2/32", "100.64.0.3/32"),
				retSkip: pfxs("10.1.0.0/24", "10.1.0.0/24"),
			},
		},
		{
			name: "site routes: installed without -accept-routes on a router",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withSiteRoutes("10.2.0.0/24"))),
			id:   func(i *identity) { i.Router = true },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("10.2.0.0/24", "100.64.0.2/32")},
				routes:  pfxs("10.2.0.0/24", "100.64.0.2/32"),
				site:    pfxs("10.2.0.0/24"),
			},
		},
		{
			name: "a site route that is also an accepted route: once",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("10.2.0.0/24"), withSiteRoutes("10.2.0.0/24"))),
			id:   func(i *identity) { i.AcceptRoutes = true },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("10.2.0.0/24", "100.64.0.2/32")},
				routes:  pfxs("10.2.0.0/24", "100.64.0.2/32"),
				site:    pfxs("10.2.0.0/24"),
			},
		},
		{
			name: "a site route over a connected network is skipped like a route",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withSiteRoutes("10.2.0.0/24"))),
			id:   func(i *identity) { i.Router, i.Connected = true, pfxs("10.2.0.0/16") },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32")},
				routes:  pfxs("100.64.0.2/32"),
				skipped: pfxs("10.2.0.0/24"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := tid
			if tc.id != nil {
				tc.id(&id)
			}
			d, err := translate(tc.m, id, now, firstEP)
			if err != nil {
				t.Fatal(err)
			}
			got := map[[32]byte][]netip.Prefix{}
			for _, p := range d.Config.Peers {
				got[p.PublicKey] = p.AllowedIPs
			}
			if !reflect.DeepEqual(got, tc.want.allowed) {
				t.Errorf("allowed ips\n got %v\nwant %v", got, tc.want.allowed)
			}
			if !reflect.DeepEqual(d.Routes, tc.want.routes) {
				t.Errorf("routes %v, want %v", d.Routes, tc.want.routes)
			}
			if !reflect.DeepEqual(d.Return, nilIfEmpty(tc.want.ret)) || !reflect.DeepEqual(d.ReturnSkipped, nilIfEmpty(tc.want.retSkip)) {
				t.Errorf("return %v skipped %v, want %v %v", d.Return, d.ReturnSkipped, tc.want.ret, tc.want.retSkip)
			}
			if !reflect.DeepEqual(d.Site, nilIfEmpty(tc.want.site)) || !reflect.DeepEqual(d.Skipped, nilIfEmpty(tc.want.skipped)) {
				t.Errorf("site %v skipped %v, want %v %v", d.Site, d.Skipped, tc.want.site, tc.want.skipped)
			}
		})
	}
}

// allowed_in with src_lan: from the peer's LAN sources only (SrcPrefix);
// with dst too (site-to-site, real source) into SiteRules, not Rules;
// with internet, nothing.
func TestTranslateSrcLANRules(t *testing.T) {
	m := baseMap(peer(2, "100.64.0.2", []cc.Rule{
		{Ports: []int{514}, SrcLAN: []string{"10.1.0.8/32"}, KeepSrc: true},
		{Ports: []int{443}, SrcLAN: []string{"10.1.0.0/24"}, Dst: []string{"10.2.0.0/24"}, KeepSrc: true},
		{All: true, SrcLAN: []string{"10.1.0.0/24"}, Internet: true},
		{Ports: []int{22}},
	}, none, withReturn("10.1.0.0/24")))
	d, err := translate(m, tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("100.64.0.2")
	wantRules := []filter.Rule{
		{Src: src, Ports: []uint16{514}, SrcPrefix: netip.MustParsePrefix("10.1.0.8/32")},
		{Src: src, Ports: []uint16{22}},
	}
	if !reflect.DeepEqual(d.Rules, wantRules) {
		t.Errorf("rules\n got %+v\nwant %+v", d.Rules, wantRules)
	}
	wantSite := []filter.Rule{{Src: src, Ports: []uint16{443}, SrcPrefix: netip.MustParsePrefix("10.1.0.0/24"),
		Dst: netip.MustParsePrefix("10.2.0.0/24")}}
	if !reflect.DeepEqual(d.SiteRules, wantSite) {
		t.Errorf("site rules\n got %+v\nwant %+v", d.SiteRules, wantSite)
	}
}

func TestTranslateRejectsM7(t *testing.T) {
	ok := func() *cc.NetMap {
		return baseMap(peer(2, "100.64.0.2", all, all), peer(3, "100.64.0.3", all, all, withRoutes("10.20.0.0/24")))
	}
	cases := map[string]func(m *cc.NetMap){
		"return route in the mesh":    func(m *cc.NetMap) { withReturn("100.64.0.0/24")(&m.Peers[0]) },
		"return route not canonical":  func(m *cc.NetMap) { withReturn("10.1.0.1/24")(&m.Peers[0]) },
		"return route /0":             func(m *cc.NetMap) { withReturn("0.0.0.0/0")(&m.Peers[0]) },
		"site route garbage":          func(m *cc.NetMap) { withSiteRoutes("ten")(&m.Peers[0]) },
		"site route of another peer":  func(m *cc.NetMap) { withSiteRoutes("10.20.0.0/24")(&m.Peers[0]) },
		"site route twice":            func(m *cc.NetMap) { withSiteRoutes("10.2.0.0/24", "10.2.0.0/24")(&m.Peers[0]) },
		"src_lan not canonical":       func(m *cc.NetMap) { m.Peers[0].AllowedIn = []cc.Rule{{All: true, SrcLAN: []string{"10.1.0.1/24"}}} },
		"src_lan inside the mesh":     func(m *cc.NetMap) { m.Peers[0].AllowedIn = []cc.Rule{{All: true, SrcLAN: []string{"100.64.0.9/32"}}} },
		"src_lan garbage in out rule": func(m *cc.NetMap) { m.Peers[0].AllowedOut = []cc.Rule{{All: true, SrcLAN: []string{"x"}}} },
	}
	if _, err := translate(ok(), tid, now, firstEP); err != nil {
		t.Fatalf("base map: %v", err)
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			m := ok()
			mod(m)
			if _, err := translate(m, tid, now, firstEP); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
