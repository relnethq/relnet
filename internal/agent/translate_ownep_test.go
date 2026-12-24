package agent

import (
	"net/netip"
	"slices"
	"testing"

	cc "relnet/internal/controlclient"
)

// M7 integration: a router publishes its LAN address (10.x.0.1) as an
// endpoint inside the route it advertises. A route, site route or return
// route installed through that same peer drops the endpoint and keeps the
// route; another peer's endpoint, the control server and a connected
// network still keep the route out.

func withEndpoints(eps ...string) func(*cc.NetMapPeer) {
	return func(p *cc.NetMapPeer) { p.Endpoints = eps }
}

func directFirst(p *cc.NetMapPeer) { p.DirectFirst = true }

func TestTranslateOwnEndpointInsideRoute(t *testing.T) {
	const lanEP, pubEP = "10.2.0.1:51820", "198.51.100.2:51820"
	type want struct {
		allowed   []netip.Prefix // of peer 2
		cands     []netip.AddrPort
		endpoint  netip.AddrPort
		adv       int
		skipped   []netip.Prefix
		site, ret []netip.Prefix
	}
	cases := []struct {
		name string
		m    *cc.NetMap
		id   func(*identity)
		want want
	}{
		{
			name: "accepted route through the peer whose LAN endpoint it covers: route kept, endpoint dropped",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("10.2.0.0/24"), withEndpoints(lanEP, pubEP), directFirst)),
			id:   func(i *identity) { i.AcceptRoutes = true },
			want: want{
				allowed:  pfxs("10.2.0.0/24", "100.64.0.2/32"),
				cands:    []netip.AddrPort{netip.MustParseAddrPort(pubEP)},
				endpoint: netip.MustParseAddrPort(pubEP),
				adv:      0, // the advertised first endpoint was the dropped one
			},
		},
		{
			name: "site route (r1 towards r2's office) with r2's LAN endpoint inside",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withSiteRoutes("10.2.0.0/24"), withEndpoints(pubEP, lanEP), directFirst)),
			id:   func(i *identity) { i.Router = true },
			want: want{
				allowed:  pfxs("10.2.0.0/24", "100.64.0.2/32"),
				cands:    []netip.AddrPort{netip.MustParseAddrPort(pubEP)},
				endpoint: netip.MustParseAddrPort(pubEP),
				adv:      1,
				site:     pfxs("10.2.0.0/24"),
			},
		},
		{
			name: "return route with the router's LAN endpoint inside",
			m:    baseMap(peer(2, "100.64.0.2", all, none, withReturn("10.2.0.0/24"), withEndpoints(lanEP))),
			want: want{
				allowed: pfxs("10.2.0.0/24", "100.64.0.2/32"),
				ret:     pfxs("10.2.0.0/24"),
			},
		},
		{
			name: "a node on that same LAN does not install the route and keeps the LAN endpoint",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("10.2.0.0/24"), withSiteRoutes("10.2.0.0/24"), withEndpoints(lanEP, pubEP), directFirst)),
			id: func(i *identity) {
				i.AcceptRoutes = true
				i.Connected = pfxs("10.2.0.0/24")
			},
			want: want{
				allowed:  pfxs("100.64.0.2/32"),
				cands:    []netip.AddrPort{netip.MustParseAddrPort(lanEP), netip.MustParseAddrPort(pubEP)},
				endpoint: netip.MustParseAddrPort(lanEP),
				adv:      1,
				skipped:  pfxs("10.2.0.0/24", "10.2.0.0/24"),
			},
		},
		{
			name: "the control server inside the route still keeps it out",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("10.2.0.0/24"), withEndpoints(lanEP))),
			id: func(i *identity) {
				i.AcceptRoutes = true
				i.Underlay = []netip.Addr{netip.MustParseAddr("10.2.0.9")}
			},
			want: want{
				allowed:  pfxs("100.64.0.2/32"),
				cands:    []netip.AddrPort{netip.MustParseAddrPort(lanEP)},
				endpoint: netip.MustParseAddrPort(lanEP),
				skipped:  pfxs("10.2.0.0/24"),
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := tid
			if c.id != nil {
				c.id(&id)
			}
			d, err := translate(c.m, id, now, firstEP)
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Config.Peers) != 1 {
				t.Fatalf("peers = %d", len(d.Config.Peers))
			}
			p, path := d.Config.Peers[0], d.Paths[0]
			if !slices.Equal(p.AllowedIPs, c.want.allowed) {
				t.Errorf("allowed = %v, want %v", p.AllowedIPs, c.want.allowed)
			}
			if !slices.Equal(path.Candidates, c.want.cands) {
				t.Errorf("candidates = %v, want %v", path.Candidates, c.want.cands)
			}
			if p.Endpoint != c.want.endpoint {
				t.Errorf("endpoint = %v, want %v", p.Endpoint, c.want.endpoint)
			}
			if path.Advertised != c.want.adv {
				t.Errorf("advertised = %d, want %d", path.Advertised, c.want.adv)
			}
			if !slices.Equal(d.Skipped, c.want.skipped) || !slices.Equal(d.Site, c.want.site) || !slices.Equal(d.Return, c.want.ret) {
				t.Errorf("skipped/site/return = %v/%v/%v, want %v/%v/%v", d.Skipped, d.Site, d.Return, c.want.skipped, c.want.site, c.want.ret)
			}
		})
	}
}

// Another peer's endpoint inside a route still keeps that route out (no
// loop through someone else's tunnel), and that peer keeps its endpoint.
func TestTranslateOtherPeersEndpointBlocksRoute(t *testing.T) {
	m := baseMap(
		peer(2, "100.64.0.2", none, all, withRoutes("10.2.0.0/24"), withSiteRoutes("10.2.0.0/24"), withEndpoints("10.2.0.1:51820")),
		peer(3, "100.64.0.3", none, all, withEndpoints("10.2.0.7:51820")),
	)
	id := tid
	id.AcceptRoutes = true
	d, err := translate(m, id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Skipped, pfxs("10.2.0.0/24", "10.2.0.0/24")) || len(d.Accepted) != 0 || len(d.Site) != 0 {
		t.Fatalf("accepted/site/skipped = %v/%v/%v", d.Accepted, d.Site, d.Skipped)
	}
	for i, want := range []string{"10.2.0.1:51820", "10.2.0.7:51820"} {
		if got := d.Config.Peers[i].Endpoint; got != netip.MustParseAddrPort(want) {
			t.Errorf("peer %d endpoint = %v, want %s", i, got, want)
		}
	}
}
