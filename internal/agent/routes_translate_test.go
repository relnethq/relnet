package agent

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/wg"
)

// M5 stream C (C1): translate with subnet routes and exit nodes.

func pfxs(s ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// withRoutes gives a peer subnet routes, also listed in allowed_ips as the
// control sends them.
func withRoutes(r ...string) func(*cc.NetMapPeer) {
	return func(p *cc.NetMapPeer) {
		p.Routes = r
		p.AllowedIPs = append(p.AllowedIPs, r...)
	}
}

func asExit(p *cc.NetMapPeer) { p.ExitNode = true }

func TestCL_TranslateRoutes(t *testing.T) {
	type want struct {
		allowed  map[[32]byte][]netip.Prefix // per peer, WireGuard AllowedIPs
		routes   []netip.Prefix              // OS routes
		accepted []netip.Prefix
		skipped  []netip.Prefix
		exit     bool
	}
	cases := []struct {
		name string
		m    *cc.NetMap
		id   func(*identity)
		want want
	}{
		{
			name: "routes not accepted: /32 only",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("10.20.0.0/24"))),
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32")},
				routes:  pfxs("100.64.0.2/32"),
			},
		},
		{
			name: "accepted routes go to the peer and the OS, sorted",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("10.30.0.0/16", "10.20.0.0/24"))),
			id:   func(i *identity) { i.AcceptRoutes = true },
			want: want{
				allowed:  map[[32]byte][]netip.Prefix{key(2): pfxs("10.20.0.0/24", "10.30.0.0/16", "100.64.0.2/32")},
				routes:   pfxs("10.20.0.0/24", "10.30.0.0/16", "100.64.0.2/32"),
				accepted: pfxs("10.30.0.0/16", "10.20.0.0/24"),
			},
		},
		{
			name: "a route over a connected network is skipped, the rest kept",
			m:    baseMap(peer(2, "100.64.0.2", none, all, withRoutes("192.168.1.0/24", "10.20.0.0/24"))),
			id: func(i *identity) {
				i.AcceptRoutes = true
				i.Connected = pfxs("192.168.1.0/25")
			},
			want: want{
				allowed:  map[[32]byte][]netip.Prefix{key(2): pfxs("10.20.0.0/24", "100.64.0.2/32")},
				routes:   pfxs("10.20.0.0/24", "100.64.0.2/32"),
				accepted: pfxs("10.20.0.0/24"),
				skipped:  pfxs("192.168.1.0/24"),
			},
		},
		{
			name: "a route over the control server or a peer's endpoint is skipped (no loop)",
			m: baseMap(
				peer(2, "100.64.0.2", none, all, withRoutes("203.0.113.0/24", "198.51.100.0/24", "10.20.0.0/24")),
				peer(3, "100.64.0.3", none, all, func(p *cc.NetMapPeer) { p.Endpoints = []string{"198.51.100.9:51820"} }),
			),
			id: func(i *identity) {
				i.AcceptRoutes = true
				i.Underlay = []netip.Addr{netip.MustParseAddr("203.0.113.7")}
			},
			want: want{
				allowed: map[[32]byte][]netip.Prefix{
					key(2): pfxs("10.20.0.0/24", "100.64.0.2/32"),
					key(3): pfxs("100.64.0.3/32"),
				},
				routes:   pfxs("10.20.0.0/24", "100.64.0.2/32", "100.64.0.3/32"),
				accepted: pfxs("10.20.0.0/24"),
				skipped:  pfxs("203.0.113.0/24", "198.51.100.0/24"),
			},
		},
		{
			name: "a /32 through one router inside a /24 through another",
			m: baseMap(
				peer(2, "100.64.0.2", none, all, withRoutes("10.20.0.0/24")),
				peer(3, "100.64.0.3", none, all, withRoutes("10.20.0.5/32")),
			),
			id: func(i *identity) { i.AcceptRoutes = true },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{
					key(2): pfxs("10.20.0.0/24", "100.64.0.2/32"),
					key(3): pfxs("10.20.0.5/32", "100.64.0.3/32"),
				},
				routes:   pfxs("10.20.0.0/24", "100.64.0.2/32", "10.20.0.5/32", "100.64.0.3/32"),
				accepted: pfxs("10.20.0.0/24", "10.20.0.5/32"),
			},
		},
		{
			name: "chosen exit node carries 0.0.0.0/0, never an OS route",
			m:    baseMap(peer(2, "100.64.0.2", none, all, asExit), peer(3, "100.64.0.3", none, all, asExit)),
			id:   func(i *identity) { i.ExitNode = key(3) },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32"), key(3): pfxs("100.64.0.3/32", "0.0.0.0/0")},
				routes:  pfxs("100.64.0.2/32", "100.64.0.3/32"),
				exit:    true,
			},
		},
		{
			name: "chosen peer that is not an exit node: no default route",
			m:    baseMap(peer(2, "100.64.0.2", none, all)),
			id:   func(i *identity) { i.ExitNode = key(2) },
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32")},
				routes:  pfxs("100.64.0.2/32"),
			},
		},
		{
			name: "exit node offered but not chosen",
			m:    baseMap(peer(2, "100.64.0.2", none, all, asExit)),
			want: want{
				allowed: map[[32]byte][]netip.Prefix{key(2): pfxs("100.64.0.2/32")},
				routes:  pfxs("100.64.0.2/32"),
			},
		},
		{
			name: "expired exit node: gone",
			m: baseMap(peer(2, "100.64.0.2", none, all, asExit, func(p *cc.NetMapPeer) {
				p.ExpiresAt = tp(now.Add(-1))
			})),
			id:   func(i *identity) { i.ExitNode = key(2) },
			want: want{allowed: map[[32]byte][]netip.Prefix{}, routes: pfxs()},
		},
		{
			name: "exit node and its subnet routes",
			m:    baseMap(peer(2, "100.64.0.2", none, all, asExit, withRoutes("10.20.0.0/24"))),
			id: func(i *identity) {
				i.ExitNode = key(2)
				i.AcceptRoutes = true
			},
			want: want{
				allowed:  map[[32]byte][]netip.Prefix{key(2): pfxs("10.20.0.0/24", "100.64.0.2/32", "0.0.0.0/0")},
				routes:   pfxs("10.20.0.0/24", "100.64.0.2/32"),
				accepted: pfxs("10.20.0.0/24"),
				exit:     true,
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
			if !reflect.DeepEqual(d.Accepted, nilIfEmpty(tc.want.accepted)) || !reflect.DeepEqual(d.Skipped, nilIfEmpty(tc.want.skipped)) {
				t.Errorf("accepted %v skipped %v, want %v %v", d.Accepted, d.Skipped, tc.want.accepted, tc.want.skipped)
			}
			if d.Exit != tc.want.exit {
				t.Errorf("exit %v", d.Exit)
			}
		})
	}
}

func nilIfEmpty(p []netip.Prefix) []netip.Prefix {
	if len(p) == 0 {
		return nil
	}
	return p
}

// Rule.dst and Rule.internet in allowed_in become forwarding rules of the
// router (one per dst); a rule without them stays "to self".
func TestCL_TranslateForwardRules(t *testing.T) {
	soon := now.Add(3600e9)
	m := baseMap(peer(2, "100.64.0.2", []cc.Rule{
		{Ports: []int{22}},
		{Ports: []int{5432}, Dst: []string{"10.20.0.5/32", "10.30.0.0/24"}, ExpiresAt: tp(soon)},
		{All: true, Internet: true},
	}, none))
	d, err := translate(m, tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("100.64.0.2")
	want := []filter.Rule{
		{Src: src, Ports: []uint16{22}},
		{Src: src, Ports: []uint16{5432}, Expires: soon, Dst: netip.MustParsePrefix("10.20.0.5/32")},
		{Src: src, Ports: []uint16{5432}, Expires: soon, Dst: netip.MustParsePrefix("10.30.0.0/24")},
		{Src: src, All: true, Internet: true},
	}
	if !reflect.DeepEqual(d.Rules, want) {
		t.Fatalf("rules\n got %+v\nwant %+v", d.Rules, want)
	}
	// The mesh /32 is all WireGuard gets: forwarding rules do not route.
	if !reflect.DeepEqual(d.Config.Peers, []wg.Peer{wpeer(2, "100.64.0.2", "")}) {
		t.Fatalf("peers %+v", d.Config.Peers)
	}
}

func TestCL_TranslateRejectsRoutes(t *testing.T) {
	ok := func() *cc.NetMap {
		return baseMap(peer(2, "100.64.0.2", all, all, withRoutes("10.20.0.0/24")), peer(3, "100.64.0.3", all, all))
	}
	route := func(r string) func(m *cc.NetMap) {
		return func(m *cc.NetMap) { withRoutes(r)(&m.Peers[1]) }
	}
	cases := map[string]func(m *cc.NetMap){
		"route not in allowed_ips":     func(m *cc.NetMap) { m.Peers[1].Routes = []string{"10.30.0.0/24"} },
		"subnet allowed_ip, no route":  func(m *cc.NetMap) { m.Peers[1].AllowedIPs = append(m.Peers[1].AllowedIPs, "10.30.0.0/24") },
		"route /0":                     route("0.0.0.0/0"),
		"route in 100.64/10":           route("100.100.0.0/16"),
		"route over 100.64/10":         route("96.0.0.0/4"),
		"route ipv6 link-local":        route("fe80::/64"), // M6: IPv6 routes are valid, not these
		"route ipv6 /0":                route("::/0"),
		"route ipv6 pathbind":          route("fd52:4c4e:6574::/64"),
		"route not canonical":          route("10.30.0.1/24"),
		"route garbage":                route("ten"),
		"route loopback":               route("127.0.0.0/8"),
		"route link-local":             route("169.254.0.0/16"),
		"route multicast":              route("224.0.0.0/4"),
		"route reserved":               route("240.0.0.0/4"),
		"route this network":           route("0.0.0.0/8"),
		"same route on two peers":      route("10.20.0.0/24"),
		"same route twice on one peer": func(m *cc.NetMap) { m.Peers[0].Routes = append(m.Peers[0].Routes, "10.20.0.0/24") },
		"dst not canonical":            func(m *cc.NetMap) { m.Peers[1].AllowedIn = []cc.Rule{{All: true, Dst: []string{"10.20.0.5/24"}}} },
		"dst inside the mesh":          func(m *cc.NetMap) { m.Peers[1].AllowedIn = []cc.Rule{{All: true, Dst: []string{"100.64.0.9/32"}}} },
		"dst /0":                       func(m *cc.NetMap) { m.Peers[1].AllowedIn = []cc.Rule{{All: true, Dst: []string{"0.0.0.0/0"}}} },
		"dst ipv6 in allowed_out":      func(m *cc.NetMap) { m.Peers[1].AllowedOut = []cc.Rule{{All: true, Dst: []string{"::/0"}}} },
	}
	id := tid
	id.AcceptRoutes = true
	if _, err := translate(ok(), id, now, firstEP); err != nil {
		t.Fatalf("base map: %v", err)
	}
	for name, mod := range cases {
		m := ok()
		mod(m)
		for _, accept := range []bool{false, true} {
			id.AcceptRoutes = accept
			if _, err := translate(m, id, now, firstEP); !errors.Is(err, errBadMap) {
				t.Errorf("%s (accept %v): got %v, want rejection", name, accept, err)
			}
		}
	}
}
