package agent

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/wg"
)

func key(b byte) [32]byte {
	var k [32]byte
	k[0] = b
	return k
}

func b64(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

func tp(t time.Time) *time.Time { return &t }

var (
	selfKey = key(1)
	tid     = identity{NodeID: "node_a", PrivateKey: key(9), PublicKey: selfKey, IP: netip.MustParseAddr("100.64.0.1"), ListenPort: 51820}
	now     = epoch
)

func baseMap(peers ...cc.NetMapPeer) *cc.NetMap {
	return &cc.NetMap{
		Version: 1,
		Network: cc.Network{CIDR: "100.64.0.0/10"},
		Self:    cc.Peer{ID: "node_a", IP: "100.64.0.1", PublicKey: b64(selfKey)},
		Peers:   peers,
	}
}

func peer(n byte, ip string, in, out []cc.Rule, mods ...func(*cc.NetMapPeer)) cc.NetMapPeer {
	p := cc.NetMapPeer{
		Peer:       cc.Peer{ID: "node_" + string('a'+rune(n)), IP: ip, PublicKey: b64(key(n))},
		Endpoints:  []string{},
		AllowedIPs: []string{ip + "/32"},
		AllowedIn:  in,
		AllowedOut: out,
	}
	for _, m := range mods {
		m(&p)
	}
	return p
}

var (
	all     = []cc.Rule{{All: true, Ports: []int{}}}
	pg5432  = []cc.Rule{{Ports: []int{5432}}}
	none    = []cc.Rule{}
	firstEP = func(_ [32]byte, c []netip.AddrPort) netip.AddrPort {
		if len(c) == 0 {
			return netip.AddrPort{}
		}
		return c[0]
	}
)

func wpeer(n byte, ip string, ep string) wg.Peer {
	p := wg.Peer{PublicKey: key(n), AllowedIPs: []netip.Prefix{netip.MustParsePrefix(ip + "/32")}, Keepalive: Keepalive}
	if ep != "" {
		p.Endpoint = netip.MustParseAddrPort(ep)
	}
	return p
}

func TestTranslate(t *testing.T) {
	soon, past := now.Add(time.Hour), now.Add(-time.Second)
	cases := []struct {
		name   string
		m      *cc.NetMap
		peers  []wg.Peer
		rules  []filter.Rule
		routes []string
		next   *time.Time
	}{
		{name: "empty", m: baseMap(), routes: []string{}},
		{
			name: "open mesh, sorted by ip",
			m:    baseMap(peer(3, "100.64.0.3", all, all), peer(2, "100.64.0.2", all, all)),
			peers: []wg.Peer{
				wpeer(2, "100.64.0.2", ""),
				wpeer(3, "100.64.0.3", ""),
			},
			rules: []filter.Rule{
				{Src: netip.MustParseAddr("100.64.0.2"), All: true},
				{Src: netip.MustParseAddr("100.64.0.3"), All: true},
			},
			routes: []string{"100.64.0.2/32", "100.64.0.3/32"},
		},
		{
			name:   "grant target: inbound port rule with expiry",
			m:      baseMap(peer(2, "100.64.0.2", []cc.Rule{{AccessID: new("acc_1"), Ports: []int{5432}, ExpiresAt: tp(soon)}}, none)),
			peers:  []wg.Peer{wpeer(2, "100.64.0.2", "")},
			rules:  []filter.Rule{{Src: netip.MustParseAddr("100.64.0.2"), Ports: []uint16{5432}, Expires: soon}},
			routes: []string{"100.64.0.2/32"},
			next:   tp(soon),
		},
		{
			name:   "grant subject: outbound only, no inbound rule",
			m:      baseMap(peer(2, "100.64.0.2", none, pg5432)),
			peers:  []wg.Peer{wpeer(2, "100.64.0.2", "")},
			rules:  []filter.Rule{},
			routes: []string{"100.64.0.2/32"},
		},
		{
			name:   "expired rule dropped, peer without rules dropped",
			m:      baseMap(peer(2, "100.64.0.2", []cc.Rule{{Ports: []int{22}, ExpiresAt: tp(past)}}, none)),
			rules:  []filter.Rule{},
			routes: []string{},
		},
		{
			name: "expired peer dropped, live peer kept, next = earliest future",
			m: baseMap(
				peer(2, "100.64.0.2", all, all, func(p *cc.NetMapPeer) { p.ExpiresAt = tp(past) }),
				peer(3, "100.64.0.3", all, all, func(p *cc.NetMapPeer) { p.ExpiresAt = tp(soon) }),
			),
			peers:  []wg.Peer{wpeer(3, "100.64.0.3", "")},
			rules:  []filter.Rule{{Src: netip.MustParseAddr("100.64.0.3"), All: true}},
			routes: []string{"100.64.0.3/32"},
			next:   tp(soon),
		},
		{
			name: "self expired: nothing",
			m: func() *cc.NetMap {
				m := baseMap(peer(2, "100.64.0.2", all, all))
				m.Self.ExpiresAt = tp(past)
				return m
			}(),
			rules:  []filter.Rule{},
			routes: []string{},
		},
		{
			name: "next_change_at counts",
			m: func() *cc.NetMap {
				m := baseMap()
				m.NextChangeAt = tp(soon)
				return m
			}(),
			routes: []string{},
			next:   tp(soon),
		},
		{
			name: "endpoints: invalid, unspecified, multicast and in-mesh skipped",
			m: baseMap(peer(2, "100.64.0.2", all, all, func(p *cc.NetMapPeer) {
				p.Endpoints = []string{"x", "0.0.0.0:1", "224.0.0.1:1", "100.64.0.9:51820", "192.0.2.1:0", "[2001:db8::1]:51820"}
			})),
			peers:  []wg.Peer{wpeer(2, "100.64.0.2", "[2001:db8::1]:51820")},
			rules:  []filter.Rule{{Src: netip.MustParseAddr("100.64.0.2"), All: true}},
			routes: []string{"100.64.0.2/32"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := translate(tc.m, tid, now, firstEP)
			if err != nil {
				t.Fatal(err)
			}
			if d.Config.PrivateKey != tid.PrivateKey || d.Config.ListenPort != tid.ListenPort {
				t.Fatal("identity not in config")
			}
			if !reflect.DeepEqual(d.Config.Peers, tc.peers) {
				t.Errorf("peers\n got %+v\nwant %+v", d.Config.Peers, tc.peers)
			}
			if tc.rules == nil {
				tc.rules = []filter.Rule{}
			}
			if !reflect.DeepEqual(d.Rules, tc.rules) {
				t.Errorf("rules\n got %+v\nwant %+v", d.Rules, tc.rules)
			}
			var routes []string
			for _, r := range d.Routes {
				routes = append(routes, r.String())
			}
			if routes == nil {
				routes = []string{}
			}
			if !reflect.DeepEqual(routes, tc.routes) {
				t.Errorf("routes %v, want %v", routes, tc.routes)
			}
			if !reflect.DeepEqual(d.Next, tc.next) {
				t.Errorf("next %v, want %v", d.Next, tc.next)
			}
		})
	}
}

func TestTranslateRejects(t *testing.T) {
	ok := func() *cc.NetMap { return baseMap(peer(2, "100.64.0.2", all, all), peer(3, "100.64.0.3", all, all)) }
	cases := map[string]func(m *cc.NetMap){
		"bad cidr":                func(m *cc.NetMap) { m.Network.CIDR = "nope" },
		"cidr /0":                 func(m *cc.NetMap) { m.Network.CIDR = "0.0.0.0/0" },
		"ipv6 cidr":               func(m *cc.NetMap) { m.Network.CIDR = "fd00::/64" },
		"self other id":           func(m *cc.NetMap) { m.Self.ID = "node_z" },
		"self other key":          func(m *cc.NetMap) { m.Self.PublicKey = b64(key(7)) },
		"self other ip":           func(m *cc.NetMap) { m.Self.IP = "100.64.0.99" },
		"peer has self key":       func(m *cc.NetMap) { m.Peers[0].PublicKey = b64(selfKey) },
		"duplicate key":           func(m *cc.NetMap) { m.Peers[1].PublicKey = m.Peers[0].PublicKey },
		"bad key":                 func(m *cc.NetMap) { m.Peers[0].PublicKey = "short" },
		"peer has self ip":        func(m *cc.NetMap) { m.Peers[0].IP = "100.64.0.1" },
		"duplicate ip":            func(m *cc.NetMap) { m.Peers[1].IP = "100.64.0.2" },
		"peer ip outside":         func(m *cc.NetMap) { m.Peers[0].IP = "10.0.0.2"; m.Peers[0].AllowedIPs = []string{"10.0.0.2/32"} },
		"allowed /0":              func(m *cc.NetMap) { m.Peers[0].AllowedIPs = []string{"0.0.0.0/0"} },
		"allowed /24":             func(m *cc.NetMap) { m.Peers[0].AllowedIPs = []string{"100.64.0.0/24"} },
		"allowed outside cidr":    func(m *cc.NetMap) { m.Peers[0].AllowedIPs = []string{"8.8.8.8/32"} },
		"allowed ipv6":            func(m *cc.NetMap) { m.Peers[0].AllowedIPs = []string{"::/0"} },
		"allowed hijacks self":    func(m *cc.NetMap) { m.Peers[0].AllowedIPs = []string{"100.64.0.1/32"} },
		"allowed hijacks peer":    func(m *cc.NetMap) { m.Peers[1].AllowedIPs = []string{"100.64.0.2/32"} },
		"allowed claimed by next": func(m *cc.NetMap) { m.Peers[0].AllowedIPs = []string{"100.64.0.2/32", "100.64.0.3/32"} },
		"port 0":                  func(m *cc.NetMap) { m.Peers[0].AllowedIn = []cc.Rule{{Ports: []int{0}}} },
		"port too big":            func(m *cc.NetMap) { m.Peers[0].AllowedOut = []cc.Rule{{Ports: []int{65536}}} },
	}
	if _, err := translate(ok(), tid, now, firstEP); err != nil {
		t.Fatalf("base map: %v", err)
	}
	if _, err := translate(nil, tid, now, firstEP); !errors.Is(err, errBadMap) {
		t.Fatal("nil map accepted")
	}
	for name, mod := range cases {
		m := ok()
		mod(m)
		if _, err := translate(m, tid, now, firstEP); !errors.Is(err, errBadMap) {
			t.Errorf("%s: got %v, want rejection", name, err)
		}
	}
}
