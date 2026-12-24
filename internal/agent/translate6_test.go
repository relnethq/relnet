package agent

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
)

// M6 stream V2: translate with IPv6 (dual stack).

const v6net = "fd8a:1b2c:3d4e:7::/64"

// v6 is the mesh IPv6 of IPv4 ip4 inside v6net (Q11).
func v6(ip4 string) string {
	a, b := netip.MustParsePrefix(v6net).Addr().As16(), netip.MustParseAddr(ip4).As4()
	copy(a[12:], b[:])
	return netip.AddrFrom16(a).String()
}

// v6Map is baseMap with IPv6 on and self's address.
func v6Map(peers ...cc.NetMapPeer) *cc.NetMap {
	m := baseMap(peers...)
	m.Network.IPv6 = &cc.NetworkIPv6{Enabled: true, Prefix: new(v6net)}
	m.Self.IP6 = new(v6("100.64.0.1"))
	return m
}

// withIP6 gives the peer its address and /128 (as the control does).
func withIP6(p *cc.NetMapPeer) {
	a := v6(p.IP)
	p.IP6 = &a
	p.AllowedIPs = append([]string{p.AllowedIPs[0], a + "/128"}, p.AllowedIPs[1:]...)
}

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestV6_TranslateDualStack(t *testing.T) {
	p2, p3 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.3")
	p2v6 := netip.MustParseAddr(v6("100.64.0.2"))
	m := v6Map(
		peer(2, "100.64.0.2", pg5432, none, withIP6),
		peer(3, "100.64.0.3", all, all), // M5.1 peer: IPv4 only
	)
	d, err := translate(m, tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if d.Self6 != netip.MustParsePrefix(v6("100.64.0.1")+"/128") || d.Net6 != netip.MustParsePrefix(v6net) {
		t.Fatalf("self6 %v net6 %v", d.Self6, d.Net6)
	}
	if got := d.Config.Peers[0].AllowedIPs; !reflect.DeepEqual(got, pfx("100.64.0.2/32", v6("100.64.0.2")+"/128")) {
		t.Fatalf("p2 allowed %v", got)
	}
	if got := d.Config.Peers[1].AllowedIPs; !reflect.DeepEqual(got, pfx("100.64.0.3/32")) {
		t.Fatalf("p3 allowed %v", got)
	}
	want := []filter.Rule{
		{Src: p2, Ports: []uint16{5432}},
		{Src: p2v6, Ports: []uint16{5432}},
		{Src: p3, All: true},
	}
	if !reflect.DeepEqual(d.Rules, want) {
		t.Fatalf("rules\n got %+v\nwant %+v", d.Rules, want)
	}
	if !reflect.DeepEqual(d.Routes, pfx("100.64.0.2/32", v6("100.64.0.2")+"/128", "100.64.0.3/32")) {
		t.Fatalf("routes %v", d.Routes)
	}
}

// A network without IPv6 (or an M5.1 map) gives exactly what it gave
// before: Network.ipv6 present but off changes nothing.
func TestV6_TranslateOffUnchanged(t *testing.T) {
	plain := baseMap(peer(2, "100.64.0.2", all, all, withRoutes("10.20.0.0/24")), peer(3, "100.64.0.3", pg5432, none))
	off := baseMap(peer(2, "100.64.0.2", all, all, withRoutes("10.20.0.0/24")), peer(3, "100.64.0.3", pg5432, none))
	off.Network.IPv6 = &cc.NetworkIPv6{Enabled: false}
	id := tid
	id.AcceptRoutes = true
	a, err := translate(plain, id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	b, err := translate(off, id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) || a.Self6.IsValid() || a.Net6.IsValid() || a.Exit6 {
		t.Fatalf("off changed the translation:\n%+v\n%+v", a, b)
	}
}

// Rules with a dst: each family's source only reaches dsts of its family;
// Internet goes for both.
func TestV6_TranslateRulesPerFamily(t *testing.T) {
	rules := []cc.Rule{{All: true, Dst: []string{"10.20.0.0/24", "fd00:20::/64"}}, {Ports: []int{443}, Internet: true}}
	d, err := translate(v6Map(peer(2, "100.64.0.2", rules, none, withIP6)), tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	s4, s6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr(v6("100.64.0.2"))
	want := []filter.Rule{
		{Src: s4, All: true, Dst: netip.MustParsePrefix("10.20.0.0/24")},
		{Src: s6, All: true, Dst: netip.MustParsePrefix("fd00:20::/64")},
		{Src: s4, Ports: []uint16{443}, Internet: true},
		{Src: s6, Ports: []uint16{443}, Internet: true},
	}
	if !reflect.DeepEqual(d.Rules, want) {
		t.Fatalf("rules\n got %+v\nwant %+v", d.Rules, want)
	}
	// A peer without IPv6: the IPv6 dst has no source, so no rule.
	d, err = translate(v6Map(peer(2, "100.64.0.2", rules, none)), tid, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(d.Rules, func(r filter.Rule) bool { return r.Src.Is6() || (r.Dst.IsValid() && r.Dst.Addr().Is6()) }) {
		t.Fatalf("IPv6 rule without an IPv6 peer: %+v", d.Rules)
	}
}

// IPv6 subnet routes: accepted only with an IPv6 mesh address of our own
// and never over a connected IPv6 network.
func TestV6_TranslateRoutes(t *testing.T) {
	id := tid
	id.AcceptRoutes = true
	mk := func(six bool) *cc.NetMap {
		mods := []func(*cc.NetMapPeer){withRoutes("10.20.0.0/24", "fd00:20::/64", "2001:db8:5::/48")}
		if six {
			mods = append(mods, withIP6)
			return v6Map(peer(2, "100.64.0.2", all, all, mods...))
		}
		return baseMap(peer(2, "100.64.0.2", all, all, mods...))
	}
	d, err := translate(mk(true), id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.Accepted, pfx("10.20.0.0/24", "fd00:20::/64", "2001:db8:5::/48")) {
		t.Fatalf("accepted %v", d.Accepted)
	}
	id.Connected6 = pfx("2001:db8:5:1::/64")
	if d, _ = translate(mk(true), id, now, firstEP); !reflect.DeepEqual(d.Skipped, pfx("2001:db8:5::/48")) {
		t.Fatalf("skipped %v", d.Skipped)
	}
	id.Connected6 = nil
	d, err = translate(mk(false), id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.Accepted, pfx("10.20.0.0/24")) {
		t.Fatalf("no self ip6, accepted %v", d.Accepted)
	}
}

// Exit node with exit_node_v6: ::/0 on the exit peer (never in Routes),
// only with our own IPv6.
func TestV6_TranslateExit6(t *testing.T) {
	exitMod := func(p *cc.NetMapPeer) { p.ExitNode, p.ExitNodeV6 = true, true }
	id := tid
	id.ExitNode = key(2)
	d, err := translate(v6Map(peer(2, "100.64.0.2", all, all, withIP6, exitMod)), id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Exit || !d.Exit6 || !slices.Contains(d.Config.Peers[0].AllowedIPs, exitPrefix6) || slices.Contains(d.Routes, exitPrefix6) {
		t.Fatalf("exit6: %+v routes %v", d.Config.Peers[0], d.Routes)
	}
	// Not the chosen exit: nothing.
	d, _ = translate(v6Map(peer(2, "100.64.0.2", all, all, withIP6, exitMod)), tid, now, firstEP)
	if d.Exit6 || slices.Contains(d.Config.Peers[0].AllowedIPs, exitPrefix6) {
		t.Fatal("::/0 on an exit not in use")
	}
	// No IPv6 of our own (network off): IPv4 exit only.
	d, err = translate(baseMap(peer(2, "100.64.0.2", all, all, exitMod)), id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Exit || d.Exit6 || slices.Contains(d.Config.Peers[0].AllowedIPs, exitPrefix6) {
		t.Fatalf("exit without self ip6: %+v", d)
	}
}

func TestV6_TranslateRejects(t *testing.T) {
	ok := func() *cc.NetMap {
		return v6Map(peer(2, "100.64.0.2", all, all, withIP6), peer(3, "100.64.0.3", all, all, withIP6))
	}
	setPrefix := func(s string) func(*cc.NetMap) {
		return func(m *cc.NetMap) { m.Network.IPv6.Prefix = &s }
	}
	cases := map[string]func(*cc.NetMap){
		"enabled without prefix":    func(m *cc.NetMap) { m.Network.IPv6.Prefix = nil },
		"prefix /48":                setPrefix("fd8a:1b2c:3d4e::/48"),
		"prefix not masked":         setPrefix("fd8a:1b2c:3d4e:7::1/64"),
		"prefix global":             setPrefix("2001:db8:1::/64"),
		"prefix in pathbind's":      setPrefix("fd52:4c4e:6574:1::/64"),
		"prefix ipv4":               setPrefix("10.0.0.0/8"),
		"self ip6 not embedded":     func(m *cc.NetMap) { m.Self.IP6 = new(v6("100.64.0.9")) },
		"self ip6 garbage":          func(m *cc.NetMap) { m.Self.IP6 = new("nope") },
		"self ip6, network off":     func(m *cc.NetMap) { m.Network.IPv6 = &cc.NetworkIPv6{} },
		"peer ip6 not embedded":     func(m *cc.NetMap) { m.Peers[0].IP6 = new(v6("100.64.0.3")) },
		"peer ip6 without self ip6": func(m *cc.NetMap) { m.Self.IP6 = nil },
		"peer /128 of another":      func(m *cc.NetMap) { m.Peers[0].AllowedIPs = append(m.Peers[0].AllowedIPs, v6("100.64.0.3")+"/128") },
		"peer /128 without ip6":     func(m *cc.NetMap) { m.Peers[0].IP6 = nil },
		"route inside the mesh /64": func(m *cc.NetMap) { withRoutes("fd8a:1b2c:3d4e:7::/80")(&m.Peers[0]) },
		"route over pathbind":       func(m *cc.NetMap) { withRoutes("fd52:4c4e:6574::/48")(&m.Peers[0]) },
		"route ::/0":                func(m *cc.NetMap) { withRoutes("::/0")(&m.Peers[0]) },
		"route multicast":           func(m *cc.NetMap) { withRoutes("ff05::/16")(&m.Peers[0]) },
		"route v4-mapped":           func(m *cc.NetMap) { withRoutes("::ffff:10.0.0.0/104")(&m.Peers[0]) },
		"dst ipv6 not canonical":    func(m *cc.NetMap) { m.Peers[0].AllowedIn = []cc.Rule{{All: true, Dst: []string{"fd00:20::1/64"}}} },
		"dst ipv6 link-local":       func(m *cc.NetMap) { m.Peers[0].AllowedIn = []cc.Rule{{All: true, Dst: []string{"fe80::/64"}}} },
		"dst ipv6 inside the mesh /64": func(m *cc.NetMap) {
			m.Peers[0].AllowedIn = []cc.Rule{{All: true, Dst: []string{v6("100.64.0.1") + "/128"}}}
		},
	}
	if _, err := translate(ok(), tid, now, firstEP); err != nil {
		t.Fatalf("base map: %v", err)
	}
	for name, mod := range cases {
		m := ok()
		mod(m)
		if _, err := translate(m, tid, now, firstEP); !errors.Is(err, errBadMap) {
			t.Errorf("%s: got %v, want rejection", name, err)
		}
	}
}
