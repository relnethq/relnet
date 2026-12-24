package filter

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Audit 1.5 (A2): a subnet router forwards only to what its owner offers,
// whatever the (partly trusted) control puts in the rules: no Internet
// without -advertise-exit-node, no destination outside -advertise-routes,
// and never to the control server.
func TestAudit15_RouterForwardsOnlyWhatItOffers(t *testing.T) {
	rules := []Rule{
		{Src: peerA, All: true, Internet: true},
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("172.16.0.0/12")}, // not offered
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("10.0.0.0/8")},    // wider than offered
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("203.0.113.0/24")},
	}
	offered := []netip.Prefix{lanNet, netip.MustParsePrefix("203.0.113.0/24")}
	ctrl := []netip.Prefix{netip.PrefixFrom(ctrlIP, 32)}
	router, _ := routerEngine(t, ForwardConfig{Routes: offered, Exclude: ctrl}, rules...)
	exit, _ := routerEngine(t, ForwardConfig{Routes: offered, Exclude: ctrl, Exit: true}, rules...)
	cases := []struct {
		name         string
		pkt          []byte
		router, exit bool
	}{
		{"internet rule on a router that is no exit", tcp(peerA, inetIP, 1, 443, tcpSYN), false, true},
		{"dst outside the advertised routes", tcp(peerB, netip.MustParseAddr("172.16.5.5"), 1, 22, tcpSYN), false, false},
		{"wider dst: the offered part", tcp(peerB, lanDB, 1, 22, tcpSYN), true, true},
		{"wider dst: the rest", tcp(peerB, netip.MustParseAddr("10.30.0.5"), 1, 22, tcpSYN), false, false},
		{"offered public route", tcp(peerB, netip.MustParseAddr("203.0.113.9"), 1, 22, tcpSYN), true, true},
		{"the control inside an offered route", tcp(peerB, ctrlIP, 1, 443, tcpSYN), false, false},
	}
	for _, c := range cases {
		if got := router.inbound(c.pkt); got != c.router {
			t.Errorf("router: %s: got %v want %v", c.name, got, c.router)
		}
		if got := exit.inbound(c.pkt); got != c.exit {
			t.Errorf("exit: %s: got %v want %v", c.name, got, c.exit)
		}
	}

	// nft renders the same decisions: the clipped sets, and the control
	// dropped before any accept.
	got := nftScript("relnet_relnet0", "relnet0", netip.MustParseAddr("100.64.0.1"), rules,
		&ForwardConfig{On: true, Routes: offered, Exclude: ctrl}, time.Unix(0, 0))
	if strings.Contains(got, "172.16.0.0/12 }") || strings.Contains(got, ". 10.0.0.0/8") {
		t.Errorf("nft forwards outside the routes:\n%s", got)
	}
	if !strings.Contains(got, "100.64.0.3 . 10.20.0.0/24") || !strings.Contains(got, "100.64.0.3 . 203.0.113.0/24") {
		t.Errorf("nft lost the offered part:\n%s", got)
	}
	if i := strings.Index(got, "set internet_all"); i < 0 || strings.Contains(got[i:strings.Index(got[i:], "}")+i], "elements") {
		t.Errorf("nft internet rule on a router that is no exit:\n%s", got)
	}
	if d, a := strings.Index(got, "ip daddr { 203.0.113.7/32 } drop"), strings.Index(got, "@fwd_all accept"); d < 0 || d > a {
		t.Errorf("nft: control not dropped before the forward accepts:\n%s", got)
	}
}

// The 4via6 image of the routes: only the router's own site, and inside
// it only its IPv4 routes.
func TestAudit15_ClipViaToRoutes(t *testing.T) {
	via := netip.MustParsePrefix("fd52:4c4e:6574:2:0:8::/96") // site 8
	c := &ForwardConfig{On: true, Routes: []netip.Prefix{lanNet}}
	in := []Rule{
		{Src: peerA, All: true, Dst: via}, // the whole site
		{Src: peerA, All: true, Dst: netip.MustParsePrefix("fd52:4c4e:6574:2:0:8:a14:5/128")},  // 10.20.0.5
		{Src: peerA, All: true, Dst: netip.MustParsePrefix("fd52:4c4e:6574:2:0:8:ac10:5/128")}, // 172.16.0.5
		{Src: peerA, Ports: []uint16{22}}, // to self: kept
	}
	var got []netip.Prefix
	for _, r := range clipForward(in, c, via) {
		got = append(got, r.Dst)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("fd52:4c4e:6574:2:0:8:a14:0/120"),
		netip.MustParsePrefix("fd52:4c4e:6574:2:0:8:a14:5/128"),
		{},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("clipped dsts %v, want %v", got, want)
	}
}
