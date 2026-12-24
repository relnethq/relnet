package filter

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Audit A5: through an IPv6 exit, the well-known NAT64 prefix is Internet
// only where its embedded IPv4 is, and the local-use NAT64 prefix and 6to4
// never are, in both backends.
func TestAuditA5_NAT64And6to4NotInternet(t *testing.T) {
	ctrl := []netip.Prefix{netip.PrefixFrom(ctrlIP, 32)}
	exit := func(allowLAN bool) *engine {
		e, _ := newEngine6(t, Rule{Src: peerA6, All: true, Internet: true})
		if err := e.SetForward(ForwardConfig{On: true, Exit: true, AllowLAN: allowLAN, Exclude: ctrl}); err != nil {
			t.Fatal(err)
		}
		return e
	}
	e, lan := exit(false), exit(true)
	cases := []struct {
		dst           string
		want, wantLAN bool
	}{
		{"64:ff9b::808:808", true, true},     // 8.8.8.8
		{"64:ff9b::a00:1", false, true},      // 10.0.0.1
		{"64:ff9b::c0a8:101", false, true},   // 192.168.1.1
		{"64:ff9b::a9fe:a9fe", false, false}, // 169.254.169.254
		{"64:ff9b::6440:5", false, false},    // the mesh
		{"64:ff9b::cb00:7107", false, false}, // the control
		{"64:ff9b:1::a00:1", false, false},   // local-use NAT64
		{"2002:c0a8:101::1", false, false},   // 6to4 of 192.168.1.1
		{"2002:808:808::1", false, false},    // 6to4: never
		{"2001:4860:4860::8888", true, true}, // plain IPv6 Internet
	}
	for _, c := range cases {
		d := netip.MustParseAddr(c.dst)
		if got := e.inbound(tcp6(peerA6, d, 1000, 443, tcpSYN)); got != c.want {
			t.Errorf("%s: got %v want %v", c.dst, got, c.want)
		}
		if got := lan.inbound(tcp6(peerA6, d, 1001, 443, tcpSYN)); got != c.wantLAN {
			t.Errorf("AllowLAN %s: got %v want %v", c.dst, got, c.wantLAN)
		}
	}
	got := nftRender("t", "relnet0", nftState{self: Self{V4: self, V6: self6}, fwd: &ForwardConfig{On: true, Exit: true, Exclude: ctrl}}, time.Time{})
	for _, p := range []string{"64:ff9b::a00:0/104", "64:ff9b::c0a8:0/112", "64:ff9b::cb00:7107/128", "64:ff9b:1::/48", "2002::/16"} {
		if !strings.Contains(got, p) {
			t.Errorf("nft not_internet6 lacks %s", p)
		}
	}
}
