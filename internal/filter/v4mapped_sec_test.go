package filter

import (
	"net/netip"
	"testing"
)

// Audit A4: an IPv6 packet with an IPv4-mapped source or destination
// (::ffff:a.b.c.d) never matches an IPv4 rule in the userspace engine, as
// in nft (which only matches IPv4 rules on IPv4 packets and has
// ::ffff:0:0/96 in neverDst6).
func TestAuditA4_V4MappedNeverMatchesIPv4Rules(t *testing.T) {
	router := netip.MustParseAddr("100.64.0.2")
	e, _ := newEngine6(t,
		Rule{Src: router, Ports: []uint16{22}, SrcPrefix: netip.MustParsePrefix("192.168.1.0/24")},
		Rule{Src: peerA6, All: true, Internet: true},
		Rule{Src: peerB6, All: true, Dst: netip.MustParsePrefix("192.168.1.0/24")},
		Rule{Src: peerB6, All: true},
	)
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		t.Fatal(err)
	}
	mapped := func(s string) netip.Addr { return netip.MustParseAddr("::ffff:" + s) }
	cases := []struct {
		name string
		pkt  []byte
	}{
		{"mapped LAN source to self", tcp6(mapped("192.168.1.5"), self6, 40000, 22, tcpSYN)},
		{"mapped Internet destination through the exit", tcp6(peerA6, mapped("8.8.8.8"), 1000, 443, tcpSYN)},
		{"mapped LAN destination through the router", tcp6(peerB6, mapped("192.168.1.5"), 1000, 22, tcpSYN)},
		{"mapped self as destination", tcp6(peerB6, mapped("100.64.0.1"), 1000, 22, tcpSYN)},
	}
	for _, c := range cases {
		if e.inbound(c.pkt) {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// The real IPv6 rule still works.
	if !e.inbound(tcp6(peerB6, self6, 1000, 22, tcpSYN)) {
		t.Fatal("plain IPv6 to self dropped")
	}
	if e.outbound(tcp6(self6, mapped("192.168.1.5"), 22, 40000, tcpSYN|tcpACK)) {
		t.Error("outbound to a mapped address passed")
	}
}
