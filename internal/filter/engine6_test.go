package filter

// M6 F3: IPv6 in the userspace engine (docs/PROTOCOL-M6.md §7).

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	self6  = netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:1")
	peerA6 = netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:2")
	peerB6 = netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:3")
	inet6  = netip.MustParseAddr("2001:4860:4860::8888")
	lan6   = netip.MustParseAddr("fd00:20::5")
)

// ext6 is an extension header: its type and the 8-byte header (next
// header filled in by ip6).
type ext6 struct {
	typ  uint8
	body []byte
}

func ip6pkt(src, dst netip.Addr, proto uint8, l4 []byte, exts ...ext6) []byte {
	var payload []byte
	for i, e := range exts {
		next := proto
		if i+1 < len(exts) {
			next = exts[i+1].typ
		}
		h := append([]byte(nil), e.body...)
		h[0] = next
		payload = append(payload, h...)
	}
	payload = append(payload, l4...)
	b := make([]byte, 40, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6] = proto
	if len(exts) > 0 {
		b[6] = exts[0].typ
	}
	b[7] = 64
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	return append(b, payload...)
}

func tcp6(src, dst netip.Addr, sport, dport uint16, flags uint8, exts ...ext6) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4[12] = 5 << 4
	l4[13] = flags
	return ip6pkt(src, dst, protoTCP, l4, exts...)
}

func udp6(src, dst netip.Addr, sport, dport uint16) []byte {
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], 8)
	return ip6pkt(src, dst, protoUDP, l4)
}

func icmp6(src, dst netip.Addr, typ uint8, id uint16) []byte {
	l4 := make([]byte, 8)
	l4[0] = typ
	binary.BigEndian.PutUint16(l4[4:6], id)
	return ip6pkt(src, dst, protoICMPv6, l4)
}

// icmp6Err is an ICMPv6 error quoting the first 48 bytes of quoted.
func icmp6Err(src, dst netip.Addr, typ uint8, quoted []byte) []byte {
	l4 := make([]byte, 8, 8+48)
	l4[0] = typ
	l4 = append(l4, quoted[:48]...)
	return ip6pkt(src, dst, protoICMPv6, l4)
}

var (
	hopByHop = ext6{ext6HopByHop, make([]byte, 8)}
	destOpts = ext6{ext6DestOpts, make([]byte, 8)}
	routing0 = ext6{ext6Routing, make([]byte, 8)}                    // segments left 0
	routing1 = ext6{ext6Routing, []byte{0, 0, 0, 1, 0, 0, 0, 0}}     // segments left 1
	fragFst  = ext6{ext6Fragment, []byte{0, 0, 0, 1, 0, 0, 0, 7}}    // offset 0, more fragments
	fragNext = ext6{ext6Fragment, []byte{0, 0, 0x05, 0, 0, 0, 0, 7}} // offset 160
)

func newEngine6(t *testing.T, rules ...Rule) (*engine, *fakeNow) {
	t.Helper()
	e, clk := newTestEngine(t)
	if err := e.SetSelf(Self{V4: self, V6: self6}, rules); err != nil {
		t.Fatal(err)
	}
	return e, clk
}

// Without an IPv6 self (M5.1 node, network without IPv6) every IPv6
// packet is dropped both ways, whatever the rules.
func TestFW6_EngineNoIPv6Self(t *testing.T) {
	e, _ := newTestEngine(t, Rule{Src: peerA6, All: true}, Rule{Src: peerA, All: true})
	for name, p := range map[string][]byte{
		"in tcp":   tcp6(peerA6, self6, 1, 22, tcpSYN),
		"in ping":  icmp6(peerA6, self6, icmp6EchoRequest, 1),
		"out tcp":  tcp6(self6, peerA6, 1, 22, tcpSYN),
		"out ping": icmp6(self6, peerA6, icmp6EchoRequest, 1),
		"garbage":  ip6(),
	} {
		if e.inbound(p) || e.outbound(p) {
			t.Errorf("%s: IPv6 passed without an IPv6 self", name)
		}
	}
	// SetSelf with V6, then Set (= no V6): IPv6 is off again.
	if err := e.SetSelf(Self{V4: self, V6: self6}, []Rule{{Src: peerA6, All: true}}); err != nil {
		t.Fatal(err)
	}
	if !e.inbound(tcp6(peerA6, self6, 1, 22, tcpSYN)) {
		t.Fatal("IPv6 rule not honoured")
	}
	if err := e.Set(self, []Rule{{Src: peerA6, All: true}}); err != nil {
		t.Fatal(err)
	}
	if e.inbound(tcp6(peerA6, self6, 1, 23, tcpSYN)) {
		t.Fatal("IPv6 passed after Set without V6")
	}
}

func TestFW6_EngineInboundTable(t *testing.T) {
	e, _ := newEngine6(t,
		Rule{Src: peerA6, Ports: []uint16{22, 53}},
		Rule{Src: peerA, Ports: []uint16{5432}}, // IPv4 rule: not for peerA6
	)
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"tcp allowed port", tcp6(peerA6, self6, 40000, 22, tcpSYN), true},
		{"udp allowed port", udp6(peerA6, self6, 40000, 53), true},
		{"tcp other port", tcp6(peerA6, self6, 40000, 23, tcpSYN), false},
		{"v4 rule does not cover v6", tcp6(peerA6, self6, 40000, 5432, tcpSYN), false},
		{"echo request", icmp6(peerA6, self6, icmp6EchoRequest, 9), true},
		{"echo request, no rule", icmp6(peerB6, self6, icmp6EchoRequest, 9), false},
		{"echo reply unsolicited", icmp6(peerA6, self6, icmp6EchoReply, 9), false},
		{"NDP neighbour solicitation", icmp6(peerA6, self6, 135, 0), false},
		{"other source", tcp6(peerB6, self6, 40000, 22, tcpSYN), false},
		{"not to self", tcp6(peerA6, peerB6, 40000, 22, tcpSYN), false},
		{"hop-by-hop then tcp", tcp6(peerA6, self6, 40000, 22, tcpSYN, hopByHop), true},
		{"dest opts + routing(0) + tcp", tcp6(peerA6, self6, 40000, 22, tcpSYN, destOpts, routing0), true},
		{"first fragment", tcp6(peerA6, self6, 40000, 22, tcpSYN, fragFst), true},
		{"first fragment, port denied", tcp6(peerA6, self6, 40000, 23, tcpSYN, fragFst), false},
		{"non-first fragment", tcp6(peerA6, self6, 40000, 22, tcpSYN, fragNext), false},
		{"routing header with segments left", tcp6(peerA6, self6, 40000, 22, tcpSYN, routing1), false},
		{"hop-by-hop not first", tcp6(peerA6, self6, 40000, 22, tcpSYN, destOpts, hopByHop), false},
		{"chain too long", tcp6(peerA6, self6, 40000, 22, tcpSYN, destOpts, destOpts, destOpts, destOpts, destOpts, destOpts, destOpts, destOpts, destOpts, destOpts), false},
		{"truncated", tcp6(peerA6, self6, 40000, 22, tcpSYN)[:50], false},
		{"payload length lies", func() []byte { b := tcp6(peerA6, self6, 40000, 22, tcpSYN); b[5] = 200; return b }(), false},
	}
	for _, c := range cases {
		if got := e.inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestFW6_EngineConntrackAndRelated(t *testing.T) {
	e, _ := newEngine6(t)
	// Self opens TCP and a ping to a peer: replies come in, a new
	// connection from it does not.
	syn := tcp6(self6, peerA6, 40000, 443, tcpSYN)
	if !e.outbound(syn) {
		t.Fatal("self's IPv6 not let out")
	}
	if !e.inbound(tcp6(peerA6, self6, 443, 40000, tcpSYN|tcpACK)) {
		t.Fatal("reply dropped")
	}
	if e.inbound(tcp6(peerA6, self6, 443, 40001, tcpSYN)) {
		t.Fatal("unsolicited")
	}
	if !e.outbound(icmp6(self6, peerA6, icmp6EchoRequest, 7)) || !e.inbound(icmp6(peerA6, self6, icmp6EchoReply, 7)) {
		t.Fatal("ping6 reply dropped")
	}
	// Path MTU: packet too big and unreachable about self's flow come in
	// (related); about a flow self never opened, not.
	if !e.inbound(icmp6Err(peerA6, self6, icmp6PacketTooBig, syn)) {
		t.Fatal("packet too big about self's flow dropped")
	}
	if !e.inbound(icmp6Err(peerA6, self6, icmp6Unreachable, syn)) {
		t.Fatal("unreachable about self's flow dropped")
	}
	if e.inbound(icmp6Err(peerA6, self6, icmp6PacketTooBig, tcp6(self6, peerA6, 40009, 443, tcpSYN))) {
		t.Fatal("packet too big about an unknown flow passed")
	}
	if e.inbound(icmp6Err(peerA6, self6, icmp6PacketTooBig, tcp6(peerB6, peerA6, 40000, 443, tcpSYN))) {
		t.Fatal("packet too big about someone else's packet passed")
	}
	// IPv4 too: unreachable about self's flow.
	syn4 := tcp(self, peerA, 40000, 443, tcpSYN)
	e.outbound(syn4)
	if !e.inbound(icmpErr(peerA, self, icmpUnreachable, syn4)) {
		t.Fatal("ICMP unreachable about self's IPv4 flow dropped")
	}
	// Another source than self6 never leaves (not a router).
	if e.outbound(tcp6(peerB6, peerA6, 1, 2, tcpSYN)) {
		t.Fatal("foreign IPv6 source left")
	}
	// A new IPv6 address flushes IPv6 flows only.
	if err := e.SetSelf(Self{V4: self, V6: netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:99")}, nil); err != nil {
		t.Fatal(err)
	}
	for k := range e.flows6 {
		t.Fatalf("IPv6 flow left after the address changed: %+v", k)
	}
	if len(e.flows4) == 0 {
		t.Fatal("IPv4 flows flushed by an IPv6 change")
	}
}

// A removed IPv6 rule cuts an open connection, as in IPv4.
func TestFW6_EngineRevocation(t *testing.T) {
	e, _ := newEngine6(t, Rule{Src: peerA6, Ports: []uint16{22}})
	if !e.inbound(tcp6(peerA6, self6, 40000, 22, tcpSYN)) {
		t.Fatal("syn")
	}
	if err := e.SetSelf(Self{V4: self, V6: self6}, nil); err != nil {
		t.Fatal(err)
	}
	if e.inbound(tcp6(peerA6, self6, 40000, 22, tcpACK)) {
		t.Fatal("open connection survived revocation")
	}
}

func TestFW6_EngineSetSelfErrors(t *testing.T) {
	e, _ := newEngine6(t, Rule{Src: peerA6, Ports: []uint16{22}})
	bad := []Self{
		{V4: self, V6: netip.MustParseAddr("fe80::1")},
		{V4: self, V6: netip.MustParseAddr("ff02::1")},
		{V4: self, V6: netip.MustParseAddr("::ffff:100.64.0.1")},
		{V4: self, V6: self},
		{V6: self6},
	}
	for _, s := range bad {
		if e.SetSelf(s, nil) == nil {
			t.Errorf("self %+v accepted", s)
		}
	}
	for i, r := range []Rule{
		{Src: self6, All: true},
		{Src: netip.MustParseAddr("fe80::1%eth0"), All: true},
		{Src: peerA6, All: true, Dst: netip.MustParsePrefix("fd8a:1b2c:3d4e::/64")}, // the mesh's /48
		{Src: peerA6, All: true, Dst: netip.MustParsePrefix("fd52:4c4e:6574::/64")}, // pathbind
		{Src: peerA6, All: true, Dst: netip.MustParsePrefix("::/0")},
		{Src: peerA6, All: true, FromLAN: true, SrcPrefix: netip.MustParsePrefix("fd00::/64")},
	} {
		if e.SetSelf(Self{V4: self, V6: self6}, []Rule{r}) == nil {
			t.Errorf("rule %d accepted", i)
		}
	}
	if !e.inbound(tcp6(peerA6, self6, 1, 22, tcpSYN)) {
		t.Fatal("old rules lost")
	}
}

// An IPv6 subnet router and exit node (NAT66 is fwd's): forwarding by
// the rules, never to the mesh, link-local, documentation or unique local
// (unless AllowLAN), replies and PTB of forwarded flows back out.
func TestFW6_EngineForward(t *testing.T) {
	e, _ := newEngine6(t,
		Rule{Src: peerA6, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("fd00:20::/64")},
		Rule{Src: peerB6, All: true, Internet: true},
		Rule{Src: peerA, All: true, Internet: true}, // IPv4 rule: not for IPv6
	)
	if e.inbound(tcp6(peerA6, lan6, 1, 5432, tcpSYN)) {
		t.Fatal("forwarded before SetForward")
	}
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{netip.MustParsePrefix("2001:4860:4860::8844/128")}}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"route, granted port", tcp6(peerA6, lan6, 40000, 5432, tcpSYN), true},
		{"route, other port", tcp6(peerA6, lan6, 40000, 22, tcpSYN), false},
		{"route, ping", icmp6(peerA6, lan6, icmp6EchoRequest, 3), true},
		{"internet", tcp6(peerB6, inet6, 40000, 443, tcpSYN), true},
		{"internet ping", icmp6(peerB6, inet6, icmp6EchoRequest, 3), true},
		{"internet: excluded (control)", tcp6(peerB6, netip.MustParseAddr("2001:4860:4860::8844"), 40000, 443, tcpSYN), false},
		{"internet: the mesh", tcp6(peerB6, peerA6, 40000, 443, tcpSYN), false},
		{"internet: unique local", tcp6(peerB6, lan6, 40000, 443, tcpSYN), false},
		{"internet: link-local", tcp6(peerB6, netip.MustParseAddr("fe80::1"), 40000, 443, tcpSYN), false},
		{"internet: documentation", tcp6(peerB6, netip.MustParseAddr("2001:db8::1"), 40000, 443, tcpSYN), false},
		{"internet: multicast", udp6(peerB6, netip.MustParseAddr("ff05::2"), 40000, 443), false},
		{"internet: no IPv6 rule", tcp6(peerA6, inet6, 40000, 443, tcpSYN), false},
	}
	for _, c := range cases {
		if got := e.inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	syn := tcp6(peerB6, inet6, 41000, 443, tcpSYN)
	e.inbound(syn)
	if !e.outbound(tcp6(inet6, peerB6, 443, 41000, tcpSYN|tcpACK)) {
		t.Fatal("reply of a forwarded flow dropped")
	}
	if !e.outbound(icmp6Err(netip.MustParseAddr("2001:4860::1"), peerB6, icmp6PacketTooBig, syn)) {
		t.Fatal("packet too big of a forwarded flow dropped")
	}
	if e.outbound(tcp6(inet6, peerB6, 443, 41001, tcpSYN)) {
		t.Fatal("the Internet opened a connection into the mesh")
	}
	// AllowLAN: unique local too, never the mesh.
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes, AllowLAN: true}); err != nil {
		t.Fatal(err)
	}
	if !e.inbound(tcp6(peerB6, lan6, 40000, 443, tcpSYN)) || e.inbound(tcp6(peerB6, peerA6, 40000, 443, tcpSYN)) {
		t.Fatal("AllowLAN")
	}
}

func FuzzInbound6(f *testing.F) {
	f.Add(tcp6(peerA6, self6, 1, 22, tcpSYN, hopByHop, fragFst))
	f.Add(icmp6Err(peerA6, self6, icmp6PacketTooBig, tcp6(self6, peerA6, 1, 2, tcpSYN)))
	f.Add(udp6(peerA6, self6, 1, 53))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, _ := newEngine6(t, Rule{Src: peerA6, Ports: []uint16{22}}, Rule{Src: peerB6, All: true, Internet: true})
		_ = e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes})
		e.inbound(b)
		e.outbound(b)
		e.inbound(b)
	})
}
