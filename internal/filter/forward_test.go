package filter

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"
)

var (
	lanNet  = netip.MustParsePrefix("10.20.0.0/24")
	lanDB   = netip.MustParseAddr("10.20.0.5")
	lanGW   = netip.MustParseAddr("10.20.0.1")
	lanWeb  = netip.MustParseAddr("10.20.0.6")
	inetIP  = netip.MustParseAddr("8.8.8.8")
	ctrlIP  = netip.MustParseAddr("203.0.113.7")
	homeLAN = netip.MustParseAddr("192.168.1.10")
)

// allRoutes, with Exit, is a test router that offers everything: as
// before audit 1.5, the rules alone decide what it forwards.
var allRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

func routerEngine(t *testing.T, c ForwardConfig, rules ...Rule) (*engine, *fakeNow) {
	t.Helper()
	e, clk := newTestEngine(t, rules...)
	c.On = true
	if c.Routes == nil && !c.Exit {
		c.Routes, c.Exit = allRoutes, true
	}
	if err := e.SetForward(c); err != nil {
		t.Fatal(err)
	}
	return e, clk
}

// icmpErr is an ICMP error from src to dst quoting the header and first 8
// bytes of quoted (what a router sends back for "fragmentation needed").
func icmpErr(src, dst netip.Addr, typ uint8, quoted []byte) []byte {
	l4 := make([]byte, 8, 8+28)
	l4[0] = typ
	l4 = append(l4, quoted[:28]...)
	return ip4(src, dst, protoICMP, l4)
}

// Without SetForward a node never forwards, whatever its rules say.
func TestFWNotARouterNeverForwards(t *testing.T) {
	e, _ := newTestEngine(t,
		Rule{Src: peerA, Ports: []uint16{5432}, Dst: lanNet},
		Rule{Src: peerA, All: true, Internet: true},
	)
	for name, p := range map[string][]byte{
		"subnet":   tcp(peerA, lanDB, 40000, 5432, tcpSYN),
		"internet": tcp(peerA, inetIP, 40000, 443, tcpSYN),
		"ping":     icmp(peerA, lanDB, icmpEchoRequest, 1),
	} {
		if e.inbound(p) {
			t.Errorf("%s forwarded by a node that is not a router", name)
		}
	}
	// Nor do the forwarding rules open the node itself.
	if e.inbound(tcp(peerA, self, 40000, 5432, tcpSYN)) {
		t.Error("a Dst rule opened self")
	}
	// And the LAN cannot send into the mesh.
	if e.outbound(tcp(lanDB, peerA, 5432, 40000, tcpSYN|tcpACK)) {
		t.Error("packet from another source left without a flow")
	}
}

func TestFWSubnetTable(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{},
		Rule{Src: peerA, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.20.0.5/32")},
		Rule{Src: peerA, Ports: []uint16{22}},              // to self only
		Rule{Src: peerB, All: true, Dst: lanNet},           // whole LAN
		Rule{Src: other, Ports: []uint16{80}, Dst: lanNet}, // port 80 only
	)
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"granted host:port", tcp(peerA, lanDB, 40000, 5432, tcpSYN), true},
		{"granted host, udp", udp(peerA, lanDB, 40000, 5432), true},
		{"granted host, other port", tcp(peerA, lanDB, 40000, 22, tcpSYN), false},
		{"other host of the LAN", tcp(peerA, lanWeb, 40000, 5432, tcpSYN), false},
		{"self rule does not forward", tcp(peerA, lanDB, 40000, 22, tcpSYN), false},
		{"dst rule does not open self", tcp(peerA, self, 40000, 5432, tcpSYN), false},
		{"self rule still opens self", tcp(peerA, self, 40000, 22, tcpSYN), true},
		{"ping granted host", icmp(peerA, lanDB, icmpEchoRequest, 7), true},
		{"ping other host", icmp(peerA, lanWeb, icmpEchoRequest, 7), false},
		{"icmp unreachable from a peer", icmp(peerA, lanDB, icmpUnreachable, 0), false},
		{"whole LAN, any port", tcp(peerB, lanWeb, 1, 3389, tcpSYN), true},
		{"whole LAN, outside it", tcp(peerB, netip.MustParseAddr("10.20.1.5"), 1, 22, tcpSYN), false},
		{"whole LAN, not Internet", tcp(peerB, inetIP, 1, 443, tcpSYN), false},
		{"port rule on the LAN", tcp(other, lanWeb, 1, 80, tcpSYN), true},
		{"port rule, other port", tcp(other, lanWeb, 1, 81, tcpSYN), false},
		{"unknown source", tcp(netip.MustParseAddr("100.64.0.77"), lanDB, 1, 5432, tcpSYN), false},
		{"mesh transit", tcp(peerB, other, 1, 22, tcpSYN), false},
		{"gre", ip4(peerB, lanDB, 47, make([]byte, 8)), false},
	}
	for _, c := range cases {
		if got := e.inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestFWInternetTable(t *testing.T) {
	rules := []Rule{
		{Src: peerA, All: true, Internet: true},
		{Src: peerB, Ports: []uint16{443}, Internet: true},
	}
	e, _ := routerEngine(t, ForwardConfig{Exclude: []netip.Prefix{netip.PrefixFrom(ctrlIP, 32)}}, rules...)
	lan, _ := routerEngine(t, ForwardConfig{AllowLAN: true}, rules...)
	cases := []struct {
		dst      string
		want     bool // default
		wantLAN  bool // AllowLAN
		viaPeerB bool // peerB:443 too
	}{
		{"8.8.8.8", true, true, true},
		{"1.1.1.1", true, true, true},
		{"203.0.113.7", false, true, false}, // the control (excluded only in e)
		{"10.1.2.3", false, true, false},
		{"172.16.0.1", false, true, false},
		{"172.31.255.255", false, true, false},
		{"172.32.0.1", true, true, true},
		{"192.168.1.10", false, true, false},
		{"169.254.169.254", false, false, false}, // cloud metadata: never
		{"127.0.0.1", false, false, false},
		{"100.64.0.3", false, false, false}, // the mesh: never a transit
		{"100.127.255.254", false, false, false},
		{"0.1.2.3", false, false, false},
		{"224.0.0.251", false, false, false},
		{"239.255.255.250", false, false, false},
		{"255.255.255.255", false, false, false},
		{"240.0.0.1", false, false, false},
	}
	for _, c := range cases {
		dst := netip.MustParseAddr(c.dst)
		if got := e.inbound(tcp(peerA, dst, 40000, 443, tcpSYN)); got != c.want {
			t.Errorf("%s: got %v want %v", c.dst, got, c.want)
		}
		if got := lan.inbound(tcp(peerA, dst, 40001, 443, tcpSYN)); got != c.wantLAN {
			t.Errorf("%s with AllowLAN: got %v want %v", c.dst, got, c.wantLAN)
		}
		if got := e.inbound(tcp(peerB, dst, 40000, 443, tcpSYN)); got != c.viaPeerB {
			t.Errorf("%s from peerB:443: got %v want %v", c.dst, got, c.viaPeerB)
		}
		if e.inbound(tcp(peerB, dst, 40000, 80, tcpSYN)) {
			t.Errorf("%s from peerB:80 forwarded", c.dst)
		}
	}
	// An Internet rule never opens the exit node itself.
	if e.inbound(tcp(peerA, self, 40000, 22, tcpSYN)) {
		t.Error("internet rule opened self")
	}
}

// A forwarding rule never reaches the router's own addresses (its LAN IP
// inside a granted subnet, its public IP as an exit node): the kernel would
// deliver those packets to the router's services, not forward them.
func TestFWNeverToTheRoutersOwnAddresses(t *testing.T) {
	pub := netip.MustParseAddr("198.51.100.4")
	e, _ := routerEngine(t, ForwardConfig{AllowLAN: true, Local: []netip.Prefix{netip.PrefixFrom(lanGW, 32), netip.PrefixFrom(pub, 32)}},
		Rule{Src: peerA, All: true, Dst: lanNet},
		Rule{Src: peerB, All: true, Internet: true},
	)
	for name, p := range map[string][]byte{
		"router's LAN IP by the subnet rule":   tcp(peerA, lanGW, 40000, 22, tcpSYN),
		"router's public IP by internet":       tcp(peerB, pub, 40000, 22, tcpSYN),
		"router's LAN IP by internet AllowLAN": tcp(peerB, lanGW, 40000, 22, tcpSYN),
		"ping the router's LAN IP":             icmp(peerA, lanGW, icmpEchoRequest, 3),
	} {
		if e.inbound(p) {
			t.Errorf("%s: forwarded to the router itself", name)
		}
	}
	if !e.inbound(tcp(peerA, lanDB, 40000, 22, tcpSYN)) || !e.inbound(tcp(peerB, inetIP, 40000, 443, tcpSYN)) {
		t.Fatal("the rest of the LAN / the Internet must still be forwarded")
	}
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes, Local: []netip.Prefix{{}}}); err == nil {
		t.Fatal("invalid local prefix accepted")
	}
}

func TestFWConntrackFullTuple(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{}, Rule{Src: peerA, Ports: []uint16{5432}, Dst: lanNet})
	if !e.inbound(tcp(peerA, lanDB, 40000, 5432, tcpSYN)) {
		t.Fatal("syn dropped")
	}
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"reply", tcp(lanDB, peerA, 5432, 40000, tcpSYN|tcpACK), true},
		{"reply to another peer", tcp(lanDB, peerB, 5432, 40000, tcpSYN|tcpACK), false},
		{"reply to another port", tcp(lanDB, peerA, 5432, 40001, tcpACK), false},
		{"from another port", tcp(lanDB, peerA, 5433, 40000, tcpACK), false},
		{"from another LAN host", tcp(lanWeb, peerA, 5432, 40000, tcpACK), false},
		{"LAN opens a connection", tcp(lanDB, peerA, 6000, 8080, tcpSYN), false},
		{"LAN udp", udp(lanDB, peerA, 53, 5353), false},
		{"LAN ping", icmp(lanDB, peerA, icmpEchoRequest, 3), false},
		{"unsolicited echo reply", icmp(lanDB, peerA, icmpEchoReply, 3), false},
		{"udp reply without flow", udp(lanDB, peerA, 5432, 40000), false},
		{"ipv6", ip6(), false},
	}
	for _, c := range cases {
		if got := e.outbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// The established flow keeps working both ways; self's own traffic
	// is untouched.
	if !e.inbound(tcp(peerA, lanDB, 40000, 5432, tcpACK)) || !e.outbound(tcp(lanDB, peerA, 5432, 40000, tcpACK)) {
		t.Fatal("established forwarded flow dropped")
	}
	if !e.outbound(tcp(self, peerB, 41000, 80, tcpSYN)) {
		t.Fatal("self's outbound dropped")
	}
	// Ping through the router and its reply.
	if !e.inbound(icmp(peerA, lanDB, icmpEchoRequest, 9)) || !e.outbound(icmp(lanDB, peerA, icmpEchoReply, 9)) {
		t.Fatal("forwarded ping or its reply dropped")
	}
	if e.outbound(icmp(lanDB, peerA, icmpEchoReply, 10)) {
		t.Fatal("echo reply with another id let out")
	}
}

func TestFWICMPErrorsOfForwardedFlows(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{}, Rule{Src: peerA, Ports: []uint16{5432}, Dst: lanNet})
	syn := tcp(peerA, lanDB, 40000, 5432, tcpSYN)
	if !e.inbound(syn) {
		t.Fatal("syn dropped")
	}
	// "Fragmentation needed" from the LAN's gateway about the peer's packet.
	if !e.outbound(icmpErr(lanGW, peerA, icmpUnreachable, syn)) {
		t.Fatal("icmp error about a forwarded flow dropped (breaks path MTU discovery)")
	}
	if !e.outbound(icmpErr(lanDB, peerA, icmpTimeExceeded, syn)) {
		t.Fatal("time exceeded about a forwarded flow dropped")
	}
	// About a flow that does not exist, or sent to another peer: dropped.
	if e.outbound(icmpErr(lanGW, peerA, icmpUnreachable, tcp(peerA, lanDB, 40009, 5432, tcpSYN))) {
		t.Fatal("icmp error about an unknown flow let out")
	}
	if e.outbound(icmpErr(lanGW, peerB, icmpUnreachable, syn)) {
		t.Fatal("icmp error sent to another peer let out")
	}
	short := icmpErr(lanGW, peerA, icmpUnreachable, syn)[:20+8+20]
	binary.BigEndian.PutUint16(short[2:4], uint16(len(short)))
	if e.outbound(short) {
		t.Fatal("truncated icmp error let out")
	}
	// Revoked: the errors stop too.
	if err := e.Set(self, nil); err != nil {
		t.Fatal(err)
	}
	if e.outbound(icmpErr(lanGW, peerA, icmpUnreachable, syn)) {
		t.Fatal("icmp error about a revoked flow let out")
	}
}

func TestFWRevocationCutsForwardedFlows(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	e, clk := routerEngine(t, ForwardConfig{},
		Rule{Src: peerA, Ports: []uint16{5432}, Dst: lanNet},
		Rule{Src: peerB, Ports: []uint16{5432}, Dst: lanNet, Expires: t0.Add(time.Minute)},
		Rule{Src: other, All: true, Internet: true},
	)
	open := func(src, dst netip.Addr) {
		t.Helper()
		if !e.inbound(tcp(src, dst, 40000, 5432, tcpSYN)) || !e.outbound(tcp(dst, src, 5432, 40000, tcpSYN|tcpACK)) {
			t.Fatalf("%v → %v not open", src, dst)
		}
	}
	open(peerA, lanDB)
	open(peerB, lanDB)
	open(other, inetIP)

	// Expiry of peerB's rule cuts its flow both ways.
	clk.add(time.Minute)
	if e.inbound(tcp(peerB, lanDB, 40000, 5432, tcpACK)) || e.outbound(tcp(lanDB, peerB, 5432, 40000, tcpACK)) {
		t.Fatal("forwarded flow survived rule expiry")
	}
	if !e.inbound(tcp(peerA, lanDB, 40000, 5432, tcpACK)) {
		t.Fatal("other flow affected by expiry")
	}

	// Removing peerA's rule cuts it; re-granting does not revive the
	// LAN's packets without a new packet from the peer.
	if err := e.Set(self, []Rule{{Src: other, All: true, Internet: true}}); err != nil {
		t.Fatal(err)
	}
	if e.outbound(tcp(lanDB, peerA, 5432, 40000, tcpACK)) || e.inbound(tcp(peerA, lanDB, 40000, 5432, tcpACK)) {
		t.Fatal("forwarded flow survived revocation")
	}
	if err := e.Set(self, []Rule{{Src: peerA, Ports: []uint16{5432}, Dst: lanNet}, {Src: other, All: true, Internet: true}}); err != nil {
		t.Fatal(err)
	}
	if e.outbound(tcp(lanDB, peerA, 5432, 40000, tcpACK)) {
		t.Fatal("LAN revived a cut flow")
	}

	// Narrowing a rule (LAN → one host) cuts flows to the others.
	open(other, inetIP)
	if err := e.Set(self, []Rule{{Src: other, All: true, Dst: netip.MustParsePrefix("10.20.0.6/32")}}); err != nil {
		t.Fatal(err)
	}
	if e.outbound(tcp(inetIP, other, 5432, 40000, tcpACK)) {
		t.Fatal("internet flow survived losing the internet rule")
	}

	// Turning forwarding off cuts everything forwarded at once.
	if !e.inbound(tcp(other, lanWeb, 40000, 22, tcpSYN)) {
		t.Fatal("syn dropped")
	}
	if err := e.SetForward(ForwardConfig{}); err != nil {
		t.Fatal(err)
	}
	if e.inbound(tcp(other, lanWeb, 40000, 22, tcpACK)) || e.outbound(tcp(lanWeb, other, 22, 40000, tcpACK)) {
		t.Fatal("forwarded flow survived SetForward off")
	}
	if e.nflows() != 0 {
		t.Fatalf("%d flows left", e.nflows())
	}
}

// SetForward keeps the rules; Set keeps the forwarding mode.
func TestFWSetForwardAndSetCommute(t *testing.T) {
	e := newEngine(nil)
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		t.Fatal(err)
	}
	if e.inbound(tcp(peerA, lanDB, 1, 5432, tcpSYN)) {
		t.Fatal("forwarded before the first Set")
	}
	if err := e.Set(self, []Rule{{Src: peerA, Ports: []uint16{5432}, Dst: lanNet}}); err != nil {
		t.Fatal(err)
	}
	if !e.inbound(tcp(peerA, lanDB, 1, 5432, tcpSYN)) {
		t.Fatal("Set lost the forwarding mode")
	}
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes, AllowLAN: true}); err != nil {
		t.Fatal(err)
	}
	if !e.inbound(tcp(peerA, lanDB, 2, 5432, tcpSYN)) {
		t.Fatal("SetForward lost the rules")
	}
	if e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{{}}}) == nil {
		t.Fatal("invalid exclusion accepted")
	}
}

func TestFWSetRejectsBadForwardRules(t *testing.T) {
	e, _ := routerEngine(t, ForwardConfig{}, Rule{Src: peerA, Ports: []uint16{5432}, Dst: lanNet})
	bad := []Rule{
		{Src: peerB, All: true, Dst: lanNet, Internet: true},
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("fe80::/64")},   // M6: IPv6 yes, link-local no
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("0.0.0.0/0")},   // covers the mesh
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("100.0.0.0/8")}, // covers the mesh
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("100.64.0.0/24")},
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("127.0.0.0/8")},
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("224.0.0.0/4")},
		{Src: peerB, Dst: lanNet}, // neither All nor ports
	}
	for i, r := range bad {
		if e.Set(self, []Rule{r}) == nil {
			t.Errorf("case %d (%+v) accepted", i, r)
		}
	}
	if !e.inbound(tcp(peerA, lanDB, 1, 5432, tcpSYN)) {
		t.Fatal("old rules not in force after a failed Set")
	}
	// A non-canonical Dst is masked.
	if err := e.Set(self, []Rule{{Src: peerB, All: true, Dst: netip.MustParsePrefix("10.20.0.77/24")}}); err != nil {
		t.Fatal(err)
	}
	if !e.inbound(tcp(peerB, lanDB, 1, 22, tcpSYN)) {
		t.Fatal("masked Dst does not match")
	}
}

func TestFWSetForwardHelper(t *testing.T) {
	_, f := Wrap(&recTUN{}, nil)
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		t.Fatal(err)
	}
	if err := SetForward(notRouter{}, ForwardConfig{On: true, Exit: true, Routes: allRoutes}); !errors.Is(err, ErrNoRouter) {
		t.Fatalf("got %v", err)
	}
}

type notRouter struct{}

func (notRouter) Set(netip.Addr, []Rule) error { return nil }

// Wrap: an allowed forwarded packet reaches the TUN (the kernel routes it),
// a denied one does not.
func TestFWWrapWrite(t *testing.T) {
	rec := &recTUN{}
	d, f := Wrap(rec, nil)
	if err := f.Set(self, []Rule{{Src: peerA, Ports: []uint16{5432}, Dst: lanNet}}); err != nil {
		t.Fatal(err)
	}
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		t.Fatal(err)
	}
	ok, denied := tcp(peerA, lanDB, 1, 5432, tcpSYN), tcp(peerA, lanDB, 1, 22, tcpSYN)
	if n, err := d.Write(withOffset(16, ok, denied), 16); err != nil || n != 2 {
		t.Fatalf("write %d %v", n, err)
	}
	if len(rec.written) != 1 || string(rec.written[0]) != string(ok) {
		t.Fatalf("written %d packets", len(rec.written))
	}
}

func FuzzForward(f *testing.F) {
	syn := tcp(peerA, lanDB, 40000, 5432, tcpSYN)
	f.Add(syn)
	f.Add(tcp(lanDB, peerA, 5432, 40000, tcpACK))
	f.Add(icmpErr(lanGW, peerA, icmpUnreachable, syn))
	f.Add(icmp(peerA, inetIP, icmpEchoRequest, 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, _ := routerEngine(t, ForwardConfig{},
			Rule{Src: peerA, Ports: []uint16{5432}, Dst: lanNet}, Rule{Src: peerB, All: true, Internet: true})
		e.inbound(syn)
		e.inbound(b)
		e.outbound(b)
		e.inbound(b)
	})
}
