package filter

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	self  = netip.MustParseAddr("100.64.0.1")
	peerA = netip.MustParseAddr("100.64.0.2")
	peerB = netip.MustParseAddr("100.64.0.3")
	other = netip.MustParseAddr("100.64.0.9")
)

func ip4(src, dst netip.Addr, proto uint8, l4 []byte) []byte {
	b := make([]byte, 20+len(l4))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	copy(b[20:], l4)
	return b
}

func tcp(src, dst netip.Addr, sport, dport uint16, flags uint8) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4[12] = 5 << 4
	l4[13] = flags
	return ip4(src, dst, protoTCP, l4)
}

func udp(src, dst netip.Addr, sport, dport uint16) []byte {
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], 8)
	return ip4(src, dst, protoUDP, l4)
}

func icmp(src, dst netip.Addr, typ uint8, id uint16) []byte {
	l4 := make([]byte, 8)
	l4[0] = typ
	binary.BigEndian.PutUint16(l4[4:6], id)
	return ip4(src, dst, protoICMP, l4)
}

func ip6() []byte {
	b := make([]byte, 60)
	b[0] = 0x60
	return b
}

type fakeNow struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeNow) now() time.Time      { f.mu.Lock(); defer f.mu.Unlock(); return f.t }
func (f *fakeNow) add(d time.Duration) { f.mu.Lock(); f.t = f.t.Add(d); f.mu.Unlock() }

func newTestEngine(t *testing.T, rules ...Rule) (*engine, *fakeNow) {
	t.Helper()
	clk := &fakeNow{t: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	e := newEngine(clk.now)
	if err := e.Set(self, rules); err != nil {
		t.Fatal(err)
	}
	return e, clk
}

func TestInboundTable(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	rules := []Rule{
		{Src: peerA, Ports: []uint16{5432}},
		{Src: peerB, All: true},
		{Src: other, Ports: []uint16{80}, Expires: t0.Add(-time.Second)}, // already expired
	}
	frag := tcp(peerB, self, 1000, 80, tcpSYN)
	binary.BigEndian.PutUint16(frag[6:8], 10) // fragment offset 10
	short := tcp(peerB, self, 1000, 80, tcpSYN)[:30]
	badLen := tcp(peerB, self, 1000, 80, tcpSYN)
	binary.BigEndian.PutUint16(badLen[2:4], 200)

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"tcp allowed port", tcp(peerA, self, 40000, 5432, tcpSYN), true},
		{"tcp denied port", tcp(peerA, self, 40000, 22, tcpSYN), false},
		{"udp allowed port", udp(peerA, self, 40000, 5432), true},
		{"udp denied port", udp(peerA, self, 40000, 53), false},
		{"all: any tcp", tcp(peerB, self, 1, 22, tcpSYN), true},
		{"all: any udp", udp(peerB, self, 1, 9999), true},
		{"icmp echo from src with rule", icmp(peerA, self, icmpEchoRequest, 7), true},
		{"icmp echo from src without rule", icmp(other, self, icmpEchoRequest, 7), false},
		{"icmp unreachable", icmp(peerB, self, 3, 0), false},
		{"unsolicited echo reply", icmp(peerB, self, icmpEchoReply, 7), false},
		{"expired rule", tcp(other, self, 1, 80, tcpSYN), false},
		{"unknown src", tcp(netip.MustParseAddr("100.64.0.77"), self, 1, 5432, tcpSYN), false},
		{"not addressed to self", tcp(peerB, other, 1, 22, tcpSYN), false},
		{"ipv6", ip6(), false},
		{"gre", ip4(peerB, self, 47, make([]byte, 8)), false},
		{"non-first fragment", frag, false},
		{"truncated", short, false},
		{"length beyond buffer", badLen, false},
		{"empty", nil, false},
	}
	e, _ := newTestEngine(t, rules...)
	for _, c := range cases {
		if got := e.inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestDefaultDenyBeforeSet(t *testing.T) {
	e := newEngine(nil)
	if e.inbound(tcp(peerA, self, 1, 22, tcpSYN)) {
		t.Fatal("inbound allowed before Set")
	}
}

func TestConntrackReplies(t *testing.T) {
	e, clk := newTestEngine(t) // no rules at all: only replies may come in
	// TCP: SYN out, SYN-ACK in.
	if !e.outbound(tcp(self, peerA, 40000, 443, tcpSYN)) {
		t.Fatal("outbound dropped")
	}
	if !e.inbound(tcp(peerA, self, 443, 40000, tcpSYN|tcpACK)) {
		t.Fatal("tcp reply dropped")
	}
	if e.inbound(tcp(peerA, self, 443, 40001, tcpSYN|tcpACK)) {
		t.Fatal("reply to another port allowed")
	}
	if e.inbound(tcp(peerB, self, 443, 40000, tcpSYN|tcpACK)) {
		t.Fatal("reply from another host allowed")
	}
	// UDP request/response.
	e.outbound(udp(self, peerA, 5353, 53))
	if !e.inbound(udp(peerA, self, 53, 5353)) {
		t.Fatal("udp reply dropped")
	}
	// Ping.
	e.outbound(icmp(self, peerA, icmpEchoRequest, 99))
	if !e.inbound(icmp(peerA, self, icmpEchoReply, 99)) {
		t.Fatal("echo reply dropped")
	}
	if e.inbound(icmp(peerA, self, icmpEchoReply, 100)) {
		t.Fatal("echo reply with other id allowed")
	}
	// IPv6 never goes out.
	if e.outbound(ip6()) {
		t.Fatal("ipv6 outbound allowed")
	}

	// Timeouts: ICMP 10s, UDP 60s, TCP 1h.
	clk.add(11 * time.Second)
	if e.inbound(icmp(peerA, self, icmpEchoReply, 99)) {
		t.Fatal("icmp flow outlived 10s")
	}
	if !e.inbound(udp(peerA, self, 53, 5353)) { // refreshed: 60s from now
		t.Fatal("udp flow died early")
	}
	clk.add(61 * time.Second)
	if e.inbound(udp(peerA, self, 53, 5353)) {
		t.Fatal("udp flow outlived 60s")
	}
	if !e.inbound(tcp(peerA, self, 443, 40000, tcpACK)) {
		t.Fatal("tcp flow died early")
	}
	// FIN shortens the TCP flow to 30s.
	e.outbound(tcp(self, peerA, 40000, 443, tcpFIN|tcpACK))
	clk.add(31 * time.Second)
	if e.inbound(tcp(peerA, self, 443, 40000, tcpACK)) {
		t.Fatal("closing tcp flow outlived 30s")
	}
	e.outbound(tcp(self, peerA, 40002, 443, tcpSYN))
	clk.add(59 * time.Minute)
	if !e.inbound(tcp(peerA, self, 443, 40002, tcpACK)) {
		t.Fatal("tcp flow died before 1h")
	}
	clk.add(61 * time.Minute)
	if e.inbound(tcp(peerA, self, 443, 40002, tcpACK)) {
		t.Fatal("tcp flow outlived 1h of silence")
	}
}

func TestOutboundNonSYNDoesNotOpenFlow(t *testing.T) {
	e, _ := newTestEngine(t)
	// A stray ACK going out (e.g. self replying on a cut connection) must
	// not make the peer's packets look like replies.
	if !e.outbound(tcp(self, peerA, 5432, 40000, tcpACK)) {
		t.Fatal("outbound must be allowed")
	}
	if e.inbound(tcp(peerA, self, 40000, 5432, tcpACK)) {
		t.Fatal("non-SYN outbound opened a flow")
	}
}

func TestRuleExpiryCutsOpenConnection(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	e, clk := newTestEngine(t, Rule{Src: peerA, Ports: []uint16{5432}, Expires: t0.Add(time.Minute)})
	if !e.inbound(tcp(peerA, self, 40000, 5432, tcpSYN)) {
		t.Fatal("syn dropped")
	}
	e.outbound(tcp(self, peerA, 5432, 40000, tcpSYN|tcpACK))
	if !e.inbound(tcp(peerA, self, 40000, 5432, tcpACK)) {
		t.Fatal("ack dropped")
	}
	clk.add(time.Minute)
	if e.inbound(tcp(peerA, self, 40000, 5432, tcpACK)) {
		t.Fatal("open connection survived rule expiry")
	}
	if e.inbound(icmp(peerA, self, icmpEchoRequest, 1)) {
		t.Fatal("ping allowed after expiry")
	}
	// self keeps answering on the dead connection: still blocked.
	e.outbound(tcp(self, peerA, 5432, 40000, tcpACK))
	if e.inbound(tcp(peerA, self, 40000, 5432, tcpACK)) {
		t.Fatal("self's reply revived the connection")
	}
}

func TestSetRemovesRuleCutsOpenConnections(t *testing.T) {
	e, _ := newTestEngine(t, Rule{Src: peerA, All: true}, Rule{Src: peerB, All: true})
	if !e.inbound(udp(peerA, self, 40000, 51000)) || !e.inbound(tcp(peerA, self, 40000, 22, tcpSYN)) {
		t.Fatal("initial traffic dropped")
	}
	e.outbound(udp(self, peerA, 51000, 40000)) // self answers the UDP flow
	// self also opened a flow towards peerA itself.
	e.outbound(tcp(self, peerA, 41000, 80, tcpSYN))

	if err := e.Set(self, []Rule{{Src: peerB, All: true}}); err != nil {
		t.Fatal(err)
	}
	if e.inbound(udp(peerA, self, 40000, 51000)) {
		t.Fatal("peer-initiated udp flow survived revocation")
	}
	e.outbound(udp(self, peerA, 51000, 40000))
	if e.inbound(udp(peerA, self, 40000, 51000)) {
		t.Fatal("self's udp answer turned a revoked flow into a reply")
	}
	if e.inbound(tcp(peerA, self, 40000, 22, tcpACK)) {
		t.Fatal("peer-initiated tcp flow survived revocation")
	}
	if !e.inbound(tcp(peerA, self, 80, 41000, tcpSYN|tcpACK)) {
		t.Fatal("self-initiated flow must keep working")
	}
	if !e.inbound(udp(peerB, self, 1, 2)) {
		t.Fatal("other peer affected")
	}
	// Re-grant restores access.
	if err := e.Set(self, []Rule{{Src: peerA, Ports: []uint16{51000}}}); err != nil {
		t.Fatal(err)
	}
	if !e.inbound(udp(peerA, self, 40000, 51000)) {
		t.Fatal("re-granted flow dropped")
	}
}

func TestSetRejectsBadRulesAndKeepsOld(t *testing.T) {
	e, _ := newTestEngine(t, Rule{Src: peerA, Ports: []uint16{5432}})
	bad := [][]Rule{
		{{Src: netip.Addr{}, All: true}},
		{{Src: netip.MustParseAddr("::ffff:100.64.0.5"), All: true}}, // M6: IPv6 yes, IPv4-mapped no
		{{Src: self, All: true}},
		{{Src: peerB}},
		{{Src: peerB, Ports: []uint16{0}}},
	}
	for i, rs := range bad {
		if e.Set(self, rs) == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if e.Set(netip.MustParseAddr("fd00::1"), nil) == nil || e.Set(netip.Addr{}, nil) == nil {
		t.Error("bad self accepted")
	}
	if !e.inbound(tcp(peerA, self, 1, 5432, tcpSYN)) {
		t.Fatal("old rules not in force after failed Set")
	}
}

func TestNewSelfFlushesConntrack(t *testing.T) {
	e, _ := newTestEngine(t)
	e.outbound(udp(self, peerA, 1, 2))
	if err := e.Set(netip.MustParseAddr("100.64.0.50"), nil); err != nil {
		t.Fatal(err)
	}
	if err := e.Set(self, nil); err != nil {
		t.Fatal(err)
	}
	if e.inbound(udp(peerA, self, 2, 1)) {
		t.Fatal("flow survived identity change")
	}
}

func TestConntrackLimit(t *testing.T) {
	e, clk := newTestEngine(t)
	e.maxFlows = 4
	for p := uint16(1); p <= 6; p++ {
		e.outbound(udp(self, peerA, p, 53))
	}
	if e.nflows() != 4 {
		t.Fatalf("table has %d flows", e.nflows())
	}
	if e.inbound(udp(peerA, self, 53, 6)) {
		t.Fatal("untracked flow allowed")
	}
	clk.add(2 * time.Minute) // all expire; GC makes room
	e.outbound(udp(self, peerA, 7, 53))
	if !e.inbound(udp(peerA, self, 53, 7)) {
		t.Fatal("new flow not tracked after GC")
	}
}

func TestSetConcurrentWithTraffic(t *testing.T) {
	e, _ := newTestEngine(t, Rule{Src: peerA, All: true})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := uint16(0); ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				e.inbound(tcp(peerA, self, i, 22, tcpSYN))
				e.outbound(udp(self, peerB, i, 53))
			}
		}()
	}
	for i := range 200 {
		rs := []Rule{{Src: peerA, Ports: []uint16{uint16(i + 1)}}}
		if err := e.Set(self, rs); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func FuzzInbound(f *testing.F) {
	f.Add(tcp(peerA, self, 1, 5432, tcpSYN))
	f.Add(udp(peerA, self, 1, 53))
	f.Add(icmp(peerA, self, icmpEchoRequest, 1))
	f.Add(ip6())
	f.Add([]byte{0x4f})
	f.Fuzz(func(t *testing.T, b []byte) {
		e, _ := newTestEngine(t, Rule{Src: peerA, Ports: []uint16{5432}}, Rule{Src: peerB, All: true})
		e.inbound(b)
		e.outbound(b)
		e.inbound(b)
	})
}

func BenchmarkInboundEstablished(b *testing.B) {
	e := newEngine(nil)
	if err := e.Set(self, []Rule{{Src: peerA, Ports: []uint16{5432}}}); err != nil {
		b.Fatal(err)
	}
	syn := tcp(peerA, self, 40000, 5432, tcpSYN)
	ack := tcp(peerA, self, 40000, 5432, tcpACK)
	e.inbound(syn)
	b.ReportAllocs()
	for b.Loop() {
		if !e.inbound(ack) {
			b.Fatal("dropped")
		}
	}
}

func BenchmarkOutboundReplyPath(b *testing.B) {
	e := newEngine(nil)
	if err := e.Set(self, nil); err != nil {
		b.Fatal(err)
	}
	out := tcp(self, peerA, 40000, 443, tcpSYN)
	in := tcp(peerA, self, 443, 40000, tcpACK)
	b.ReportAllocs()
	for b.Loop() {
		e.outbound(out)
		e.inbound(in)
	}
}
