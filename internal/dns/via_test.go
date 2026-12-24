package dns

// 4via6 names (PROTOCOL-M8 "DNS 4via6"): synthetic 4via6 names
// ("192-168-1-10-via-8.<suffix>" → AAAA via64 + 8 + 192.168.1.10, and
// its PTR), Go's resolver and Happy Eyeballs against them, and 10^5
// draws of the via /64 against pathbind's /48 and the network's /64.
//
//	go test ./internal/dns -run TestSpikeSP8 -v

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
	"relnet/internal/via"
)

var (
	spVia64  = netip.MustParsePrefix("fd7a:115c:a1e0:ffff::/64")
	spSuffix = "mesh"
)

var spSynth = ViaZone{Prefix: spVia64, Suffix: spSuffix, Sites: map[uint32]bool{7: true, 8: true}}

// viaAnswer is ViaZone.Answer with the sites 7 and 8.
func viaAnswer(name string, qt dnsmessage.Type, _ map[uint32]bool) (dnsmessage.RCode, netip.Addr, string, bool) {
	return spSynth.Answer(name, qt)
}

// viaServer answers ViaZone over UDP; aMode changes how it answers A:
// "" (NODATA, the prototype), "nxdomain", "drop" (never answers).
type viaServer struct {
	addr    string
	queries atomic.Int64
}

func newViaServer(t *testing.T, aMode string) *viaServer {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	s := &viaServer{addr: pc.LocalAddr().String()}
	if aMode == "nodata" {
		aMode = ""
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.queries.Add(1)
			if b := spRespond(spSynth, buf[:n], aMode); b != nil {
				pc.WriteTo(b, from)
			}
		}
	}()
	return s
}

// spRespond builds the answer to the DNS query q with s (REFUSED outside
// it).
func spRespond(s ViaZone, q []byte, aMode string) []byte {
	var m dnsmessage.Message
	if m.Unpack(q) != nil || len(m.Questions) != 1 {
		return nil
	}
	qq := m.Questions[0]
	if qq.Type == dnsmessage.TypeA && aMode == "drop" {
		return nil
	}
	m.Response, m.Authoritative = true, true
	m.Additionals, m.Answers = nil, nil
	rc, a, ptr, ok := s.Answer(qq.Name.String(), qq.Type)
	if !ok {
		rc = dnsmessage.RCodeRefused
	}
	if qq.Type == dnsmessage.TypeA && aMode == "nxdomain" {
		rc = dnsmessage.RCodeNameError
	}
	m.RCode = rc
	h := dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 5}
	if a.IsValid() {
		h.Type = dnsmessage.TypeAAAA
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
	}
	if ptr != "" {
		if n, err := dnsmessage.NewName(ptr + "."); err == nil {
			h.Type = dnsmessage.TypePTR
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.PTRResource{PTR: n}})
		}
	}
	b, _ := m.Pack()
	return b
}

func (s *viaServer) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", s.addr)
	}}
}

func TestSpikeSP8Names(t *testing.T) {
	// 10^5 random (site, IPv4): name → address → reverse name → back.
	var b [8]byte
	for range 100_000 {
		rand.Read(b[:])
		site := binary.BigEndian.Uint32(b[:4])
		if site == 0 {
			site = 1
		}
		v4 := netip.AddrFrom4([4]byte(b[4:]))
		name := via.Name(site, v4)
		s2, a2, ok := via.ParseName(name)
		if !ok || s2 != site || a2 != v4 {
			t.Fatalf("%s: %v %v %v", name, s2, a2, ok)
		}
		a := via.Addr(spVia64, site, v4)
		r, ok := via.ParseReverse6(via.Reverse6(a))
		if !ok || r != a || via.Reverse6(a) != ReverseName6(a) {
			t.Fatalf("reverse of %v", a)
		}
		s3, a3, ok := via.Split(spVia64, r)
		if !ok || s3 != site || a3 != v4 || !via.SitePrefix(spVia64, site).Contains(a) {
			t.Fatalf("split %v", r)
		}
	}
	if got := via.Addr(spVia64, 8, netip.MustParseAddr("192.168.1.10")).String(); got != "fd7a:115c:a1e0:ffff:0:8:c0a8:10a" {
		t.Fatalf("example address %s", got)
	}
	for _, bad := range []string{"192-168-1-10-via-0", "192-168-1-10-via-08", "192-168-01-10-via-8", "192-168-1-256-via-8",
		"192-168-1-via-8", "192-168-1-10-11-via-8", "192-168-1-10-via-4294967296", "192-168-1-10-via-", "-168-1-10-via-8",
		"192-168-1-10-via--8", "192-168-1-10-via-+8", "192-168-1-10-VIA-8x", "a-b-c-d-via-8", "192.168.1.10-via-8"} {
		if _, _, ok := via.ParseName(bad); ok {
			t.Fatalf("%q parsed", bad)
		}
	}
}

// TestSpikeSP8Resolve: AAAA, A (NODATA), PTR, unknown site, and Go's
// resolver (what net.Dialer's Happy Eyeballs runs first) with each way
// of answering A.
func TestSpikeSP8Resolve(t *testing.T) {
	sites := map[uint32]bool{7: true, 8: true}
	want := netip.MustParseAddr("fd7a:115c:a1e0:ffff:0:8:c0a8:10a")
	if rc, a, _, ok := viaAnswer("192-168-1-10-via-8.mesh.", dnsmessage.TypeAAAA, sites); !ok || rc != 0 || a != want {
		t.Fatalf("AAAA %v %v %v", rc, a, ok)
	}
	if rc, a, _, ok := viaAnswer("192-168-1-10-VIA-8.MESH", dnsmessage.TypeA, sites); !ok || rc != 0 || a.IsValid() {
		t.Fatalf("A: want NODATA, got %v %v %v", rc, a, ok)
	}
	if rc, _, _, ok := viaAnswer("192-168-1-10-via-9.mesh", dnsmessage.TypeAAAA, sites); !ok || rc != dnsmessage.RCodeNameError {
		t.Fatalf("unknown site: %v %v", rc, ok)
	}
	if _, _, ptr, ok := viaAnswer(via.Reverse6(want)+".", dnsmessage.TypePTR, sites); !ok || ptr != "192-168-1-10-via-8.mesh" {
		t.Fatalf("PTR %q %v", ptr, ok)
	}
	if rc, _, _, ok := viaAnswer(via.Reverse6(via.Addr(spVia64, 9, netip.MustParseAddr("10.0.0.1"))), dnsmessage.TypePTR, sites); !ok || rc != dnsmessage.RCodeNameError {
		t.Fatalf("PTR unknown site: %v %v", rc, ok)
	}
	if _, _, _, ok := viaAnswer("db.mesh", dnsmessage.TypeAAAA, sites); ok {
		t.Fatal("db.mesh taken as a via name")
	}

	for _, mode := range []string{"nodata", "nxdomain", "drop"} {
		s := newViaServer(t, mode)
		r := s.resolver()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		start := time.Now()
		addrs, err := r.LookupNetIP(ctx, "ip", "192-168-1-10-via-8.mesh")
		took := time.Since(start)
		cancel()
		t.Logf("SP8 Go resolver, A answered %-8s: %v %v in %v (%d queries)", mode, addrs, err, took.Round(time.Millisecond), s.queries.Load())
		switch mode {
		case "nodata":
			if err != nil || len(addrs) != 1 || addrs[0] != want || took > time.Second {
				t.Fatalf("nodata: %v %v %v", addrs, err, took)
			}
			// PTR through the same resolver
			names, err := r.LookupAddr(context.Background(), want.String())
			if err != nil || len(names) != 1 || names[0] != "192-168-1-10-via-8.mesh." {
				t.Fatalf("PTR %v %v", names, err)
			}
			// Happy Eyeballs: the dial goes to the AAAA at once. Without
			// root nothing listens on the via address: the Go dialer
			// reaching connect() for it (any error but a DNS one) is
			// the point; the netns run of spike-via.sh connects.
			d := net.Dialer{Resolver: r, Timeout: time.Second}
			start = time.Now()
			_, err = d.DialContext(context.Background(), "tcp", "192-168-1-10-via-8.mesh:80")
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) {
				t.Fatalf("dial failed in DNS: %v", err)
			}
			t.Logf("SP8 Go dial (no route on this host, expected): %v after %v", err, time.Since(start).Round(time.Millisecond))
		case "drop":
			if took < 2*time.Second {
				t.Fatalf("dropping A cost only %v", took)
			}
		}
	}
}

// viaMap is testMap with the sites 7 (a /24) and 8 (one host), the nodes
// "gw-via-madrid" and "10-0-0-1-via-08" (not 4via6 names) and an IPv6 /64.
func viaMap() *cc.NetMap {
	m := testMap()
	m.DNS.Via = &cc.NetMapDNSVia{Prefix: spVia64.String(), Suffix: "Mesh."}
	m.DNS.Records = append(m.DNS.Records,
		cc.DNSRecord{Name: "gw-via-madrid.mesh", Type: "A", Value: "100.64.0.5"},
		cc.DNSRecord{Name: "10-0-0-1-via-08.mesh", Type: "A", Value: "100.64.0.6"},
		cc.DNSRecord{Name: "db.mesh", Type: "AAAA", Value: "fd7a:115c:a1e0:1::6440:2"})
	m.Peers = []cc.NetMapPeer{
		{ViaRoutes: []string{via.Route(spVia64, 7, netip.MustParsePrefix("192.168.1.0/24")).String()}},
		{ViaRoutes: []string{via.Route(spVia64, 8, netip.MustParsePrefix("192.168.1.10/32")).String()}},
	}
	return m
}

// TestVIA_DNSServer: the table of PROTOCOL-M8 "DNS 4via6" through the real
// server, with an exit node's resolver behind it that must see nothing of
// the via names or addresses.
func TestVIA_DNSServer(t *testing.T) {
	exit := newFakeUp(t, "93.184.216.34")
	z := ZoneFromNetMap(viaMap())
	z.Default = []netip.AddrPort{exit.addr}
	addr, _ := serveFwd(t, z, true, nil)
	host := func(site uint32, v4 string) netip.Addr { return via.Addr(spVia64, site, netip.MustParseAddr(v4)) }
	rev := func(a netip.Addr) string { return via.Reverse6(a) }
	whole := rev(host(8, "192.168.1.10"))
	const nx, ok = dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess
	for _, c := range []struct {
		name string
		qt   dnsmessage.Type
		rc   dnsmessage.RCode
		want string // address or PTR target; "" = no answer
	}{
		{"192-168-1-10-via-8.mesh", dnsmessage.TypeAAAA, ok, host(8, "192.168.1.10").String()},
		{"192-168-1-10-VIA-7.Mesh", dnsmessage.TypeAAAA, ok, host(7, "192.168.1.10").String()},
		{"10-9-9-9-via-8.mesh", dnsmessage.TypeAAAA, ok, host(8, "10.9.9.9").String()}, // the filter decides, not the name
		{"192-168-1-10-via-8.mesh", dnsmessage.TypeA, ok, ""},
		{"192-168-1-10-via-8.mesh", dnsmessage.TypeTXT, ok, ""},
		{"192-168-1-10-via-8.mesh", dnsmessage.Type(65), ok, ""}, // HTTPS: browsers ask it first
		{"192-168-1-10-via-9.mesh", dnsmessage.TypeAAAA, nx, ""},
		{"192-168-1-10-via-9.mesh", dnsmessage.TypeA, nx, ""},
		{"192-168-1-010-via-8.mesh", dnsmessage.TypeAAAA, nx, ""},
		{"x.192-168-1-10-via-8.mesh", dnsmessage.TypeAAAA, nx, ""},
		// names that only look like it belong to the ordinary zone
		{"gw-via-madrid.mesh", dnsmessage.TypeA, ok, "100.64.0.5"},
		{"10-0-0-1-via-08.mesh", dnsmessage.TypeA, ok, "100.64.0.6"},
		{"db.mesh", dnsmessage.TypeAAAA, ok, "fd7a:115c:a1e0:1::6440:2"},
		{whole, dnsmessage.TypePTR, ok, "192-168-1-10-via-8.mesh."},
		{whole, dnsmessage.TypeTXT, ok, ""},
		{strings.ToUpper(whole), dnsmessage.TypePTR, ok, "192-168-1-10-via-8.mesh."},
		{rev(host(9, "192.168.1.10")), dnsmessage.TypePTR, nx, ""},
		{rev(host(0, "192.168.1.10")), dnsmessage.TypePTR, nx, ""},
		// the zone above an address (QNAME minimisation, SOA of the /64):
		// NODATA whether the site is visible or not
		{whole[16:], dnsmessage.TypeNS, ok, ""},
		{rev(host(9, "0.0.0.0"))[16:], dnsmessage.TypeNS, ok, ""},
		{whole[32:], dnsmessage.TypeSOA, ok, ""},
		// not an address at all, below the /64
		{"zz." + whole[4:], dnsmessage.TypePTR, nx, ""},
		{"1." + whole, dnsmessage.TypePTR, nx, ""},
	} {
		m, err := query(t, addr, c.name, c.qt)
		if err != nil {
			t.Errorf("%s %v: %v (never silent)", c.name, c.qt, err)
			continue
		}
		got := ""
		for _, r := range m.Answers {
			switch b := r.Body.(type) {
			case *dnsmessage.AResource:
				got = netip.AddrFrom4(b.A).String()
			case *dnsmessage.AAAAResource:
				got = netip.AddrFrom16(b.AAAA).String()
			case *dnsmessage.PTRResource:
				got = b.PTR.String()
			}
		}
		if m.RCode != c.rc || got != c.want || !m.Authoritative {
			t.Errorf("%s %v: %v %q authoritative %v, want %v %q", c.name, c.qt, m.RCode, got, m.Authoritative, c.rc, c.want)
		}
	}
	if n := exit.queries.Load(); n != 0 {
		t.Fatalf("%d via queries left the node", n)
	}
	// Another /64 of the same /48 is not ours to claim.
	if _, err := query(t, addr, rev(netip.MustParseAddr("2001:db8::1")), dnsmessage.TypePTR); err != nil || exit.queries.Load() != 1 {
		t.Fatalf("ordinary reverse name not forwarded: %v", err)
	}
}

// A router answers the names of its own site, which no peer's via route
// carries, and still not those of the others.
func TestVIA_DNSOwnSite(t *testing.T) {
	m := viaMap()
	m.Peers = nil
	m.Via = &cc.NetMapVia{Prefix: spVia64.String(), Site: 8, Route: via.SitePrefix(spVia64, 8).String()}
	addr, _ := serveFwd(t, ZoneFromNetMap(m), true, nil)
	own := via.Addr(spVia64, 8, netip.MustParseAddr("192.168.1.10"))
	r, err := query(t, addr, "192-168-1-10-via-8.mesh", dnsmessage.TypeAAAA)
	if err != nil || len(r.Answers) != 1 || r.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA != own.As16() {
		t.Fatalf("own site: %v %+v", err, r)
	}
	if r, err = query(t, addr, via.Reverse6(own), dnsmessage.TypePTR); err != nil || len(r.Answers) != 1 {
		t.Fatalf("own site, PTR: %v %+v", err, r)
	}
	if r, err = query(t, addr, "192-168-1-10-via-7.mesh", dnsmessage.TypeAAAA); err != nil || r.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("another site: %v %+v", err, r)
	}
}

// Without dns.via (an M7 control, a node without "via6") nothing changes.
func TestVIA_DNSOff(t *testing.T) {
	m := viaMap()
	m.DNS.Via = nil
	addr, _ := serveFwd(t, ZoneFromNetMap(m), true, nil)
	for name, rc := range map[string]dnsmessage.RCode{
		"192-168-1-10-via-8.mesh": dnsmessage.RCodeNameError,
		via.Reverse6(via.Addr(spVia64, 8, netip.MustParseAddr("192.168.1.10"))): dnsmessage.RCodeRefused,
	} {
		if r, err := query(t, addr, name, dnsmessage.TypePTR); err != nil || r.RCode != rc {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
	if _, _, _, ok := (ViaZone{}).Answer("192-168-1-10-via-8.", dnsmessage.TypeAAAA); ok {
		t.Error("the zero ViaZone answers")
	}
}

// TestSpikeSP8ViaPrefixNeverOverlaps: 10^5 installations drawn as the
// control draws them (newULA48 and freeIP6Subnet of internal/control,
// copied: unexported there). The via /64 (ula48 + ffff) never overlaps
// pathbind's /48 (it is inside ula48, which never does), but today's
// freeIP6Subnet can give a network the subnet 0xffff (1 in 65535): with
// skipViaSubnet that never happens.
func TestSpikeSP8ViaPrefixNeverOverlaps(t *testing.T) {
	pathbind := netip.MustParsePrefix("fd52:4c4e:6574::/48")
	const n = 100_000
	var today, fixed, pathHits int
	for range n {
		ula := spNewULA48(pathbind)
		via64 := spNet64(ula, 0xffff)
		if !ula.Contains(via64.Addr()) || via64.Overlaps(pathbind) {
			pathHits++
		}
		if spNet64(ula, spFreeIP6Subnet(false)).Overlaps(via64) {
			today++
		}
		net64 := spNet64(ula, spFreeIP6Subnet(true))
		if net64.Overlaps(via64) || net64.Overlaps(pathbind) {
			fixed++
		}
		// a node of the network and a via address of any site
		var b [8]byte
		rand.Read(b[:])
		node := netip.AddrFrom4([4]byte{100, 64 | b[0]&0x3f, b[1], b[2]})
		v := via.Addr(via64, binary.BigEndian.Uint32(b[4:])|1, netip.AddrFrom4([4]byte(b[3:7])))
		na := net64.Addr().As16()
		copy(na[12:], node.AsSlice())
		if via64.Contains(netip.AddrFrom16(na)) || net64.Contains(v) || pathbind.Contains(v) {
			fixed++
		}
	}
	t.Logf("SP8 10^5 draws: via64 outside pathbind and inside ula48: %d failures; network /64 == via /64 with today's freeIP6Subnet: %d (expected ~%.1f); with 0xffff reserved: %d",
		pathHits, today, float64(n)/65535, fixed)
	if pathHits != 0 || fixed != 0 {
		t.Fatalf("overlaps: pathbind %d, fixed %d", pathHits, fixed)
	}
}

// copies of internal/control/store.go newULA48 and ipv6_glue.go
// freeIP6Subnet (without the database: every network has its own draw).
func spNewULA48(pathbind netip.Prefix) netip.Prefix {
	for {
		var b [16]byte
		b[0] = 0xfd
		rand.Read(b[1:6])
		if p := netip.PrefixFrom(netip.AddrFrom16(b), 48); !p.Overlaps(pathbind) {
			return p
		}
	}
}

func spFreeIP6Subnet(skipVia bool) uint16 {
	for {
		var b [2]byte
		rand.Read(b[:])
		sub := binary.BigEndian.Uint16(b[:])
		if sub == 0 || (skipVia && sub == 0xffff) {
			continue
		}
		return sub
	}
}

func spNet64(ula netip.Prefix, sub uint16) netip.Prefix {
	a := ula.Addr().As16()
	binary.BigEndian.PutUint16(a[6:8], sub)
	return netip.PrefixFrom(netip.AddrFrom16(a), 64)
}
