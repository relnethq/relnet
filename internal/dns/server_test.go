package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
	"relnet/internal/dns/dnstest"
)

// testMap is the zone of node "ci" in network "lab" that sees "db" and
// has the alias pg → db.
func testMap() *cc.NetMap {
	return &cc.NetMap{DNS: &cc.NetMapDNS{
		Suffix:  "mesh",
		Domains: []string{"mesh", "lab.mesh"},
		Records: []cc.DNSRecord{
			{Name: "ci.mesh", Type: "A", Value: "100.64.0.1"},
			{Name: "ci.lab.mesh", Type: "A", Value: "100.64.0.1"},
			{Name: "db.mesh", Type: "A", Value: "100.64.0.2"},
			{Name: "db.lab.mesh", Type: "A", Value: "100.64.0.2"},
			{Name: "pg.mesh", Type: "CNAME", Value: "db.mesh"},
			{Name: "pg.lab.mesh", Type: "CNAME", Value: "db.lab.mesh"},
			{Name: "1.0.64.100.in-addr.arpa", Type: "PTR", Value: "ci.mesh"},
			{Name: "2.0.64.100.in-addr.arpa", Type: "PTR", Value: "db.mesh"},
		},
	}}
}

// serve runs a server for z on 127.0.0.1 (UDP and TCP on one port) and
// returns its address.
func serve(t *testing.T, z Zone, allow func(netip.Addr) bool) (string, Server) {
	t.Helper()
	var (
		pc  net.PacketConn
		ln  net.Listener
		err error
	)
	for range 10 {
		if pc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp4", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(allow, t.Logf)
	s.SetZone(z)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		pc.Close()
		ln.Close()
	})
	return pc.LocalAddr().String(), s
}

func ask(t *testing.T, addr, name string, qt dnsmessage.Type) *dnsmessage.Message {
	t.Helper()
	m, err := dnstest.Query(context.Background(), addr, name, qt)
	if err != nil {
		t.Fatalf("%s %v: %v", name, qt, err)
	}
	return m
}

func TestDNS_Answers(t *testing.T) {
	addr, _ := serve(t, ZoneFromNetMap(testMap()), nil)
	type want struct {
		rcode dnsmessage.RCode
		a     []string
		other []string // CNAME / PTR targets
	}
	ok := dnsmessage.RCodeSuccess
	for _, tc := range []struct {
		name string
		qt   dnsmessage.Type
		want want
	}{
		{"db.mesh", dnsmessage.TypeA, want{ok, []string{"100.64.0.2"}, nil}},
		{"db.lab.mesh", dnsmessage.TypeA, want{ok, []string{"100.64.0.2"}, nil}},
		{"DB.Mesh", dnsmessage.TypeA, want{ok, []string{"100.64.0.2"}, nil}},
		{"ci.mesh", dnsmessage.TypeA, want{ok, []string{"100.64.0.1"}, nil}},
		{"db.mesh", dnsmessage.TypeAAAA, want{ok, nil, nil}}, // NODATA
		{"db.mesh", dnsmessage.TypeMX, want{ok, nil, nil}},
		{"db.mesh", dnsmessage.TypeALL, want{ok, []string{"100.64.0.2"}, nil}},
		{"pg.mesh", dnsmessage.TypeA, want{ok, []string{"100.64.0.2"}, []string{"db.mesh."}}},
		{"pg.lab.mesh", dnsmessage.TypeA, want{ok, []string{"100.64.0.2"}, []string{"db.lab.mesh."}}},
		{"pg.mesh", dnsmessage.TypeCNAME, want{ok, nil, []string{"db.mesh."}}},
		{"pg.mesh", dnsmessage.TypeAAAA, want{ok, nil, []string{"db.mesh."}}},
		{"2.0.64.100.in-addr.arpa", dnsmessage.TypePTR, want{ok, nil, []string{"db.mesh."}}},
		{"9.9.64.100.in-addr.arpa", dnsmessage.TypePTR, want{dnsmessage.RCodeNameError, nil, nil}},
		{"2.0.64.100.in-addr.arpa", dnsmessage.TypeA, want{ok, nil, nil}},
		{"nope.mesh", dnsmessage.TypeA, want{dnsmessage.RCodeNameError, nil, nil}},
		{"x.db.mesh", dnsmessage.TypeA, want{dnsmessage.RCodeNameError, nil, nil}},
		{"nope.lab.mesh", dnsmessage.TypeA, want{dnsmessage.RCodeNameError, nil, nil}},
		{"mesh", dnsmessage.TypeA, want{ok, nil, nil}},     // apex: NODATA, never NXDOMAIN
		{"lab.mesh", dnsmessage.TypeA, want{ok, nil, nil}}, // empty non-terminal
		{"mesh", dnsmessage.TypeSOA, want{ok, nil, nil}},
		{"google.com", dnsmessage.TypeA, want{dnsmessage.RCodeRefused, nil, nil}},
		{"mesh.com", dnsmessage.TypeA, want{dnsmessage.RCodeRefused, nil, nil}},
		{"xmesh", dnsmessage.TypeA, want{dnsmessage.RCodeRefused, nil, nil}},
		{"8.8.8.8.in-addr.arpa", dnsmessage.TypePTR, want{dnsmessage.RCodeRefused, nil, nil}},
		{"64.100.in-addr.arpa", dnsmessage.TypePTR, want{dnsmessage.RCodeRefused, nil, nil}},
		{".", dnsmessage.TypeNS, want{dnsmessage.RCodeRefused, nil, nil}},
	} {
		t.Run(fmt.Sprintf("%s/%v", tc.name, tc.qt), func(t *testing.T) {
			for _, q := range []func(context.Context, string, string, dnsmessage.Type) (*dnsmessage.Message, error){dnstest.Query, dnstest.QueryTCP} {
				m, err := q(context.Background(), addr, tc.name, tc.qt)
				if err != nil {
					t.Fatal(err)
				}
				if m.RCode != tc.want.rcode {
					t.Fatalf("rcode %v, want %v", m.RCode, tc.want.rcode)
				}
				if got := dnstest.Addrs(m); !slices.Equal(got, tc.want.a) {
					t.Fatalf("A %v, want %v", got, tc.want.a)
				}
				var other []string
				for _, r := range m.Answers {
					switch b := r.Body.(type) {
					case *dnsmessage.CNAMEResource:
						other = append(other, b.CNAME.String())
					case *dnsmessage.PTRResource:
						other = append(other, b.PTR.String())
					}
					if r.Header.TTL != TTL {
						t.Fatalf("TTL %d", r.Header.TTL)
					}
				}
				if !slices.Equal(other, tc.want.other) {
					t.Fatalf("targets %v, want %v", other, tc.want.other)
				}
				if m.RecursionAvailable {
					t.Fatal("RA set: the resolver never recurses")
				}
				if want := tc.want.rcode != dnsmessage.RCodeRefused; m.Authoritative != want {
					t.Fatalf("AA = %v", m.Authoritative)
				}
				// The question comes back as asked (case kept).
				if len(m.Questions) != 1 || !strings.EqualFold(m.Questions[0].Name.String(), strings.TrimSuffix(tc.name, ".")+".") && tc.name != "." {
					t.Fatalf("question %v", m.Questions)
				}
				if len(m.Answers) > 0 && m.Answers[0].Header.Name.String() != strings.TrimSuffix(tc.name, ".")+"." {
					t.Fatalf("owner %s, want the name as asked", m.Answers[0].Header.Name)
				}
			}
		})
	}
}

// The resolver of the standard library (what Go programs use with
// PreferGo) finds names through it.
func TestDNS_GoResolver(t *testing.T) {
	addr, _ := serve(t, ZoneFromNetMap(testMap()), nil)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, name := range []string{"db.mesh", "db.lab.mesh", "pg.mesh"} {
		ips, err := r.LookupHost(ctx, name)
		if err != nil || !slices.Equal(ips, []string{"100.64.0.2"}) {
			t.Fatalf("%s: %v %v", name, ips, err)
		}
	}
	names, err := r.LookupAddr(ctx, "100.64.0.2")
	if err != nil || !slices.Equal(names, []string{"db.mesh."}) {
		t.Fatalf("reverse: %v %v", names, err)
	}
	_, err = r.LookupHost(ctx, "nope.mesh")
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("nope.mesh: %v", err)
	}
	if _, err := r.LookupHost(ctx, "google.com"); err == nil {
		t.Fatal("google.com resolved: the resolver must not recurse")
	}
}

// Q11: a source the allow function rejects gets no answer at all, over
// UDP or TCP.
func TestDNS_OtherSourcesGetNothing(t *testing.T) {
	addr, _ := serve(t, ZoneFromNetMap(testMap()), func(netip.Addr) bool { return false })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if m, err := dnstest.Query(ctx, addr, "db.mesh", dnsmessage.TypeA); err == nil {
		t.Fatalf("UDP answered: %+v", m)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if m, err := dnstest.QueryTCP(ctx2, addr, "db.mesh", dnsmessage.TypeA); err == nil {
		t.Fatalf("TCP answered: %+v", m)
	}
}

func TestDNS_AllowSeesTheSource(t *testing.T) {
	seen := make(chan netip.Addr, 4)
	addr, _ := serve(t, ZoneFromNetMap(testMap()), func(a netip.Addr) bool { seen <- a; return true })
	ask(t, addr, "db.mesh", dnsmessage.TypeA)
	if a := <-seen; a != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("allow got %v", a)
	}
}

// Over UDP an answer that does not fit in 512 bytes is truncated (TC) and
// the same question over TCP gets everything.
func TestDNS_TruncatesOverUDP(t *testing.T) {
	z := Zone{Suffix: "mesh", Domains: []string{"mesh"}, A: map[string][]netip.Addr{}}
	for i := range 60 {
		z.A["big.mesh"] = append(z.A["big.mesh"], netip.AddrFrom4([4]byte{100, 64, 1, byte(i)}))
	}
	addr, _ := serve(t, z, nil)
	m := ask(t, addr, "big.mesh", dnsmessage.TypeA)
	if !m.Truncated || len(m.Answers) != 0 {
		t.Fatalf("UDP: TC=%v, %d answers", m.Truncated, len(m.Answers))
	}
	m, err := dnstest.QueryTCP(context.Background(), addr, "big.mesh", dnsmessage.TypeA)
	if err != nil || m.Truncated || len(m.Answers) != 60 {
		t.Fatalf("TCP: %v TC=%v %d answers", err, m != nil && m.Truncated, len(m.Answers))
	}
}

// M5 Q11: a name with several addresses (db.tag.mesh) answers all of them
// in a new random order each time; over UDP 32 do not fit (TC) and TCP
// gets them all.
func TestDNS5_SeveralAddressesShuffled(t *testing.T) {
	z := Zone{Suffix: "mesh", Domains: []string{"mesh"}, A: map[string][]netip.Addr{}}
	var want []string
	for i := range 6 {
		a := netip.AddrFrom4([4]byte{100, 64, 2, byte(i + 1)})
		z.A["db.tag.mesh"] = append(z.A["db.tag.mesh"], a)
		want = append(want, a.String())
	}
	for i := range 32 {
		z.A["big.tag.mesh"] = append(z.A["big.tag.mesh"], netip.AddrFrom4([4]byte{100, 64, 3, byte(i + 1)}))
	}
	addr, _ := serve(t, z, nil)
	orders := map[string]bool{}
	for range 40 {
		got := dnstest.Addrs(ask(t, addr, "db.tag.mesh", dnsmessage.TypeA))
		orders[strings.Join(got, ",")] = true
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("answer %q, want the set %q", got, want)
		}
	}
	if len(orders) < 2 {
		t.Fatalf("40 answers, always the same order: %v", orders)
	}
	if m := ask(t, addr, "big.tag.mesh", dnsmessage.TypeA); !m.Truncated {
		t.Fatalf("32 addresses over UDP: TC=%v, %d answers", m.Truncated, len(m.Answers))
	}
	m, err := dnstest.QueryTCP(context.Background(), addr, "big.tag.mesh", dnsmessage.TypeA)
	if err != nil || len(m.Answers) != 32 {
		t.Fatalf("TCP: %v %v", err, m)
	}
	// tag.mesh itself is an empty non-terminal: NODATA, not NXDOMAIN.
	if m := ask(t, addr, "tag.mesh", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		t.Fatalf("tag.mesh: %v %d", m.RCode, len(m.Answers))
	}
}

func TestDNS_SetZoneReplaces(t *testing.T) {
	addr, s := serve(t, ZoneFromNetMap(testMap()), nil)
	ask(t, addr, "db.mesh", dnsmessage.TypeA)
	s.SetZone(Zone{Suffix: "mesh", Domains: []string{"mesh"}, A: map[string][]netip.Addr{"db2.mesh": {netip.MustParseAddr("100.64.0.3")}}})
	if m := ask(t, addr, "db.mesh", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("old name: %v", m.RCode)
	}
	if m := ask(t, addr, "db2.mesh", dnsmessage.TypeA); !slices.Equal(dnstest.Addrs(m), []string{"100.64.0.3"}) {
		t.Fatalf("new name: %v", dnstest.Addrs(m))
	}
	// No zone (the control server sent no dns block): nothing is ours.
	s.SetZone(ZoneFromNetMap(&cc.NetMap{}))
	if m := ask(t, addr, "db2.mesh", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("empty zone: %v", m.RCode)
	}
}

// raw sends b over UDP and returns the answer (nil on timeout).
func raw(t *testing.T, addr string, b []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1024)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func TestDNS_Malformed(t *testing.T) {
	addr, _ := serve(t, ZoneFromNetMap(testMap()), nil)
	q := func(n string) dnsmessage.Question {
		return dnsmessage.Question{Name: dnsmessage.MustNewName(n), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	}
	two, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{q("db.mesh."), q("ci.mesh.")}}).Pack()
	none, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 8}}).Pack()
	notify, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 9, OpCode: 4}, Questions: []dnsmessage.Question{q("db.mesh.")}}).Pack()
	resp, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 10, Response: true}, Questions: []dnsmessage.Question{q("db.mesh.")}}).Pack()
	chaos, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 11}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("db.mesh."), Type: dnsmessage.TypeTXT, Class: 3}}}).Pack()
	for _, tc := range []struct {
		name  string
		req   []byte
		rcode dnsmessage.RCode
		drop  bool
	}{
		{"two questions", two, dnsmessage.RCodeFormatError, false},
		{"no question", none, dnsmessage.RCodeFormatError, false},
		{"not a query", notify, dnsmessage.RCodeNotImplemented, false},
		{"chaos class", chaos, dnsmessage.RCodeRefused, false},
		{"a response", resp, 0, true},
		{"short", []byte{1, 2, 3}, 0, true},
		{"truncated question", two[:20], dnsmessage.RCodeFormatError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := raw(t, addr, tc.req)
			if tc.drop {
				if b != nil {
					t.Fatalf("answered %x", b)
				}
				return
			}
			var m dnsmessage.Message
			if err := m.Unpack(b); err != nil {
				t.Fatalf("answer %x: %v", b, err)
			}
			if m.RCode != tc.rcode || !m.Response || m.ID != binary.BigEndian.Uint16(tc.req) {
				t.Fatalf("got %+v", m.Header)
			}
		})
	}
}

// Several queries on one TCP connection; an idle or garbage connection is
// closed.
func TestDNS_TCPPipelining(t *testing.T) {
	addr, _ := serve(t, ZoneFromNetMap(testMap()), nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	for i, name := range []string{"db.mesh.", "ci.mesh.", "pg.mesh."} {
		req, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(i)}, Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(req))), req...)); err != nil {
			t.Fatal(err)
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(b); err != nil || m.ID != uint16(i) || len(dnstest.Addrs(&m)) != 1 {
			t.Fatalf("%s: %v %+v", name, err, m)
		}
	}
	// Garbage: the server hangs up.
	if _, err := c.Write([]byte{0, 3, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection still open after garbage")
	}
}

// Serve returns when ctx is done and leaves the sockets open (the caller
// closes them); a closed socket ends Serve with an error.
func TestDNS_ServeLifecycle(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := NewServer(nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc, ln) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
	// Still usable: serve again, then close the UDP socket under it.
	go func() { done <- s.Serve(context.Background(), pc, nil) }()
	time.Sleep(20 * time.Millisecond)
	pc.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve returned nil on a closed socket")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after the socket closed")
	}
}

func TestDNS_ZoneFromNetMap(t *testing.T) {
	if z := ZoneFromNetMap(nil); z.TTL != TTL || z.Domains != nil || z.A != nil {
		t.Fatalf("nil map: %+v", z)
	}
	if z := ZoneFromNetMap(&cc.NetMap{}); z.TTL != TTL || z.Domains != nil {
		t.Fatalf("no dns: %+v", z)
	}
	m := testMap()
	m.DNS.Records = append(m.DNS.Records,
		cc.DNSRecord{Name: "Up.MESH.", Type: "A", Value: "100.64.0.9"},
		cc.DNSRecord{Name: "v6.mesh", Type: "A", Value: "fd00::1"},
		cc.DNSRecord{Name: "bad.mesh", Type: "A", Value: "nope"},
		cc.DNSRecord{Name: "txt.mesh", Type: "TXT", Value: "x"},
	)
	z := ZoneFromNetMap(m)
	if z.Suffix != "mesh" || !slices.Equal(z.Domains, []string{"mesh", "lab.mesh"}) || z.TTL != TTL {
		t.Fatalf("zone %+v", z)
	}
	if got := z.A["db.lab.mesh"]; len(got) != 1 || got[0] != netip.MustParseAddr("100.64.0.2") {
		t.Fatalf("db.lab.mesh %v", got)
	}
	if got := z.A["up.mesh"]; len(got) != 1 {
		t.Fatalf("names are lowercased without the trailing dot: %v", z.A)
	}
	for _, n := range []string{"v6.mesh", "bad.mesh", "txt.mesh"} {
		if _, ok := z.A[n]; ok {
			t.Fatalf("%s kept", n)
		}
	}
	if z.CNAME["pg.mesh"] != "db.mesh" || z.PTR["2.0.64.100.in-addr.arpa"] != "db.mesh" {
		t.Fatalf("cname %v ptr %v", z.CNAME, z.PTR)
	}
}

// FuzzServe: any datagram gets no answer or a well-formed one of at most
// 512 bytes with the request's ID; nothing panics.
func FuzzServe(f *testing.F) {
	for _, n := range []string{"db.mesh.", "pg.lab.mesh.", "2.0.64.100.in-addr.arpa.", "google.com.", "MESH."} {
		b, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true}, Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName(n), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0})
	s := NewServer(nil, nil).(*server)
	s.SetZone(ZoneFromNetMap(testMap()))
	f.Fuzz(func(t *testing.T, req []byte) {
		for _, udp := range []bool{true, false} {
			b := s.handle(req, udp)
			if b == nil {
				continue
			}
			if udp && len(b) > maxUDP {
				t.Fatalf("UDP answer of %d bytes", len(b))
			}
			var m dnsmessage.Message
			if err := m.Unpack(b); err != nil {
				t.Fatalf("answer does not parse: %v", err)
			}
			if !m.Response || m.ID != binary.BigEndian.Uint16(req) || m.RecursionAvailable {
				t.Fatalf("header %+v", m.Header)
			}
		}
	})
}
