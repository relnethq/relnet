package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"relnet/internal/dns/dnstest"
	"relnet/internal/execx/fake"
)

// fakeUp is an upstream resolver on 127.0.0.1: every A query gets ip; names
// starting with "big." get 100 records (TC over UDP).
type fakeUp struct {
	addr    netip.AddrPort
	ip      [4]byte
	queries atomic.Int64
	sawOPT  atomic.Int64
	ids     chan uint16
	delay   atomic.Int64 // ns
}

func newFakeUp(t *testing.T, ip string) *fakeUp {
	t.Helper()
	u := &fakeUp{ip: netip.MustParseAddr(ip).As4(), ids: make(chan uint16, 1024)}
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
	t.Cleanup(func() { pc.Close(); ln.Close() })
	u.addr = netip.MustParseAddrPort(pc.LocalAddr().String())
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := slices.Clone(buf[:n])
			go func() {
				time.Sleep(time.Duration(u.delay.Load()))
				if r := u.answer(q, true); r != nil {
					pc.WriteTo(r, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := c.Read(l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := c.Read(q); err != nil {
					return
				}
				r := u.answer(q, false)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
			}()
		}
	}()
	return u
}

func (u *fakeUp) answer(q []byte, udp bool) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
		return nil
	}
	u.queries.Add(1)
	select {
	case u.ids <- m.ID:
	default:
	}
	if slices.ContainsFunc(m.Additionals, func(r dnsmessage.Resource) bool { return r.Header.Type == dnsmessage.TypeOPT }) {
		u.sawOPT.Add(1)
	}
	m.Response, m.RecursionAvailable = true, true
	q0 := m.Questions[0]
	n := 1
	if strings.HasPrefix(q0.Name.String(), "big.") {
		n = 100
	}
	if udp && n > 1 {
		m.Truncated, n = true, 0
	}
	for i := range n {
		ip := u.ip
		ip[3] += byte(i)
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q0.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ip},
		})
	}
	b, _ := m.Pack()
	return b
}

// serveFwd runs a forwarding server on 127.0.0.1. local decides whether
// 127.0.0.1 is the local machine (zone, client side) or a peer.
func serveFwd(t *testing.T, z Zone, local bool, p *ForwardPolicy) (string, *server) {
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
	allowLocal := func(netip.Addr) bool { return local }
	allowPeer := func(a netip.Addr) bool { return !local && a.IsLoopback() }
	s := NewServerWith(allowLocal, allowPeer, nil, t.Logf).(*server)
	s.SetZone(z)
	if p != nil {
		s.SetForwarding(*p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc, ln) }()
	t.Cleanup(func() {
		cancel()
		<-done
		pc.Close()
		ln.Close()
	})
	return pc.LocalAddr().String(), s
}

func query(t *testing.T, addr, name string, qt dnsmessage.Type) (*dnsmessage.Message, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	return dnstest.Query(ctx, addr, name, qt)
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// Client side: split DNS domains go to their router, the rest to the exit
// (Default), the zone stays authoritative.
func TestDNSFwd_ClientSplitAndDefault(t *testing.T) {
	corp := newFakeUp(t, "10.20.0.80")
	exit := newFakeUp(t, "93.184.216.34")
	z := ZoneFromNetMap(testMap())
	z.Forward = []ForwardZone{{Domain: "corp.example.com", Via: []netip.AddrPort{corp.addr}}}
	z.Default = []netip.AddrPort{exit.addr}
	addr, _ := serveFwd(t, z, true, nil)

	m, err := query(t, addr, "git.corp.example.com", dnsmessage.TypeA)
	if err != nil || m.RCode != dnsmessage.RCodeSuccess || !slices.Equal(dnstest.Addrs(m), []string{"10.20.0.80"}) {
		t.Fatalf("split: %v %+v", err, m)
	}
	m, err = query(t, addr, "example.org", dnsmessage.TypeA)
	if err != nil || !slices.Equal(dnstest.Addrs(m), []string{"93.184.216.34"}) {
		t.Fatalf("default: %v %+v", err, m)
	}
	m, err = query(t, addr, "db.mesh", dnsmessage.TypeA)
	if err != nil || !m.Authoritative || !slices.Equal(dnstest.Addrs(m), []string{"100.64.0.2"}) {
		t.Fatalf("zone: %v %+v", err, m)
	}
	if exit.queries.Load() != 1 || corp.queries.Load() != 1 {
		t.Fatalf("upstream queries corp %d exit %d", corp.queries.Load(), exit.queries.Load())
	}
}

// Without Default (no exit DNS) names outside the zone and the split
// domains are REFUSED as in M4; an empty-on-purpose Default is SERVFAIL
// (-exit-node-strict with the exit gone).
func TestDNSFwd_ClientRefusedAndStrict(t *testing.T) {
	addr, _ := serveFwd(t, ZoneFromNetMap(testMap()), true, nil)
	if m, err := query(t, addr, "example.org", dnsmessage.TypeA); err != nil || m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("no default: %v %+v", err, m)
	}
	z := ZoneFromNetMap(testMap())
	z.Default = []netip.AddrPort{{}}
	addr, _ = serveFwd(t, z, true, nil)
	if m, err := query(t, addr, "example.org", dnsmessage.TypeA); err != nil || m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("strict: %v %+v", err, m)
	}
}

// Forwarder side: a peer gets its serve domains and, with Exit, any name;
// never the zone; without a policy nothing at all (M4).
func TestDNSFwd_PeerPolicy(t *testing.T) {
	corp := newFakeUp(t, "10.20.0.80")
	sys := newFakeUp(t, "93.184.216.34")
	z := ZoneFromNetMap(testMap())

	addr, _ := serveFwd(t, z, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if m, err := dnstest.Query(ctx, addr, "git.corp.example.com", dnsmessage.TypeA); err == nil {
		t.Fatalf("peer without policy answered %+v", m)
	}
	cancel()

	addr, s := serveFwd(t, z, false, &ForwardPolicy{Serve: []Upstream{{Domain: "corp.example.com", Servers: []netip.AddrPort{corp.addr}}}})
	if m, err := query(t, addr, "git.corp.example.com", dnsmessage.TypeA); err != nil || !slices.Equal(dnstest.Addrs(m), []string{"10.20.0.80"}) {
		t.Fatalf("serve: %v %+v", err, m)
	}
	for _, n := range []string{"example.org", "db.mesh"} {
		if m, err := query(t, addr, n, dnsmessage.TypeA); err != nil || m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
			t.Fatalf("%s from a peer of a router: %v %+v", n, err, m)
		}
	}
	s.SetForwarding(ForwardPolicy{Exit: true, ExitUpstreams: []netip.AddrPort{sys.addr}})
	if m, err := query(t, addr, "example.org", dnsmessage.TypeA); err != nil || !slices.Equal(dnstest.Addrs(m), []string{"93.184.216.34"}) {
		t.Fatalf("exit: %v %+v", err, m)
	}
	if m, err := query(t, addr, "db.mesh", dnsmessage.TypeA); err != nil || m.Authoritative {
		t.Fatalf("a peer got the zone: %v %+v", err, m)
	}
	s.SetForwarding(ForwardPolicy{})
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := dnstest.Query(ctx, addr, "example.org", dnsmessage.TypeA); err == nil {
		t.Fatal("policy cleared: still answers peers")
	}
}

// The forwarder never asks the mesh, the resolved stub or pathbind's range.
func TestDNSFwd_NeverForwardsIntoTheMesh(t *testing.T) {
	for _, a := range []string{"100.64.0.5:53", "100.127.255.1:53", "127.0.0.53:53", "127.0.0.54:53", "[fd52:4c4e:6574::1]:53", "0.0.0.0:53", "10.0.0.53:0"} {
		if usableUpstream(ap(a)) {
			t.Errorf("%s usable", a)
		}
	}
	for _, a := range []string{"10.0.0.53:53", "127.0.0.1:5353", "[2001:db8::53]:53"} {
		if !usableUpstream(ap(a)) {
			t.Errorf("%s not usable", a)
		}
	}
	addr, s := serveFwd(t, Zone{}, false, &ForwardPolicy{Exit: true, ExitUpstreams: []netip.AddrPort{ap("100.64.0.9:53")}})
	if p := s.fwd.Load(); p == nil || len(p.ExitUpstreams) != 0 {
		t.Fatalf("policy %+v", p)
	}
	if m, err := query(t, addr, "example.org", dnsmessage.TypeA); err != nil || m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("%v %+v", err, m)
	}
	// Client side: a Via that is this node's own mesh IP is skipped.
	ix := &index{forward: []ForwardZone{{Domain: "corp", Via: []netip.AddrPort{ap("100.64.0.1:53"), ap("100.64.0.7:53")}}}}
	ups, _ := ix.route("a.corp", func(a netip.Addr) bool { return a == netip.MustParseAddr("100.64.0.1") })
	if !slices.Equal(ups, []netip.AddrPort{ap("100.64.0.7:53")}) {
		t.Fatalf("route %v", ups)
	}
}

// Upstream TC → TCP; the client gets TC over UDP (512 without EDNS0) and
// everything over TCP; upstream IDs are not the client's; EDNS0 passes.
func TestDNSFwd_TruncationTCPAndIDs(t *testing.T) {
	up := newFakeUp(t, "10.0.0.1")
	z := Zone{Default: []netip.AddrPort{up.addr}}
	addr, _ := serveFwd(t, z, true, nil)
	m, err := query(t, addr, "big.example.org", dnsmessage.TypeA)
	if err != nil || !m.Truncated || len(m.Answers) != 0 {
		t.Fatalf("UDP big: %v %+v", err, m)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m, err = dnstest.QueryTCP(ctx, addr, "big.example.org", dnsmessage.TypeA)
	if err != nil || len(m.Answers) != 100 {
		t.Fatalf("TCP big: %v %d", err, len(m.Answers))
	}
	// EDNS0 passed through.
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("small.example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	q.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	b, _ := q.Pack()
	r := raw(t, addr, b)
	if binary.BigEndian.Uint16(r) != 4242 || up.sawOPT.Load() == 0 {
		t.Fatalf("id %d opt %d", binary.BigEndian.Uint16(r), up.sawOPT.Load())
	}
	for len(up.ids) > 0 {
		if <-up.ids == 4242 {
			t.Log("upstream id equals the client's (1/65536)")
		}
	}
}

// SP6 anti-loop: an upstream that sends the query back to the forwarder
// (a stub forwarding to relnet, with its own ID) makes one round only and
// the client gets SERVFAIL.
func TestDNSFwd_NoLoop(t *testing.T) {
	stub, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	z := Zone{Default: []netip.AddrPort{ap(stub.LocalAddr().String())}}
	addr, _ := serveFwd(t, z, true, nil)
	var bounced atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := stub.ReadFrom(buf)
			if err != nil {
				return
			}
			bounced.Add(1)
			q := slices.Clone(buf[:n])
			binary.BigEndian.PutUint16(q, binary.BigEndian.Uint16(q)+1)
			go func() {
				c, err := net.Dial("udp", addr)
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(8 * time.Second))
				c.Write(q)
				c.Read(make([]byte, 512))
			}()
		}
	}()
	var wg sync.WaitGroup
	var fails atomic.Int64
	for _, n := range []string{"loop1.example.org", "loop2.example.org", "loop3.example.org"} {
		wg.Go(func() {
			if m, err := query(t, addr, n, dnsmessage.TypeA); err == nil && m.RCode == dnsmessage.RCodeServerFailure {
				fails.Add(1)
			}
		})
	}
	wg.Wait()
	if bounced.Load() != 3 || fails.Load() != 3 {
		t.Fatalf("bounced %d (want 3, one per question), servfail %d", bounced.Load(), fails.Load())
	}
}

// Concurrent identical questions share one upstream exchange.
func TestDNSFwd_Singleflight(t *testing.T) {
	up := newFakeUp(t, "10.0.0.1")
	up.delay.Store(int64(200 * time.Millisecond))
	addr, _ := serveFwd(t, Zone{Default: []netip.AddrPort{up.addr}}, true, nil)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if m, err := query(t, addr, "same.example.org", dnsmessage.TypeA); err != nil || len(m.Answers) != 1 {
				t.Errorf("%v %+v", err, m)
			}
		})
	}
	wg.Wait()
	if n := up.queries.Load(); n > 2 {
		t.Fatalf("%d upstream exchanges for one question", n)
	}
}

// The second upstream answers when the first does not.
func TestDNSFwd_NextUpstream(t *testing.T) {
	dead, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	up := newFakeUp(t, "10.0.0.1")
	addr, _ := serveFwd(t, Zone{Default: []netip.AddrPort{ap(dead.LocalAddr().String()), up.addr}}, true, nil)
	if m, err := query(t, addr, "x.example.org", dnsmessage.TypeA); err != nil || len(m.Answers) != 1 {
		t.Fatalf("%v %+v", err, m)
	}
}

// The last upstream gets what is left of fwdTotal, not just fwdTry: a lone
// upstream that answers in more than fwdTry (an exit node's resolver behind
// a relay, which itself forwards) still answers instead of SERVFAIL.
func TestDNSFwd_LastUpstreamGetsTheBudget(t *testing.T) {
	up := newFakeUp(t, "10.0.0.1")
	up.delay.Store(int64(fwdTry + 500*time.Millisecond))
	addr, _ := serveFwd(t, Zone{Default: []netip.AddrPort{up.addr}}, true, nil)
	m, err := query(t, addr, "slow.example.org", dnsmessage.TypeA)
	if err != nil || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Fatalf("%v %+v, want the slow upstream's answer", err, m)
	}
}

// 200 queries/s per peer source (fake clock): the 201st in the same
// instant is dropped, a second later it passes.
func TestDNSFwd_PeerRateLimit(t *testing.T) {
	s := NewServerWith(nil, nil, nil, nil).(*server)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	src := netip.MustParseAddr("100.64.0.9")
	for i := range peerRate {
		if !s.take(src) {
			t.Fatalf("query %d limited", i)
		}
	}
	if s.take(src) {
		t.Fatal("201st query passed")
	}
	if !s.take(netip.MustParseAddr("100.64.0.10")) {
		t.Fatal("another source limited")
	}
	now = now.Add(time.Second)
	if !s.take(src) {
		t.Fatal("still limited a second later")
	}
}

func TestDNSFwd_SystemUpstreams(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{
		"resolvectl dns": {Out: []byte("Global: 1.1.1.1\nLink 2 (eth0): 192.168.1.1 fe80::1%2 127.0.0.53\nLink 5 (relnet0): 100.64.0.1\nLink 6 (wg0): 100.100.100.100 10.9.0.1:5353#corp\n")},
	}}
	got, err := systemUpstreams(context.Background(), "linux", r, t.TempDir())
	want := []netip.AddrPort{ap("1.1.1.1:53"), ap("192.168.1.1:53"), ap("10.9.0.1:5353")}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("resolved: %v %v", got, err)
	}
	// Without resolved: resolv.conf.
	root := t.TempDir()
	mustWrite(t, root+"/etc/resolv.conf", "# x\nnameserver 127.0.0.53\nnameserver 9.9.9.9\nnameserver 100.64.0.1\nsearch lan\n")
	r = &fake.Runner{Func: func(fake.Call) ([]byte, error) { return nil, errors.New("no resolvectl") }}
	if got, err := systemUpstreams(context.Background(), "linux", r, root); err != nil || !slices.Equal(got, []netip.AddrPort{ap("9.9.9.9:53")}) {
		t.Fatalf("resolv.conf: %v %v", got, err)
	}
	// macOS.
	r = &fake.Runner{Responses: map[string]fake.Response{"scutil --dns": {Out: []byte(`DNS configuration

resolver #1
  nameserver[0] : 100.64.0.1
  if_index : 20 (utun7)

resolver #2
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : 2001:db8::53

resolver #3
  domain   : mesh
  nameserver[0] : 100.64.0.1

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 8.8.8.8
`)}}}
	if got, err := systemUpstreams(context.Background(), "darwin", r, "/"); err != nil ||
		!slices.Equal(got, []netip.AddrPort{ap("192.168.1.1:53"), ap("[2001:db8::53]:53")}) {
		t.Fatalf("scutil: %v %v", got, err)
	}
	// Nothing usable: an error, never an empty upstream list.
	r = &fake.Runner{Responses: map[string]fake.Response{"resolvectl dns": {Out: []byte("Link 5 (relnet0): 100.64.0.1\n")}}}
	root = t.TempDir()
	mustWrite(t, root+"/etc/resolv.conf", "nameserver 127.0.0.53\n")
	if got, err := systemUpstreams(context.Background(), "linux", r, root); err == nil {
		t.Fatalf("got %v", got)
	}
}

func TestDNSFwd_Reverse6(t *testing.T) {
	a := netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:5")
	n := ReverseName6(a)
	got, ok := parseReverse6(n)
	if !ok || got != a {
		t.Fatalf("%s → %v %v", n, got, ok)
	}
	for _, bad := range []string{"5.0.0.ip6.arpa", strings.Replace(n, "5.", "g.", 1), strings.Replace(n, ".", "", 1) + "0"} {
		if _, ok := parseReverse6(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// BenchmarkDNSForward: queries/s through the forwarder (≥ 2000).
func BenchmarkDNSForward(b *testing.B) {
	up := newFakeUp(&testing.T{}, "10.0.0.1")
	s := NewServerWith(func(netip.Addr) bool { return true }, nil, nil, nil).(*server)
	s.SetZone(Zone{Default: []netip.AddrPort{up.addr}})
	var n atomic.Int64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
				Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("h" + strconv.FormatInt(n.Add(1), 10) + ".example.org."),
					Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
			req, _ := q.Pack()
			if r := s.handle(req, true); r == nil {
				b.Error("no answer")
			}
		}
	})
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "q/s")
}
