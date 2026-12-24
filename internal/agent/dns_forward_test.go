package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/dns"
	"relnet/internal/dns/dnstest"
	"relnet/internal/dnscfg"
	dnsfake "relnet/internal/dnscfg/fake"
	filterfake "relnet/internal/filter/fake"
)

// fakeResolver answers every A query on 127.0.0.1 with ip.
func fakeResolver(t *testing.T, ip string) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	a := netip.MustParseAddr(ip).As4()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			m.Response = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA,
				Class: dnsmessage.ClassINET, TTL: 5}, Body: &dnsmessage.AResource{A: a}}}
			b, _ := m.Pack()
			pc.WriteTo(b, from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// redirectDial sends the resolver's upstream traffic for each mesh
// address to a local fake resolver (the e2e harness does the same with
// its netstack); it records what was asked.
type redirectDial struct {
	mu    sync.Mutex
	to    map[netip.AddrPort]netip.AddrPort
	asked []netip.AddrPort
}

func setDNSDial(t *testing.T, to map[netip.AddrPort]netip.AddrPort) *redirectDial {
	r := &redirectDial{to: to}
	old := DNSDial
	DNSDial = func(netip.Addr) dns.DialFunc {
		return func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
			r.mu.Lock()
			r.asked = append(r.asked, addr)
			dst, ok := r.to[addr]
			r.mu.Unlock()
			if !ok {
				dst = netip.MustParseAddrPort("127.0.0.1:9") // nothing there
			}
			var d net.Dialer
			return d.DialContext(ctx, network, dst.String())
		}
	}
	t.Cleanup(func() { DNSDial = old })
	return r
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func exitDNSMap(version int64, forwarder bool) *cc.NetMap {
	e, _ := exitPeer("exit1", "100.64.0.2", true)
	e.DNSForwarder = forwarder
	z := dnsZone()
	z.Forward = []cc.DNSForward{{Domain: "corp.example.com", Via: []string{"100.64.0.7"}}}
	return &cc.NetMap{Version: version, Peers: []cc.NetMapPeer{e}, DNS: z}
}

// Q8: using an exit node that resolves, the resolver becomes the
// system's default one and forwards to the exit; split DNS goes to the
// router; the zone stays local. When the exit stops resolving, the
// system's DNS comes back.
func TestDNS6_ExitDNSClient(t *testing.T) {
	exitUp, corpUp := fakeResolver(t, "93.184.216.34"), fakeResolver(t, "10.20.0.80")
	dial := setDNSDial(t, map[netip.AddrPort]netip.AddrPort{ap("100.64.0.2:53"): exitUp, ap("100.64.0.7:53"): corpUp})
	s := newStub(t)
	s.setMap(exitDNSMap(1, true))
	cfg := &dnsfake.Configurator{}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, ExitNode: "exit1", ExitNodeDNS: true}).
		start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 5*time.Second, "default on", func() bool { return cfg.DefaultOn() })
	if c := cfg.Current(); !slices.Equal(c.Domains, []string{"mesh", "x.mesh", "corp.example.com"}) {
		t.Fatalf("domains %v", c.Domains)
	}
	eventually(t, 5*time.Second, "status", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && d.ExitVia == "exit1" && len(d.Forward) == 1 && d.Forward[0].Domain == "corp.example.com" &&
			slices.Equal(d.Forward[0].Via, []string{"100.64.0.7"})
	})
	addr := l.addr()
	if !dnsResolves(addr, "example.org", "93.184.216.34") || !dnsResolves(addr, "git.corp.example.com", "10.20.0.80") ||
		!dnsResolves(addr, "db.mesh", "100.64.0.2") {
		t.Fatal("resolution through the exit / router / zone")
	}
	dial.mu.Lock()
	asked := slices.Clone(dial.asked)
	dial.mu.Unlock()
	if !slices.Contains(asked, ap("100.64.0.2:53")) || !slices.Contains(asked, ap("100.64.0.7:53")) {
		t.Fatalf("upstreams asked %v", asked)
	}

	s.setMap(exitDNSMap(2, false)) // exit_dns off (or an old exit)
	eventually(t, 5*time.Second, "default off", func() bool { c := cfg.Current(); return c != nil && !c.Default })
	eventually(t, 5*time.Second, "status explains", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && d.ExitVia == "" && strings.Contains(d.Warning, "does not resolve names")
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if m, err := dnstest.Query(ctx, addr, "example.org", dnsmessage.TypeA); err != nil || m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("without exit DNS: %v %+v", err, m)
	}
}

// -exit-node-dns=false: never the default resolver, status says why.
func TestDNS6_ExitNodeDNSOff(t *testing.T) {
	s := newStub(t)
	s.setMap(exitDNSMap(1, true))
	cfg := &dnsfake.Configurator{}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, ExitNode: "exit1"}).
		start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 5*time.Second, "status", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && strings.Contains(d.Warning, "-exit-node-dns=false")
	})
	for _, set := range cfg.Sets() {
		if set.Default {
			t.Fatalf("default resolver with -exit-node-dns=false: %+v", set)
		}
	}
}

// -exit-node-strict: when the exit goes, the default resolver stays and
// answers SERVFAIL (no query leaves through the normal connection).
func TestDNS6_ExitGoneStrict(t *testing.T) {
	exitUp := fakeResolver(t, "93.184.216.34")
	setDNSDial(t, map[netip.AddrPort]netip.AddrPort{ap("100.64.0.2:53"): exitUp})
	s := newStub(t)
	s.setMap(exitDNSMap(1, true))
	cfg := &dnsfake.Configurator{}
	l := &dnsListener{t: t}
	newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, ExitNode: "exit1", ExitNodeDNS: true, ExitStrict: true}).
		start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 5*time.Second, "default on", func() bool { return cfg.DefaultOn() })
	s.setMap(&cc.NetMap{Version: 2, DNS: dnsZone()}) // the exit is gone
	addr := l.addr()
	eventually(t, 5*time.Second, "SERVFAIL", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		m, err := dnstest.Query(ctx, addr, "example.org", dnsmessage.TypeA)
		return err == nil && m.RCode == dnsmessage.RCodeServerFailure
	})
	if !cfg.DefaultOn() {
		t.Fatal("strict: the system's DNS came back")
	}
}

// A router gets dns.serve: the forwarder takes the policy. An exit node
// forwards only when some client uses it with the right to :53, through
// -exit-node-dns-upstream or the system's resolvers.
func TestDNS6_ForwarderPolicy(t *testing.T) {
	r, _ := mkPeer("client", "100.64.0.5")
	m := &cc.NetMap{Peers: []cc.NetMapPeer{r}}
	if exitClientsWithDNS(m) {
		t.Fatal("no rules: exit DNS")
	}
	m.Peers[0].AllowedIn = []cc.Rule{{All: true, Internet: true, Source: "acl"}}
	if exitClientsWithDNS(m) {
		t.Fatal("no dns rule: exit DNS")
	}
	m.Peers[0].AllowedIn = append(m.Peers[0].AllowedIn, cc.Rule{Ports: []int{53}, Source: "dns"})
	if !exitClientsWithDNS(m) {
		t.Fatal("client with the right to :53: no exit DNS")
	}

	old := SystemDNSUpstreams
	var calls atomic.Int32
	SystemDNSUpstreams = func(context.Context) ([]netip.AddrPort, error) {
		calls.Add(1)
		return []netip.AddrPort{ap("192.168.1.1:53")}, nil
	}
	t.Cleanup(func() { SystemDNSUpstreams = old })
	s := newStub(t)
	z := dnsZone()
	z.Serve = []cc.DNSUpstream{{Domain: "corp.example.com", Servers: []string{"10.20.0.53"}}}
	s.setMap(&cc.NetMap{Version: 1, DNS: z, Peers: m.Peers})
	l := &dnsListener{t: t}
	ev := &events{}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, AdvertiseExit: true}).
		start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(&dnsfake.Configurator{ModeName: dnscfg.ModeResolved}),
			withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}), withForwarder(newLoggingForwarder(ev)))
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(n.logs.String())
		}
	})
	eventually(t, 5*time.Second, "exit forwarder", func() bool {
		return strings.Contains(n.logs.String(), "resolving names for the clients of this exit node through [192.168.1.1:53]")
	})
	if c := calls.Load(); c != 1 {
		t.Fatalf("system resolvers read %d times", c)
	}
}
