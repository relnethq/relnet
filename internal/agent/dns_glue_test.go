package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/dns/dnstest"
	"relnet/internal/dnscfg"
	dnsfake "relnet/internal/dnscfg/fake"
)

// dnsListener is a Deps.DNSListen that records the addresses asked for and
// binds 127.0.0.1 instead (the mesh IP does not exist in unit tests).
// Ports in busy fail as if taken.
type dnsListener struct {
	t    *testing.T
	busy map[uint16]bool
	onUp func() // runs at the first call (checks the call order)
	// as53 makes the sockets report the port asked for (as if port 53
	// were bound), so the resolved path can be tested without root.
	as53  bool
	mu    sync.Mutex
	asked []netip.AddrPort
	pcs   []net.PacketConn
	lns   []net.Listener
}

func (l *dnsListener) listen(addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.asked) == 0 && l.onUp != nil {
		l.onUp()
	}
	l.asked = append(l.asked, addr)
	if l.busy[addr.Port()] {
		return nil, nil, errors.New("address already in use")
	}
	pc, ln, err := osDNSListen(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0))
	if err != nil {
		return nil, nil, err
	}
	l.pcs, l.lns = append(l.pcs, pc), append(l.lns, ln)
	if l.as53 {
		return portPC{pc, addr.Port()}, portLn{ln, addr.Port()}, nil
	}
	return pc, ln, nil
}

type portPC struct {
	net.PacketConn
	port uint16
}

func (p portPC) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p.port)}
}

type portLn struct {
	net.Listener
	port uint16
}

func (p portLn) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p.port)} }

func (l *dnsListener) addr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pcs) == 0 {
		return ""
	}
	return l.pcs[len(l.pcs)-1].LocalAddr().String()
}

func (l *dnsListener) port() uint16 {
	p, _ := netip.ParseAddrPort(l.addr())
	return p.Port()
}

func (l *dnsListener) askedFor() []netip.AddrPort {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.asked)
}

// closed reports whether the agent closed the sockets it was given.
func (l *dnsListener) closed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, pc := range l.pcs {
		if err := pc.SetReadDeadline(time.Time{}); err == nil {
			return false
		}
	}
	return len(l.pcs) > 0
}

// dnsZone is the zone of the stub's self (100.64.0.1, "self") in network x,
// seeing db at 100.64.0.2.
func dnsZone() *cc.NetMapDNS {
	return &cc.NetMapDNS{Suffix: "mesh", Domains: []string{"mesh", "x.mesh"}, Records: []cc.DNSRecord{
		{Name: "self.mesh", Type: "A", Value: stubSelfIP},
		{Name: "self.x.mesh", Type: "A", Value: stubSelfIP},
		{Name: "db.mesh", Type: "A", Value: "100.64.0.2"},
		{Name: "db.x.mesh", Type: "A", Value: "100.64.0.2"},
		{Name: "pg.mesh", Type: "CNAME", Value: "db.mesh"},
	}}
}

func dnsStatusOf(t *testing.T, n *node) *StatusDNS {
	st, _, err := ReadStatus(n.opts.StateDir)
	if err != nil || st == nil {
		return nil
	}
	return st.DNS
}

func dnsResolves(addr, name, want string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m, err := dnstest.Query(ctx, addr, name, dnsmessage.TypeA)
	return err == nil && slices.Equal(dnstest.Addrs(m), []string{want})
}

// The resolver binds the mesh IP on port 53 once the interface is up,
// serves the map's zone and points the OS at it; going down clears the OS
// and closes the sockets.
func TestDNS_AgentServesZone(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	// resolver-dir: unit tests cannot bind port 53, and resolved takes no
	// other port.
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto})
	var upFirst bool
	l := &dnsListener{t: t}
	l.onUp = func() { upFirst = slices.Contains(n.net.Log(), "up "+ifname) }
	n.start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))

	eventually(t, 3*time.Second, "db.mesh resolves", func() bool { return l.addr() != "" && dnsResolves(l.addr(), "db.mesh", "100.64.0.2") })
	if !upFirst {
		t.Fatal("DNSListen called before the interface was up")
	}
	if got := l.askedFor(); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort(stubSelfIP + ":53")}) {
		t.Fatalf("DNSListen asked for %v", got)
	}
	if !dnsResolves(l.addr(), "PG.mesh", "100.64.0.2") || !dnsResolves(l.addr(), "self.x.mesh", stubSelfIP) {
		t.Fatal("alias or network name does not resolve")
	}
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	want := dnscfg.Settings{Iface: ifname, Server: netip.AddrPortFrom(netip.MustParseAddr(stubSelfIP), l.port()), Domains: []string{"mesh", "x.mesh"}}
	if got := cfg.Current(); got.Iface != want.Iface || got.Server != want.Server || !slices.Equal(got.Domains, want.Domains) {
		t.Fatalf("settings %+v, want %+v", got, want)
	}
	eventually(t, 10*time.Second, "status dns", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && d.Mode == dnscfg.ModeResolverDir && slices.Equal(d.Domains, []string{"mesh", "x.mesh"})
	})

	// A new map: the zone follows (db gone, web in).
	z := dnsZone()
	z.Records = []cc.DNSRecord{{Name: "web.mesh", Type: "A", Value: "100.64.0.3"}}
	s.setMap(&cc.NetMap{Version: 2, DNS: z})
	eventually(t, 3*time.Second, "new zone", func() bool { return dnsResolves(l.addr(), "web.mesh", "100.64.0.3") })
	if dnsResolves(l.addr(), "db.mesh", "100.64.0.2") {
		t.Fatal("old record still served")
	}
	if len(cfg.Sets()) != 1 {
		t.Fatalf("same domains set again: %+v", cfg.Sets())
	}

	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if cfg.Current() != nil || !slices.Contains(cfg.Log(), "clear") {
		t.Fatalf("OS not cleared: %v", cfg.Log())
	}
	log := n.net.Log()
	if i := slices.Index(log, "down "+ifname); i < 0 {
		t.Fatalf("no down: %v", log)
	}
	if !l.closed() {
		t.Fatal("sockets left open")
	}
}

// systemd-resolved on port 53: Settings carry ip:53 and both domains.
func TestDNS_AgentResolvedPort53(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolved}
	l := &dnsListener{t: t, as53: true}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	want := netip.MustParseAddrPort(stubSelfIP + ":53")
	if got := cfg.Current(); got.Server != want || got.Iface != ifname || !slices.Equal(got.Domains, []string{"mesh", "x.mesh"}) {
		t.Fatalf("settings %+v", got)
	}
	eventually(t, 3*time.Second, "status", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && d.Server == want.String() && d.Mode == dnscfg.ModeResolved && d.Warning == ""
	})
}

// Port 53 taken: another port, reported in status; the OS is pointed at it
// (resolver-dir takes a port).
func TestDNS_AgentFallbackPort(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}
	l := &dnsListener{t: t, busy: map[uint16]bool{53: true}}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	if got := l.askedFor(); len(got) != 2 || got[0].Port() != 53 || got[1].Port() != 0 {
		t.Fatalf("DNSListen asked for %v", got)
	}
	if got := cfg.Current().Server; got.Port() != l.port() || got.Port() == 53 {
		t.Fatalf("server %v, listening on %d", got, l.port())
	}
	eventually(t, 10*time.Second, "status warns", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && strings.Contains(d.Warning, "port 53") && d.Server == cfg.Current().Server.String()
	})
}

// systemd-resolved on a fallback port: dnscfg gets ip:port (resolvectl
// takes it from systemd 246; older ones fail and status says so).
func TestDNS_AgentResolvedFallbackPort(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolved}
	l := &dnsListener{t: t, busy: map[uint16]bool{53: true}}
	newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	if got := cfg.Current().Server; got.Port() != l.port() || got.Port() == 53 {
		t.Fatalf("server %v, listening on %d", got, l.port())
	}
}

// An explicit -dns-port that cannot be bound: no DNS, the node still runs.
func TestDNS_AgentExplicitPortBusy(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	l := &dnsListener{t: t, busy: map[uint16]bool{5353: true}}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, DNSPort: 5353}).start(fake.New(epoch), withDNSListen(l.listen))
	eventually(t, 3*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	if got := l.askedFor(); len(got) != 1 || got[0].Port() != 5353 {
		t.Fatalf("DNSListen asked for %v", got)
	}
	if !strings.Contains(n.logs.String(), "internal DNS off") {
		t.Fatalf("logs:\n%s", n.logs)
	}
	if st, _, _ := ReadStatus(n.opts.StateDir); st.DNS != nil {
		t.Fatalf("status dns %+v", st.DNS)
	}
}

// No systemd-resolved (mode none): nothing is configured and status says
// how to do it by hand.
func TestDNS_AgentModeNoneWarns(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeNone}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 10*time.Second, "status warns", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && d.Mode == dnscfg.ModeNone && strings.Contains(d.Warning, "not configured") && slices.Equal(d.Domains, []string{"mesh", "x.mesh"})
	})
	if len(cfg.Sets()) != 0 {
		t.Fatal("mode none was set")
	}
}

// A control server without DNS (no dns block): the resolver runs but has
// nothing, and the OS is not pointed at it.
func TestDNS_AgentNoZone(t *testing.T) {
	s := newStub(t)
	s.set(1)
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	eventually(t, 3*time.Second, "resolver up", func() bool { return l.addr() != "" })
	m, err := dnstest.Query(context.Background(), l.addr(), "db.mesh", dnsmessage.TypeA)
	if err != nil || m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("no zone: %v %v", m, err)
	}
	if len(cfg.Sets()) != 0 {
		t.Fatalf("OS set without a zone: %+v", cfg.Sets())
	}
	// The zone appears later: now the OS is set.
	s.setMap(&cc.NetMap{Version: 2, DNS: dnsZone()})
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
}

// DNS turned off for the whole network: the OS goes back to its own
// servers, also from an exit node's with -exit-node-strict, and status says
// why; on again brings all of it back.
func TestDNS_AgentNetworkDNSOff(t *testing.T) {
	exitUp := fakeResolver(t, "93.184.216.34")
	setDNSDial(t, map[netip.AddrPort]netip.AddrPort{ap("100.64.0.2:53"): exitUp})
	s := newStub(t)
	s.setMap(exitDNSMap(1, true))
	cfg := &dnsfake.Configurator{}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, ExitNode: "exit1", ExitNodeDNS: true, ExitStrict: true}).
		start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 5*time.Second, "default on", func() bool { return cfg.DefaultOn() })
	off := exitDNSMap(2, false)
	off.DNS = nil
	s.setMap(off)
	eventually(t, 5*time.Second, "OS cleared", func() bool { return cfg.Current() == nil })
	eventually(t, 5*time.Second, "status says so", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.DNS != nil && strings.Contains(st.DNS.Warning, "DNS is off in this network") && len(st.DNS.Domains) == 0 && st.DNS.ExitVia == ""
	})
	for _, name := range []string{"db.mesh", "example.org"} {
		m, err := dnstest.Query(context.Background(), l.addr(), name, dnsmessage.TypeA)
		if err != nil || m.RCode != dnsmessage.RCodeRefused {
			t.Errorf("%s with DNS off: %v %v", name, m, err)
		}
	}
	s.setMap(exitDNSMap(3, true))
	eventually(t, 5*time.Second, "OS set again", func() bool { return cfg.Current() != nil && cfg.DefaultOn() })
	eventually(t, 5*time.Second, "warning gone", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.DNS != nil && !strings.Contains(st.DNS.Warning, "DNS is off")
	})
}

// sharedConfig is a fake configurator on a machine where another
// interface may hold a domain already: Set leaves it out and reports it
// through Domains and Warning, as dnscfg does.
type sharedConfig struct {
	*dnsfake.Configurator
	mu      sync.Mutex
	held    map[string]string // domain → interface of another agent
	domains []string
	warning string
}

func (c *sharedConfig) Set(ctx context.Context, st dnscfg.Settings) error {
	c.mu.Lock()
	var got []string
	c.warning = ""
	for _, d := range st.Domains {
		if o := c.held[d]; o != "" && o != st.Iface {
			c.warning = "left " + d + " alone: routed to " + o
			continue
		}
		got = append(got, d)
	}
	c.domains = got
	c.mu.Unlock()
	st.Domains = got
	return c.Configurator.Set(ctx, st)
}

func (c *sharedConfig) Domains() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.domains)
}

func (c *sharedConfig) Warning() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.warning
}

func (c *sharedConfig) hold(domain, iface string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held[domain] = iface
}

// Two agents on the same suffix (Q8): the second one routes only
// <network>.<suffix> and warns; when the first goes, it claims <suffix>
// on its re-check timer (≤ 30 s).
func TestDNS_AgentSecondAgentSameSuffix(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &sharedConfig{Configurator: &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}, held: map[string]string{"mesh": "utun3"}}
	l := &dnsListener{t: t}
	clk := fake.New(epoch)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(clk, withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	if got := cfg.Current().Domains; !slices.Equal(got, []string{"x.mesh"}) {
		t.Fatalf("second agent domains %v", got)
	}
	eventually(t, 10*time.Second, "status warns", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && strings.Contains(d.Warning, "utun3") && slices.Equal(d.Domains, []string{"x.mesh"})
	})
	// The first agent goes: the timer claims the suffix.
	cfg.hold("mesh", "")
	eventually(t, 3*time.Second, "suffix claimed", func() bool {
		clk.Advance(dnsReclaimEvery)
		c := cfg.Current()
		return c != nil && slices.Equal(c.Domains, []string{"mesh", "x.mesh"})
	})
	eventually(t, 10*time.Second, "status clean", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && d.Warning == "" && slices.Equal(d.Domains, []string{"mesh", "x.mesh"})
	})
}

// The OS configuration failing keeps DNS running and retries on the next
// map.
func TestDNS_AgentOSConfigFails(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir, Err: errors.New("resolver: boom")}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "resolver up", func() bool { return l.addr() != "" && dnsResolves(l.addr(), "db.mesh", "100.64.0.2") })
	eventually(t, 10*time.Second, "status warns", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && strings.Contains(d.Warning, "boom")
	})
	before := len(cfg.Log())
	s.setMap(&cc.NetMap{Version: 2, DNS: dnsZone()})
	eventually(t, 3*time.Second, "retried", func() bool { return len(cfg.Log()) > before })
}

// searchConfig is a sharedConfig whose search domains another relnet
// network may hold (only the first network gets short names, Q10).
type searchConfig struct {
	*sharedConfig
	mu     sync.Mutex
	other  bool // another network has short names
	search []string
}

func (c *searchConfig) Set(ctx context.Context, st dnscfg.Settings) error {
	c.mu.Lock()
	c.search = nil
	if !c.other {
		c.search = slices.Clone(st.Search)
	}
	st.Search = slices.Clone(c.search)
	c.mu.Unlock()
	return c.sharedConfig.Set(ctx, st)
}

func (c *searchConfig) Search() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.search)
}

func (c *searchConfig) setOther(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.other = v
}

// M5 (Q10): the map's dns.search reaches the OS; a map without it sets
// none (the M4 settings), and turning it on or off sets the OS again.
func TestDNS5_AgentSearch(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto})
	n.start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	if got := cfg.Current().Search; got != nil {
		t.Fatalf("search without dns.search: %q", got)
	}
	z := dnsZone()
	z.Search = []string{"mesh"}
	s.setMap(&cc.NetMap{Version: 2, DNS: z})
	eventually(t, 3*time.Second, "search set", func() bool { c := cfg.Current(); return c != nil && slices.Equal(c.Search, []string{"mesh"}) })
	if got := cfg.Current().Domains; !slices.Equal(got, []string{"mesh", "x.mesh"}) {
		t.Fatalf("domains %q", got)
	}
	eventually(t, 3*time.Second, "status search", func() bool { d := dnsStatusOf(t, n); return d != nil && slices.Equal(d.Search, []string{"mesh"}) })
	s.setMap(&cc.NetMap{Version: 3, DNS: dnsZone()})
	eventually(t, 3*time.Second, "search off", func() bool { c := cfg.Current(); return c != nil && c.Search == nil })
	if n := len(cfg.Sets()); n != 3 {
		t.Fatalf("%d Sets, want 3 (off, on, off): %+v", n, cfg.Sets())
	}
}

// Q10: when another relnet network has short names, this one waits and
// takes them over on its re-check timer once they are free.
func TestDNS5_AgentSearchTakenOver(t *testing.T) {
	s := newStub(t)
	z := dnsZone()
	z.Search = []string{"mesh"}
	s.setMap(&cc.NetMap{Version: 1, DNS: z})
	cfg := &searchConfig{sharedConfig: &sharedConfig{Configurator: &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}, held: map[string]string{}}, other: true}
	l := &dnsListener{t: t}
	clk := fake.New(epoch)
	newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(clk, withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 3*time.Second, "OS configured", func() bool { return cfg.Current() != nil })
	if got := cfg.Search(); got != nil {
		t.Fatalf("search while another network has it: %q", got)
	}
	cfg.setOther(false)
	eventually(t, 3*time.Second, "search taken over", func() bool {
		clk.Advance(dnsReclaimEvery)
		return slices.Equal(cfg.Search(), []string{"mesh"})
	})
}

// Status explains what the resolver cannot do: no tag names in a network
// called "tag" (Q11). M6 (Q8): the M5 note "not through the exit node" is
// gone; an exit node that is not in use says nothing about DNS.
func TestDNS5_AgentWarnings(t *testing.T) {
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, Network: cc.Network{ID: "net_x", Name: "tag", CIDR: "100.64.0.0/10", Policy: "open"}, DNS: dnsZone()})
	cfg := &dnsfake.Configurator{ModeName: dnscfg.ModeResolverDir}
	l := &dnsListener{t: t}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto, ExitNode: "exit1"}).
		start(fake.New(epoch), withDNSListen(l.listen), withDNSConfig(cfg))
	eventually(t, 10*time.Second, "status warns", func() bool {
		d := dnsStatusOf(t, n)
		return d != nil && strings.Contains(d.Warning, `called "tag"`) && !strings.Contains(d.Warning, "exit node")
	})
}

// Only the local machine may ask (Q11): its mesh IP and loopback; the
// resolver binds the mesh IP.
func TestDNS_AgentAnswersOnlyLocal(t *testing.T) {
	allow := dnsAllow(netip.MustParseAddr(stubSelfIP))
	for ip, want := range map[string]bool{stubSelfIP: true, "127.0.0.1": true, "::1": true, "100.64.0.2": false, "192.168.1.10": false} {
		if got := allow(netip.MustParseAddr(ip)); got != want {
			t.Errorf("allow(%s) = %v", ip, got)
		}
	}
	s := newStub(t)
	s.setMap(&cc.NetMap{Version: 1, DNS: dnsZone()})
	l := &dnsListener{t: t}
	newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", DNS: DNSAuto}).start(fake.New(epoch), withDNSListen(l.listen))
	eventually(t, 3*time.Second, "loopback answered", func() bool { return l.addr() != "" && dnsResolves(l.addr(), "db.mesh", "100.64.0.2") })
	if got := l.askedFor(); len(got) == 0 || got[0].Addr() != netip.MustParseAddr(stubSelfIP) {
		t.Fatalf("DNSListen asked for %v", got)
	}
}
