package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/dns"
	"relnet/internal/dnscfg"
	"relnet/internal/execx"
)

// Internal DNS of the agent (stream D): the resolver on the
// mesh IP (internal/dns) and the OS configuration (Deps.DNSConfig).
// Signatures frozen in run.go; bodies are D's.

const (
	dnsReclaimEvery = 30 * time.Second // retry to claim <suffix> (PROTOCOL-M4 1.3: ≤ 30 s)
	dnsOSTimeout    = 10 * time.Second // one resolvectl / /etc/resolver change
	dnsStopWait     = 2 * time.Second
)

// DNSDial (M6) gives the resolver of the agent whose mesh IP is self its
// way to upstreams (split DNS routers and the exit node through the mesh;
// a router's or exit's own upstreams outside it). nil, or a nil result =
// the OS's sockets (net.Dialer, never Bypass: H12). e2e, whose dataplane
// is a netstack, replaces it.
var DNSDial func(self netip.Addr) dns.DialFunc

// SystemDNSUpstreams (M6) reads the resolvers an exit node forwards its
// clients' queries to when -exit-node-dns-upstream is not given (Q26,
// SP6). Tests replace it.
var SystemDNSUpstreams = func(ctx context.Context) ([]netip.AddrPort, error) {
	return dns.SystemUpstreams(ctx, execx.New(), "/")
}

// systemDNSEvery is how often an exit node rereads the system's resolvers.
const systemDNSEvery = 5 * time.Minute

// dnsRun is the running resolver of one agent (agent.dns).
type dnsRun struct {
	srv    dns.Forwarder
	allow  func(netip.Addr) bool // who may ask: the mesh IP and loopback (Q11)
	server netip.AddrPort        // where it listens: mesh IP and port
	pc     net.PacketConn
	ln     net.Listener
	// osServer is where the OS resolver is pointed: server, or on macOS
	// the loopback twin (lpc, lln; nil = none), see dnsLoopback.
	osServer netip.AddrPort
	lpc      net.PacketConn
	lln      net.Listener
	cancel   context.CancelFunc
	done     chan struct{}

	mu       sync.Mutex
	cfg      dnscfg.Configurator // nil = leave the OS alone
	ifname   string
	portNote string        // the fallback-port warning, if any
	zone     *cc.NetMapDNS // last map's dns block
	netName  string        // last map's network name
	asked    []string      // domains last given to cfg.Set (nil = none)
	applied  []string      // what cfg configured of them (dnscfg.Domains)
	// M5 short names (Q10): search domains last given to cfg.Set and what
	// cfg configured of them (only the first relnet network gets them).
	askedSearch   []string
	appliedSearch []string
	warning       string
	reclaim       func() bool // pending re-claim timer
	stopped       bool

	// M6 (dnsForwardOnMap). Client: the split DNS domains the OS routes
	// here (fwdDomains, with their routers for status), whether every
	// other query goes here too (dnsDefault: the exit node resolves, or
	// it is gone with -exit-node-strict; askedDefault: what dnscfg got)
	// and through which exit (exitVia, exitAddr); exitNote explains in
	// status why it does not. Forwarder: its policy and the system's
	// resolvers, reread every systemDNSEvery.
	fwdDomains   []string
	forward      []StatusDNSForward
	dnsDefault   bool
	askedDefault bool
	exitVia      string
	exitAddr     netip.AddrPort
	exitNote     string
	exitDNSUsed  bool
	sysUps       []netip.AddrPort
	sysUpsAt     time.Time
	policy       dns.ForwardPolicy
}

func (a *agent) dnsRun() *dnsRun { return a.dns.Load() }

// dnsLoopback (macOS, checked on a real Mac): the resolver also
// listens on 127.0.0.1 and the OS (/etc/resolver, short names, DNS through
// the exit) is pointed there. With an exit node the utun is configd's
// primary service, and mDNSResponder's queries to the utun's own mesh IP
// go INTO the utun instead of being delivered locally (481 packets, 0
// answered); on loopback they are answered (20/20).
var dnsLoopback = runtime.GOOS == "darwin"

// dnsAllow is who may ask the resolver: the mesh IP and loopback (Q11).
func dnsAllow(self netip.Addr) func(netip.Addr) bool {
	return func(src netip.Addr) bool { return src == self || src.IsLoopback() }
}

// dnsStart starts the resolver on the mesh IP (Options.DNS, DNSPort;
// Deps.DNSListen) once the interface is up. Off ("", "off") = nothing.
//
// With DNSPort 0 it tries port 53 and, if that fails (mDNSResponder,
// dnsmasq, systemd-resolved, Docker...), any free port: the OS is then
// pointed at that port where it can (macOS) and status says so.
func (a *agent) dnsStart(ctx context.Context) error {
	if a.o.DNS == "" || a.o.DNS == DNSOff {
		return nil
	}
	listen := a.d.DNSListen
	if listen == nil {
		listen = osDNSListen
	}
	ip := a.id.IP
	port, explicit := a.o.DNSPort, a.o.DNSPort != 0
	if !explicit {
		port = 53
	}
	pc, ln, err := listen(netip.AddrPortFrom(ip, uint16(port)))
	note := ""
	if err != nil && !explicit {
		err53 := err
		if pc, ln, err = listen(netip.AddrPortFrom(ip, 0)); err == nil {
			note = fmt.Sprintf("port 53 on %s is not available (%v)", ip, err53)
		}
	}
	if err != nil {
		return fmt.Errorf("resolver on %s: %w", netip.AddrPortFrom(ip, uint16(port)), err)
	}
	actual := uint16(port)
	if p, ok := socketPort(pc.LocalAddr()); ok {
		actual = p
	}
	if ln != nil {
		if p, ok := socketPort(ln.Addr()); ok && p != actual {
			a.logf("relnet: dns: TCP port %d differs from UDP port %d; answering over UDP only", p, actual)
			ln.Close()
			ln = nil
		}
	}
	if note != "" {
		note += fmt.Sprintf("; the resolver listens on port %d", actual)
	}
	allow := dnsAllow(ip)
	// M6: peers may use the forwarder (only once it has a policy, and only
	// those the filter let reach :53).
	allowPeer := func(src netip.Addr) bool { return meshV4.Contains(src) && src != ip }
	var dial dns.DialFunc
	if a.d.DNSDial != nil {
		dial = a.d.DNSDial
	} else if DNSDial != nil {
		dial = DNSDial(ip)
	}
	srv := dns.NewServerWith(allow, allowPeer, dial, a.logf)
	sctx, cancel := context.WithCancel(context.Background())
	r := &dnsRun{
		srv: srv, allow: allow, server: netip.AddrPortFrom(ip, actual), pc: pc, ln: ln, cancel: cancel, done: make(chan struct{}),
		cfg: a.d.DNSConfig, ifname: a.dp.Ifname, portNote: note,
	}
	r.osServer = r.server
	if dnsLoopback && a.d.DNSListen == nil {
		lo := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), actual)
		lpc, lln, lerr := osDNSListen(lo)
		if lerr != nil {
			lpc, lln, lerr = osDNSListen(netip.AddrPortFrom(lo.Addr(), 0))
		}
		if lerr != nil {
			a.logf("relnet: dns: no loopback twin (%v); the system resolver goes to %s", lerr, r.server)
		} else {
			r.lpc, r.lln = lpc, lln
			if p, ok := socketPort(lpc.LocalAddr()); ok {
				r.osServer = netip.AddrPortFrom(lo.Addr(), p)
			}
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := srv.Serve(sctx, pc, ln); err != nil && sctx.Err() == nil {
			a.logf("relnet: dns: resolver stopped: %v", err)
		}
	})
	if r.lpc != nil {
		wg.Go(func() {
			if err := srv.Serve(sctx, r.lpc, r.lln); err != nil && sctx.Err() == nil {
				a.logf("relnet: dns: loopback resolver stopped: %v", err)
			}
		})
	}
	go func() {
		wg.Wait()
		close(r.done)
	}()
	a.dns.Store(r)
	r.mu.Lock()
	r.warning = r.warn("")
	r.mu.Unlock()
	if note != "" {
		a.logf("relnet: dns: %s", note)
	}
	a.logf("relnet: dns: resolver on %s", r.server)
	if r.osServer != r.server {
		a.logf("relnet: dns: and on %s for this Mac's own queries", r.osServer)
	}
	return nil
}

// osDNSListen opens UDP and TCP on addr; with port 0 both get the same
// free port.
func osDNSListen(addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
	var err error
	for range 10 {
		var pc *net.UDPConn
		if pc, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr)); err != nil {
			return nil, nil, err
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ln, lerr := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr.Addr(), uint16(port))))
		if lerr == nil {
			return pc, ln, nil
		}
		pc.Close()
		err = lerr
		if addr.Port() != 0 {
			break // a fixed port: no other try
		}
	}
	return nil, nil, err
}

func socketPort(a net.Addr) (uint16, bool) {
	switch v := a.(type) {
	case *net.UDPAddr:
		return uint16(v.Port), true
	case *net.TCPAddr:
		return uint16(v.Port), true
	}
	if a == nil {
		return 0, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap.Port(), err == nil
}

// dnsOnMap loads m.DNS into the resolver and the OS configuration.
func (a *agent) dnsOnMap(m *cc.NetMap) {
	r := a.dnsRun()
	if r == nil {
		return
	}
	z := dns.ZoneFromNetMap(m)
	r.mu.Lock()
	r.zone, r.netName = m.DNS, m.Network.Name
	// M6: split DNS domains go to the OS with the zone's (the default
	// resolver waits for dnsForwardOnMap, which knows the exit node).
	r.fwdDomains, r.forward = nil, nil
	for _, f := range z.Forward {
		r.fwdDomains = append(r.fwdDomains, f.Domain)
		sf := StatusDNSForward{Domain: f.Domain}
		for _, v := range f.Via {
			sf.Via = append(sf.Via, v.Addr().String())
		}
		r.forward = append(r.forward, sf)
	}
	if m.DNS != nil { // off: not even until dnsForwardOnMap does the exit node get queries
		z.Default = r.defaultZone()
	}
	r.srv.SetZone(z)
	a.dnsApply(r)
	r.mu.Unlock()
	a.publish() // status.json shows the new DNS state now, not at the next tick
}

// dnsApply points the OS at the resolver for the zone's domains (r.mu
// held). Rules (PROTOCOL-M4 1.2, 1.3):
//   - no zone (the control server sent no dns block) → nothing routed;
//   - the resolver may be on a fallback port: dnscfg takes ip:port
//     (/etc/resolver "port", resolvectl from systemd 246) or fails, and
//     the failure ends up in status;
//   - dnscfg leaves out a domain someone else routes already (a second
//     agent on the same suffix; dnscfg.Domains/Warning say which): a timer
//     asks again to claim it when that agent goes.
func (a *agent) dnsApply(r *dnsRun) {
	if r.stopped {
		return
	}
	if r.reclaim != nil {
		r.reclaim()
		r.reclaim = nil
	}
	if r.cfg == nil || r.cfg.Mode() == dnscfg.ModeNone {
		r.warning = r.warn("")
		return
	}
	var want, wantSearch []string
	if r.zone != nil {
		want = slices.Clone(r.zone.Domains)
		wantSearch = slices.Clone(r.zone.Search)
		for _, d := range r.fwdDomains { // M6 split DNS
			if !slices.Contains(want, d) {
				want = append(want, d)
			}
		}
	}
	extra := ""
	// Set again when the domains or search domains change, and while part
	// of them is missing (someone else held it) to take it over.
	if !slices.Equal(want, r.asked) || (want != nil && r.asked == nil) || len(r.applied) < len(r.asked) ||
		!slices.Equal(wantSearch, r.askedSearch) || len(r.appliedSearch) < len(r.askedSearch) ||
		r.dnsDefault != r.askedDefault {
		ctx, cancel := context.WithTimeout(context.Background(), dnsOSTimeout)
		var err error
		if len(want) == 0 {
			err = r.cfg.Clear(ctx)
			if err == nil {
				r.asked, r.applied, r.askedSearch, r.appliedSearch, r.askedDefault = nil, nil, nil, nil, false
			}
		} else {
			err = r.cfg.Set(ctx, dnscfg.Settings{Iface: r.ifname, Server: r.osServer, Domains: want, Search: wantSearch, Default: r.dnsDefault})
			r.asked, r.applied, r.askedSearch, r.appliedSearch, r.askedDefault = nil, nil, nil, nil, false
			if err == nil {
				r.asked, r.askedDefault = want, r.dnsDefault
				if r.dnsDefault {
					a.logf("relnet: dns: every other query goes to %s (exit node %s)", r.osServer, r.exitVia)
				}
				r.applied = dnscfg.Domains(r.cfg)
				if r.applied == nil {
					r.applied = want // a Configurator that does not report did it all
				}
				r.askedSearch, r.appliedSearch = wantSearch, wantSearch
				if _, reports := r.cfg.(interface{ Search() []string }); reports {
					r.appliedSearch = dnscfg.Search(r.cfg)
				}
				a.logf("relnet: dns: %s queries go to %s (%s)", strings.Join(r.applied, ", "), r.osServer, r.cfg.Mode())
				if len(r.appliedSearch) > 0 {
					a.logf("relnet: dns: short names on: %s searched", strings.Join(r.appliedSearch, ", "))
				}
			}
		}
		cancel()
		if err != nil {
			a.logf("relnet: dns: configuring the system resolver: %v", err)
			extra = "configuring the system resolver failed: " + err.Error()
		}
	}
	if w := dnscfg.Warning(r.cfg); w != "" {
		extra = joinNote(extra, w)
	}
	if len(r.applied) < len(r.asked) || len(r.appliedSearch) < len(r.askedSearch) {
		r.reclaim = a.clk.AfterFunc(dnsReclaimEvery, func() {
			r.mu.Lock()
			a.dnsApply(r)
			r.mu.Unlock()
			a.poke() // the loop publishes the new status
		})
	}
	r.warning = r.warn(extra)
}

// warn composes status.dns.warning (r.mu held).
func (r *dnsRun) warn(extra string) string {
	w := r.portNote
	switch {
	case r.zone == nil && r.netName != "":
		// The control server sent a map without DNS.
		return joinNote(joinNote(w, "DNS is off in this network: its names do not resolve"), r.exitNote)
	case r.cfg == nil:
	case r.cfg.Mode() == dnscfg.ModeNone:
		domains := "the mesh domains"
		if r.zone != nil && len(r.zone.Domains) > 0 {
			domains = strings.Join(r.zone.Domains, ", ")
		}
		w = joinNote(w, fmt.Sprintf("the system resolver was not configured (no systemd-resolved): send queries for %s to %s yourself (e.g. dnsmasq server=/%s/%s#%d)",
			domains, r.server, firstOr(r.zone, "mesh"), r.server.Addr(), r.server.Port()))
	}
	w = joinNote(w, extra)
	// M5: what this resolver cannot do.
	if r.zone != nil && r.netName == "tag" {
		// Q11: the name is reserved since M5; an older network keeps it,
		// and the control server serves it no tag names.
		w = joinNote(w, fmt.Sprintf(`this network is called "tag", so <tag>.tag.%s names are off here (rename the network to get them)`,
			firstOr(r.zone, "mesh")))
	}
	// M6: why names outside the mesh do not go through the exit node.
	w = joinNote(w, r.exitNote)
	return w
}

func firstOr(z *cc.NetMapDNS, def string) string {
	if z != nil && z.Suffix != "" {
		return z.Suffix
	}
	return def
}

func joinNote(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// dnsStop clears the OS configuration and stops the resolver.
func (a *agent) dnsStop() {
	r := a.dnsRun()
	if r == nil {
		return
	}
	a.dns.Store(nil)
	r.mu.Lock()
	r.stopped = true
	if r.reclaim != nil {
		r.reclaim()
		r.reclaim = nil
	}
	if r.cfg != nil {
		ctx, cancel := context.WithTimeout(context.Background(), dnsOSTimeout)
		if err := r.cfg.Clear(ctx); err != nil {
			a.logf("relnet: dns: clearing the system resolver: %v", err)
		}
		cancel()
		r.asked, r.applied = nil, nil
	}
	r.mu.Unlock()
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(dnsStopWait):
		a.logf("relnet: dns: resolver did not stop in %v", dnsStopWait)
	}
	err := r.pc.Close()
	if r.ln != nil {
		err = errors.Join(err, r.ln.Close())
	}
	if r.lpc != nil {
		err = errors.Join(err, r.lpc.Close())
	}
	if r.lln != nil {
		err = errors.Join(err, r.lln.Close())
	}
	if err != nil {
		a.logf("relnet: dns: closing sockets: %v", err)
	}
}

// dnsStatus is status.json's dns block (nil = DNS off).
func (a *agent) dnsStatus() *StatusDNS {
	r := a.dnsRun()
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	mode := dnscfg.ModeNone
	if r.cfg != nil {
		mode = r.cfg.Mode()
	}
	domains := slices.Clone(r.applied)
	if domains == nil && mode == dnscfg.ModeNone && r.zone != nil {
		domains = slices.Clone(r.zone.Domains) // served, though the OS does not route them here
	}
	if domains == nil {
		domains = []string{}
	}
	exitVia := ""
	if r.askedDefault && r.exitVia != "" {
		exitVia = r.exitVia
	}
	return &StatusDNS{Mode: mode, Server: r.server.String(), Domains: domains, Search: slices.Clone(r.appliedSearch), Warning: r.warning,
		ExitVia: exitVia, Forward: slices.Clone(r.forward)}
}

// meshV4 is the mesh range: the forwarder's peers come from it.
var meshV4 = netip.MustParsePrefix("100.64.0.0/10")

// defaultZone is Zone.Default from r's state (r.mu held): the exit node's
// resolver while it resolves for us, an unusable address (SERVFAIL) while
// it is gone with -exit-node-strict, nothing otherwise.
func (r *dnsRun) defaultZone() []netip.AddrPort {
	switch {
	case !r.dnsDefault:
		return nil
	case r.exitVia == "":
		return []netip.AddrPort{{}}
	}
	return []netip.AddrPort{r.exitAddr}
}

// dnsForwardOnMap (M6, stream D; docs/PROTOCOL-M6.md §5) applies the map's
// DNS forwarding after dnsOnMap and routesOnMap:
//   - client: using an exit node with Peer.dns_forwarder and
//     Options.ExitNodeDNS (Q8, default on), every query that is neither
//     the zone's nor a split domain's goes to the exit's resolver
//     (Zone.Default) and the agent's resolver becomes the system's
//     default one (dnscfg.Settings.Default, SP5). When the exit goes, the
//     system's DNS comes back; with -exit-node-strict the default stays
//     and answers SERVFAIL (no leak through the normal connection).
//   - router: dns.serve, through the LAN servers it names;
//   - exit node: with -advertise-exit-node and peers that use it with the
//     right to :53 (the control gives it only with exit_dns), any name,
//     through -exit-node-dns-upstream or the system's resolvers (Q26).
func (a *agent) dnsForwardOnMap(m *cc.NetMap) {
	r := a.dnsRun()
	if r == nil || m == nil {
		return
	}
	// Client: the exit node's resolver.
	via, viaAddr := "", netip.AddrPort{}
	exitName := a.rts.exitName
	if exitName != "" {
		for _, p := range m.Peers {
			if p.Name == exitName && p.DNSForwarder {
				if ip, err := netip.ParseAddr(p.IP); err == nil {
					via, viaAddr = exitName, netip.AddrPortFrom(ip, 53)
				}
			}
		}
	}
	// Forwarder side.
	pol := dns.ForwardPolicy{}
	if m.DNS != nil {
		for _, u := range m.DNS.Serve {
			up := dns.Upstream{Domain: u.Domain}
			for _, s := range u.Servers {
				if ip, err := netip.ParseAddr(s); err == nil {
					up.Servers = append(up.Servers, netip.AddrPortFrom(ip.Unmap(), 53))
				}
			}
			pol.Serve = append(pol.Serve, up)
		}
	}
	if a.o.AdvertiseExit && exitClientsWithDNS(m) {
		pol.Exit = true
		pol.ExitUpstreams = slices.Clone(a.o.ExitNodeDNSUpstream)
	}

	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	a.dnsForwardApply(r, m, pol, exitName, via, viaAddr)
	r.mu.Unlock()
	a.publish() // status shows exit_via and forward now
}

// dnsForwardApply is dnsForwardOnMap's part under r.mu.
func (a *agent) dnsForwardApply(r *dnsRun, m *cc.NetMap, pol dns.ForwardPolicy, exitName, via string, viaAddr netip.AddrPort) {
	if pol.Exit && len(pol.ExitUpstreams) == 0 {
		pol.ExitUpstreams = a.systemUpstreams(r)
	}
	if !samePolicy(pol, r.policy) {
		r.srv.SetForwarding(pol)
		r.policy = pol
		switch {
		case pol.Exit:
			a.logf("relnet: dns: resolving names for the clients of this exit node through %v", pol.ExitUpstreams)
		case len(pol.Serve) > 0:
			a.logf("relnet: dns: resolving %d split DNS domain(s) for peers", len(pol.Serve))
		}
	}

	wasDefault := r.dnsDefault
	r.exitNote = ""
	switch {
	case m.DNS == nil:
		// DNS is off in this network: this machine's own servers, also with
		// -exit-node-strict (nothing of relnet's DNS is left to fail).
		r.dnsDefault, r.exitVia, r.exitDNSUsed = false, "", false
		if exitName != "" {
			r.exitNote = "with exit node " + exitName + ", names are resolved by this machine's usual DNS servers"
		}
	case !a.o.ExitNodeDNS:
		r.dnsDefault, r.exitVia = false, ""
		if exitName != "" {
			r.exitNote = "with exit node " + exitName + ", names outside the mesh are resolved by this machine's usual DNS servers (-exit-node-dns=false)"
		}
	case via != "":
		r.dnsDefault, r.exitVia, r.exitAddr, r.exitDNSUsed = true, via, viaAddr, true
	case a.o.ExitNode != "" && a.o.ExitStrict && r.exitDNSUsed:
		// Gone with -exit-node-strict: no DNS rather than a leak.
		r.dnsDefault, r.exitVia = true, ""
		r.exitNote = "exit node " + a.o.ExitNode + " is gone: names outside the mesh fail (-exit-node-strict)"
	default:
		r.dnsDefault, r.exitVia = false, ""
		if exitName != "" {
			r.exitNote = "exit node " + exitName + " does not resolve names (its network has exit_dns off or it runs an older relnet): " +
				"names outside the mesh are resolved by this machine's usual DNS servers"
		}
	}
	if wasDefault && !r.dnsDefault {
		a.logf("relnet: dns: back to this machine's DNS servers for names outside the mesh")
	}
	z := dns.ZoneFromNetMap(m)
	z.Default = r.defaultZone()
	r.srv.SetZone(z)
	a.dnsApply(r)
}

func samePolicy(x, y dns.ForwardPolicy) bool {
	return x.Exit == y.Exit && slices.Equal(x.ExitUpstreams, y.ExitUpstreams) &&
		slices.EqualFunc(x.Serve, y.Serve, func(a, b dns.Upstream) bool { return a.Domain == b.Domain && slices.Equal(a.Servers, b.Servers) })
}

// exitClientsWithDNS: some peer uses this node as exit node (an Internet
// rule in its allowed_in) and some peer may reach this node's :53 for DNS
// (a "dns" rule: the control gives it with exit_dns or split DNS).
func exitClientsWithDNS(m *cc.NetMap) bool {
	internet, dnsRule := false, false
	for _, p := range m.Peers {
		for _, rl := range p.AllowedIn {
			internet = internet || rl.Internet
			dnsRule = dnsRule || rl.Source == "dns"
		}
	}
	return internet && dnsRule
}

// systemUpstreams returns the system's resolvers, reread every
// systemDNSEvery (r.mu held). On failure the last known ones stay.
func (a *agent) systemUpstreams(r *dnsRun) []netip.AddrPort {
	now := a.clk.Now()
	if r.sysUps != nil && now.Sub(r.sysUpsAt) < systemDNSEvery {
		return r.sysUps
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsOSTimeout)
	defer cancel()
	ups, err := SystemDNSUpstreams(ctx)
	r.sysUpsAt = now
	if err != nil {
		a.logf("relnet: dns: reading this machine's DNS servers: %v", err)
		return r.sysUps
	}
	r.sysUps = ups
	return ups
}
