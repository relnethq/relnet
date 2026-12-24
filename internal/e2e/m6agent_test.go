package e2e

// M6 agents (E1): up6 is up5 with the M6 Options and Deps, a dual-stack
// netstack (the node's IPv6 from DataplaneConfig.Self6), router sites of
// m6site_test.go whose stack also hosts the router's resolver (DNS
// forwarder), the LAN gate as Deps.LANIngress, netmon/fake as Deps.NetMon
// and, if Deps has it, the forwarder's dialer through the node's stack.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
	dnscfgfake "relnet/internal/dnscfg/fake"
	"relnet/internal/filter"
	netcfgfake "relnet/internal/netcfg/fake"
	netmonfake "relnet/internal/netmon/fake"
	"relnet/internal/pathbind"
	"relnet/internal/wg"
)

// m6Opts are the knobs of up6: M5's plus M6's.
type m6Opts struct {
	m5Opts
	site       *m6site        // a router: its dataplane forwards to these segments
	lanIngress []netip.Prefix // -lan-ingress
	noExitDNS  bool           // -exit-node-dns=false
	exitDNSUp  []netip.AddrPort
	caps51     bool   // an M5.1 agent: capabilities rewritten to ["routes"]
	controlURL string // "" = the scenario's URL (balancer, front proxy or control)
}

// m6node is an M6 agent.
type m6node struct {
	*m5node
	site   *m6site
	netmon *netmonfake.Monitor
	self6  netip.Addr // DataplaneConfig.Self6 at the last dataplane
}

// up6 starts an M6 agent and, with an auth key, returns once registered.
func (m *m6env) up6(name, authKey string, o m6Opts) *m6node {
	m.t.Helper()
	m3Slot(m.tt)
	e := m.env
	port := o.port
	if port == 0 {
		port = freeUDPPort(e.t)
	}
	stateDir := o.stateDir
	if stateDir == "" {
		stateDir = e.t.TempDir()
	}
	n := &node{e: e, name: name, port: port, stateDir: stateDir, done: make(chan struct{}), ready: make(chan struct{})}
	x := &m5node{m4node: &m4node{node: n, dnscfg: &dnscfgfake.Configurator{}, prompts: make(chan prompt, 8)},
		netcfg: &netcfgfake.Configurator{}}
	y := &m6node{m5node: x, site: o.site, netmon: &netmonfake.Monitor{}}
	endpoints := o.endpoints
	if endpoints == nil {
		endpoints = []string{fmt.Sprintf("127.0.0.1:%d", port)}
	}
	label := name
	if label == "" {
		label = "anon"
	}
	logf := e.log.logf(label + ": ")
	wgLogf := func(string, ...any) {}
	if os.Getenv("RELNET_E2E_WGLOG") != "" {
		wgLogf = e.log.logf(label + " wg: ")
	}

	newDataplane := func(ctx context.Context, c agent.DataplaneConfig) (*agent.Dataplane, error) {
		var bind pathbind.Bind
		if c.Traversal != nil {
			cfg := *c.Traversal
			cfg.LocalAddrs = func() []netip.Addr { return nil }
			if cfg.Logf == nil {
				cfg.Logf = e.log.logf(label + " bind: ")
			}
			b, err := pathbind.New(cfg)
			if err != nil {
				return nil, fmt.Errorf("pathbind: %w", err)
			}
			bind = b
		}
		fail := func(err error) (*agent.Dataplane, error) {
			if bind != nil {
				_ = bind.Shutdown()
			}
			return nil, err
		}
		var self6 netip.Addr
		if c.Self6.IsValid() {
			self6 = c.Self6.Addr()
		}
		var tdev tun.Device
		if o.site != nil {
			ep := channel.New(512, sp8MTU, "")
			o.site.build(e.t, c.Self.Addr(), self6, ep)
			ct := newChanTun6(ep)
			ct.mu = &o.site.injMu
			tdev = ct
		} else {
			addrs := []netip.Addr{c.Self.Addr()}
			if self6.IsValid() {
				addrs = append(addrs, self6)
			}
			td, tnet, err := netstack.CreateNetTUN(addrs, nil, c.MTU)
			if err != nil {
				return fail(err)
			}
			tdev = quietClose(td, tnet)
			n.mu.Lock()
			n.tnet = tnet
			n.mu.Unlock()
		}
		dev, f := filter.Wrap(tdev, e.clk.Now)
		var (
			wdev wg.Device
			err  error
		)
		if bind != nil {
			wdev, err = wg.NewUserspaceBind(dev, bind, wgLogf)
		} else {
			wdev, err = wg.NewUserspace(dev, wgLogf)
		}
		if err != nil {
			tdev.Close()
			return fail(err)
		}
		rec := &wgRec{Device: wdev}
		n.mu.Lock()
		n.ip, n.paths, x.wgrec, y.self6 = c.Self.Addr(), bind, rec, self6
		n.mu.Unlock()
		n.readyMu.Do(func() { close(n.ready) })
		dp := &agent.Dataplane{Dev: rec, Net: x.netcfg, Filter: f, Ifname: "netstack-" + label}
		if bind != nil {
			dp.Paths = bind
		}
		return dp, nil
	}

	ctlURL := m.url
	if o.controlURL != "" {
		ctlURL = o.controlURL
	}
	if o.caps51 {
		ctlURL = caps51Proxy(e.t, ctlURL)
	}
	opts := agent.Options{
		ControlURL:          ctlURL,
		AuthKey:             authKey,
		Name:                name,
		StateDir:            stateDir,
		ListenPort:          port,
		Endpoints:           endpoints,
		Insecure:            true,
		Backend:             wg.BackendUserspace,
		Login:               o.login,
		Network:             o.network,
		Tags:                o.tags,
		ForcePath:           o.forcePath,
		AdvertiseRoutes:     o.advertise,
		AdvertiseExit:       o.exit,
		SNAT:                !o.noSNAT,
		ExitNodeAllowLAN:    o.allowLAN,
		AcceptRoutes:        o.acceptRoutes,
		ExitNode:            o.exitNode,
		ExitStrict:          o.exitStrict,
		LANIngress:          o.lanIngress,
		ExitNodeDNS:         !o.noExitDNS, // relnet up's default (Q8)
		ExitNodeDNSUpstream: o.exitDNSUp,
	}
	if o.dns {
		opts.DNS = agent.DNSAuto
	}
	deps := agent.Deps{
		Client:       &cc.Client{BaseURL: ctlURL},
		NewDataplane: newDataplane,
		Clock:        e.clk,
		Logf:         logf,
		DNSListen: func(addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
			var (
				pc  net.PacketConn
				ln  net.Listener
				err error
			)
			if o.site != nil {
				s := o.site.stack()
				if s == nil {
					return nil, nil, errors.New("e2e: DNSListen before the router's stack")
				}
				pc, ln, err = stackListen(s, addr)
			} else {
				n.mu.Lock()
				tn := n.tnet
				n.mu.Unlock()
				if tn == nil {
					return nil, nil, errors.New("e2e: DNSListen before the netstack")
				}
				pc, err = tn.ListenUDPAddrPort(addr)
				if err == nil {
					if ln, err = tn.ListenTCPAddrPort(addr); err != nil {
						pc.Close()
					}
				}
			}
			if err != nil {
				return nil, nil, err
			}
			x.dmu.Lock()
			x.dnsAddr = addr
			x.dmu.Unlock()
			return pc, ln, nil
		},
		DNSConfig: x.dnscfg,
		OpenURL: func(u, code string) {
			logf("e2e: sign-in prompt %s code %s", u, code)
			select {
			case x.prompts <- prompt{u, code}:
			default:
			}
		},
		NetMon: y.netmon.Watch,
	}
	// The forwarder's upstreams (a router's LAN DNS, an exit's resolver,
	// a client's router through the mesh) are inside the netstacks.
	setDepsField(&deps, "DNSDial", func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
		if o.site != nil {
			if s := o.site.stack(); s != nil {
				return stackDial(s)(ctx, network, addr)
			}
			return nil, errors.New("e2e: DNSDial before the router's stack")
		}
		n.mu.Lock()
		tn := n.tnet
		n.mu.Unlock()
		if tn == nil {
			return nil, errors.New("e2e: DNSDial before the netstack")
		}
		return tn.DialContext(ctx, network, addr.String())
	})
	if o.site != nil {
		deps.Forwarder = o.site.fwd
		deps.LANIngress = o.site.gate.new()
	}
	// An exit's WAN segment has IPv6 (internet6): it offers ::/0 too (Q27).
	deps.HostIPv6 = func() bool { return o.site != nil && o.exit }

	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	go func() {
		defer close(n.done)
		n.err = agent.Run(ctx, opts, deps)
		logf("agent.Run returned: %v", n.err)
	}()
	e.t.Cleanup(func() {
		cancel()
		select {
		case <-n.done:
		case <-time.After(exitTimeout):
			e.t.Errorf("%s: agent.Run did not return %s after cancel", label, exitTimeout)
		}
		n.mu.Lock()
		b := n.paths
		n.mu.Unlock()
		if b != nil {
			_ = b.Shutdown()
		}
	})
	if authKey != "" && o.stateDir == "" {
		deadline := time.Now().Add(convergeTimeout)
	wait:
		for time.Now().Before(deadline) {
			if st, err := agent.LoadState(stateDir); err == nil && st != nil {
				break
			}
			select {
			case <-n.done:
				break wait
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	return y
}

// waitRunning is node.waitRunning that keeps the agent from stalling on
// the scenario's fake clock: an agent whose first request timed out (a
// loaded machine) waits its retry on Deps.Clock, which nothing else
// advances before the scenario's first step. After 5 s of real waiting the
// clock moves 1 s every 2 real seconds (gently: a control on PostgreSQL
// renews its leader lease on that clock).
func (n *m6node) waitRunning() {
	n.e.t.Helper()
	start := time.Now()
	deadline := start.Add(convergeTimeout)
	nudged := start
	for {
		if st, _, err := agent.ReadStatus(n.stateDir); err == nil && st != nil && st.Phase == "running" {
			return
		}
		select {
		case <-n.done:
			n.e.t.Fatalf("%s: agent.Run returned before running: %v", n.name, n.err)
		default:
		}
		now := time.Now()
		if now.After(deadline) {
			n.e.t.Fatalf("%s: not running after %s", n.name, convergeTimeout)
		}
		if now.Sub(start) > 5*time.Second && now.Sub(nudged) >= 2*time.Second {
			n.e.clk.Advance(time.Second)
			nudged = now
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitRouter6 waits until a router agent runs. An agent that gave up on
// an M6 stub (LAN ingress, IPv6 routes...) is a missing block, named.
func (m *m6env) waitRouter6(n *m6node, block string) {
	m.t.Helper()
	start := time.Now()
	deadline := start.Add(convergeTimeout)
	nudged := start
	for {
		if st, _, err := agent.ReadStatus(n.stateDir); err == nil && st != nil && st.Phase == "running" {
			return
		}
		select {
		case <-n.done:
			if n.err != nil && strings.Contains(n.err.Error(), "not implemented") {
				m.need6(block, false, "%s: %v", n.name, n.err)
			}
			m.t.Fatalf("%s: agent.Run returned before running: %v", n.name, n.err)
		default:
		}
		now := time.Now()
		if now.After(deadline) {
			m.t.Fatalf("%s: not running after %s", n.name, convergeTimeout)
		}
		if now.Sub(start) > 5*time.Second && now.Sub(nudged) >= 2*time.Second {
			m.clk.Advance(time.Second) // see m6node.waitRunning
			nudged = now
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// upRouter6 starts an office router (tag:router, -advertise-routes
// 10.20.0.0/24; with exit, -advertise-exit-node and the WAN) with extra
// options and waits until it runs.
func (m *m6env) upRouter6(name string, exit bool, o m6Opts) (*m6node, *m6site) {
	m.t.Helper()
	s := m.office6(exit)
	o.site = s
	o.exit = exit
	if o.advertise == nil {
		o.advertise = []netip.Prefix{officeLAN}
	}
	r := m.up6(name, m.authKey("lab", "router"), o)
	m.waitRouter6(r, "F2")
	return r, s
}

// status6 is the node's last status (nil before the first).
func (n *m6node) status6() *agent.Status {
	st, _, err := agent.ReadStatus(n.stateDir)
	if err != nil {
		return nil
	}
	return st
}

// waitStatus waits until cond holds on n's status; if not within
// convergeTimeout, block has not landed (what says what was expected).
func (m *m6env) waitStatus(n *m6node, block, what string, cond func(*agent.Status) bool) *agent.Status {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		st := n.status6()
		if st != nil && cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			m.need6(block, false, "%s: status never showed %s (%+v)", n.name, what, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitIP6 waits until the node has its mesh IPv6 in its dataplane and
// returns it (V1 assigns it, V2 hands it to the dataplane).
func (m *m6env) waitIP6(n *m6node) netip.Addr {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		n.mu.Lock()
		a := n.self6
		n.mu.Unlock()
		if a.IsValid() {
			return a
		}
		if time.Now().After(deadline) {
			m.need6("V2", false, "%s: no IPv6 in its dataplane after %s (map self.ip6 %v)", n.name, convergeTimeout,
				m.selfIP6(n))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitLANRules waits until the router's LAN gate has a rule from src to
// dst (its mesh IP) on port.
func (m *m6env) waitLANRules(s *m6site, src, dst netip.Addr, port uint16) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		if slices.ContainsFunc(s.gate.current(), func(r filter.Rule) bool {
			return r.FromLAN && r.SrcPrefix.Contains(src) && r.Src == dst && (r.All || slices.Contains(r.Ports, port))
		}) {
			return
		}
		if time.Now().After(deadline) {
			m.need6("F2", false, "the router's LAN ingress never got %s → %s:%d (rules %+v, %d sets)", src, dst, port,
				s.gate.current(), s.gate.setCount())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// udpListen starts a UDP echo server on the node's netstack that records
// the sources it sees.
func (n *m6node) udpListen(port uint16) *srcLog {
	n.e.t.Helper()
	tn, ip := n.net()
	pc, err := tn.ListenUDPAddrPort(netip.AddrPortFrom(ip, port))
	if err != nil {
		n.e.t.Fatalf("%s: udp listen %d: %v", n.name, port, err)
	}
	n.e.t.Cleanup(func() { pc.Close() })
	l := &srcLog{}
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if ap, err := netip.ParseAddrPort(from.String()); err == nil {
				l.add(ap.Addr().Unmap())
			}
			_, _ = pc.WriteTo(buf[:k], from)
		}
	}()
	return l
}

// listen6 is listen on the node's IPv6 address too (TCP echo).
func (n *m6node) listen6(port uint16) {
	n.e.t.Helper()
	tn, _ := n.net()
	n.mu.Lock()
	a := n.self6
	n.mu.Unlock()
	ln, err := tn.ListenTCPAddrPort(netip.AddrPortFrom(a, port))
	if err != nil {
		n.e.t.Fatalf("%s: listen [%s]:%d: %v", n.name, a, port, err)
	}
	n.e.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); buf := make([]byte, 64); k, _ := c.Read(buf); _, _ = c.Write(buf[:k]) }()
		}
	}()
}

// srcLog is the set of sources a server saw.
type srcLog struct {
	mu   sync.Mutex
	srcs []netip.Addr
}

func (l *srcLog) add(a netip.Addr) { l.mu.Lock(); l.srcs = append(l.srcs, a); l.mu.Unlock() }
func (l *srcLog) all() []netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.srcs)
}

// resolveA asks the node's own resolver for name over UDP (qtype A) and
// returns the A records; err is the transport, rcode the answer's.
func (n *m6node) resolveA(name string) ([]netip.Addr, string, error) {
	msg, err := n.resolver().query(name, dnsmessage.TypeA)
	if err != nil {
		return nil, "", err
	}
	var out []netip.Addr
	for _, a := range msg.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(r.A))
		}
	}
	return out, msg.RCode.String(), nil
}

// waitResolvesA waits until name resolves on n to want (through its
// resolver and whatever it forwards to); block names what is missing.
func (m *m6env) waitResolvesA(n *m6node, block, name string, want netip.Addr) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	var (
		got   []netip.Addr
		rcode string
		err   error
	)
	for time.Now().Before(deadline) {
		got, rcode, err = n.resolveA(name)
		if err == nil && slices.Contains(got, want) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	m.need6(block, false, "%s: %s → %v %s %v, want %s", n.name, name, got, rcode, err, want)
}
