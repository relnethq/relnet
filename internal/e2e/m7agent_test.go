package e2e

// M7 agents (E1): up7 is up6 (m6agent_test.go) with M7's Options and Deps:
// -snat-subnet-routes (Options.SNATSubnetRoutes), Deps.SysInfo (the "os"
// it reports) and, for an office router (m7site_test.go), Deps.Site, the
// LAN gate with site-to-site, the forwarder with the split masquerade and
// a netcfg whose routes reach the router's stack. An agent can sit behind
// versionProxy (it says it runs another version) or m6AgentProxy (an M6
// agent).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"relnet/internal/acl"
	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
	dnscfgfake "relnet/internal/dnscfg/fake"
	"relnet/internal/filter"
	"relnet/internal/netcfg"
	netcfgfake "relnet/internal/netcfg/fake"
	netmonfake "relnet/internal/netmon/fake"
	"relnet/internal/pathbind"
	"relnet/internal/wg"
)

// m7Opts are the knobs of up7: M6's (site excluded: office below) plus M7's.
type m7Opts struct {
	m6Opts
	office *m7site // an office router: its dataplane forwards to these segments
	// keepSrc is -snat-subnet-routes=false (both Options.SNAT and
	// Options.SNATSubnetRoutes false, as up.go sets them).
	keepSrc bool
	sysInfo string // Deps.SysInfo ("" = "linux/amd64 · e2e · 6.8.0-e2e")
	// version: the agent says it runs this (versionProxy); m6: it is an
	// M6 agent (m6AgentProxy).
	version string
	m6      bool
}

// m7node is an M7 agent.
type m7node struct {
	*m6node
	office *m7site
}

// e2eSysInfo is the "os" up7's agents report unless told otherwise.
const e2eSysInfo = "linux/amd64 · e2e · 6.8.0-e2e"

// up7 starts an M7 agent and, with an auth key, returns once registered.
func (m *m7env) up7(name, authKey string, o m7Opts) *m7node {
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
	if o.office != nil {
		x.netcfg = o.office.net.Configurator // assertions read the fake; the agent writes through routeSync
	}
	y := &m6node{m5node: x, netmon: &netmonfake.Monitor{}}
	z := &m7node{m6node: y, office: o.office}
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
		var tdev tun.Device
		ifname := "netstack-" + label
		if o.office != nil {
			ep := channel.New(512, sp8MTU, "")
			o.office.build(e.t, c.Self.Addr(), ep)
			ifname = officeIfname(label)
			tdev = newChanTun7(o.office, ep, ifname)
		} else {
			td, tnet, err := netstack.CreateNetTUN([]netip.Addr{c.Self.Addr()}, nil, c.MTU)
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
		n.ip, n.paths, x.wgrec = c.Self.Addr(), bind, rec
		n.mu.Unlock()
		n.readyMu.Do(func() { close(n.ready) })
		var nc netcfg.Configurator = x.netcfg
		if o.office != nil {
			nc = o.office.net
		}
		dp := &agent.Dataplane{Dev: rec, Net: nc, Filter: f, Ifname: ifname}
		if bind != nil {
			dp.Paths = bind
		}
		return dp, nil
	}

	ctlURL := m.url
	if o.controlURL != "" {
		ctlURL = o.controlURL
	}
	if o.version != "" {
		ctlURL = versionProxy(e.t, ctlURL, o.version, "")
	}
	if o.m6 {
		ctlURL = m6AgentProxy(e.t, ctlURL)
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
		SNAT:                !o.keepSrc && !o.noSNAT,
		SNATSubnetRoutes:    !o.keepSrc && !o.noSNAT,
		ExitNodeAllowLAN:    o.allowLAN,
		AcceptRoutes:        o.acceptRoutes,
		ExitNode:            o.exitNode,
		ExitStrict:          o.exitStrict,
		LANIngress:          o.lanIngress,
		ExitNodeDNS:         !o.noExitDNS,
		ExitNodeDNSUpstream: o.exitDNSUp,
	}
	if o.dns {
		opts.DNS = agent.DNSAuto
	}
	sysInfo := o.sysInfo
	if sysInfo == "" {
		sysInfo = e2eSysInfo
	}
	deps := agent.Deps{
		Client:       &cc.Client{BaseURL: ctlURL},
		NewDataplane: newDataplane,
		Clock:        e.clk,
		Logf:         logf,
		DNSListen: func(addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
			n.mu.Lock()
			tn := n.tnet
			n.mu.Unlock()
			if o.office != nil {
				if s := o.office.stack(); s != nil {
					return stackListen(s, addr)
				}
				return nil, nil, errors.New("e2e: DNSListen before the router's stack")
			}
			if tn == nil {
				return nil, nil, errors.New("e2e: DNSListen before the netstack")
			}
			pc, err := tn.ListenUDPAddrPort(addr)
			if err != nil {
				return nil, nil, err
			}
			ln, err := tn.ListenTCPAddrPort(addr)
			if err != nil {
				pc.Close()
				return nil, nil, err
			}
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
		NetMon:  y.netmon.Watch,
		SysInfo: func() string { return sysInfo },
	}
	if o.office != nil {
		deps.Forwarder = o.office.fwd
		deps.LANIngress = o.office.lan.new()
		deps.Site = o.office.site.new()
	}
	deps.HostIPv6 = func() bool { return false } // M7's offices are IPv4 only (Q13)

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
	return z
}

// m7Tags are the tag owners of the M7 labs.
func m7Tags() map[string][]string {
	t := labTags()
	for _, tag := range []string{"tag:router", "tag:syslog", "tag:laptop", "tag:db"} {
		if _, ok := t[tag]; !ok {
			t[tag] = []string{}
		}
	}
	return t
}

// upOffice starts the router of office which ('A' r1 with -lan-ingress
// lanIngress, or 'B' r2; wan: also an exit node with the Internet segment)
// with tag:router and -advertise-routes of its office, and waits until it
// runs and its route is primary.
func (m *m7env) upOffice(name string, which byte, wan bool, o m7Opts) *m7node {
	m.t.Helper()
	s := officeSite(which, wan)
	o.office = s
	o.exit = wan
	if o.advertise == nil {
		o.advertise = []netip.Prefix{s.segs[0].prefix}
	}
	r := m.up7(name, m.authKey("lab", "router"), o)
	r.waitRunning()
	m.waitPrimary("lab", name, s.segs[0].prefix.String(), convergeTimeout)
	return r
}

// status7 is the node's last status (nil before the first).
func (n *m7node) status7() *agent.Status { return n.status6() }

// waitStatus7 waits until cond holds on n's status; if not within
// convergeTimeout, block has not landed.
func (m *m7env) waitStatus7(n *m7node, block, what string, cond func(*agent.Status) bool) *agent.Status {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		st := n.status7()
		if st != nil && cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			m.need7(block, false, "%s: status never showed %s (%+v)", n.name, what, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitSiteRoute waits until the router installed prefix through its mesh
// interface (site_routes or return_routes, through netcfg).
func (m *m7env) waitSiteRoute(r *m7node, block string, prefix netip.Prefix) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for !slices.Contains(r.office.net.installed(), prefix) {
		if time.Now().After(deadline) {
			m.need7(block, false, "%s never installed the route %s (routes %v)", r.name, prefix, r.office.net.installed())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitLANRule waits until the router's LAN gate has a rule that lets src
// open to dst:port (a mesh IP or another office's host) with keep (KeepSrc).
func (m *m7env) waitLANRule(r *m7node, block string, src, dst netip.Addr, port uint16, keep bool) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		p := pkt{v4: true, proto: 6, src: src, dst: dst, dpt: port, syn: true}
		if slices.ContainsFunc(r.office.lan.current(), func(rule filter.Rule) bool {
			return r.office.lan.match(rule, p) && rule.KeepSrc == keep
		}) {
			return
		}
		if time.Now().After(deadline) {
			m.need7(block, false, "%s's LAN gate never let %s → %s:%d (keep %v): %+v", r.name, src, dst, port, keep, r.office.lan.current())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitSiteRule waits until the router's site gate (mesh → LAN with a real
// source) lets src reach dst:port.
func (m *m7env) waitSiteRule(r *m7node, block string, src, dst netip.Addr, port uint16) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		rules, _, _ := r.office.site.state()
		if slices.ContainsFunc(rules, func(rule filter.Rule) bool {
			return rule.SrcPrefix.Contains(src) && rule.Dst.Contains(dst) && (rule.All || slices.Contains(rule.Ports, port))
		}) {
			return
		}
		if time.Now().After(deadline) {
			m.need7(block, false, "%s's site rules never let %s → %s:%d: %+v", r.name, src, dst, port, rules)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ---- ACL ----

// officeACL7 is the ACL of the M7 labs: hosts of both
// offices, tag:router auto-approved for 10.0.0.0/8 and as exit node, and
// rules (a rule that matches nothing when none, so the policy is never
// empty).
func officeACL7(rules ...aclRule) m6ACL {
	if len(rules) == 0 {
		rules = []aclRule{{ID: "none", Src: []string{"tag:ci"}, Dst: []string{"tag:nothing"}, Ports: []int{1}}}
	}
	return m6ACL{
		TagOwners: m7Tags(),
		Hosts: map[string]string{
			"host:oficina-a": officeA.String(), "host:oficina-b": officeB.String(),
			"host:printer": printerAIP.String() + "/32", "host:a1": a1IP.String() + "/32", "host:b1": b1IP.String() + "/32",
		},
		AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{"10.0.0.0/8": {"tag:router"}}, ExitNode: []string{"tag:router"}},
		Rules:         rules,
	}
}

// putACL7 is putACL that turns a refusal into the gate of block.
func (m *m7env) putACL7(block, network string, doc any) {
	m.t.Helper()
	if _, err := m.admin.PutACL(context.Background(), network, aclJSON2(m.t, doc), 0); err != nil {
		m.need7(block, false, "PUT acl: %v", err)
	}
}
