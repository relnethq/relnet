package e2e

// M8 agents (E1): up8 is up7 with a dual-stack netstack, Deps.Via and
// Deps.SelfUpdate. With a box the agent is "supervised": the box plays
// systemd and launch.sh (internal/selfupdate) around agent.Run, with the
// production rules: ErrUpdated or a crash starts it again; an unconfirmed
// binary started more than MaxStarts times, or past its deadline on the
// scenario's clock, is rolled back.
//
// Every version is this same test binary: what changes between "binaries"
// is what the agent says it runs (agent_version, through boxProxy) and how
// the box makes that version behave (crash, deaf).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"relnet/internal/agent"
	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	dnscfgfake "relnet/internal/dnscfg/fake"
	"relnet/internal/filter"
	"relnet/internal/netcfg"
	netcfgfake "relnet/internal/netcfg/fake"
	netmonfake "relnet/internal/netmon/fake"
	"relnet/internal/pathbind"
	"relnet/internal/releasesig"
	"relnet/internal/selfupdate"
	sufake "relnet/internal/selfupdate/fake"
	"relnet/internal/wg"
)

// How a version behaves in a box.
const (
	crash = "crash" // exits right away
	deaf  = "deaf"  // runs, but the control never answers it
)

// box is a machine whose relnet runs as a service.
type box struct {
	app *sufake.Applier
	clk *fake.Clock

	corrupt atomic.Bool  // the control's binary arrives with a byte changed
	fetches atomic.Int32 // requests for a binary
	refused atomic.Int32 // requests of a deaf version
	url     string       // its boxProxy: the same one every time up8 starts it

	mu      sync.Mutex
	running string // the version of the process in progress
	old     string // relnet.old
	starts  int    // of the unconfirmed binary
	booted  []string
	behave  map[string]string
}

// newBox is a machine running version that trusts the keys of v.
func newBox(m *m8env, v releasesig.Verifier, version string) *box {
	return &box{app: sufake.New(v, version), clk: m.clk, running: version, behave: map[string]string{}}
}

// makes says how version behaves on this machine.
func (b *box) makes(version, how string) *box { b.behave[version] = how; return b }

// boot is launch.sh: it decides which binary starts now.
func (b *box) boot() (version, how string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, _ := b.app.Pending()
	if p == nil {
		b.starts = 0
	} else {
		if b.starts == 0 { // just swapped: its deadline, on the scenario's clock
			q := *p
			q.At, q.Deadline = b.clk.Now(), b.clk.Now().Add(selfupdate.HealthyWithin)
			b.app.SetPending(&q)
			p, b.old = &q, b.running
		}
		b.starts++
		switch {
		case b.starts > selfupdate.MaxStarts:
			b.app.Rollback("crash_loop")
			b.running, b.starts = b.old, 0
		case !b.clk.Now().Before(p.Deadline):
			b.app.Rollback("deadline")
			b.running, b.starts = b.old, 0
		default:
			b.running = p.To
		}
	}
	b.booted = append(b.booted, b.running)
	return b.running, b.behave[b.running]
}

// version is what the process in progress says it runs; boots are the
// versions started so far, in order.
func (b *box) version() string { b.mu.Lock(); defer b.mu.Unlock(); return b.running }
func (b *box) boots() []string { b.mu.Lock(); defer b.mu.Unlock(); return slices.Clone(b.booted) }
func (b *box) isDeaf() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.behave[b.running] == deaf
}

var errCrash = errors.New("e2e: this version crashes")

// binaryPath is where an agent asks for its binary.
const binaryPath = "/v1/self/update/binary"

// boxProxy is the control as the agent of b sees it: its requests carry the
// version in progress, a deaf version gets 503 for everything, and with
// corrupt the binary has its last byte changed.
func boxProxy(t *testing.T, target string, b *box) string {
	t.Helper()
	inner := rewriteProxy(t, target, func(doc map[string]json.RawMessage) {
		if _, ok := doc["agent_version"]; ok {
			doc["agent_version"], _ = json.Marshal(b.version())
		}
	})
	u, err := url.Parse(inner)
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(u); pr.Out.Host = pr.In.Host },
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ModifyResponse: func(r *http.Response) error {
			if r.Request.URL.Path != binaryPath || r.StatusCode >= 300 || !b.corrupt.Load() {
				return nil
			}
			body, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || len(body) == 0 {
				return fmt.Errorf("e2e: reading the binary: %d bytes, %v", len(body), err)
			}
			body[len(body)-1] ^= 1
			r.Body = io.NopCloser(bytes.NewReader(body))
			return nil
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b.isDeaf() {
			b.refused.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == binaryPath {
			b.fetches.Add(1)
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// m8Caps are the capabilities an M7 agent does not have.
var m8Caps = []string{"self_update", "lan_src6", "via6"}

// m7AgentProxy makes the agent behind it an M7 agent (v0.7.0): the
// capabilities of M8 go away and it never reports an update.
func m7AgentProxy(t *testing.T, target string) string {
	return rewriteProxy(t, target, func(doc map[string]json.RawMessage) {
		if raw, ok := doc["capabilities"]; ok {
			var caps []string
			if json.Unmarshal(raw, &caps) == nil {
				caps = slices.DeleteFunc(caps, func(c string) bool { return slices.Contains(m8Caps, c) })
				doc["capabilities"], _ = json.Marshal(caps)
			}
		}
		if _, ok := doc["agent_version"]; ok {
			doc["agent_version"], _ = json.Marshal("v0.7.0")
		}
		delete(doc, "update_status")
	})
}

// m8Opts are the knobs of up8: up7's (its office and m6 excluded) plus M8's.
type m8Opts struct {
	m7Opts
	office *m8site // an office router (m8site_test.go)
	box    *box    // run as a service on this machine (nil = relnet up by hand)
	m7     bool    // an M7 agent (m7AgentProxy)
	serves []uint16
}

// m8node is an M8 agent.
type m8node struct {
	*m7node
	office *m8site
	box    *box
	seen   srcLog // sources its servers (serves) saw
}

// IP6 is the node's mesh IPv6.
func (n *m8node) IP6() netip.Addr { n.mu.Lock(); defer n.mu.Unlock(); return n.self6 }

// up8 starts an M8 agent and, with an auth key, returns once registered.
func (m *m8env) up8(name, authKey string, o m8Opts) *m8node {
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
		x.netcfg = o.office.net.Configurator
	}
	y := &m6node{m5node: x, netmon: &netmonfake.Monitor{}}
	z := &m8node{m7node: &m7node{m6node: y}, office: o.office, box: o.box}
	endpoints := o.endpoints
	if endpoints == nil {
		endpoints = []string{fmt.Sprintf("127.0.0.1:%d", port)}
	}
	logf := e.log.logf(name + ": ")
	wgLogf := func(string, ...any) {}
	if os.Getenv("RELNET_E2E_WGLOG") != "" {
		wgLogf = e.log.logf(name + " wg: ")
	}

	newDataplane := func(ctx context.Context, c agent.DataplaneConfig) (*agent.Dataplane, error) {
		var bind pathbind.Bind
		if c.Traversal != nil {
			cfg := *c.Traversal
			cfg.LocalAddrs = func() []netip.Addr { return nil }
			if cfg.Logf == nil {
				cfg.Logf = e.log.logf(name + " bind: ")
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
		self, self6 := c.Self.Addr(), netip.Addr{}
		if c.Self6.IsValid() {
			self6 = c.Self6.Addr()
		}
		var tdev tun.Device
		var tnet *netstack.Net
		ifname := "netstack-" + name
		if o.office != nil {
			ep := channel.New(512, sp8MTU, "")
			o.office.build(e.t, self, self6, ep)
			ifname = officeIfname(name)
			tdev = newChanTun8(o.office, ep, ifname)
		} else {
			addrs := []netip.Addr{self}
			if self6.IsValid() {
				addrs = append(addrs, self6)
			}
			td, tn, err := netstack.CreateNetTUN(addrs, nil, c.MTU)
			if err != nil {
				return fail(err)
			}
			tdev, tnet = quietClose(td, tn), tn
			for _, a := range addrs {
				for _, p := range o.serves {
					if err := z.serve(tn, a, p); err != nil {
						tdev.Close()
						return fail(err)
					}
				}
			}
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
		n.ip, n.tnet, n.paths, x.wgrec, y.self6 = self, tnet, bind, rec, self6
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
	switch {
	case o.m7:
		ctlURL = m7AgentProxy(e.t, ctlURL)
	case o.box != nil:
		if o.box.url == "" {
			o.box.url = boxProxy(e.t, ctlURL, o.box)
		}
		ctlURL = o.box.url
	case o.version != "":
		ctlURL = versionProxy(e.t, ctlURL, o.version, "")
	}
	opts := agent.Options{
		ControlURL:       ctlURL,
		AuthKey:          authKey,
		Name:             name,
		StateDir:         stateDir,
		ListenPort:       port,
		Endpoints:        endpoints,
		Insecure:         true,
		Backend:          wg.BackendUserspace,
		ForcePath:        o.forcePath,
		AdvertiseRoutes:  o.advertise,
		SNAT:             !o.keepSrc,
		SNATSubnetRoutes: !o.keepSrc,
		AcceptRoutes:     o.acceptRoutes,
		LANIngress:       o.lanIngress,
		ExitNodeDNS:      true,
	}
	if o.dns {
		opts.DNS = agent.DNSAuto
	}
	newDeps := func() agent.Deps {
		d := agent.Deps{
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
				x.dmu.Lock()
				x.dnsAddr = addr
				x.dmu.Unlock()
				return pc, ln, nil
			},
			DNSConfig: x.dnscfg,
			NetMon:    y.netmon.Watch,
			SysInfo:   func() string { return e2ePlatform + " · e2e" },
			HostIPv6:  func() bool { return false }, // offices without IPv6 Internet (Q11)
		}
		if o.box != nil {
			d.SelfUpdate = o.box.app
		} else {
			by := sufake.New(nil, "")
			by.Err = selfupdate.ErrNotSupervised
			d.SelfUpdate = by
		}
		if o.office != nil {
			d.Forwarder = o.office.fwd
			d.LANIngress = o.office.lan.new()
			d.Site = o.office.site.new()
			d.Via = o.office.via.open
		}
		return d
	}

	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	shutdown := func() { // the sockets of the dataplane that ended
		n.mu.Lock()
		b := n.paths
		n.paths = nil
		n.mu.Unlock()
		if b != nil {
			_ = b.Shutdown()
		}
	}
	go func() {
		defer close(n.done)
		for {
			how := ""
			if o.box != nil {
				_, how = o.box.boot()
			}
			if how == crash {
				n.err = errCrash
			} else {
				n.err = agent.Run(ctx, opts, newDeps())
				shutdown()
			}
			logf("agent.Run returned: %v", n.err)
			if ctx.Err() != nil || o.box == nil || !(errors.Is(n.err, agent.ErrUpdated) || errors.Is(n.err, errCrash)) {
				return
			}
		}
	}()
	e.t.Cleanup(func() {
		cancel()
		select {
		case <-n.done:
		case <-time.After(exitTimeout):
			e.t.Errorf("%s: agent.Run did not return %s after cancel", name, exitTimeout)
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

// serve is a TCP echo server on a:port of tn that records its sources. It
// belongs to the dataplane: the agent that comes after an update has it too.
func (n *m8node) serve(tn *netstack.Net, a netip.Addr, port uint16) error {
	ln, err := tn.ListenTCPAddrPort(netip.AddrPortFrom(a, port))
	if err != nil {
		return fmt.Errorf("e2e: listen %s port %d: %w", a, port, err)
	}
	n.e.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
				n.seen.add(ap.Addr().Unmap())
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return nil
}

// upBox is up8 as a service on b, running once it returns.
func (m *m8env) upBox(name string, b *box, o m8Opts) *m8node {
	m.t.Helper()
	o.box = b
	n := m.up8(name, m.authKey("lab", "db"), o)
	n.waitRunning()
	m.needCap("lab", name, "self_update", "U2")
	return n
}

// waitBoots waits until b started exactly want, in order.
func (m *m8env) waitBoots(b *box, want ...string) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for !slices.Equal(b.boots(), want) {
		if time.Now().After(deadline) {
			m.t.Fatalf("binaries started: %s; want %s", strings.Join(b.boots(), ", "), strings.Join(want, ", "))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitStatus8 waits until cond holds on n's status; if not, block is missing.
func (m *m8env) waitStatus8(n *m8node, block, what string, cond func(*agent.Status) bool) *agent.Status {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		st := n.status6()
		if st != nil && cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			m.need8(block, false, "%s: status never showed %s: %s", n.name, what, aclJSON2(m.t, st))
		}
		time.Sleep(50 * time.Millisecond)
	}
}
