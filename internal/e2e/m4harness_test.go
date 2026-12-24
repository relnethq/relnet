package e2e

// M4 harness. It builds M4 agents with
// their own Deps (harness_test.go is frozen): the resolver listens on the
// node's netstack (Deps.DNSListen with gonet sockets), the OS resolver is
// dnscfg/fake, key pairs come from a counting KeyGen and SSO prompts
// (Deps.OpenURL) are captured. A fake browser (cookie jar, x/net/html) signs
// in at oidc/oidctest and approves on the control server's confirmation
// page. A TCP stream measures the longest gap between echoes (key rotation
// must keep it under 3 s, without a reset).
//
// Streams D, A, K and S landed separately; every scenario still names the
// blocks it needs (requireM4) and fails, naming them, if one of them is
// back to a stub. Agent-side blocks (D3, K2, S3) are checked while the
// scenario runs (needDNS, needKeyRot, prompt).

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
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

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/html"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/acl"
	"relnet/internal/agent"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/dns"
	dnscfgfake "relnet/internal/dnscfg/fake"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	netcfgfake "relnet/internal/netcfg/fake"
	"relnet/internal/netsim"
	"relnet/internal/oidc"
	"relnet/internal/oidc/oidctest"
	"relnet/internal/pathbind"
	"relnet/internal/policy"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

// Real-time bounds of the M4 scenarios.
const (
	// rotationGap is the longest an open TCP connection may go without an
	// echo while its node rotates its key (bound: < 3 s in every
	// case, relay included). Under -race one netstack round trip alone
	// takes up to ~1 s, so the bound scales with raceSlowdown there; the
	// product bound is the one without -race.
	rotationGap = 3 * time.Second * raceSlowdown
	// streamEvery is how often a stream writes one 8-byte message.
	streamEvery = 50 * time.Millisecond
	// promptTimeout bounds how long an agent with -login takes to show its
	// URL and code (after a 403 it first has to see it on its next poll).
	promptTimeout = 10 * time.Second * raceSlowdown
)

// ---- environment ----

// m4env is an env for M4 scenarios: optionally fronted by a proxy (fault
// injection; the public URL of SSO), with SSO on (oidctest) or with the
// relay and netsim of M3.
type m4env struct {
	*env
	m3    *m3env      // relay + netsim (m4Relay), else nil
	front *frontProxy // nil unless m4Front or m4SSO
	idp   *oidctest.IdP
	// url is what agents and browsers use: the front proxy's URL, or the
	// control server's.
	url string
	// s1Missing: oidc.Discover is still a stub (no provider injected).
	s1Missing bool
	gateNet   atomic.Int32 // throwaway networks made by gates
}

type m4Option int

const (
	m4Front m4Option = iota // agents and browsers go through frontProxy
	m4SSO                   // SSO on with oidctest (implies m4Front)
	m4Relay                 // relay + STUN on netsim (newM3); not with m4SSO
)

// newM4 starts a control server for an M4 scenario.
func newM4(t *testing.T, opts ...m4Option) *m4env {
	t.Helper()
	m := &m4env{}
	has := func(o m4Option) bool { return slices.Contains(opts, o) }
	if has(m4Relay) {
		if has(m4SSO) || has(m4Front) {
			t.Fatal("newM4: m4Relay does not go with m4Front or m4SSO")
		}
		m.m3 = newM3(t)
		m.env, m.url = m.m3.env, m.m3.hs.URL
		return m
	}
	// Without the relay an M4 scenario still runs 2-4 netstack nodes: under
	// -race it shares m3Slots with the M3 ones, or the CPU is oversubscribed
	// and the relay scenarios (both milestones) never get an echo through.
	m3Slot(t)
	if has(m4Front) || has(m4SSO) {
		m.front = newFrontProxy(t)
	}
	var configure func(*env, *control.Config)
	if has(m4SSO) {
		m.idp = oidctest.New()
		t.Cleanup(m.idp.Close)
		configure = func(e *env, c *control.Config) {
			// Tokens are stamped with the scenario's fake time, the one the
			// control server checks exp/iat against.
			m.idp.SetClock(e.clk)
			public := m.front.URL()
			c.OIDC = &control.OIDCConfig{
				Issuer:       m.idp.URL(),
				ClientID:     m.idp.ClientID,
				ClientSecret: m.idp.ClientSecret,
				PublicURL:    public,
				Admins:       []string{"admin@example.com"},
				Insecure:     true,
				HTTPClient:   m.idp.Client(),
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			p, err := oidc.Discover(ctx, m.idp.Client(), m.idp.URL(), m.idp.ClientID, m.idp.ClientSecret,
				public+"/v1/auth/oidc/callback", true, e.clk)
			switch {
			case err != nil && strings.Contains(err.Error(), "not implemented"): // the F0 stub
				m.s1Missing = true
			case err != nil:
				t.Fatalf("oidc.Discover(oidctest): %v", err)
			default:
				c.OIDCProvider = p
			}
		}
	}
	m.env = newControlWith(t, configure)
	m.url = m.hs.URL
	if m.front != nil {
		m.front.setTarget(m.hs.URL, m.log.logf("front: "))
		m.url = m.front.URL()
	}
	return m
}

// frontProxy is a reverse proxy in front of the control server. It exists
// before the server (SSO needs the public URL in Config) and can intercept
// requests (hook) to lose a response or hold a request.
type frontProxy struct {
	srv    *httptest.Server
	target atomic.Pointer[url.URL]
	hook   atomic.Pointer[frontHook]
	tr     *http.Transport
	rp     *httputil.ReverseProxy
}

// frontHook may handle a request itself (true) instead of forwarding it.
type frontHook func(w http.ResponseWriter, r *http.Request) bool

func newFrontProxy(t *testing.T) *frontProxy {
	t.Helper()
	f := &frontProxy{tr: &http.Transport{}}
	f.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(f.target.Load())
			pr.Out.Host = pr.In.Host // the public host, as a real proxy keeps it
		},
		Transport:     f.tr,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := f.hook.Load(); h != nil && (*h)(w, r) {
			return
		}
		f.rp.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { f.srv.Close(); f.tr.CloseIdleConnections() })
	return f
}

func (f *frontProxy) URL() string { return f.srv.URL }

func (f *frontProxy) setTarget(raw string, logf func(string, ...any)) {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	f.target.Store(u)
	f.rp.ErrorLog = log.New(logWriter(logf), "", 0)
}

// setHook installs h (nil removes it).
func (f *frontProxy) setHook(h frontHook) {
	if h == nil {
		f.hook.Store(nil)
		return
	}
	f.hook.Store(&h)
}

// upstream sends r to the control server on its own (r's context is not
// used: the request completes even if the client is gone) and returns the
// status and body.
func (f *frontProxy) upstream(r *http.Request, body []byte) (int, []byte, error) {
	u := *f.target.Load()
	u.Path, u.RawQuery = r.URL.Path, r.URL.RawQuery
	req, err := http.NewRequestWithContext(context.Background(), r.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header = r.Header.Clone()
	resp, err := (&http.Client{Transport: f.tr}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// ---- gates: which M4 blocks have landed ----

// Milestones. D3, K2 and S3's agent side are detected
// while the scenario runs (needDNS, needKeyRot, prompt).
var (
	m4aDNS = []string{"D1", "D2"}
	m4aACL = []string{"A1", "A2", "A3"}
	m4bRot = []string{"K1", "K3"}
	m4cSSO = []string{"S1", "S2", "S3"}
)

// m4Blocks says, for each block, whether it is still a stub.
var m4Blocks = map[string]struct {
	what    string
	missing func(m *m4env) bool
}{
	"D1": {"dns.NewServer/dns.ZoneFromNetMap", func(*m4env) bool {
		z := dns.ZoneFromNetMap(&cc.NetMap{DNS: &cc.NetMapDNS{Suffix: "mesh", Domains: []string{"mesh", "lab.mesh"},
			Records: []cc.DNSRecord{{Name: "db.mesh", Type: "A", Value: "100.64.0.9"}}}})
		if len(z.A) == 0 {
			return true
		}
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return true
		}
		defer pc.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err = dns.NewServer(func(netip.Addr) bool { return true }, func(string, ...any) {}).Serve(ctx, pc, nil)
		return err != nil && strings.Contains(err.Error(), "not implemented")
	}},
	"D2": {"control DNS glue (GET /v1/networks/{n}/dns, netmapDNS)", func(m *m4env) bool {
		return m.routeStub("GET", "/v1/networks/lab/dns", m.admin.Token, nil)
	}},
	"A1": {"acl.Parse/Compile/RunTests", func(*m4env) bool {
		_, probs := acl.Parse([]byte(`{"rules":[{"src":["tag:ci"],"dst":["tag:db"],"ports":[5432]}]}`))
		for _, p := range probs {
			if strings.Contains(p.Message, "not implemented") {
				return true
			}
		}
		return false
	}},
	"A2": {"policy.Compute with permanent ACL grants", func(*m4env) bool {
		now := epoch
		ci := policy.Node{ID: "n1", Name: "ci", IP: netip.MustParseAddr("100.64.0.1"), Tags: []string{"ci"}}
		db := policy.Node{ID: "n2", Name: "db", IP: netip.MustParseAddr("100.64.0.2"), Tags: []string{"db"}}
		g := policy.Grant{ID: "v1:0", Subject: "tag:ci", Target: "tag:db", Ports: []int{5432}, Active: true,
			Permanent: true, Source: policy.SourceACL}
		views, _ := policy.Compute(policy.Grants, ci, []policy.Node{ci, db}, []policy.Grant{g}, now)
		return len(views) == 0
	}},
	"A3": {"control ACL glue (GET/PUT /v1/networks/{n}/acl, aclGrants)", func(m *m4env) bool {
		return m.routeStub("GET", "/v1/networks/lab/acl", m.admin.Token, nil)
	}},
	"K1": {"control POST /v1/self/rotate", func(m *m4env) bool {
		ctx := context.Background()
		name := fmt.Sprintf("m4gate%d", m.gateNet.Add(1))
		if _, err := m.admin.CreateNetwork(ctx, name); err != nil {
			m.t.Fatalf("gate K1: %v", err)
		}
		defer func() { _ = m.admin.DeleteNetwork(ctx, name) }()
		k, err := m.admin.CreateAuthKey(ctx, name, cc.AuthKeyCreate{})
		if err != nil {
			m.t.Fatalf("gate K1: %v", err)
		}
		r, err := m.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: randomKey()})
		if err != nil {
			m.t.Fatalf("gate K1: %v", err)
		}
		return m.routeStub("POST", "/v1/self/rotate", r.NodeKey, map[string]string{"public_key": randomKey()})
	}},
	"K3": {"control rotate/renew (POST .../nodes/{id}/rotate|renew, netmapKey, sweepKeys)", func(m *m4env) bool {
		return m.routeStub("POST", "/v1/networks/lab/nodes/nd_none/rotate", m.admin.Token, nil) ||
			m.routeStub("POST", "/v1/networks/lab/nodes/nd_none/renew", m.admin.Token, nil)
	}},
	"S1": {"oidc.Discover (verifier)", func(m *m4env) bool { return m.idp == nil || m.s1Missing }},
	"S2": {"control admin sign-in (POST /v1/auth/login)", func(m *m4env) bool {
		return m.idp == nil || m.routeStub("POST", "/v1/auth/login", "", map[string]string{})
	}},
	"S3": {"control enrolment by URL (POST /v1/register/interactive)", func(m *m4env) bool {
		return m.idp == nil || m.routeStub("POST", "/v1/register/interactive", "", map[string]string{})
	}},
}

// routeStub reports whether the route answers 501 not_implemented (its
// stream has not landed).
func (m *m4env) routeStub(method, path, token string, body any) bool {
	m.t.Helper()
	c := &cc.Client{BaseURL: m.hs.URL, Token: token}
	_, err := c.Do(context.Background(), method, path, body, nil, nil)
	var ce *cc.Error
	return errors.As(err, &ce) && ce.Status == http.StatusNotImplemented && ce.Code == "not_implemented"
}

// requireM4 fails the test, naming them, if any of these blocks is a stub
// (all of M4 is in since the integration). Call it right after newM4.
func (m *m4env) requireM4(blocks ...string) {
	m.t.Helper()
	var missing []string
	for _, id := range blocks {
		b, ok := m4Blocks[id]
		if !ok {
			m.t.Fatalf("requireM4: unknown block %q", id)
		}
		if b.missing(m) {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, b.what))
		}
	}
	if len(missing) > 0 {
		m.t.Fatalf("M4 blocks are stubs: %s", strings.Join(missing, ", "))
	}
}

// ---- M4 agents ----

// m4Opts are the knobs of up4. The zero value is an M4 agent with DNS off
// on 127.0.0.1, like e.up.
type m4Opts struct {
	upOpts
	dns      bool     // -dns auto: resolver on the netstack, dnscfg/fake
	login    bool     // -login (no auth key)
	network  string   // -login -network
	tags     []string // -login -tags
	stateDir string   // reuse a state directory (restart after a crash)
	// M5 (F0): Options of subnet routes and exit nodes, copied as is.
	advertise    []netip.Prefix
	acceptRoutes bool
	fwd          fwd.Forwarder
}

// m4node is an M4 agent: a harness node plus what its M4 Deps saw.
type m4node struct {
	*node
	dnscfg  *dnscfgfake.Configurator
	keyGens atomic.Int32 // calls to Deps.KeyGen
	prompts chan prompt  // calls to Deps.OpenURL

	dmu     sync.Mutex
	dnsAddr netip.AddrPort // where Deps.DNSListen opened the resolver
}

// prompt is one SSO URL + code the agent showed the person.
type prompt struct{ url, code string }

// up4 starts an M4 agent (agent.Run with the M4 Deps).
func (m *m4env) up4(name, authKey string, o m4Opts) *m4node {
	m.t.Helper()
	e := m.env
	port := o.port
	switch {
	case port != 0:
	case o.host != nil:
		port = agent.DefaultListenPort
	default:
		port = freeUDPPort(e.t)
	}
	stateDir := o.stateDir
	if stateDir == "" {
		stateDir = e.t.TempDir()
	}
	n := &node{e: e, name: name, port: port, stateDir: stateDir, host: o.host,
		done: make(chan struct{}), ready: make(chan struct{})}
	if o.host != nil {
		n.router = o.host.Router()
	}
	x := &m4node{node: n, dnscfg: &dnscfgfake.Configurator{}, prompts: make(chan prompt, 8)}
	endpoints := o.endpoints
	if endpoints == nil && o.host == nil {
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

	// The dataplane of harness_test.go's upWith (frozen there), on a
	// loopback port or a netsim host.
	newDataplane := func(ctx context.Context, c agent.DataplaneConfig) (*agent.Dataplane, error) {
		trav := c.Traversal
		if o.legacy {
			trav = nil
		}
		if trav == nil && o.host != nil {
			n.mu.Lock()
			n.noTrav = true
			n.mu.Unlock()
			n.readyMu.Do(func() { close(n.ready) })
			return nil, errors.New("e2e: netsim node without DataplaneConfig.Traversal")
		}
		var bind pathbind.Bind
		if trav != nil {
			cfg := *trav
			if o.host != nil {
				cfg.Listen = func(port uint16) (net.PacketConn, error) { return o.host.Listen(port) }
				lan := o.host.Addr()
				cfg.LocalAddrs = func() []netip.Addr { return []netip.Addr{lan} }
			} else {
				cfg.LocalAddrs = func() []netip.Addr { return nil }
			}
			if cfg.Logf == nil {
				cfg.Logf = e.log.logf(label + " bind: ")
			}
			b, err := pathbind.New(cfg)
			if err != nil {
				return nil, fmt.Errorf("pathbind: %w", err)
			}
			bind = b
		}
		shutdown := func() {
			if bind != nil {
				_ = bind.Shutdown()
			}
		}
		ntdev, tnet, err := wgnetstack.New(c.Self.Addr(), c.MTU)
		if err != nil {
			shutdown()
			return nil, err
		}
		tdev := quietClose(ntdev, tnet)
		dev, f := filter.Wrap(tdev, e.clk.Now)
		var wdev wg.Device
		if bind != nil {
			wdev, err = wg.NewUserspaceBind(dev, bind, wgLogf)
		} else {
			wdev, err = wg.NewUserspace(dev, wgLogf)
		}
		if err != nil {
			tdev.Close()
			shutdown()
			return nil, err
		}
		n.mu.Lock()
		n.ip, n.tnet, n.paths = c.Self.Addr(), tnet, bind
		n.mu.Unlock()
		n.readyMu.Do(func() { close(n.ready) })
		dp := &agent.Dataplane{Dev: wdev, Net: &netcfgfake.Configurator{}, Filter: f, Ifname: "netstack-" + label}
		if bind != nil {
			dp.Paths = bind
		}
		return dp, nil
	}

	opts := agent.Options{
		ControlURL: m.url,
		AuthKey:    authKey,
		Name:       name,
		StateDir:   n.stateDir,
		ListenPort: n.port,
		Endpoints:  endpoints,
		Insecure:   true,
		Backend:    wg.BackendUserspace,
		Login:      o.login,
		Network:    o.network,
		Tags:       o.tags,
	}
	if o.dns {
		opts.DNS = agent.DNSAuto
	}
	opts.AdvertiseRoutes, opts.AcceptRoutes, opts.SNAT = o.advertise, o.acceptRoutes, true
	deps := agent.Deps{
		Client:       &cc.Client{BaseURL: m.url},
		NewDataplane: newDataplane,
		Clock:        e.clk,
		Logf:         logf,
		DNSListen: func(addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
			n.mu.Lock()
			tn := n.tnet // set: DNSListen runs after NewDataplane
			n.mu.Unlock()
			if tn == nil {
				return nil, nil, errors.New("e2e: DNSListen before the dataplane")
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
			logf("e2e: resolver sockets on %s (netstack)", addr)
			return pc, ln, nil
		},
		DNSConfig: x.dnscfg,
		Forwarder: o.fwd,
		OpenURL: func(u, code string) {
			logf("e2e: sign-in prompt %s code %s", u, code)
			select {
			case x.prompts <- prompt{u, code}:
			default:
			}
		},
		KeyGen: func() (*ecdh.PrivateKey, error) {
			x.keyGens.Add(1)
			return ecdh.X25519().GenerateKey(rand.Reader)
		},
	}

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
	// M5 F0: with an auth key, return once the node is registered (or the
	// agent gave up), so the test can name it right away; SQLite was fast
	// enough to hide this race, PostgreSQL is not.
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
	return x
}

// up4Behind is m3env.upBehind for an M4 agent: a fresh host behind a new
// router with behaviour p, reachable only by NAT traversal.
func (m *m4env) up4Behind(name, authKey string, p netsim.Preset, o m4Opts) *m4node {
	m.t.Helper()
	r := m.m3.router(p)
	lan := r.PublicIP().As4()
	o.host = r.Host(netip.AddrFrom4([4]byte{10, lan[3] / 10, 0, 2}))
	n := m.up4(name, authKey, o)
	n.needTraversal()
	return n
}

// stop cancels the agent (like SIGTERM) and waits for agent.Run to return.
func (n *m4node) stop() error {
	n.e.t.Helper()
	n.cancel()
	return n.waitExit()
}

// waitRunning waits until the agent published its first running status
// (registered, dataplane and resolver started).
func (n *node) waitRunning() {
	n.e.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		if st, _, err := agent.ReadStatus(n.stateDir); err == nil && st != nil && st.Phase == "running" {
			return
		}
		select {
		case <-n.done:
			n.e.t.Fatalf("%s: agent.Run returned before running: %v", n.name, n.err)
		default:
		}
		if time.Now().After(deadline) {
			n.e.t.Fatalf("%s: not running after %s", n.name, convergeTimeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// state reads the node's state.json (secrets included: test only).
func (n *node) state() *agent.State {
	n.e.t.Helper()
	st, err := agent.LoadState(n.stateDir)
	if err != nil || st == nil {
		n.e.t.Fatalf("%s: state: %v %v", n.name, st, err)
	}
	return st
}

// apiNode is the node as the control API shows it (by name).
func (m *m4env) apiNode(network, name string) cc.Node {
	m.t.Helper()
	nodes, err := m.admin.ListNodes(context.Background(), network)
	if err != nil {
		m.t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Name == name {
			return n
		}
	}
	m.t.Fatalf("no node %q in %s", name, network)
	return cc.Node{}
}

// ---- DNS ----

// needDNS waits until the agent runs and fails the test if it never opened
// its resolver (stream D, block D3).
func (n *m4node) needDNS() netip.AddrPort {
	n.e.t.Helper()
	n.waitRunning() // dnsStart runs before the first running status
	n.dmu.Lock()
	addr := n.dnsAddr
	n.dmu.Unlock()
	if !addr.IsValid() {
		n.e.t.Fatal("block D3: the agent with -dns auto never called Deps.DNSListen")
	}
	return addr
}

// resolver is what a program on the node would use: Go's resolver talking
// to the node's own resolver through its netstack (source = its mesh IP).
func (n *m4node) resolver() *nsResolver {
	n.e.t.Helper()
	tn, _ := n.net()
	return &nsResolver{tn: tn, server: n.needDNS()}
}

// nsResolver asks a DNS server from inside a netstack.
type nsResolver struct {
	tn     *netstack.Net
	server netip.AddrPort
}

// lookup resolves name (absolute: no search domains of the host) to its
// IPv4 addresses with Go's resolver.
func (r *nsResolver) lookup(name string) ([]netip.Addr, error) {
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return r.tn.DialContext(ctx, network, r.server.String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), echoTimeout*4)
	defer cancel()
	return res.LookupNetIP(ctx, "ip4", strings.TrimSuffix(name, ".")+".")
}

// query sends one question over UDP and returns the raw answer (rcode,
// flags, records).
func (r *nsResolver) query(name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	qn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	req, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qn, Type: qtype, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		return nil, err
	}
	c, err := r.tn.DialUDPAddrPort(netip.AddrPort{}, r.server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(echoTimeout * 4))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	k, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(buf[:k]); err != nil {
		return nil, err
	}
	if msg.ID != id || !msg.Response {
		return nil, errors.New("dns: answer does not match the query")
	}
	return &msg, nil
}

// dial connects to "host:port" the way a program on the node would:
// resolve host with the node's resolver, then dial the first address.
func (r *nsResolver) dial(hostport string, timeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	ips, err := r.lookup(host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return r.tn.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), port))
}

// waitResolves waits until name resolves to want on n.
func (n *m4node) waitResolves(name string, want netip.Addr) {
	n.e.t.Helper()
	r := n.resolver()
	deadline := time.Now().Add(convergeTimeout)
	var (
		got []netip.Addr
		err error
	)
	for time.Now().Before(deadline) {
		if got, err = r.lookup(name); err == nil && slices.Contains(got, want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	n.e.t.Fatalf("%s: %s resolves to %v (%v), want %s", n.name, name, got, err, want)
}

// waitRcode waits until n's resolver answers name (type A) with rcode.
func (n *m4node) waitRcode(name string, rcode dnsmessage.RCode) {
	n.e.t.Helper()
	r := n.resolver()
	deadline := time.Now().Add(convergeTimeout)
	var (
		msg *dnsmessage.Message
		err error
	)
	for time.Now().Before(deadline) {
		if msg, err = r.query(name, dnsmessage.TypeA); err == nil && msg.RCode == rcode {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	got := "no answer"
	if msg != nil {
		got = msg.RCode.String()
	}
	n.e.t.Fatalf("%s: %s answers %s (%v), want %s", n.name, name, got, err, rcode)
}

// connectName is connect by name: it waits until "host:port" resolves on n
// and an echo round trip works.
func (n *m4node) connectName(hostport string) net.Conn {
	n.e.t.Helper()
	r := n.resolver()
	deadline := time.Now().Add(convergeTimeout)
	var last error
	for time.Now().Before(deadline) {
		c, err := r.dial(hostport, 2*time.Second*raceSlowdown)
		if err == nil {
			if err = echo(c); err == nil {
				n.e.t.Cleanup(func() { c.Close() })
				return c
			}
			c.Close()
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	n.e.t.Fatalf("%s → %s never connected in %s: %v", n.name, hostport, convergeTimeout, last)
	return nil
}

// ---- key rotation ----

// needKeyRot waits up to within for the agent to rotate (Deps.KeyGen
// called) and fails the test if it never even reports a key block in
// relnet status (stream K, block K2). Call it after asking for a rotation.
func (n *m4node) needKeyRot(within time.Duration) {
	n.e.t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if n.keyGens.Load() > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n.status().Key == nil {
		n.e.t.Fatal("block K2: the agent ignored NetMap.key.rotate and reports no key status")
	}
	n.e.t.Fatalf("%s: no new key pair (Deps.KeyGen) %s after the rotation was asked for", n.name, within)
}

// waitRotated waits until the control server shows a public key other than
// old for node name, and returns the node.
func (m *m4env) waitRotated(network, name, old string, within time.Duration) cc.Node {
	m.t.Helper()
	deadline := time.Now().Add(within)
	for {
		n := m.apiNode(network, name)
		if n.PublicKey != old {
			return n
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("%s still has its old public key %s later", name, within)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// pubOf is the base64 public key of a base64 X25519 private key.
func pubOf(t *testing.T, priv string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// tcpStream keeps an echo connection busy (one 8-byte message every
// streamEvery) and measures the longest time between two echoes. A read or
// write error before finish is a broken connection (a reset).
type tcpStream struct {
	name string
	c    net.Conn
	stop chan struct{}
	wg   sync.WaitGroup

	mu      sync.Mutex
	stopped bool
	last    time.Time
	got     int
	maxGap  time.Duration
	gapEnd  time.Time
	err     error
}

func startStream(t *testing.T, name string, c net.Conn) *tcpStream {
	t.Helper()
	s := &tcpStream{name: name, c: c, stop: make(chan struct{}), last: time.Now()}
	s.wg.Go(func() {
		tick := time.NewTicker(streamEvery)
		defer tick.Stop()
		var seq uint64
		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
			}
			seq++
			if _, err := s.c.Write(binary.BigEndian.AppendUint64(nil, seq)); err != nil {
				s.fail(fmt.Errorf("write: %w", err))
				return
			}
		}
	})
	s.wg.Go(func() {
		var buf [8]byte
		for {
			if _, err := io.ReadFull(s.c, buf[:]); err != nil {
				s.fail(fmt.Errorf("read: %w", err))
				return
			}
			now := time.Now()
			s.mu.Lock()
			if gap := now.Sub(s.last); gap > s.maxGap {
				s.maxGap, s.gapEnd = gap, now
			}
			s.last = now
			s.got++
			s.mu.Unlock()
		}
	})
	t.Cleanup(func() { s.halt() })
	return s
}

func (s *tcpStream) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped && s.err == nil {
		s.err = err
	}
}

func (s *tcpStream) halt() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	s.mu.Unlock()
	close(s.stop)
	s.c.Close()
	s.wg.Wait()
}

// received counts echoes so far.
func (s *tcpStream) received() int { s.mu.Lock(); defer s.mu.Unlock(); return s.got }

// resetGap forgets the gaps so far (e.g. the first echoes of a new path).
func (s *tcpStream) resetGap() { s.mu.Lock(); s.maxGap, s.gapEnd = 0, time.Time{}; s.mu.Unlock() }

// waitFlowing waits until n more echoes arrive.
func (s *tcpStream) waitFlowing(t *testing.T, n int, within time.Duration) {
	t.Helper()
	want := s.received() + n
	deadline := time.Now().Add(within)
	for s.received() < want {
		s.mu.Lock()
		err := s.err
		s.mu.Unlock()
		if err != nil {
			t.Fatalf("%s: connection broke: %v", s.name, err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d echoes in %s, want %d more", s.name, s.received(), within, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// finish stops the stream and returns its longest gap; a broken connection
// fails the test.
func (s *tcpStream) finish(t *testing.T) time.Duration {
	t.Helper()
	s.mu.Lock()
	err, gap, end, got := s.err, s.maxGap, s.gapEnd, s.got
	s.mu.Unlock()
	s.halt()
	if err != nil {
		t.Fatalf("%s: the connection broke (reset?): %v", s.name, err)
	}
	t.Logf("%s: %d echoes, longest gap %s (ended %s)", s.name, got, gap.Round(time.Millisecond), end.Format("15:04:05.000"))
	return gap
}

// ---- fake browser ----

// browser is a person's browser: cookies, redirects followed.
type browser struct {
	t  *testing.T
	hc *http.Client
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The whole redirect chain (IdP, callback, token exchange) under -race on
	// a loaded machine can take well over 10 s: scale like the rest.
	return &browser{t: t, hc: &http.Client{Jar: jar, Timeout: convergeTimeout}}
}

// page is an HTML page the browser landed on.
type page struct {
	url    *url.URL
	status int
	body   string
	doc    *html.Node
}

func (b *browser) get(u string) *page {
	b.t.Helper()
	resp, err := b.hc.Get(u)
	if err != nil {
		b.t.Fatalf("browser: GET %s: %v", u, err)
	}
	return b.read(resp)
}

func (b *browser) read(resp *http.Response) *page {
	b.t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	p := &page{url: resp.Request.URL, status: resp.StatusCode, body: string(body)}
	if strings.Contains(resp.Header.Get("Content-Type"), "html") {
		if p.doc, err = html.Parse(bytes.NewReader(body)); err != nil {
			b.t.Fatalf("browser: %s: %v", p.url, err)
		}
	}
	return p
}

// form finds the form whose action ends with suffix and returns its
// absolute action and its named inputs (hidden fields: the CSRF token).
func (p *page) form(suffix string) (string, url.Values, bool) {
	attr := func(n *html.Node, k string) string {
		for _, a := range n.Attr {
			if strings.EqualFold(a.Key, k) {
				return a.Val
			}
		}
		return ""
	}
	var find func(n *html.Node) *html.Node
	find = func(n *html.Node) *html.Node {
		if n.Type == html.ElementNode && n.Data == "form" && strings.HasSuffix(attr(n, "action"), suffix) {
			return n
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if f := find(c); f != nil {
				return f
			}
		}
		return nil
	}
	if p.doc == nil {
		return "", nil, false
	}
	f := find(p.doc)
	if f == nil {
		return "", nil, false
	}
	ref, err := url.Parse(attr(f, "action"))
	if err != nil {
		return "", nil, false
	}
	vals := url.Values{}
	var inputs func(n *html.Node)
	inputs = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "input" && attr(n, "name") != "" {
			vals.Set(attr(n, "name"), attr(n, "value"))
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			inputs(c)
		}
	}
	inputs(f)
	return p.url.ResolveReference(ref).String(), vals, true
}

// submit posts the form whose action ends with suffix.
func (b *browser) submit(p *page, suffix string) *page {
	b.t.Helper()
	action, vals, ok := p.form(suffix)
	if !ok {
		b.t.Fatalf("browser: no form ending in %q on %s (status %d):\n%s", suffix, p.url, p.status, p.body)
	}
	resp, err := b.hc.PostForm(action, vals)
	if err != nil {
		b.t.Fatalf("browser: POST %s: %v", action, err)
	}
	return b.read(resp)
}

// approve plays the person who enrolls a machine: open the agent's URL,
// sign in at the provider, check the confirmation page shows the code the
// terminal printed, and confirm. It returns the result page.
func (b *browser) approve(pr prompt) *page {
	b.t.Helper()
	p := b.get(pr.url)
	if p.status != http.StatusOK {
		b.t.Fatalf("browser: confirmation page %s: status %d:\n%s", p.url, p.status, p.body)
	}
	if !strings.Contains(p.body, pr.code) {
		b.t.Fatalf("browser: the confirmation page does not show the terminal's code %q:\n%s", pr.code, p.body)
	}
	res := b.submit(p, "/approve")
	if res.status != http.StatusOK {
		b.t.Fatalf("browser: approve: status %d:\n%s", res.status, res.body)
	}
	return res
}

// waitPrompt waits for the agent to show its sign-in URL and code.
func (n *m4node) waitPrompt() prompt {
	n.e.t.Helper()
	select {
	case p := <-n.prompts:
		return p
	case <-n.done:
		n.e.t.Fatalf("%s: agent.Run returned before showing a sign-in URL: %v", n.name, n.err)
	case <-time.After(promptTimeout):
		n.e.t.Fatalf("%s: no sign-in URL (Deps.OpenURL) after %s", n.name, promptTimeout)
	}
	return prompt{}
}

// ---- ACL ----

// putACL replaces the network's ACL (strict JSON).
func (m *m4env) putACL(network string, doc any) *cc.ACL {
	m.t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		m.t.Fatal(err)
	}
	a, err := m.admin.PutACL(context.Background(), network, b, 0)
	if err != nil {
		m.t.Fatalf("PUT acl: %v", err)
	}
	return a
}

// aclDoc is an ACL document as the tests write it (the API's shape).
type aclDoc struct {
	Groups    map[string][]string `json:"groups,omitempty"`
	TagOwners map[string][]string `json:"tag_owners,omitempty"`
	Members   []string            `json:"members,omitempty"`
	Rules     []aclRule           `json:"rules"`
	Tests     []aclTest           `json:"tests,omitempty"`
}

type aclRule struct {
	ID       string   `json:"id,omitempty"`
	Src      []string `json:"src"`
	Dst      []string `json:"dst"`
	Ports    []int    `json:"ports,omitempty"`
	AllPorts bool     `json:"all_ports,omitempty"`
}

type aclTest struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Port   int    `json:"port"`
	Expect string `json:"expect"`
}

// ciDB is the ACL of the demo: tag:ci → tag:db:5432, with its tests.
func ciDB() aclDoc {
	return aclDoc{
		Rules: []aclRule{{ID: "ci-db", Src: []string{"tag:ci"}, Dst: []string{"tag:db"}, Ports: []int{5432}}},
		Tests: []aclTest{
			{From: "tag:ci", To: "tag:db", Port: 5432, Expect: "allow"},
			{From: "tag:ci", To: "tag:db", Port: 22, Expect: "deny"},
		},
	}
}

// ---- events ----

// waitEvent waits until network has an event of type typ and returns it.
func (m *m4env) waitEvent(network, typ string, within time.Duration) cc.Event {
	m.t.Helper()
	deadline := time.Now().Add(within)
	for {
		l, err := m.admin.Events(context.Background(), cc.EventsQuery{Network: network, Types: []string{typ}})
		if err != nil {
			m.t.Fatal(err)
		}
		if len(l.Data) > 0 {
			return l.Data[0]
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("no %s event in %s after %s", typ, network, within)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
