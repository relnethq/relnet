package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/dnscfg"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	"relnet/internal/fwd"
	netfake "relnet/internal/netcfg/fake"
	"relnet/internal/pathbind/pathbindtest"
	"relnet/internal/pgdb/pgdbtest"
	"relnet/internal/selfupdate"
	"relnet/internal/sockopt"
	"relnet/internal/via"
	"relnet/internal/wg"
	"relnet/internal/wg/wgtest"
)

var epoch = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// ctl is a real control server (httptest) with a fake clock.
type ctl struct {
	t     *testing.T
	srv   *control.Server
	hs    *httptest.Server
	url   string
	clk   *fake.Clock
	admin *cc.Client
}

// newControl starts a real control server; opts adjust its Config (M4:
// relay, OIDC...).
func newControl(t *testing.T, opts ...func(*control.Config)) *ctl {
	t.Helper()
	db, err := control.OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "control.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := fake.New(epoch)
	cfg := control.Config{DB: db, Clock: clk, Logger: log.New(io.Discard, "", 0)}
	for _, o := range opts {
		o(&cfg)
	}
	srv := control.New(cfg)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { hs.CloseClientConnections(); hs.Close() })
	token, err := srv.Bootstrap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return &ctl{t: t, srv: srv, hs: hs, url: hs.URL, clk: clk, admin: &cc.Client{BaseURL: hs.URL, Token: token}}
}

func (c *ctl) network(name string) *cc.Network {
	c.t.Helper()
	n, err := c.admin.CreateNetwork(context.Background(), name)
	if err != nil {
		c.t.Fatal(err)
	}
	return n
}

func (c *ctl) authKey(network string, req cc.AuthKeyCreate) string {
	c.t.Helper()
	req.Reusable = true
	k, err := c.admin.CreateAuthKey(context.Background(), network, req)
	if err != nil {
		c.t.Fatal(err)
	}
	return k.Key
}

// peer registers a node that is not an agent (just a key) and returns it.
func (c *ctl) peer(authKey, name string) (*cc.Node, [32]byte) {
	c.t.Helper()
	var k [32]byte
	_, _ = rand.Read(k[:])
	cl := &cc.Client{BaseURL: c.url, Token: authKey}
	r, err := cl.Register(context.Background(), cc.RegisterRequest{PublicKey: base64.StdEncoding.EncodeToString(k[:]), Name: name})
	if err != nil {
		c.t.Fatal(err)
	}
	return &r.Node, k
}

// peerAt registers a key-only node announcing endpoints and returns it with
// its key and its node key (to PATCH /v1/self later).
func (c *ctl) peerAt(authKey, name string, endpoints ...string) (*cc.Node, [32]byte, string) {
	c.t.Helper()
	var k [32]byte
	_, _ = rand.Read(k[:])
	cl := &cc.Client{BaseURL: c.url, Token: authKey}
	r, err := cl.Register(context.Background(), cc.RegisterRequest{PublicKey: base64.StdEncoding.EncodeToString(k[:]), Name: name, Endpoints: endpoints})
	if err != nil {
		c.t.Fatal(err)
	}
	return &r.Node, k, r.NodeKey
}

func (c *ctl) nodes(network string) []cc.Node {
	c.t.Helper()
	ns, err := c.admin.ListNodes(context.Background(), network)
	if err != nil {
		c.t.Fatal(err)
	}
	return ns
}

// logBuf collects Logf output.
type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, format+"\n", args...)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// node is a running agent with fake dataplane.
type node struct {
	t   *testing.T
	dev *wgtest.Fake
	// paths is the Dataplane.Paths returned when the agent asks for NAT
	// traversal, unless kernel (a dataplane without Bind, like kernel WG).
	paths  *pathbindtest.Fake
	kernel bool
	dpCfg  atomic.Pointer[DataplaneConfig]
	net    *netfake.Configurator
	filter *filterfake.Filter
	logs   *logBuf
	opts   Options
	// client is the agent's Deps.Client (M4: tests read and swap its
	// credential).
	client *cc.Client
	cancel context.CancelFunc
	done   chan error
	built  chan netip.Prefix
}

const ifname = "utun9"

func newNode(t *testing.T, o Options) *node {
	if o.StateDir == "" {
		o.StateDir = filepath.Join(t.TempDir(), "state")
	}
	return &node{t: t, dev: &wgtest.Fake{}, paths: pathbindtest.New(), net: &netfake.Configurator{}, filter: &filterfake.Filter{}, logs: &logBuf{}, opts: o}
}

// startOpt adjusts the agent's Deps (M4: withDNSListen, withDNSConfig,
// withKeyGen, withOpenURL).
type startOpt func(*Deps)

func withDNSListen(f func(netip.AddrPort) (net.PacketConn, net.Listener, error)) startOpt {
	return func(d *Deps) { d.DNSListen = f }
}

func withDNSConfig(c dnscfg.Configurator) startOpt { return func(d *Deps) { d.DNSConfig = c } }

func withKeyGen(f func() (*ecdh.PrivateKey, error)) startOpt { return func(d *Deps) { d.KeyGen = f } }

func withOpenURL(f func(url, code string)) startOpt { return func(d *Deps) { d.OpenURL = f } }

// M5.
func withForwarder(f fwd.Forwarder) startOpt { return func(d *Deps) { d.Forwarder = f } }

func withBypass(b sockopt.Bypass) startOpt { return func(d *Deps) { d.Bypass = b } }

// M7.
func withSysInfo(f func() string) startOpt { return func(d *Deps) { d.SysInfo = f } }

func withSite(f filter.NewSiteFunc) startOpt { return func(d *Deps) { d.Site = f } }

// M8.
func withSelfUpdate(u selfupdate.Applier) startOpt { return func(d *Deps) { d.SelfUpdate = u } }
func withVia(f via.OpenFunc) startOpt              { return func(d *Deps) { d.Via = f } }

// start runs the agent; it is stopped at the end of the test.
func (n *node) start(clk *fake.Clock, opts ...startOpt) *node {
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel, n.done, n.built = cancel, make(chan error, 1), make(chan netip.Prefix, 1)
	n.client = &cc.Client{BaseURL: n.opts.ControlURL}
	d := Deps{
		Client: n.client,
		NewDataplane: func(ctx context.Context, c DataplaneConfig) (*Dataplane, error) {
			n.dpCfg.Store(&c)
			n.built <- c.Self
			dp := &Dataplane{Dev: n.dev, Net: n.net, Filter: n.filter, Ifname: ifname}
			if c.Traversal != nil && !n.kernel {
				dp.Paths = n.paths
			}
			return dp, nil
		},
		Clock: clk,
		Logf:  n.logs.logf,
	}
	for _, o := range opts {
		o(&d)
	}
	go func() { n.done <- Run(ctx, n.opts, d) }()
	n.t.Cleanup(func() { n.stop() })
	return n
}

// stop cancels the agent and returns Run's result.
func (n *node) stop() error {
	n.cancel()
	select {
	case err := <-n.done:
		n.done <- err // keep it for later callers
		return err
	case <-time.After(10 * time.Second):
		n.t.Fatal("agent did not stop")
		return nil
	}
}

// wait returns Run's result once it exits by itself.
func (n *node) wait(timeout time.Duration) error {
	n.t.Helper()
	select {
	case err := <-n.done:
		n.done <- err
		return err
	case <-time.After(timeout):
		n.t.Fatalf("agent still running; logs:\n%s", n.logs)
		return nil
	}
}

func (n *node) state() *State {
	n.t.Helper()
	s, err := LoadState(n.opts.StateDir)
	if err != nil {
		n.t.Fatal(err)
	}
	return s
}

// peers returns the public keys of the last applied config.
func (n *node) peers() [][32]byte {
	c, ok := n.dev.Last()
	if !ok {
		return nil
	}
	var out [][32]byte
	for _, p := range c.Peers {
		out = append(out, p.PublicKey)
	}
	return out
}

func (n *node) hasPeer(k [32]byte) bool {
	for _, p := range n.peers() {
		if p == k {
			return true
		}
	}
	return false
}

func (n *node) lastPeer(k [32]byte) (wg.Peer, bool) {
	c, ok := n.dev.Last()
	if !ok {
		return wg.Peer{}, false
	}
	for _, p := range c.Peers {
		if p.PublicKey == k {
			return p, true
		}
	}
	return wg.Peer{}, false
}

// eventually polls cond (real time) until it holds or timeout.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---- stub control server (crafted netmaps the real server never sends) ----
//
// Only for maps a correct control server cannot produce (hijacked
// allowed_ips, a /0): the agent must survive a compromised server.

// stub serves register, PATCH /v1/self and a long-polled netmap whose
// content the test sets; self is filled from the registered key.
type stub struct {
	t       *testing.T
	hs      *httptest.Server
	mu      sync.Mutex
	m       *cc.NetMap
	pub     string
	changed chan struct{}

	registers  []string         // raw register bodies
	patches    []map[string]any // PATCH /v1/self bodies
	patchTimes []time.Time      // when each arrived

	// M4: handlers a test installs with handle (key = route, e.g.
	// "POST /v1/self/rotate"); routes without one answer 404. auth is the
	// Authorization header of the last request per route.
	hooks map[string]http.HandlerFunc
	auth  map[string]string
}

// stubHooked are the routes whose behaviour tests install (M4).
var stubHooked = []string{
	"POST /v1/self/rotate",
	"GET /v1/self",
	"POST /v1/register/interactive",
	"GET /v1/register/interactive/{id}",
	"POST /v1/self/reauth",
	"GET /v1/relay",
	"GET /v1/self/update/binary", // M8
}

// handle installs h for route (one of stubHooked).
func (s *stub) handle(route string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hooks[route] = h
}

// lastAuth is the bearer token of the last request to route.
func (s *stub) lastAuth(route string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.TrimPrefix(s.auth[route], "Bearer ")
}

func (s *stub) record(route string, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auth[route] = r.Header.Get("Authorization")
}

// selfPatches returns the PATCH /v1/self bodies so far.
func (s *stub) selfPatches() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.patches...)
}

const stubSelfIP = "100.64.0.1"

func newStub(t *testing.T) *stub {
	s := &stub{t: t, changed: make(chan struct{}), hooks: map[string]http.HandlerFunc{}, auth: map[string]string{}}
	mux := http.NewServeMux()
	for _, route := range stubHooked {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			s.record(route, r)
			s.mu.Lock()
			h := s.hooks[route]
			s.mu.Unlock()
			if h == nil {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"status":404,"code":"not_found","detail":"stub: no handler for `+route+`"}`)
				return
			}
			h(w, r)
		})
	}
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req cc.RegisterRequest
		_ = json.Unmarshal(body, &req)
		s.mu.Lock()
		s.pub = req.PublicKey
		s.registers = append(s.registers, string(body))
		s.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cc.RegisterResponse{Node: s.node(), NodeKey: "rln_stubnodekey"})
	})
	mux.HandleFunc("PATCH /v1/self", func(w http.ResponseWriter, r *http.Request) {
		s.record("PATCH /v1/self", r)
		var patch map[string]any
		_ = json.NewDecoder(r.Body).Decode(&patch)
		s.mu.Lock()
		s.patches = append(s.patches, patch)
		s.patchTimes = append(s.patchTimes, time.Now())
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(s.node())
	})
	mux.HandleFunc("GET /v1/self/netmap", func(w http.ResponseWriter, r *http.Request) {
		s.record("GET /v1/self/netmap", r)
		since, hasSince := int64(0), false
		if v := r.URL.Query().Get("since"); v != "" {
			since, _ = strconv.ParseInt(v, 10, 64)
			hasSince = true
		}
		timeout := time.After(2 * time.Second)
		for {
			s.mu.Lock()
			m, ch := s.m, s.changed
			var out cc.NetMap
			if m != nil {
				// self as registered by now (the map may be set before).
				out = *m
				out.Self = cc.Peer{ID: "node_self", Name: "self", IP: stubSelfIP, PublicKey: s.pub,
					IP6: m.Self.IP6} // M6 (V): the map's own IPv6 self
			}
			s.mu.Unlock()
			if m != nil && (!hasSince || m.Version != since) {
				_ = json.NewEncoder(w).Encode(&out)
				return
			}
			select {
			case <-ch:
			case <-timeout:
				w.WriteHeader(http.StatusNotModified)
				return
			case <-r.Context().Done():
				return
			}
		}
	})
	s.hs = httptest.NewServer(mux)
	t.Cleanup(func() { s.hs.CloseClientConnections(); s.hs.Close() })
	return s
}

func (s *stub) node() cc.Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cc.Node{Peer: cc.Peer{ID: "node_self", Name: "self", IP: stubSelfIP, PublicKey: s.pub}, NetworkID: "net_x"}
}

// set publishes peers as the next map version.
func (s *stub) set(version int64, peers ...cc.NetMapPeer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = &cc.NetMap{
		Version: version,
		Network: cc.Network{ID: "net_x", Name: "x", CIDR: "100.64.0.0/10", Policy: "open"},
		Policy:  "open",
		Self:    cc.Peer{ID: "node_self", Name: "self", IP: stubSelfIP, PublicKey: s.pub},
		Peers:   peers,
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

// setMap publishes m as is (after filling self), including the M4 dns and
// key blocks.
func (s *stub) setMap(m *cc.NetMap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.Self = cc.Peer{ID: "node_self", Name: "self", IP: stubSelfIP, PublicKey: s.pub}
	if m.Network.CIDR == "" {
		m.Network = cc.Network{ID: "net_x", Name: "x", CIDR: "100.64.0.0/10", Policy: "open"}
	}
	s.m = m
	close(s.changed)
	s.changed = make(chan struct{})
}

// setVia publishes a map with IPv6 and self as the router of v (nil = no
// site), in one piece: an agent that got the first half of one version would
// not ask for it again.
func (s *stub) setVia(version int64, v *cc.NetMapVia) {
	self6 := v6Of(stubSelfIP)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = &cc.NetMap{
		Version: version,
		Network: cc.Network{ID: "net_x", Name: "x", CIDR: "100.64.0.0/10", Policy: "open", IPv6: &cc.NetworkIPv6{Enabled: true, Prefix: new(v6net)}},
		Policy:  "open",
		Self:    cc.Peer{ID: "node_self", Name: "self", IP: stubSelfIP, PublicKey: s.pub, IP6: &self6},
		Via:     v,
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

// mkPeer is a full-mesh NetMapPeer with a random key.
func mkPeer(id, ip string, endpoints ...string) (cc.NetMapPeer, [32]byte) {
	var k [32]byte
	_, _ = rand.Read(k[:])
	all := []cc.Rule{{All: true, Ports: []int{}, Source: "mesh"}}
	return cc.NetMapPeer{
		Peer:       cc.Peer{ID: id, Name: id, IP: ip, PublicKey: base64.StdEncoding.EncodeToString(k[:])},
		Endpoints:  append([]string{}, endpoints...),
		AllowedIPs: []string{ip + "/32"},
		AllowedIn:  all,
		AllowedOut: all,
	}, k
}
