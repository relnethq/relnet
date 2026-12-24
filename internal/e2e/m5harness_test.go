package e2e

// M5 harness. On top of the M4 one
// (m4harness_test.go, frozen) it adds:
//
//   - subnet routers and exit nodes without root (SP8): a router agent's
//     dataplane is a gVisor stack of our own with a mesh NIC (WireGuard
//     writes into it through filter.Wrap, where the forward filter of stream
//     F sits) and one NIC per site segment (a LAN 10.20.0.0/24 with a
//     server 10.20.0.5, or a WAN 203.0.113.0/24 with an "Internet" host
//     203.0.113.10). Deps.Forwarder is stackFwd: Up turns on the stack's
//     IPv4 forwarding and, with SNAT, masquerades towards every non-mesh
//     NIC, like fwd.New does with sysctl and nft;
//   - the IdP's groups: oidctest with the groups claim, discovered with
//     oidc.DiscoverWith (m5SSO);
//   - two `relnet control` on one PostgreSQL behind a round-robin balancer
//     without sticky sessions (m5HA; skipped without RELNET_TEST_PG). Each
//     instance can be killed like kill -9: its connections (hijacked relay
//     sockets included) are reset, its database pool closed, then its Run
//     stopped;
//   - agents with every M5 option (up5), whose WireGuard device records the
//     last Config applied (the allowed IPs translate produced, stream C).
//
// Gates: every scenario names the blocks it needs. Static ones
// (a stub function, a 501 route) are checked up front by requireM5; the
// agent-side and runtime ones (F4, C1, C2, N2, H2-H4) while the scenario
// runs, through need. While m5GatesHard is false a missing block skips the
// scenario, naming it; the integrator turns it on once M5 is in (as M4
// did) and then a missing block fails.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"relnet/internal/acl"
	"relnet/internal/agent"
	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	dnscfgfake "relnet/internal/dnscfg/fake"
	"relnet/internal/filter"
	netcfgfake "relnet/internal/netcfg/fake"
	"relnet/internal/oidc"
	"relnet/internal/oidc/oidctest"
	"relnet/internal/pathbind"
	"relnet/internal/pgdb/pgdbtest"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

// The agents here run on netstack: the host's own interfaces are not
// theirs. Without this, a privileged test of another package running at the
// same time (filter's router lab puts 10.20.0.1/24 on the root namespace)
// made -accept-routes skip the office route as "connected".
func init() {
	agent.ConnectedNetworks = func(string) []netip.Prefix { return nil }
	agent.HostIPv6 = func() bool { return false } // M6: the exits here have no IPv6 unless a test says so
}

// m5GatesHard: a missing M5 block fails the scenario instead of skipping
// it. The integrator sets it to true once every stream is in.
const m5GatesHard = true

// Real-time bounds of the M5 scenarios.
const (
	// relayBack: after the leader dies, the relay works again through the
	// other instance (§0.1: < 15 s; SP4 measured 3.6 s).
	relayBack = 15 * time.Second * raceSlowdown
	// leaderWithin: a new leader after the old one died (lease 10 s).
	leaderWithin = 20 * time.Second
	// aclWithin: an ACL change made on the survivor reaches every agent
	// (§0.1: < 2 s), measured as the time until a new dial succeeds or fails.
	aclWithin = 2 * time.Second * raceSlowdown
	// livenessWindow: a router not seen for this long (fake clock) is dead
	// (PROTOCOL-M5 §3.2: last_seen_at within 25 s).
	livenessWindow = 25 * time.Second
)

// Site addresses of the router labs (the office LAN behind the
// routers, billing-db at 10.20.0.5; the Internet host behind exit nodes).
var (
	officeLAN   = netip.MustParsePrefix("10.20.0.0/24")
	billingDB   = netip.MustParseAddr("10.20.0.5")
	internetNet = netip.MustParsePrefix("203.0.113.0/24")
	internetIP  = netip.MustParseAddr("203.0.113.10")
)

// ---- gates ----

// Milestones. Runtime blocks (F4, C1, C2, N2, N3, H2-H4)
// are checked by need where the scenario observes them.
var (
	m5aGroups = []string{"G1", "G2"}
	m5aDNS    = []string{"N1"}
	m5bRoutes = []string{"R1", "R3", "F2"}
	m5cHA     = []string{"H1"}
)

// m5Blocks says, for each block, whether it is still a stub.
var m5Blocks = map[string]struct {
	what    string
	missing func(m *m5env) bool
}{
	"G1": {"oidc: groups claim (verify.go)", func(m *m5env) bool { return !probeGroupsClaim(m.t) }},
	"G2": {"acl.Resolve (idp: members)", func(*m5env) bool {
		d := acl.Resolve(&acl.Doc{Groups: map[string][]string{"group:g": {"idp:probe"}}},
			func(string) []string { return []string{"user:probe@example.com"} })
		return d == nil || !slices.Contains(d.Groups["group:g"], "user:probe@example.com")
	}},
	"N1": {"control tag names (<tag>.tag.<suffix> in NetMap.dns)", func(m *m5env) bool { return !m.probeTagNames() }},
	"R1": {"acl.Approves (auto_approvers)", func(*m5env) bool {
		d := &acl.Doc{AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{"10.20.0.0/16": {"tag:router"}}}}
		return !acl.Approves(d, []string{"router"}, netip.MustParsePrefix("10.20.0.0/24"))
	}},
	"R3": {"control routes (GET /v1/networks/{n}/routes, advertised_routes)", func(m *m5env) bool {
		return m.routeStub("GET", "/v1/networks/m5gate/routes", m.admin.Token, nil)
	}},
	"F2": {"userspace engine forwards with Rule.Dst (filter.Wrap)", func(*m5env) bool { return !probeForward() }},
	"H1": {"GET /healthz and /v1/server/instances", func(m *m5env) bool { return m.healthzStub() }},
}

// requireM5 checks the static gates of blocks. Call it right after newM5.
func (m *m5env) requireM5(blocks ...string) {
	m.t.Helper()
	if needsGateNet(blocks) {
		m.gateNetwork()
	}
	var missing []string
	for _, id := range blocks {
		b, ok := m5Blocks[id]
		if !ok {
			m.t.Fatalf("requireM5: unknown block %q", id)
		}
		if b.missing(m) {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, b.what))
		}
	}
	if len(missing) > 0 {
		gate(m.t, "M5 blocks are stubs: "+strings.Join(missing, ", "))
	}
}

func needsGateNet(blocks []string) bool {
	return slices.ContainsFunc(blocks, func(b string) bool { return b == "R3" || b == "N1" })
}

// need is a runtime gate: if !ok, block has not landed (what says how it
// showed).
func (m *m5env) need(block string, ok bool, format string, args ...any) {
	m.t.Helper()
	if !ok {
		gate(m.t, fmt.Sprintf("M5 block %s not landed: "+format, append([]any{block}, args...)...))
	}
}

func gate(t *testing.T, msg string) {
	t.Helper()
	if m5GatesHard {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// gateNetwork creates the open network m5gate the probes use (once).
func (m *m5env) gateNetwork() {
	m.t.Helper()
	if m.gateMade {
		return
	}
	m.gateMade = true
	if _, err := m.admin.CreateNetwork(context.Background(), "m5gate"); err != nil {
		m.t.Fatalf("gate network: %v", err)
	}
}

// healthzStub: GET /healthz answers 501 not_implemented (stream H, H1).
func (m *m5env) healthzStub() bool {
	_, err := (&cc.Client{BaseURL: m.hs.URL}).Health(context.Background())
	var ce *cc.Error
	return errors.As(err, &ce) && ce.Status == http.StatusNotImplemented
}

// probeTagNames registers two tag:db nodes in m5gate (open) through the API
// and reports whether the first one's map has db.tag.<suffix>.
func (m *m5env) probeTagNames() bool {
	m.t.Helper()
	ctx := context.Background()
	k, err := m.admin.CreateAuthKey(ctx, "m5gate", cc.AuthKeyCreate{Reusable: true, Tags: []string{"db"}})
	if err != nil {
		m.t.Fatalf("gate N1: %v", err)
	}
	var first *cc.RegisterResponse
	for range 2 {
		r, err := m.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: randomKey(), Capabilities: agent.Capabilities})
		if err != nil {
			m.t.Fatalf("gate N1: %v", err)
		}
		if first == nil {
			first = r
		}
	}
	nm, err := m.client(first.NodeKey).NetMap(ctx, -1, 0)
	if err != nil {
		m.t.Fatalf("gate N1: %v", err)
	}
	return nm.DNS != nil && slices.ContainsFunc(nm.DNS.Records, func(r cc.DNSRecord) bool {
		return strings.HasPrefix(r.Name, "db.tag.")
	})
}

// probeGroupsClaim signs in at a throwaway oidctest with a groups claim and
// reports whether the verified Claims carry it (stream G, G1).
func probeGroupsClaim(t *testing.T) bool {
	t.Helper()
	idp := oidctest.New()
	defer idp.Close()
	idp.SetUser("probe@example.com", "probe", true, "probe-group")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	redirect := "http://127.0.0.1:1/v1/auth/oidc/callback"
	p, err := oidc.DiscoverWith(ctx, idp.Client(), idp.URL(), idp.ClientID, idp.ClientSecret, redirect, true, nil,
		oidc.Options{GroupsClaim: "groups"})
	if err != nil {
		t.Fatalf("gate G1: oidc.DiscoverWith(oidctest): %v", err)
	}
	verifier := b64(32)
	nonce := b64(16)
	u := p.AuthURL("probe-state", nonce, pkceS256(verifier))
	hc := *idp.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(u)
	if err != nil {
		t.Fatalf("gate G1: authorize: %v", err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("gate G1: authorize answered %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	c, err := p.Exchange(ctx, loc.Query().Get("code"), verifier, nonce)
	if err != nil {
		t.Fatalf("gate G1: exchange: %v", err)
	}
	return slices.Equal(c.Groups, []string{"probe-group"})
}

// probeForward sends one TCP SYN from 100.64.0.2 to 10.20.0.5:5432 through
// filter.Wrap with a rule {Src 100.64.0.2, Dst 10.20.0.0/24, All} and
// reports whether it reached the stack (stream F, F2).
func probeForward() bool {
	rt := newRecTun()
	defer rt.Close()
	w, f := filter.Wrap(rt, time.Now)
	src := netip.MustParseAddr("100.64.0.2")
	if err := f.Set(netip.MustParseAddr("100.64.0.1"), []filter.Rule{{Src: src, All: true, Dst: officeLAN}}); err != nil {
		return false
	}
	// A node forwards only once it is a router (F: routerStart).
	if err := filter.SetForward(f, filter.ForwardConfig{On: true, Routes: []netip.Prefix{officeLAN}}); err != nil {
		return false
	}
	const off = 16 // wireguard-go writes with a header offset
	pkt := append(make([]byte, off), tcpSYN(src, billingDB, 5432)...)
	if _, err := w.Write([][]byte{pkt}, off); err != nil {
		return false
	}
	return rt.wrote() > 0
}

// tcpSYN is an IPv4 TCP SYN with valid checksums.
func tcpSYN(src, dst netip.Addr, port uint16) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4(src.As4()), DstAddr: tcpip.AddrFrom4(dst.As4())})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: 40000, DstPort: port, SeqNum: 1, DataOffset: header.TCPMinimumSize,
		Flags: header.TCPFlagSyn, WindowSize: 65535})
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4()),
		uint16(header.TCPMinimumSize))
	tcp.SetChecksum(^tcp.CalculateChecksum(sum))
	return b
}

// recTun is a tun.Device that counts what is written to it (the probe of
// F2); Read blocks until Close.
type recTun struct {
	n      atomic.Int32
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newRecTun() *recTun {
	r := &recTun{events: make(chan tun.Event, 1), closed: make(chan struct{})}
	r.events <- tun.EventUp
	return r
}

func (r *recTun) wrote() int                           { return int(r.n.Load()) }
func (r *recTun) File() *os.File                       { return nil }
func (r *recTun) MTU() (int, error)                    { return agent.DefaultMTU, nil }
func (r *recTun) Name() (string, error)                { return "rec", nil }
func (r *recTun) Events() <-chan tun.Event             { return r.events }
func (r *recTun) BatchSize() int                       { return 1 }
func (r *recTun) Write(b [][]byte, _ int) (int, error) { r.n.Add(int32(len(b))); return len(b), nil }
func (r *recTun) Read([][]byte, []int, int) (int, error) {
	<-r.closed
	return 0, os.ErrClosed
}

func (r *recTun) Close() error {
	r.once.Do(func() { close(r.closed); close(r.events) })
	return nil
}

// ---- environment ----

// m5env is an M5 scenario: one control server (SQLite, or PostgreSQL with
// RELNET_TEST_PG) or, with m5HA, two behind a balancer. m4env.url is what
// agents and browsers use (the balancer, the front proxy or the control);
// m4env.env.hs is the same server, so env.client and the gates go there.
type m5env struct {
	*m4env
	ctls     []*m5ctl  // m5HA: the instances, in start order
	lb       *balancer // m5HA
	tt       *testing.T
	gateMade bool
	labs     atomic.Int32 // router sites made so far
}

type m5Option int

const (
	m5SSO   m5Option = iota // oidctest with the groups claim; agents and browsers go through a proxy
	m5HA                    // two controls on PostgreSQL behind a round-robin balancer (skips without RELNET_TEST_PG)
	m5Relay                 // the relay on (with m5HA: served by the leader, proxied by the other)
)

// newM5 starts the control side of an M5 scenario. It takes one of
// m3Slots: under -race the router labs add a gVisor stack per site to
// the netstack nodes, and running every scenario at once saturates the CPU.
func newM5(t *testing.T, opts ...m5Option) *m5env {
	t.Helper()
	has := func(o m5Option) bool { return slices.Contains(opts, o) }
	if has(m5HA) && !pgdbtest.Enabled() {
		t.Skip("two controls need PostgreSQL: " + pgdbtest.Env + " not set (scripts/pg-test.sh)")
	}
	m3Slot(t)
	m := &m5env{m4env: &m4env{}, tt: t}
	var idp *oidctest.IdP
	if has(m5SSO) {
		idp = oidctest.New()
		t.Cleanup(idp.Close)
		m.idp = idp
	}
	if has(m5HA) {
		m.newHA(idp, has(m5Relay))
		return m
	}
	if has(m5SSO) {
		m.front = newFrontProxy(t)
	}
	m.env = newControlWith(t, func(e *env, c *control.Config) {
		if has(m5Relay) {
			c.Relay = control.RelayConfig{Enabled: true}
		}
		if idp != nil {
			m.ssoConfig(t, e.clk, c, m.front.URL())
		}
	})
	m.url = m.hs.URL
	if m.front != nil {
		m.front.setTarget(m.hs.URL, m.log.logf("front: "))
		m.url = m.front.URL()
	}
	return m
}

// ssoConfig turns on SSO with the groups claim against m.idp, public URL
// public. alice is the person who signs in, in dba-team.
func (m *m5env) ssoConfig(t *testing.T, clk *fake.Clock, c *control.Config, public string) {
	t.Helper()
	m.idp.SetClock(clk)
	m.idp.SetUser("alice@example.com", "alice", true, "dba-team")
	c.OIDC = &control.OIDCConfig{
		Issuer:       m.idp.URL(),
		ClientID:     m.idp.ClientID,
		ClientSecret: m.idp.ClientSecret,
		PublicURL:    public,
		Admins:       []string{"admin@example.com"},
		Insecure:     true,
		HTTPClient:   m.idp.Client(),
		GroupsClaim:  "groups",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := oidc.DiscoverWith(ctx, m.idp.Client(), m.idp.URL(), m.idp.ClientID, m.idp.ClientSecret,
		public+"/v1/auth/oidc/callback", true, clk, oidc.Options{GroupsClaim: "groups"})
	if err != nil {
		t.Fatalf("oidc.DiscoverWith(oidctest): %v", err)
	}
	c.OIDCProvider = p
}

// ---- two controls behind a balancer (m5HA) ----

// m5ctl is one `relnet control` instance of an HA scenario.
type m5ctl struct {
	id      string
	srv     *control.Server
	hs      *httptest.Server
	db      *sql.DB
	rp      *httputil.ReverseProxy // the balancer's proxy to it
	tr      *http.Transport
	h       atomic.Pointer[http.Handler]
	dead    atomic.Bool
	cancel  context.CancelFunc
	runDone chan struct{}

	cmu   sync.Mutex
	conns map[net.Conn]bool // every accepted connection, hijacked ones too
}

// newHA starts c1 and c2 on one fresh PostgreSQL schema (same secret key,
// same fake clock) and the balancer in front, then bootstraps the admin
// token through c1.
func (m *m5env) newHA(idp *oidctest.IdP, relay bool) {
	t := m.tt
	l := &tlog{t: t}
	t.Cleanup(l.close)
	clk := fake.New(epoch)
	dsn := pgdbtest.DSN(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	m.lb = newBalancer(t, l.logf("lb: "))
	var provider oidc.Provider
	var ocfg *control.OIDCConfig
	if idp != nil {
		var c control.Config
		m.ssoConfig(t, clk, &c, m.lb.URL())
		provider, ocfg = c.OIDCProvider, c.OIDC
	}
	for i := range 2 {
		c := &m5ctl{id: fmt.Sprintf("c%d", i+1), conns: map[net.Conn]bool{}, runDone: make(chan struct{})}
		db, err := control.OpenDB(dsn)
		if err != nil {
			t.Fatalf("%s: OpenDB: %v", c.id, err)
		}
		c.db = db
		t.Cleanup(func() { c.closeDB() })
		c.hs = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := c.h.Load()
			if c.dead.Load() || h == nil {
				panic(http.ErrAbortHandler) // a dead process: the connection drops
			}
			(*h).ServeHTTP(w, r)
		}))
		c.hs.Config.ConnState = func(nc net.Conn, st http.ConnState) {
			c.cmu.Lock()
			defer c.cmu.Unlock()
			switch st {
			case http.StateNew:
				c.conns[nc] = true
			case http.StateClosed:
				delete(c.conns, nc)
			}
		}
		c.hs.Start()
		t.Cleanup(c.hs.Close)
		cfg := control.Config{
			DB:                  db,
			Clock:               clk,
			Logger:              log.New(logWriter(l.logf(c.id+": ")), "", 0),
			Inactivity:          24 * time.Hour,
			WebhookAllowPrivate: true, // receivers are httptest servers on 127.0.0.1
			SecretKey:           secret,
			InstanceID:          c.id,
			ClusterURL:          c.hs.URL,
			Version:             "e2e",
		}
		if relay {
			cfg.Relay = control.RelayConfig{Enabled: true}
		}
		if ocfg != nil {
			o := *ocfg
			cfg.OIDC, cfg.OIDCProvider = &o, provider
		}
		c.srv = control.New(cfg)
		h := c.srv.Handler()
		c.h.Store(&h)
		ctx, cancel := context.WithCancel(context.Background())
		c.cancel = cancel
		go func() { defer close(c.runDone); c.srv.Run(ctx, 200*time.Millisecond) }()
		t.Cleanup(func() { cancel(); <-c.runDone })
		m.lb.add(c, l.logf("lb→"+c.id+": "))
		m.ctls = append(m.ctls, c)
	}
	ctx := context.Background()
	token, err := m.ctls[0].srv.Bootstrap(ctx)
	if err != nil || token == "" {
		t.Fatalf("bootstrap: %q %v", token, err)
	}
	e := &env{t: t, clk: clk, srv: m.ctls[0].srv, hs: m.lb.srv, log: l}
	e.admin = e.client(token)
	m.env, m.url = e, m.lb.URL()
}

// ctl is instance id (c1, c2).
func (m *m5env) ctl(id string) *m5ctl {
	m.t.Helper()
	for _, c := range m.ctls {
		if c.id == id {
			return c
		}
	}
	m.t.Fatalf("no instance %s", id)
	return nil
}

// direct is an admin client of one instance, bypassing the balancer.
func (m *m5env) direct(c *m5ctl) *cc.Client {
	return &cc.Client{BaseURL: c.hs.URL, Token: m.admin.Token}
}

// live are the instances not killed.
func (m *m5env) live() []*m5ctl {
	var out []*m5ctl
	for _, c := range m.ctls {
		if !c.dead.Load() {
			out = append(out, c)
		}
	}
	return out
}

// leader returns the instance whose /healthz says leader (nil = none, or
// more than one: H2 says exactly one).
func (m *m5env) leader() (*m5ctl, int) {
	var l *m5ctl
	n := 0
	for _, c := range m.live() {
		h, err := (&cc.Client{BaseURL: c.hs.URL}).Health(context.Background())
		if err == nil && h.Leader {
			l = c
			n++
		}
	}
	if n != 1 {
		return nil, n
	}
	return l, 1
}

// waitLeader waits for exactly one live leader, other than not (nil = any).
// The lease may run on the fake clock or on real time (stream H decides):
// while waiting, the shared fake clock moves 1 s every 200 ms.
func (m *m5env) waitLeader(not *m5ctl, within time.Duration) *m5ctl {
	m.t.Helper()
	deadline := time.Now().Add(within)
	for {
		if l, _ := m.leader(); l != nil && l != not {
			return l
		}
		if time.Now().After(deadline) {
			_, n := m.leader()
			m.need("H2", false, "%d live leaders %s after start/kill, want exactly 1 (leader lease)", n, within)
		}
		m.clk.Advance(time.Second)
		time.Sleep(200 * time.Millisecond)
	}
}

// kill stops instance c like kill -9: from now on it drops every request,
// every connection it accepted (relay websockets included) is reset, its
// database pool closes (with its session locks) and its Run ends.
func (c *m5ctl) kill() {
	c.dead.Store(true)
	c.cmu.Lock()
	for nc := range c.conns {
		_ = nc.Close()
	}
	c.cmu.Unlock()
	c.hs.CloseClientConnections()
	c.tr.CloseIdleConnections()
	c.closeDB()
	c.cancel()
	select {
	case <-c.runDone:
	case <-time.After(10 * time.Second):
	}
}

// closeDB closes the pool without waiting forever for queries in flight.
func (c *m5ctl) closeDB() {
	done := make(chan struct{})
	go func() { _ = c.db.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// balancer is an HTTP load balancer without sticky sessions (haproxy
// "balance roundrobin" in the demo): each request goes to the next live
// instance; a killed one is out at once (haproxy's health check, faster).
// Upgrades (the relay) go through like any request.
type balancer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	be   []*m5ctl
	next int
}

func newBalancer(t *testing.T, logf func(string, ...any)) *balancer {
	b := &balancer{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := b.pick()
		if c == nil {
			http.Error(w, "no live instance", http.StatusServiceUnavailable)
			return
		}
		c.rp.ServeHTTP(w, r)
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *balancer) URL() string { return b.srv.URL }

func (b *balancer) add(c *m5ctl, logf func(string, ...any)) {
	target, _ := url.Parse(c.hs.URL)
	c.tr = &http.Transport{}
	c.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
		},
		Transport:     c.tr,
		FlushInterval: -1,
		ErrorLog:      log.New(logWriter(logf), "", 0),
	}
	b.mu.Lock()
	b.be = append(b.be, c)
	b.mu.Unlock()
}

func (b *balancer) pick() *m5ctl {
	b.mu.Lock()
	defer b.mu.Unlock()
	for range b.be {
		c := b.be[b.next%len(b.be)]
		b.next++
		if !c.dead.Load() {
			return c
		}
	}
	return nil
}

// ---- router sites (SP8) ----

// segment is one network of a router site besides the mesh: the router's
// address on it and a host with TCP echo servers that records the source
// address of every connection (to see SNAT and which router carried it).
type segment struct {
	name   string       // NIC name on the router (lan, wan)
	prefix netip.Prefix // on-link
	router netip.Addr   // the router's address
	host   netip.Addr   // the server
	ports  []uint16
	dflt   bool // the router's default route goes here (an exit node's WAN)

	mu   sync.Mutex
	seen []netip.Addr
}

// accepted returns the sources the segment's host has seen so far.
func (g *segment) accepted() []netip.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.seen)
}

// site is what a router agent forwards to: its segments and the
// Forwarder it gets as Deps.Forwarder.
type site struct {
	segs []*segment
	fwd  *stackFwd
	// injMu serializes every packet that goes into the router's stack (the
	// segments' links and WireGuard's chanTun): as in the M6
	// harness (m6site.injMu). The race tsan flagged there is inboundPkt's.
	injMu sync.Mutex
}

// office is a site with the office LAN 10.20.0.0/24 (router at
// 10.20.0.<k>, billing-db at 10.20.0.5 with 5432 and 22); with wan, also
// the Internet segment 203.0.113.0/24 (router at 203.0.113.<k>, the
// Internet host at 203.0.113.10 with 80), the default route (an exit
// node).
func (m *m5env) office(wan bool) *site {
	k := byte(m.labs.Add(1))
	s := &site{fwd: &stackFwd{}}
	s.segs = append(s.segs, &segment{name: "lan", prefix: officeLAN, router: netip.AddrFrom4([4]byte{10, 20, 0, k}),
		host: billingDB, ports: []uint16{5432, 22}})
	if wan {
		s.segs = append(s.segs, &segment{name: "wan", prefix: internetNet, router: netip.AddrFrom4([4]byte{203, 0, 113, k}),
			host: internetIP, ports: []uint16{80}, dflt: true})
	}
	for _, g := range s.segs {
		s.fwd.nics = append(s.fwd.nics, g.name)
	}
	return s
}

// seg is the site's segment called name.
func (s *site) seg(name string) *segment {
	for _, g := range s.segs {
		if g.name == name {
			return g
		}
	}
	return nil
}

// build makes the router's stack for mesh address self: NIC 1 "mesh"
// (100.64.0.0/10) on meshEP and one NIC per segment, each linked to its
// own host stack. Forwarding stays off until the agent calls
// Deps.Forwarder.Up.
func (s *site) build(t *testing.T, self netip.Addr, meshEP *channel.Endpoint) *stack.Stack {
	r := sp8Stack(t)
	sp8NIC(t, r, 1, "mesh", meshEP, self, "100.64.0.0/10")
	for i, g := range s.segs {
		ep := channel.New(512, sp8MTU, "")
		routes := []string{g.prefix.String()}
		if g.dflt {
			routes = append(routes, "0.0.0.0/0")
		}
		sp8NIC(t, r, tcpip.NICID(i+2), g.name, ep, g.router, routes...)
		h := sp8Stack(t)
		hep := channel.New(512, sp8MTU, "")
		sp8NIC(t, h, 1, "eth0", hep, g.host, "0.0.0.0/0")
		sp8LinkInto(t, ep, hep, nil, &s.injMu, nil)
		for _, port := range g.ports {
			ln, err := gonet.ListenTCP(h, tcpip.FullAddress{NIC: 1, Addr: sp8Addr(g.host), Port: port}, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
						g.mu.Lock()
						g.seen = append(g.seen, ap.Addr())
						g.mu.Unlock()
					}
					go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
				}
			}()
		}
	}
	s.fwd.setStack(r)
	return r
}

// stackFwd is the fwd.Forwarder of a router site: IPv4 forwarding of its
// stack, and masquerade towards every non-mesh NIC with SNAT (Q13).
type stackFwd struct {
	mu   sync.Mutex
	s    *stack.Stack
	nics []string
	log  []string
	on   bool
	snat bool
}

func (f *stackFwd) setStack(s *stack.Stack) { f.mu.Lock(); f.s = s; f.mu.Unlock() }

func (f *stackFwd) Up(ctx context.Context, ifname string, snat bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, fmt.Sprintf("up %s snat=%v", ifname, snat))
	if f.s == nil {
		return errors.New("e2e: Forwarder.Up before the dataplane")
	}
	if err := f.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		return fmt.Errorf("e2e: forwarding: %v", err)
	}
	f.s.IPTables().ReplaceTable(stack.NATID, natTable(f.nics, snat), false)
	f.on, f.snat = true, snat
	return nil
}

func (f *stackFwd) Down(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "down")
	if f.s == nil {
		return nil
	}
	if err := f.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, false); err != nil {
		return fmt.Errorf("e2e: forwarding: %v", err)
	}
	f.s.IPTables().ReplaceTable(stack.NATID, natTable(nil, false), false)
	f.on, f.snat = false, false
	return nil
}

// state is (forwarding on, SNAT on, calls so far).
func (f *stackFwd) state() (bool, bool, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on, f.snat, slices.Clone(f.log)
}

// natTable is a NAT table that masquerades what leaves through each of
// nics (none: accept everything).
func natTable(nics []string, snat bool) stack.Table {
	accept := func() stack.Rule {
		return stack.Rule{Filter: stack.EmptyFilter4(), Target: &stack.AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}}
	}
	var post []stack.Rule
	if snat {
		for _, n := range nics {
			f := stack.EmptyFilter4()
			f.OutputInterface = n
			f.OutputInterfaceMask = strings.Repeat("\xff", len(n))
			post = append(post, stack.Rule{Filter: f, Target: &stack.MasqueradeTarget{NetworkProtocol: header.IPv4ProtocolNumber}})
		}
	}
	rules := []stack.Rule{accept(), accept(), accept()} // 0 prerouting, 1 input, 2 output
	postAt := len(rules)
	rules = append(rules, post...)
	under := len(rules)
	rules = append(rules, accept(), stack.Rule{Filter: stack.EmptyFilter4(), Target: &stack.ErrorTarget{NetworkProtocol: header.IPv4ProtocolNumber}})
	return stack.Table{
		Rules:         rules,
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: postAt},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: under},
	}
}

// ---- M5 agents ----

// m5Opts are the knobs of up5: the M4 ones plus the M5 Options.
type m5Opts struct {
	m4Opts
	exit       bool   // -advertise-exit-node
	exitNode   string // -exit-node
	exitStrict bool   // -exit-node-strict
	allowLAN   bool   // -exit-node-allow-lan
	noSNAT     bool   // -snat=false
	forcePath  string // hidden -path (direct | relay)
	site       *site  // a router: its dataplane forwards to these segments
}

// m5node is an M5 agent: an M4 node plus the netcfg fake and WireGuard
// recorder of its dataplane, and its site when it is a router.
type m5node struct {
	*m4node
	netcfg *netcfgfake.Configurator
	wgrec  *wgRec
	site   *site
}

// wgRec is a wg.Device that remembers the last Config applied.
type wgRec struct {
	wg.Device
	mu   sync.Mutex
	last wg.Config
}

func (r *wgRec) Apply(c wg.Config) error {
	err := r.Device.Apply(c)
	if err == nil {
		r.mu.Lock()
		r.last = c
		r.last.Peers = slices.Clone(c.Peers)
		r.mu.Unlock()
	}
	return err
}

// allowedIPs is every allowed IP of every peer in the last Config.
func (r *wgRec) allowedIPs() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []netip.Prefix
	for _, p := range r.last.Peers {
		out = append(out, p.AllowedIPs...)
	}
	return out
}

// up5 starts an M5 agent (agent.Run with every M5 Option) and, with an auth
// key, returns once it is registered, like up4.
func (m *m5env) up5(name, authKey string, o m5Opts) *m5node {
	m.t.Helper()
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
		netcfg: &netcfgfake.Configurator{}, site: o.site}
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
		if o.site != nil {
			ep := channel.New(512, sp8MTU, "")
			o.site.build(e.t, c.Self.Addr(), ep)
			ct := newChanTun(ep, nil)
			ct.mu = &o.site.injMu
			tdev = ct
		} else {
			td, tnet, err := wgnetstack.New(c.Self.Addr(), c.MTU)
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
		dp := &agent.Dataplane{Dev: rec, Net: x.netcfg, Filter: f, Ifname: "netstack-" + label}
		if bind != nil {
			dp.Paths = bind
		}
		return dp, nil
	}

	opts := agent.Options{
		ControlURL:       m.url,
		AuthKey:          authKey,
		Name:             name,
		StateDir:         stateDir,
		ListenPort:       port,
		Endpoints:        endpoints,
		Insecure:         true,
		Backend:          wg.BackendUserspace,
		Login:            o.login,
		Network:          o.network,
		Tags:             o.tags,
		ForcePath:        o.forcePath,
		AdvertiseRoutes:  o.advertise,
		AdvertiseExit:    o.exit,
		SNAT:             !o.noSNAT,
		ExitNodeAllowLAN: o.allowLAN,
		AcceptRoutes:     o.acceptRoutes,
		ExitNode:         o.exitNode,
		ExitStrict:       o.exitStrict,
	}
	if o.dns {
		opts.DNS = agent.DNSAuto
	}
	deps := agent.Deps{
		Client:       &cc.Client{BaseURL: m.url},
		NewDataplane: newDataplane,
		Clock:        e.clk,
		Logf:         logf,
		DNSListen: func(addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
			n.mu.Lock()
			tn := n.tnet
			n.mu.Unlock()
			if tn == nil {
				return nil, nil, errors.New("e2e: no resolver on a router's stack")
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
		OpenURL: func(u, code string) {
			logf("e2e: sign-in prompt %s code %s", u, code)
			select {
			case x.prompts <- prompt{u, code}:
			default:
			}
		},
	}
	if o.site != nil {
		deps.Forwarder = o.site.fwd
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

// waitRouter waits until a router agent runs; an agent that gave up
// because routerStart is still the F0 stub is block F4.
func (m *m5env) waitRouter(n *m5node) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		if st, _, err := agent.ReadStatus(n.stateDir); err == nil && st != nil && st.Phase == "running" {
			return
		}
		select {
		case <-n.done:
			if n.err != nil && strings.Contains(n.err.Error(), "not implemented yet (M5)") {
				m.need("F4", false, "%s: %v", n.name, n.err)
			}
			m.t.Fatalf("%s: agent.Run returned before running: %v", n.name, n.err)
		default:
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("%s: not running after %s", n.name, convergeTimeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// netmap is n's current map, fetched with its node key (as the agent
// would, without waiting).
func (m *m5env) netmap(n *m5node) *cc.NetMap {
	m.t.Helper()
	nm, err := m.client(n.state().NodeKey).NetMap(context.Background(), -1, 0)
	if err != nil {
		m.t.Fatalf("%s: netmap: %v", n.name, err)
	}
	return nm
}

// peerIn is the peer called name in nm (nil = not visible).
func peerIn(nm *cc.NetMap, name string) *cc.NetMapPeer {
	for i := range nm.Peers {
		if nm.Peers[i].Name == name {
			return &nm.Peers[i]
		}
	}
	return nil
}

// waitPeerRoute waits until n's map has prefix in Peer.routes of via (the
// control side of routes: R2 compiles it, R3 serves it).
func (m *m5env) waitPeerRoute(n *m5node, via, prefix string) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		nm := m.netmap(n)
		if p := peerIn(nm, via); p != nil && slices.Contains(p.Routes, prefix) {
			return
		}
		if time.Now().After(deadline) {
			m.need("R2", false, "%s: no Peer.routes %s through %s in its map after %s (peers %+v)", n.name, prefix, via,
				convergeTimeout, peerRoutes(nm))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func peerRoutes(nm *cc.NetMap) map[string][]string {
	out := map[string][]string{}
	for _, p := range nm.Peers {
		out[p.Name] = p.Routes
	}
	return out
}

// waitAllowed waits until n's WireGuard device has prefix among its
// allowed IPs (stream C, C1: translate installs Peer.routes).
func (m *m5env) waitAllowed(n *m5node, prefix netip.Prefix) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		n.mu.Lock()
		rec := n.wgrec
		n.mu.Unlock()
		if rec != nil && slices.Contains(rec.allowedIPs(), prefix) {
			return
		}
		if time.Now().After(deadline) {
			var got []netip.Prefix
			if rec != nil {
				got = rec.allowedIPs()
			}
			m.need("C1", false, "%s: %s not in its WireGuard allowed IPs after %s (%v)", n.name, prefix, convergeTimeout, got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// routesStatus is n's Status.Routes, waiting until cond holds; nil
// Status.Routes all along is block C2 (routesStatus is the F0 stub).
func (m *m5env) routesStatus(n *m5node, what string, cond func(*agent.StatusRoutes) bool) *agent.StatusRoutes {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	var last *agent.StatusRoutes
	for {
		if st, _, err := agent.ReadStatus(n.stateDir); err == nil && st != nil {
			last = st.Routes
			if last != nil && cond(last) {
				return last
			}
		}
		if time.Now().After(deadline) {
			m.need("C2", last != nil, "%s: relnet status shows no routes block", n.name)
			m.t.Fatalf("%s: status routes %+v, want %s", n.name, *last, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// dialAddr dials addr:port from n's netstack.
func (n *m5node) dialAddr(addr netip.Addr, port uint16, timeout time.Duration) (net.Conn, error) {
	tn, _ := n.net()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return tn.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr, port))
}

// reach waits until n opens addr:port and an echo goes through, and
// returns the connection.
func (n *m5node) reach(addr netip.Addr, port uint16) net.Conn {
	n.e.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	var last error
	for time.Now().Before(deadline) {
		c, err := n.dialAddr(addr, port, 2*time.Second*raceSlowdown)
		if err == nil {
			if err = echoWithin(c, 4*echoTimeout); err == nil {
				n.e.t.Cleanup(func() { c.Close() })
				return c
			}
			c.Close()
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	n.e.t.Fatalf("%s → %s:%d never connected in %s: %v", n.name, addr, port, convergeTimeout, last)
	return nil
}

// unreachable asserts that n cannot open addr:port (call it once the path
// to an allowed port is known to work).
func (n *m5node) unreachable(addr netip.Addr, port uint16) {
	n.e.t.Helper()
	c, err := n.dialAddr(addr, port, blockedDial)
	if err == nil {
		c.Close()
		n.e.t.Fatalf("%s → %s:%d is reachable, want blocked", n.name, addr, port)
	}
}

// eventuallyUnreachable waits up to within until new connections from n
// to addr:port fail.
func (n *m5node) eventuallyUnreachable(addr netip.Addr, port uint16, within time.Duration) time.Duration {
	n.e.t.Helper()
	took, ok := n.tryUnreachable(addr, port, within)
	if !ok {
		n.e.t.Fatalf("%s → %s:%d still reachable %s after the change", n.name, addr, port, within)
	}
	return took
}

// tryUnreachable is eventuallyUnreachable that reports instead of failing
// (for a runtime gate): how long it took, and whether within was enough.
func (n *m5node) tryUnreachable(addr netip.Addr, port uint16, within time.Duration) (time.Duration, bool) {
	start := time.Now()
	for {
		c, err := n.dialAddr(addr, port, probeDial)
		if err != nil {
			return time.Since(start), true
		}
		c.Close()
		if time.Since(start) > within {
			return time.Since(start), false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitSeen waits until g's host saw a connection from src.
func (g *segment) waitSeen(t *testing.T, src netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(echoTimeout * 4)
	for !slices.Contains(g.accepted(), src) {
		if time.Now().After(deadline) {
			t.Fatalf("%s host %s saw sources %v, want %s", g.name, g.host, g.accepted(), src)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---- control helpers ----

// m5ACL is an M5 ACL document as the tests write it.
type m5ACL struct {
	Hosts         map[string]string   `json:"hosts,omitempty"`
	Groups        map[string][]string `json:"groups,omitempty"`
	TagOwners     map[string][]string `json:"tag_owners,omitempty"`
	Members       []string            `json:"members,omitempty"`
	AutoApprovers *acl.AutoApprovers  `json:"auto_approvers,omitempty"`
	Rules         []aclRule           `json:"rules"`
	Tests         []aclTest           `json:"tests,omitempty"`
}

// route is the route of node name for prefix in GET .../routes (nil =
// none).
func (m *m5env) route(network, name, prefix string) *cc.Route {
	m.t.Helper()
	rs, err := m.admin.ListRoutes(context.Background(), network)
	if err != nil {
		m.t.Fatalf("routes list: %v", err)
	}
	for i := range rs {
		if rs[i].Node == name && rs[i].Prefix == prefix {
			return &rs[i]
		}
	}
	return nil
}

// waitPrimary waits until name is the primary of prefix.
func (m *m5env) waitPrimary(network, name, prefix string, within time.Duration) *cc.Route {
	m.t.Helper()
	deadline := time.Now().Add(within)
	for {
		if r := m.route(network, name, prefix); r != nil && r.Primary {
			return r
		}
		if time.Now().After(deadline) {
			rs, _ := m.admin.ListRoutes(context.Background(), network)
			m.t.Fatalf("%s is not the primary of %s after %s: %+v", name, prefix, within, rs)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// user is the person with email (GET /v1/users).
func (m *m5env) user(email string) cc.User {
	m.t.Helper()
	us, err := m.admin.ListUsers(context.Background())
	if err != nil {
		m.t.Fatalf("users list: %v", err)
	}
	for _, u := range us {
		if u.Email == email {
			return u
		}
	}
	m.t.Fatalf("no user %s", email)
	return cc.User{}
}

// wake bumps network so every long-poll of its nodes returns (and the
// nodes are seen again): an API registration of a throwaway node.
func (m *m5env) wake(network string) {
	m.t.Helper()
	ctx := context.Background()
	k, err := m.admin.CreateAuthKey(ctx, network, cc.AuthKeyCreate{})
	if err != nil {
		m.t.Fatal(err)
	}
	if _, err := m.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: randomKey(), Capabilities: agent.Capabilities}); err != nil {
		m.t.Fatal(err)
	}
}

// enroll5 is enroll for an M5 agent: relnet up -login -network lab, the
// person approves in b.
func (m *m5env) enroll5(name string, b *browser, o m5Opts) *m5node {
	m.t.Helper()
	o.login, o.network = true, "lab"
	lap := m.up5(name, "", o)
	pr := lap.waitPrompt()
	pr.url = m.abs(pr.url)
	b.approve(pr)
	lap.waitRunning()
	return lap
}

// pkceS256 is the S256 PKCE challenge of verifier.
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
