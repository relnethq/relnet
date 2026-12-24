package e2e

// M6 harness. On top of the M5 one
// (m5harness_test.go) it adds:
//
//   - three `relnet control` on one PostgreSQL with the relay mesh on
//     (Config.RelayMesh), behind the round-robin balancer of M5, plus a
//     pinning proxy per agent (pinTo) so a scenario decides which instance
//     an agent's relay lands on (the laptop on c1, the server on c3, §0.1)
//     and falls back to the others when that one dies (newM6 with m6HA3;
//     skipped without RELNET_TEST_PG);
//   - router sites whose LAN hosts open connections themselves (the
//     printer of §0.3), a DNS server on the LAN (corp-dns, split DNS) and
//     on the WAN (the exit node's upstream), dual-stack (m6site_test.go);
//   - dual-stack netstack agents (the node's IPv6 from
//     DataplaneConfig.Self6) and an M5.1 agent simulated by a proxy that
//     rewrites its capabilities to ["routes"] (m6Opts.caps51);
//   - oidctest with refresh tokens (m6SSO: OIDCConfig.GroupsRefresh, the
//     provider with oidc.Options.Refresh).
//
// Gates: as in M5. Static ones (a 501 route) are checked up front by
// requireM6; runtime ones while the scenario runs (need6). While
// m6GatesHard is false a missing block skips the scenario, naming it, so
// `go test ./...` stays green while the streams are apart; the integrator
// turns it on once every M6 stream is in, and then a missing block fails.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/agent"
	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/oidc"
	"relnet/internal/oidc/oidctest"
	"relnet/internal/pgdb/pgdbtest"
)

// m6GatesHard: a missing M6 block fails the scenario instead of skipping
// it. The integrator sets it to true once every stream is in.
const m6GatesHard = true

// Real-time bounds of the M6 scenarios.
const (
	// reconnectWithin: the agents of a killed instance reconnect through
	// the others (§0.1: < 10 s).
	reconnectWithin = 10 * time.Second * raceSlowdown
	// refreshWithin: a refresh (POST /v1/users/{id}/refresh or the sweep)
	// reaches the agents (G: node.disabled < 1 s after the refresh; the
	// map then has to arrive and the filter cut).
	refreshWithin = 2 * time.Second * raceSlowdown
)

// ---- gates ----

// Milestones and the blocks each scenario needs.
var (
	m6aCLI     = []string{"K1"}
	m6aRefresh = []string{"G3"}
	m6bMesh    = []string{"M3"}
	m6cDNS     = []string{"D3"}
	m6dIPv6    = []string{"V1"}
)

// m6Blocks says, for each block with a static probe, whether it is still
// the F0 stub.
var m6Blocks = map[string]struct {
	what    string
	missing func(m *m6env) bool
}{
	"K1": {"POST /v1/networks/{n}/auth-keys/{id}/rotate", func(m *m6env) bool {
		return m.routeStub("POST", "/v1/networks/m6gate/auth-keys/none/rotate", m.admin.Token, map[string]string{})
	}},
	"G3": {"POST /v1/users/{id}/refresh", func(m *m6env) bool {
		return m.routeStub("POST", "/v1/users/none/refresh", m.admin.Token, nil)
	}},
	"M3": {"GET /v1/server/relay", func(m *m6env) bool {
		return m.routeStub("GET", "/v1/server/relay", m.admin.Token, nil)
	}},
	"D3": {"PUT /v1/networks/{n}/dns with upstreams", func(m *m6env) bool {
		return m.routeStub("PUT", "/v1/networks/m6gate/dns", m.admin.Token, cc.DNSConfig{Aliases: []cc.DNSAlias{},
			Upstreams: []cc.DNSUpstream{{Domain: "probe.example.com", Servers: []string{"10.20.0.53"}}}})
	}},
	"V1": {"PATCH /v1/networks/{n} ipv6", func(m *m6env) bool {
		on := true
		return m.routeStub("PATCH", "/v1/networks/m6gate", m.admin.Token, cc.NetworkUpdate{IPv6: &on})
	}},
}

// requireM6 checks the static gates of blocks. Call it right after newM6.
func (m *m6env) requireM6(blocks ...string) {
	m.t.Helper()
	m.gateNetwork6()
	var missing []string
	for _, id := range blocks {
		b, ok := m6Blocks[id]
		if !ok {
			m.t.Fatalf("requireM6: unknown block %q", id)
		}
		if b.missing(m) {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, b.what))
		}
	}
	if len(missing) > 0 {
		gate6(m.t, "M6 blocks are stubs: "+strings.Join(missing, ", "))
	}
}

// need6 is a runtime gate: if !ok, block has not landed.
func (m *m6env) need6(block string, ok bool, format string, args ...any) {
	m.t.Helper()
	if !ok {
		gate6(m.t, fmt.Sprintf("M6 block %s not landed: "+format, append([]any{block}, args...)...))
	}
}

func gate6(t *testing.T, msg string) {
	t.Helper()
	if m6GatesHard {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// gateNetwork6 creates the network m6gate the probes use (once).
func (m *m6env) gateNetwork6() {
	m.t.Helper()
	if m.gate6Made {
		return
	}
	m.gate6Made = true
	if _, err := m.admin.CreateNetwork(context.Background(), "m6gate"); err != nil {
		m.t.Fatalf("gate network: %v", err)
	}
}

// ---- environment ----

// m6env is an M6 scenario: one control (SQLite, or PostgreSQL with
// RELNET_TEST_PG) or, with m6HA3, three with the relay mesh behind the
// balancer.
type m6env struct {
	*m5env
	gate6Made bool
	pins      []*pinProxy
}

type m6Option int

const (
	m6SSO   m6Option = iota // oidctest with groups and refresh tokens (GroupsRefresh 1h)
	m6HA3                   // three controls on PostgreSQL, relay mesh on (skips without RELNET_TEST_PG)
	m6Relay                 // the relay on
	m6Mixed                 // with m6HA3: c3 without -relay-mesh (a rolling upgrade, Q2)
	m6Two                   // with m6HA3: only c1 and c2
)

// newM6 starts the control side of an M6 scenario. Unlike M5 it does not
// take one of m3Slots yet: up6 and office6 do, when the first agent or
// site starts, so a scenario its gates skip never waits for a slot (under
// -race the wait was most of the -run M6 time).
func newM6(t *testing.T, opts ...m6Option) *m6env {
	t.Helper()
	has := func(o m6Option) bool { return slices.Contains(opts, o) }
	if has(m6HA3) && !pgdbtest.Enabled() {
		t.Skip("three controls need PostgreSQL: " + pgdbtest.Env + " not set (scripts/pg-test.sh)")
	}
	m := &m6env{m5env: &m5env{m4env: &m4env{}, tt: t}}
	var idp *oidctest.IdP
	if has(m6SSO) {
		idp = oidctest.New()
		t.Cleanup(idp.Close)
		m.idp = idp
	}
	if has(m6HA3) {
		n := 3
		if has(m6Two) {
			n = 2
		}
		m.newHA6(idp, n, has(m6Mixed))
		return m
	}
	if has(m6SSO) {
		m.front = newFrontProxy(t)
	}
	m.env = newControlWith(t, func(e *env, c *control.Config) {
		if has(m6Relay) {
			c.Relay = control.RelayConfig{Enabled: true}
		}
		if idp != nil {
			m.ssoConfig6(t, e.clk, c, m.front.URL())
		}
	})
	m.url = m.hs.URL
	if m.front != nil {
		m.front.setTarget(m.hs.URL, m.log.logf("front: "))
		m.url = m.front.URL()
	}
	return m
}

// ssoConfig6 is ssoConfig (alice in dba-team, admin@example.com admin)
// with refresh tokens: the control refreshes every hour and the provider
// asks for offline_access.
func (m *m6env) ssoConfig6(t *testing.T, clk *fake.Clock, c *control.Config, public string) {
	t.Helper()
	m.idp.SetClock(clk)
	m.idp.SetUser("alice@example.com", "alice", true, "dba-team")
	c.OIDC = &control.OIDCConfig{
		Issuer:        m.idp.URL(),
		ClientID:      m.idp.ClientID,
		ClientSecret:  m.idp.ClientSecret,
		PublicURL:     public,
		Admins:        []string{"admin@example.com"},
		Insecure:      true,
		HTTPClient:    m.idp.Client(),
		GroupsClaim:   "groups",
		GroupsRefresh: time.Hour,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second*raceSlowdown)
	defer cancel()
	p, err := oidc.DiscoverWith(ctx, m.idp.Client(), m.idp.URL(), m.idp.ClientID, m.idp.ClientSecret,
		public+"/v1/auth/oidc/callback", true, clk, oidc.Options{GroupsClaim: "groups", Refresh: true})
	if err != nil {
		t.Fatalf("oidc.DiscoverWith(oidctest, refresh): %v", err)
	}
	c.OIDCProvider = p
}

// newHA6 is newHA with n instances and the relay (mesh on, except c3
// with mixed) on one fresh PostgreSQL schema.
func (m *m6env) newHA6(idp *oidctest.IdP, n int, mixed bool) {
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
		m.ssoConfig6(t, clk, &c, m.lb.URL())
		provider, ocfg = c.OIDCProvider, c.OIDC
	}
	for i := range n {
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
				panic(http.ErrAbortHandler)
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
			ClusterURL:          c.hs.URL, // http to loopback: allowed (Q3)
			Version:             "e2e",
			Relay:               control.RelayConfig{Enabled: true},
			RelayMesh:           !(mixed && i == 2),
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
	token, err := m.ctls[0].srv.Bootstrap(context.Background())
	if err != nil || token == "" {
		t.Fatalf("bootstrap: %q %v", token, err)
	}
	e := &env{t: t, clk: clk, srv: m.ctls[0].srv, hs: m.lb.srv, log: l}
	e.admin = e.client(token)
	m.env, m.url = e, m.lb.URL()
}

// ---- pinning: an agent on a chosen instance ----

// pinProxy sends every request of one agent to its preferred instance
// while it lives, else round robin over the live ones (what an agent
// behind the balancer sees after its instance died). The relay websocket
// is one request: it lands where the pin says.
type pinProxy struct {
	srv  *httptest.Server
	m    *m6env
	mu   sync.Mutex
	pref *m5ctl
	next int
}

// pinTo returns the URL of a proxy pinned to c.
func (m *m6env) pinTo(c *m5ctl) string {
	m.t.Helper()
	p := &pinProxy{m: m, pref: c}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		to := p.pick()
		if to == nil {
			http.Error(w, "no live instance", http.StatusServiceUnavailable)
			return
		}
		to.rp.ServeHTTP(w, r)
	}))
	m.t.Cleanup(p.srv.Close)
	m.pins = append(m.pins, p)
	return p.srv.URL
}

func (p *pinProxy) pick() *m5ctl {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pref.dead.Load() {
		return p.pref
	}
	live := p.m.live()
	if len(live) == 0 {
		return nil
	}
	p.next++
	return live[p.next%len(live)]
}

// others are the live instances other than these.
func (m *m6env) others(not ...*m5ctl) []*m5ctl {
	var out []*m5ctl
	for _, c := range m.live() {
		if !slices.Contains(not, c) {
			out = append(out, c)
		}
	}
	return out
}

// relayStatus is GET /v1/server/relay through the balancer.
func (m *m6env) relayStatus() *cc.RelayStatus {
	m.t.Helper()
	rs, err := m.admin.RelayStatus(context.Background())
	if err != nil {
		m.need6("M3", false, "GET /v1/server/relay: %v", err)
	}
	return rs
}

// waitRelayMode waits until every live instance reports mode (through
// each one directly).
func (m *m6env) waitRelayMode(mode string, within time.Duration) {
	m.t.Helper()
	deadline := time.Now().Add(within)
	for {
		ok := true
		var got []string
		for _, c := range m.live() {
			rs, err := m.direct(c).RelayStatus(context.Background())
			if err != nil || rs.Mode != mode {
				ok = false
			}
			if rs != nil {
				got = append(got, c.id+"="+rs.Mode)
			}
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			m.need6("M3", false, "relay mode %v after %s, want %s everywhere", got, within, mode)
		}
		m.clk.Advance(time.Second) // heartbeats may run on the domain clock
		time.Sleep(200 * time.Millisecond)
	}
}

// waitLinks waits until every live instance has a link up to each other
// live one (M1).
func (m *m6env) waitLinks(within time.Duration) {
	m.t.Helper()
	want := len(m.live()) - 1
	deadline := time.Now().Add(within)
	for {
		rs, err := m.admin.RelayStatus(context.Background())
		ok := err == nil
		if ok {
			for _, in := range rs.Instances {
				up := 0
				for _, l := range in.Links {
					if l.Up {
						up++
					}
				}
				if up < want && m.isLive(in.ID) {
					ok = false
				}
			}
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			m.need6("M1", false, "instance links not all up after %s: %+v %v", within, rs, err)
		}
		m.clk.Advance(time.Second)
		time.Sleep(200 * time.Millisecond)
	}
}

func (m *m6env) isLive(id string) bool {
	return slices.ContainsFunc(m.live(), func(c *m5ctl) bool { return c.id == id })
}

// ---- an M5.1 agent: its capabilities rewritten to ["routes"] ----

// caps51Proxy is a reverse proxy to target that rewrites "capabilities"
// in POST /v1/register and PATCH /v1/self to ["routes"]: an in-process
// stand-in for an M5.1 agent (it announces only what M5.1 knew; the
// control must then send it the M5.1 map, PROTOCOL-M6 §1). Upgrades (the
// relay) go through untouched.
func caps51Proxy(t *testing.T, target string) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
		},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == "POST" && r.URL.Path == "/v1/register") || (r.Method == "PATCH" && r.URL.Path == "/v1/self") {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var doc map[string]json.RawMessage
			if json.Unmarshal(body, &doc) == nil {
				if _, ok := doc["capabilities"]; ok {
					doc["capabilities"] = json.RawMessage(`["routes"]`)
				}
				// An M5.1 agent knows nothing of these.
				delete(doc, "lan_ingress")
				if b, err := json.Marshal(doc); err == nil {
					body = b
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// ---- Deps that may not exist yet ----

// setDepsField sets field name of d to v if Deps has it with v's type and
// reports whether it did. Used for hooks the harness needs but F0 did not
// freeze (Deps.DNSDial, the forwarder's dialer, so upstreams
// are reached through the node's netstack instead of the host's network).
func setDepsField(d *agent.Deps, name string, v any) bool {
	f := reflect.ValueOf(d).Elem().FieldByName(name)
	if !f.IsValid() || !f.CanSet() {
		return false
	}
	rv := reflect.ValueOf(v)
	if !rv.Type().ConvertibleTo(f.Type()) {
		return false
	}
	f.Set(rv.Convert(f.Type()))
	return true
}

// hasDepsDNSDial: agent.Deps has the dialer of the DNS forwarder.
func hasDepsDNSDial() bool {
	_, ok := reflect.TypeOf(agent.Deps{}).FieldByName("DNSDial")
	return ok
}

// ---- control helpers ----

// m6ACL is an M6 ACL document (M5's plus nothing new in shape: src takes
// host: and CIDRs, hosts and dst take IPv6).
type m6ACL = m5ACL

// ipv6 turns IPv6 on (or off) in network (relnet network update -ipv6).
func (m *m6env) ipv6(network string, on bool) *cc.Network {
	m.t.Helper()
	n, err := m.admin.UpdateNetwork(context.Background(), network, cc.NetworkUpdate{IPv6: &on})
	if err != nil {
		m.need6("V1", false, "network update -ipv6 %v: %v", on, err)
	}
	return n
}

// dnsUpstream sets network's split DNS (relnet dns upstream add).
func (m *m6env) dnsUpstream(network string, ups ...cc.DNSUpstream) {
	m.t.Helper()
	ctx := context.Background()
	cur, err := m.admin.GetDNS(ctx, network)
	if err != nil {
		m.t.Fatalf("dns get: %v", err)
	}
	cur.Upstreams = ups
	if cur.Aliases == nil {
		cur.Aliases = []cc.DNSAlias{}
	}
	if _, err := m.admin.PutDNS(ctx, network, *cur); err != nil {
		m.need6("D3", false, "dns upstream add: %v", err)
	}
}

// userByEmail is GET /v1/users/{id} of the person with email.
func (m *m6env) userByEmail(email string) cc.User { m.t.Helper(); return m.user(email) }

// refresh is relnet users refresh <email>.
func (m *m6env) refresh(email string) *cc.User {
	m.t.Helper()
	u := m.user(email)
	r, err := m.admin.RefreshUser(context.Background(), u.ID)
	if err != nil {
		m.need6("G3", false, "users refresh %s: %v", email, err)
	}
	return r
}

// waitDisabled waits until node name of network is disabled with reason.
func (m *m6env) waitDisabled(network, name, reason string, within time.Duration) {
	m.t.Helper()
	deadline := time.Now().Add(within)
	for {
		n := m.apiNode(network, name)
		if n.Disabled != nil && n.Disabled.Reason == reason {
			return
		}
		if time.Now().After(deadline) {
			m.need6("G2", false, "%s not disabled with %s after %s (%+v)", name, reason, within, n.Disabled)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// selfIP6 is the node's mesh IPv6 in its own map (invalid = none).
func (m *m6env) selfIP6(n *m6node) netip.Addr {
	m.t.Helper()
	nm := m.netmap(n.m5node)
	if nm.Self.IP6 == nil {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(*nm.Self.IP6)
	return a
}
