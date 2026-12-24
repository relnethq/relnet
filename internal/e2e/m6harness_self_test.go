package e2e

// Self-tests of the M6 harness (E1): they run on the F0 tree already (no
// stream needed), so a red scenario later is the product, not the lab.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/fwd"
)

// TestM6HarnessGates: every static probe runs against the F0 tree and says
// which blocks are still stubs (logged, not asserted: streams land apart).
func TestM6HarnessGates(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.gateNetwork6()
	for id, b := range m6Blocks {
		t.Logf("%s (%s): missing=%v", id, b.what, b.missing(m))
	}
	t.Logf("agent.Deps.DNSDial: %v", hasDepsDNSDial())
}

// m6link joins two channel endpoints (both families), like sp8Link;
// injections go one at a time under mu (the router site's injMu).
func m6link(t *testing.T, a, b *channel.Endpoint, mu *sync.Mutex) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pump := func(from, to *channel.Endpoint) {
		for {
			p := readPkt(ctx, from)
			if p == nil {
				return
			}
			mu.Lock()
			inject(to, p)
			mu.Unlock()
		}
	}
	go pump(a, b)
	go pump(b, a)
}

// TestM6HarnessSite: an office6 router stack whose mesh NIC is linked to a
// plain "peer" stack (no WireGuard, no agent). With forwarding on (SNAT,
// IPv6): the peer reaches billing-db (masqueraded) and the web host over
// IPv6 (NAT66); the printer, with a LAN gate rule, reaches the peer's UDP
// 514 and the peer sees the router's mesh IP (Q6); the printer's TCP 22,
// the stranger and a revoked rule do not pass; the router's stack asks
// corp-dns and the Internet resolver.
func TestM6HarnessSite(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	s := m.office6(true)
	self := netip.MustParseAddr("100.64.0.1")
	self6 := netip.MustParseAddr("fd00:1::6440:1")
	peerIP := netip.MustParseAddr("100.64.0.9")
	peerIP6 := netip.MustParseAddr("fd00:1::6440:9")
	meshEP := channel.New(512, sp8MTU, "")
	s.build(t, self, self6, meshEP)
	peer := &m6host{name: "peer", addrs: []netip.Addr{peerIP, peerIP6}, tcp: []uint16{22}, udp: []uint16{514}}
	peer.build(t)
	m6link(t, meshEP, peer.ep, &s.injMu)

	ctx := context.Background()
	if err := s.fwd.UpWith(ctx, fwd.Config{Ifname: "mesh", SNAT: true, IPv6: true}); err != nil {
		t.Fatal(err)
	}
	// mesh → LAN, masqueraded to the router's LAN address.
	peer.reach(t, billingDB, 5432)
	s.host("billing-db").waitSource(t, s.seg("lan").router[0])
	// mesh → Internet over IPv6 (NAT66).
	peer.reach(t, internetIP6, 80)
	s.host("web").waitSource(t, s.seg("wan").router[1])

	// LAN → mesh: nothing passes without a rule.
	printer, stranger := s.host("printer"), s.host("stranger")
	if err := printer.udpEcho(peerIP, 514, blockedDial); err == nil {
		t.Fatal("printer → peer:514 passed with no LAN ingress rule")
	}
	rule := filter.Rule{FromLAN: true, SrcPrefix: netip.PrefixFrom(printerIP, 32), Src: peerIP, Ports: []uint16{514}}
	if err := s.gate.Set([]filter.Rule{rule}); err != nil {
		t.Fatal(err)
	}
	printer.udpReach(t, peerIP, 514)
	if src := peer.sources(); !slices.Contains(src, self) || slices.Contains(src, printerIP) {
		t.Fatalf("peer saw %v, want only the router's mesh IP %s (SNAT, Q6)", src, self)
	}
	if c, err := printer.dialTCP(peerIP, 22, blockedDial); err == nil {
		c.Close()
		t.Fatal("printer → peer:22 passed, the rule is :514 only")
	}
	if err := stranger.udpEcho(peerIP, 514, blockedDial); err == nil {
		t.Fatal("stranger → peer:514 passed, the rule is the printer's")
	}
	// A TCP rule, a flow, then revoke: the open flow is cut (conntrack -D).
	rt := filter.Rule{FromLAN: true, SrcPrefix: netip.PrefixFrom(printerIP, 32), Src: peerIP, Ports: []uint16{22}}
	if err := s.gate.Set([]filter.Rule{rule, rt}); err != nil {
		t.Fatal(err)
	}
	c := printer.reach(t, peerIP, 22)
	defer c.Close()
	if err := s.gate.Set([]filter.Rule{rule}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(blockedDial))
	if _, err := c.Write([]byte("x")); err == nil {
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("the printer's TCP flow to :22 survived revoking its rule")
		}
	}

	// The router's stack reaches the DNS servers (what the forwarder dials).
	for _, q := range []struct {
		server netip.Addr
		name   string
		want   netip.Addr
	}{{corpDNS, "git.corp.example.com", gitCorp}, {inetDNS, "example.org", internetIP}} {
		got, err := stackQuery(s.stack(), q.server, q.name)
		if err != nil || got != q.want {
			t.Fatalf("router → %s: %s = %v %v, want %s", q.server, q.name, got, err, q.want)
		}
	}
	if qs := s.host("corp-dns").dnsQueries(); len(qs) != 1 || qs[0].from != s.seg("lan").router[0] {
		t.Fatalf("corp-dns queries %+v", qs)
	}
}

// stackQuery asks server:53 for name's A record from stack s.
func stackQuery(s *stack.Stack, server netip.Addr, name string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second*raceSlowdown)
	defer cancel()
	c, err := stackDial(s)(ctx, "udp", netip.AddrPortFrom(server, 53))
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second * raceSlowdown))
	qn, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return netip.Addr{}, err
	}
	req, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		return netip.Addr{}, err
	}
	if _, err := c.Write(req); err != nil {
		return netip.Addr{}, err
	}
	buf := make([]byte, 2048)
	k, err := c.Read(buf)
	if err != nil {
		return netip.Addr{}, err
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(buf[:k]); err != nil {
		return netip.Addr{}, err
	}
	for _, a := range msg.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(r.A), nil
		}
	}
	return netip.Addr{}, errors.New(msg.RCode.String())
}

// TestM6HarnessAgents: up6 agents on the F0 tree with what M5 already has:
// a router of office6 (stackFwd6 as its Forwarder, the LAN gate as its
// LANIngress) and a runner with -accept-routes reach billing-db:5432 and
// not :22; the M5.1 stand-in runs next to them; the printer gets nothing
// into the mesh (no LAN ingress anywhere yet).
func TestM6HarnessAgents(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.network("lab", "grants")
	m.putACL("lab", officeACL())
	_, s := m.upRouter6("router", false, m6Opts{})
	runner := m.up6("runner", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{acceptRoutes: true}}})
	old := m.up6("old", m.authKey("lab", "ci"), m6Opts{m5Opts: m5Opts{m4Opts: m4Opts{acceptRoutes: true}}, caps51: true})
	runner.waitRunning()
	old.waitRunning()
	m.waitAllowed(runner.m5node, netip.MustParsePrefix("10.20.0.5/32"))
	runner.reach(billingDB, 5432)
	runner.unreachable(billingDB, 22)
	m.waitAllowed(old.m5node, netip.MustParsePrefix("10.20.0.5/32"))
	old.reach(billingDB, 5432)
	if on, cfg, _ := s.fwd.state(); !on || !cfg.SNAT {
		t.Fatalf("router forwarding on=%v %+v", on, cfg)
	}
	if err := s.host("printer").udpEcho(runner.IP(), 514, blockedDial); err == nil {
		t.Fatal("the printer reached the mesh without LAN ingress")
	}
}

// TestM6HarnessCaps51: the M5.1 stand-in rewrites capabilities (and drops
// lan_ingress) in register and PATCH /v1/self, and nothing else.
func TestM6HarnessCaps51(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	got := map[string]map[string]json.RawMessage{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var doc map[string]json.RawMessage
		_ = json.Unmarshal(b, &doc)
		mu.Lock()
		got[r.Method+" "+r.URL.Path] = doc
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer target.Close()
	c := &cc.Client{BaseURL: caps51Proxy(t, target.URL), Token: "x"}
	ctx := context.Background()
	_, _ = c.Register(ctx, cc.RegisterRequest{PublicKey: "k", Name: "old", Capabilities: agent.Capabilities})
	_, _ = c.PatchSelf(ctx, cc.SelfUpdate{Capabilities: agent.Capabilities, LANIngress: []string{"10.20.0.7/32"}})
	_, _ = c.Do(ctx, "POST", "/v1/other", map[string]any{"capabilities": agent.Capabilities}, nil, nil)
	mu.Lock()
	defer mu.Unlock()
	for _, k := range []string{"POST /v1/register", "PATCH /v1/self"} {
		if string(got[k]["capabilities"]) != `["routes"]` {
			t.Errorf("%s: capabilities %s", k, got[k]["capabilities"])
		}
	}
	if _, ok := got["PATCH /v1/self"]["lan_ingress"]; ok {
		t.Error("lan_ingress went through")
	}
	if string(got["POST /v1/register"]["name"]) != `"old"` {
		t.Errorf("register name %s", got["POST /v1/register"]["name"])
	}
	if len(got["POST /v1/other"]["capabilities"]) == 0 || string(got["POST /v1/other"]["capabilities"]) == `["routes"]` {
		t.Errorf("other requests are rewritten: %s", got["POST /v1/other"]["capabilities"])
	}
}

// TestM6HarnessHA3: three instances on one PostgreSQL, exactly one leader,
// GET /v1/server/instances lists them with relay_mesh; a pinned proxy
// sends to its instance and, once it is killed, to the others.
func TestM6HarnessHA3(t *testing.T) {
	t.Parallel()
	m := newM6(t, m6HA3)
	l := m.waitLeader(nil, leaderWithin)
	var (
		is  []cc.Instance
		err error
	)
	deadline := time.Now().Add(convergeTimeout)
	for {
		// The others show up at their first heartbeat.
		if is, err = m.admin.ListInstances(context.Background()); err == nil && len(is) == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("instances %+v %v, want 3", is, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, in := range is {
		if !slices.Contains(in.Capabilities, "relay_mesh") {
			t.Errorf("%s capabilities %v, want relay_mesh", in.ID, in.Capabilities)
		}
	}
	other := m.others(l)[0]
	url := m.pinTo(other)
	pc := &cc.Client{BaseURL: url, Token: m.admin.Token}
	if _, err := pc.ListNetworks(context.Background()); err != nil {
		t.Fatalf("through the pin: %v", err)
	}
	other.kill()
	if _, err := pc.ListNetworks(context.Background()); err != nil {
		t.Fatalf("through the pin after its instance died: %v", err)
	}
	t.Logf("leader %s; pinned %s killed, the pin fell back", l.id, other.id)
}
