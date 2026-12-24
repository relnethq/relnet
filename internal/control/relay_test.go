package control_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
	"relnet/internal/stun"
)

// Relay glue tests (M3 stream A): the relay over the real control server,
// its authorization against the network maps, kicks, STUN.

// relayNet creates network name (policy) with a reusable auth key.
func (e *env) relayNet(name, policy string) string {
	e.t.Helper()
	ctx := context.Background()
	must[*cc.Network](e.t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: name, Policy: policy}))
	return must[*cc.AuthKey](e.t)(e.admin.CreateAuthKey(ctx, name, cc.AuthKeyCreate{Reusable: true})).Key
}

// relayDial is dialRelay that fails the test on error.
func (e *env) relayDial(nodeKey string) relay.Conn {
	e.t.Helper()
	return must[relay.Conn](e.t)(e.dialRelay(nodeKey))
}

// relayUpgrade sends GET /v1/relay with token and, if upgrade, the WebSocket
// headers, and returns the status without following through.
func (e *env) relayUpgrade(token string, upgrade bool) int {
	e.t.Helper()
	nc, err := net.Dial("tcp", strings.TrimPrefix(e.url, "http://"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer nc.Close()
	req, _ := http.NewRequest("GET", e.url+"/v1/relay", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if upgrade {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("Sec-WebSocket-Protocol", relay.Subprotocol)
	}
	if err := req.Write(nc); err != nil {
		e.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(nc), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode
}

// relayClosed waits up to d for c to be closed (any reason).
func relayClosed(t *testing.T, c relay.Conn, d time.Duration) error {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); {
		if _, _, _, err := relayRecv(c, time.Until(end)); err != nil {
			return err
		}
	}
	t.Fatalf("relay connection still open after %v", d)
	return nil
}

func TestRelayUpgradeRequiresAuth(t *testing.T) {
	e := newEnv(t, withRelay)
	key := e.relayNet("lab", "open")
	a := e.registerWithProbe(key, "a")
	b := e.registerWithProbe(key, "b")
	for name, tok := range map[string]string{
		"none":      "",
		"bad":       "rln_nope",
		"admin":     e.admin.Token,
		"auth key":  key,
		"truncated": a.NodeKey[:len(a.NodeKey)-1],
	} {
		if st := e.relayUpgrade(tok, true); st != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, st)
		}
	}
	if _, err := e.dialRelay(e.admin.Token); !errors.Is(err, relay.ErrUnauthorized) {
		t.Fatalf("API token on the relay: %v", err)
	}
	// Valid key without an upgrade: 426.
	if st := e.relayUpgrade(a.NodeKey, false); st != http.StatusUpgradeRequired {
		t.Fatalf("no upgrade: %d", st)
	}
	// Removed node: 401, never 101.
	must[int](t)(e.admin.Do(context.Background(), "DELETE", "/v1/networks/lab/nodes/"+b.Node.ID, nil, nil, nil))
	if st := e.relayUpgrade(b.NodeKey, true); st != http.StatusUnauthorized {
		t.Fatalf("removed node: %d", st)
	}
	if st := e.relayUpgrade(a.NodeKey, true); st != http.StatusSwitchingProtocols {
		t.Fatalf("valid node: %d", st)
	}
}

func TestRelaySrcIsSealed(t *testing.T) {
	e := newEnv(t, withRelay)
	key := e.relayNet("lab", "open")
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	ra, rb := e.relayDial(a.NodeKey), e.relayDial(b.NodeKey)
	_ = ra.Send(b.WG, []byte("hi"))
	src, pkt, ok, err := relayRecv(rb, 2*time.Second)
	if !ok || src != a.WG || string(pkt) != "hi" {
		t.Fatalf("got %q from %x (ok=%v err=%v)", pkt, src[:4], ok, err)
	}
}

func TestRelayCrossNetworkDropped(t *testing.T) {
	e := newEnv(t, withRelay)
	k1, k2 := e.relayNet("one", "open"), e.relayNet("two", "open")
	a, b := e.registerWithProbe(k1, "a"), e.registerWithProbe(k2, "b")
	ra, rb := e.relayDial(a.NodeKey), e.relayDial(b.NodeKey)
	_ = ra.Send(b.WG, []byte("across"))
	_ = rb.Send(a.WG, []byte("back"))
	if _, pkt, ok, _ := relayRecv(rb, 300*time.Millisecond); ok {
		t.Fatalf("forwarded across networks: %q", pkt)
	}
	if _, pkt, ok, _ := relayRecv(ra, 100*time.Millisecond); ok {
		t.Fatalf("forwarded across networks: %q", pkt)
	}
}

func TestRelayRevokeStopsForwarding(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	key := e.relayNet("lab", "grants")
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	g := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{22}}))
	ra, rb := e.relayDial(a.NodeKey), e.relayDial(b.NodeKey)
	// Both directions work (the grant is one-way, WireGuard is not).
	_ = ra.Send(b.WG, []byte("a→b"))
	_ = rb.Send(a.WG, []byte("b→a"))
	for _, c := range []relay.Conn{ra, rb} {
		if _, _, ok, err := relayRecv(c, 2*time.Second); !ok {
			t.Fatalf("granted pair not forwarded: %v", err)
		}
	}
	if err := e.admin.RevokeAccess(ctx, "lab", g.ID); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	// Revocation is effective as soon as the API call returns, give or
	// take the refresh: well under 1 s.
	for {
		_ = ra.Send(b.WG, []byte("after"))
		if _, _, ok, _ := relayRecv(rb, 100*time.Millisecond); !ok {
			break
		}
		if time.Since(start) > time.Second {
			t.Fatal("relay still forwards 1 s after the grant was revoked")
		}
	}
	t.Logf("revocation effective after %v", time.Since(start))
	_ = rb.Send(a.WG, []byte("back"))
	if _, _, ok, _ := relayRecv(ra, 200*time.Millisecond); ok {
		t.Fatal("relay forwards the reverse direction after revoke")
	}
}

func TestRelayKickOnDelete(t *testing.T) {
	e := newEnv(t, withRelay)
	key := e.relayNet("lab", "open")
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	ra, rb := e.relayDial(a.NodeKey), e.relayDial(b.NodeKey)
	start := time.Now()
	must[int](t)(e.admin.Do(context.Background(), "DELETE", "/v1/networks/lab/nodes/"+a.Node.ID, nil, nil, nil))
	err := relayClosed(t, ra, time.Second)
	var ce *relay.CloseError
	if !errors.As(err, &ce) || (ce.Reason != relay.CloseRemoved && ce.Reason != relay.CloseDenied) {
		t.Fatalf("closed with %v", err)
	}
	t.Logf("closed in %v: %v", time.Since(start), err)
	if _, _, _, err := relayRecv(rb, 100*time.Millisecond); err != nil {
		t.Fatalf("b was closed too: %v", err)
	}
	// Leaving (DELETE /v1/self) closes it too.
	if err := e.client(b.NodeKey).Leave(context.Background()); err != nil {
		t.Fatal(err)
	}
	relayClosed(t, rb, time.Second)
}

func TestRelayKickOnNetworkDelete(t *testing.T) {
	e := newEnv(t, withRelay)
	key := e.relayNet("lab", "open")
	other := e.relayNet("other", "open")
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	c := e.registerWithProbe(other, "c")
	ra, rb, rc := e.relayDial(a.NodeKey), e.relayDial(b.NodeKey), e.relayDial(c.NodeKey)
	must[int](t)(e.admin.Do(context.Background(), "DELETE", "/v1/networks/lab", nil, nil, nil))
	relayClosed(t, ra, time.Second)
	relayClosed(t, rb, time.Second)
	if _, _, _, err := relayRecv(rc, 100*time.Millisecond); err != nil {
		t.Fatalf("other network's connection closed: %v", err)
	}
}

func TestRelaySecondConnReplacesFirst(t *testing.T) {
	e := newEnv(t, withRelay)
	key := e.relayNet("lab", "open")
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	first := e.relayDial(a.NodeKey)
	second := e.relayDial(a.NodeKey)
	var ce *relay.CloseError
	if err := relayClosed(t, first, time.Second); !errors.As(err, &ce) || ce.Reason != relay.CloseReplaced {
		t.Fatalf("first: %v", err)
	}
	rb := e.relayDial(b.NodeKey)
	_ = rb.Send(a.WG, []byte("new"))
	if _, pkt, ok, _ := relayRecv(second, 2*time.Second); !ok || string(pkt) != "new" {
		t.Fatal("second connection does not receive")
	}
}

// The forwarding hot path reads the per-network cache: no visibleTo (SQL)
// per packet, and one per map change and network however many connections.
func TestRelayHotPathNoSQL(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	key := e.relayNet("lab", "open")
	var nodes []probeNode
	var conns []relay.Conn
	for i := range 10 {
		n := e.registerWithProbe(key, fmt.Sprint("n", i))
		nodes = append(nodes, n)
		conns = append(conns, e.relayDial(n.NodeKey))
	}
	_ = conns[0].Send(nodes[1].WG, []byte("warm"))
	if _, _, ok, _ := relayRecv(conns[1], 2*time.Second); !ok {
		t.Fatal("not forwarded")
	}
	before := e.srv.VisibleToCalls()
	// In windows below the per-connection queue (256, drop-tail): a burst
	// of 1000 at once overflows it whenever the receiver is slower than
	// the sender (under -race), and those drops are by design.
	const n, window = 1000, 100
	for i := 0; i < n; i += window {
		for j := i; j < i+window; j++ {
			_ = conns[0].Send(nodes[1].WG, []byte(fmt.Sprint(j)))
		}
		for j := i; j < i+window; j++ {
			if _, _, ok, _ := relayRecv(conns[1], 2*time.Second); !ok {
				t.Fatalf("packet %d lost", j)
			}
		}
	}
	if d := e.srv.VisibleToCalls() - before; d != 0 {
		t.Fatalf("%d visibleTo calls while forwarding %d packets", d, n)
	}

	// 100 visible PATCHes in about 1 s: at most one visibleTo per map
	// change (not one per connection and change).
	peer := e.client(nodes[9].NodeKey)
	v0 := must[*cc.NetMap](t)(e.client(nodes[0].NodeKey).NetMap(ctx, -1, 0)).Version
	before = e.srv.VisibleToCalls()
	for i := range 100 {
		port := 51820 + i%2
		_, _ = peer.PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port}) // 429 once C1 limits it: fine
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	bumps := must[*cc.NetMap](t)(e.client(nodes[0].NodeKey).NetMap(ctx, -1, 0)).Version - v0
	calls := e.srv.VisibleToCalls() - before
	t.Logf("%d map changes, %d visibleTo calls, %d connections", bumps, calls, len(conns))
	if calls > bumps+1 {
		t.Fatalf("%d visibleTo calls for %d map changes", calls, bumps)
	}
}

// A saturated relay does not slow the API down: a netmap long-poll still
// wakes within 1 s of a change.
func TestRelaySaturationDoesNotDelayLongPoll(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	key := e.relayNet("lab", "open")
	var nodes []probeNode
	for i := range 6 {
		nodes = append(nodes, e.registerWithProbe(key, fmt.Sprint("n", i)))
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i += 2 {
		src, dst := e.relayDial(nodes[i].NodeKey), e.relayDial(nodes[i+1].NodeKey)
		wg.Add(2)
		go func() { // drain the receiver
			defer wg.Done()
			for {
				if _, _, err := dst.Recv(); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			big := make([]byte, 60000)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if src.Send(nodes[i+1].WG, big) != nil {
					return
				}
			}
		}()
	}
	t.Cleanup(func() { close(stop) })
	time.Sleep(200 * time.Millisecond) // saturated (the global bucket drops the excess)

	watcher := e.client(nodes[4].NodeKey)
	for i := range 3 {
		v := must[*cc.NetMap](t)(watcher.NetMap(ctx, -1, 0)).Version
		woke := make(chan time.Time, 1)
		go func() {
			if m, err := watcher.NetMap(ctx, v, 10*time.Second); err == nil && m != nil && m.Version > v {
				woke <- time.Now()
			}
		}()
		time.Sleep(50 * time.Millisecond)
		start := time.Now()
		e.registerWithProbe(key, fmt.Sprint("late", i)) // a map change
		select {
		case at := <-woke:
			if d := at.Sub(start); d > time.Second {
				t.Fatalf("long-poll woke after %v under relay load", d)
			}
			t.Logf("long-poll woke after %v under relay load", at.Sub(start))
		case <-time.After(2 * time.Second):
			t.Fatal("long-poll did not wake under relay load")
		}
	}
}

func TestRelayNetmapRelays(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		opt  func(*control.Config)
		want []cc.Relay
	}{
		"off":         {func(*control.Config) {}, []cc.Relay{}},
		"default":     {withRelay, []cc.Relay{{ID: "default", URL: "/v1/relay", STUN: []string{}}}},
		"stun":        {func(c *control.Config) { withRelay(c); c.STUNListen = ":3478" }, []cc.Relay{{ID: "default", URL: "/v1/relay", STUN: []string{":3478"}}}},
		"stun on ip":  {func(c *control.Config) { withRelay(c); c.STUNListen = "192.0.2.1:3478" }, []cc.Relay{{ID: "default", URL: "/v1/relay", STUN: []string{"192.0.2.1:3478"}}}},
		"stun any v6": {func(c *control.Config) { withRelay(c); c.STUNListen = "[::]:3479" }, []cc.Relay{{ID: "default", URL: "/v1/relay", STUN: []string{":3479"}}}},
		"url": {func(c *control.Config) { withRelay(c); c.Relay.URL = "https://relay.example.com/v1/relay" },
			[]cc.Relay{{ID: "default", URL: "https://relay.example.com/v1/relay", STUN: []string{}}}},
	} {
		e := newEnv(t, c.opt)
		key := e.relayNet("lab", "open")
		a := e.registerWithProbe(key, "a")
		m := must[*cc.NetMap](t)(e.client(a.NodeKey).NetMap(ctx, -1, 0))
		if fmt.Sprint(m.Relays) != fmt.Sprint(c.want) || m.Relays == nil {
			t.Errorf("%s: relays %+v, want %+v", name, m.Relays, c.want)
		}
	}
}

// Run's context closes every relay connection (http.Server.Shutdown does
// not close hijacked ones).
func TestRelayRunClosesOnShutdown(t *testing.T) {
	e := newEnv(t, withRelay)
	key := e.relayNet("lab", "open")
	a := e.registerWithProbe(key, "a")
	ra := e.relayDial(a.NodeKey)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.srv.Run(ctx, time.Hour)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	var ce *relay.CloseError
	if err := relayClosed(t, ra, time.Second); !errors.As(err, &ce) || ce.Reason != relay.CloseShutdown {
		t.Fatalf("closed with %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
}

// STUN on 127.0.0.1 answers a relnet Binding request with the mapping, and
// the netmap advertises it.
func TestRelaySTUN(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	e := newEnv(t, func(c *control.Config) { withRelay(c); c.STUNConn = pc })
	e.run()
	key := e.relayNet("lab", "open")
	a := e.registerWithProbe(key, "a")
	m := must[*cc.NetMap](t)(e.client(a.NodeKey).NetMap(context.Background(), -1, 0))
	if len(m.Relays) != 1 || len(m.Relays[0].STUN) != 1 || m.Relays[0].STUN[0] != pc.LocalAddr().String() {
		t.Fatalf("relays %+v, STUN on %s", m.Relays, pc.LocalAddr())
	}

	cl, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	id := stun.TxID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	buf := make([]byte, 1500)
	for range 20 {
		if _, err := cl.WriteTo(stun.Request(id), pc.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		_ = cl.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := cl.ReadFrom(buf)
		if err != nil {
			continue // Serve may not be up yet
		}
		got, mapped, err := stun.ParseResponse(buf[:n])
		if err != nil || got != id || mapped.String() != cl.LocalAddr().String() {
			t.Fatalf("response: %v %v %v (from %s)", got, mapped, err, cl.LocalAddr())
		}
		return
	}
	t.Fatal("no STUN response")
}

// ---- relay authorization == network maps ----

type relayPkt struct {
	src [32]byte
	pkt string
}

// relayPeer is a registered node with its relay connection; a pump reads
// the connection so timeouts never lose packets.
type relayPeer struct {
	name   string
	reg    *cc.RegisterResponse
	wg     [32]byte
	conn   relay.Conn
	in     chan relayPkt
	closed chan struct{}
}

// relayPeer registers a node in network (with authKey, or a new key with
// tags if "") and opens its relay connection.
func (e *env) relayPeer(network, authKey, name string, tags ...string) *relayPeer {
	e.t.Helper()
	ctx := context.Background()
	if authKey == "" {
		authKey = must[*cc.AuthKey](e.t)(e.admin.CreateAuthKey(ctx, network, cc.AuthKeyCreate{Tags: tags})).Key
	}
	wg := wgKey(e.t)
	r := must[*cc.RegisterResponse](e.t)(e.client(authKey).Register(ctx, cc.RegisterRequest{PublicKey: wg, Name: name}))
	if name == "" {
		name = r.Node.Name
	}
	p := &relayPeer{name: name, reg: r, wg: mustKey(e.t, wg), in: make(chan relayPkt, 1024), closed: make(chan struct{})}
	p.conn = e.relayDial(r.NodeKey)
	go func() {
		defer close(p.closed)
		for {
			src, pkt, err := p.conn.Recv()
			if err != nil {
				return
			}
			p.in <- relayPkt{src, string(pkt)}
		}
	}()
	return p
}

// relayMatchesNetmaps checks the relay's forwarding matrix against the
// network maps: for every ordered pair of live nodes (any networks), a
// packet is delivered iff the receiver's map lists the sender. Nodes whose
// map is gone (removed) must have lost their relay connection. The relay
// refreshes on map changes asynchronously, so a mismatch is retried for
// up to 1 s.
func (e *env) relayMatchesNetmaps(step string, peers []*relayPeer) {
	e.t.Helper()
	ctx := context.Background()
	var live []*relayPeer
	want := map[*relayPeer]map[[32]byte]bool{}
	for _, p := range peers {
		m, err := e.client(p.reg.NodeKey).NetMap(ctx, -1, 0)
		if err != nil {
			select {
			case <-p.closed:
			case <-time.After(time.Second):
				e.t.Fatalf("%s: %s has no network map but keeps its relay connection", step, p.name)
			}
			continue
		}
		live = append(live, p)
		want[p] = map[[32]byte]bool{}
		for _, q := range m.Peers {
			want[p][mustKey(e.t, q.PublicKey)] = true
		}
	}
	for attempt, end := 0, time.Now().Add(time.Second); ; attempt++ {
		tag := fmt.Sprintf("%s#%d", step, attempt)
		for _, x := range live {
			for _, y := range live {
				if x != y {
					_ = x.conn.Send(y.wg, []byte(tag))
				}
			}
		}
		got := map[*relayPeer]map[[32]byte]bool{}
		for _, y := range live {
			got[y] = map[[32]byte]bool{}
		}
		take := func(y *relayPeer, p relayPkt) {
			if p.pkt == tag {
				got[y][p.src] = true
			}
		}
		deadline := time.After(300 * time.Millisecond)
	wait:
		for _, y := range live {
			for len(got[y]) < len(want[y]) {
				select {
				case p := <-y.in:
					take(y, p)
				case <-deadline:
					break wait
				}
			}
		}
		time.Sleep(50 * time.Millisecond) // anything unexpected still in flight
		for _, y := range live {
			for drained := false; !drained; {
				select {
				case p := <-y.in:
					take(y, p)
				default:
					drained = true
				}
			}
		}
		diff := ""
		for _, y := range live {
			for _, x := range live {
				if x != y && want[y][x.wg] != got[y][x.wg] {
					diff += fmt.Sprintf(" %s→%s: map %v relay %v;", x.name, y.name, want[y][x.wg], got[y][x.wg])
				}
			}
		}
		if diff == "" {
			return
		}
		if time.Now().After(end) {
			e.t.Fatalf("%s: relay differs from the network maps:%s", step, diff)
		}
	}
}

// The relay forwards exactly between the pairs the network maps connect,
// over the M2 policy cases: open mesh, node and tag grants (a one-way grant
// relays both ways, as WireGuard needs), identity join keys, expiry,
// revoke, policy change, removal; across networks never.
func TestRelayPeersEqualNetmap(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "mesh"}))
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	var peers []*relayPeer
	for i := range 3 {
		peers = append(peers, e.relayPeer("mesh", "", fmt.Sprint("m", i)))
	}
	peers = append(peers, e.relayPeer("lab", "", "db", "db"), e.relayPeer("lab", "", "web"),
		e.relayPeer("lab", "", "ci"), e.relayPeer("lab", "", "lonely"))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "mesh", cc.AccessCreate{Subject: "agent:bot", Target: "node:m0", Ports: []int{22}}))
	peers = append(peers, e.relayPeer("mesh", acc.JoinKey, ""))
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:web", Target: "tag:db", Ports: []int{5432}}))
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "node:web", Ports: []int{22}, TTL: "1m"}))

	e.relayMatchesNetmaps("initial", peers)
	e.clock.Advance(2 * time.Minute) // ci→web expires; the sweep (every second in production) applies it
	e.sweep()
	e.relayMatchesNetmaps("after expiry", peers)
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/mesh/access/"+acc.ID, nil, nil, nil)) // bot removed
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "mesh", cc.NetworkUpdate{Policy: "grants"}))
	e.relayMatchesNetmaps("after revoke and policy change", peers)
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "mesh", cc.NetworkUpdate{Policy: "open"}))
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/mesh/nodes/"+peers[1].reg.Node.ID, nil, nil, nil))
	e.relayMatchesNetmaps("after reopen and removal", peers)
}

// FuzzRelayPeersEqualNetmap builds a random network (policy, tagged nodes,
// node/tag/identity grants, a revoke, a policy flip, a removal) from the
// bytes and checks the relay against the network maps after every change.
// The seeds are FuzzCompute's (internal/policy), read the same way where
// the two overlap.
func FuzzRelayPeersEqualNetmap(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}, uint8(0), true)
	f.Add([]byte("some arbitrary seed bytes for nodes and grants"), uint8(3), false)
	f.Fuzz(func(t *testing.T, data []byte, removeIdx uint8, grantsPolicy bool) {
		next := func() byte {
			if len(data) == 0 {
				return 0
			}
			b := data[0]
			data = data[1:]
			return b
		}
		e := newEnv(t, withRelay)
		ctx := context.Background()
		policy, flipped := "open", "grants"
		if grantsPolicy {
			policy, flipped = flipped, policy
		}
		must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "net", Policy: policy}))
		must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "other"}))
		names := []string{"a", "b", "c", "d", "e"}
		tags := []string{"x", "y"}
		peers := []*relayPeer{e.relayPeer("other", "", "outsider")}
		nGrants := int(next() % 6)
		n := int(next()%4) + 2
		for i := range n {
			var tg []string
			if next()%2 == 0 {
				tg = []string{tags[next()%2]}
			}
			peers = append(peers, e.relayPeer("net", "", names[i], tg...))
		}
		var grants []*cc.Access
		for i := range nGrants {
			var subj string
			switch next() % 3 {
			case 0:
				subj = "node:" + names[int(next())%n]
			case 1:
				subj = "tag:" + tags[next()%2]
			default:
				subj = fmt.Sprint("agent:bot", i)
			}
			tgt := "node:" + names[int(next())%n]
			if next()%2 == 0 {
				tgt = "tag:" + tags[next()%2]
			}
			g, err := e.admin.CreateAccess(ctx, "net", cc.AccessCreate{Subject: subj, Target: tgt, Ports: []int{int(next()) + 1}})
			if err != nil {
				continue // e.g. a tag target nobody carries: not this test's business
			}
			grants = append(grants, g)
			if g.JoinKey != "" {
				peers = append(peers, e.relayPeer("net", g.JoinKey, ""))
			}
		}
		e.relayMatchesNetmaps("initial", peers)
		if len(grants) > 0 {
			g := grants[int(next())%len(grants)]
			must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/net/access/"+g.ID, nil, nil, nil))
			e.relayMatchesNetmaps("after revoke", peers)
		}
		must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "net", cc.NetworkUpdate{Policy: flipped}))
		e.relayMatchesNetmaps("after policy change", peers)
		victim := peers[1+int(removeIdx)%n]
		must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/net/nodes/"+victim.reg.Node.ID, nil, nil, nil))
		e.relayMatchesNetmaps("after removal", peers)
	})
}

// With the relay off, STUN still answers (a second STUN server for the NAT
// lab: relnet control -relay=false -stun-listen ...), and the network map
// advertises neither.
func TestSTUNWithoutRelay(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	e := newEnv(t, func(c *control.Config) { c.STUNConn = pc })
	e.run()
	key := e.relayNet("lab", "open")
	a := e.registerWithProbe(key, "a")
	m := must[*cc.NetMap](t)(e.client(a.NodeKey).NetMap(context.Background(), -1, 0))
	if len(m.Relays) != 0 {
		t.Fatalf("relays %+v with the relay off", m.Relays)
	}
	cl, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	id := stun.TxID{9}
	buf := make([]byte, 1500)
	for range 20 {
		if _, err := cl.WriteTo(stun.Request(id), pc.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		_ = cl.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := cl.ReadFrom(buf)
		if err != nil {
			continue
		}
		if got, _, err := stun.ParseResponse(buf[:n]); err != nil || got != id {
			t.Fatalf("response: %v %v", got, err)
		}
		return
	}
	t.Fatal("no STUN answer with the relay off")
}
