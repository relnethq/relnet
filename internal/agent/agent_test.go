package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
)

// Agent tests run against the real control server (httptest + clock/fake)
// with fake dataplane pieces. Only TestRejectsHijackAllowedIPs uses a stub
// control server: it serves maps a correct server never sends.

func TestFirstRunRegistersAndPersists(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, Name: "db", Endpoints: []string{"192.0.2.10:51820"}}).start(c.clk)

	self := <-n.built
	eventually(t, 2*time.Second, "interface up", func() bool { _, ok := n.net.Get(ifname); return ok })
	ifc, _ := n.net.Get(ifname)
	if ifc.Addr != self || self.Bits() != 32 || ifc.MTU != DefaultMTU {
		t.Fatalf("iface %+v, self %s", ifc, self)
	}

	st := n.state()
	nodes := c.nodes("lab")
	if len(nodes) != 1 || nodes[0].ID != st.NodeID || nodes[0].Name != "db" || nodes[0].IP != self.Addr().String() {
		t.Fatalf("nodes %+v, state %v", nodes, st)
	}
	priv, err := st.privateKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()); got != nodes[0].PublicKey {
		t.Fatalf("registered key %s, state key %s", nodes[0].PublicKey, got)
	}
	if !strings.HasPrefix(st.NodeKey, "rln_") || st.ControlURL != c.url {
		t.Fatalf("state %v", st)
	}
	fi, err := os.Stat(filepath.Join(n.opts.StateDir, stateFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v %v", fi.Mode(), err)
	}
	di, _ := os.Stat(n.opts.StateDir)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v", di.Mode())
	}
	// The private key is applied to the device.
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := n.dev.Last(); return ok })
	cfg, _ := n.dev.Last()
	if cfg.PrivateKey != [32]byte(priv.Bytes()) || cfg.ListenPort != DefaultListenPort {
		t.Fatal("device not configured with the state's key and default port")
	}
}

func TestRestartReusesKey(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	dir := filepath.Join(t.TempDir(), "st")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, StateDir: dir}).start(c.clk)
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := n.dev.Last(); return ok })
	first := n.state()
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if !n.dev.Closed() || !strings.Contains(strings.Join(n.net.Log(), " "), "down "+ifname) {
		t.Fatalf("not torn down: closed=%v log=%v", n.dev.Closed(), n.net.Log())
	}

	// Second run: no auth key needed, same node.
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: dir, ListenPort: 41641}).start(c.clk)
	eventually(t, 2*time.Second, "second apply", func() bool { _, ok := n2.dev.Last(); return ok })
	second := n2.state()
	if second.NodeID != first.NodeID || second.PrivateKey != first.PrivateKey {
		t.Fatalf("restart changed identity: %v -> %v", first, second)
	}
	if nodes := c.nodes("lab"); len(nodes) != 1 {
		t.Fatalf("restart registered again: %d nodes", len(nodes))
	}
	if cfg, _ := n2.dev.Last(); cfg.ListenPort != 41641 {
		t.Fatalf("listen port %d", cfg.ListenPort)
	}
}

func TestNoStateNoKey(t *testing.T) {
	c := newControl(t)
	n := newNode(t, Options{ControlURL: c.url}).start(c.clk)
	if err := n.wait(5 * time.Second); err == nil || !strings.Contains(err.Error(), "auth key") {
		t.Fatalf("got %v", err)
	}
}

func TestStateFromOtherControlRefused(t *testing.T) {
	c := newControl(t)
	dir := t.TempDir()
	if err := SaveState(dir, &State{ControlURL: "https://other.example", PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), NodeKey: "rln_x", NodeID: "node_x"}); err != nil {
		t.Fatal(err)
	}
	n := newNode(t, Options{ControlURL: c.url, StateDir: dir}).start(c.clk)
	if err := n.wait(5 * time.Second); err == nil || !strings.Contains(err.Error(), "belongs to control server") {
		t.Fatalf("got %v", err)
	}
}

func TestPeerAddedAndDeleted(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := n.dev.Last(); return ok })

	start := time.Now()
	b, bk := c.peer(key, "b")
	eventually(t, time.Second, "peer b applied", func() bool { return n.hasPeer(bk) })
	t.Logf("peer applied after %s", time.Since(start))

	p, _ := n.lastPeer(bk)
	want := netip.MustParsePrefix(b.IP + "/32")
	if len(p.AllowedIPs) != 1 || p.AllowedIPs[0] != want || p.Keepalive != Keepalive {
		t.Fatalf("peer %+v", p)
	}
	eventually(t, time.Second, "route", func() bool {
		ifc, _ := n.net.Get(ifname)
		return len(ifc.Routes) == 1 && ifc.Routes[0] == want
	})
	if sc, _ := n.filter.Last(); len(sc.Rules) != 1 || sc.Rules[0].Src != want.Addr() || !sc.Rules[0].All {
		t.Fatalf("filter %+v", sc)
	}

	if err := c.admin.DeleteNode(context.Background(), "lab", b.ID); err != nil {
		t.Fatal(err)
	}
	eventually(t, time.Second, "peer b removed", func() bool { return !n.hasPeer(bk) })
	eventually(t, time.Second, "route removed", func() bool { ifc, _ := n.net.Get(ifname); return len(ifc.Routes) == 0 })
	if sc, _ := n.filter.Last(); len(sc.Rules) != 0 {
		t.Fatalf("filter still has rules %+v", sc)
	}
}

func TestReconcileIdempotent(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	_, bk := c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "peer b applied", func() bool { return n.hasPeer(bk) })
	applies, sets, routes := len(n.dev.Configs()), len(n.filter.Calls()), len(n.net.Log())

	// A grant bumps the network version (F0 H2 fix) without changing what
	// this node sees: the new map must not touch the dataplane.
	if _, err := c.admin.CreateAccess(context.Background(), "lab", cc.AccessCreate{Subject: "agent:x", Target: "node:b", Ports: []int{22}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "new netmap version", func() bool {
		return strings.Count(n.logs.String(), "relnet: netmap version") >= 2
	})
	// Ticks reconcile too: still nothing to do.
	c.clk.Advance(3 * tickEvery)
	time.Sleep(50 * time.Millisecond)
	if a, s, r := len(n.dev.Configs()), len(n.filter.Calls()), len(n.net.Log()); a != applies || s != sets || r != routes {
		t.Fatalf("same map re-applied: apply %d->%d, filter %d->%d, netcfg %d->%d", applies, a, sets, s, routes, r)
	}
}

func TestFilterBeforeEngine(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key})
	n.filter.Err = errors.New("boom")
	n.start(c.clk)
	eventually(t, 2*time.Second, "filter attempted", func() bool { return len(n.filter.Calls()) > 0 })
	c.clk.Advance(tickEvery) // a retry
	eventually(t, 2*time.Second, "filter retried", func() bool { return len(n.filter.Calls()) > 1 })
	if cs := n.dev.Configs(); len(cs) != 0 {
		t.Fatalf("WireGuard configured although the filter failed: %d applies", len(cs))
	}
	if ifc, _ := n.net.Get(ifname); len(ifc.Routes) != 0 {
		t.Fatal("routes set although the filter failed")
	}
}

func TestEngineFailureLeavesRoutes(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key})
	n.dev.ApplyErr = errors.New("boom")
	n.start(c.clk)
	eventually(t, 2*time.Second, "apply attempted", func() bool { return len(n.dev.Configs()) > 0 })
	time.Sleep(20 * time.Millisecond)
	for _, l := range n.net.Log() {
		if strings.HasPrefix(l, "routes") {
			t.Fatal("routes set although WireGuard failed")
		}
	}
}

func TestJoinKeyRevokeKicks(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	c.peer(key, "db")
	acc, err := c.admin.CreateAccess(context.Background(), "lab", cc.AccessCreate{Subject: "agent:deploy-bot", Target: "node:db", Ports: []int{5432}, TTL: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	n := newNode(t, Options{ControlURL: c.url, AuthKey: acc.JoinKey}).start(c.clk)
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := n.dev.Last(); return ok })
	if err := c.admin.RevokeAccess(context.Background(), "lab", acc.ID); err != nil {
		t.Fatal(err)
	}
	if err := n.wait(5 * time.Second); !errors.Is(err, ErrKicked) {
		t.Fatalf("got %v, want ErrKicked", err)
	}
	if !n.dev.Closed() || !strings.Contains(strings.Join(n.net.Log(), " "), "down "+ifname) {
		t.Fatalf("not torn down: closed=%v log=%v", n.dev.Closed(), n.net.Log())
	}
	if s, _ := LoadState(n.opts.StateDir); s != nil {
		t.Fatal("state of a removed node kept")
	}
}

func TestRestartAfterDeleteKicks(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	dir := t.TempDir()
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, StateDir: dir}).start(c.clk)
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := n.dev.Last(); return ok })
	id := n.state().NodeID
	_ = n.stop()
	if err := c.admin.DeleteNode(context.Background(), "lab", id); err != nil {
		t.Fatal(err)
	}
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: dir}).start(c.clk)
	if err := n2.wait(5 * time.Second); !errors.Is(err, ErrKicked) {
		t.Fatalf("got %v", err)
	}
	if s, _ := LoadState(dir); s != nil {
		t.Fatal("state kept")
	}
}

func TestEphemeralLeaveOnShutdown(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	eph := c.authKey("lab", cc.AuthKeyCreate{Ephemeral: true})
	n := newNode(t, Options{ControlURL: c.url, AuthKey: eph}).start(c.clk)
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := n.dev.Last(); return ok })
	if len(c.nodes("lab")) != 1 || !n.state().Ephemeral {
		t.Fatal("ephemeral node not registered")
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if ns := c.nodes("lab"); len(ns) != 0 {
		t.Fatalf("ephemeral node still there: %+v", ns)
	}
	if s, _ := LoadState(n.opts.StateDir); s != nil {
		t.Fatal("ephemeral state kept")
	}

	// A persistent node stays.
	key := c.authKey("lab", cc.AuthKeyCreate{})
	p := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "first apply", func() bool { _, ok := p.dev.Last(); return ok })
	_ = p.stop()
	if len(c.nodes("lab")) != 1 || p.state() == nil {
		t.Fatal("persistent node or its state removed on shutdown")
	}
}

func TestPrivateKeyNeverLogged(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	_, bk := c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "peer applied", func() bool { return n.hasPeer(bk) })
	st := n.state()
	// Make it log errors too: control unreachable.
	c.hs.CloseClientConnections()
	c.hs.Close()
	c.clk.Advance(time.Minute)
	eventually(t, 2*time.Second, "an error logged", func() bool { return strings.Contains(n.logs.String(), "retrying") })
	_ = n.stop()
	logs := n.logs.String() + st.String() + (&State{}).GoString()
	for _, secret := range []string{st.PrivateKey, st.NodeKey, key, "rln_", "rla_"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q.. in logs:\n%s", secret[:4], logs)
		}
	}
}

func TestEndpointRotation(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	_, bk, bNodeKey := c.peerAt(key, "b", "192.0.2.1:51820", "198.51.100.1:51820")
	_, dk, _ := c.peerAt(key, "d", "192.0.2.4:51820", "198.51.100.4:51820")
	clk := c.clk
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(clk)
	ep := func(k [32]byte) string { p, _ := n.lastPeer(k); return p.Endpoint.String() }
	eventually(t, 2*time.Second, "first endpoint", func() bool { return ep(bk) == "192.0.2.1:51820" })

	// d has a live session: it is never rotated (roaming must survive).
	n.dev.SetHandshake(dk, clk.Now())
	n.dev.SetRoamedEndpoint(dk, netip.MustParseAddrPort("203.0.113.9:4444"))

	clk.Advance(EndpointRotation - tickEvery)
	time.Sleep(50 * time.Millisecond)
	if ep(bk) != "192.0.2.1:51820" {
		t.Fatal("rotated too early")
	}
	clk.Advance(tickEvery)
	eventually(t, 2*time.Second, "rotated to the next endpoint", func() bool { return ep(bk) == "198.51.100.1:51820" })
	if ep(dk) != "192.0.2.4:51820" {
		t.Fatalf("peer with a handshake was rotated to %s", ep(dk))
	}

	// After a handshake on the new endpoint it stays put.
	n.dev.SetHandshake(bk, clk.Now())
	clk.Advance(3 * EndpointRotation)
	time.Sleep(50 * time.Millisecond)
	if ep(bk) != "198.51.100.1:51820" {
		t.Fatalf("rotated despite a handshake: %s", ep(bk))
	}

	// b reorders its endpoints (PATCH /v1/self): the new map keeps the
	// chosen endpoint.
	maps := strings.Count(n.logs.String(), "netmap version")
	bc := &cc.Client{BaseURL: c.url, Token: bNodeKey}
	if _, err := bc.PatchSelf(context.Background(), cc.SelfUpdate{Endpoints: []string{"198.51.100.1:51820", "192.0.2.1:51820"}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "new map", func() bool { return strings.Count(n.logs.String(), "netmap version") > maps })
	if ep(bk) != "198.51.100.1:51820" {
		t.Fatalf("endpoint changed on new map: %s", ep(bk))
	}
}

func TestRejectsHijackAllowedIPs(t *testing.T) {
	s := newStub(t)
	clk := fake.New(epoch)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(clk)
	eventually(t, 2*time.Second, "registered", func() bool { return s.node().PublicKey != "" })
	b, bk := mkPeer("node_b", "100.64.0.2")
	s.set(1, b)
	eventually(t, 2*time.Second, "good map applied", func() bool { return n.hasPeer(bk) })
	applies, sets := len(n.dev.Configs()), len(n.filter.Calls())

	// c claims b's address: the whole map is rejected, b stays as it was.
	c, _ := mkPeer("node_c", "100.64.0.3")
	c.AllowedIPs = []string{"100.64.0.2/32"}
	s.set(2, b, c)
	eventually(t, 2*time.Second, "map rejected", func() bool { return strings.Contains(n.logs.String(), "rejected netmap version 2") })
	// a /0 too
	c.AllowedIPs = []string{"0.0.0.0/0"}
	s.set(3, b, c)
	eventually(t, 2*time.Second, "map rejected", func() bool { return strings.Contains(n.logs.String(), "rejected netmap version 3") })
	clk.Advance(tickEvery)
	time.Sleep(50 * time.Millisecond)
	if len(n.dev.Configs()) != applies || len(n.filter.Calls()) != sets {
		t.Fatal("a rejected map touched the dataplane")
	}
	if ps := n.peers(); len(ps) != 1 || ps[0] != bk {
		t.Fatal("previous map not kept")
	}
}

func TestCheckControlURL(t *testing.T) {
	for _, tc := range []struct {
		url      string
		insecure bool
		ok       bool
	}{
		{"https://ctl.example.com", false, true},
		{"https://ctl.example.com:7070/", false, true},
		{"http://localhost:7070", false, true},
		{"http://127.0.0.1:7070", false, true},
		{"http://[::1]:7070", false, true},
		{"http://10.0.0.1:7070", false, false},
		{"http://ctl.example.com", false, false},
		{"http://ctl.example.com", true, true},
		{"ftp://ctl.example.com", true, false},
		{"https://user:pw@ctl.example.com", false, false},
		{"https://ctl.example.com/api", false, false},
		{"ctl.example.com:7070", false, false},
		{"", false, false},
	} {
		if err := CheckControlURL(tc.url, tc.insecure); (err == nil) != tc.ok {
			t.Errorf("CheckControlURL(%q, %v) = %v", tc.url, tc.insecure, err)
		}
	}
}

func TestDefaultStateDir(t *testing.T) {
	d, err := DefaultStateDir("")
	if err != nil || filepath.Base(d) != DefaultIfaceKey {
		t.Fatalf("%q %v", d, err)
	}
	for _, bad := range []string{"../x", "a/b", "..", "this-name-is-too-long"} {
		if _, err := DefaultStateDir(bad); err == nil {
			t.Errorf("accepted iface %q", bad)
		}
	}
}
