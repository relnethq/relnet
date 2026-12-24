package agent

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	filterfake "relnet/internal/filter/fake"
	netfake "relnet/internal/netcfg/fake"
	"relnet/internal/wg"
	"relnet/internal/wg/wgtest"
)

// M5 stream C (C2): routesOnMap and routesStatus against the stub control.

// exitNet is a netcfg fake that records, at every SetExit, whether the
// exit peer carried 0.0.0.0/0 in WireGuard at that moment, and can fail
// SetExit(on).
type exitNet struct {
	*netfake.Configurator
	dev    *wgtest.Fake
	mu     sync.Mutex
	events []string // "on+wg" | "on-wg" | "off+wg" | "off-wg"
	failOn error
}

func (e *exitNet) SetExit(ctx context.Context, ifname string, on bool, mark uint32) error {
	e.mu.Lock()
	ev := "off"
	if on {
		ev = "on"
	}
	if wgHasDefault(e.dev) {
		ev += "+wg"
	} else {
		ev += "-wg"
	}
	e.events = append(e.events, ev)
	fail := e.failOn
	e.mu.Unlock()
	if on && fail != nil {
		return fail
	}
	return e.Configurator.SetExit(ctx, ifname, on, mark)
}

func (e *exitNet) Events() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

func wgHasDefault(dev *wgtest.Fake) bool {
	c, ok := dev.Last()
	if !ok {
		return false
	}
	for _, p := range c.Peers {
		if slices.Contains(p.AllowedIPs, exitPrefix) {
			return true
		}
	}
	return false
}

type rtNode struct {
	dev  *wgtest.Fake
	net  *exitNet
	logs *logBuf
	dir  string
	stop func()
}

func startRT(t *testing.T, s *stub, o Options) *rtNode {
	t.Helper()
	o.ControlURL, o.AuthKey = s.hs.URL, "rla_x"
	o.StateDir = filepath.Join(t.TempDir(), "state")
	dev := &wgtest.Fake{}
	n := &rtNode{dev: dev, net: &exitNet{Configurator: &netfake.Configurator{}, dev: dev}, logs: &logBuf{}, dir: o.StateDir}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	d := Deps{
		Client: &cc.Client{BaseURL: o.ControlURL},
		NewDataplane: func(ctx context.Context, c DataplaneConfig) (*Dataplane, error) {
			return &Dataplane{Dev: dev, Net: n.net, Filter: &filterfake.Filter{}, Ifname: ifname}, nil
		},
		Clock: fake.New(epoch),
		Logf:  n.logs.logf,
	}
	go func() { done <- Run(ctx, o, d) }()
	var once sync.Once
	n.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("agent did not stop")
			}
		})
	}
	t.Cleanup(n.stop)
	eventually(t, 3*time.Second, "registered", func() bool { return s.node().PublicKey != "" })
	return n
}

func (n *rtNode) status(t *testing.T) *StatusRoutes {
	t.Helper()
	st, _, err := ReadStatus(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	return st.Routes
}

func exitPeer(name, ip string, exit bool) (cc.NetMapPeer, [32]byte) {
	p, k := mkPeer(name, ip)
	p.ExitNode = exit
	return p, k
}

func setConnected(t *testing.T, p ...netip.Prefix) {
	old := ConnectedNetworks
	ConnectedNetworks = func(string) []netip.Prefix { return p }
	t.Cleanup(func() { ConnectedNetworks = old })
}

func TestCL_AcceptRoutesSkipsConnected(t *testing.T) {
	setConnected(t, netip.MustParsePrefix("192.168.1.0/24"))
	s := newStub(t)
	n := startRT(t, s, Options{AcceptRoutes: true})
	r, rk := mkPeer("router", "100.64.0.2")
	r.Routes = []string{"10.20.0.0/24", "192.168.1.0/24"}
	r.AllowedIPs = append(r.AllowedIPs, r.Routes...)
	s.set(1, r)
	eventually(t, 3*time.Second, "route installed", func() bool {
		i, ok := n.net.Get(ifname)
		return ok && slices.Contains(i.Routes, netip.MustParsePrefix("10.20.0.0/24"))
	})
	i, _ := n.net.Get(ifname)
	if slices.Contains(i.Routes, netip.MustParsePrefix("192.168.1.0/24")) {
		t.Fatalf("route over a connected network installed: %v", i.Routes)
	}
	c, _ := n.dev.Last()
	if len(c.Peers) != 1 || c.Peers[0].PublicKey != rk ||
		!slices.Equal(c.Peers[0].AllowedIPs, pfxs("10.20.0.0/24", "100.64.0.2/32")) {
		t.Fatalf("wireguard %+v", c.Peers)
	}
	eventually(t, 3*time.Second, "status", func() bool {
		st := n.status(t)
		return st != nil && slices.Equal(st.Accepted, []string{"10.20.0.0/24"}) &&
			strings.Contains(st.Warning, "192.168.1.0/24 overlaps a connected network")
	})
	if !strings.Contains(n.logs.String(), "192.168.1.0/24 overlaps") {
		t.Fatal("no warning in the log")
	}
	if ev := n.net.Events(); len(ev) != 0 {
		t.Fatalf("exit routing touched without -exit-node: %v", ev)
	}
}

// Without -accept-routes nothing but /32s; with nothing to do, no routes
// block in status.
func TestCL_NoRoutesByDefault(t *testing.T) {
	s := newStub(t)
	n := startRT(t, s, Options{})
	r, _ := mkPeer("router", "100.64.0.2")
	r.Routes = []string{"10.20.0.0/24"}
	r.AllowedIPs = append(r.AllowedIPs, r.Routes...)
	r.ExitNode = true
	s.set(1, r)
	eventually(t, 3*time.Second, "map applied", func() bool { _, ok := n.dev.Last(); return ok })
	i, _ := n.net.Get(ifname)
	if !slices.Equal(i.Routes, pfxs("100.64.0.2/32")) || wgHasDefault(n.dev) {
		t.Fatalf("routes %v", i.Routes)
	}
	if st := n.status(t); st != nil {
		t.Fatalf("status routes %+v", st)
	}
}

// The exit node is used while the map offers it; WireGuard gets
// 0.0.0.0/0 before the OS routes Internet to the interface, and loses it
// only after. When it disappears the normal connection comes back with
// a warning; when it comes back it is used again.
func TestCL_ExitNodeLifecycle(t *testing.T) {
	s := newStub(t)
	n := startRT(t, s, Options{ExitNode: "exit1"})
	other, _ := exitPeer("exit2", "100.64.0.3", true)
	e, ek := exitPeer("exit1", "100.64.0.2", true)
	s.set(1, e, other)
	eventually(t, 3*time.Second, "exit on", func() bool { i, _ := n.net.Get(ifname); return i.Exit })
	p, _ := lastPeerOf(n.dev, ek)
	if !slices.Contains(p.AllowedIPs, exitPrefix) {
		t.Fatalf("exit peer %+v", p)
	}
	if ev := n.net.Events(); !slices.Equal(ev, []string{"on+wg"}) {
		t.Fatalf("SetExit before WireGuard had 0.0.0.0/0: %v", ev)
	}
	if i, _ := n.net.Get(ifname); slices.Contains(i.Routes, exitPrefix) || i.ExitMark != 0xca6c {
		t.Fatalf("iface %+v", i)
	}
	eventually(t, 3*time.Second, "status", func() bool { st := n.status(t); return st != nil && st.ExitNodeInUse == "exit1" })
	if !strings.Contains(n.logs.String(), "relnet status says where DNS queries go") {
		t.Fatal("no DNS notice (Q17)")
	}

	// exit1 is no longer offered (the ACL dropped it): normal connection.
	e.ExitNode = false
	s.set(2, e, other)
	eventually(t, 3*time.Second, "exit off", func() bool { i, _ := n.net.Get(ifname); return !i.Exit })
	if wgHasDefault(n.dev) {
		t.Fatal("0.0.0.0/0 still in WireGuard")
	}
	eventually(t, 3*time.Second, "warning", func() bool {
		st := n.status(t)
		return st != nil && st.ExitNodeInUse == "" && strings.Contains(st.Warning, "exit node exit1 is gone: using the normal connection")
	})

	// Back.
	e.ExitNode = true
	s.set(3, e, other)
	eventually(t, 3*time.Second, "exit on again", func() bool { i, _ := n.net.Get(ifname); return i.Exit })
	if ev := n.net.Events(); !slices.Equal(ev, []string{"on+wg", "off-wg", "on+wg"}) {
		t.Fatalf("events %v", ev)
	}
	eventually(t, 3*time.Second, "status", func() bool { st := n.status(t); return st.ExitNodeInUse == "exit1" && st.Warning == "" })

	// Gone from the map altogether.
	s.set(4, other)
	eventually(t, 3*time.Second, "exit off", func() bool { i, _ := n.net.Get(ifname); return !i.Exit })
	if wgHasDefault(n.dev) {
		t.Fatal("0.0.0.0/0 still in WireGuard")
	}
}

func lastPeerOf(dev *wgtest.Fake, k [32]byte) (wg.Peer, bool) {
	c, ok := dev.Last()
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

// -exit-node-strict: the exit routing is on from the start and stays on
// while the exit node is missing, so Internet goes nowhere.
func TestCL_ExitNodeStrict(t *testing.T) {
	s := newStub(t)
	n := startRT(t, s, Options{ExitNode: "100.64.0.2", ExitStrict: true})
	b, _ := mkPeer("b", "100.64.0.3")
	s.set(1, b)
	eventually(t, 3*time.Second, "exit on without exit node", func() bool { i, _ := n.net.Get(ifname); return i.Exit })
	if wgHasDefault(n.dev) {
		t.Fatal("0.0.0.0/0 on a peer")
	}
	eventually(t, 3*time.Second, "warning", func() bool {
		st := n.status(t)
		return st != nil && strings.Contains(st.Warning, "is not offered to this node") && strings.Contains(st.Warning, "no Internet")
	})
	e, ek := exitPeer("exit1", "100.64.0.2", true) // chosen by mesh IP
	s.set(2, b, e)
	eventually(t, 3*time.Second, "exit in use", func() bool { p, _ := lastPeerOf(n.dev, ek); return slices.Contains(p.AllowedIPs, exitPrefix) })
	s.set(3, b)
	eventually(t, 3*time.Second, "exit peer gone", func() bool { return !wgHasDefault(n.dev) })
	eventually(t, 3*time.Second, "warning", func() bool { return strings.Contains(n.status(t).Warning, "is gone: no Internet") })
	if i, _ := n.net.Get(ifname); !i.Exit {
		t.Fatal("strict exit routing turned off")
	}
	if ev := n.net.Events(); !slices.Equal(ev, []string{"on-wg"}) {
		t.Fatalf("events %v", ev)
	}
}

// SetExit failing (e.g. no way to keep relnet's sockets off the tunnel)
// leaves the normal connection: nothing half on.
func TestCL_ExitNodeSetExitFails(t *testing.T) {
	s := newStub(t)
	n := startRT(t, s, Options{ExitNode: "exit1"})
	n.net.mu.Lock()
	n.net.failOn = errors.New("boom")
	n.net.mu.Unlock()
	e, _ := exitPeer("exit1", "100.64.0.2", true)
	s.set(1, e)
	eventually(t, 3*time.Second, "warning", func() bool {
		st := n.status(t)
		return st != nil && strings.Contains(st.Warning, "exit node exit1 unavailable: boom")
	})
	if wgHasDefault(n.dev) {
		t.Fatal("0.0.0.0/0 left in WireGuard")
	}
	if i, _ := n.net.Get(ifname); i.Exit {
		t.Fatal("exit routing on")
	}
	if ev := n.net.Events(); len(ev) < 2 || ev[0] != "on+wg" || ev[1] != "off+wg" {
		t.Fatalf("events %v", ev)
	}
}
