package agent

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	netfake "relnet/internal/netcfg/fake"
	"relnet/internal/wg/wgtest"
)

// M6 stream V2/V3: ipv6OnMap against the stub control.

const v6Prefix = "fd8a:1b2c:3d4e:7::/64"

func v6Of(ip4 string) string {
	a, b := netip.MustParsePrefix(v6Prefix).Addr().As16(), netip.MustParseAddr(ip4).As4()
	copy(a[12:], b[:])
	return netip.AddrFrom16(a).String()
}

// set6 publishes a map with IPv6 on (self has its address) or off.
func (s *stub) set6(version int64, on bool, peers ...cc.NetMapPeer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := &cc.NetMap{
		Version: version,
		Network: cc.Network{ID: "net_x", Name: "x", CIDR: "100.64.0.0/10", Policy: "open",
			IPv6: &cc.NetworkIPv6{Enabled: on}},
		Policy: "open",
		Self:   cc.Peer{ID: "node_self", Name: "self", IP: stubSelfIP, PublicKey: s.pub},
		Peers:  peers,
	}
	if on {
		p, a := v6Prefix, v6Of(stubSelfIP)
		m.Network.IPv6.Prefix, m.Self.IP6 = &p, &a
	}
	s.m = m
	close(s.changed)
	s.changed = make(chan struct{})
}

func peer6(name, ip string) (cc.NetMapPeer, [32]byte) {
	p, k := mkPeer(name, ip)
	a := v6Of(ip)
	p.IP6 = &a
	p.AllowedIPs = append(p.AllowedIPs, a+"/128")
	return p, k
}

type v6Node struct {
	dev    *wgtest.Fake
	net    *exitNet
	filter filter.Filter
	logs   *logBuf
}

func setConnected6(t *testing.T, p ...netip.Prefix) {
	old := ConnectedNetworks6
	ConnectedNetworks6 = func(string) []netip.Prefix { return p }
	t.Cleanup(func() { ConnectedNetworks6 = old })
}

func startV6(t *testing.T, s *stub, o Options, f filter.Filter) *v6Node {
	t.Helper()
	o.ControlURL, o.AuthKey = s.hs.URL, "rla_x"
	o.StateDir = filepath.Join(t.TempDir(), "state")
	dev := &wgtest.Fake{}
	n := &v6Node{dev: dev, net: &exitNet{Configurator: &netfake.Configurator{}, dev: dev}, filter: f, logs: &logBuf{}}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(n.logs.String())
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	d := Deps{
		Client: &cc.Client{BaseURL: o.ControlURL},
		NewDataplane: func(ctx context.Context, c DataplaneConfig) (*Dataplane, error) {
			return &Dataplane{Dev: dev, Net: n.net, Filter: f, Ifname: ifname}, nil
		},
		Clock: fake.New(epoch),
		Logf:  n.logs.logf,
	}
	go func() { done <- Run(ctx, o, d) }()
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("agent did not stop")
			}
		})
	})
	eventually(t, 3*time.Second, "registered", func() bool { return s.node().PublicKey != "" })
	return n
}

func (n *v6Node) iface() netfake.Iface { i, _ := n.net.Get(ifname); return i }

// On: filter learns the IPv6 self before the address goes on; the peer's
// /128 is in WireGuard and in the routes. Off: address removed, then the
// filter forgets it; the peer is IPv4 only again.
func TestV6_AgentAddressLifecycle(t *testing.T) {
	setConnected6(t)
	s := newStub(t)
	f := &filterfake.Filter{}
	n := startV6(t, s, Options{}, f)
	self6 := netip.MustParsePrefix(v6Of(stubSelfIP) + "/128")
	p, pk := peer6("b", "100.64.0.2")
	s.set6(1, true, p)
	eventually(t, 3*time.Second, "address on", func() bool { return n.iface().Addr6 == self6 })
	c, _ := n.dev.Last()
	if len(c.Peers) != 1 || c.Peers[0].PublicKey != pk || !slices.Equal(c.Peers[0].AllowedIPs, pfxs("100.64.0.2/32", v6Of("100.64.0.2")+"/128")) {
		t.Fatalf("wireguard %+v", c.Peers)
	}
	if r := n.iface().Routes; !slices.Contains(r, netip.MustParsePrefix(v6Of("100.64.0.2")+"/128")) {
		t.Fatalf("routes %v", r)
	}
	calls := f.Calls()
	last := calls[len(calls)-1]
	if last.Self6.V6 != self6.Addr() || !slices.ContainsFunc(last.Rules, func(r filter.Rule) bool { return r.Src == netip.MustParseAddr(v6Of("100.64.0.2")) }) {
		t.Fatalf("filter %+v", last)
	}
	if log := n.net.Log(); !slices.Contains(log, "addr6 "+ifname) {
		t.Fatalf("log %q", log)
	}

	pOff, _ := mkPeer("b", "100.64.0.2")
	pOff.PublicKey = p.PublicKey
	s.set6(2, false, pOff)
	eventually(t, 3*time.Second, "address off", func() bool { return !n.iface().Addr6.IsValid() })
	eventually(t, 3*time.Second, "filter forgot", func() bool {
		cs := f.Calls()
		return !cs[len(cs)-1].Self6.V6.IsValid()
	})
	c, _ = n.dev.Last()
	if !slices.Equal(c.Peers[0].AllowedIPs, pfxs("100.64.0.2/32")) {
		t.Fatalf("wireguard after off %+v", c.Peers)
	}
}

// A network without IPv6: SetAddr6 and SetSelf never called, nothing
// IPv6 anywhere.
func TestV6_AgentOffTouchesNothing(t *testing.T) {
	setConnected6(t)
	s := newStub(t)
	f := &filterfake.Filter{}
	n := startV6(t, s, Options{}, f)
	p, _ := mkPeer("b", "100.64.0.2")
	s.set6(1, false, p)
	eventually(t, 3*time.Second, "map applied", func() bool { _, ok := n.dev.Last(); return ok })
	time.Sleep(50 * time.Millisecond)
	for _, l := range n.net.Log() {
		if strings.HasPrefix(l, "addr6") || strings.HasPrefix(l, "exit") {
			t.Fatalf("netcfg %q", n.net.Log())
		}
	}
	for _, c := range f.Calls() {
		if c.Self6.V6.IsValid() || slices.ContainsFunc(c.Rules, func(r filter.Rule) bool { return r.Src.Is6() }) {
			t.Fatalf("filter %+v", c)
		}
	}
}

// nonDual is a filter without IPv6 support.
type nonDual struct{ inner *filterfake.Filter }

func (n nonDual) Set(self netip.Addr, rules []filter.Rule) error { return n.inner.Set(self, rules) }
func (n nonDual) Close() error                                   { return nil }

// A filter without IPv6: no address on the interface (fail closed).
func TestV6_AgentFilterWithoutIPv6(t *testing.T) {
	setConnected6(t)
	s := newStub(t)
	n := startV6(t, s, Options{}, nonDual{&filterfake.Filter{}})
	p, _ := peer6("b", "100.64.0.2")
	s.set6(1, true, p)
	eventually(t, 3*time.Second, "warned", func() bool { return strings.Contains(n.logs.String(), "no IPv6 support") })
	if n.iface().Addr6.IsValid() {
		t.Fatal("IPv6 address without an IPv6 filter")
	}
}

// The mesh /64 over a network of this machine: warned in the log.
func TestV6_AgentWarnsOverlap(t *testing.T) {
	setConnected6(t, netip.MustParsePrefix("fd8a:1b2c:3d4e::/48"))
	s := newStub(t)
	n := startV6(t, s, Options{}, &filterfake.Filter{})
	p, _ := peer6("b", "100.64.0.2")
	s.set6(1, true, p)
	eventually(t, 3*time.Second, "warned", func() bool { return strings.Contains(n.logs.String(), "overlaps a network of this machine") })
}

// Exit node with exit_node_v6: ::/0 on the exit peer, then SetExitWith
// V6; an exit without IPv6 keeps IPv6 Internet blocked.
func TestV6_AgentExitV6(t *testing.T) {
	setConnected6(t)
	s := newStub(t)
	n := startV6(t, s, Options{ExitNode: "exit1"}, &filterfake.Filter{})
	e, ek := peer6("exit1", "100.64.0.2")
	e.ExitNode, e.ExitNodeV6 = true, true
	s.set6(1, true, e)
	eventually(t, 3*time.Second, "exit v6", func() bool { i := n.iface(); return i.Exit && i.ExitV6 })
	c, _ := n.dev.Last()
	if c.Peers[0].PublicKey != ek || !slices.Contains(c.Peers[0].AllowedIPs, exitPrefix6) || slices.Contains(n.iface().Routes, exitPrefix6) {
		t.Fatalf("wireguard %+v routes %v", c.Peers, n.iface().Routes)
	}
	// The exit stops carrying IPv6: back to blocked, IPv4 exit stays.
	e.ExitNodeV6 = false
	s.set6(2, true, e)
	eventually(t, 3*time.Second, "exit v4 only", func() bool { i := n.iface(); return i.Exit && !i.ExitV6 })
	c, _ = n.dev.Last()
	if slices.Contains(c.Peers[0].AllowedIPs, exitPrefix6) {
		t.Fatalf("::/0 kept %+v", c.Peers)
	}
	// Exit gone: SetExit(off) by routesOnMap; nothing IPv6 left.
	s.set6(3, true)
	eventually(t, 3*time.Second, "exit off", func() bool { i := n.iface(); return !i.Exit && !i.ExitV6 })
}
