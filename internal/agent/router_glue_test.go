package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
	fwdfake "relnet/internal/fwd/fake"
)

// events is a shared, ordered log of what the filter and the forwarder did.
type events struct {
	mu  sync.Mutex
	log []string
}

func (e *events) add(s string) { e.mu.Lock(); e.log = append(e.log, s); e.mu.Unlock() }
func (e *events) get() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.log)
}

// routerFilter is the fake filter plus filter.Router, logging both.
type routerFilter struct {
	*filterfake.Filter
	ev     *events
	fwdErr error
	mu     sync.Mutex
	cfgs   []filter.ForwardConfig
}

func (f *routerFilter) Set(self netip.Addr, rules []filter.Rule) error {
	f.ev.add("filter set")
	return f.Filter.Set(self, rules)
}

func (f *routerFilter) SetForward(c filter.ForwardConfig) error {
	f.ev.add("filter forward " + map[bool]string{true: "on", false: "off"}[c.On])
	f.mu.Lock()
	f.cfgs = append(f.cfgs, c)
	f.mu.Unlock()
	return f.fwdErr
}

// withRouterFilter swaps the dataplane's filter for f.
func withRouterFilter(f filter.Filter) startOpt {
	return func(d *Deps) {
		orig := d.NewDataplane
		d.NewDataplane = func(ctx context.Context, c DataplaneConfig) (*Dataplane, error) {
			dp, err := orig(ctx, c)
			if dp != nil {
				dp.Filter = f
			}
			return dp, err
		}
	}
}

type loggingForwarder struct {
	*fwdfake.Forwarder
	ev *events
}

func (l *loggingForwarder) Down(ctx context.Context) error {
	l.ev.add("forwarder down")
	return l.Forwarder.Down(ctx)
}

func newLoggingForwarder(ev *events) *loggingForwarder {
	f := &loggingForwarder{Forwarder: &fwdfake.Forwarder{}, ev: ev}
	f.OnUp = func() { ev.add("forwarder up") }
	return f
}

func routerOpts(url string) Options {
	return Options{ControlURL: url, AuthKey: "rla_x", SNAT: true,
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.7/24"), netip.MustParsePrefix("10.30.0.0/16")}}
}

// The order of PROTOCOL-M5 §3.4: router mode in the filter, rules, then
// forwarding; at stop forwarding off, then the filter's router mode.
func TestFWRouterOrder(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	f := &routerFilter{Filter: &filterfake.Filter{}, ev: ev}
	fw := newLoggingForwarder(ev)
	n := newNode(t, routerOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(f), withForwarder(fw))
	eventually(t, 2*time.Second, "registered", func() bool { return s.node().PublicKey != "" })
	if got := ev.get(); slices.Contains(got, "forwarder up") {
		t.Fatalf("forwarding on before any map: %q", got)
	}
	b, _ := mkPeer("node_b", "100.64.0.2")
	b.AllowedIn = []cc.Rule{{Ports: []int{5432}, Source: "acl", Dst: []string{"10.20.0.5/32"}}}
	s.set(1, b)
	eventually(t, 2*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	if on, snat, ifn := fw.State(); !on || !snat || ifn != ifname {
		t.Fatalf("forwarder %v %v %q", on, snat, ifn)
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	want := []string{"filter forward on", "filter set", "forwarder up", "forwarder down", "filter forward off"}
	if got := ev.get(); !slices.Equal(got, want) {
		t.Fatalf("order:\n%q\nwant\n%q", got, want)
	}
	if on, _, _ := fw.State(); on {
		t.Fatal("forwarding still on after stop")
	}
	// What the agent announced: canonical, deduplicated, with capabilities.
	var reg cc.RegisterRequest
	if err := json.Unmarshal([]byte(s.registers[0]), &reg); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reg.AdvertisedRoutes, []string{"10.20.0.0/24", "10.30.0.0/16"}) || !slices.Equal(reg.Capabilities[:len(Capabilities)], Capabilities) || !slices.Contains(reg.Capabilities, "lan_src6") {
		t.Fatalf("register %+v", reg)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// Audit 1.5: the filter gets what the router offers (its routes, no
	// Internet) and excludes the control like an exit.
	c := f.cfgs[0]
	if !c.On || c.AllowLAN || c.Exit || !slices.Equal(c.Exclude, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}) ||
		!slices.Equal(c.Routes, []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.0/16")}) {
		t.Fatalf("forward config %+v", c)
	}
}

// An exit node excludes the control's address and passes AllowLAN.
func TestFWRouterExitConfig(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	f := &routerFilter{Filter: &filterfake.Filter{}, ev: ev}
	o := Options{ControlURL: s.hs.URL, AuthKey: "rla_x", AdvertiseExit: true, ExitNodeAllowLAN: true}
	n := newNode(t, o).start(fake.New(epoch), withRouterFilter(f), withForwarder(newLoggingForwarder(ev)))
	s.set(1)
	eventually(t, 2*time.Second, "forwarding on", func() bool { return slices.Contains(ev.get(), "forwarder up") })
	f.mu.Lock()
	c := f.cfgs[0]
	f.mu.Unlock()
	if !c.On || !c.AllowLAN || !c.Exit || len(c.Routes) != 0 || !slices.Equal(c.Exclude, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}) {
		t.Fatalf("forward config %+v", c)
	}
	var reg cc.RegisterRequest
	_ = json.Unmarshal([]byte(s.registers[0]), &reg)
	if !slices.Equal(reg.AdvertisedRoutes, []string{"0.0.0.0/0"}) {
		t.Fatalf("advertised %q", reg.AdvertisedRoutes)
	}
	if !strings.Contains(n.logs.String(), "forwarding on") || !strings.Contains(n.logs.String(), "SNAT") {
		t.Fatalf("logs:\n%s", n.logs)
	}
}

// A node that advertises nothing never touches forwarding (and tells the
// control so with an empty list).
func TestFWRouterNotARouter(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	f := &routerFilter{Filter: &filterfake.Filter{}, ev: ev}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withRouterFilter(f), withForwarder(newLoggingForwarder(ev)))
	s.set(1)
	eventually(t, 2*time.Second, "filter set", func() bool { return slices.Contains(ev.get(), "filter set") })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if got := ev.get(); slices.ContainsFunc(got, func(e string) bool { return !strings.HasPrefix(e, "filter set") }) {
		t.Fatalf("a plain node did %q", got)
	}
	if !strings.Contains(s.registers[0], `"advertised_routes":[]`) && strings.Contains(s.registers[0], "advertised_routes") {
		t.Fatalf("register %s", s.registers[0])
	}
}

// The filter cannot become a router: the agent stops, forwarding never on.
func TestFWRouterFilterFailureStops(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	f := &routerFilter{Filter: &filterfake.Filter{}, ev: ev, fwdErr: errors.New("nft: boom")}
	fw := newLoggingForwarder(ev)
	n := newNode(t, routerOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(f), withForwarder(fw))
	s.set(1)
	err := n.wait(5 * time.Second)
	if err == nil || !strings.Contains(err.Error(), "subnet router") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Run: %v", err)
	}
	if slices.Contains(ev.get(), "forwarder up") {
		t.Fatal("forwarding on after the filter failed")
	}
}

// The OS forwarder only exists on Linux and macOS (M6, beta); elsewhere a
// router does not start.
func TestFWRouterOnlyLinuxAndMac(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		t.Skip("the OS forwarder would really run sysctl/pfctl here")
	}
	s := newStub(t)
	n := newNode(t, routerOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}))
	s.set(1)
	if err := n.wait(5 * time.Second); err == nil || !strings.Contains(err.Error(), "only Linux") {
		t.Fatalf("Run: %v", err)
	}
}

// Forwarder.Up fails (no nft, say): logged once, nothing forwarded, the node
// keeps running and the next map retries.
func TestFWRouterUpFailureRetried(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	fw := newLoggingForwarder(ev)
	fw.Err = errors.New("masquerade needs nftables")
	n := newNode(t, routerOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}), withForwarder(fw))
	s.set(1)
	eventually(t, 2*time.Second, "up tried", func() bool { return slices.Contains(ev.get(), "forwarder up") })
	s.set(2)
	eventually(t, 2*time.Second, "up retried", func() bool { return len(fw.Log()) >= 2 })
	if c := strings.Count(n.logs.String(), "forwarding stays off"); c != 1 {
		t.Fatalf("error logged %d times:\n%s", c, n.logs)
	}
	fw.Forwarder.Err = nil
	s.set(3)
	eventually(t, 2*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if on, _, _ := fw.State(); on {
		t.Fatal("forwarding on after stop")
	}
}

// The heartbeat keeps last_seen_at fresh every 10 s and reports approvals.
func TestFWRouterHeartbeat(t *testing.T) {
	s := newStub(t)
	var calls atomic.Int32
	s.handle("GET /v1/self", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		node := s.node()
		node.Routes = cc.NodeRoutes{Advertised: []string{"10.20.0.0/24", "10.30.0.0/16"}, Approved: []string{"10.20.0.0/24"}, Primary: []string{"10.20.0.0/24"}}
		_ = json.NewEncoder(w).Encode(node)
	})
	clk := fake.New(epoch)
	ev := &events{}
	n := newNode(t, routerOpts(s.hs.URL)).start(clk, withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}), withForwarder(newLoggingForwarder(ev)))
	s.set(1)
	eventually(t, 2*time.Second, "first heartbeat", func() bool { return calls.Load() >= 1 })
	eventually(t, 2*time.Second, "approval logged", func() bool {
		return strings.Contains(n.logs.String(), "approved [10.20.0.0/24], primary [10.20.0.0/24], waiting for approval [10.30.0.0/16]")
	})
	before := calls.Load()
	for i := 0; i < 3; i++ {
		want := before + int32(i) + 1
		// The request is counted before the loop sets its next timer: an
		// Advance in between is lost, so advance until it beats.
		eventually(t, 2*time.Second, "heartbeat", func() bool {
			if calls.Load() >= want {
				return true
			}
			clk.Advance(routerHeartbeat)
			return false
		})
	}
	if c := strings.Count(n.logs.String(), "approved ["); c != 1 {
		t.Fatalf("unchanged approvals logged %d times", c)
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // a request already on its way when it stopped
	after := calls.Load()
	clk.Advance(time.Minute)
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != after {
		t.Fatal("heartbeat after stop")
	}
}

func TestFWAdvertisedRoutes(t *testing.T) {
	a := &agent{o: Options{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.9/24"), netip.MustParsePrefix("10.20.0.0/24")}, AdvertiseExit: true}}
	if got := a.advertisedRoutes(); !slices.Equal(got, []string{"10.20.0.0/24", "0.0.0.0/0"}) {
		t.Fatal(got)
	}
	if got := (&agent{}).advertisedRoutes(); got == nil || len(got) != 0 {
		t.Fatalf("%#v", got)
	}
}
