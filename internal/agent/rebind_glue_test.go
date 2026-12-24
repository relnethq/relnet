package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	filterfake "relnet/internal/filter/fake"
	fwdfake "relnet/internal/fwd/fake"
	netmonfake "relnet/internal/netmon/fake"
	"relnet/internal/pathbind/pathbindtest"
	"relnet/internal/wg"
)

// M6 stream X: the macOS router's uplink and sleep warning (X2), network
// changes (X3) and the exit node without relay (X4).

// uplinkForwarder is the fake forwarder plus RefreshUplink (as macOS's).
type uplinkForwarder struct {
	*fwdfake.Forwarder
	mu    sync.Mutex
	calls int
	next  []string // answers, in order; then ""
}

func (u *uplinkForwarder) RefreshUplink(ctx context.Context) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	if len(u.next) == 0 {
		return "", nil
	}
	n := u.next[0]
	u.next = u.next[1:]
	return n, nil
}

func (u *uplinkForwarder) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

func withSleeps(t *testing.T, f func(context.Context) (string, bool, error)) {
	old := routerSleeps
	routerSleeps = f
	t.Cleanup(func() { routerSleeps = old })
}

// X2: a forwarding router re-reads its uplink every heartbeat; before
// forwarding is on, never.
func TestMAC_RouterUplinkEveryHeartbeat(t *testing.T) {
	withSleeps(t, nil)
	s := newStub(t)
	clk := fake.New(epoch)
	fw := &uplinkForwarder{Forwarder: &fwdfake.Forwarder{}, next: []string{"en7"}}
	n := newNode(t, routerOpts(s.hs.URL)).start(clk,
		withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}), withForwarder(fw))
	eventually(t, 2*time.Second, "registered", func() bool { return s.node().PublicKey != "" })
	clk.Advance(routerHeartbeat)
	time.Sleep(50 * time.Millisecond)
	if fw.count() != 0 {
		t.Fatal("uplink refreshed before forwarding was on")
	}
	s.set(1)
	eventually(t, 2*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	eventually(t, 2*time.Second, "uplink refreshed", func() bool {
		clk.Advance(routerHeartbeat)
		return fw.count() >= 1 && strings.Contains(n.logs.String(), "the uplink is now en7")
	})
	if strings.Count(n.logs.String(), "the uplink is now") != 1 {
		t.Fatalf("logs:\n%s", n.logs)
	}
}

// X2, Q17: a router warns once if the machine may sleep; a plain node
// never asks.
func TestMAC_RouterSleepWarning(t *testing.T) {
	var asked int
	var mu sync.Mutex
	withSleeps(t, func(context.Context) (string, bool, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		return "system sleep after 10 min idle", true, nil
	})
	s := newStub(t)
	n := newNode(t, routerOpts(s.hs.URL)).start(fake.New(epoch),
		withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}), withForwarder(&fwdfake.Forwarder{}))
	s.set(1)
	eventually(t, 2*time.Second, "warning", func() bool { return strings.Contains(n.logs.String(), "may sleep (system sleep after 10 min idle)") })
	_ = n.stop()

	s2 := newStub(t)
	p := newNode(t, Options{ControlURL: s2.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	s2.set(1)
	eventually(t, 2*time.Second, "running", func() bool { return strings.Contains(p.logs.String(), "is 100.64.") })
	_ = p.stop()
	mu.Lock()
	defer mu.Unlock()
	if asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
}

func withNetMon(m *netmonfake.Monitor) startOpt { return func(d *Deps) { d.NetMon = m.Watch } }

// X3: each network change (netmon) rebinds the Bind exactly once.
func TestMAC_RebindOnNetworkChange(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	s.setMap(travMap(1))
	m := &netmonfake.Monitor{}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", NoLANEndpoints: true}).start(fake.New(epoch), withNetMon(m))
	eventually(t, 2*time.Second, "watching", func() bool { return m.Running() == 1 })
	if n.paths.Rebinds() != 0 {
		t.Fatal("rebound without a change")
	}
	m.Change()
	eventually(t, 2*time.Second, "rebound", func() bool { return n.paths.Rebinds() == 1 })
	m.Change()
	eventually(t, 2*time.Second, "rebound again", func() bool { return n.paths.Rebinds() == 2 })
	time.Sleep(50 * time.Millisecond)
	if n.paths.Rebinds() != 2 {
		t.Fatalf("rebinds %d for 2 changes", n.paths.Rebinds())
	}
	if !strings.Contains(n.logs.String(), "network changed: rebinding") {
		t.Fatalf("logs:\n%s", n.logs)
	}
	_ = n.stop()
	eventually(t, 2*time.Second, "watch stopped", func() bool { return m.Running() == 0 })
}

// X3: without a Bind (kernel) a change is harmless; a monitor that cannot
// watch is logged and the agent goes on.
func TestMAC_RebindWithoutBindOrMonitor(t *testing.T) {
	s := newStub(t)
	s.set(1)
	m := &netmonfake.Monitor{}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withNetMon(m))
	eventually(t, 2*time.Second, "watching", func() bool { return m.Running() == 1 })
	m.Change()
	eventually(t, 2*time.Second, "logged", func() bool { return strings.Contains(n.logs.String(), "network changed") })

	s2 := newStub(t)
	s2.set(1)
	bad := &netmonfake.Monitor{Err: errors.New("no routing socket")}
	p := newNode(t, Options{ControlURL: s2.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withNetMon(bad))
	eventually(t, 2*time.Second, "logged", func() bool {
		return strings.Contains(p.logs.String(), "network change detection off: no routing socket")
	})
	select {
	case err := <-p.done:
		t.Fatalf("agent stopped: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
}

// X3: after a change every bypassed connection (bound to the old
// interface), the long-poll in flight included, is closed; the next
// request dials again and Bypass runs again on the new socket.
func TestMAC_BypassConnsClosedOnChange(t *testing.T) {
	var dials atomic.Int64
	bypass := func(network, address string, c syscall.RawConn) error { dials.Add(1); return nil }
	hold := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/poll" {
			select {
			case <-hold:
			case <-r.Context().Done():
			}
			return
		}
	}))
	defer srv.Close()
	defer close(hold)
	hc := bypassHTTP(&http.Client{}, bypass, newCtrlAddrs("http://127.0.0.1:1", bypass))
	defer forgetBypassHTTP(hc)
	errc := make(chan error, 1)
	go func() {
		resp, err := hc.Get(srv.URL + "/poll")
		if err == nil {
			resp.Body.Close()
		}
		errc <- err
	}()
	eventually(t, 2*time.Second, "poll dialed", func() bool { return dials.Load() == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := closeBypassConns(hc); n != 1 {
		t.Fatalf("closed %d connections", n)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("the poll on the old connection succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the poll in flight was not cut")
	}
	resp, err := hc.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if dials.Load() != 2 {
		t.Fatalf("dials %d: no new bound connection", dials.Load())
	}
	if closeBypassConns(&http.Client{}) != 0 || closeBypassConns(nil) != 0 {
		t.Fatal("a plain client has tracked connections")
	}
}

// X4 (Q22, SP12): no relay in the map but an exit node in use: pathbind
// without Relay, its socket through the Bypass hook, probe key published
// and probe peers at their virtual endpoint. Kernel: nothing changes.
func TestMAC_ExitWithoutRelay(t *testing.T) {
	pub := fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	c, ck := mkPeer("c", "100.64.0.3", "192.0.2.3:51820") // legacy
	s.set(1, withProbe(b), c)
	var udp atomic.Int64
	bypass := func(network, address string, c syscall.RawConn) error {
		if strings.HasPrefix(network, "udp") {
			udp.Add(1)
		}
		return nil
	}
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", ExitNode: "b", NoLANEndpoints: true}).start(fake.New(epoch), withBypass(bypass))
	eventually(t, 2*time.Second, "peers applied", func() bool { return n.hasPeer(bk) && n.hasPeer(ck) })
	tr := n.dataplaneConfig().Traversal
	if tr == nil || tr.Relay != nil || tr.Probe == nil || tr.Listen == nil || !tr.NoLAN || !tr.Path.DirectFirst {
		t.Fatalf("traversal %+v", tr)
	}
	pc, err := tr.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	if udp.Load() == 0 {
		t.Fatal("the WireGuard socket does not go through Bypass")
	}
	if p, _ := n.lastPeer(bk); p.Endpoint != pathbindtest.Virtual(1) {
		t.Fatalf("b endpoint %s", p.Endpoint)
	}
	if p, _ := n.lastPeer(ck); p.Endpoint.String() != "192.0.2.3:51820" {
		t.Fatalf("legacy c endpoint %s", p.Endpoint)
	}
	eventually(t, 2*time.Second, "probe key published", func() bool { return len(probePatches(s)) == 1 })
	if p := probePatches(s)[0]; p["probe_key"] != base64.StdEncoding.EncodeToString(pub[:]) {
		t.Fatalf("PATCH %v", p)
	}
	_ = n.stop()

	// Kernel WireGuard: no Bind (it marks its own socket), as in M5.
	s2 := newStub(t)
	s2.set(1, withProbe(b))
	k := newNode(t, Options{ControlURL: s2.hs.URL, AuthKey: "rla_x", ExitNode: "b", Backend: wg.BackendKernel})
	k.kernel = true
	k.start(fake.New(epoch), withBypass(bypass))
	eventually(t, 2*time.Second, "peer applied", func() bool { return k.hasPeer(bk) })
	if k.dataplaneConfig().Traversal != nil {
		t.Fatal("kernel backend got a Bind")
	}
}
