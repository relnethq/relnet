//go:build m5red

package agent

// M5 contract tests of the agent written at F0, red until
// streams F and C land. go test -tags m5red ./internal/agent -run 'TestM5Red_<F|C>_'.

import (
	"context"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	execfake "relnet/internal/execx/fake"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	fwdfake "relnet/internal/fwd/fake"
	"relnet/internal/netcfg"
	"relnet/internal/sockopt"
	"relnet/internal/wg"
)

// ---- F: subnet router ----

// A node with -advertise-routes runs: the control has its routes, the
// forward rules are in the filter before forwarding goes on, and stopping
// turns forwarding off.
func TestM5Red_F_RouterStart(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: c.authKey("lab", cc.AuthKeyCreate{Tags: []string{"router"}}),
		Name: "router", AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, SNAT: true})
	filterCalls := -1
	fw := &fwdfake.Forwarder{}
	fw.OnUp = func() { filterCalls = len(n.filter.Calls()) }
	n.start(c.clk, withForwarder(fw))
	eventually(t, 5*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	if filterCalls < 1 {
		t.Fatalf("forwarding turned on before the filter was set (%d Set calls)", filterCalls)
	}
	if on, snat, ifn := fw.State(); !on || !snat || ifn != ifname {
		t.Fatalf("forwarder %v %v %q", on, snat, ifn)
	}
	nodes := c.nodes("lab")
	if len(nodes) != 1 || !slices.Equal(nodes[0].Routes.Advertised, []string{"10.20.0.0/24"}) ||
		!slices.Equal(nodes[0].Capabilities, []string{"routes"}) {
		t.Fatalf("control sees %+v", nodes)
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if on, _, _ := fw.State(); on {
		t.Fatal("forwarding still on after stop")
	}
}

// fwd (Linux): Up saves ip_forward and sets it, masquerade with snat; Down
// restores the saved value.
func TestM5Red_F_Forwarder(t *testing.T) {
	x := &execfake.Runner{Responses: map[string]execfake.Response{"sysctl -n net.ipv4.ip_forward": {Out: []byte("1\n")}}}
	f := fwd.New(x)
	ctx := context.Background()
	if err := f.Up(ctx, "relnet0", true); err != nil {
		t.Fatal(err)
	}
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	var argv []string
	for _, c := range x.Calls() {
		argv = append(argv, c.Argv())
	}
	joined := strings.Join(argv, "\n")
	if !strings.Contains(joined, "ip_forward") || !strings.Contains(joined, "masquerade") {
		t.Fatalf("calls:\n%s", joined)
	}
}

// ---- C: client of routes and exit nodes ----

// translate keeps a peer's routes (only with AcceptRoutes) and turns
// Rule.dst into filter rules with Dst.
func TestM5Red_C_TranslateRoutes(t *testing.T) {
	m := baseMap(peer(2, "100.64.0.2", []cc.Rule{{Ports: []int{5432}, Dst: []string{"10.20.0.5/32"}}}, none, func(p *cc.NetMapPeer) {
		p.Routes = []string{"10.30.0.0/24"}
		p.AllowedIPs = []string{"100.64.0.2/32", "10.30.0.0/24"}
	}))
	id := tid
	id.AcceptRoutes = true
	d, err := translate(m, id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(d.Routes, netip.MustParsePrefix("10.30.0.0/24")) {
		t.Fatalf("routes %v", d.Routes)
	}
	want := filter.Rule{Src: netip.MustParseAddr("100.64.0.2"), Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.20.0.5/32")}
	if !slices.ContainsFunc(d.Rules, func(r filter.Rule) bool {
		return r.Src == want.Src && r.Dst == want.Dst && slices.Equal(r.Ports, want.Ports)
	}) {
		t.Fatalf("rules %+v", d.Rules)
	}
	var wp wg.Peer
	for _, p := range d.Config.Peers {
		if p.PublicKey == key(2) {
			wp = p
		}
	}
	if !slices.Contains(wp.AllowedIPs, netip.MustParsePrefix("10.30.0.0/24")) {
		t.Fatalf("wg peer %+v", wp)
	}
	id.AcceptRoutes = false
	if d, err := translate(m, id, now, firstEP); err != nil || slices.Contains(d.Routes, netip.MustParsePrefix("10.30.0.0/24")) {
		t.Fatalf("without AcceptRoutes: %v %v", d, err)
	}
}

// netcfg (Linux, macOS): SetExit installs policy routing keyed by the mark and off
// removes it.
func TestM5Red_C_SetExit(t *testing.T) {
	x := &execfake.Runner{}
	c := netcfg.New(x)
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip(runtime.GOOS)
	}
	ctx := context.Background()
	if err := c.SetExit(ctx, "relnet0", true, netcfg.ExitMark); err != nil {
		t.Fatal(err)
	}
	if err := c.SetExit(ctx, "relnet0", false, netcfg.ExitMark); err != nil {
		t.Fatal(err)
	}
	if len(x.Calls()) == 0 {
		t.Fatal("SetExit ran nothing")
	}
}

// sockopt: this OS has a Bypass.
func TestM5Red_C_Bypass(t *testing.T) {
	var b sockopt.Bypass = sockopt.New(netcfg.ExitMark)
	if b == nil {
		t.Fatalf("no bypass on %s", runtime.GOOS)
	}
}
