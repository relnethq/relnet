package agent

import (
	"bufio"
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
)

// M7 F4 (PROTOCOL-M7 §4.4-§4.5): return routes on a node D and the
// router's start-up check.

var officeA = netip.MustParsePrefix("10.1.0.0/24")

// startD runs a plain node (no -accept-routes) and gives it router R with
// return route 10.1.0.0/24 and a LAN-source rule for :514.
func startD(t *testing.T, extra ...cc.NetMapPeer) (*node, cc.NetMapPeer, [32]byte) {
	t.Helper()
	s := newStub(t)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	r, k := mkPeer("node_r", "100.64.0.3")
	r.AllowedIn = []cc.Rule{{Ports: []int{514}, Source: "acl", SrcLAN: []string{officeA.String()}, KeepSrc: true}}
	r.ReturnRoutes = []string{officeA.String()}
	s.set(1, append([]cc.NetMapPeer{r}, extra...)...)
	return n, r, k
}

func dRoutes(n *node) []netip.Prefix {
	i, _ := n.net.Get(ifname)
	return i.Routes
}

// Installed: in R's AllowedIPs and in the routes, whatever
// -accept-routes; the filter takes the LAN source only from R and only on
// :514 (never R's own address); status says so.
func TestSRC_ReturnRoutesInstalled(t *testing.T) {
	setConnected(t, netip.MustParsePrefix("192.168.1.0/24"))
	n, _, k := startD(t)
	eventually(t, 2*time.Second, "return route", func() bool { return slices.Contains(dRoutes(n), officeA) })
	if p, ok := n.lastPeer(k); !ok || !slices.Contains(p.AllowedIPs, officeA) {
		t.Fatalf("R's allowed IPs %v", p.AllowedIPs)
	}
	last, _ := n.filter.Last()
	want := filter.Rule{Src: netip.MustParseAddr("100.64.0.3"), SrcPrefix: officeA, Ports: []uint16{514}}
	if len(last.Rules) != 1 || last.Rules[0].Src != want.Src || last.Rules[0].SrcPrefix != want.SrcPrefix || !slices.Equal(last.Rules[0].Ports, want.Ports) {
		t.Fatalf("filter rules %+v", last.Rules)
	}
	eventually(t, 2*time.Second, "status", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.Routes != nil && slices.Equal(st.Routes.Return, []string{"10.1.0.0/24"}) && len(st.Routes.ReturnWarnings) == 0
	})
	// The log line may come just after the status file.
	eventually(t, 2*time.Second, "log line", func() bool {
		return strings.Contains(n.logs.String(), "answering LAN sources through their router: 10.1.0.0/24")
	})
}

// Never over a connected network: not installed, status warns, the
// flows fail closed (no route, not in AllowedIPs).
func TestSRC_ReturnRouteOverConnected(t *testing.T) {
	setConnected(t, netip.MustParsePrefix("10.1.0.0/16"))
	n, _, k := startD(t)
	eventually(t, 2*time.Second, "status warning", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.Routes != nil && len(st.Routes.ReturnWarnings) == 1 && strings.HasPrefix(st.Routes.ReturnWarnings[0], "10.1.0.0/24: not installed")
	})
	if slices.Contains(dRoutes(n), officeA) {
		t.Fatal("return route over a connected network")
	}
	if p, _ := n.lastPeer(k); slices.Contains(p.AllowedIPs, officeA) {
		t.Fatal("return route in R's allowed IPs")
	}
}

// Q33: two peers with the same return prefix: none is installed.
func TestSRC_ReturnRouteTwoPeers(t *testing.T) {
	setConnected(t)
	other, k2 := mkPeer("node_r2", "100.64.0.4")
	other.AllowedIn = []cc.Rule{{Ports: []int{514}, Source: "acl", SrcLAN: []string{officeA.String()}}}
	other.ReturnRoutes = []string{officeA.String()}
	n, _, k := startD(t, other)
	eventually(t, 2*time.Second, "status warnings", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.Routes != nil && len(st.Routes.ReturnWarnings) == 2
	})
	if slices.Contains(dRoutes(n), officeA) {
		t.Fatal("contested return route installed")
	}
	for _, key := range [][32]byte{k, k2} {
		if p, _ := n.lastPeer(key); slices.Contains(p.AllowedIPs, officeA) {
			t.Fatal("contested return route in allowed IPs")
		}
	}
}

func TestSRC_ReturnStatusAndLog(t *testing.T) {
	p := netip.MustParsePrefix
	r, w, s := returnStatus([]netip.Prefix{p("10.1.0.0/24")}, []netip.Prefix{p("10.9.0.0/16")}, []netip.Prefix{p("10.2.0.0/24")})
	if !slices.Equal(r, []string{"10.1.0.0/24"}) || len(w) != 1 || !strings.HasPrefix(w[0], "10.9.0.0/16: not installed") || !slices.Equal(s, []string{"10.2.0.0/24"}) {
		t.Fatalf("%q %q %q", r, w, s)
	}
	if returnLog(nil, nil) != "" {
		t.Fatal("log line without return routes")
	}
}

func TestSRC_ParseProcRoute(t *testing.T) {
	const table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t0000020A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"eth0\t00000000\t0100020A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
	gw, ok := parseProcRoute(bufio.NewScanner(strings.NewReader(table)))
	if !ok || gw != netip.MustParseAddr("10.2.0.1") {
		t.Fatalf("%v %v", gw, ok)
	}
	if _, ok := parseProcRoute(bufio.NewScanner(strings.NewReader(strings.Split(table, "\n")[1] + "\n"))); ok {
		t.Fatal("a route without gateway taken as default")
	}
}

// The router keeping the source checks its LAN gateway once at start and
// only logs; a gateway outside its routes is not probed.
func TestSRC_ReturnCheckAtStart(t *testing.T) {
	for _, c := range []struct {
		name  string
		gw    string
		ok    bool
		probe bool
		log   string
	}{
		{"missing route", "10.20.0.1", false, true, "warning: the LAN gateway 10.20.0.1 does not answer"},
		{"route in place", "10.20.0.1", true, true, "answers 100.64.0.1 through this node"},
		{"gateway elsewhere", "192.0.2.1", true, false, "relnet routes check-return <a LAN host>"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var probes atomic.Int32
			oldCheck, oldGW := checkReturn, defaultGateway4
			t.Cleanup(func() { checkReturn, defaultGateway4 = oldCheck, oldGW })
			checkReturn = func(ctx context.Context, from, to netip.Addr) (bool, error) {
				probes.Add(1)
				return c.ok, nil
			}
			defaultGateway4 = func() (netip.Addr, bool) { return netip.MustParseAddr(c.gw), true }
			o := routerOpts("")
			o.SNAT = false
			n, s, fw := startRouter(t, o)
			s.set(1, dstPeer())
			forwardingOn(t, fw)
			eventually(t, 2*time.Second, "log", func() bool { return strings.Contains(n.logs.String(), c.log) })
			s.set(2, dstPeer())
			time.Sleep(50 * time.Millisecond)
			if want := map[bool]int32{true: 1, false: 0}[c.probe]; probes.Load() != want {
				t.Fatalf("%d probes, want %d", probes.Load(), want)
			}
		})
	}
	// With SNAT: no check at all.
	var probes atomic.Int32
	oldCheck := checkReturn
	t.Cleanup(func() { checkReturn = oldCheck })
	checkReturn = func(context.Context, netip.Addr, netip.Addr) (bool, error) { probes.Add(1); return true, nil }
	_, s, fw := startRouter(t, routerOpts(""))
	s.set(1, dstPeer())
	forwardingOn(t, fw)
	time.Sleep(50 * time.Millisecond)
	if probes.Load() != 0 {
		t.Fatal("checked a router that masquerades")
	}
}
