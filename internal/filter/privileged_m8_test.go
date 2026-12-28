//go:build privileged && linux

package filter_test

// SP6 as a test (PROTOCOL-M8 §7, §8.5-§8.6): relnet's own
// code for site-to-site, the real source and LAN → mesh with IPv6, on a
// real kernel with both backends; the userspace one with the real engine on
// its TUN (the spike did not cover it):
//
//	scripts/dev-linux.sh go test -tags privileged -run TestPrivilegedM8 -v ./internal/filter/
//
// The topology is TestPrivilegedM7's with IPv6 next to IPv4. me has no IPv6
// default route (an office with unique local addresses only, H30) until the
// exit part, at the end:
//
//	lana (fd10:a::7) ─ r1 …:6440:1 ═╗                  ┌─ lanb (fd10:b::5, 10.2.0.5: 443, 22)
//	                                 ╠═ me …:6440:2 ─┤
//	evil …:6440:42 ═════════════════╝                  └─ inet (2a00:1::10: 80)
//
// Negative test per path: wrong port, wrong direction, a spoofed source,
// mesh → mesh, revocation of an open flow, and (4via6) another site, the
// router itself and a LAN host that enters the translator.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/via"
	"relnet/internal/wg"
)

const (
	m8net    = "fd8a:1b2c:3d4e:7::6440:"
	m8r1     = m8net + "1"
	m8me     = m8net + "2"
	m8evil   = m8net + "42"
	m8a1     = "fd10:a::7"
	m8b1     = "fd10:b::5"
	m8inet   = "2a00:1::10"
	m8fwdKey = "net.ipv6.conf.all.forwarding"
)

// m8topology adds IPv6 to m7topology.
func m8topology(t *testing.T, x execx.Runner) *m7lab {
	l := m7topology(t, x)
	for _, n := range []string{"", "r1", "lana", "evil", "lanb", "inet"} {
		for _, k := range []string{"all.disable_ipv6=0", "default.disable_ipv6=0", "all.accept_dad=0", "default.accept_dad=0"} {
			if n == "" {
				l.run("sysctl", "-qw", "net.ipv6.conf."+k)
			} else {
				l.ns(n, "sysctl", "-qw", "net.ipv6.conf."+k)
			}
		}
	}
	l.run("ip", "-6", "addr", "add", "fd10:b::1/64", "dev", "fws-lb", "nodad")
	l.run("ip", "-6", "addr", "add", "2a00:1::1/64", "dev", "fws-in", "nodad")
	addr := func(ns, a, dev string) { l.ns(ns, "ip", "-6", "addr", "add", a, "dev", dev, "nodad") }
	addr("lanb", m8b1+"/64", "eth0")
	addr("inet", m8inet+"/64", "eth0")
	addr("r1", "fd10:a::1/64", "lan0")
	addr("lana", m8a1+"/64", "eth0")
	addr("evil", m8a1+"/128", "lo") // a spoofed office A address
	l.ns("r1", "sysctl", "-qw", m8fwdKey+"=1")
	l.ns("lana", "ip", "-6", "route", "add", "default", "via", "fd10:a::1")
	l.ns("lanb", "ip", "-6", "route", "add", "default", "via", "fd10:b::1")
	l.ns("inet", "ip", "-6", "route", "add", "default", "via", "2a00:1::1")
	l.serve("lana", "["+m8a1+"]:443", "["+m8a1+"]:22")
	l.serve("lanb", "["+m8b1+"]:443", "["+m8b1+"]:22")
	l.serve("inet", "["+m8inet+"]:80")
	return l
}

// translator is the router's relnet-via as the agent opens it.
type translator struct {
	l   *m7lab
	dev via.Device
}

func openTranslator(l *m7lab, c via.Config) *translator {
	l.t.Helper()
	dev, err := via.Open(context.Background(), l.x, via.DeviceConfig{Config: c, Mesh4: netip.MustParsePrefix("100.64.0.0/10")})
	if err != nil {
		l.t.Fatal(err)
	}
	return &translator{l: l, dev: dev}
}

// translated counts the packets it let through.
func (tr *translator) translated() uint64 { return tr.dev.Counts()["ok"] }

func (tr *translator) close() {
	if err := tr.dev.Close(context.Background()); err != nil {
		tr.l.t.Errorf("closing the translator: %v", err)
	}
}

func m8state(t *testing.T, x execx.Runner) string {
	out, _ := x.Run(context.Background(), "sysctl", "-n", m8fwdKey)
	return routerState(t, x) + string(out)
}

func TestPrivilegedM8(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	x := execx.New()
	ctx := context.Background()
	if ok, err := wg.KernelAvailable(ctx, x); !ok {
		t.Skipf("kernel WireGuard (peer ends) unavailable: %v", err)
	}
	// This netns inherits forwarding on or off; off proves who turns it on.
	if _, err := x.Run(ctx, "sysctl", "-qw", m8fwdKey+"=0"); err != nil {
		t.Skipf("no IPv6 here: %v", err)
	}
	for i, backend := range []string{"kernel", "userspace"} {
		t.Run(backend, func(t *testing.T) { testPrivilegedM8(t, x, backend, 51920+i) })
	}
}

func testPrivilegedM8(t *testing.T, x execx.Runner, backend string, port int) {
	ctx := context.Background()
	before := m8state(t, x)
	l := m8topology(t, x)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	priv, mePub, _ := genKey(t)
	var r routerEnd
	if backend == "kernel" {
		dev, name, err := wg.NewKernel(ctx, x, "relnetm8k", t.Logf)
		must(err)
		f, cleanup, err := filter.NewNFT(ctx, x, name, nil)
		must(err)
		r = routerEnd{dev, f, name, func() { _ = dev.Close(); _ = cleanup() }}
	} else {
		tdev, name, err := wg.OpenTUN("relnetm8u", 1280)
		must(err)
		ft, f := filter.Wrap(tdev, nil)
		dev, err := wg.NewUserspace(ft, t.Logf)
		must(err)
		r = routerEnd{dev, f, name, func() { _ = dev.Close() }}
	}
	closed := false
	closeRouter := func() {
		if !closed {
			closed = true
			r.close()
		}
	}
	t.Cleanup(closeRouter)

	pfx, ip := netip.MustParsePrefix, netip.MustParseAddr
	officeA, officeB := pfx("fd10:a::/64"), pfx("fd10:b::/64")
	via64, mesh64 := pfx("fd8a:1b2c:3d4e:ffff::/64"), pfx("fd8a:1b2c:3d4e:7::/64")
	site8 := via.SitePrefix(via64, 8)
	viaOf := func(site uint32, a string) string { return via.Addr(via64, site, ip(a)).String() }
	r1IP, evilIP, meIP := ip(m8r1), ip(m8evil), ip(m8me)

	// The peers: kernel WireGuard (M7's helper), with IPv6 on top.
	peer := func(ns, ip4, ep, ip6 string, routes ...string) [32]byte {
		pub := l.wgPeer(ns, ip4, mePub, fmt.Sprintf("%s:%d", ep, port), []string{"100.64.0.2/32"})
		l.ns(ns, "wg", "set", "wgs0", "peer", mePub, "allowed-ips", "100.64.0.2/32,::/0")
		l.ns(ns, "ip", "-6", "addr", "add", ip6+"/128", "dev", "wgs0", "nodad")
		for _, p := range append(routes, m8me+"/128", via64.String()) {
			l.ns(ns, "ip", "-6", "route", "add", p, "dev", "wgs0")
		}
		b, _ := base64.StdEncoding.DecodeString(pub)
		return [32]byte(b)
	}
	r1Key := peer("r1", "100.64.0.1", "198.51.100.2", m8r1, "fd10:b::/64", m8evil+"/128", "2a00:1::/64")
	evilKey := peer("evil", "100.64.0.66", "198.51.101.2", m8evil, "fd10:b::/64", m8r1+"/128")
	host := func(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }
	must(r.dev.Apply(wg.Config{PrivateKey: priv, ListenPort: port, Peers: []wg.Peer{
		{PublicKey: r1Key, AllowedIPs: []netip.Prefix{host(ip("100.64.0.1")), host(r1IP), officeA}, Keepalive: time.Second},
		{PublicKey: evilKey, AllowedIPs: []netip.Prefix{host(ip("100.64.0.66")), host(evilIP)}, Keepalive: time.Second},
	}}))
	l.run("ip", "addr", "add", "100.64.0.2/32", "dev", r.ifname)
	l.run("ip", "link", "set", r.ifname, "mtu", "1280", "up")
	l.run("ip", "-6", "addr", "add", m8me+"/128", "dev", r.ifname, "nodad")
	for _, p := range []string{m8r1 + "/128", m8evil + "/128", officeA.String()} {
		l.run("ip", "-6", "route", "add", p, "dev", r.ifname)
	}
	ds := r.f.(filter.DualStack)
	ping := []filter.Rule{{Src: r1IP, Ports: []uint16{9}}, {Src: evilIP, Ports: []uint16{9}}}
	// rules replaces the node's rules (plus ping), with site 8 or not.
	rules := func(site netip.Prefix, rs ...filter.Rule) {
		t.Helper()
		must(ds.SetSelf(filter.Self{V4: selfIP, V6: meIP, Via: site}, append(append([]filter.Rule{}, ping...), rs...)))
	}
	none := netip.Prefix{}
	rules(none)
	for _, n := range []string{"r1", "evil"} {
		deadline := time.Now().Add(30 * time.Second)
		for {
			if _, err := x.Run(ctx, "ip", "netns", "exec", "fws-"+n, "ping", "-6", "-c1", "-W1", m8me); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no tunnel %s → me after 30 s", n)
			}
		}
	}
	l.serve("r1", "["+m8r1+"]:8080")
	l.serve("evil", "["+m8evil+"]:8080")
	time.Sleep(300 * time.Millisecond)

	// saw checks what the server at addr sees ("" = it must not connect).
	saw := func(what, ns, src, addr, want string) {
		t.Helper()
		if got := l.sees(ns, src, addr); got != want {
			t.Fatalf("%s: saw %q, want %q", what, got, want)
		}
	}
	a443, a22, b443, b22 := "["+m8a1+"]:443", "["+m8a1+"]:22", "["+m8b1+"]:443", "["+m8b1+"]:22"

	must(filter.SetForward(r.f, filter.ForwardConfig{On: true, Exit: true, Routes: privAllRoutes, Local: []netip.Prefix{pfx("fd10:b::1/128"), pfx("10.2.0.1/32"), pfx("2a00:1::1/128")}}))
	site, siteRemove, err := filter.NewSite(ctx, x, r.ifname, nil)
	must(err)
	lan, lanRemove, err := filter.NewLANIngress(ctx, x, r.ifname, nil)
	must(err)
	must(site.Set(nil, true))
	dockerForward(t, x)
	fw := fwd.New(x).(fwd.ForwarderV4)
	fwdUp := false
	up := func(c fwd.Config) {
		t.Helper()
		if fwdUp {
			must(fw.Down(ctx))
			fwdUp = false
		}
		c.Ifname = r.ifname
		must(fw.UpWith(ctx, c))
		fwdUp = true
	}
	t.Cleanup(func() {
		if fwdUp {
			_ = fw.Down(ctx)
		}
	})
	if out := l.run("ip", "-6", "route", "show", "default"); strings.TrimSpace(out) != "" {
		t.Fatalf("me has an IPv6 default route: %s", out)
	}
	up(fwd.Config{SNAT: true, Forward6: true, Routes: []netip.Prefix{officeB}})

	// R2, real source: office A → office B :443.
	saw("a1 → b1:443 without a rule", "lana", "", b443, "")
	siteRule := []filter.Rule{{Src: r1IP, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{443}}}
	must(site.Set(siteRule, true))
	saw("a1 → b1:443", "lana", "", b443, m8a1)
	saw("a1 → b1:22", "lana", "", b22, "")
	saw("b1 → a1:443 (one way only)", "lanb", "", a443, "")
	saw("b1 → a1:22", "lanb", "", a22, "")
	saw("a spoofed office A source from evil", "evil", m8a1, b443, "")
	saw("r1's own mesh address through the site rule", "r1", "", b443, "")
	saw("mesh → mesh through me", "r1", "", "["+m8evil+"]:8080", "")
	saw("office A over IPv4", "lana", "", "10.2.0.5:443", "")

	// MSS: the SYN crosses a 1280 tunnel between LANs of 1500.
	l.ns("lanb", "nft", "add table inet mss; add chain inet mss in { type filter hook input priority 0; }; "+
		"add rule inet mss in tcp dport 443 tcp flags & (syn | ack) == syn tcp option maxseg size 1220 counter")
	saw("a1 → b1:443 again", "lana", "", b443, m8a1)
	if out := l.ns("lanb", "nft", "list", "table", "inet", "mss"); !strings.Contains(out, "counter packets 1 ") {
		t.Fatalf("the SYN did not reach b1 with MSS 1220:\n%s", out)
	}
	// Revoking cuts the open flow.
	hold := l.helper("lana", "", "hold", b443, "2s")
	var held strings.Builder
	hold.Stdout = &held
	must(hold.Start())
	time.Sleep(time.Second)
	must(site.Set(nil, true))
	_ = hold.Wait()
	if got := held.String(); got != m8a1+" ERR" {
		t.Fatalf("open flow after revocation: %q", got)
	}
	saw("a1 → b1:443 after revocation", "lana", "", b443, "")

	// Mesh → LAN keeps the mesh source without SNATRoutes, shows the
	// router's with it.
	toB := filter.Rule{Src: r1IP, Ports: []uint16{22}, Dst: host(ip(m8b1))}
	rules(none, toB)
	saw("r1 → b1:22 real source", "r1", "", b22, m8r1)
	saw("r1 → b1:443", "r1", "", b443, "")
	saw("evil → b1:22", "evil", m8evil, b22, "")
	up(fwd.Config{SNAT: true, SNATRoutes: true, Forward6: true, Routes: []netip.Prefix{officeB}})
	saw("r1 → b1:22 masqueraded", "r1", "", b22, "fd10:b::1")
	up(fwd.Config{SNAT: true, Forward6: true, Routes: []netip.Prefix{officeB}})

	// R1: office B → office A and → r1 itself, then masqueraded.
	lanRules := func(keep bool) []filter.Rule {
		return []filter.Rule{
			{FromLAN: true, SrcPrefix: officeB, Src: r1IP, DstPrefix: officeA, Ports: []uint16{443}, KeepSrc: keep},
			{FromLAN: true, SrcPrefix: host(ip(m8b1)), Src: r1IP, Ports: []uint16{8080}, KeepSrc: keep},
		}
	}
	saw("b1 → r1:8080 without a rule", "lanb", "", "["+m8r1+"]:8080", "")
	must(lan.Set(lanRules(true)))
	saw("b1 → a1:443 real source", "lanb", "", a443, m8b1)
	saw("b1 → r1:8080 real source", "lanb", "", "["+m8r1+"]:8080", m8b1)
	saw("b1 → a1:22", "lanb", "", a22, "")
	saw("b1 → evil:8080", "lanb", "", "["+m8evil+"]:8080", "")
	saw("a1 → b1:443 through the other direction's rule", "lana", "", b443, "")
	must(lan.Set(lanRules(false)))
	saw("b1 → a1:443 masqueraded", "lanb", "", a443, m8me)
	saw("b1 → r1:8080 masqueraded", "lanb", "", "["+m8r1+"]:8080", m8me)
	must(lan.Set(nil))

	// D: a LAN source behind r1 reaches me only by its rule.
	serveHere(t, "["+m8me+"]:514", "["+m8me+"]:22")
	rules(none, filter.Rule{Src: r1IP, SrcPrefix: officeA, Ports: []uint16{514}})
	saw("a1 → me:514", "lana", "", "["+m8me+"]:514", m8a1)
	saw("a1 → me:22", "lana", "", "["+m8me+"]:22", "")
	saw("r1 itself → me:514", "r1", "", "["+m8me+"]:514", "")
	saw("a spoofed LAN source from evil → me:514", "evil", m8a1, "["+m8me+"]:514", "")

	// 4via6: my site is 8, the LAN is the IPv4 of office B. Real source
	// everywhere, and still the LAN sees my address. The usual router of
	// such a site has IPv4 routes only and no LAN ingress: SetVia turns
	// IPv6 forwarding on.
	must(lanRemove())
	forwarding6 := func(what, want string) {
		t.Helper()
		if got := strings.TrimSpace(l.run("sysctl", "-n", m8fwdKey)); got != want {
			t.Fatalf("%s: IPv6 forwarding %s, want %s", what, got, want)
		}
	}
	up(fwd.Config{SNAT: true, Routes: []netip.Prefix{pfx("10.2.0.0/24")}})
	forwarding6("IPv4 routes only", "0")
	rules(site8, filter.Rule{Src: r1IP, Ports: []uint16{443}, Dst: via.Route(via64, 8, pfx("10.2.0.0/24"))})
	tr := openTranslator(l, via.Config{Via64: via64, Mesh64: mesh64, Site: 8, MSS: via.MSS})
	trOpen := true
	closeTr := func() {
		if trOpen {
			trOpen = false
			tr.close()
		}
	}
	t.Cleanup(closeTr)
	must(fw.SetVia(ctx, via.Ifname))
	forwarding6("with the translator", "1")
	// Which opens nothing: no rule, no traffic.
	saw("r1 → b1:443 over IPv6, via on", "r1", "", b443, "")
	saw("a1 → b1:443 over IPv6, via on", "lana", "", b443, "")
	saw("r1 → IPv6 Internet, via on", "r1", "", "["+m8inet+"]:80", "")
	saw("b1 → r1:8080, via on", "lanb", "", "["+m8r1+"]:8080", "")
	saw("b1 → a1:443, via on", "lanb", "", a443, "")
	serveHere(t, "10.2.0.1:443")
	v := func(site uint32, a, p string) string { return "[" + viaOf(site, a) + "]:" + p }
	saw("r1 → b1@site:8:443", "r1", "", v(8, "10.2.0.5", "443"), "10.2.0.1")
	if tr.translated() == 0 {
		t.Fatal("nothing went through the translator")
	}
	saw("r1 → b1@site:8:22", "r1", "", v(8, "10.2.0.5", "22"), "")
	saw("r1 → b1@site:7:443 (another site)", "r1", "", v(7, "10.2.0.5", "443"), "")
	saw("evil → b1@site:8:443 (no rule)", "evil", m8evil, v(8, "10.2.0.5", "443"), "")
	saw("r1 → the router itself through its site", "r1", "", v(8, "10.2.0.1", "443"), "")
	n := tr.translated()
	l.ns("lanb", "ip", "-6", "addr", "add", m8r1+"/128", "dev", "lo", "nodad") // a LAN host with a mesh source
	saw("lanb as r1 → b1@site:8:443", "lanb", m8r1, v(8, "10.2.0.5", "443"), "")
	l.ns("lanb", "ip", "-6", "addr", "del", m8r1+"/128", "dev", "lo")
	if got := tr.translated(); got != n {
		t.Fatalf("%d packets from the LAN got into the translator", got-n)
	}
	must(fw.SetVia(ctx, ""))
	forwarding6("translator gone", "0")
	closeTr()
	rules(none)
	saw("r1 → b1@site:8:443 without the site", "r1", "", v(8, "10.2.0.5", "443"), "")

	// The exit, real source towards the routes: the Internet still sees me.
	l.run("ip", "-6", "route", "add", "default", "via", m8inet, "dev", "fws-in")
	up(fwd.Config{SNAT: true, IPv6: true, Forward6: true, Routes: []netip.Prefix{officeB}})
	rules(none, toB, filter.Rule{Src: r1IP, All: true, Internet: true})
	saw("r1 → Internet", "r1", "", "["+m8inet+"]:80", "2a00:1::1")
	saw("r1 → b1:22 real source next to the exit", "r1", "", b22, m8r1)
	saw("r1 → b1:443 (the exit is not the LAN)", "r1", "", b443, "")
	saw("evil → Internet", "evil", m8evil, "["+m8inet+"]:80", "")
	// An exit's NAT66 skips the translator too.
	rules(site8, filter.Rule{Src: r1IP, Ports: []uint16{443}, Dst: via.Route(via64, 8, pfx("10.2.0.0/24"))})
	tr = openTranslator(l, via.Config{Via64: via64, Mesh64: mesh64, Site: 8, MSS: via.MSS})
	trOpen = true
	must(fw.SetVia(ctx, via.Ifname))
	saw("r1 → b1@site:8:443 on an exit", "r1", "", v(8, "10.2.0.5", "443"), "10.2.0.1")
	closeTr()

	// Down (with the translator's rules still on), and nothing left behind.
	must(siteRemove())
	must(fw.Down(ctx))
	fwdUp = false
	must(filter.SetForward(r.f, filter.ForwardConfig{}))
	closeRouter()
	l.run("ip", "-6", "route", "del", "default")
	l.down()
	if after := m8state(t, x); after != before {
		t.Fatalf("leftovers:\n%s\nwant:\n%s", after, before)
	}
}
