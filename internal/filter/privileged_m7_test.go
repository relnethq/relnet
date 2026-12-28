//go:build privileged && linux

package filter_test

// SP1-SP3 as a test (PROTOCOL-M7 §4-§5): relnet's own code
// for the real source IP and site-to-site (filter.NewNFT or filter.Wrap,
// SetForward, NewSite, NewLANIngress with DstPrefix/KeepSrc, Rule.SrcPrefix,
// fwd's split masquerade) on a real kernel, both backends:
//
//	scripts/dev-linux.sh go test -tags privileged -run TestPrivilegedM7 -v ./internal/filter/
//
// This process's netns is the router under test, "me" (100.64.0.2, office
// B behind it); r1 is a plain router netns that keeps sources (no relnet
// code: a kernel WireGuard and forwarding, like an R1 with
// -snat-subnet-routes=false); evil is another peer:
//
//	lana (10.1.0.7) ─ r1 100.64.0.1 ═╗                    ┌─ lanb (10.2.0.5: 443, 22)
//	                                  ╠═ me 100.64.0.2 ─┤ 10.2.0.1
//	evil 100.64.0.66 ════════════════╝                    └─ inet (203.0.113.10: 80)
//
// me plays every role in turn: R2 (mesh → LAN keeping the LAN source,
// Site, MSS clamp), a router that keeps the mesh source while its exit
// masquerades (fwd), R1 (LAN B → mesh keeping the source, to a node and
// to a site prefix, LANIngress) and D (a node that takes a LAN source
// through its router, Rule.SrcPrefix). Negative test per path: wrong
// port, wrong direction (office B never opens towards A), a spoofed LAN
// source from another peer, mesh → mesh through the router, revocation
// of an open flow. Also fwd.CheckReturn (relnet routes check-return).

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/wg"
)

type m7lab struct {
	t  *testing.T
	x  execx.Runner
	bg []*exec.Cmd
}

func (l *m7lab) run(args ...string) string {
	l.t.Helper()
	out, err := l.x.Run(context.Background(), args[0], args[1:]...)
	if err != nil {
		l.t.Fatalf("%s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

func (l *m7lab) ns(name string, args ...string) string {
	l.t.Helper()
	return l.run(append([]string{"ip", "netns", "exec", "fws-" + name}, args...)...)
}

func (l *m7lab) helper(ns, src, mode string, args ...string) *exec.Cmd {
	c := exec.Command("ip", "netns", "exec", "fws-"+ns, os.Args[0], "-test.run=^TestFWHelperProcess$")
	c.Env = append(os.Environ(), "RELNET_FW_HELPER="+mode, "RELNET_FW_ARGS="+strings.Join(args, " "), "RELNET_FW_SRC="+src)
	return c
}

func (l *m7lab) serve(ns string, addrs ...string) {
	l.t.Helper()
	c := l.helper(ns, "", "server", addrs...)
	if err := c.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.bg = append(l.bg, c)
}

// sees is what the server at addr saw as the client's IP when dialled from
// ns (with source src if set), or "" if it could not connect.
func (l *m7lab) sees(ns, src, addr string) string {
	out, err := l.helper(ns, src, "dial", addr).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func (l *m7lab) down() {
	for _, c := range l.bg {
		_ = c.Process.Kill()
		_ = c.Wait()
	}
	ctx := context.Background()
	for _, n := range []string{"r1", "lana", "evil", "lanb", "inet"} {
		_, _ = l.x.Run(ctx, "ip", "netns", "del", "fws-"+n)
	}
	for _, v := range []string{"fws-r1", "fws-ev", "fws-lb", "fws-in"} {
		_, _ = l.x.Run(ctx, "ip", "link", "del", v)
	}
}

// wgPeer brings up a kernel WireGuard in netns ns (mesh address ip) whose
// one peer is me (at endpoint, with allowed and routed prefixes).
func (l *m7lab) wgPeer(ns, ip, mePub, endpoint string, allowed []string) (pub string) {
	_, pub, priv := genKey(l.t)
	keyFile := l.t.TempDir() + "/" + ns + ".key"
	if err := os.WriteFile(keyFile, []byte(priv+"\n"), 0o600); err != nil {
		l.t.Fatal(err)
	}
	l.ns(ns, "ip", "link", "add", "wgs0", "type", "wireguard")
	l.ns(ns, "wg", "set", "wgs0", "private-key", keyFile, "peer", mePub, "endpoint", endpoint,
		"allowed-ips", strings.Join(allowed, ","), "persistent-keepalive", "1")
	l.ns(ns, "ip", "addr", "add", ip+"/32", "dev", "wgs0")
	l.ns(ns, "ip", "link", "set", "wgs0", "mtu", "1280", "up")
	for _, a := range allowed {
		l.ns(ns, "ip", "route", "add", a, "dev", "wgs0")
	}
	return pub
}

func m7topology(t *testing.T, x execx.Runner) *m7lab {
	l := &m7lab{t: t, x: x}
	l.down()
	t.Cleanup(l.down)
	for _, n := range []string{"r1", "lana", "evil", "lanb", "inet"} {
		l.run("ip", "netns", "add", "fws-"+n)
		l.ns(n, "ip", "link", "set", "lo", "up")
	}
	link := func(local, localAddr, ns, nsAddr string) {
		l.run("ip", "link", "add", local, "type", "veth", "peer", "name", "eth0", "netns", "fws-"+ns)
		l.run("ip", "addr", "add", localAddr, "dev", local)
		l.run("ip", "link", "set", local, "up")
		l.ns(ns, "ip", "addr", "add", nsAddr, "dev", "eth0")
		l.ns(ns, "ip", "link", "set", "eth0", "up")
	}
	link("fws-r1", "198.51.100.2/24", "r1", "198.51.100.1/24")
	link("fws-ev", "198.51.101.2/24", "evil", "198.51.101.1/24")
	link("fws-lb", "10.2.0.1/24", "lanb", "10.2.0.5/24")
	link("fws-in", "203.0.113.1/24", "inet", "203.0.113.10/24")
	// office A behind r1, which forwards without NAT (keeps sources)
	l.run("ip", "netns", "exec", "fws-r1", "ip", "link", "add", "lan0", "type", "veth", "peer", "name", "eth0", "netns", "fws-lana")
	l.ns("r1", "ip", "addr", "add", "10.1.0.1/24", "dev", "lan0")
	l.ns("r1", "ip", "link", "set", "lan0", "up")
	l.ns("r1", "sysctl", "-qw", "net.ipv4.ip_forward=1")
	l.ns("lana", "ip", "addr", "add", "10.1.0.7/24", "dev", "eth0")
	l.ns("lana", "ip", "link", "set", "eth0", "up")
	l.ns("lana", "ip", "route", "add", "default", "via", "10.1.0.1")
	l.ns("lanb", "ip", "route", "add", "default", "via", "10.2.0.1")
	l.ns("inet", "ip", "route", "add", "default", "via", "203.0.113.1")
	// evil can source 10.1.0.7 (a spoofed office A address)
	l.ns("evil", "ip", "addr", "add", "10.1.0.7/32", "dev", "lo")
	l.serve("lana", "10.1.0.7:443", "10.1.0.7:22")
	l.serve("lanb", "10.2.0.5:443", "10.2.0.5:22")
	l.serve("inet", "203.0.113.10:80")
	return l
}

// serveHere answers TCP on addrs in this netns with the peer's IP.
func serveHere(t *testing.T, addrs ...string) {
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
				fmt.Fprintln(c, host)
				_, _ = bufio.NewReader(c).ReadString('\n')
				c.Close()
			}
		}()
	}
}

func TestPrivilegedM7(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	x := execx.New()
	ctx := context.Background()
	if ok, err := wg.KernelAvailable(ctx, x); !ok {
		t.Skipf("kernel WireGuard (peer ends) unavailable: %v", err)
	}
	for i, backend := range []string{"kernel", "userspace"} {
		t.Run(backend, func(t *testing.T) {
			before := routerState(t, x)
			l := m7topology(t, x)
			priv, mePub, _ := genKey(t)
			var r routerEnd
			switch backend {
			case "kernel":
				dev, name, err := wg.NewKernel(ctx, x, "relnetm7k", t.Logf)
				if err != nil {
					t.Fatal(err)
				}
				f, cleanup, err := filter.NewNFT(ctx, x, name, nil)
				if err != nil {
					t.Fatal(err)
				}
				r = routerEnd{dev, f, name, func() { _ = dev.Close(); _ = cleanup() }}
			default:
				tdev, name, err := wg.OpenTUN("relnetm7u", 1280)
				if err != nil {
					t.Fatal(err)
				}
				ft, f := filter.Wrap(tdev, nil)
				dev, err := wg.NewUserspace(ft, t.Logf)
				if err != nil {
					t.Fatal(err)
				}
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
			port := 51910 + i
			ep := func(a string) string { return fmt.Sprintf("%s:%d", a, port) }
			r1Pub := l.wgPeer("r1", "100.64.0.1", mePub, ep("198.51.100.2"),
				[]string{"100.64.0.2/32", "10.2.0.0/24", "100.64.0.66/32", "203.0.113.0/24"})
			evilPub := l.wgPeer("evil", "100.64.0.66", mePub, ep("198.51.101.2"),
				[]string{"100.64.0.2/32", "10.2.0.0/24", "100.64.0.1/32"})
			key := func(b64 string) (k [32]byte) {
				b, _ := base64.StdEncoding.DecodeString(b64)
				copy(k[:], b)
				return k
			}
			r1IP, evilIP := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.66")
			pfx := netip.MustParsePrefix
			officeA, officeB := pfx("10.1.0.0/24"), pfx("10.2.0.0/24")
			// r1 carries office A (return route / site route); evil only itself.
			if err := r.dev.Apply(wg.Config{PrivateKey: priv, ListenPort: port, Peers: []wg.Peer{
				{PublicKey: key(r1Pub), AllowedIPs: []netip.Prefix{netip.PrefixFrom(r1IP, 32), officeA}, Keepalive: time.Second},
				{PublicKey: key(evilPub), AllowedIPs: []netip.Prefix{netip.PrefixFrom(evilIP, 32)}, Keepalive: time.Second},
			}}); err != nil {
				t.Fatal(err)
			}
			l.run("ip", "addr", "add", "100.64.0.2/32", "dev", r.ifname)
			l.run("ip", "link", "set", r.ifname, "mtu", "1280", "up")
			for _, p := range []string{"100.64.0.1/32", "100.64.0.66/32", "10.1.0.0/24"} {
				l.run("ip", "route", "add", p, "dev", r.ifname)
			}
			ping := []filter.Rule{{Src: r1IP, Ports: []uint16{9}}, {Src: evilIP, Ports: []uint16{9}}}
			if err := r.f.Set(selfIP, ping); err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"r1", "evil"} {
				deadline := time.Now().Add(30 * time.Second)
				for {
					if _, err := x.Run(ctx, "ip", "netns", "exec", "fws-"+n, "ping", "-c1", "-W1", "100.64.0.2"); err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("no tunnel %s → me after 30 s", n)
					}
				}
			}
			l.serve("r1", "100.64.0.1:8080")
			l.serve("evil", "100.64.0.66:8080")

			if err := filter.SetForward(r.f, filter.ForwardConfig{On: true, Exit: true, Routes: privAllRoutes, Local: []netip.Prefix{pfx("10.2.0.1/32")}}); err != nil {
				t.Fatal(err)
			}
			site, siteRemove, err := filter.NewSite(ctx, x, r.ifname, nil)
			if err != nil {
				t.Fatal(err)
			}
			lan, lanRemove, err := filter.NewLANIngress(ctx, x, r.ifname, nil)
			if err != nil {
				t.Fatal(err)
			}
			dockerForward(t, x)
			fw := fwd.New(x).(fwd.ForwarderV3)
			if err := fw.UpWith(ctx, fwd.Config{Ifname: r.ifname, SNAT: true, Routes: []netip.Prefix{officeB}}); err != nil {
				t.Fatal(err)
			}
			fwdUp := true
			t.Cleanup(func() {
				if fwdUp {
					_ = fw.Down(ctx)
				}
			})

			// R2: office A → office B :443 keeping the source.
			siteRule := []filter.Rule{{Src: r1IP, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{443}}}
			if err := site.Set(siteRule, true); err != nil {
				t.Fatal(err)
			}
			if got := l.sees("lana", "", "10.2.0.5:443"); got != "10.1.0.7" {
				t.Fatalf("a1 → b1:443: b1 saw %q, want 10.1.0.7", got)
			}
			if got := l.sees("lana", "", "10.2.0.5:22"); got != "" {
				t.Fatal("a1 → b1:22 went through")
			}
			if got := l.sees("lanb", "", "10.1.0.7:443"); got != "" {
				t.Fatal("office B opened a connection to office A")
			}
			if got := l.sees("evil", "10.1.0.7", "10.2.0.5:443"); got != "" {
				t.Fatal("a spoofed office A source from another peer went through")
			}
			if got := l.sees("r1", "", "100.64.0.66:8080"); got != "" {
				t.Fatal("the router forwarded mesh → mesh")
			}
			table := map[string]string{"kernel": "relnet_" + r.ifname, "userspace": "relnet_site_" + r.ifname}[backend]
			if out := l.run("nft", "list", "chain", "inet", table, "mss"); !strings.Contains(out, "maxseg size set rt mtu") {
				t.Fatalf("no MSS clamp:\n%s", out)
			}
			// Revoking cuts the open flow.
			hold := l.helper("lana", "", "hold", "10.2.0.5:443", "3s")
			var held strings.Builder
			hold.Stdout = &held
			if err := hold.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			if err := site.Set(nil, true); err != nil {
				t.Fatal(err)
			}
			_ = hold.Wait()
			if got := held.String(); got != "10.1.0.7 ERR" {
				t.Fatalf("open flow after revocation: %q", got)
			}
			if got := l.sees("lana", "", "10.2.0.5:443"); got != "" {
				t.Fatal("a1 → b1:443 after revocation")
			}

			// Mesh → LAN keeps the mesh source; the exit still masquerades.
			if err := r.f.Set(selfIP, append(ping,
				filter.Rule{Src: r1IP, Ports: []uint16{22}, Dst: pfx("10.2.0.5/32")},
				filter.Rule{Src: r1IP, All: true, Internet: true})); err != nil {
				t.Fatal(err)
			}
			if got := l.sees("r1", "", "10.2.0.5:22"); got != "100.64.0.1" {
				t.Fatalf("r1 → b1:22: b1 saw %q, want 100.64.0.1", got)
			}
			if got := l.sees("r1", "", "203.0.113.10:80"); got != "203.0.113.1" {
				t.Fatalf("r1 → Internet: saw %q, want the exit's address", got)
			}
			if err := r.f.Set(selfIP, ping); err != nil {
				t.Fatal(err)
			}

			// relnet routes check-return: OK while office B routes the mesh
			// back to me; not without that route.
			b1 := netip.MustParseAddr("10.2.0.5")
			if ok, err := fwd.CheckReturn(ctx, selfIP, b1); err != nil || !ok {
				t.Fatalf("check-return with the route back: %v %v", ok, err)
			}
			l.ns("lanb", "ip", "route", "replace", "default", "via", "10.2.0.9") // nobody: no route back
			if ok, err := fwd.CheckReturn(ctx, selfIP, b1); err != nil || ok {
				t.Fatalf("check-return without the route back: %v %v", ok, err)
			}
			l.ns("lanb", "ip", "route", "replace", "default", "via", "10.2.0.1")

			// R1: office B → office A :443 and → r1:8080, keeping the source,
			// then masqueraded (M6) without KeepSrc.
			lanRules := func(keep bool) []filter.Rule {
				return []filter.Rule{
					{FromLAN: true, SrcPrefix: officeB, Src: r1IP, DstPrefix: officeA, Ports: []uint16{443}, KeepSrc: keep},
					{FromLAN: true, SrcPrefix: pfx("10.2.0.5/32"), Src: r1IP, Ports: []uint16{8080}, KeepSrc: keep},
				}
			}
			if err := lan.Set(lanRules(true)); err != nil {
				t.Fatal(err)
			}
			if got := l.sees("lanb", "", "10.1.0.7:443"); got != "10.2.0.5" {
				t.Fatalf("b1 → a1:443 keeping the source: a1 saw %q", got)
			}
			if got := l.sees("lanb", "", "100.64.0.1:8080"); got != "10.2.0.5" {
				t.Fatalf("b1 → r1:8080 keeping the source: r1 saw %q", got)
			}
			if got := l.sees("lanb", "", "10.1.0.7:22"); got != "" {
				t.Fatal("b1 → a1:22 went through")
			}
			if got := l.sees("lana", "", "10.2.0.5:443"); got != "" {
				t.Fatal("office A opened towards B through a rule for the other direction")
			}
			if err := lan.Set(lanRules(false)); err != nil {
				t.Fatal(err)
			}
			if got := l.sees("lanb", "", "10.1.0.7:443"); got != "100.64.0.2" {
				t.Fatalf("b1 → a1:443 masqueraded: a1 saw %q", got)
			}
			if got := l.sees("lanb", "", "100.64.0.1:8080"); got != "100.64.0.2" {
				t.Fatalf("b1 → r1:8080 masqueraded: r1 saw %q", got)
			}
			if err := lan.Set(nil); err != nil {
				t.Fatal(err)
			}

			// D: a LAN source behind r1 reaches me only by its rule.
			serveHere(t, "100.64.0.2:514", "100.64.0.2:22")
			if err := r.f.Set(selfIP, append(ping, filter.Rule{Src: r1IP, SrcPrefix: officeA, Ports: []uint16{514}})); err != nil {
				t.Fatal(err)
			}
			if got := l.sees("lana", "", "100.64.0.2:514"); got != "10.1.0.7" {
				t.Fatalf("a1 → me:514: saw %q", got)
			}
			if got := l.sees("lana", "", "100.64.0.2:22"); got != "" {
				t.Fatal("a1 → me:22 went through")
			}
			if got := l.sees("r1", "", "100.64.0.2:514"); got != "" {
				t.Fatal("the rule for r1's LAN opened r1's own address")
			}
			if got := l.sees("evil", "10.1.0.7", "100.64.0.2:514"); got != "" {
				t.Fatal("a spoofed LAN source from another peer reached me")
			}

			// Down, and nothing left behind.
			if err := lanRemove(); err != nil {
				t.Fatal(err)
			}
			if err := siteRemove(); err != nil {
				t.Fatal(err)
			}
			if err := fw.Down(ctx); err != nil {
				t.Fatal(err)
			}
			fwdUp = false
			if err := filter.SetForward(r.f, filter.ForwardConfig{}); err != nil {
				t.Fatal(err)
			}
			closeRouter()
			l.down()
			if after := routerState(t, x); after != before {
				t.Fatalf("leftovers:\n%s\nwant:\n%s", after, before)
			}
		})
	}
}
