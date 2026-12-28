//go:build privileged && linux

package filter_test

// SP7 as a test (PROTOCOL-M6 §7): IPv6 through relnet's own
// filter (filter.NewNFT or filter.Wrap with SetSelf) and an IPv6 exit node
// (fwd UpWith: forwarding, accept_ra=2 on the uplink, NAT66), both
// backends:
//
//	scripts/dev-linux.sh go test -tags privileged -run TestPrivilegedIPv6 -v ./internal/filter/
//
//	c6 (100.64.0.1, fd8a:1b2c:3d4e:7::6440:1) ══ WireGuard ══ router (100.64.0.2, ...:6440:2)
//	router fwr6-i 2a00:1:0:1::1/64 ─ i6 2a00:1:0:1::10 (:80), fd00:99::10 (unique local)

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/wg"
)

var (
	self6IP   = netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:2")
	client6IP = netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:1")
)

func state6(x execx.Runner) string {
	out, _ := x.Run(context.Background(), "sh", "-c",
		"sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding; nft list tables | grep -vE '^table ip6? filter$'; ip -6 route show default; sysctl -n net.ipv6.conf.fwr6-i.accept_ra 2>/dev/null")
	return string(out)
}

func TestPrivilegedIPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	x := execx.New()
	ctx := context.Background()
	if ok, err := wg.KernelAvailable(ctx, x); !ok {
		t.Skipf("kernel WireGuard (client end) unavailable: %v", err)
	}
	// Docker starts containers with IPv6 disabled.
	for _, k := range []string{"net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.default.disable_ipv6"} {
		if _, err := x.Run(ctx, "sysctl", "-qw", k+"=0"); err != nil {
			t.Skipf("IPv6 unavailable: %v", err)
		}
	}
	for _, backend := range []string{"kernel", "userspace"} {
		t.Run(backend, func(t *testing.T) {
			l := &lab{t: t, x: x}
			down := func() {
				l.down()
				for _, n := range []string{"c6", "i6"} {
					_, _ = x.Run(ctx, "ip", "netns", "del", "fwr-"+n)
				}
				_, _ = x.Run(ctx, "ip", "link", "del", "fwr6-c")
				_, _ = x.Run(ctx, "ip", "link", "del", "fwr6-i")
			}
			down()
			t.Cleanup(down)
			for _, n := range []string{"c6", "i6"} {
				l.run("ip", "netns", "add", "fwr-"+n)
				l.ns(n, "ip", "link", "set", "lo", "up")
				l.ns(n, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0")
			}
			l.run("ip", "link", "add", "fwr6-c", "type", "veth", "peer", "name", "eth0", "netns", "fwr-c6")
			l.run("ip", "addr", "add", "198.51.100.2/24", "dev", "fwr6-c")
			l.run("ip", "link", "set", "fwr6-c", "up")
			l.ns("c6", "ip", "addr", "add", "198.51.100.1/24", "dev", "eth0")
			l.ns("c6", "ip", "link", "set", "eth0", "up")
			l.run("ip", "link", "add", "fwr6-i", "type", "veth", "peer", "name", "eth0", "netns", "fwr-i6")
			l.run("sysctl", "-qw", "net.ipv6.conf.fwr6-i.accept_ra=1")
			l.run("ip", "-6", "addr", "add", "2a00:1:0:1::1/64", "dev", "fwr6-i", "nodad")
			l.run("ip", "link", "set", "fwr6-i", "up")
			l.ns("i6", "ip", "-6", "addr", "add", "2a00:1:0:1::10/64", "dev", "eth0", "nodad")
			l.ns("i6", "ip", "-6", "addr", "add", "fd00:99::10/64", "dev", "eth0", "nodad")
			l.ns("i6", "ip", "link", "set", "eth0", "up")
			l.run("ip", "-6", "route", "add", "fd00:99::/64", "dev", "fwr6-i")
			l.run("ip", "-6", "route", "add", "default", "via", "2a00:1:0:1::10", "dev", "fwr6-i")
			l.serve("i6", "[2a00:1:0:1::10]:80", "[fd00:99::10]:80")
			before := state6(x)

			priv, pub, _ := genKey(t)
			var r routerEnd
			switch backend {
			case "kernel":
				dev, name, err := wg.NewKernel(ctx, x, "relnetr6", t.Logf)
				if err != nil {
					t.Fatal(err)
				}
				f, cleanup, err := filter.NewNFT(ctx, x, name, nil)
				if err != nil {
					t.Fatal(err)
				}
				r = routerEnd{dev, f, name, func() { _ = dev.Close(); _ = cleanup() }}
			default:
				tdev, name, err := wg.OpenTUN("relnetr7", 1280)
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

			// Client end: kernel WireGuard, dual-stack, the router as exit.
			_, cpub, cpriv := genKey(t)
			keyFile := t.TempDir() + "/c.key"
			if err := os.WriteFile(keyFile, []byte(cpriv+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			const port = 51906
			l.ns("c6", "ip", "link", "add", "relnetc6", "type", "wireguard")
			l.ns("c6", "wg", "set", "relnetc6", "private-key", keyFile, "peer", pub,
				"endpoint", fmt.Sprintf("198.51.100.2:%d", port),
				"allowed-ips", "100.64.0.2/32,fd8a:1b2c:3d4e:7::6440:2/128,2a00:1:0:1::/64,fd00:99::/64", "persistent-keepalive", "1")
			l.ns("c6", "ip", "addr", "add", "100.64.0.1/32", "dev", "relnetc6")
			l.ns("c6", "ip", "-6", "addr", "add", "fd8a:1b2c:3d4e:7::6440:1/128", "dev", "relnetc6", "nodad")
			l.ns("c6", "ip", "link", "set", "relnetc6", "mtu", "1280", "up")
			l.ns("c6", "ip", "route", "add", "100.64.0.2/32", "dev", "relnetc6")
			for _, p := range []string{"fd8a:1b2c:3d4e:7::6440:2/128", "2a00:1:0:1::/64", "fd00:99::/64"} {
				l.ns("c6", "ip", "-6", "route", "add", p, "dev", "relnetc6")
			}
			ckey, _ := base64.StdEncoding.DecodeString(cpub)
			var ck [32]byte
			copy(ck[:], ckey)
			if err := r.dev.Apply(wg.Config{PrivateKey: priv, ListenPort: port, Peers: []wg.Peer{{
				PublicKey: ck, AllowedIPs: []netip.Prefix{netip.PrefixFrom(clientIP, 32), netip.PrefixFrom(client6IP, 128)}, Keepalive: time.Second,
			}}}); err != nil {
				t.Fatal(err)
			}
			l.run("ip", "addr", "add", "100.64.0.2/32", "dev", r.ifname)
			l.run("ip", "-6", "addr", "add", "fd8a:1b2c:3d4e:7::6440:2/128", "dev", r.ifname, "nodad")
			l.run("ip", "link", "set", r.ifname, "mtu", "1280", "up")
			l.run("ip", "route", "add", "100.64.0.1/32", "dev", r.ifname)
			l.run("ip", "-6", "route", "add", "fd8a:1b2c:3d4e:7::6440:1/128", "dev", r.ifname)
			// Services on the router itself: 7001 allowed, 7002 not.
			for _, p := range []string{"7001", "7002"} {
				ln, err := net.Listen("tcp6", "[fd8a:1b2c:3d4e:7::6440:2]:"+p)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ln.Close() })
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
						fmt.Fprintln(c, host)
						c.Close()
					}
				}()
			}
			ds := r.f.(filter.DualStack)
			self := filter.Self{V4: selfIP, V6: self6IP}
			toSelf := []filter.Rule{{Src: clientIP, Ports: []uint16{9}}, {Src: client6IP, Ports: []uint16{7001}}}
			if err := ds.SetSelf(self, toSelf); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(30 * time.Second)
			for {
				if _, err := x.Run(ctx, "ip", "netns", "exec", "fwr-c6", "ping", "-6", "-c1", "-W1", "fd8a:1b2c:3d4e:7::6440:2"); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no IPv6 through the tunnel client → router after 30 s (ping6)")
				}
			}
			dial := func(addr string) (string, error) {
				out, err := l.helper("c6", "dial", addr).Output()
				return string(out), err
			}
			if seen, err := dial("[fd8a:1b2c:3d4e:7::6440:2]:7001"); err != nil || seen != client6IP.String() {
				t.Fatalf("[router]:7001 over IPv6: %q %v", seen, err)
			}
			if _, err := dial("[fd8a:1b2c:3d4e:7::6440:2]:7002"); err == nil {
				t.Fatal("[router]:7002 reachable without a rule")
			}
			// Set (no IPv6 self): IPv6 default deny again.
			if err := r.f.Set(selfIP, toSelf[:1]); err != nil {
				t.Fatal(err)
			}
			if _, err := dial("[fd8a:1b2c:3d4e:7::6440:2]:7001"); err == nil {
				t.Fatal("IPv6 to the router after Set without V6")
			}

			// Exit node with IPv6: the filter first, then fwd (NAT66).
			if err := filter.SetForward(r.f, filter.ForwardConfig{On: true, Exit: true, Routes: privAllRoutes}); err != nil {
				t.Fatal(err)
			}
			exit := append(toSelf, filter.Rule{Src: client6IP, All: true, Internet: true})
			if err := ds.SetSelf(self, exit); err != nil {
				t.Fatal(err)
			}
			dockerForward(t, x)
			fw := fwd.New(x).(fwd.ForwarderV2)
			if err := fw.UpWith(ctx, fwd.Config{Ifname: r.ifname, SNAT: true, IPv6: true}); err != nil {
				t.Fatal(err)
			}
			fwdUp := true
			t.Cleanup(func() {
				if fwdUp {
					_ = fw.Down(ctx)
				}
			})
			if ra := strings.TrimSpace(l.run("sysctl", "-n", "net.ipv6.conf.fwr6-i.accept_ra")); ra != "2" {
				t.Fatalf("accept_ra on the uplink = %s during forwarding, want 2 (H19)", ra)
			}
			if seen, err := dial("[2a00:1:0:1::10]:80"); err != nil || seen != "2a00:1:0:1::1" {
				t.Fatalf("internet over IPv6: saw %q, %v (want the exit's uplink address: NAT66)", seen, err)
			}
			if _, err := dial("[fd00:99::10]:80"); err == nil {
				t.Fatal("unique local destination through the exit without -exit-node-allow-lan")
			}
			// Revocation: the IPv6 Internet rule goes.
			if err := ds.SetSelf(self, toSelf); err != nil {
				t.Fatal(err)
			}
			if _, err := dial("[2a00:1:0:1::10]:80"); err == nil {
				t.Fatal("internet over IPv6 after revocation")
			}
			// The IPv4 rule of the same peer never covers IPv6.
			if err := ds.SetSelf(self, append(toSelf, filter.Rule{Src: clientIP, All: true, Internet: true})); err != nil {
				t.Fatal(err)
			}
			if _, err := dial("[2a00:1:0:1::10]:80"); err == nil {
				t.Fatal("an IPv4 internet rule opened IPv6")
			}

			// Down: forwarding, then router mode, then the table.
			if err := fw.Down(ctx); err != nil {
				t.Fatal(err)
			}
			fwdUp = false
			if err := filter.SetForward(r.f, filter.ForwardConfig{}); err != nil {
				t.Fatal(err)
			}
			closeRouter()
			if after := state6(x); after != before {
				t.Fatalf("leftovers:\n%s\nwant:\n%s", after, before)
			}
		})
	}
}
