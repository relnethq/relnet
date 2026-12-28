//go:build privileged && linux

package filter_test

// SP5 as a test (PROTOCOL-M5 §3.4): relnet's own router code
// (filter.NewNFT or filter.Wrap + filter.SetForward + fwd) on a real kernel,
// both backends. Root + Linux, kernel WireGuard (for the client end), nft,
// ip, wg, sysctl:
//
//	scripts/dev-linux.sh go test -tags privileged -run TestPrivilegedRouter -v ./internal/filter/
//
// The router is this process's own network namespace (wireguard-go runs in
// process); the others are netns reached through `ip netns exec`:
//
//	client ─ 198.51.100.0/24 ─ router ─ 10.20.0.0/24 ─ lan (10.20.0.5: 5432, 22, 7000)
//	                             └──── 203.0.113.0/24 ─ inet (203.0.113.10: 80)
//	client relnetc0 100.64.0.1 ══ WireGuard ══ router 100.64.0.2

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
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

// TestFWHelperProcess is the TCP server/client the netns run (re-exec of
// this test binary): server ADDR... answers each connection with the
// peer's IP; dial ADDR prints what the server said.
func TestFWHelperProcess(t *testing.T) {
	mode := os.Getenv("RELNET_FW_HELPER")
	if mode == "" {
		t.Skip("helper process")
	}
	args := strings.Fields(os.Getenv("RELNET_FW_ARGS"))
	if mode == "server" {
		for _, a := range args {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						// The peer's IP right away, and again for every
						// line it sends (M6: "hold" keeps a flow open).
						defer c.Close()
						host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
						fmt.Fprintln(c, host)
						r := bufio.NewReader(c)
						for {
							if _, err := r.ReadString('\n'); err != nil {
								return
							}
							fmt.Fprintln(c, host)
						}
					}()
				}
			}()
		}
		select {}
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	if src := os.Getenv("RELNET_FW_SRC"); src != "" { // M6: a LAN host with two addresses
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	c, err := d.Dial("tcp", args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if mode == "hold" {
		// M6: keep the flow open, then ask again on it: "first second"
		// or "first ERR".
		secs, _ := time.ParseDuration(args[1])
		time.Sleep(secs)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		second, err := "", error(nil)
		if _, err = fmt.Fprintln(c, "?"); err == nil {
			second, err = r.ReadString('\n')
		}
		if err != nil {
			second = "ERR"
		}
		fmt.Print(strings.TrimSpace(line) + " " + strings.TrimSpace(second))
		os.Exit(0)
	}
	fmt.Print(strings.TrimSpace(line))
	os.Exit(0)
}

type lab struct {
	t   *testing.T
	x   execx.Runner
	bg  []*exec.Cmd
	pub string // router's public key (base64)
}

func (l *lab) run(args ...string) string {
	l.t.Helper()
	out, err := l.x.Run(context.Background(), args[0], args[1:]...)
	if err != nil {
		l.t.Fatalf("%s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

func (l *lab) ns(name string, args ...string) string {
	l.t.Helper()
	return l.run(append([]string{"ip", "netns", "exec", "fwr-" + name}, args...)...)
}

func (l *lab) helper(ns, mode string, args ...string) *exec.Cmd {
	return l.helperFrom(ns, "", mode, args...)
}

// helperFrom is helper with the client's source address (M6).
func (l *lab) helperFrom(ns, src, mode string, args ...string) *exec.Cmd {
	c := exec.Command("ip", "netns", "exec", "fwr-"+ns, os.Args[0], "-test.run=^TestFWHelperProcess$")
	c.Env = append(os.Environ(), "RELNET_FW_HELPER="+mode, "RELNET_FW_ARGS="+strings.Join(args, " "), "RELNET_FW_SRC="+src)
	return c
}

func (l *lab) serve(ns string, addrs ...string) {
	l.t.Helper()
	c := l.helper(ns, "server", addrs...)
	if err := c.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.bg = append(l.bg, c)
}

// dial connects from ns to addr: what the server saw as client IP, or an
// error.
func (l *lab) dial(ns, addr string) (string, error) {
	out, err := l.helper(ns, "dial", addr).Output()
	if err != nil {
		return "", fmt.Errorf("dial %s from %s: %v", addr, ns, err)
	}
	return string(out), nil
}

func (l *lab) reach(ns, addr string) bool { _, err := l.dial(ns, addr); return err == nil }

func (l *lab) down() {
	for _, c := range l.bg {
		_ = c.Process.Kill()
		_ = c.Wait()
	}
	ctx := context.Background()
	for _, n := range []string{"client", "lan", "inet"} {
		_, _ = l.x.Run(ctx, "ip", "netns", "del", "fwr-"+n)
	}
	for _, v := range []string{"fwr-c", "fwr-l", "fwr-i"} {
		_, _ = l.x.Run(ctx, "ip", "link", "del", v)
	}
}

func genKey(t *testing.T) (priv [32]byte, pub string, privB64 string) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(priv[:], k.Bytes())
	return priv, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), base64.StdEncoding.EncodeToString(k.Bytes())
}

// topology builds the netns and the client's kernel WireGuard; the router
// end is the caller's.
func topology(t *testing.T, x execx.Runner) *lab {
	l := &lab{t: t, x: x}
	l.down() // leftovers of a killed run
	t.Cleanup(l.down)
	for _, n := range []string{"client", "lan", "inet"} {
		l.run("ip", "netns", "add", "fwr-"+n)
		l.ns(n, "ip", "link", "set", "lo", "up")
	}
	link := func(local, localAddr, ns, nsAddr string) {
		l.run("ip", "link", "add", local, "type", "veth", "peer", "name", "eth0", "netns", "fwr-"+ns)
		l.run("ip", "addr", "add", localAddr, "dev", local)
		l.run("ip", "link", "set", local, "up")
		l.ns(ns, "ip", "addr", "add", nsAddr, "dev", "eth0")
		l.ns(ns, "ip", "link", "set", "eth0", "up")
	}
	link("fwr-c", "198.51.100.2/24", "client", "198.51.100.1/24")
	link("fwr-l", "10.20.0.1/24", "lan", "10.20.0.5/24")
	link("fwr-i", "203.0.113.1/24", "inet", "203.0.113.10/24")
	l.ns("inet", "ip", "route", "add", "default", "via", "203.0.113.1")
	// lan knows nothing about 100.64/10 (needs SNAT) unless a check adds it.
	l.serve("lan", "10.20.0.5:5432", "10.20.0.5:22", "10.20.0.5:7000")
	l.serve("inet", "203.0.113.10:80")
	l.serve("client", "0.0.0.0:8080")
	return l
}

// clientWG brings up the client's kernel WireGuard towards the router.
func (l *lab) clientWG(routerPub string, routerPort int) (pub string) {
	_, pub, priv := genKey(l.t)
	keyFile := l.t.TempDir() + "/client.key"
	if err := os.WriteFile(keyFile, []byte(priv+"\n"), 0o600); err != nil {
		l.t.Fatal(err)
	}
	l.ns("client", "ip", "link", "add", "relnetc0", "type", "wireguard")
	l.ns("client", "wg", "set", "relnetc0", "private-key", keyFile, "peer", routerPub,
		"endpoint", fmt.Sprintf("198.51.100.2:%d", routerPort),
		"allowed-ips", "100.64.0.2/32,10.20.0.0/24,203.0.113.0/24", "persistent-keepalive", "1")
	l.ns("client", "ip", "addr", "add", "100.64.0.1/32", "dev", "relnetc0")
	l.ns("client", "ip", "link", "set", "relnetc0", "mtu", "1280", "up")
	for _, r := range []string{"100.64.0.2/32", "10.20.0.0/24", "203.0.113.0/24"} {
		l.ns("client", "ip", "route", "add", r, "dev", "relnetc0")
	}
	return pub
}

func routerState(t *testing.T, x execx.Runner) string {
	// iptables leaves its own tables ("filter"), empty: they do not count.
	out, _ := x.Run(context.Background(), "sh", "-c",
		"{ iptables -S; ip6tables -S; } 2>/dev/null | grep relnet; sysctl -n net.ipv4.ip_forward; nft list tables | grep -vE '^table ip6? filter$'")
	return string(out)
}

// dockerForward gives FORWARD the policy that Docker gives it, DROP, which
// must not stop a relnet router. The returned function (and the end of the
// test) puts the old ones back.
func dockerForward(t *testing.T, x execx.Runner) (restore func()) {
	t.Helper()
	restore = func() {}
	for _, tool := range []string{"iptables", "ip6tables"} {
		old, err := x.Run(context.Background(), tool, "-S", "FORWARD")
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		policy := "ACCEPT"
		if strings.Contains(string(old), "-P FORWARD DROP") {
			policy = "DROP"
		}
		if _, err := x.Run(context.Background(), tool, "-P", "FORWARD", "DROP"); err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		prev := restore
		restore = func() {
			prev()
			_, _ = x.Run(context.Background(), tool, "-P", "FORWARD", policy)
		}
	}
	t.Cleanup(restore)
	return restore
}

type routerEnd struct {
	dev    wg.Device
	f      filter.Filter
	ifname string
	close  func()
}

var (
	selfIP   = netip.MustParseAddr("100.64.0.2")
	clientIP = netip.MustParseAddr("100.64.0.1")
)

func TestPrivilegedRouter(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	x := execx.New()
	ctx := context.Background()
	if ok, err := wg.KernelAvailable(ctx, x); !ok {
		t.Skipf("kernel WireGuard (client end) unavailable: %v", err)
	}
	for _, backend := range []string{"kernel", "userspace"} {
		t.Run(backend, func(t *testing.T) {
			// kernel: forwarding already on, like a Docker host or a fresh
			// netns (never assumed 0); userspace: off. Restored as it was.
			initial := map[string]string{"kernel": "1", "userspace": "0"}[backend]
			if _, err := x.Run(ctx, "sysctl", "-qw", "net.ipv4.ip_forward="+initial); err != nil {
				t.Fatal(err)
			}
			before := routerState(t, x)
			l := topology(t, x)
			priv, pub, _ := genKey(t)
			var r routerEnd
			switch backend {
			case "kernel":
				dev, name, err := wg.NewKernel(ctx, x, "relnetr0", t.Logf)
				if err != nil {
					t.Fatal(err)
				}
				f, cleanup, err := filter.NewNFT(ctx, x, name, nil)
				if err != nil {
					t.Fatal(err)
				}
				r = routerEnd{dev, f, name, func() { _ = dev.Close(); _ = cleanup() }}
			default:
				tdev, name, err := wg.OpenTUN("relnetr1", 1280)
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
			const port = 51902
			cpub := l.clientWG(pub, port)
			ckey, _ := base64.StdEncoding.DecodeString(cpub)
			var ck [32]byte
			copy(ck[:], ckey)
			if err := r.dev.Apply(wg.Config{PrivateKey: priv, ListenPort: port, Peers: []wg.Peer{{
				PublicKey: ck, AllowedIPs: []netip.Prefix{netip.PrefixFrom(clientIP, 32)}, Keepalive: time.Second,
			}}}); err != nil {
				t.Fatal(err)
			}
			l.run("ip", "addr", "add", "100.64.0.2/32", "dev", r.ifname)
			l.run("ip", "link", "set", r.ifname, "mtu", "1280", "up")
			l.run("ip", "route", "add", "100.64.0.1/32", "dev", r.ifname)

			// Rules to self only for now: the client may ping the router.
			if err := r.f.Set(selfIP, []filter.Rule{{Src: clientIP, Ports: []uint16{9}}}); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(30 * time.Second)
			for {
				if _, err := x.Run(ctx, "ip", "netns", "exec", "fwr-client", "ping", "-c1", "-W1", "100.64.0.2"); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no tunnel client → router after 30 s")
				}
			}

			// H19: forwarding on (inherited) and the filter is not a router:
			// nothing a peer sends gets forwarded, even with a Dst rule.
			expires := time.Now().Add(20 * time.Second)
			rules := []filter.Rule{
				{Src: clientIP, Ports: []uint16{9}},
				{Src: clientIP, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.20.0.5/32")},
				{Src: clientIP, Ports: []uint16{7000}, Dst: netip.MustParsePrefix("10.20.0.0/24"), Expires: expires},
			}
			if err := r.f.Set(selfIP, rules); err != nil {
				t.Fatal(err)
			}
			l.run("sysctl", "-qw", "net.ipv4.ip_forward=1")
			if l.reach("client", "10.20.0.5:5432") {
				t.Fatal("forwarded by a node that is not a router (H19)")
			}
			l.run("sysctl", "-qw", "net.ipv4.ip_forward="+initial)

			// Router: the filter first, then forwarding and SNAT.
			if err := filter.SetForward(r.f, filter.ForwardConfig{On: true, Exit: true, Routes: privAllRoutes}); err != nil {
				t.Fatal(err)
			}
			restore := dockerForward(t, x)
			fw := fwd.New(x)
			if err := fw.Up(ctx, r.ifname, true); err != nil {
				t.Fatal(err)
			}
			fwdUp := true
			t.Cleanup(func() {
				if fwdUp {
					_ = fw.Down(ctx)
				}
			})
			if seen, err := l.dial("client", "10.20.0.5:5432"); err != nil || seen != "10.20.0.1" {
				t.Fatalf("lan:5432: saw %q, %v (want the router's LAN address: SNAT)", seen, err)
			}
			if l.reach("client", "10.20.0.5:22") {
				t.Fatal("lan:22 reachable")
			}
			if !l.reach("client", "10.20.0.5:7000") {
				t.Fatal("lan:7000 unreachable while its rule lives")
			}
			if l.reach("client", "203.0.113.10:80") {
				t.Fatal("internet reachable without an internet rule")
			}
			time.Sleep(time.Until(expires) + time.Second)
			if l.reach("client", "10.20.0.5:7000") {
				t.Fatal("lan:7000 still reachable after its rule expired (fail closed without the agent)")
			}
			// The LAN never opens connections into the mesh.
			l.ns("lan", "ip", "route", "add", "100.64.0.0/10", "via", "10.20.0.1")
			if l.reach("lan", "100.64.0.1:8080") {
				t.Fatal("the LAN opened a connection into the mesh")
			}

			// Exit node: internet yes, the router's LAN no.
			if err := r.f.Set(selfIP, []filter.Rule{{Src: clientIP, Ports: []uint16{9}}, {Src: clientIP, All: true, Internet: true}}); err != nil {
				t.Fatal(err)
			}
			if seen, err := l.dial("client", "203.0.113.10:80"); err != nil || seen != "203.0.113.1" {
				t.Fatalf("internet: saw %q, %v", seen, err)
			}
			if l.reach("client", "10.20.0.5:5432") {
				t.Fatal("exit node gave its LAN")
			}

			// Revocation: no rules, nothing forwarded.
			if err := r.f.Set(selfIP, []filter.Rule{{Src: clientIP, Ports: []uint16{9}}}); err != nil {
				t.Fatal(err)
			}
			if l.reach("client", "203.0.113.10:80") {
				t.Fatal("internet reachable after revocation")
			}

			// Without SNAT the LAN sees the mesh IP (and routes it back).
			if err := fw.Down(ctx); err != nil {
				t.Fatal(err)
			}
			if err := fw.Up(ctx, r.ifname, false); err != nil {
				t.Fatal(err)
			}
			if err := r.f.Set(selfIP, rules[:2]); err != nil {
				t.Fatal(err)
			}
			if seen, err := l.dial("client", "10.20.0.5:5432"); err != nil || seen != "100.64.0.1" {
				t.Fatalf("lan:5432 without SNAT: saw %q, %v", seen, err)
			}

			// Down: forwarding restored first (the chain still guards), then
			// the router mode, then the table with the interface.
			if err := fw.Down(ctx); err != nil {
				t.Fatal(err)
			}
			fwdUp = false
			restore() // it is relnet that must stop forwarding now
			if err := filter.SetForward(r.f, filter.ForwardConfig{}); err != nil {
				t.Fatal(err)
			}
			if l.reach("client", "10.20.0.5:5432") {
				t.Fatal("forwarded after the router stopped")
			}
			closeRouter()
			if after := routerState(t, x); after != before {
				t.Fatalf("leftovers:\n%s\nwant:\n%s", after, before)
			}
		})
	}
}

// privAllRoutes, with Exit, is a router that offers everything (audit 1.5:
// the rules alone decide, as these tests expect).
var privAllRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
