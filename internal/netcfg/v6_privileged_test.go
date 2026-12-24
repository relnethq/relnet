//go:build privileged && linux

package netcfg

// M6 stream V, root only (scripts/dev-linux.sh): SP7's address and route
// part as tests. The mesh /128 and the peers' /128 routes go on a real
// kernel and Down leaves addresses and tables exactly as they were; two
// kernel WireGuard nodes ping each other over their mesh IPv6.

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"relnet/internal/execx"
)

// snapshot6 is snapshot plus the IPv6 addresses of ifn (global/ULA).
func snapshot6(t *testing.T, ns, ifn string) string {
	t.Helper()
	out, _ := shOK("ip", "netns", "exec", ns, "ip", "-6", "-o", "addr", "show", "dev", ifn, "scope", "global")
	return snapshot(t, ns) + out
}

func v6NS(t *testing.T, ns string) func(args ...string) string {
	t.Helper()
	_, _ = shOK("ip", "netns", "del", ns)
	sh(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { _, _ = shOK("ip", "netns", "del", ns) })
	in := func(args ...string) string { return sh(t, append([]string{"ip", "netns", "exec", ns}, args...)...) }
	in("ip", "link", "set", "lo", "up")
	if _, ok := shOK("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0"); !ok {
		t.Skip("no IPv6 in this kernel")
	}
	return in
}

func TestPrivilegedV6AddrAndRoutesRestore(t *testing.T) {
	requireRoot(t)
	const ns, ifn = "rl-v6-addr", "rlv6a0"
	in := v6NS(t, ns)
	in("ip", "link", "add", ifn, "type", "dummy")
	in("ip", "link", "set", ifn, "up")
	before := snapshot6(t, ns, ifn)
	c := New(nsRunner{x: execx.New(), ns: ns})
	ctx := context.Background()
	self := netip.MustParsePrefix("fd8a:1b2c:3d4e:7::6440:1/128")
	peer := "fd8a:1b2c:3d4e:7::6440:2"
	for round := range 2 {
		must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
		must(t, c.SetAddr6(ctx, ifn, self))
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.2/32", peer+"/128", "fd00:20::/64")))
		if a := in("ip", "-6", "-o", "addr", "show", "dev", ifn); !strings.Contains(a, self.String()) || strings.Contains(a, "tentative") {
			t.Fatalf("round %d: address %q", round, a)
		}
		if r := in("ip", "-6", "route", "get", peer); !strings.Contains(r, "dev "+ifn) || !strings.Contains(r, "src "+self.Addr().String()) {
			t.Fatalf("round %d: route to the peer %q", round, r)
		}
		if round == 0 {
			must(t, c.SetRoutes(ctx, ifn, nil))
			must(t, c.SetAddr6(ctx, ifn, netip.Prefix{}))
		}
		must(t, c.Down(ctx, ifn))
		in("ip", "link", "set", ifn, "up")
		if after := snapshot6(t, ns, ifn); after != before {
			t.Fatalf("round %d: leftovers\nbefore:\n%s\nafter:\n%s", round, before, after)
		}
	}
}

// The client's IPv6 Internet goes into the interface with the exit on,
// V6 or not (WireGuard decides), and off restores everything.
func TestPrivilegedV6ExitRouting(t *testing.T) {
	requireRoot(t)
	const ns, ifn = "rl-v6-exit", "rlv6e0"
	in := v6NS(t, ns)
	in("ip", "link", "add", ifn, "type", "dummy")
	in("ip", "link", "set", ifn, "up")
	in("ip", "link", "add", "lan0", "type", "dummy")
	in("ip", "link", "set", "lan0", "up")
	in("ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "lan0", "nodad")
	in("ip", "-6", "route", "add", "default", "via", "2001:db8:1::fe", "dev", "lan0")
	before := snapshot6(t, ns, ifn)
	c := New(nsRunner{x: execx.New(), ns: ns})
	ctx := context.Background()
	must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
	must(t, c.SetAddr6(ctx, ifn, netip.MustParsePrefix("fd8a:1b2c:3d4e:7::6440:1/128")))
	must(t, c.SetExitWith(ctx, ifn, ExitConfig{On: true, Mark: ExitMark, V6: true}))
	if r := in("ip", "-6", "route", "get", "2001:db8:2::10"); !strings.Contains(r, "dev "+ifn) {
		t.Fatalf("IPv6 Internet %q", r)
	}
	if r := in("ip", "-6", "route", "get", "2001:db8:2::10", "mark", "0xca6c"); !strings.Contains(r, "dev lan0") {
		t.Fatalf("marked IPv6 %q", r)
	}
	must(t, c.SetExitWith(ctx, ifn, ExitConfig{On: true, Mark: ExitMark}))
	must(t, c.Down(ctx, ifn))
	in("ip", "link", "set", ifn, "up")
	if after := snapshot6(t, ns, ifn); after != before {
		t.Fatalf("leftovers\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// Two kernel WireGuard nodes over a veth: ping6 between their mesh
// /128s configured by netcfg (SP7 k:k).
func TestPrivilegedV6KernelPing(t *testing.T) {
	requireRoot(t)
	if _, ok := shOK("wg", "--version"); !ok {
		t.Skip("no wireguard-tools")
	}
	inA, inB := v6NS(t, "rl-v6-a"), v6NS(t, "rl-v6-b")
	if _, ok := shOK("ip", "netns", "exec", "rl-v6-a", "ip", "link", "add", "wga", "type", "wireguard"); !ok {
		t.Skip("kernel WireGuard unavailable")
	}
	inB("ip", "link", "add", "wgb", "type", "wireguard")
	sh(t, "ip", "link", "add", "rlv6va", "netns", "rl-v6-a", "type", "veth", "peer", "name", "rlv6vb", "netns", "rl-v6-b")
	inA("ip", "addr", "add", "198.51.100.1/24", "dev", "rlv6va")
	inA("ip", "link", "set", "rlv6va", "up")
	inB("ip", "addr", "add", "198.51.100.2/24", "dev", "rlv6vb")
	inB("ip", "link", "set", "rlv6vb", "up")
	dir := t.TempDir()
	key := func(name string) (priv, pub string) {
		k := strings.TrimSpace(sh(t, "wg", "genkey"))
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(k+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := sh(t, "sh", "-c", "wg pubkey < "+p)
		return p, strings.TrimSpace(cmd)
	}
	privA, pubA := key("a")
	privB, pubB := key("b")
	a6, b6 := "fd8a:1b2c:3d4e:7::6440:1", "fd8a:1b2c:3d4e:7::6440:2"
	inA("wg", "set", "wga", "private-key", privA, "listen-port", "51901", "peer", pubB,
		"endpoint", "198.51.100.2:51902", "allowed-ips", "100.64.0.2/32,"+b6+"/128")
	inB("wg", "set", "wgb", "private-key", privB, "listen-port", "51902", "peer", pubA,
		"endpoint", "198.51.100.1:51901", "allowed-ips", "100.64.0.1/32,"+a6+"/128")
	ctx := context.Background()
	ca, cb := New(nsRunner{x: execx.New(), ns: "rl-v6-a"}), New(nsRunner{x: execx.New(), ns: "rl-v6-b"})
	for _, x := range []struct {
		c        Configurator
		ifn      string
		v4, self string
		peer     string
	}{{ca, "wga", "100.64.0.1/32", a6, b6}, {cb, "wgb", "100.64.0.2/32", b6, a6}} {
		must(t, x.c.Up(ctx, x.ifn, netip.MustParsePrefix(x.v4), 1280))
		must(t, x.c.SetAddr6(ctx, x.ifn, netip.MustParsePrefix(x.self+"/128")))
		must(t, x.c.SetRoutes(ctx, x.ifn, routes(x.peer+"/128")))
	}
	inA("ping", "-6", "-c", "2", "-W", "2", b6)
	inB("ping", "-6", "-c", "1", "-W", "2", "-s", "1200", a6)
	must(t, ca.Down(ctx, "wga"))
	if a := inA("ip", "-6", "-o", "addr", "show", "dev", "wga", "scope", "global"); strings.TrimSpace(a) != "" {
		t.Fatalf("address left %q", a)
	}
}
