//go:build privileged && linux

package netcfg

// M5 stream C, root only (scripts/dev-linux.sh runs `go test -tags
// privileged ./...` in a privileged container): SP6 as tests.

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%q: %v\n%s", args, err, out)
	}
	return string(out)
}

func shOK(args ...string) (string, bool) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return string(out), err == nil
}

// snapshot is what SetExit may touch: rules, every table, src_valid_mark.
func snapshot(t *testing.T, ns ...string) string {
	t.Helper()
	pre := []string{}
	if len(ns) > 0 {
		pre = []string{"ip", "netns", "exec", ns[0]}
	}
	var b strings.Builder
	for _, argv := range [][]string{
		{"ip", "-4", "rule"}, {"ip", "-6", "rule"},
		{"ip", "-4", "route", "show", "table", "all"}, {"ip", "-6", "route", "show", "table", "all"},
		{"sysctl", "-n", "net.ipv4.conf.all.src_valid_mark"},
	} {
		out, _ := shOK(append(append([]string(nil), pre...), argv...)...)
		var lines []string
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if !strings.Contains(l, "fe80:") { // link-local comes and goes with DAD
				lines = append(lines, l)
			}
		}
		sort.Strings(lines) // link up/down reorders kernel routes
		b.WriteString(strings.Join(lines, "\n") + "\n")
	}
	return b.String()
}

// nsRunner runs every command inside a network namespace.
type nsRunner struct {
	x  execx.Runner
	ns string
}

func (n nsRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return n.x.Run(ctx, "ip", append([]string{"netns", "exec", n.ns, name}, args...)...)
}

func (n nsRunner) RunInput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return n.x.RunInput(ctx, stdin, "ip", append([]string{"netns", "exec", n.ns, name}, args...)...)
}

// The policy routing goes on and off on a real kernel and leaves rules,
// tables and the sysctl exactly as they were; Down with the exit node on
// as well.
func TestPrivilegedSetExitLinuxRestores(t *testing.T) {
	requireRoot(t)
	const ns, ifn = "rl-cl-exit", "rlexit0"
	_, _ = shOK("ip", "netns", "del", ns)
	sh(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { _, _ = shOK("ip", "netns", "del", ns) })
	in := func(args ...string) string { return sh(t, append([]string{"ip", "netns", "exec", ns}, args...)...) }
	in("ip", "link", "set", "lo", "up")
	in("ip", "link", "add", ifn, "type", "dummy")
	in("ip", "link", "set", ifn, "up")
	in("ip", "link", "add", "lan0", "type", "dummy")
	in("ip", "link", "set", "lan0", "up")
	in("ip", "addr", "add", "192.0.2.1/24", "dev", "lan0")
	in("ip", "route", "add", "default", "via", "192.0.2.254", "dev", "lan0")
	v6 := false
	if _, ok := shOK("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0"); ok {
		_, _ = shOK("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv6.conf.lan0.disable_ipv6=0")
		_, ok1 := shOK("ip", "netns", "exec", ns, "ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "lan0", "nodad")
		_, ok2 := shOK("ip", "netns", "exec", ns, "ip", "-6", "route", "add", "default", "via", "2001:db8:1::fe", "dev", "lan0")
		v6 = ok1 && ok2
	}
	before := snapshot(t, ns)
	c := New(nsRunner{x: execx.New(), ns: ns})
	ctx := context.Background()

	routeDev := func(args ...string) string {
		out := in(append([]string{"ip"}, args...)...)
		f := strings.Fields(out)
		for i := range f {
			if f[i] == "dev" && i+1 < len(f) {
				return f[i+1]
			}
		}
		return out
	}
	for round, viaDown := range []bool{false, true} {
		must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
		must(t, c.SetExit(ctx, ifn, true, ExitMark))
		if d := routeDev("route", "get", "1.1.1.1"); d != ifn {
			t.Fatalf("round %d: Internet goes via %q, want %s", round, d, ifn)
		}
		if d := routeDev("route", "get", "1.1.1.1", "mark", "0xca6c"); d != "lan0" {
			t.Fatalf("round %d: marked traffic goes via %q, want lan0 (bypass)", round, d)
		}
		if d := routeDev("route", "get", "192.0.2.7"); d != "lan0" {
			t.Fatalf("round %d: the LAN goes via %q", round, d)
		}
		if v6 {
			if d := routeDev("-6", "route", "get", "2001:db8:2::10"); d != ifn {
				t.Fatalf("round %d: global IPv6 goes via %q, want %s (dropped)", round, d, ifn)
			}
			if d := routeDev("-6", "route", "get", "2001:db8:1::7"); d != "lan0" {
				t.Fatalf("round %d: LAN IPv6 goes via %q", round, d)
			}
		}
		if got := strings.TrimSpace(in("sysctl", "-n", "net.ipv4.conf.all.src_valid_mark")); got != "1" {
			t.Fatalf("src_valid_mark %s", got)
		}
		if viaDown {
			must(t, c.Down(ctx, ifn))
			in("ip", "link", "set", ifn, "up")
		} else {
			must(t, c.SetExit(ctx, ifn, false, ExitMark))
			must(t, c.Down(ctx, ifn))
			in("ip", "link", "set", ifn, "up")
		}
		if after := snapshot(t, ns); after != before {
			t.Fatalf("round %d: leftovers\nbefore:\n%s\nafter:\n%s", round, before, after)
		}
	}
	t.Logf("IPv6 checked: %v", v6)
}

// SP6 end to end with kernel WireGuard: client — exit — "Internet". The
// client reaches the Internet only through the exit (the Internet has no
// route back to it), WireGuard's own UDP keeps the direct path (fwmark),
// relnet's marked sockets too, and off leaves the client as it was.
func TestPrivilegedExitNodeKernel(t *testing.T) {
	requireRoot(t)
	if _, ok := shOK("wg", "--version"); !ok {
		t.Skip("no wireguard-tools")
	}
	const cl, ex, inet = "rl-cl", "rl-ex", "rl-in"
	for _, ns := range []string{cl, ex, inet} {
		_, _ = shOK("ip", "netns", "del", ns)
		sh(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _, _ = shOK("ip", "netns", "del", ns) })
		sh(t, "ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
	}
	in := func(ns string, args ...string) string {
		return sh(t, append([]string{"ip", "netns", "exec", ns}, args...)...)
	}
	if _, ok := shOK("ip", "netns", "exec", cl, "ip", "link", "add", "wgc", "type", "wireguard"); !ok {
		t.Skip("kernel WireGuard unavailable")
	}
	in(ex, "ip", "link", "add", "wge", "type", "wireguard")
	// cl0 198.51.100.1 ↔ ex0 198.51.100.2 ; ex1 203.0.113.1 ↔ in0 203.0.113.10
	sh(t, "ip", "link", "add", "rlcl0", "netns", cl, "type", "veth", "peer", "name", "rlex0", "netns", ex)
	sh(t, "ip", "link", "add", "rlex1", "netns", ex, "type", "veth", "peer", "name", "rlin0", "netns", inet)
	in(cl, "ip", "addr", "add", "198.51.100.1/24", "dev", "rlcl0")
	in(cl, "ip", "link", "set", "rlcl0", "up")
	in(cl, "ip", "route", "add", "default", "via", "198.51.100.2")
	in(ex, "ip", "addr", "add", "198.51.100.2/24", "dev", "rlex0")
	in(ex, "ip", "link", "set", "rlex0", "up")
	in(ex, "ip", "addr", "add", "203.0.113.1/24", "dev", "rlex1")
	in(ex, "ip", "link", "set", "rlex1", "up")
	in(inet, "ip", "addr", "add", "203.0.113.10/24", "dev", "rlin0")
	in(inet, "ip", "link", "set", "rlin0", "up") // no route back to 198.51.100.0/24
	in(ex, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	if _, ok := shOK("ip", "netns", "exec", ex, "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "100.64.0.0/10", "-o", "rlex1", "-j", "MASQUERADE"); !ok {
		t.Skip("no iptables for the exit's masquerade")
	}

	dir := t.TempDir()
	key := func(name string) (priv, pub string) {
		priv = strings.TrimSpace(sh(t, "wg", "genkey"))
		cmd := exec.Command("wg", "pubkey")
		cmd.Stdin = strings.NewReader(priv)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(priv), 0o600); err != nil {
			t.Fatal(err)
		}
		return p, strings.TrimSpace(string(out))
	}
	cpriv, cpub := key("c")
	epriv, epub := key("e")
	in(ex, "wg", "set", "wge", "listen-port", "51820", "private-key", epriv, "peer", cpub, "allowed-ips", "100.64.0.1/32")
	in(ex, "ip", "addr", "add", "100.64.0.2/32", "dev", "wge")
	in(ex, "ip", "link", "set", "wge", "up")
	in(ex, "ip", "route", "add", "100.64.0.1/32", "dev", "wge")
	in(cl, "wg", "set", "wgc", "listen-port", "51820", "private-key", cpriv, "peer", epub,
		"endpoint", "198.51.100.2:51820", "persistent-keepalive", "1", "allowed-ips", "100.64.0.2/32,0.0.0.0/0")

	ctx := context.Background()
	x := nsRunner{x: execx.New(), ns: cl}
	c := KernelWireGuard(New(x), x)
	must(t, c.Up(ctx, "wgc", netip.MustParsePrefix("100.64.0.1/32"), 1280))
	must(t, c.SetRoutes(ctx, "wgc", routes("100.64.0.2/32")))
	before := snapshot(t, cl)
	ping := func() bool {
		_, ok := shOK("ip", "netns", "exec", cl, "ping", "-c1", "-W2", "203.0.113.10")
		return ok
	}
	if ping() {
		t.Fatal("the Internet answers without the exit node: the lab is wrong")
	}

	must(t, c.SetExit(ctx, "wgc", true, ExitMark))
	if got := strings.TrimSpace(in(cl, "wg", "show", "wgc", "fwmark")); got != "0xca6c" {
		t.Fatalf("wg fwmark %q", got)
	}
	ok := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && !ok; { // first handshake can be slow [SP5]
		ok = ping()
	}
	if !ok {
		t.Fatalf("no Internet through the exit node\n%s\n%s", in(cl, "wg", "show"), in(cl, "ip", "rule"))
	}
	if hs := in(cl, "wg", "show", "wgc", "endpoints"); !strings.Contains(hs, "198.51.100.2:51820") {
		t.Fatalf("WireGuard endpoint %q", hs)
	}
	// relnet's marked sockets (control API, relay) go straight out.
	if out := in(cl, "ip", "route", "get", "203.0.113.10", "mark", "0xca6c"); !strings.Contains(out, "dev rlcl0") {
		t.Fatalf("marked traffic: %s", out)
	}
	if out := in(cl, "ip", "route", "get", "203.0.113.10"); !strings.Contains(out, "dev wgc") {
		t.Fatalf("unmarked traffic: %s", out)
	}
	// A key rotation reloads the kernel config with setconf, which clears
	// the fwmark: Reapply (kernelDev.Apply in relnet up) puts it back.
	conf := "[Interface]\nPrivateKey = " + strings.TrimSpace(readFile(t, cpriv)) + "\nListenPort = 51820\n\n[Peer]\nPublicKey = " + epub +
		"\nEndpoint = 198.51.100.2:51820\nAllowedIPs = 100.64.0.2/32, 0.0.0.0/0\n"
	if _, err := x.RunInput(ctx, []byte(conf), "wg", "setconf", "wgc", "/dev/stdin"); err != nil {
		t.Fatal(err)
	}
	must(t, c.Reapply(ctx, "wgc"))
	if got := strings.TrimSpace(in(cl, "wg", "show", "wgc", "fwmark")); got != "0xca6c" {
		t.Fatalf("fwmark after setconf and Reapply: %q", got)
	}
	if !ping() {
		t.Fatal("no Internet through the exit node after setconf")
	}

	must(t, c.SetExit(ctx, "wgc", false, ExitMark))
	if got := strings.TrimSpace(in(cl, "wg", "show", "wgc", "fwmark")); got != "off" && got != "0" && got != "" {
		t.Fatalf("wg fwmark after off %q", got)
	}
	if after := snapshot(t, cl); after != before {
		t.Fatalf("leftovers\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if ping() {
		t.Fatal("still through the exit node after off")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
