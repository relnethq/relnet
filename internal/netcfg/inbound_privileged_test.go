//go:build privileged && linux

package netcfg

import (
	"bufio"
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
)

// A server in a netns with an exit node whose other end is a dead interface:
// what the client ("the Internet", behind the server's default route)
// opened keeps answering, before and after the exit goes on, and nothing
// the server opens reaches the client, not even bound to its public address.
func TestPrivilegedExitKeepsInbound(t *testing.T) {
	requireRoot(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft")
	}
	for _, rp := range []string{"0", "1"} { // reverse-path check off and strict
		t.Run("rp_filter="+rp, func(t *testing.T) { exitKeepsInbound(t, rp) })
	}
}

func exitKeepsInbound(t *testing.T, rp string) {
	const srv, cli, ifn = "rl-in-srv", "rl-in-cli", "rlexit0"
	for _, ns := range []string{srv, cli} {
		_, _ = shOK("ip", "netns", "del", ns)
		sh(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _, _ = shOK("ip", "netns", "del", ns) })
	}
	in := func(ns string, args ...string) string {
		return sh(t, append([]string{"ip", "netns", "exec", ns}, args...)...)
	}
	sh(t, "ip", "link", "add", "rlsrv0", "netns", srv, "type", "veth", "peer", "name", "rlcli0", "netns", cli)
	for _, ns := range []string{srv, cli} {
		in(ns, "ip", "link", "set", "lo", "up")
		in(ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter="+rp)
	}
	in(srv, "ip", "addr", "add", "203.0.113.10/24", "dev", "rlsrv0")
	in(cli, "ip", "addr", "add", "203.0.113.1/24", "dev", "rlcli0")
	in(srv, "ip", "link", "set", "rlsrv0", "up")
	in(cli, "ip", "link", "set", "rlcli0", "up")
	in(srv, "sysctl", "-qw", "net.ipv4.conf.rlsrv0.rp_filter="+rp)
	in(cli, "ip", "addr", "add", "198.51.100.30/32", "dev", "lo") // the Internet
	in(srv, "ip", "route", "add", "default", "via", "203.0.113.1")
	_, a := shOK("ip", "netns", "exec", srv, "ip", "-6", "addr", "add", "2001:db8:1::10/64", "dev", "rlsrv0", "nodad")
	_, b := shOK("ip", "netns", "exec", cli, "ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "rlcli0", "nodad")
	v6 := a && b
	if v6 {
		in(cli, "ip", "-6", "addr", "add", "2001:db8:2::30/128", "dev", "lo")
		in(srv, "ip", "-6", "route", "add", "default", "via", "2001:db8:1::1")
	}
	in(srv, "ip", "link", "add", ifn, "type", "dummy")

	start := func(ns, sh string) *exec.Cmd {
		c := exec.Command("ip", "netns", "exec", ns, "bash", "-c", sh)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		return c
	}
	// Echo servers: one session each, on a port per test session.
	for _, p := range []string{"2201", "2202", "2203", "2204"} {
		fam := "-4"
		if p > "2202" {
			fam = "-6"
		}
		start(srv, "rm -f /tmp/rl"+p+"; mkfifo /tmp/rl"+p+"; exec 3<>/tmp/rl"+p+"; exec nc "+fam+" -l -k "+p+" <&3 >&3")
	}
	for _, f := range []string{"-4", "-6"} { // the Internet's web server
		start(cli, "exec nc "+f+" -l -k 80 </dev/null >/dev/null")
	}
	time.Sleep(300 * time.Millisecond)

	type session struct {
		name string
		say  func() bool
	}
	dial := func(name, fam, from, to, port string) session {
		c := exec.Command("ip", "netns", "exec", cli, "nc", fam, "-s", from, to, port)
		w, _ := c.StdinPipe()
		r, _ := c.StdoutPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		lines := make(chan string, 8)
		go func() {
			for s := bufio.NewScanner(r); s.Scan(); {
				lines <- s.Text()
			}
		}()
		return session{name, func() bool {
			_, _ = w.Write([]byte("hello\n"))
			select {
			case <-lines:
				return true
			case <-time.After(3 * time.Second):
				return false
			}
		}}
	}
	out := func(args ...string) bool {
		_, ok := shOK(append([]string{"ip", "netns", "exec", srv, "nc", "-z", "-w", "1"}, args...)...)
		return ok
	}

	before := snapshot(t, srv)
	x := nsRunner{x: execx.New(), ns: srv}
	c, ctx := New(x), context.Background()
	must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
	up := snapshot(t, srv)
	sessions := []session{dial("IPv4 before", "-4", "198.51.100.30", "203.0.113.10", "2201")}
	if v6 {
		sessions = append(sessions, dial("IPv6 before", "-6", "2001:db8:2::30", "2001:db8:1::10", "2203"))
	}
	check := func(when string) {
		t.Helper()
		for _, s := range sessions {
			if !s.say() {
				t.Fatalf("%s: session %s is dead\n%s", when, s.name, in(srv, "nft", "list", "ruleset"))
			}
		}
	}
	check("off")
	if !out("198.51.100.30", "80") || v6 && !out("-6", "2001:db8:2::30", "80") {
		t.Fatal("the server has no Internet: the lab is wrong")
	}

	must(t, c.SetExit(ctx, ifn, true, ExitMark))
	if w := InboundWarning(c, ifn); w != "" {
		t.Fatal(w)
	}
	sessions = append(sessions, dial("IPv4 during", "-4", "198.51.100.30", "203.0.113.10", "2202"))
	if v6 {
		sessions = append(sessions, dial("IPv6 during", "-6", "2001:db8:2::30", "2001:db8:1::10", "2204"))
	}
	check("on")
	if _, ok := shOK("ip", "netns", "exec", cli, "ping", "-c1", "-W2", "-I", "198.51.100.30", "203.0.113.10"); !ok {
		t.Error("the server does not answer pings")
	}
	leaks := [][]string{{"198.51.100.30", "80"}, {"-s", "203.0.113.10", "198.51.100.30", "80"}}
	if v6 {
		leaks = append(leaks, []string{"-6", "2001:db8:2::30", "80"}, []string{"-6", "-s", "2001:db8:1::10", "2001:db8:2::30", "80"})
	}
	for _, l := range leaks {
		if out(l...) {
			t.Errorf("leak: nc %s got out beside the exit node", strings.Join(l, " "))
		}
	}

	// Killed: the interface goes, the rules stay, and the server still answers.
	in(srv, "ip", "link", "del", ifn)
	check("after a crash")
	in(srv, "ip", "link", "add", ifn, "type", "dummy")
	RemoveExitLeftovers(ctx, x, ifn)
	if after := snapshot(t, srv); after != before {
		t.Fatalf("leftovers after a crash\nbefore:\n%s\nafter:\n%s", before, after)
	}

	c = New(x)
	must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
	must(t, c.SetExit(ctx, ifn, true, ExitMark))
	check("on again")
	must(t, c.SetExit(ctx, ifn, false, ExitMark))
	check("off again")
	if after := snapshot(t, srv); after != up {
		t.Fatalf("leftovers\nbefore:\n%s\nafter:\n%s", up, after)
	}
	if rs := in(srv, "nft", "list", "ruleset"); strings.Contains(rs, "relnet_exit") {
		t.Fatalf("nftables leftovers:\n%s", rs)
	}
	t.Logf("IPv6 checked: %v", v6)
}
