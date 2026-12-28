//go:build privileged && linux

package dnscfg

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
)

// Root-only, against the real systemd-resolved (a host or container with
// systemd as PID 1, like the SP2 one in scripts/spike-dns.sh docker):
//
//	go test -tags privileged -run Privileged -v ./internal/dnscfg/
//
// Skipped when not root or when resolved is not in use. It uses the test
// domain "relnettest" and the links relnetdns0/1 only.

const testDomain = "relnettest"

func requireResolved(t *testing.T) Configurator {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	c, err := New(execx.New(), "/")
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode() != ModeResolved {
		t.Skipf("systemd-resolved not in use: %s", Warning(c))
	}
	return c
}

// mkLink creates a dummy link with ip/32, removed at cleanup.
func mkLink(t *testing.T, name, ip string) {
	t.Helper()
	sh(t, "ip", "link", "add", name, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", name).Run() })
	sh(t, "ip", "addr", "add", ip+"/32", "dev", name)
	sh(t, "ip", "link", "set", name, "up")
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}

// serveDNS answers every A query on addr with answer (UDP).
func serveDNS(t *testing.T, addr, answer string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	ans := netip.MustParseAddr(answer).As4()
	go func() {
		buf := make([]byte, 512)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			q := buf[:n]
			end := 12
			for end < n && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5 // root label + type + class
			if end > n {
				continue
			}
			resp := append([]byte{}, q[:end]...)
			resp[2], resp[3] = 0x84, 0x00
			for i := 6; i < 12; i++ {
				resp[i] = 0
			}
			if q[end-4] == 0 && q[end-3] == 1 { // A
				resp[7] = 1
				resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, ans[0], ans[1], ans[2], ans[3])
			}
			pc.WriteTo(resp, src)
		}
	}()
}

// lookup resolves name through the system (nss: getent) after flushing
// resolved's cache.
func lookup(name string) string {
	_ = exec.Command("resolvectl", "flush-caches").Run()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "getent", "hosts", name).Output()
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// lookupShort is lookup for a name without dots. getent takes the search
// domains from /etc/resolv.conf: if that file is not resolved's (some of
// GitHub's runners have a fixed one), it asks resolved itself.
func lookupShort(name string) string {
	rc, _ := os.Readlink("/etc/resolv.conf")
	nss, _ := os.ReadFile("/etc/nsswitch.conf")
	if filepath.Base(rc) == "stub-resolv.conf" || regexp.MustCompile(`(?m)^hosts:.*\bresolve\b`).Match(nss) {
		return lookup(name)
	}
	_ = exec.Command("resolvectl", "flush-caches").Run()
	out, _ := exec.Command("resolvectl", "query", "-4", "--legend=no", name).Output()
	if f := strings.Fields(string(out)); len(f) > 1 {
		return f[1]
	}
	return ""
}

func linkDomains(t *testing.T, link string) []string {
	t.Helper()
	for _, l := range strings.Split(sh(t, "resolvectl", "domain"), "\n") {
		if strings.Contains(l, "("+link+"):") {
			_, d, _ := strings.Cut(l, ":")
			return strings.Fields(d)
		}
	}
	return nil
}

func TestPrivilegedResolved(t *testing.T) {
	c := requireResolved(t)
	ctx := context.Background()
	mkLink(t, "relnetdns0", "100.64.77.1")
	for _, port := range []string{"53", "5354"} {
		t.Run("port "+port, func(t *testing.T) {
			serveDNS(t, "100.64.77.1:"+port, "100.64.0.9")
			s := Settings{Iface: "relnetdns0", Server: netip.MustParseAddrPort("100.64.77.1:" + port), Domains: []string{testDomain, "lab." + testDomain}}
			if err := c.Set(ctx, s); err != nil {
				t.Fatal(err)
			}
			if got := lookup("x." + testDomain); got != "100.64.0.9" {
				t.Fatalf("x.%s = %q", testDomain, got)
			}
			if got := lookup("y.lab." + testDomain); got != "100.64.0.9" {
				t.Fatalf("y.lab.%s = %q", testDomain, got)
			}
			if err := c.Clear(ctx); err != nil {
				t.Fatal(err)
			}
			if err := c.Clear(ctx); err != nil {
				t.Fatal(err)
			}
			if d := linkDomains(t, "relnetdns0"); len(d) != 0 {
				t.Fatalf("domains left on the link: %v", d)
			}
			if got := lookup("x." + testDomain); got != "" {
				t.Fatalf("still resolves after Clear: %q", got)
			}
		})
	}
}

func TestPrivilegedResolvedTwoAgents(t *testing.T) {
	a := requireResolved(t)
	b := requireResolved(t)
	ctx := context.Background()
	mkLink(t, "relnetdns0", "100.64.77.1")
	mkLink(t, "relnetdns1", "100.64.77.2")
	serveDNS(t, "100.64.77.1:53", "100.64.0.10")
	serveDNS(t, "100.64.77.2:53", "100.64.0.11")
	must(t, a.Set(ctx, Settings{Iface: "relnetdns0", Server: netip.MustParseAddrPort("100.64.77.1:53"), Domains: []string{testDomain, "lab." + testDomain}}))
	sb := Settings{Iface: "relnetdns1", Server: netip.MustParseAddrPort("100.64.77.2:53"), Domains: []string{testDomain, "prod." + testDomain}}
	must(t, b.Set(ctx, sb))
	if d := linkDomains(t, "relnetdns1"); !slices.Equal(d, []string{"~prod." + testDomain}) {
		t.Fatalf("second link: %v", d)
	}
	if Warning(b) == "" {
		t.Fatal("no warning for the second agent")
	}
	if got := lookup("x." + testDomain); got != "100.64.0.10" {
		t.Fatalf("x.%s = %q (only the first agent routes it)", testDomain, got)
	}
	if got := lookup("x.prod." + testDomain); got != "100.64.0.11" {
		t.Fatalf("x.prod.%s = %q", testDomain, got)
	}
	must(t, a.Clear(ctx))
	must(t, b.Set(ctx, sb)) // reclaim
	if got := lookup("x." + testDomain); got != "100.64.0.11" {
		t.Fatalf("after reclaim x.%s = %q", testDomain, got)
	}
	must(t, b.Clear(ctx))
	for _, l := range []string{"relnetdns0", "relnetdns1"} {
		if d := linkDomains(t, l); len(d) != 0 {
			t.Fatalf("%s left: %v", l, d)
		}
	}
}

// stubSearch is the search line of resolved's stub resolv.conf (what Go's
// netgo resolver and glibc without nss-resolve use for short names), once
// it contains d (want) or not (!want); resolved rewrites it
// asynchronously, so it waits up to 3 s.
func stubSearch(t *testing.T, d string, want bool) []string {
	t.Helper()
	var search []string
	for range 30 {
		b, err := os.ReadFile("/run/systemd/resolve/stub-resolv.conf")
		if err != nil {
			t.Fatal(err)
		}
		search = nil
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] == "search" {
				search = f[1:]
			}
		}
		if slices.Contains(search, d) == want {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return search
}

// M5 (Q10, SP9): short names. With Search the short name resolves through
// the relnet link (getent and the stub's search line); turned off, it no
// longer does; a second relnet link does not get them while the first has
// them, and takes them over after.
func TestPrivilegedResolvedSearch(t *testing.T) {
	a := requireResolved(t)
	b := requireResolved(t)
	ctx := context.Background()
	mkLink(t, "relnetdns0", "100.64.77.1")
	mkLink(t, "relnetdns1", "100.64.77.2")
	serveDNS(t, "100.64.77.1:53", "100.64.0.20")
	serveDNS(t, "100.64.77.2:53", "100.64.0.21")
	sa := Settings{Iface: "relnetdns0", Server: netip.MustParseAddrPort("100.64.77.1:53"), Domains: []string{testDomain, "lab." + testDomain}}
	must(t, a.Set(ctx, sa))
	if got := lookupShort("dbshort"); got != "" {
		t.Fatalf("short name without search = %q", got)
	}
	sa.Search = []string{testDomain}
	must(t, a.Set(ctx, sa))
	if s := stubSearch(t, testDomain, true); !slices.Contains(s, testDomain) {
		t.Fatalf("stub search line %v", s)
	}
	if got := lookupShort("dbshort"); got != "100.64.0.20" {
		t.Fatalf("short name with search = %q (link %v)", got, linkDomains(t, "relnetdns0"))
	}
	if d := linkDomains(t, "relnetdns0"); !slices.Equal(d, []string{testDomain, "~lab." + testDomain}) {
		t.Fatalf("link domains %v", d) // resolved shows "~d d" as "d"
	}
	other := "other" + testDomain
	sb := Settings{Iface: "relnetdns1", Server: netip.MustParseAddrPort("100.64.77.2:53"), Domains: []string{other}, Search: []string{other}}
	must(t, b.Set(ctx, sb))
	if Search(b) != nil || !strings.Contains(Warning(b), "short names left off") {
		t.Fatalf("second link: search %v warning %q", Search(b), Warning(b))
	}
	if s := stubSearch(t, other, false); slices.Contains(s, other) {
		t.Fatalf("second network got short names: %v", s)
	}
	sa.Search = nil
	must(t, a.Set(ctx, sa))
	if s := stubSearch(t, testDomain, false); slices.Contains(s, testDomain) {
		t.Fatalf("stub still searches %s: %v", testDomain, s)
	}
	if got := lookupShort("dbshort"); got != "" {
		t.Fatalf("short name after search off = %q", got)
	}
	if got := lookup("x." + testDomain); got != "100.64.0.20" {
		t.Fatalf("FQDN after search off = %q", got)
	}
	must(t, a.Clear(ctx))
	must(t, b.Set(ctx, sb)) // the first is gone: takeover
	stubSearch(t, other, true)
	if !slices.Equal(Search(b), []string{other}) || lookupShort("dbshort") != "100.64.0.21" {
		t.Fatalf("takeover: %v %q", Search(b), Warning(b))
	}
	must(t, b.Clear(ctx))
	for _, l := range []string{"relnetdns0", "relnetdns1"} {
		if d := linkDomains(t, l); len(d) != 0 {
			t.Fatalf("%s left: %v", l, d)
		}
	}
}
