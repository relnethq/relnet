//go:build privileged && darwin

package dnscfg

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
)

// Root-only, against the real /etc/resolver (scripts/check-dns-macos.sh
// runs it):
//
//	sudo go test -tags privileged -run Privileged -v ./internal/dnscfg/
//
// It serves on a loopback alias (as relnet serves on the utun address) and
// uses the test domains relnettest / lab.relnettest only; lo0 stands in for
// the utun interface (it always exists, so it is never an orphan).

const (
	testDomain = "relnettest"
	testIP     = "127.77.0.2"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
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
			end += 5
			if end > n {
				continue
			}
			resp := append([]byte{}, q[:end]...)
			resp[2], resp[3] = 0x84, 0x00
			for i := 6; i < 12; i++ {
				resp[i] = 0
			}
			if q[end-4] == 0 && q[end-3] == 1 {
				resp[7] = 1
				resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, ans[0], ans[1], ans[2], ans[3])
			}
			pc.WriteTo(resp, src)
		}
	}()
}

// lookup asks the system resolver (dscacheutil goes through
// mDNSResponder, which reads /etc/resolver; dig would not).
func lookup(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "dscacheutil", "-q", "host", "-a", "name", name).Output()
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "ip_address: "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// eventually retries f for a few seconds (configd picks up /etc/resolver
// changes asynchronously).
func eventually(want string, f func() string) string {
	var got string
	for range 20 {
		if got = f(); got == want {
			return got
		}
		time.Sleep(250 * time.Millisecond)
	}
	return got
}

func TestPrivilegedResolverDir(t *testing.T) {
	requireRoot(t)
	sh(t, "ifconfig", "lo0", "alias", testIP, "up")
	t.Cleanup(func() { _ = exec.Command("ifconfig", "lo0", "-alias", testIP).Run() })
	for _, d := range []string{testDomain, "lab." + testDomain, "foreign." + testDomain} {
		p := filepath.Join("/etc/resolver", d)
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s already exists; remove it first", p)
		}
		t.Cleanup(func() { os.Remove(p) })
	}
	foreign := "# not relnet\nnameserver 127.77.0.99\n"
	if err := os.Mkdir("/etc/resolver", 0o755); err == nil { // a clean macOS does not have it
		t.Cleanup(func() { os.Remove("/etc/resolver") })
	}
	must(t, os.WriteFile("/etc/resolver/foreign."+testDomain, []byte(foreign), 0o644))

	c, err := New(execx.New(), "/")
	must(t, err)
	if c.Mode() != ModeResolverDir {
		t.Fatal(c.Mode())
	}
	ctx := context.Background()
	for _, port := range []string{"53", "5354"} {
		t.Run("port "+port, func(t *testing.T) {
			serveDNS(t, testIP+":"+port, "100.64.0.9")
			s := Settings{Iface: "lo0", Server: netip.MustParseAddrPort(testIP + ":" + port),
				Domains: []string{testDomain, "lab." + testDomain, "foreign." + testDomain}}
			must(t, c.Set(ctx, s))
			if !strings.Contains(Warning(c), "foreign."+testDomain+" (not managed by relnet)") {
				t.Fatalf("warning %q", Warning(c))
			}
			for _, n := range []string{"x." + testDomain, "y.lab." + testDomain} {
				if got := eventually("100.64.0.9", func() string { return lookup(n) }); got != "100.64.0.9" {
					t.Fatalf("%s = %q", n, got)
				}
			}
			must(t, c.Clear(ctx))
			must(t, c.Clear(ctx))
			for _, d := range []string{testDomain, "lab." + testDomain} {
				if _, err := os.Lstat(filepath.Join("/etc/resolver", d)); err == nil {
					t.Fatalf("/etc/resolver/%s left after Clear", d)
				}
			}
			if b, _ := os.ReadFile("/etc/resolver/foreign." + testDomain); string(b) != foreign {
				t.Fatalf("foreign file changed: %q", b)
			}
		})
	}
}

// M5 (Q10, SP9 case B, pending on a real Mac): short names through the
// scutil key. "dbshort" resolves only while Search is on, and Clear
// leaves neither the key nor the files.
func TestPrivilegedResolverDirSearch(t *testing.T) {
	requireRoot(t)
	sh(t, "ifconfig", "lo0", "alias", testIP, "up")
	t.Cleanup(func() { _ = exec.Command("ifconfig", "lo0", "-alias", testIP).Run() })
	for _, d := range []string{testDomain, "lab." + testDomain} {
		p := filepath.Join("/etc/resolver", d)
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s already exists; remove it first", p)
		}
		t.Cleanup(func() { os.Remove(p) })
	}
	t.Cleanup(func() {
		c := exec.Command("scutil")
		c.Stdin = strings.NewReader("remove " + scutilKey("lo0") + "\n")
		_ = c.Run()
	})
	serveDNS(t, testIP+":53", "100.64.0.9")
	c, err := New(execx.New(), "/")
	must(t, err)
	ctx := context.Background()
	s := Settings{Iface: "lo0", Server: netip.MustParseAddrPort(testIP + ":53"), Domains: []string{testDomain, "lab." + testDomain}}
	must(t, c.Set(ctx, s))
	if got := lookup("dbshort"); got == "100.64.0.9" {
		t.Fatal("short name resolves without search")
	}
	s.Search = []string{testDomain}
	must(t, c.Set(ctx, s))
	if got := eventually("100.64.0.9", func() string { return lookup("dbshort") }); got != "100.64.0.9" {
		t.Fatalf("dbshort with search = %q (scutil --dns:\n%s)", got, sh(t, "scutil", "--dns"))
	}
	if got := lookup("outside.example"); got == "100.64.0.9" {
		t.Fatal("a name outside the domain reached the relnet resolver")
	}
	s.Search = nil
	must(t, c.Set(ctx, s))
	if got := eventually("", func() string { return lookup("dbshort") }); got != "" {
		t.Fatalf("dbshort after search off = %q", got)
	}
	must(t, c.Clear(ctx))
	// configd drops /etc/resolver files from scutil --dns a moment after
	// they are removed (macOS 26: up to ~1 s), so wait for it.
	var out string
	start := time.Now()
	for out = sh(t, "scutil", "--dns"); strings.Contains(out, testDomain) && time.Since(start) < 15*time.Second; out = sh(t, "scutil", "--dns") {
		time.Sleep(250 * time.Millisecond)
	}
	if strings.Contains(out, testDomain) {
		files, _ := os.ReadDir("/etc/resolver")
		names := []string{}
		for _, f := range files {
			names = append(names, f.Name())
		}
		t.Fatalf("left in scutil --dns 15 s after Clear (files in /etc/resolver: %v):\n%s", names, out)
	}
	t.Logf("scutil --dns clean %v after Clear", time.Since(start).Round(100*time.Millisecond))
}
