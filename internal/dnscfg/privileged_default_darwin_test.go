//go:build privileged && darwin

package dnscfg

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"relnet/internal/execx"
)

// M6 SP5 on a real Mac (superseded by scripts/check-exit-macos.sh): with Settings.Default the scutil key
// without match domains makes the relnet resolver the default one, so
// random names reach it; the /etc/resolver domains still go to their
// server; Clear gives the system's DNS back. If macOS keeps the primary
// service's resolver first (case A of spike-dns-exit-macos.sh fails),
// this test fails and dnscfg needs case B/C.
func TestPrivilegedResolverDirDefault(t *testing.T) {
	requireRoot(t)
	// On a real Mac (macOS 26): the relnetexit-<if> DNS key only
	// becomes the default resolver while netcfg's exit makes the same
	// service configd's primary (a utun with OverridePrimary; lo0 cannot
	// be primary). scripts/check-exit-macos.sh checks it end to end
	// ("dns (loopback ...)").
	t.Skip("macOS: needs the exit's utun as the primary service; see scripts/check-exit-macos.sh")
	sh(t, "ifconfig", "lo0", "alias", testIP, "up")
	t.Cleanup(func() { _ = exec.Command("ifconfig", "lo0", "-alias", testIP).Run() })
	p := filepath.Join("/etc/resolver", testDomain)
	if _, err := os.Lstat(p); err == nil {
		t.Fatalf("%s already exists; remove it first", p)
	}
	t.Cleanup(func() { os.Remove(p) })
	t.Cleanup(func() {
		c := exec.Command("scutil")
		c.Stdin = strings.NewReader("remove " + scutilDefaultKey("lo0") + "\n")
		_ = c.Run()
	})
	serveDNS(t, testIP+":53", "100.64.0.9")
	c, err := New(execx.New(), "/")
	must(t, err)
	ctx := context.Background()
	s := Settings{Iface: "lo0", Server: netip.MustParseAddrPort(testIP + ":53"), Domains: []string{testDomain}, Default: true}
	must(t, c.Set(ctx, s))
	for i := range 20 {
		name := "leak" + strconv.Itoa(rand.IntN(1<<30)) + "-" + strconv.Itoa(i) + ".example.com"
		if got := eventually("100.64.0.9", func() string { return lookup(name) }); got != "100.64.0.9" {
			t.Fatalf("%s = %q: not through the relnet resolver (scutil --dns:\n%s)", name, got, sh(t, "scutil", "--dns"))
		}
	}
	must(t, c.Clear(ctx))
	if got := eventually("", func() string { return lookup("after.example.com") }); got == "100.64.0.9" {
		t.Fatal("after Clear: still through the relnet resolver")
	}
}
