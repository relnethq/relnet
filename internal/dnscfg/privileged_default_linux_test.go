//go:build privileged && linux

package dnscfg

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"testing"
)

// M6 SP5 as a test (DNS through the exit node without leaks): with
// Settings.Default every name, not only the link's domains, goes to the
// link's server; after Clear names outside the domains no longer do.
// Run in a systemd container (see TestPrivilegedResolved).
func TestPrivilegedResolvedDefault(t *testing.T) {
	c := requireResolved(t)
	ctx := context.Background()
	mkLink(t, "relnetdns0", "100.64.77.1")
	serveDNS(t, "100.64.77.1:53", "100.64.0.9")
	s := Settings{Iface: "relnetdns0", Server: netip.MustParseAddrPort("100.64.77.1:53"), Domains: []string{testDomain}, Default: true}
	if err := c.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Clear(context.Background()) })
	if d := linkDomains(t, "relnetdns0"); !slices.Contains(d, "~.") {
		t.Fatalf("link domains %v", d)
	}
	// Every random name is answered by the link's server: none went to
	// another link's resolver (which would not answer 100.64.0.9).
	for i := range 100 {
		name := "leak" + strconv.Itoa(rand.IntN(1<<30)) + "-" + strconv.Itoa(i) + ".example"
		if got := lookup(name); got != "100.64.0.9" {
			t.Fatalf("%s = %q: not through the default link", name, got)
		}
	}
	s.Default = false
	if err := c.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	if d := linkDomains(t, "relnetdns0"); slices.Contains(d, "~.") {
		t.Fatalf("~. left: %v", d)
	}
	if got := lookup("after.example"); got == "100.64.0.9" {
		t.Fatal("Default off: still through the link")
	}
	if got := lookup("x." + testDomain); got != "100.64.0.9" {
		t.Fatalf("x.%s = %q", testDomain, got)
	}
}
