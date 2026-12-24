package agent

import (
	"net/netip"
	"slices"
	"testing"
)

// Agent tests never depend on the IPv6 of the machine that runs them.
func init() { HostIPv6 = func() bool { return false } }

// M6 (Q27): an exit node on a host with global IPv6 also offers ::/0,
// decided once; an older control's 422 drops it for the rest of the run.
func TestFW6_AutoExit6(t *testing.T) {
	yes := func() bool { return true }
	mk := func(o Options, host func() bool) *agent {
		return &agent{o: o, d: Deps{HostIPv6: host}, logf: t.Logf}
	}
	exit := Options{AdvertiseExit: true, AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	want := []string{"10.20.0.0/24", "0.0.0.0/0", "::/0"}
	a := mk(exit, yes)
	if got := a.advertisedRoutes(); !slices.Equal(got, want) {
		t.Fatalf("exit with IPv6: %v, want %v", got, want)
	}
	if !a.dropAutoExit6() || a.dropAutoExit6() {
		t.Fatal("dropAutoExit6: want true once")
	}
	if got := a.advertisedRoutes(); !slices.Equal(got, want[:2]) {
		t.Fatalf("after the refusal: %v", got)
	}
	if got := mk(exit, func() bool { return false }).advertisedRoutes(); !slices.Equal(got, want[:2]) {
		t.Fatalf("exit without IPv6: %v", got)
	}
	router := mk(Options{AdvertiseRoutes: exit.AdvertiseRoutes}, yes)
	if got := router.advertisedRoutes(); !slices.Equal(got, want[:1]) || router.dropAutoExit6() {
		t.Fatalf("router without exit: %v", got)
	}
	for ip, g := range map[string]bool{"2001:db8::1": true, "2a01::5": true, "fd00::1": false, "fe80::1": false, "::1": false, "10.0.0.1": false, "::ffff:1.2.3.4": false} {
		if globalIPv6(netip.MustParseAddr(ip)) != g {
			t.Errorf("globalIPv6(%s) != %v", ip, g)
		}
	}
}
