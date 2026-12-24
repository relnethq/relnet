package agent

// M6 F3: IPv6 on subnet routers and exit nodes (router_glue.go).

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	fwdfake "relnet/internal/fwd/fake"
)

// An exit does not announce ::/0 on its own: the register
// stays acceptable to a control without IPv6 routes. IPv6 prefixes given
// with -advertise-routes are announced as they are.
func TestFW6_AdvertisedRoutesIPv6(t *testing.T) {
	a := &agent{o: Options{AdvertiseExit: true, AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("fd00:20::/64")}}}
	if got := a.advertisedRoutes(); !slices.Equal(got, []string{"fd00:20::/64", "0.0.0.0/0"}) {
		t.Fatal(got)
	}
}

// v6Router is an exit that offers ::/0 explicitly (-advertise-routes).
func v6Router(fw fwd.Forwarder, logf func(string, ...any)) *agent {
	a := &agent{o: Options{AdvertiseExit: true, SNAT: true, AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("::/0")}}, logf: logf}
	a.dp = &Dataplane{Ifname: "relnet0"}
	a.rules = []filter.Rule{}
	a.router.active, a.router.fwd = true, fw
	return a
}

// Forwarding goes on with IPv6 (UpWith) once the router has a mesh IPv6
// address and offers an IPv6 prefix, and is restarted when that changes.
func TestFW6_RouterUpWithIPv6(t *testing.T) {
	fw := &fwdfake.Forwarder{}
	a := v6Router(fw, func(string, ...any) {})
	ip6 := "fd8a:1b2c:3d4e:7::6440:1"
	m6 := &cc.NetMap{Self: cc.Peer{IP: "100.64.0.1", IP6: &ip6}}
	m4 := &cc.NetMap{Self: cc.Peer{IP: "100.64.0.1"}}
	a.routerOnMap(m4) // no mesh IPv6 yet: IPv4 only
	a.routerOnMap(m6) // IPv6 arrives: restarted with IPv6
	a.routerOnMap(m6) // unchanged
	a.routerOnMap(m4) // IPv6 gone from the network
	want := []string{"up relnet0 snat=true", "down", "upwith relnet0 snat=true ipv6=true uplink=", "down", "up relnet0 snat=true"}
	if got := fw.Log(); !slices.Equal(got, want) {
		t.Fatalf("log %q\nwant %q", got, want)
	}
	// Without an IPv6 prefix offered, a mesh IPv6 changes nothing.
	fw2 := &fwdfake.Forwarder{}
	b := v6Router(fw2, func(string, ...any) {})
	b.o.AdvertiseRoutes = nil
	b.routerOnMap(m6)
	if got := fw2.Log(); !slices.Equal(got, []string{"up relnet0 snat=true"}) {
		t.Fatalf("log %q", got)
	}
}

// upWithFails is a forwarder whose IPv6 cannot go on.
type upWithFails struct{ *fwdfake.Forwarder }

func (f upWithFails) UpWith(context.Context, fwd.Config) error {
	return errors.New("fwd: no IPv6 default route")
}

// IPv6 failing leaves IPv4 forwarding on, and is not retried every map.
func TestFW6_RouterIPv6FailureKeepsIPv4(t *testing.T) {
	fw := upWithFails{&fwdfake.Forwarder{}}
	var logs strings.Builder
	a := v6Router(fw, func(f string, args ...any) { fmt.Fprintf(&logs, f+"\n", args...) })
	ip6 := "fd8a:1b2c:3d4e:7::6440:1"
	m6 := &cc.NetMap{Self: cc.Peer{IP: "100.64.0.1", IP6: &ip6}}
	a.routerOnMap(m6)
	a.routerOnMap(m6)
	if got := fw.Log(); !slices.Equal(got, []string{"up relnet0 snat=true"}) {
		t.Fatalf("log %q", got)
	}
	if !strings.Contains(logs.String(), "IPv6 forwarding stays off: fwd: no IPv6 default route") || strings.Contains(logs.String(), "NAT66") {
		t.Fatalf("logs:\n%s", logs.String())
	}
}

// The control's IPv6 address is excluded from an exit's Internet too.
func TestFW6_ControlPrefixesIPv6(t *testing.T) {
	a := &agent{o: Options{ControlURL: "https://[2001:db8::7]:8443"}, logf: func(string, ...any) {}}
	if got := a.controlPrefixes(t.Context()); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("2001:db8::7/128")}) {
		t.Fatal(got)
	}
}
