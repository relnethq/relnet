package filter

// M8 contract tests of stream F written at F0 (docs/PROTOCOL-M8.md "IPv6
// entre oficinas", "4via6"); red until F2 and F3 landed, green since the
// integration (build tag m8red dropped).
// go test ./internal/filter -run 'TestM8Red_F_'.

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

var (
	lan6A = netip.MustParsePrefix("fd10:a::/64")
	lan6B = netip.MustParsePrefix("fd10:b::/64")
)

// A site rule with IPv6 prefixes goes to its own sets; the IPv4 ones stay
// as they were.
func TestM8Red_F_SiteSets6(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	dev, _ := Wrap(&namedTun{name: "relnetm8"}, nil)
	defer dev.Close()
	r := &fake.Runner{}
	s, remove, err := NewSite(context.Background(), r, "relnetm8", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	r.Reset()
	if err := s.Set([]Rule{{Src: peerA, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{443}},
		{Src: peerA, SrcPrefix: lan6A, Dst: lan6B, Ports: []uint16{443}}}, true); err != nil {
		t.Fatal(err)
	}
	got := string(r.Calls()[0].Stdin)
	for _, want := range []string{"@site_port", "@site6_port", "fd10:a::/64 . fd10:b::/64 . 443", "10.1.0.0/24 . 10.2.0.0/24 . 443"} {
		if !strings.Contains(got, want) {
			t.Fatalf("table without %q:\n%s", want, got)
		}
	}
}

// LAN ingress with IPv6 sources.
func TestM8Red_F_LANSets6(t *testing.T) {
	r := &fake.Runner{}
	l, remove, err := NewLANIngress(context.Background(), r, "relnetm8l", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	r.Reset()
	if err := l.Set([]Rule{{Src: netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:2"), SrcPrefix: lan6A, FromLAN: true, Ports: []uint16{514}, KeepSrc: true}}); err != nil {
		t.Fatal(err)
	}
	got := string(r.Calls()[0].Stdin)
	for _, want := range []string{"lan6_port", "lan6_keep", "fd10:a::/64"} {
		if !strings.Contains(got, want) {
			t.Fatalf("table without %q:\n%s", want, got)
		}
	}
}

// The router's own site (Self.Via) is the only part of the mesh's /48 that
// may be forwarded, before the drop of the rest (H25).
func TestM8Red_F_ForwardOwnSite(t *testing.T) {
	r := &fake.Runner{}
	f, cleanup, err := NewNFT(context.Background(), r, "relnet0", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:2")
	me := Self{V4: self, V6: netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:1"), Via: netip.MustParsePrefix("fd8a:1b2c:3d4e:ffff:0:8::/96")}
	printer := netip.MustParsePrefix("fd8a:1b2c:3d4e:ffff:0:8:c0a8:10a/128")
	r.Reset()
	if err := f.(DualStack).SetSelf(me, []Rule{{Src: client, Dst: printer, Ports: []uint16{631}}}); err != nil {
		t.Fatalf("a destination inside our own site: %v", err)
	}
	got := string(r.Calls()[0].Stdin)
	fwd := got[strings.Index(got, "chain forward"):]
	open, drop := strings.Index(fwd, "fd8a:1b2c:3d4e:ffff:0:8::/96"), strings.Index(fwd, "ip6 daddr fd8a:1b2c:3d4e::/48 drop")
	if open < 0 || drop < 0 || open > drop {
		t.Fatalf("own site at %d, drop of the /48 at %d:\n%s", open, drop, fwd)
	}
	for _, other := range []string{"fd8a:1b2c:3d4e:ffff:0:7:c0a8:10a/128", "fd8a:1b2c:3d4e:9::/64", "fd8a:1b2c:3d4e:ffff::/64"} {
		if err := f.(DualStack).SetSelf(me, []Rule{{Src: client, Dst: netip.MustParsePrefix(other), All: true}}); err == nil {
			t.Errorf("%s accepted: it is the mesh's, not our site", other)
		}
	}
}
