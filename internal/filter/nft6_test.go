package filter

// M6 F3: IPv6 in the kernel backend's table (SP7: one inet table for both
// families; no IPv6 drop once the node has an IPv6 address).

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

func dualRules(t0 time.Time) []Rule {
	return []Rule{
		{Src: peerA, Ports: []uint16{22}},
		{Src: peerA6, Ports: []uint16{22}},
		{Src: peerB6, All: true, Expires: t0.Add(time.Minute)},
		{Src: peerA6, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("fd00:20::/64")},
		{Src: peerA6, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.20.0.0/24")}, // other family: never matches
		{Src: peerB6, All: true, Internet: true},
		{Src: peerB, Ports: []uint16{443}, Internet: true},
	}
}

func TestFW6_NFTDualStackGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	now := func() time.Time { return t0 }
	f, cleanup, err := NewNFT(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ds := f.(DualStack)
	// Set (no IPv6): the IPv6 rules are not rendered and IPv6 is dropped.
	r.Reset()
	if err := f.Set(self, dualRules(t0)); err != nil {
		t.Fatal(err)
	}
	v4 := string(r.Calls()[0].Stdin)
	if strings.Contains(v4, "fd8a") || strings.Contains(v4, "ip6") || strings.Count(v4, "meta nfproto ipv6 drop") != 1 {
		t.Fatalf("IPv6 in a table without an IPv6 self:\n%s", v4)
	}
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("2001:db9::7/128")}}); err != nil {
		t.Fatal(err)
	}
	lan, _, err := NewLANIngress(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := lan.Set([]Rule{
		{FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{514}},
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("fd00:20::7/128"), Src: peerB6, Ports: []uint16{514}},
	}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := ds.SetSelf(Self{V4: self, V6: self6}, dualRules(t0)); err != nil {
		t.Fatal(err)
	}
	got := string(r.Calls()[0].Stdin)
	want, err := os.ReadFile("testdata/nft_dualstack.golden")
	if os.Getenv("RELNET_UPDATE_GOLDEN") != "" {
		_ = os.MkdirAll("testdata", 0o755)
		_ = os.WriteFile("testdata/nft_dualstack.golden", []byte(got), 0o644)
		return
	}
	if err != nil || got != string(want) {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// Order inside the forward chain: LAN accepts before the drop of what
	// goes into the mesh; no IPv6 drop; mesh /48 dropped before the
	// forwarding sets.
	fwd := got[strings.Index(got, "chain forward"):]
	idx := func(s string) int {
		i := strings.Index(fwd, s)
		if i < 0 {
			t.Fatalf("forward chain without %q:\n%s", s, fwd)
		}
		return i
	}
	if !(idx("@lan6_port") < idx("\t\toifname \"relnet0\" drop") && idx("\t\toifname \"relnet0\" drop") < idx("ip6 daddr fd8a:1b2c:3d4e::/48 drop") &&
		idx("ip6 daddr fd8a:1b2c:3d4e::/48 drop") < idx("@fwd6_port") && idx("ip6 daddr @not_internet6 drop") < idx("@internet6_all")) {
		t.Fatalf("order:\n%s", fwd)
	}
	if strings.Contains(got, "meta nfproto ipv6 drop") {
		t.Fatal("IPv6 still dropped wholesale")
	}
	// Back to Set: the IPv6 part goes.
	r.Reset()
	if err := f.Set(self, dualRules(t0)); err != nil {
		t.Fatal(err)
	}
	if s := string(r.Calls()[0].Stdin); strings.Contains(s, "ip6") || !strings.Contains(s, "meta nfproto ipv6 drop") {
		t.Fatalf("after Set:\n%s", s)
	}
}

// The userspace LAN table renders its IPv6 part only with IPv6 rules.
func TestFW6_LANOwnTableIPv6(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	got := lanTableScript("relnet_lan_relnet0", "relnet0", []Rule{
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("fd00:20::/64"), Src: peerB6, All: true},
	}, t0)
	for _, s := range []string{
		"set lan6_all {\n\t\ttype ipv6_addr . ipv6_addr\n\t\tflags interval,timeout\n\t\telements = { fd00:20::/64 . fd8a:1b2c:3d4e:7::6440:3 }",
		"set lan6_src {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { fd00:20::/64 }",
		"meta l4proto { tcp, udp } ip6 saddr . ip6 daddr @lan6_all accept\n\t\tdrop",
		`oifname "relnet0" ip6 saddr @lan6_src masquerade`,
	} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in:\n%s", s, got)
		}
	}
}
