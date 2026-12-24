package fwd

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"relnet/internal/execx/fake"
)

// M7 (docs/PROTOCOL-M7.md §4.2): the IPv4 masquerade split by @routes.

const natHead = `nft add table ip relnet_nat_relnet0; delete table ip relnet_nat_relnet0; add table ip relnet_nat_relnet0; ` +
	`add chain ip relnet_nat_relnet0 postrouting { type nat hook postrouting priority srcnat; policy accept; }; `

func natRoutes(el string) string {
	return `add set ip relnet_nat_relnet0 routes { type ipv4_addr; flags interval; elements = { ` + el + ` }; }`
}

const (
	masqInternet = `add rule ip relnet_nat_relnet0 postrouting iifname "relnet0" oifname != "relnet0" ip daddr != @routes masquerade`
	masqRoutes   = `add rule ip relnet_nat_relnet0 postrouting iifname "relnet0" oifname != "relnet0" ip daddr @routes masquerade`
)

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestSRC_ForwarderSplitMasqueradeGolden(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		cfg  Config
		up   []string
		down []string
	}{
		// -snat-subnet-routes=false: the exit keeps its masquerade, the
		// routes lose theirs (nested and IPv6 routes folded away).
		{"keep source", Config{Ifname: "relnet0", SNAT: true, Routes: pfx("10.30.0.0/16", "10.20.0.7/24", "10.20.0.128/25", "fd00::/64")},
			[]string{"sysctl -n net.ipv4.ip_forward", natHead + natRoutes("10.20.0.0/24, 10.30.0.0/16") + "; " + masqInternet, "sysctl -w net.ipv4.ip_forward=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0", "nft delete table ip relnet_nat_relnet0"}},
		// SNATRoutes: a second, separate rule towards @routes.
		{"masquerade routes", Config{Ifname: "relnet0", SNAT: true, SNATRoutes: true, Routes: pfx("10.20.0.0/24")},
			[]string{"sysctl -n net.ipv4.ip_forward", natHead + natRoutes("10.20.0.0/24") + "; " + masqInternet + "; " + masqRoutes, "sysctl -w net.ipv4.ip_forward=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0", "nft delete table ip relnet_nat_relnet0"}},
		// No routes: M6 (SNAT alone decides), whatever SNATRoutes says.
		{"no routes", Config{Ifname: "relnet0", SNAT: true},
			[]string{"sysctl -n net.ipv4.ip_forward", masq, "sysctl -w net.ipv4.ip_forward=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0", "nft delete table ip relnet_nat_relnet0"}},
		{"no rule at all", Config{Ifname: "relnet0", Routes: pfx("10.20.0.0/24")},
			[]string{"sysctl -n net.ipv4.ip_forward", "sysctl -w net.ipv4.ip_forward=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner(t, "0")
			f := New(r).(ForwarderV3)
			if err := f.UpWith(ctx, c.cfg); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.up...)
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.down...)
		})
	}
}

// The exit always masquerades: with routes and SNATRoutes false the rule
// towards everything but @routes is there (H6, Q9).
func TestSRC_ExitAlwaysMasquerades(t *testing.T) {
	r := newRunner(t, "1")
	f := New(r).(ForwarderV3)
	if err := f.UpWith(context.Background(), Config{Ifname: "relnet0", SNAT: true, SNATRoutes: false, Routes: pfx("10.20.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", natHead+natRoutes("10.20.0.0/24")+"; "+masqInternet)
}

func TestSRC_ForwarderSetRoutes(t *testing.T) {
	ctx := context.Background()
	r := newRunner(t, "1")
	f := New(r).(ForwarderV3)
	if err := f.SetRoutes(ctx, pfx("10.20.0.0/24")); err == nil {
		t.Fatal("SetRoutes while down")
	}
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", SNAT: true, Routes: pfx("10.20.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	// Same routes: nothing.
	if err := f.SetRoutes(ctx, pfx("10.20.0.0/24")); err != nil {
		t.Fatal(err)
	}
	check(t, r)
	// New routes: the table is loaded again in one transaction.
	if err := f.SetRoutes(ctx, pfx("10.20.0.0/24", "10.40.0.0/16")); err != nil {
		t.Fatal(err)
	}
	check(t, r, natHead+natRoutes("10.20.0.0/24, 10.40.0.0/16")+"; "+masqInternet)
	// A failure keeps the old routes (the next call retries the same).
	r.Responses[natHead+natRoutes("10.20.0.0/24")+"; "+masqInternet] = fake.Response{Err: errors.New("busy")}
	if err := f.SetRoutes(ctx, pfx("10.20.0.0/24")); err == nil {
		t.Fatal("failed load reported nil")
	}
	r.Reset()
	if err := f.SetRoutes(ctx, pfx("10.20.0.0/24", "10.40.0.0/16")); err != nil {
		t.Fatal(err)
	}
	check(t, r)
	// No routes left: M6, one masquerade for everything.
	if err := f.SetRoutes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	check(t, r, masq)
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r, "nft delete table ip relnet_nat_relnet0")
}

// Without SNAT nor SNATRoutes there is no table; SetRoutes keeps it that
// way, and a forwarder that loses its last rule drops the table.
func TestSRC_ForwarderSetRoutesNoTable(t *testing.T) {
	ctx := context.Background()
	r := newRunner(t, "1")
	f := New(r).(ForwarderV3)
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", SNATRoutes: true, Routes: pfx("10.20.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", natHead+natRoutes("10.20.0.0/24")+"; "+masqRoutes)
	if err := f.SetRoutes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	check(t, r, "nft delete table ip relnet_nat_relnet0")
	if err := f.SetRoutes(ctx, pfx("10.30.0.0/16")); err != nil {
		t.Fatal(err)
	}
	check(t, r, natHead+natRoutes("10.30.0.0/16")+"; "+masqRoutes)
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r, "nft delete table ip relnet_nat_relnet0")
}
