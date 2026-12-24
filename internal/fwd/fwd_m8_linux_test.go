package fwd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"relnet/internal/execx/fake"
)

// M8 F1 (docs/PROTOCOL-M8.md §7, §8.6): IPv6 forwarding without an IPv6
// uplink, NAT66 split by @routes6 and the translator's masquerade.

const (
	nat6Head = `nft add table ip6 relnet_nat6_relnet0; delete table ip6 relnet_nat6_relnet0; add table ip6 relnet_nat6_relnet0; ` +
		`add chain ip6 relnet_nat6_relnet0 postrouting { type nat hook postrouting priority srcnat; policy accept; }; `
	nat6Rule     = `add rule ip6 relnet_nat6_relnet0 postrouting iifname "relnet0" oifname != "relnet0"`
	nat6RuleVia  = `add rule ip6 relnet_nat6_relnet0 postrouting iifname "relnet0" oifname != { "relnet0", "relnet-via" }`
	nat6Internet = " ip6 daddr != @routes6 masquerade"
	nat6Routes   = " ip6 daddr @routes6 masquerade"

	viaTable = `nft add table inet relnet_via_relnet0; delete table inet relnet_via_relnet0; add table inet relnet_via_relnet0; ` +
		`add chain inet relnet_via_relnet0 prerouting { type filter hook prerouting priority mangle; policy accept; }; ` +
		`add rule inet relnet_via_relnet0 prerouting meta nfproto ipv4 iifname "relnet-via" ct mark set 0x5a; ` +
		`add rule inet relnet_via_relnet0 prerouting meta nfproto ipv4 ct mark 0x5a meta mark set ct mark; ` +
		`add chain inet relnet_via_relnet0 input { type filter hook input priority filter; policy accept; }; ` +
		`add rule inet relnet_via_relnet0 input meta nfproto ipv4 iifname "relnet-via" drop; ` +
		`add chain inet relnet_via_relnet0 forward { type filter hook forward priority filter; policy accept; }; ` +
		`add rule inet relnet_via_relnet0 forward meta nfproto ipv6 oifname "relnet-via" iifname != "relnet0" drop; ` +
		`add chain inet relnet_via_relnet0 postrouting { type nat hook postrouting priority srcnat; policy accept; }; ` +
		`add rule inet relnet_via_relnet0 postrouting meta nfproto ipv4 iifname "relnet-via" oifname != "relnet-via" masquerade`
	viaGone = "nft delete table inet relnet_via_relnet0"

	readFwd4, setFwd4, offFwd4 = "sysctl -n net.ipv4.ip_forward", "sysctl -w net.ipv4.ip_forward=1", "sysctl -w net.ipv4.ip_forward=0"
	readFwd6, setFwd6, offFwd6 = "sysctl -n net.ipv6.conf.all.forwarding", "sysctl -w net.ipv6.conf.all.forwarding=1", "sysctl -w net.ipv6.conf.all.forwarding=0"
	readDef6, readRA, setRA    = "ip -6 route show default", "sysctl -n net.ipv6.conf.eth0.accept_ra", "sysctl -w net.ipv6.conf.eth0.accept_ra=2"
	offRA                      = "sysctl -w net.ipv6.conf.eth0.accept_ra=1"
	nat4Gone, nat6Gone         = "nft delete table ip relnet_nat_relnet0", "nft delete table ip6 relnet_nat6_relnet0"
)

func natRoutes6(el string) string {
	return `add set ip6 relnet_nat6_relnet0 routes6 { type ipv6_addr; flags interval; elements = { ` + el + ` }; }; `
}

func TestSITE6_ForwarderNAT66Golden(t *testing.T) {
	ctx := context.Background()
	lan := pfx("fd10:c::/64")
	for _, c := range []struct {
		name     string
		cfg      Config
		ula      bool // no IPv6 default route
		up, down []string
	}{
		// The exit always masquerades (H29); the routes only with SNATRoutes.
		{"exit keeping the source towards its routes", Config{IPv6: true, Forward6: true, Routes: pfx("fd10:c:0:1::/64", "fd10:c::/32", "10.20.0.0/24")}, false,
			[]string{readFwd4, setFwd4, readDef6, readRA, setRA, nat6Head + natRoutes6("fd10:c::/32") + nat6Rule + nat6Internet, readFwd6, setFwd6},
			[]string{offFwd4, offFwd6, offRA, nat6Gone}},
		// No IPv6 default route: an office with ULA only (Q11, H30).
		{"ULA router, masquerade", Config{Forward6: true, Routes: lan, SNATRoutes: true}, true,
			[]string{readFwd4, setFwd4, readDef6, nat6Head + natRoutes6("fd10:c::/64") + nat6Rule + nat6Routes, readFwd6, setFwd6},
			[]string{offFwd4, offFwd6, nat6Gone}},
		{"ULA router, real source: no NAT66 at all", Config{Forward6: true, Routes: lan}, true,
			[]string{readFwd4, setFwd4, readDef6, readFwd6, setFwd6},
			[]string{offFwd4, offFwd6}},
		// A router that is no exit but has an uplink keeps its router
		// advertisements (H19), as in M7.
		{"router with an uplink", Config{Forward6: true, Routes: lan}, false,
			[]string{readFwd4, setFwd4, readDef6, readRA, setRA, readFwd6, setFwd6},
			[]string{offFwd4, offFwd6, offRA}},
		// ::/0 is the exit, never one of its routes.
		{"default route among the routes", Config{IPv6: true, Routes: pfx("::/0")}, false,
			[]string{readFwd4, setFwd4, readDef6, readRA, setRA, masq6, readFwd6, setFwd6},
			[]string{offFwd4, offFwd6, offRA, nat6Gone}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner6(t, "0", "0", "1")
			if c.ula {
				r.Responses[readDef6] = fake.Response{}
			}
			f := New(r).(ForwarderV4)
			c.cfg.Ifname = "relnet0"
			if err := f.UpWith(ctx, c.cfg); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.up...)
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.down...)
			if left, _ := os.ReadDir(stateDir); len(left) != 0 {
				t.Fatalf("state left: %v", left)
			}
		})
	}
	t.Run("exit masquerading its routes too", func(t *testing.T) {
		r := newRunner6(t, "1", "1", "2")
		if err := New(r).(ForwarderV4).UpWith(ctx, Config{Ifname: "relnet0", IPv6: true, Routes: lan, SNATRoutes: true}); err != nil {
			t.Fatal(err)
		}
		check(t, r, readFwd4, readDef6, readRA, nat6Head+natRoutes6("fd10:c::/64")+nat6Rule+nat6Internet+"; "+nat6Rule+nat6Routes, readFwd6)
	})
}

// An exit node still needs its IPv6 uplink; asking for it is never
// downgraded in silence.
func TestSITE6_ExitStillNeedsUplink(t *testing.T) {
	r := newRunner6(t, "0", "0", "1")
	r.Responses[readDef6] = fake.Response{}
	err := New(r).(ForwarderV4).UpWith(context.Background(), Config{Ifname: "relnet0", IPv6: true, Forward6: true, Routes: pfx("fd10:c::/64")})
	if !errors.Is(err, errNoUplink6) {
		t.Fatalf("got %v", err)
	}
	check(t, r, readFwd4, setFwd4, readDef6, offFwd4)
	// Nor is a failure to read the routes taken for "no uplink".
	r.Responses[readDef6] = fake.Response{Err: errors.New("boom")}
	if err := New(r).(ForwarderV4).UpWith(context.Background(), Config{Ifname: "relnet0", Forward6: true}); err == nil {
		t.Fatal("unreadable routes accepted")
	}
}

func TestSITE6_ForwarderSetRoutes(t *testing.T) {
	ctx := context.Background()
	r := newRunner6(t, "1", "1", "2")
	f := New(r).(ForwarderV4)
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", Forward6: true, SNATRoutes: true, Routes: pfx("fd10:c::/64")}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	two := nat6Head + natRoutes6("fd10:c::/64, fd10:d::/64") + nat6Rule + nat6Routes
	// nft fails: the old routes stay, the next call tries again.
	r.Responses[two] = fake.Response{Err: errors.New("busy")}
	if f.SetRoutes(ctx, pfx("fd10:c::/64", "fd10:d::/64")) == nil {
		t.Fatal("failed load reported nil")
	}
	delete(r.Responses, two)
	if err := f.SetRoutes(ctx, pfx("fd10:c::/64", "fd10:d::/64")); err != nil {
		t.Fatal(err)
	}
	check(t, r, two, two)
	if err := f.SetRoutes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	check(t, r, nat6Gone)
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r)
}

// IPv6 routes given to a forwarder without IPv6 load nothing of IPv6.
func TestSITE6_NoIPv6NoTable(t *testing.T) {
	r := newRunner6(t, "1", "1", "2")
	f := New(r).(ForwarderV4)
	if err := f.UpWith(context.Background(), Config{Ifname: "relnet0", SNATRoutes: true, Routes: pfx("fd10:c::/64")}); err != nil {
		t.Fatal(err)
	}
	if err := f.SetRoutes(context.Background(), pfx("fd10:d::/64")); err != nil {
		t.Fatal(err)
	}
	check(t, r, readFwd4)
}

func TestVIA_ForwarderSetVia(t *testing.T) {
	ctx := context.Background()
	r := newRunner6(t, "1", "1", "2")
	f := New(r).(ForwarderV4)
	if f.SetVia(ctx, "relnet-via") == nil {
		t.Fatal("SetVia while down")
	}
	// Real source and no SNAT at all: what leaves the translator is still
	// masqueraded (Q12), and NAT66 skips it.
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", IPv6: true, Routes: pfx("fd10:c::/64")}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if f.SetVia(ctx, "bad name") == nil || f.SetVia(ctx, "relnet0") == nil {
		t.Fatal("bad translator interface accepted")
	}
	check(t, r)
	if err := f.SetVia(ctx, "relnet-via"); err != nil {
		t.Fatal(err)
	}
	nat6 := nat6Head + natRoutes6("fd10:c::/64") + nat6RuleVia + nat6Internet
	check(t, r, viaTable, nat6)
	if err := f.SetVia(ctx, "relnet-via"); err != nil { // the same: nothing
		t.Fatal(err)
	}
	check(t, r)
	// SetRoutes keeps the exclusion.
	if err := f.SetRoutes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	check(t, r, nat6Head+nat6RuleVia+" masquerade")
	if err := f.SetVia(ctx, ""); err != nil {
		t.Fatal(err)
	}
	check(t, r, viaGone, masq6)
	// Down takes the translator's table too.
	if err := f.SetVia(ctx, "relnet-via"); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r, nat6Gone, viaGone)
}

// A failure leaves no half translator: the table goes again, and the call
// can be repeated.
func TestVIA_SetViaErrors(t *testing.T) {
	ctx := context.Background()
	r := newRunner6(t, "1", "1", "2")
	f := New(r).(ForwarderV4)
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", IPv6: true}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	nat6 := nat6Head + nat6RuleVia + " masquerade"
	r.Responses[nat6] = fake.Response{Err: errors.New("busy")}
	if f.SetVia(ctx, "relnet-via") == nil {
		t.Fatal("failed NAT66 load reported nil")
	}
	check(t, r, viaTable, nat6, viaGone)
	delete(r.Responses, nat6)
	if err := f.SetVia(ctx, "relnet-via"); err != nil {
		t.Fatal(err)
	}
	check(t, r, viaTable, nat6)
	if _, err := os.Stat(filepath.Join(stateDir, "ip_forward.relnet0")); err != nil {
		t.Fatal(err)
	}
}

// A router with IPv4 routes only: SetVia turns IPv6 forwarding on (and
// looks after the uplink's accept_ra) with neither NAT66 nor an exit, after
// its rules; "" and Down restore it.
func TestVIA_SetViaForwarding6(t *testing.T) {
	ctx := context.Background()
	v4 := Config{Ifname: "relnet0", Routes: pfx("192.168.1.0/24")}
	noState := func(t *testing.T) {
		t.Helper()
		for _, n := range []string{"ip6_forward.relnet0", "accept_ra.relnet0"} {
			if _, err := os.Stat(filepath.Join(stateDir, n)); err == nil {
				t.Errorf("%s left", n)
			}
		}
	}
	start := func(t *testing.T, r *fake.Runner, c Config) ForwarderV4 {
		t.Helper()
		f := New(r).(ForwarderV4)
		if err := f.UpWith(ctx, c); err != nil {
			t.Fatal(err)
		}
		r.Reset()
		return f
	}
	set := func(t *testing.T, f ForwarderV4, tun string) {
		t.Helper()
		if err := f.SetVia(ctx, tun); err != nil {
			t.Fatal(err)
		}
	}
	on := []string{viaTable, readDef6, readRA, setRA, readFwd6, setFwd6}

	t.Run("via alone", func(t *testing.T) {
		r := newRunner6(t, "0", "0", "1")
		f := start(t, r, v4)
		set(t, f, "relnet-via")
		check(t, r, on...)
		set(t, f, "relnet-via")
		check(t, r)
		if err := f.SetRoutes(ctx, pfx("192.168.1.0/24", "fd10:c::/64")); err != nil { // still no NAT66
			t.Fatal(err)
		}
		check(t, r)
		set(t, f, "")
		check(t, r, offFwd6, offRA, viaGone)
		noState(t)
		set(t, f, "")
		check(t, r)
		set(t, f, "relnet-via")
		r.Reset()
		if err := f.Down(ctx); err != nil {
			t.Fatal(err)
		}
		check(t, r, offFwd4, offFwd6, offRA, viaGone)
		noState(t)
	})
	t.Run("already on, no uplink", func(t *testing.T) {
		r := newRunner6(t, "1", "1", "1")
		r.Responses[readDef6] = fake.Response{}
		f := start(t, r, v4)
		set(t, f, "relnet-via")
		check(t, r, viaTable, readDef6, readFwd6)
		set(t, f, "")
		check(t, r, viaGone)
	})
	t.Run("with Forward6, which keeps it", func(t *testing.T) {
		r := newRunner6(t, "0", "0", "1")
		f := start(t, r, Config{Ifname: "relnet0", Forward6: true, Routes: pfx("fd10:c::/64")})
		set(t, f, "relnet-via")
		check(t, r, viaTable)
		set(t, f, "")
		check(t, r, viaGone)
		if err := f.Down(ctx); err != nil {
			t.Fatal(err)
		}
		check(t, r, offFwd4, offFwd6, offRA)
	})
	t.Run("with an IPv6 exit, which keeps it", func(t *testing.T) {
		r := newRunner6(t, "0", "0", "1")
		f := start(t, r, Config{Ifname: "relnet0", IPv6: true})
		set(t, f, "relnet-via")
		check(t, r, viaTable, nat6Head+nat6RuleVia+" masquerade")
		set(t, f, "")
		check(t, r, viaGone, masq6)
		if err := f.Down(ctx); err != nil {
			t.Fatal(err)
		}
		check(t, r, offFwd4, offFwd6, offRA, nat6Gone)
	})
	crashed := func(t *testing.T) *fake.Runner { // forwarding on, and its saved original
		r := newRunner6(t, "1", "1", "2")
		for n, v := range map[string]string{"ip6_forward.relnet0": "0\n", "accept_ra.relnet0": "eth0 1\n"} {
			if err := os.WriteFile(filepath.Join(stateDir, n), []byte(v), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	t.Run("after a crash", func(t *testing.T) {
		r := crashed(t)
		f := start(t, r, v4)
		set(t, f, "relnet-via")
		r.Reset()
		set(t, f, "")
		check(t, r, offFwd6, offRA, viaGone)
		noState(t)
	})
	t.Run("after a crash, the site gone", func(t *testing.T) {
		r := crashed(t)
		f := start(t, r, v4)
		if err := f.Down(ctx); err != nil {
			t.Fatal(err)
		}
		check(t, r, offFwd6, offRA)
		noState(t)
	})
	t.Run("forwarding fails", func(t *testing.T) {
		r := newRunner6(t, "0", "0", "1")
		f := start(t, r, v4)
		r.Responses[setFwd6] = fake.Response{Err: errors.New("boom")}
		if f.SetVia(ctx, "relnet-via") == nil {
			t.Fatal("failed sysctl accepted")
		}
		check(t, r, append(on, offRA, viaGone)...)
		noState(t)
		delete(r.Responses, setFwd6)
		set(t, f, "relnet-via")
		check(t, r, on...)
	})
	t.Run("restoring fails: its rules stay until it works", func(t *testing.T) {
		r := newRunner6(t, "0", "0", "1")
		f := start(t, r, v4)
		set(t, f, "relnet-via")
		r.Reset()
		r.Responses[offFwd6] = fake.Response{Err: errors.New("boom")}
		if f.SetVia(ctx, "") == nil {
			t.Fatal("failed restore accepted")
		}
		check(t, r, offFwd6)
		delete(r.Responses, offFwd6)
		set(t, f, "")
		check(t, r, offFwd6, offRA, viaGone)
	})
}
