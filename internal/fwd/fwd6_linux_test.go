package fwd

// M6 F3: IPv6 (SP7). accept_ra=2 before forwarding, NAT66, and back in
// reverse order.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

const masq6 = `nft add table ip6 relnet_nat6_relnet0; delete table ip6 relnet_nat6_relnet0; add table ip6 relnet_nat6_relnet0; ` +
	`add chain ip6 relnet_nat6_relnet0 postrouting { type nat hook postrouting priority srcnat; policy accept; }; ` +
	`add rule ip6 relnet_nat6_relnet0 postrouting iifname "relnet0" oifname != "relnet0" masquerade`

func newRunner6(t *testing.T, ipForward, ip6Forward, acceptRA string) *fake.Runner {
	r := newRunner(t, ipForward)
	r.Responses["sysctl -n net.ipv6.conf.all.forwarding"] = fake.Response{Out: []byte(ip6Forward + "\n")}
	r.Responses["sysctl -n net.ipv6.conf.eth0.accept_ra"] = fake.Response{Out: []byte(acceptRA + "\n")}
	r.Responses["ip -6 route show default"] = fake.Response{Out: []byte("default via fe80::1 dev eth0 proto ra metric 100 expires 1798sec pref medium\n")}
	return r
}

func TestFW6_ForwarderGolden(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name         string
		fwd6, ra     string
		uplink       string
		up, down     []string
		savedRA      bool
		savedForward string
	}{
		{"off, accept_ra 1, default uplink", "0", "1", "",
			[]string{"sysctl -n net.ipv4.ip_forward", masq, "sysctl -w net.ipv4.ip_forward=1",
				"ip -6 route show default", "sysctl -n net.ipv6.conf.eth0.accept_ra", "sysctl -w net.ipv6.conf.eth0.accept_ra=2",
				masq6, "sysctl -n net.ipv6.conf.all.forwarding", "sysctl -w net.ipv6.conf.all.forwarding=1"},
			[]string{"sysctl -w net.ipv4.ip_forward=0", "sysctl -w net.ipv6.conf.all.forwarding=0",
				"sysctl -w net.ipv6.conf.eth0.accept_ra=1", "nft delete table ip6 relnet_nat6_relnet0", "nft delete table ip relnet_nat_relnet0"},
			true, "0"},
		// Already on, accept_ra 2 (or 0): neither is touched.
		{"on, accept_ra 2, explicit uplink", "1", "2", "eth0",
			[]string{"sysctl -n net.ipv4.ip_forward", masq, "sysctl -w net.ipv4.ip_forward=1",
				"sysctl -n net.ipv6.conf.eth0.accept_ra", masq6, "sysctl -n net.ipv6.conf.all.forwarding"},
			[]string{"sysctl -w net.ipv4.ip_forward=0", "nft delete table ip6 relnet_nat6_relnet0", "nft delete table ip relnet_nat_relnet0"},
			false, "1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner6(t, "0", c.fwd6, c.ra)
			f := New(r).(ForwarderV2)
			if err := f.UpWith(ctx, Config{Ifname: "relnet0", SNAT: true, IPv6: true, Uplink: c.uplink}); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.up...)
			if b, err := os.ReadFile(filepath.Join(stateDir, "ip6_forward.relnet0")); err != nil || string(b) != c.savedForward+"\n" {
				t.Fatalf("saved forwarding %q %v", b, err)
			}
			if _, err := os.Stat(filepath.Join(stateDir, "accept_ra.relnet0")); (err == nil) != c.savedRA {
				t.Fatalf("saved accept_ra: %v", err)
			}
			if err := f.Down(ctx); err != nil {
				t.Fatal(err)
			}
			check(t, r, c.down...)
			for _, n := range []string{"ip_forward.relnet0", "ip6_forward.relnet0", "accept_ra.relnet0"} {
				if _, err := os.Stat(filepath.Join(stateDir, n)); !os.IsNotExist(err) {
					t.Fatalf("%s left behind", n)
				}
			}
		})
	}
}

// A crashed run left forwarding on and accept_ra at 2: the saved originals
// are restored.
func TestFW6_ForwarderCrashRecovery(t *testing.T) {
	r := newRunner6(t, "1", "1", "2")
	_ = os.WriteFile(filepath.Join(stateDir, "ip6_forward.relnet0"), []byte("0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(stateDir, "accept_ra.relnet0"), []byte("eth0 1\n"), 0o600)
	f := New(r).(ForwarderV2)
	ctx := context.Background()
	if err := f.UpWith(ctx, Config{Ifname: "relnet0", IPv6: true}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r, "sysctl -w net.ipv6.conf.all.forwarding=0", "sysctl -w net.ipv6.conf.eth0.accept_ra=1", "nft delete table ip6 relnet_nat6_relnet0")
}

// Failures undo everything done so far; no IPv6 default route = error.
func TestFW6_ForwarderErrors(t *testing.T) {
	ctx := context.Background()
	r := newRunner6(t, "0", "0", "1")
	r.Responses["ip -6 route show default"] = fake.Response{}
	if err := New(r).(ForwarderV2).UpWith(ctx, Config{Ifname: "relnet0", SNAT: true, IPv6: true}); err == nil || !strings.Contains(err.Error(), "no IPv6 default route") {
		t.Fatalf("got %v", err)
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", masq, "sysctl -w net.ipv4.ip_forward=1", "ip -6 route show default",
		"sysctl -w net.ipv4.ip_forward=0", "nft delete table ip relnet_nat_relnet0")

	r = newRunner6(t, "0", "0", "1")
	r.Responses["sysctl -w net.ipv6.conf.all.forwarding=1"] = fake.Response{Err: errors.New("boom")}
	f := New(r).(ForwarderV2)
	if f.UpWith(ctx, Config{Ifname: "relnet0", IPv6: true}) == nil {
		t.Fatal("failed sysctl accepted")
	}
	check(t, r, "sysctl -n net.ipv4.ip_forward", "sysctl -w net.ipv4.ip_forward=1",
		"ip -6 route show default", "sysctl -n net.ipv6.conf.eth0.accept_ra", "sysctl -w net.ipv6.conf.eth0.accept_ra=2",
		masq6, "sysctl -n net.ipv6.conf.all.forwarding", "sysctl -w net.ipv6.conf.all.forwarding=1",
		"sysctl -w net.ipv4.ip_forward=0", "sysctl -w net.ipv6.conf.eth0.accept_ra=1", "nft delete table ip6 relnet_nat6_relnet0")
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	check(t, r)

	if New(r).(ForwarderV2).UpWith(ctx, Config{Ifname: "relnet0", IPv6: true, Uplink: "bad name"}) == nil {
		t.Fatal("bad uplink accepted")
	}
	if got := raKey("eth0.10"); got != "net.ipv6.conf.eth0/10.accept_ra" {
		t.Fatal(got)
	}
}
