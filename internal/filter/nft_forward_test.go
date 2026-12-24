package filter

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

const nftRouter = `table inet relnet_relnet0
delete table inet relnet_relnet0
table inet relnet_relnet0 {
	set allow_all {
		type ipv4_addr
		flags timeout
	}
	set allow_port {
		type ipv4_addr . inet_service
		flags timeout
		elements = { 100.64.0.2 . 22 }
	}
	set allow_icmp {
		type ipv4_addr
		flags timeout
		elements = { 100.64.0.2 }
	}
	set fwd_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
		elements = { 100.64.0.2 . 10.20.0.0/24 . 443 timeout 90s, 100.64.0.2 . 10.20.0.5/32 . 5432, 100.64.0.2 . 10.30.0.0/16 . 5432 timeout 3600s }
	}
	set fwd_all {
		type ipv4_addr . ipv4_addr
		flags interval,timeout
		elements = { 100.64.0.3 . 10.20.0.0/24 }
	}
	set fwd_icmp {
		type ipv4_addr . ipv4_addr
		flags interval,timeout
		elements = { 100.64.0.2 . 10.20.0.0/24 timeout 90s, 100.64.0.2 . 10.30.0.0/16 timeout 3600s, 100.64.0.3 . 10.20.0.0/24 }
	}
	set internet_all {
		type ipv4_addr
		flags timeout
		elements = { 100.64.0.9 }
	}
	set internet_port {
		type ipv4_addr . inet_service
		flags timeout
		elements = { 100.64.0.3 . 443 timeout 60s }
	}
	set internet_icmp {
		type ipv4_addr
		flags timeout
		elements = { 100.64.0.3 timeout 60s, 100.64.0.9 }
	}
	set not_internet {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 203.0.113.7/32, 224.0.0.0/3 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "relnet0" accept
		meta nfproto ipv6 drop
		ct direction reply accept
		ip daddr != 100.64.0.1 drop
		meta l4proto { tcp, udp } ip saddr @allow_all accept
		meta l4proto { tcp, udp } ip saddr . th dport @allow_port accept
		icmp type echo-request ip saddr @allow_icmp accept
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "relnet0" oifname "relnet0" drop
		iifname != "relnet0" oifname != "relnet0" accept
		meta nfproto ipv6 drop
		ct direction reply accept
		oifname "relnet0" ct state related accept
		oifname "relnet0" drop
		ip daddr 100.64.0.0/10 drop
		ip daddr { 203.0.113.7/32 } drop
		meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @fwd_port accept
		meta l4proto { tcp, udp } ip saddr . ip daddr @fwd_all accept
		icmp type echo-request ip saddr . ip daddr @fwd_icmp accept
		ip daddr @not_internet drop
		meta l4proto { tcp, udp } ip saddr @internet_all accept
		meta l4proto { tcp, udp } ip saddr . th dport @internet_port accept
		icmp type echo-request ip saddr @internet_icmp accept
		drop
	}
}
`

func routerRules(t0 time.Time) []Rule {
	return []Rule{
		{Src: peerA, Ports: []uint16{22}}, // to self
		{Src: peerA, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.20.0.5/32")},
		{Src: peerA, Ports: []uint16{443}, Dst: netip.MustParsePrefix("10.20.0.0/24"), Expires: t0.Add(89*time.Second + time.Millisecond)},
		{Src: peerA, Ports: []uint16{443}, Dst: netip.MustParsePrefix("10.20.0.9/32")},                              // nested in the /24: dropped
		{Src: peerA, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.30.0.0/16"), Expires: t0.Add(time.Hour)}, // other prefix, same key
		{Src: peerA, Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.30.1.0/24"), Expires: t0.Add(time.Minute)},
		{Src: peerB, All: true, Dst: netip.MustParsePrefix("10.20.0.0/24")},
		{Src: peerB, Ports: []uint16{443}, Internet: true, Expires: t0.Add(time.Minute)},
		{Src: other, All: true, Internet: true},
		{Src: other, All: true, Dst: netip.MustParsePrefix("10.40.0.0/16"), Expires: t0}, // expired: omitted
	}
}

func TestFWNFTRouterGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	f, _, err := NewNFT(context.Background(), r, "relnet0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	// Not a router yet: forwarding rules are not loaded anywhere, and a
	// Dst rule's port does not open self.
	r.Reset()
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	plain := string(r.Calls()[0].Stdin)
	for _, bad := range []string{"10.20.0", "fwd_", "internet", "5432", "443", "100.64.0.9"} {
		if strings.Contains(plain, bad) {
			t.Errorf("table of a non-router mentions %q:\n%s", bad, plain)
		}
	}
	if !strings.Contains(plain, `iifname "relnet0" drop`) {
		t.Errorf("non-router table without forward drop:\n%s", plain)
	}

	// Router: the same rules render the forward sets.
	r.Reset()
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}}); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); got != nftRouter {
		t.Fatalf("got:\n%s\nwant:\n%s", got, nftRouter)
	}
	// Set keeps the router mode.
	r.Reset()
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); got != nftRouter {
		t.Fatalf("Set dropped the router mode:\n%s", got)
	}
	// Off: back to the plain table.
	r.Reset()
	if err := SetForward(f, ForwardConfig{}); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); got != plain {
		t.Fatalf("off:\n%s", got)
	}
}

// AllowLAN removes RFC 1918 from not_internet, never the mesh or
// link-local.
func TestFWNFTAllowLAN(t *testing.T) {
	got := nftScript("relnet_relnet0", "relnet0", self, nil, &ForwardConfig{On: true, Exit: true, Routes: allRoutes, AllowLAN: true}, time.Now())
	want := "elements = { 0.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 }"
	if !strings.Contains(got, want) {
		t.Fatalf("not_internet:\n%s", got)
	}
}

// Before the first Set the router table is default deny: sets empty, no
// accept rule for anything from the mesh.
func TestFWNFTRouterBeforeSet(t *testing.T) {
	got := nftScript("relnet_relnet0", "relnet0", netip.Addr{}, nil, &ForwardConfig{On: true, Exit: true, Routes: allRoutes}, time.Now())
	i := strings.Index(got, "chain forward")
	fwd := got[i:]
	if strings.Contains(fwd, "@fwd_") || strings.Contains(fwd, "@internet") || !strings.Contains(fwd, "\t\tdrop\n") {
		t.Fatalf("forward chain before Set:\n%s", fwd)
	}
}

func TestFWNFTSetForwardErrorKeepsOld(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	f, _, err := NewNFT(context.Background(), r, "relnet0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	r.Func = func(fake.Call) ([]byte, error) { return nil, errors.New("exit 1") }
	if SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes}) == nil {
		t.Fatal("nft failure not reported")
	}
	if SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{{}}}) == nil {
		t.Fatal("invalid exclusion accepted")
	}
	// The failed SetForward did not switch the mode: the next Set renders
	// the plain table.
	r.Func = nil
	r.Reset()
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r.Calls()[0].Stdin), "fwd_") {
		t.Fatal("router mode on after a failed SetForward")
	}
	// A failed Set keeps the previous rules for SetForward.
	r.Func = func(fake.Call) ([]byte, error) { return nil, errors.New("exit 1") }
	if f.Set(self, nil) == nil {
		t.Fatal("nft failure not reported")
	}
	r.Func = nil
	r.Reset()
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}}); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); got != nftRouter {
		t.Fatalf("SetForward after a failed Set:\n%s", got)
	}
}
