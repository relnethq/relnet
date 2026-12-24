package filter

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

var (
	lanPrinter = netip.MustParsePrefix("10.20.0.7/32")
)

func lanRules(t0 time.Time) []Rule {
	return []Rule{
		{FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{514}},
		{FromLAN: true, SrcPrefix: lanNet, Src: peerB, Ports: []uint16{514}, Expires: t0.Add(time.Minute)}, // printer nested in it
		{FromLAN: true, SrcPrefix: lanNet, Src: peerA, Ports: []uint16{53, 443}, Expires: t0.Add(89*time.Second + time.Millisecond)},
		{FromLAN: true, SrcPrefix: lanPrinter, Src: other, All: true},
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.30.0.0/16"), Src: other, Ports: []uint16{80}, Expires: t0}, // expired
	}
}

const nftLANSets = `	set lan_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
		elements = { 10.20.0.0/24 . 100.64.0.2 . 443 timeout 90s, 10.20.0.0/24 . 100.64.0.2 . 53 timeout 90s, 10.20.0.0/24 . 100.64.0.3 . 514 timeout 60s }
	}
	set lan_all {
		type ipv4_addr . ipv4_addr
		flags interval,timeout
		elements = { 10.20.0.7/32 . 100.64.0.9 }
	}
	set lan_src {
		type ipv4_addr
		flags interval
		elements = { 10.20.0.0/24 }
	}
`

// Userspace backend: a table of its own.
const nftLANOwn = `table inet relnet_lan_relnet0
delete table inet relnet_lan_relnet0
table inet relnet_lan_relnet0 {
` + nftLANSets + `	chain forward {
		type filter hook forward priority filter; policy accept;
		oifname != "relnet0" accept
		iifname "relnet0" accept
		ct direction reply accept
		ct state related accept
		meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @lan_port accept
		meta l4proto { tcp, udp } ip saddr . ip daddr @lan_all accept
		drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "relnet0" ip saddr @lan_src masquerade
	}
}
`

const nftLANOwnEmpty = `table inet relnet_lan_relnet0
delete table inet relnet_lan_relnet0
table inet relnet_lan_relnet0 {
	set lan_port {
		type ipv4_addr . ipv4_addr . inet_service
		flags interval,timeout
	}
	set lan_all {
		type ipv4_addr . ipv4_addr
		flags interval,timeout
	}
	set lan_src {
		type ipv4_addr
		flags interval
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		oifname != "relnet0" accept
		iifname "relnet0" accept
		ct direction reply accept
		ct state related accept
		meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @lan_port accept
		meta l4proto { tcp, udp } ip saddr . ip daddr @lan_all accept
		drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "relnet0" ip saddr @lan_src masquerade
	}
}
`

func TestFW6_LANOwnTableGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	l, remove, err := NewLANIngress(context.Background(), r, "relnet0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Calls(); len(c) != 1 || c[0].Argv() != "nft -f -" || string(c[0].Stdin) != nftLANOwnEmpty {
		t.Fatalf("initial table: %q\n%s", r.Argvs(), r.Calls()[0].Stdin)
	}
	r.Reset()
	if err := l.Set(lanRules(t0)); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); got != nftLANOwn {
		t.Fatalf("got:\n%s\nwant:\n%s", got, nftLANOwn)
	}
	if len(r.Calls()) != 1 {
		t.Fatalf("conntrack on a first Set: %q", r.Argvs())
	}
	r.Reset()
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"nft delete table inet relnet_lan_relnet0",
		"conntrack -D -s 10.20.0.0 --mask-src 255.255.255.0 -d 100.64.0.2",
		"conntrack -D -s 10.20.0.0 --mask-src 255.255.255.0 -d 100.64.0.3",
		"conntrack -D -s 10.20.0.7 -d 100.64.0.3",
		"conntrack -D -s 10.20.0.7 -d 100.64.0.9",
		"conntrack -D -s 10.30.0.0 --mask-src 255.255.0.0 -d 100.64.0.9",
	}
	got := r.Argvs()
	slices.Sort(got[1:])
	if !slices.Equal(got, want) {
		t.Fatalf("remove:\n%q\nwant\n%q", got, want)
	}
}

// Kernel backend: the rules go into the filter's own table, before the
// forward chain's drop of what the LAN sends into the mesh, and the
// masquerade into a postrouting chain of that table.
func TestFW6_LANKernelTable(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	now := func() time.Time { return t0 }
	f, cleanup, err := NewNFT(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	l, remove, err := NewLANIngress(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	empty := string(r.Calls()[0].Stdin)
	if strings.Contains(empty, "relnet_lan_") || !strings.Contains(empty, "set lan_port") || strings.Contains(empty, "10.20.0.7/32 .") {
		t.Fatalf("LAN ingress on the kernel table:\n%s", empty)
	}
	r.Reset()
	if err := l.Set(lanRules(t0)); err != nil {
		t.Fatal(err)
	}
	got := string(r.Calls()[0].Stdin)
	// The M5 router table, plus the LAN part.
	want := strings.Replace(nftRouter, "\tchain input {", nftLANSets+"\tchain input {", 1)
	want = strings.Replace(want, "\t\toifname \"relnet0\" drop\n",
		"\t\tiifname != \"relnet0\" oifname \"relnet0\" meta l4proto { tcp, udp } ip saddr . ip daddr . th dport @lan_port accept\n"+
			"\t\tiifname != \"relnet0\" oifname \"relnet0\" meta l4proto { tcp, udp } ip saddr . ip daddr @lan_all accept\n"+
			"\t\toifname \"relnet0\" drop\n", 1)
	want = strings.TrimSuffix(want, "}\n") + "\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n" +
		"\t\toifname \"relnet0\" ip saddr @lan_src masquerade\n\t}\n}\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// Set keeps the LAN part; a failed SetForward too.
	r.Reset()
	if err := f.Set(self, routerRules(t0)); err != nil {
		t.Fatal(err)
	}
	if string(r.Calls()[0].Stdin) != want {
		t.Fatal("Set dropped the LAN ingress rules")
	}
	// Router off: no LAN rule (nor masquerade) without the forward chain.
	r.Reset()
	if err := SetForward(f, ForwardConfig{}); err != nil {
		t.Fatal(err)
	}
	if off := string(r.Calls()[0].Stdin); strings.Contains(off, "lan_") || strings.Contains(off, "masquerade") {
		t.Fatalf("LAN ingress without the router mode:\n%s", off)
	}
	if err := SetForward(f, ForwardConfig{On: true, Exit: true, Routes: allRoutes, Exclude: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}}); err != nil {
		t.Fatal(err)
	}
	// Remove: back to the M5 router table, flows flushed.
	r.Reset()
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); got != nftRouter {
		t.Fatalf("after remove:\n%s", got)
	}
	if n := len(r.Calls()); n != 6 {
		t.Fatalf("remove: %q", r.Argvs())
	}
	// Once the filter is gone, a new LAN ingress uses its own table.
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if _, _, err := NewLANIngress(context.Background(), r, "relnet0", now); err != nil {
		t.Fatal(err)
	}
	if string(r.Calls()[0].Stdin) != nftLANOwnEmpty {
		t.Fatalf("after the filter's cleanup:\n%s", r.Calls()[0].Stdin)
	}
}

// Revoking: the pairs (LAN prefix, node) that lost every rule get their
// conntrack entries deleted; the others not (the per-packet check cuts a
// removed port).
func TestFW6_LANRevokeFlushesConntrack(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	l, _, err := NewLANIngress(context.Background(), r, "relnet0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Set([]Rule{
		{FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{514, 22}},
		{FromLAN: true, SrcPrefix: lanPrinter, Src: peerA, Ports: []uint16{514}},
	}); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := l.Set([]Rule{{FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{514}}}); err != nil {
		t.Fatal(err)
	}
	got := r.Argvs()
	if want := []string{"nft -f -", "conntrack -D -s 10.20.0.7 -d 100.64.0.2"}; !slices.Equal(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	if strings.Contains(string(r.Calls()[0].Stdin), "100.64.0.2") {
		t.Fatal("revoked rule still in the table")
	}
	// conntrack failing (not installed, nothing to delete) is not an error.
	r.Func = func(c fake.Call) ([]byte, error) {
		if c.Name == "conntrack" {
			return nil, errors.New("exec: conntrack: not found")
		}
		return nil, nil
	}
	if err := l.Set(nil); err != nil {
		t.Fatal(err)
	}
}

func TestFW6_LANSetErrorsKeepOld(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	l, _, err := NewLANIngress(context.Background(), r, "relnet0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	good := Rule{FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{514}}
	if err := l.Set([]Rule{good}); err != nil {
		t.Fatal(err)
	}
	bad := map[string]Rule{
		"not FromLAN":         {SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{514}},
		"no prefix":           {FromLAN: true, Src: peerB, Ports: []uint16{514}},
		"prefix is the mesh":  {FromLAN: true, SrcPrefix: netip.MustParsePrefix("100.64.0.0/24"), Src: peerB, Ports: []uint16{514}},
		"prefix is all":       {FromLAN: true, SrcPrefix: netip.MustParsePrefix("0.0.0.0/0"), Src: peerB, All: true},
		"v6 all":              {FromLAN: true, SrcPrefix: netip.MustParsePrefix("::/0"), Src: netip.MustParseAddr("fd00::1"), All: true},
		"node not in mesh":    {FromLAN: true, SrcPrefix: lanPrinter, Src: netip.MustParseAddr("10.20.0.9"), Ports: []uint16{514}},
		"no node":             {FromLAN: true, SrcPrefix: lanPrinter, Ports: []uint16{514}},
		"family mismatch":     {FromLAN: true, SrcPrefix: lanPrinter, Src: netip.MustParseAddr("fd00::1"), Ports: []uint16{514}},
		"no ports":            {FromLAN: true, SrcPrefix: lanPrinter, Src: peerB},
		"port 0":              {FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, Ports: []uint16{0}},
		"forwards (Dst)":      {FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, All: true, Dst: lanNet},
		"forwards (Internet)": {FromLAN: true, SrcPrefix: lanPrinter, Src: peerB, All: true, Internet: true},
	}
	for name, b := range bad {
		r.Reset()
		if err := l.Set([]Rule{good, b}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(r.Calls()) != 0 {
			t.Errorf("%s: ran %q", name, r.Argvs())
		}
	}
	// nft failing: error, old rules kept, nothing flushed.
	r.Reset()
	r.Func = func(fake.Call) ([]byte, error) { return nil, errors.New("exit 1") }
	if l.Set(nil) == nil {
		t.Fatal("nft failure not reported")
	}
	if got := r.Argvs(); !slices.Equal(got, []string{"nft -f -"}) {
		t.Fatalf("after a failed load: %q", got)
	}
	r.Func = nil
	r.Reset()
	if err := l.Set(nil); err != nil {
		t.Fatal(err)
	}
	if got := r.Argvs(); !slices.Equal(got, []string{"nft -f -", "conntrack -D -s 10.20.0.7 -d 100.64.0.3"}) {
		t.Fatalf("the failed Set lost the old rules: %q", got)
	}
	if _, _, err := NewLANIngress(context.Background(), r, "bad name", nil); err == nil {
		t.Fatal("bad ifname accepted")
	}
}

// A LAN rule never opens anything without the router mode, nor in
// a non-router's forward chain.
func TestFW6_LANNeedsRouter(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	now := func() time.Time { return t0 }
	f, cleanup, err := NewNFT(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := f.Set(self, nil); err != nil {
		t.Fatal(err)
	}
	l, _, err := NewLANIngress(context.Background(), r, "relnet0", now)
	if err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if err := l.Set(lanRules(t0)); err != nil {
		t.Fatal(err)
	}
	if got := string(r.Calls()[0].Stdin); strings.Contains(got, "lan_") || strings.Contains(got, "10.20.0") {
		t.Fatalf("LAN rules on a non-router:\n%s", got)
	}
}

func TestFW6_LANMask(t *testing.T) {
	for p, want := range map[string]string{"10.0.0.0/8": "255.0.0.0", "10.20.0.0/23": "255.255.254.0", "fd00:1::/32": "ffff:ffff::"} {
		if got := net4or6Mask(netip.MustParsePrefix(p)); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	got := conntrackArgs(lanPair{netip.MustParsePrefix("fd00:1::/32"), netip.MustParsePrefix("fd8a::1/128")})
	if want := []string{"-D", "-f", "ipv6", "-s", "fd00:1::", "--mask-src", "ffff:ffff::", "-d", "fd8a::1"}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
