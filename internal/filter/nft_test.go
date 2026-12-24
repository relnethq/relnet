package filter

import (
	"context"
	"errors"
	"testing"
	"time"

	"relnet/internal/execx/fake"
)

const nftDenyAll = `table inet relnet_relnet0
delete table inet relnet_relnet0
table inet relnet_relnet0 {
	set allow_all {
		type ipv4_addr
		flags timeout
	}
	set allow_port {
		type ipv4_addr . inet_service
		flags timeout
	}
	set allow_icmp {
		type ipv4_addr
		flags timeout
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != "relnet0" accept
		meta nfproto ipv6 drop
		ct direction reply accept
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname != "relnet0" oifname != "relnet0" accept
		ct direction reply accept
		iifname "relnet0" drop
	}
}
`

const nftRules = `table inet relnet_relnet0
delete table inet relnet_relnet0
table inet relnet_relnet0 {
	set allow_all {
		type ipv4_addr
		flags timeout
		elements = { 100.64.0.3 }
	}
	set allow_port {
		type ipv4_addr . inet_service
		flags timeout
		elements = { 100.64.0.2 . 22 timeout 90s, 100.64.0.2 . 5432, 100.64.0.3 . 80 timeout 3600s }
	}
	set allow_icmp {
		type ipv4_addr
		flags timeout
		elements = { 100.64.0.2, 100.64.0.3 }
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
		iifname != "relnet0" oifname != "relnet0" accept
		ct direction reply accept
		iifname "relnet0" drop
	}
}
`

func TestNFTGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	r := &fake.Runner{}
	f, cleanup, err := NewNFT(context.Background(), r, "relnet0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	calls := r.Calls()
	if len(calls) != 1 || calls[0].Argv() != "nft -f -" || string(calls[0].Stdin) != nftDenyAll {
		t.Fatalf("initial load: %q\n%s", r.Argvs(), calls[0].Stdin)
	}

	r.Reset()
	err = f.Set(self, []Rule{
		{Src: peerA, Ports: []uint16{5432}},
		{Src: peerA, Ports: []uint16{22}, Expires: t0.Add(89*time.Second + time.Millisecond)}, // rounds up to 90s
		{Src: peerB, All: true},
		{Src: peerB, Ports: []uint16{80}, Expires: t0.Add(time.Hour)}, // redundant with All, harmless
		{Src: other, All: true, Expires: t0},                          // expired: omitted
	})
	if err != nil {
		t.Fatal(err)
	}
	calls = r.Calls()
	if len(calls) != 1 || string(calls[0].Stdin) != nftRules {
		t.Fatalf("got:\n%s\nwant:\n%s", calls[0].Stdin, nftRules)
	}

	r.Reset()
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if got := r.Argvs(); len(got) != 1 || got[0] != "nft delete table inet relnet_relnet0" {
		t.Fatalf("cleanup %q", got)
	}
}

func TestNFTSetErrors(t *testing.T) {
	r := &fake.Runner{}
	f, _, err := NewNFT(context.Background(), r, "relnet0", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if f.Set(self, []Rule{{Src: peerA}}) == nil {
		t.Fatal("invalid rule accepted")
	}
	if len(r.Calls()) != 0 {
		t.Fatal("nft ran for an invalid rule set")
	}
	r.Func = func(fake.Call) ([]byte, error) { return []byte("Error: syntax"), errors.New("exit 1") }
	if f.Set(self, nil) == nil {
		t.Fatal("nft failure not reported")
	}
	if _, _, err := NewNFT(context.Background(), r, "relnet0", nil); err == nil {
		t.Fatal("NewNFT ignored load failure")
	}
	if _, _, err := NewNFT(context.Background(), &fake.Runner{}, "bad name", nil); err == nil {
		t.Fatal("bad ifname accepted")
	}
}

func TestNFTTableName(t *testing.T) {
	if got := nftTableName("wg-mesh.1"); got != "relnet_wg_mesh_1" {
		t.Fatal(got)
	}
}
