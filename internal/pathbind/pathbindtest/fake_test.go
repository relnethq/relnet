package pathbindtest_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/pathbind"
	"relnet/internal/pathbind/pathbindtest"
	"relnet/internal/pathsel"
)

func TestVirtual(t *testing.T) {
	if got := pathbindtest.Virtual(1).String(); got != "[fd52:4c4e:6574::1]:1" {
		t.Fatal(got)
	}
	if got := pathbindtest.Virtual(0x1234).String(); got != "[fd52:4c4e:6574::1234]:1" {
		t.Fatal(got)
	}
	if !pathbind.VirtualPrefix.Contains(pathbindtest.Virtual(7).Addr()) {
		t.Fatal("outside VirtualPrefix")
	}
}

func TestFakeRecordsAndProgramsPaths(t *testing.T) {
	f := pathbindtest.New()
	a, b, legacy := [32]byte{1}, [32]byte{2}, [32]byte{3}
	pk := [32]byte{9}
	f.SetPeers([]pathbind.PeerInfo{{Key: a, Probe: &pk}, {Key: legacy}, {Key: b, Probe: &pk}})
	va, vb := f.VirtualEndpoint(a), f.VirtualEndpoint(b)
	if va != pathbindtest.Virtual(1) || vb != pathbindtest.Virtual(2) || f.VirtualEndpoint(legacy).IsValid() {
		t.Fatalf("virtual: %s %s %s", va, vb, f.VirtualEndpoint(legacy))
	}
	// Stable across updates; removed peers lose theirs, new ones never reuse.
	f.SetPeers([]pathbind.PeerInfo{{Key: b, Probe: &pk}})
	f.SetPeers([]pathbind.PeerInfo{{Key: b, Probe: &pk}, {Key: a, Probe: &pk}})
	if f.VirtualEndpoint(b) != vb || f.VirtualEndpoint(a) != pathbindtest.Virtual(3) {
		t.Fatalf("after updates: a=%s b=%s", f.VirtualEndpoint(a), f.VirtualEndpoint(b))
	}
	if n := len(f.PeerSets()); n != 3 {
		t.Fatalf("%d SetPeers recorded", n)
	}

	f.SetPath(b, pathsel.Route{Candidate: pathsel.Candidate{Kind: pathsel.Relay}, Since: time.Unix(1, 0)})
	select {
	case <-f.Changes():
	default:
		t.Fatal("SetPath did not signal")
	}
	if p := f.Paths(); p[b].Kind != pathsel.Relay || len(p) != 1 {
		t.Fatalf("paths %v", p)
	}
	c := []netip.AddrPort{netip.MustParseAddrPort("192.168.1.5:51820")}
	f.SetCandidates(c)
	if !slices.Equal(f.Candidates(), c) {
		t.Fatal("candidates")
	}
	f.SetSTUN(c)
	if len(f.STUNSets()) != 1 {
		t.Fatal("stun")
	}
}

func TestFakeConnBind(t *testing.T) {
	f := pathbindtest.New()
	var b conn.Bind = f
	fns, port, err := b.Open(0)
	if err != nil || port != 51820 || len(fns) != 1 {
		t.Fatalf("open: %v %d", err, port)
	}
	if _, _, err := b.Open(1); err == nil {
		t.Fatal("double open")
	}
	ep, err := b.ParseEndpoint("[fd52:4c4e:6574::1]:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Send([][]byte{{1}, {2}}, ep); err != nil || f.Sent() != 2 {
		t.Fatalf("send: %v %d", err, f.Sent())
	}
	done := make(chan error, 1)
	go func() { _, err := fns[0](nil, nil, nil); done <- err }()
	b.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("receive returned nil after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("receive did not return after Close")
	}
	if _, _, err := b.Open(51821); err != nil {
		t.Fatal(err)
	}
	if err := f.Shutdown(); err != nil || f.Shutdowns() != 1 || !slices.Equal(f.Opens(), []uint16{51820, 51821}) {
		t.Fatalf("shutdown %v %d %v", err, f.Shutdowns(), f.Opens())
	}
}

// M6: Rebind is counted.
func TestRebind(t *testing.T) {
	f := pathbindtest.New()
	_ = f.Rebind()
	_ = f.Rebind()
	if f.Rebinds() != 2 {
		t.Fatalf("rebinds %d", f.Rebinds())
	}
}
