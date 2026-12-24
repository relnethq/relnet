//go:build privileged && linux

package wg_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/wg"
)

// Root + Linux with the wireguard module, wg and nft:
// sudo -E go test -tags privileged ./internal/wg/

func TestPrivilegedKernelBackend(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	x := execx.New()
	if ok, err := wg.KernelAvailable(ctx, x); !ok {
		t.Skipf("kernel backend unavailable: %v", err)
	}
	const ifname = "relnetk0"

	// A previous run "crashed" leaving the interface behind.
	stale, _, err := wg.NewKernel(ctx, x, ifname, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	_ = stale // never closed on purpose
	dev, name, err := wg.NewKernel(ctx, x, ifname, t.Logf)
	if err != nil {
		t.Fatalf("adopting stale interface: %v", err)
	}
	if name != ifname {
		t.Fatal(name)
	}
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var priv, pub [32]byte
	copy(priv[:], k.Bytes())
	copy(pub[:], p.PublicKey().Bytes())
	cfg := wg.Config{PrivateKey: priv, ListenPort: 51999, Peers: []wg.Peer{{
		PublicKey: pub, Endpoint: netip.MustParseAddrPort("192.0.2.1:51820"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.127.0.2/32")}, Keepalive: 25 * time.Second,
	}}}
	if err := dev.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Peers[0].AllowedIPs = append(cfg.Peers[0].AllowedIPs, netip.MustParsePrefix("100.127.0.3/32"))
	if err := dev.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	st, err := dev.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 1 || st[0].PublicKey != pub {
		t.Fatalf("status %+v", st)
	}

	f, cleanup, err := filter.NewNFT(ctx, x, ifname, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Set(netip.MustParseAddr("100.127.0.1"), []filter.Rule{
		{Src: netip.MustParseAddr("100.127.0.2"), Ports: []uint16{5432}, Expires: time.Now().Add(time.Minute)},
		{Src: netip.MustParseAddr("100.127.0.3"), All: true},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Run(ctx, "nft", "list", "table", "inet", "relnet_"+ifname); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Run(ctx, "nft", "list", "table", "inet", "relnet_"+ifname); err == nil {
		t.Fatal("nft table still there after cleanup")
	}

	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := net.InterfaceByName(ifname); err == nil {
		t.Fatal("kernel interface still exists after Close")
	}
}
