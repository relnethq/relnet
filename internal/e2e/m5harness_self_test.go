package e2e

// Tests of the M5 harness itself (m5harness_test.go): they need no M5
// stream, so they are green from E1 on and tell a scenario failure from a
// harness bug.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	cc "relnet/internal/controlclient"
	"relnet/internal/wg/wgnetstack"
)

// TestM5HarnessGates lists which M5 blocks are still stubs (a log, never a
// failure: the scenarios skip or fail on their own). The probes must not
// break the control server: the gate network is a throwaway.
func TestM5HarnessGates(t *testing.T) {
	t.Parallel()
	m := newM5(t)
	m.gateNetwork()
	var missing, landed []string
	for id, b := range m5Blocks {
		if b.missing(m) {
			missing = append(missing, id)
		} else {
			landed = append(landed, id)
		}
	}
	t.Logf("M5 static gates: landed %v, stubs %v", landed, missing)
	if _, err := m.admin.ListNetworks(context.Background()); err != nil {
		t.Fatalf("control after the probes: %v", err)
	}
}

// TestM5HarnessSite: a router site without the agent. A client wgnetstack
// talks WireGuard to the site's router stack (no filter); with the
// Forwarder up and SNAT, the client reaches billing-db on the LAN and the
// Internet host on the WAN, both seeing the router's own address; without
// SNAT they see the client's mesh IP; after Down nothing is forwarded.
func TestM5HarnessSite(t *testing.T) {
	sp8SkipRace(t)
	t.Parallel()
	m := &m5env{m4env: &m4env{}, tt: t}
	s := m.office(true)
	client := netip.MustParseAddr("100.64.0.2")
	router := netip.MustParseAddr("100.64.0.1")
	type side struct {
		priv, pub []byte
		port      int
	}
	mk := func() side {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return side{priv: k.Bytes(), pub: k.PublicKey().Bytes(), port: freeUDPPort(t)}
	}
	up := func(td tun.Device, self, peer side, allowed ...string) {
		dev := device.NewDevice(td, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1\n",
			hex.EncodeToString(self.priv), self.port, hex.EncodeToString(peer.pub), peer.port)
		for _, a := range allowed {
			cfg += "allowed_ip=" + a + "\n"
		}
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	a, b := mk(), mk()
	ep := channel.New(512, sp8MTU, "")
	s.build(t, router, ep)
	up(newChanTun(ep, nil), b, a, client.String()+"/32")
	ctd, cnet, err := wgnetstack.New(client, sp8MTU)
	if err != nil {
		t.Fatal(err)
	}
	up(ctd, a, b, router.String()+"/32", "0.0.0.0/0")
	dial := func(addr netip.Addr, port uint16) sp8Dialer {
		return func(ctx context.Context, p uint16) (net.Conn, error) {
			return cnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr, port))
		}
	}
	lan, wan := s.seg("lan"), s.seg("wan")
	ctx := context.Background()

	sp8MustBlock(t, dial(billingDB, 5432), 5432, blockedDial) // forwarding off until Up
	if err := s.fwd.Up(ctx, "netstack-router", true); err != nil {
		t.Fatal(err)
	}
	if _, err := sp8Echo(dial(billingDB, 5432), 5432, convergeTimeout); err != nil {
		t.Fatalf("client → billing-db:5432 through the router: %v", err)
	}
	lan.waitSeen(t, lan.router)
	if _, err := sp8Echo(dial(internetIP, 80), 80, convergeTimeout); err != nil {
		t.Fatalf("client → Internet host:80 through the router: %v", err)
	}
	wan.waitSeen(t, wan.router)

	if err := s.fwd.Up(ctx, "netstack-router", false); err != nil {
		t.Fatal(err)
	}
	if _, err := sp8Echo(dial(billingDB, 22), 22, convergeTimeout); err != nil {
		t.Fatalf("client → billing-db:22 without SNAT: %v", err)
	}
	lan.waitSeen(t, client)

	if err := s.fwd.Down(ctx); err != nil {
		t.Fatal(err)
	}
	sp8MustBlock(t, dial(billingDB, 5432), 5432, blockedDial)
	if on, snat, calls := s.fwd.state(); on || snat || strings.Join(calls, ",") != "up netstack-router snat=true,up netstack-router snat=false,down" {
		t.Fatalf("forwarder state %v %v %q", on, snat, calls)
	}
}

// TestM5HarnessHA: two controls on PostgreSQL behind the balancer: the
// admin API works through it, a change made through one instance is seen
// by the other, and after kill -9 of one the balancer keeps answering.
// Needs RELNET_TEST_PG; no stream H block (the single-instance stubs
// already share the database).
func TestM5HarnessHA(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM5(t, m5HA)
	if _, err := m.admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatalf("network create through the balancer: %v", err)
	}
	for _, c := range m.ctls {
		ns, err := m.direct(c).ListNetworks(ctx)
		if err != nil || len(ns) != 1 || ns[0].Name != "lab" {
			t.Fatalf("%s: networks %+v %v", c.id, ns, err)
		}
	}
	m.ctl("c1").kill()
	if _, err := m.direct(m.ctl("c1")).ListNetworks(ctx); err == nil {
		t.Fatal("a killed instance still answers")
	}
	for i := range 4 { // round robin: both backends would be tried
		if _, err := m.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}); err != nil {
			t.Fatalf("request %d through the balancer after kill: %v", i, err)
		}
	}
}
