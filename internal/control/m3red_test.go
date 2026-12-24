//go:build m3red

package control_test

// Red tests for M3. Run with
// `go test -tags m3red ./internal/control`. After F0 all six fail; streams
// A (relay) and C (C1: probe_key, relays in the netmap) turn them green.

import (
	"context"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
)

// relayEnv: relay on, a network with policy, and an auth key for it.
func relayEnv(t *testing.T, policy string) (*env, string) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: policy}))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	return e, key.Key
}

func TestM3RedNetmapHasRelays(t *testing.T) {
	e, key := relayEnv(t, "open")
	a := e.registerWithProbe(key, "a")
	m := must[*cc.NetMap](t)(e.client(a.NodeKey).NetMap(context.Background(), -1, 0))
	if len(m.Relays) != 1 || m.Relays[0].URL != "/v1/relay" {
		t.Fatalf("relays: %+v", m.Relays)
	}
}

func TestM3RedPeerSeesProbeKey(t *testing.T) {
	e, key := relayEnv(t, "open")
	a := e.registerWithProbe(key, "a")
	b := e.registerWithProbe(key, "b")
	m := must[*cc.NetMap](t)(e.client(b.NodeKey).NetMap(context.Background(), -1, 0))
	if len(m.Peers) != 1 || m.Peers[0].ProbeKey == nil || *m.Peers[0].ProbeKey != a.Probe {
		t.Fatalf("b's view of a: %+v", m.Peers)
	}
}

func TestM3RedRelayRefusesPairWithoutGrant(t *testing.T) {
	e, key := relayEnv(t, "grants")
	ctx := context.Background()
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	c, d := e.registerWithProbe(key, "c"), e.registerWithProbe(key, "d")
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:c", Target: "node:d", Ports: []int{22}}))
	ra := must[relay.Conn](t)(e.dialRelay(a.NodeKey))
	rb := must[relay.Conn](t)(e.dialRelay(b.NodeKey))
	rc := must[relay.Conn](t)(e.dialRelay(c.NodeKey))
	rd := must[relay.Conn](t)(e.dialRelay(d.NodeKey))
	// Granted pair: delivered.
	if err := rc.Send(d.WG, []byte("granted")); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := relayRecv(rd, 2*time.Second); !ok {
		t.Fatal("granted pair not forwarded")
	}
	// No grant: never delivered.
	_ = ra.Send(b.WG, []byte("denied"))
	if _, _, ok, _ := relayRecv(rb, 500*time.Millisecond); ok {
		t.Fatal("relay forwarded between nodes without a grant")
	}
}

func TestM3RedRelayStopsOnRevoke(t *testing.T) {
	e, key := relayEnv(t, "grants")
	ctx := context.Background()
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	g := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{22}}))
	ra := must[relay.Conn](t)(e.dialRelay(a.NodeKey))
	rb := must[relay.Conn](t)(e.dialRelay(b.NodeKey))
	_ = ra.Send(b.WG, []byte("before"))
	if _, _, ok, _ := relayRecv(rb, 2*time.Second); !ok {
		t.Fatal("granted pair not forwarded")
	}
	if err := e.admin.RevokeAccess(ctx, "lab", g.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // revocation must take effect within 1 s
	_ = ra.Send(b.WG, []byte("after"))
	if _, _, ok, _ := relayRecv(rb, 500*time.Millisecond); ok {
		t.Fatal("relay still forwards after the grant was revoked")
	}
}

func TestM3RedDeleteNodeClosesRelay(t *testing.T) {
	e, key := relayEnv(t, "open")
	a := e.registerWithProbe(key, "a")
	ra := must[relay.Conn](t)(e.dialRelay(a.NodeKey))
	must[int](t)(e.admin.Do(context.Background(), "DELETE", "/v1/networks/lab/nodes/"+a.Node.ID, nil, nil, nil))
	if _, _, _, err := relayRecv(ra, time.Second); err == nil {
		t.Fatal("relay connection of a deleted node still open after 1 s")
	}
}

func TestM3RedDeleteNetworkClosesRelay(t *testing.T) {
	e, key := relayEnv(t, "open")
	a, b := e.registerWithProbe(key, "a"), e.registerWithProbe(key, "b")
	ra := must[relay.Conn](t)(e.dialRelay(a.NodeKey))
	rb := must[relay.Conn](t)(e.dialRelay(b.NodeKey))
	must[int](t)(e.admin.Do(context.Background(), "DELETE", "/v1/networks/lab", nil, nil, nil))
	for _, c := range []relay.Conn{ra, rb} {
		if _, _, _, err := relayRecv(c, time.Second); err == nil {
			t.Fatal("relay connection still open 1 s after its network was deleted")
		}
	}
}
