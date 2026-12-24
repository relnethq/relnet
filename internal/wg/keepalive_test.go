package wg

import (
	"bytes"
	"crypto/ecdh"
	"net/netip"
	"testing"
	"time"

	"relnet/internal/wg/wgnetstack"
)

// Of two nodes that add each other at once, exactly one enables keepalive
// (and so initiates) right away: the one with the lower public key.
func TestDeferKeepalivesTieBreak(t *testing.T) {
	a, b := key(0x11), key(0x22)
	pub := func(priv [32]byte) (k [32]byte) {
		p, _ := ecdh.X25519().NewPrivateKey(priv[:])
		copy(k[:], p.PublicKey().Bytes())
		return k
	}
	pa, pb := pub(a), pub(b)
	cfg := func(priv, peer [32]byte) Config {
		return Config{PrivateKey: priv, Peers: []Peer{{PublicKey: peer, Endpoint: ep1, AllowedIPs: pfx("100.64.0.1/32"), Keepalive: 25 * time.Second}}}
	}
	ca, cb := cfg(a, pb), cfg(b, pa)
	da, db := computeDelta(&Config{PrivateKey: a}, ca), computeDelta(&Config{PrivateKey: b}, cb)
	ka, kb := deferKeepalives(&Config{PrivateKey: a}, ca, &da), deferKeepalives(&Config{PrivateKey: b}, cb, &db)
	if len(ka)+len(kb) != 1 {
		t.Fatalf("deferred on a: %d, on b: %d; want exactly one side", len(ka), len(kb))
	}
	lowerIsA := bytes.Compare(pa[:], pb[:]) < 0
	if lowerIsA != (len(kb) == 1) || (da.Peers[0].Keepalive == nil) == lowerIsA {
		t.Fatalf("the lower key must initiate: a<b=%v, deferred a=%d b=%d", lowerIsA, len(ka), len(kb))
	}
	// An existing peer, a peer without keepalive and a removal are never deferred.
	high, low := a, b
	if lowerIsA {
		high, low = b, a
	}
	c := cfg(high, pub(low))
	d := computeDelta(&c, c)
	if k := deferKeepalives(&c, c, &d); len(k) != 0 {
		t.Fatal("existing peer deferred")
	}
	c0 := cfg(high, pub(low))
	c0.Peers[0].Keepalive = 0
	d = computeDelta(&Config{PrivateKey: high}, c0)
	if k := deferKeepalives(&Config{PrivateKey: high}, c0, &d); len(k) != 0 {
		t.Fatal("peer without keepalive deferred")
	}
}

// The deferred keepalive is enabled after keepaliveDelay.
func TestUserspaceEnablesDeferredKeepalive(t *testing.T) {
	old := keepaliveDelay
	keepaliveDelay = 20 * time.Millisecond
	t.Cleanup(func() { keepaliveDelay = old })

	tdev, _, err := wgnetstack.New(netip.MustParseAddr("100.64.0.9"), 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := NewUserspace(tdev, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	u := dev.(*userspace)
	// Find a peer key below our public key so the keepalive is deferred.
	priv := key(0x42)
	p, _ := ecdh.X25519().NewPrivateKey(priv[:])
	self := p.PublicKey().Bytes()
	peer := key(0x01)
	if bytes.Compare(self, peer[:]) <= 0 {
		t.Skip("unlucky key")
	}
	c := Config{PrivateKey: priv, Peers: []Peer{{PublicKey: peer, AllowedIPs: pfx("100.64.0.1/32"), Keepalive: 25 * time.Second}}}
	if err := dev.Apply(c); err != nil {
		t.Fatal(err)
	}
	ka := func() time.Duration {
		u.mu.Lock()
		defer u.mu.Unlock()
		ps, err := u.peers()
		if err != nil || len(ps) != 1 {
			t.Fatalf("peers %v %v", ps, err)
		}
		return ps[0].Keepalive
	}
	if got := ka(); got != 0 {
		t.Fatalf("keepalive enabled at once (%s), want deferred", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for ka() != 25*time.Second {
		if time.Now().After(deadline) {
			t.Fatal("deferred keepalive never enabled")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
