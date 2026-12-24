package wg_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

type node struct {
	priv [32]byte
	pub  [32]byte
	ip   netip.Addr
	port int
	dev  wg.Device
	net  *netstack.Net
}

func newNode(t *testing.T, ip string) *node {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{ip: netip.MustParseAddr(ip), port: freeUDPPort(t)}
	copy(n.priv[:], k.Bytes())
	copy(n.pub[:], k.PublicKey().Bytes())
	tdev, tnet, err := wgnetstack.New(n.ip, 1280)
	if err != nil {
		t.Fatal(err)
	}
	n.net = tnet
	n.dev, err = wg.NewUserspace(tdev, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.dev.Close() })
	return n
}

func (n *node) peer(ep bool) wg.Peer {
	p := wg.Peer{PublicKey: n.pub, AllowedIPs: []netip.Prefix{netip.PrefixFrom(n.ip, 32)}, Keepalive: time.Second}
	if ep {
		p.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(n.port))
	}
	return p
}

func (n *node) apply(t *testing.T, peers ...wg.Peer) {
	t.Helper()
	if err := n.dev.Apply(wg.Config{PrivateKey: n.priv, ListenPort: n.port, Peers: peers}); err != nil {
		t.Fatal(err)
	}
}

func (n *node) serveEcho(t *testing.T, port uint16) {
	t.Helper()
	ln, err := n.net.ListenTCPAddrPort(netip.AddrPortFrom(n.ip, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
}

func echo(from, to *node, port uint16, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := from.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.ip, port))
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	msg := []byte("ping " + to.ip.String())
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != string(msg) {
		return errors.New("echo mismatch")
	}
	return nil
}

func status(t *testing.T, n *node, peer [32]byte) wg.PeerStatus {
	t.Helper()
	st, err := n.dev.Status()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range st {
		if s.PublicKey == peer {
			return s
		}
	}
	t.Fatalf("peer not in status")
	return wg.PeerStatus{}
}

// waitHandshake waits until n has a session with peer.
func waitHandshake(t *testing.T, n, peer *node) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for status(t, n, peer.pub).LastHandshake.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("no handshake in 10s")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func TestUserspaceEchoAddPeerKeepsSessionRemoveCuts(t *testing.T) {
	a, b, c := newNode(t, "100.64.0.1"), newNode(t, "100.64.0.2"), newNode(t, "100.64.0.3")
	// Sessions come from the keepalive handshake (no traffic yet): traffic
	// sent while the other end is still being configured can start a second
	// handshake that crosses the first, and wireguard-go then discards both
	// until its 5 s retransmit (slow enough to time out under -race).
	b.apply(t, a.peer(true))
	a.apply(t, b.peer(true))
	waitHandshake(t, a, b)
	b.serveEcho(t, 7)
	c.serveEcho(t, 7)
	if err := echo(a, b, 7, 10*time.Second); err != nil {
		t.Fatalf("a→b: %v", err)
	}
	hs := status(t, a, b.pub).LastHandshake
	if hs.IsZero() {
		t.Fatal("no handshake recorded")
	}

	// Adding a 3rd peer must not reset the session with b.
	c.apply(t, a.peer(true))
	a.apply(t, b.peer(true), c.peer(true))
	waitHandshake(t, a, c)
	if err := echo(a, c, 7, 10*time.Second); err != nil {
		t.Fatalf("a→c: %v", err)
	}
	if err := echo(a, b, 7, 5*time.Second); err != nil {
		t.Fatalf("a→b after adding c: %v", err)
	}
	if got := status(t, a, b.pub).LastHandshake; !got.Equal(hs) {
		t.Fatalf("handshake with b changed: %v → %v", hs, got)
	}

	// Removing b cuts traffic to it; c keeps working.
	a.apply(t, c.peer(true))
	if err := echo(a, b, 7, 1500*time.Millisecond); err == nil {
		t.Fatal("traffic to removed peer still flows")
	}
	if err := echo(a, c, 7, 5*time.Second); err != nil {
		t.Fatalf("a→c after removing b: %v", err)
	}
	st, err := a.dev.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 1 || st[0].PublicKey != c.pub {
		t.Fatalf("status after remove: %+v", st)
	}
}

func TestUserspaceRoamedEndpointSurvivesApply(t *testing.T) {
	a, b := newNode(t, "100.64.0.1"), newNode(t, "100.64.0.2")
	// b believes a is at a dead port; a knows b's real address.
	stale := netip.MustParseAddrPort("127.0.0.1:9")
	pa := a.peer(false)
	pa.Endpoint = stale
	b.apply(t, pa)
	a.apply(t, b.peer(true))
	waitHandshake(t, a, b)
	b.serveEcho(t, 7)
	if err := echo(a, b, 7, 10*time.Second); err != nil {
		t.Fatalf("a→b: %v", err)
	}
	real := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(a.port))
	if got := status(t, b, a.pub).Endpoint; got != real {
		t.Fatalf("b did not roam to a: %v", got)
	}
	// Same config again: endpoint= must not be resent, the roamed one stays.
	b.apply(t, pa)
	if got := status(t, b, a.pub).Endpoint; got != real {
		t.Fatalf("roamed endpoint overwritten: %v", got)
	}
	a.serveEcho(t, 8)
	if err := echo(b, a, 8, 5*time.Second); err != nil {
		t.Fatalf("b→a after re-apply: %v", err)
	}
}

func TestUserspaceApplyAfterClose(t *testing.T) {
	a := newNode(t, "100.64.0.1")
	a.dev.Close()
	if err := a.dev.Apply(wg.Config{PrivateKey: a.priv}); err == nil {
		t.Fatal("apply on closed device must fail")
	}
}

// Two nodes that add each other at the same instant (a grant reaching both
// ends together) get a session at once, not after WireGuard's 5 s
// handshake retransmit: only one of them initiates.
func TestUserspaceSimultaneousAddConnectsAtOnce(t *testing.T) {
	a, b := newNode(t, "100.64.0.1"), newNode(t, "100.64.0.2")
	for _, n := range []*node{a, b} {
		n.apply(t) // up, keys set, no peers
	}
	b.serveEcho(t, 8080)
	pa, pb := a.peer(true), b.peer(true)
	pa.Keepalive, pb.Keepalive = 25*time.Second, 25*time.Second
	start := time.Now()
	done := make(chan struct{})
	go func() { b.apply(t, pa); close(done) }()
	a.apply(t, pb)
	<-done
	deadline := start.Add(4 * time.Second)
	for {
		hs := status(t, a, b.pub).LastHandshake
		if !hs.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no handshake %s after adding each other (handshake collision?)", time.Since(start))
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("handshake after %s", time.Since(start).Round(time.Millisecond))
}
