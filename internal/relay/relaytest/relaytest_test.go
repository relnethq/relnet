package relaytest_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
)

var a, b, c = [32]byte{1}, [32]byte{2}, [32]byte{3}

func recvWithin(t *testing.T, conn relay.Conn, d time.Duration) (src [32]byte, pkt []byte, ok bool) {
	t.Helper()
	type res struct {
		src [32]byte
		pkt []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { s, p, err := conn.Recv(); ch <- res{s, p, err} }()
	select {
	case r := <-ch:
		return r.src, r.pkt, r.err == nil
	case <-time.After(d):
		return src, nil, false
	}
}

func TestHubForwardsOnlyBetweenPeers(t *testing.T) {
	h := relaytest.NewHub()
	defer h.Close()
	ca, cb, cc := h.Connect(a), h.Connect(b), h.Connect(c)
	h.Auth.Allow(1, a, b)

	if err := ca.Send(b, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	src, pkt, ok := recvWithin(t, cb, time.Second)
	if !ok || src != a || string(pkt) != "hi" {
		t.Fatalf("b got %v %q %v", src, pkt, ok)
	}
	// The way back works too (visibility is symmetric).
	_ = cb.Send(a, []byte("yo"))
	if src, _, ok := recvWithin(t, ca, time.Second); !ok || src != b {
		t.Fatal("a did not get b's answer")
	}
	// c is not a peer of a: dropped and counted.
	_ = ca.Send(c, []byte("x"))
	if _, _, ok := recvWithin(t, cc, 100*time.Millisecond); ok {
		t.Fatal("c got a packet without visibility")
	}
	if s := h.Stats(); s.DropNotPeer != 1 || s.Packets != 2 || s.Conns != 3 {
		t.Fatalf("stats %+v", s)
	}
	// Revoke stops forwarding.
	h.Auth.Revoke(1, a, b)
	_ = ca.Send(b, []byte("late"))
	if _, _, ok := recvWithin(t, cb, 100*time.Millisecond); ok {
		t.Fatal("forwarded after revoke")
	}
}

func TestHubReplaceKickAndFailClosed(t *testing.T) {
	h := relaytest.NewHub()
	defer h.Close()
	first := h.Connect(a)
	second := h.Connect(a)
	if _, _, err := first.Recv(); err == nil {
		t.Fatal("replaced connection still open")
	}
	h.Auth.Allow(1, a, b)
	cb := h.Connect(b)
	_ = cb.Send(a, []byte("to second"))
	if _, pkt, ok := recvWithin(t, second, time.Second); !ok || string(pkt) != "to second" {
		t.Fatal("new connection does not receive")
	}
	h.Kick(a)
	if _, _, err := second.Recv(); err == nil {
		t.Fatal("kicked connection still open")
	}
	if err := second.Send(b, nil); err == nil {
		t.Fatal("send on a closed connection")
	}
	// Peers failing closes the sender's connection.
	ca := h.Connect(a)
	h.Auth.FailPeers(1, errors.New("db down"))
	if err := ca.Send(b, []byte("x")); err == nil {
		t.Fatal("send succeeded with failing Peers")
	}
	if _, _, err := ca.Recv(); err == nil {
		t.Fatal("connection not closed after Peers failed")
	}
	d := h.Dialer(c)
	if conn, err := d(context.Background()); err != nil || conn == nil {
		t.Fatalf("dialer: %v", err)
	}
}

func TestHubQueueIsBoundedAndDoesNotBlock(t *testing.T) {
	h := relaytest.NewHub()
	defer h.Close()
	ca := h.Connect(a)
	h.Connect(b) // never reads
	h.Auth.Allow(1, a, b)
	done := make(chan struct{})
	go func() {
		for range relaytest.QueueLen + 100 {
			_ = ca.Send(b, []byte("p"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a slow receiver blocked the sender")
	}
	if s := h.Stats(); s.DropQueue != 100 {
		t.Fatalf("stats %+v", s)
	}
}

func TestAuth(t *testing.T) {
	au := relaytest.NewAuth()
	au.AddNode("rln_a", relay.Identity{NodeID: "node_a", NetPK: 7, WGKey: a})
	r, _ := http.NewRequest("GET", "/v1/relay", nil)
	if _, err := au.Authenticate(r); !errors.Is(err, relay.ErrUnauthorized) {
		t.Fatalf("no token: %v", err)
	}
	r.Header.Set("Authorization", "Bearer rln_a")
	id, err := au.Authenticate(r)
	if err != nil || id.WGKey != a || id.NetPK != 7 {
		t.Fatalf("auth: %+v %v", id, err)
	}
	ch := au.Changed(7)
	au.Allow(7, a, b)
	select {
	case <-ch:
	default:
		t.Fatal("Allow did not wake Changed")
	}
	if p, _ := au.Peers(context.Background(), id); !p[b] || len(p) != 1 {
		t.Fatalf("peers %v", p)
	}
	ch = au.Changed(7)
	au.RemoveNode("rln_a")
	select {
	case <-ch:
	default:
		t.Fatal("RemoveNode did not wake Changed")
	}
	if _, err := au.Authenticate(r); err == nil {
		t.Fatal("removed node authenticates")
	}
	if p, _ := au.Peers(context.Background(), relay.Identity{WGKey: b}); len(p) != 0 {
		t.Fatalf("visibility kept after removal: %v", p)
	}
	if au.PeersCalls() != 2 {
		t.Fatalf("calls %d", au.PeersCalls())
	}
}
