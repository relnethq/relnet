package meshtest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"relnet/internal/clock"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
	"relnet/internal/relaymesh/meshtest"
)

type inst struct {
	m   *meshtest.Mesh
	srv relay.Server
	url string
}

func start(t *testing.T, c *meshtest.Cluster, id string, auth *relaytest.Auth) *inst {
	m := c.Join(id)
	srv := relay.NewServerWith(auth, relay.Limits{}, clock.Real(), func(string, ...any) {}, relay.Options{Remote: m})
	m.Attach(srv)
	hs := httptest.NewServer(http.HandlerFunc(srv.ServeHTTP))
	t.Cleanup(func() { srv.Close(); hs.Close() })
	return &inst{m: m, srv: srv, url: hs.URL + "/v1/relay"}
}

func dial(t *testing.T, in *inst, tok string) relay.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := relay.Dial(ctx, nil, in.url, tok)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func recv(c relay.Conn, d time.Duration) ([32]byte, []byte, bool) {
	type res struct {
		src [32]byte
		pkt []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { s, p, err := c.Recv(); ch <- res{s, p, err} }()
	select {
	case r := <-ch:
		return r.src, r.pkt, r.err == nil
	case <-time.After(d):
		return [32]byte{}, nil, false
	}
}

// Two instances joined in memory: a node on A reaches a peer on B through
// B's Deliver; a node B does not let see it gets nothing; a partitioned
// instance is unreachable.
func TestCrossInstance(t *testing.T) {
	auth := relaytest.NewAuth()
	ka, kb, kc := [32]byte{1}, [32]byte{2}, [32]byte{3}
	auth.AddNode("a", relay.Identity{NodeID: "a", NetPK: 1, WGKey: ka})
	auth.AddNode("b", relay.Identity{NodeID: "b", NetPK: 1, WGKey: kb})
	auth.AddNode("c", relay.Identity{NodeID: "c", NetPK: 1, WGKey: kc})
	auth.Allow(1, ka, kb)
	auth.Allow(1, ka, kc) // a sees c, but c is checked at its own instance too
	cl := meshtest.NewCluster()
	A, B := start(t, cl, "A", auth), start(t, cl, "B", auth)
	ca, cb := dial(t, A, "a"), dial(t, B, "b")

	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := ca.Send(kb, []byte("hi")); err != nil {
			t.Fatal(err)
		}
		if src, pkt, ok := recv(cb, 200*time.Millisecond); ok {
			if src != ka || string(pkt) != "hi" {
				t.Fatalf("b got %v %q", src, pkt)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("b never got a's packet")
		}
	}
	// Forward counts after Deliver returns: b can have the packet already.
	for wait := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if d, _ := A.m.Counts(); d > 0 {
			break
		}
		if time.Now().After(wait) {
			t.Fatal("no delivery counted")
		}
	}
	if st := A.m.Stats(); len(st) != 1 || st[0].Peer != "B" || !st[0].Up || st[0].Nodes != 1 {
		t.Fatalf("stats %+v", st)
	}

	// c on B: A's auth says a sees c; revoke it so B's check refuses.
	cc := dial(t, B, "c")
	calls := auth.PeersCalls()
	auth.Revoke(1, ka, kc)
	// The servers reload their authorization caches asynchronously
	// (Changed): wait for both reloads before sending, or the packet can
	// race the revocation (flaky on a loaded machine).
	for wait := time.Now().Add(5 * time.Second); auth.PeersCalls() < calls+2 && time.Now().Before(wait); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	_ = ca.Send(kc, []byte("x"))
	if _, _, ok := recv(cc, 300*time.Millisecond); ok {
		t.Fatal("c got a packet it does not see")
	}

	B.m.Partition(true)
	_, before := A.m.Counts()
	d0, _ := A.m.Counts()
	_ = ca.Send(kb, []byte("cut"))
	if _, _, ok := recv(cb, 300*time.Millisecond); ok {
		t.Fatal("delivered across a partition")
	}
	if d1, g1 := A.m.Counts(); d1 != d0 || g1 != before {
		t.Fatalf("counts changed across a partition: %d %d", d1, g1)
	}
	if st := A.m.Stats(); st[0].Up {
		t.Fatal("link up while partitioned")
	}
}
