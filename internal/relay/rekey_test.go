package relay_test

// M8 SP5 (spike): Server.Rekey moves a node's connection to its new key
// without closing it.

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
)

// rotate does what the control does on a rotation's commit: Rekey first,
// then the map change (old key out, new key visible to b), which wakes
// the connections' refresh.
func rotate(t *testing.T, e *tenv, old, new, b [32]byte, token string) {
	t.Helper()
	if !e.srv.(relay.Rekeyer).Rekey(old, new) {
		t.Fatal("Rekey: no connection of the old key")
	}
	e.auth.AddNode(token, relay.Identity{NodeID: "node_a", NetPK: 1, WGKey: new})
	e.auth.Revoke(1, old, b)
	e.auth.Allow(1, new, b)
}

func TestSpikeSP5RekeyKeepsConnection(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	e.auth.Allow(1, a, b)
	ca, cb := e.dial(ta), e.dial(tb)
	ca.Send(b, []byte("before"))
	mustRecv(t, cb, a, "before")

	var a2 [32]byte
	copy(a2[:], "a-rotated-key-xxxxxxxxxxxxxxxxxx")
	rotate(t, e, a, a2, b, ta)
	// The refresh is asynchronous: wait for b's side to see a2.
	deadline := time.Now().Add(3 * time.Second)
	for {
		ca.Send(b, []byte("after"))
		if src, pkt, ok, err := recv(cb, 20*time.Millisecond); err != nil {
			t.Fatalf("b's connection closed: %v", err)
		} else if ok {
			if src != a2 || string(pkt) != "after" {
				t.Fatalf("b got %q from %x, want \"after\" from the new key", pkt, src[:4])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a → b never flowed with the new key")
		}
	}
	cb.Send(a2, []byte("to-new"))
	mustRecv(t, ca, b, "to-new")
	cb.Send(a, []byte("to-old")) // the old key is nobody now
	mustNotRecv(t, ca, 100*time.Millisecond)
	if st := e.srv.Stats(); st.Conns != 2 {
		t.Fatalf("conns = %d, want 2 (a's connection was kept)", st.Conns)
	}
	// Kick of the old key after Rekey (what the control still sends, for M7
	// instances): nothing to close.
	e.srv.Kick(a)
	cb.Send(a2, []byte("still"))
	mustRecv(t, ca, b, "still")
	// Kick of the new key closes it.
	e.srv.Kick(a2)
	wantClosed(t, ca, relay.CloseRemoved, 3*time.Second)
}

func TestSpikeSP5RekeyEdgeCases(t *testing.T) {
	e := newTenv(t, relay.Limits{}, nil)
	ta, a := e.node("a", 1)
	_, b := e.node("b", 1)
	e.auth.Allow(1, a, b)
	rk := e.srv.(relay.Rekeyer)
	if rk.Rekey(b, a) {
		t.Fatal("Rekey of a key with no connection: true")
	}
	ca := e.dial(ta)
	if rk.Rekey(a, a) {
		t.Fatal("Rekey to the same key: true")
	}
	// The node redialled with its new key before the rekey reached this
	// instance: the old connection goes as replaced.
	var a2 [32]byte
	copy(a2[:], "a-rotated-key-xxxxxxxxxxxxxxxxxx")
	e.auth.AddNode("tok-a2", relay.Identity{NodeID: "node_a", NetPK: 1, WGKey: a2})
	e.auth.Allow(1, a2, b)
	_ = e.dial("tok-a2")
	if !rk.Rekey(a, a2) {
		t.Fatal("Rekey with the new key already connected: false")
	}
	wantClosed(t, ca, relay.CloseReplaced, 3*time.Second)
}

func TestSpikeSP5RekeyMeshPresence(t *testing.T) {
	rem := &recRemote{since: map[[32]byte]time.Time{}, ok: true}
	e := newMeshTenv(t, relay.Limits{}, rem)
	ta, a := e.node("a", 1)
	_, far := e.node("far", 1)
	e.auth.Allow(1, a, far)
	ca := e.dial(ta)
	var a2 [32]byte
	copy(a2[:], "a-rotated-key-xxxxxxxxxxxxxxxxxx")
	waitFor(t, func() bool { ev, _ := rem.get(); return len(ev) == 1 })
	rem.mu.Lock()
	since := rem.since[a]
	rem.mu.Unlock()
	rotate(t, e, a, a2, far, ta)
	ev, _ := rem.get()
	if len(ev) != 3 || ev[1] != "-node_a" || ev[2] != "+node_a" {
		t.Fatalf("presence %v, want [+node_a -node_a +node_a]", ev)
	}
	rem.mu.Lock()
	got := rem.since[a2]
	rem.mu.Unlock()
	if !got.Equal(since) {
		t.Fatalf("since of the new key %v, want the connection's %v (a rekey is not a newer connection)", got, since)
	}
	// Not connected here: forwarded to the mesh stamped with the new key.
	waitFor(t, func() bool {
		ca.Send(far, []byte("x"))
		_, n := rem.get()
		return n > 0
	})
}

// TestSpikeSP5RekeyUnderTraffic: Rekey back and forth while both ends
// send as fast as they can (for -race): no close, no packet stamped with a
// key the connection does not have.
func TestSpikeSP5RekeyUnderTraffic(t *testing.T) {
	e := newTenv(t, relay.Limits{QueueLen: 4096}, nil)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	var a2 [32]byte
	copy(a2[:], "a-rotated-key-xxxxxxxxxxxxxxxxxx")
	e.auth.Allow(1, a, b)
	e.auth.Allow(1, a2, b)
	ca, cb := e.dial(ta), e.dial(tb)
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for !stop.Load() {
			ca.Send(b, []byte("p"))
		}
	})
	wg.Go(func() {
		for !stop.Load() {
			cb.Send(a, []byte("q"))
			cb.Send(a2, []byte("q"))
		}
	})
	got := map[[32]byte]int{}
	rk := e.srv.(relay.Rekeyer)
	cur, next := a, a2
	for range 200 {
		if !rk.Rekey(cur, next) {
			t.Fatal("Rekey: false")
		}
		cur, next = next, cur
		for {
			src, _, ok, err := recv(cb, 50*time.Millisecond)
			if err != nil {
				t.Fatalf("b closed: %v", err)
			}
			if !ok {
				break
			}
			got[src]++
			if got[src]%64 == 0 {
				break
			}
		}
	}
	stop.Store(true)
	wg.Wait()
	if _, _, _, err := recv(ca, 10*time.Millisecond); err != nil {
		t.Fatalf("a closed: %v", err)
	}
	if got[a] == 0 || got[a2] == 0 || len(got) != 2 {
		t.Fatalf("b got packets from %d keys (%v), want a's two", len(got), got)
	}
	if st := e.srv.Stats(); st.Conns != 2 {
		t.Fatalf("conns = %d, want 2", st.Conns)
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in 3s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// nodeAuth is a relaytest.Auth that also knows each node's current key
// (relay.NodeAuthorizer), as the control does.
type nodeAuth struct {
	*relaytest.Auth
	mu  sync.Mutex
	cur map[string][32]byte // node ID → its key now
}

func (a *nodeAuth) setKey(node string, k [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cur[node] = k
}

func (a *nodeAuth) PeersOf(ctx context.Context, id relay.Identity) ([32]byte, map[[32]byte]bool, error) {
	a.mu.Lock()
	k, ok := a.cur[id.NodeID]
	a.mu.Unlock()
	if !ok {
		return k, nil, errors.New("no such node")
	}
	id.WGKey = k
	p, err := a.Auth.Peers(ctx, id)
	return k, p, err
}

func newNodeTenv(t *testing.T) (*tenv, *nodeAuth) {
	t.Helper()
	na := &nodeAuth{Auth: relaytest.NewAuth(), cur: map[string][32]byte{}}
	srv := relay.NewServer(na, relay.Limits{}, clock.Real(), t.Logf)
	hs := httptest.NewServer(srv)
	t.Cleanup(func() { srv.Close(); hs.Close() })
	return &tenv{t: t, auth: na.Auth, srv: srv, hs: hs, url: hs.URL + "/v1/relay"}, na
}

// The rotation's map change reaches the connection but its Rekey does not
// (the commit is visible before the topic, or the bus lost it): the
// refresh itself moves the connection to the node's current key.
func TestRKY_RefreshMovesConnection(t *testing.T) {
	e, na := newNodeTenv(t)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	na.setKey("node_a", a)
	na.setKey("node_b", b)
	e.auth.Allow(1, a, b)
	ca, cb := e.dial(ta), e.dial(tb)
	ca.Send(b, []byte("before"))
	mustRecv(t, cb, a, "before")

	a2 := [32]byte{0xa2}
	na.setKey("node_a", a2)
	e.auth.Allow(1, a2, b)
	e.auth.Revoke(1, a, b)
	waitFor(t, func() bool {
		cb.Send(a2, []byte("to-new"))
		_, pkt, ok, err := recv(ca, 20*time.Millisecond)
		if err != nil {
			t.Fatalf("a's connection closed: %v", err)
		}
		return ok && string(pkt) == "to-new"
	})
	ca.Send(b, []byte("after"))
	mustRecv(t, cb, a2, "after")
	// The late Rekey and kick of the old key find nobody.
	if e.srv.(relay.Rekeyer).Rekey(a, a2) {
		t.Fatal("late Rekey: true")
	}
	e.srv.Kick(a)
	ca.Send(b, []byte("still"))
	mustRecv(t, cb, a2, "still")
}

// The node rotates between the authentication of its connection and its
// registration: Rekey found nothing to move, and the connection must not
// be registered under a key nobody uses any more.
func TestRKY_RotationDuringSetup(t *testing.T) {
	e, na := newNodeTenv(t)
	ta, a := e.node("a", 1)
	tb, b := e.node("b", 1)
	a2 := [32]byte{0xa2}
	na.setKey("node_a", a2) // the token still authenticates as a
	na.setKey("node_b", b)
	e.auth.Allow(1, a2, b)
	ca, cb := e.dial(ta), e.dial(tb)
	ca.Send(b, []byte("x"))
	mustRecv(t, cb, a2, "x")
	cb.Send(a2, []byte("y"))
	mustRecv(t, ca, b, "y")
	if e.srv.(relay.Rekeyer).Rekey(a, a2) {
		t.Fatal("registered under the old key")
	}
}

// A removed node is still closed: the lookup by node ID fails.
func TestRKY_RemovedNodeStillClosed(t *testing.T) {
	e, na := newNodeTenv(t)
	ta, a := e.node("a", 1)
	_, b := e.node("b", 1)
	na.setKey("node_a", a)
	e.auth.Allow(1, a, b)
	ca := e.dial(ta)
	na.mu.Lock()
	delete(na.cur, "node_a")
	na.mu.Unlock()
	e.auth.Revoke(1, a, b)
	wantClosed(t, ca, relay.CloseDenied, 3*time.Second)
}
