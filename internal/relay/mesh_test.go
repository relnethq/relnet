package relay_test

// M6 stream M: the relay server's side of the relay mesh (Remote,
// Deliver, and the extras the mesh uses: Gone, Replace, CloseAll).

import (
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
)

type meshExtras interface {
	Gone(src, dst [32]byte, reason byte)
	Replace(key [32]byte, since time.Time) bool
	CloseAll(reason byte)
}

// recRemote records the presence and answers Forward with ok.
type recRemote struct {
	mu     sync.Mutex
	events []string
	since  map[[32]byte]time.Time
	fwd    [][32]byte
	ok     bool
}

func (r *recRemote) Forward(src relay.Identity, dst [32]byte, pkt []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fwd = append(r.fwd, dst)
	return r.ok
}
func (r *recRemote) Connected(id relay.Identity, since time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "+"+id.NodeID)
	r.since[id.WGKey] = since
}
func (r *recRemote) Disconnected(id relay.Identity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "-"+id.NodeID)
}
func (r *recRemote) get() ([]string, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...), len(r.fwd)
}

func newMeshTenv(t *testing.T, l relay.Limits, rem *recRemote) *tenv {
	t.Helper()
	auth := relaytest.NewAuth()
	srv := relay.NewServerWith(auth, l, clock.Real(), t.Logf, relay.Options{Remote: rem})
	hs := httptest.NewServer(srv)
	t.Cleanup(func() {
		srv.Close()
		hs.Close()
	})
	return &tenv{t: t, auth: auth, srv: srv, hs: hs, url: hs.URL + "/v1/relay"}
}

func TestMESH_RemotePresenceAndForward(t *testing.T) {
	rem := &recRemote{since: map[[32]byte]time.Time{}, ok: true}
	e := newMeshTenv(t, relay.Limits{RatePerNode: 1000, Burst: 1000}, rem)
	ta, a := e.node("a", 1)
	_, far := e.node("far", 1)
	e.auth.Allow(1, a, far)
	ca := e.dial(ta)
	ca2 := e.dial(ta) // replaces ca
	wantClosed(t, ca, relay.CloseReplaced, 3*time.Second)
	// Not connected here, visible: Forward. Not visible: no Forward.
	ca2.Send(far, []byte("x"))
	var unseen [32]byte
	unseen[0] = 1
	ca2.Send(unseen, []byte("x"))
	eventually(t, 2*time.Second, "forward", func() bool { _, n := rem.get(); return n == 1 })
	// The rate limit of the instance of entry applies before Forward.
	ca2.Send(far, make([]byte, 2000))
	time.Sleep(100 * time.Millisecond)
	if _, n := rem.get(); n != 1 {
		t.Fatalf("forward over the rate limit: %d", n)
	}
	ca2.Close()
	eventually(t, 2*time.Second, "presence", func() bool { ev, _ := rem.get(); return len(ev) == 3 })
	ev, _ := rem.get()
	// The replacement is reported before the old connection goes, and the
	// old one's departure is not (it was no longer registered).
	if ev[0] != "+node_a" || ev[1] != "+node_a" || ev[2] != "-node_a" {
		t.Fatalf("presence %v", ev)
	}
	if st := e.srv.Stats(); st.Packets != 1 || st.Conns != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestMESH_DeliverAuthorizesAtExit(t *testing.T) {
	rem := &recRemote{since: map[[32]byte]time.Time{}}
	e := newMeshTenv(t, relay.Limits{}, rem)
	tb, b := e.node("b", 1)
	var src, other [32]byte
	src[0], other[0] = 7, 8
	cb := e.dial(tb)
	cases := []struct {
		name string
		id   relay.Identity
		dst  [32]byte
		want byte
	}{
		{"not here", relay.Identity{NetPK: 1, WGKey: src}, other, relay.GoneNotHere},
		{"not seen", relay.Identity{NetPK: 1, WGKey: src}, b, relay.GoneDenied},
		{"other network", relay.Identity{NetPK: 2, WGKey: src}, b, relay.GoneDenied},
		{"oversize", relay.Identity{NetPK: 1, WGKey: src}, b, relay.GoneNotHere},
	}
	for _, c := range cases {
		pkt := []byte("p")
		if c.name == "oversize" {
			pkt = make([]byte, relay.MaxPayload)
		}
		if got := e.srv.Deliver(c.id, c.dst, pkt); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	mustNotRecv(t, cb, 100*time.Millisecond)
	e.auth.AddNode("tok-src", relay.Identity{NodeID: "src", NetPK: 1, WGKey: src})
	e.auth.Allow(1, src, b)
	eventually(t, 2*time.Second, "b sees src", func() bool {
		return e.srv.Deliver(relay.Identity{NetPK: 1, WGKey: src}, b, []byte("hi")) == 0
	})
	mustRecv(t, cb, src, "hi")
	if _, n := rem.get(); n != 0 {
		t.Fatal("a delivered packet was forwarded again")
	}
}

func TestMESH_GoneReplaceCloseAll(t *testing.T) {
	rem := &recRemote{since: map[[32]byte]time.Time{}}
	e := newMeshTenv(t, relay.Limits{}, rem)
	ex := e.srv.(meshExtras)
	ta, a := e.node("a", 1)
	var far [32]byte
	far[0] = 3
	r := e.raw(ta)
	eventually(t, 2*time.Second, "registered", func() bool { return e.srv.Stats().Conns == 1 })
	ex.Gone(a, far, relay.GoneDenied)
	ex.Gone(a, far, relay.GoneDenied) // limited: one notice per period
	ex.Gone(a, far, 99)               // unknown reason: ignored
	typ, p, err := r.next(2 * time.Second)
	if err != nil || typ != relay.FramePeerGone || [32]byte(p[:32]) != far || p[32] != relay.GoneDenied {
		t.Fatalf("peer_gone: %d %x %v", typ, p, err)
	}
	if typ, _, err := r.next(200 * time.Millisecond); err == nil {
		t.Fatalf("second notice %d", typ)
	}
	rem.mu.Lock()
	since := rem.since[a]
	rem.mu.Unlock()
	if ex.Replace(a, since.Add(-time.Nanosecond)) {
		t.Fatal("Replace of another connection")
	}
	tb, _ := e.node("b", 1)
	cb := e.dial(tb)
	if !ex.Replace(a, since) {
		t.Fatal("Replace of the current connection")
	}
	if reason, _ := r.closedBy(3 * time.Second); reason != relay.CloseReplaced {
		t.Fatalf("closed with %d", reason)
	}
	ex.CloseAll(relay.CloseShutdown)
	wantClosed(t, cb, relay.CloseShutdown, 3*time.Second)
	// Still serving.
	e.dial(tb)
	eventually(t, 2*time.Second, "new connection", func() bool { return e.srv.Stats().Conns == 1 })
}
