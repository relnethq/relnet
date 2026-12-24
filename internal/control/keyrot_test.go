package control_test

// Stream K: node key rotation, key expiry, retired
// keys and API token rotation on the control server.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
)

// krNet is a network with nodes registered by name.
type krNet struct {
	e     *env
	name  string
	nodes map[string]*cc.RegisterResponse
}

func krNewNet(e *env, name string) *krNet {
	must[*cc.Network](e.t)(e.admin.CreateNetwork(context.Background(), name))
	return &krNet{e: e, name: name, nodes: map[string]*cc.RegisterResponse{}}
}

func (n *krNet) reg(name string, ephemeral bool) *cc.RegisterResponse {
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Ephemeral: ephemeral}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name}))
	n.nodes[name] = r
	return r
}

func (n *krNet) netmap(token string) *cc.NetMap {
	return must[*cc.NetMap](n.e.t)(n.e.client(token).NetMap(context.Background(), -1, 0))
}

func krIdem(pub string) string {
	h := sha256.Sum256([]byte(pub))
	return "rot-" + base64.StdEncoding.EncodeToString(h[:])[:16]
}

func krPeer(m *cc.NetMap, name string) *cc.NetMapPeer {
	for i := range m.Peers {
		if m.Peers[i].Name == name {
			return &m.Peers[i]
		}
	}
	return nil
}

func krEvents(e *env, after int64, typ string) []storedEvent {
	var out []storedEvent
	for _, ev := range e.events(after) {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func (n *krNet) rotate(token string) (*cc.RegisterResponse, string) {
	pub := wgKey(n.e.t)
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(token).RotateSelf(context.Background(), cc.SelfRotate{PublicKey: pub}, krIdem(pub)))
	return r, pub
}

func TestKR_SelfRotateKeepsIdentityAndEmitsEvent(t *testing.T) {
	e := newEnv(t, withRelay)
	n := krNewNet(e, "lab")
	a, b := n.reg("a", false), n.reg("b", false)
	conn, err := e.dialRelay(a.NodeKey)
	if err != nil {
		t.Fatal(err)
	}
	before := e.lastSeq()
	v0 := n.netmap(b.NodeKey).Version
	r, pub := n.rotate(a.NodeKey)
	if r.Node.ID != a.Node.ID || r.Node.IP != a.Node.IP || r.Node.Name != "a" || r.Node.PublicKey != pub {
		t.Fatalf("rotated node %+v", r.Node)
	}
	if r.Node.KeyRotatedAt == nil || !r.Node.KeyRotatedAt.Equal(testEpoch) {
		t.Fatalf("key_rotated_at %v", r.Node.KeyRotatedAt)
	}
	m := n.netmap(b.NodeKey)
	if m.Version <= v0 || krPeer(m, "a").PublicKey != pub {
		t.Fatalf("b's map: version %d (was %d), a = %+v", m.Version, v0, krPeer(m, "a"))
	}
	evs := krEvents(e, before, "node.key_rotated")
	if len(evs) != 1 || evs[0].Data["previous_public_key"] != a.Node.PublicKey || evs[0].Data["public_key"] != pub {
		t.Fatalf("node.key_rotated events: %+v", evs)
	}
	// M8 (PROTOCOL-M4 "Rotación", changed): the open relay connection stays
	// and is the new key's; the old key is nobody there.
	wantRelayMoved(t, e, conn, b, a.Node.PublicKey, pub)
	// The relay takes the new node key and the new WireGuard key.
	conn2, err := e.dialRelay(r.NodeKey)
	if err != nil {
		t.Fatalf("relay with the new key: %v", err)
	}
	conn2.Close()
	vis := must[map[[32]byte]map[[32]byte]bool](t)(e.srv.VisibleTo(context.Background(), "lab"))
	if !vis[mustKey(t, pub)][mustKey(t, b.Node.PublicKey)] || vis[mustKey(t, a.Node.PublicKey)] != nil {
		t.Fatal("relay visibility did not move to the new key")
	}
}

// wantRelayMoved checks that conn, opened by a node before it rotated its
// WireGuard key old to cur, is still open and now cur's: what b sends to cur
// arrives, what it sends to old does not, and b sees cur as the source.
func wantRelayMoved(t *testing.T, e *env, conn relay.Conn, b *cc.RegisterResponse, old, cur string) {
	t.Helper()
	cb, err := e.dialRelay(b.NodeKey)
	if err != nil {
		t.Fatal(err)
	}
	bPub := mustKey(t, b.Node.PublicKey)
	// b's side learns the new key asynchronously: send until it arrives.
	stop := make(chan struct{})
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for {
			_ = cb.Send(mustKey(t, cur), []byte("to-new"))
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	src, pkt, ok, err := relayRecv(conn, 5*time.Second)
	close(stop)
	<-sent
	if !ok || src != bPub || string(pkt) != "to-new" {
		t.Fatalf("the rotated node's relay connection: got %q from %x, ok %v, err %v; want it open with the new key", pkt, src[:4], ok, err)
	}
	_ = cb.Send(mustKey(t, old), []byte("to-old"))
	_ = cb.Send(mustKey(t, cur), []byte("fence"))
	for {
		_, pkt, ok, err := relayRecv(conn, 5*time.Second)
		if !ok {
			t.Fatalf("the rotated node's relay connection: no packet, err %v", err)
		}
		if string(pkt) == "to-old" {
			t.Fatal("the relay still delivers to the old key")
		}
		if string(pkt) == "fence" {
			break
		}
	}
	if err := conn.Send(bPub, []byte("from-new")); err != nil {
		t.Fatal(err)
	}
	if src, pkt, ok, err := relayRecv(cb, 5*time.Second); !ok || src != mustKey(t, cur) || string(pkt) != "from-new" {
		t.Fatalf("b got %q from %x, ok %v, err %v; want it from the new key", pkt, src[:4], ok, err)
	}
}

func TestKR_SelfRotateValidation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a, b := n.reg("a", false), n.reg("b", false)
	c := e.client(a.NodeKey)

	pub := wgKey(t)
	_, err := c.Do(ctx, "POST", "/v1/self/rotate", cc.SelfRotate{PublicKey: pub}, nil, nil)
	wantCode(t, err, "invalid_request") // Idempotency-Key is required
	_, err = c.RotateSelf(ctx, cc.SelfRotate{PublicKey: a.Node.PublicKey}, krIdem(a.Node.PublicKey))
	wantCode(t, err, "validation_failed")
	_, err = c.RotateSelf(ctx, cc.SelfRotate{PublicKey: "nope"}, "x")
	wantCode(t, err, "validation_failed")
	_, err = c.RotateSelf(ctx, cc.SelfRotate{PublicKey: b.Node.PublicKey}, krIdem(b.Node.PublicKey))
	wantCode(t, err, "conflict")
	_, err = c.Do(ctx, "POST", "/v1/self/rotate", map[string]any{"public_key": pub, "extra": 1},
		nil, http.Header{"Idempotency-Key": {krIdem(pub)}})
	wantCode(t, err, "invalid_request")
	// Nothing changed.
	if got := must[*cc.Node](t)(c.Self(ctx)); got.PublicKey != a.Node.PublicKey || got.KeyRotatedAt != nil {
		t.Fatalf("node changed: %+v", got)
	}
}

// The whole credential table of PROTOCOL-M4 §3, with the clock.
func TestKR_OldKeyOverlapCommitAndReuse(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	n.reg("b", false)
	r, pub := n.rotate(a.NodeKey)
	old, cur := e.client(a.NodeKey), e.client(r.NodeKey)

	// No commit yet: the old key works for 24 h, without events.
	before := e.lastSeq()
	e.clock.Advance(23 * time.Hour)
	must[*cc.Node](t)(old.PatchSelf(ctx, cc.SelfUpdate{}))
	must[*cc.NetMap](t)(old.NetMap(ctx, -1, 0))
	// Same rotation again with the old key: the stored answer.
	again := must[*cc.RegisterResponse](t)(old.RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, krIdem(pub)))
	if again.NodeKey != r.NodeKey {
		t.Fatal("replay gave another node key")
	}
	// Another rotation with the old key: refused (Q10).
	other := wgKey(t)
	_, err := old.RotateSelf(ctx, cc.SelfRotate{PublicKey: other}, krIdem(other))
	wantCode(t, err, "conflict")
	if len(krEvents(e, before, "node.key_reuse_detected")) != 0 {
		t.Fatal("reuse reported during the overlap")
	}

	// First use of the new key: the old one has 5 more minutes.
	must[*cc.Node](t)(cur.Self(ctx))
	e.clock.Advance(4*time.Minute + 59*time.Second)
	e.sweep()
	must[*cc.NetMap](t)(old.NetMap(ctx, -1, 0))
	e.clock.Advance(2 * time.Second)
	e.sweep()
	_, err = old.NetMap(ctx, -1, 0)
	wantCode(t, err, "key_reused")
	_, err = old.PatchSelf(ctx, cc.SelfUpdate{})
	wantCode(t, err, "key_reused") // reported once a minute
	evs := krEvents(e, before, "node.key_reuse_detected")
	if len(evs) != 1 || evs[0].Data["kind"] != "node_key" || evs[0].Data["id"] != a.Node.ID || evs[0].Data["remote_ip"] != "127.0.0.1" {
		t.Fatalf("reuse events: %+v", evs)
	}
	e.clock.Advance(time.Minute)
	_, err = old.Self(ctx)
	wantCode(t, err, "key_reused")
	if len(krEvents(e, before, "node.key_reuse_detected")) != 2 {
		t.Fatal("no second report a minute later")
	}
	// The node is intact.
	if m := must[*cc.NetMap](t)(cur.NetMap(ctx, -1, 0)); m.Self.PublicKey != pub {
		t.Fatalf("self %+v", m.Self)
	}
}

// Without the commit the old key dies after 24 h (and is retired).
func TestKR_OverlapEndsAfter24h(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	r, _ := n.rotate(a.NodeKey)
	e.clock.Advance(24*time.Hour + time.Second)
	e.sweep()
	_, err := e.client(a.NodeKey).Self(ctx)
	wantCode(t, err, "key_reused")
	must[*cc.Node](t)(e.client(r.NodeKey).Self(ctx))
}

// Requests signed with the old key while the new one commits (NetMap
// long-poll, PATCH /v1/self) are not refused.
func TestKR_InFlightOldKeyDuringCommit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	n.reg("b", false)
	old := e.client(a.NodeKey)
	v := must[*cc.NetMap](t)(old.NetMap(ctx, -1, 0)).Version
	done := make(chan error, 1)
	go func() { _, err := old.NetMap(ctx, v, 5*time.Second); done <- err }()
	r, _ := n.rotate(a.NodeKey)
	must[*cc.NetMap](t)(e.client(r.NodeKey).NetMap(ctx, -1, 0)) // commit
	if err := <-done; err != nil {
		t.Fatalf("long-poll with the old key: %v", err)
	}
	must[*cc.Node](t)(old.PatchSelf(ctx, cc.SelfUpdate{Endpoints: []string{"192.0.2.1:51820"}}))
}

// Two rotations at once with the same current key: one wins, the other gets
// 409 and the node is coherent (its key works, the map has one key).
func TestKR_ConcurrentRotations(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a, b := n.reg("a", false), n.reg("b", false)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins []*cc.RegisterResponse
		errs []error
	)
	for range 4 {
		wg.Go(func() {
			pub := wgKey(t)
			r, err := e.client(a.NodeKey).RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, krIdem(pub))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			} else {
				wins = append(wins, r)
			}
		})
	}
	wg.Wait()
	if len(wins) != 1 {
		t.Fatalf("%d rotations won (errors %v)", len(wins), errs)
	}
	for _, err := range errs {
		wantCode(t, err, "conflict")
	}
	w := wins[0]
	if got := must[*cc.Node](t)(e.client(w.NodeKey).Self(ctx)); got.PublicKey != w.Node.PublicKey {
		t.Fatalf("self %s, want %s", got.PublicKey, w.Node.PublicKey)
	}
	if p := krPeer(n.netmap(b.NodeKey), "a"); p == nil || p.PublicKey != w.Node.PublicKey {
		t.Fatalf("b sees a as %+v", p)
	}
}

// A rotation whose answer was lost: the agent replays it (same key, same
// body) with the old node key and gets the same new node key.
func TestKR_LostAnswerReplay(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	r, pub := n.rotate(a.NodeKey)
	// After a restart the agent asks who it is with the old key...
	self := must[*cc.Node](t)(e.client(a.NodeKey).Self(ctx))
	if self.PublicKey != pub {
		t.Fatalf("GET /v1/self with the old key: %s, want the new public key", self.PublicKey)
	}
	// ...and replays.
	again := must[*cc.RegisterResponse](t)(e.client(a.NodeKey).RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, krIdem(pub)))
	if again.NodeKey != r.NodeKey || again.Node.PublicKey != pub {
		t.Fatalf("replay %+v", again)
	}
	// Two rotations in a row: the first previous key is retired at once.
	r2, _ := n.rotate(r.NodeKey)
	_, err := e.client(a.NodeKey).Self(ctx)
	wantCode(t, err, "key_reused")
	must[*cc.Node](t)(e.client(r.NodeKey).Self(ctx)) // previous, in its overlap
	must[*cc.Node](t)(e.client(r2.NodeKey).Self(ctx))
}

// Retired WireGuard keys: never again in this network (rotate or register),
// reported; another network may use them.
func TestKR_RetiredPublicKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	r, _ := n.rotate(a.NodeKey)
	before := e.lastSeq()
	_, err := e.client(r.NodeKey).RotateSelf(ctx, cc.SelfRotate{PublicKey: a.Node.PublicKey}, krIdem(a.Node.PublicKey))
	wantCode(t, err, "key_reused")
	evs := krEvents(e, before, "node.key_reuse_detected")
	if len(evs) != 1 || evs[0].Data["kind"] != "wg" || evs[0].Data["id"] != a.Node.ID {
		t.Fatalf("reuse events: %+v", evs)
	}

	e.clock.Advance(2 * time.Minute) // past the report rate limit
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	_, err = e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: a.Node.PublicKey, Name: "thief"})
	wantCode(t, err, "key_reused")
	deadline := time.Now().Add(5 * time.Second)
	for len(krEvents(e, before, "node.key_reuse_detected")) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("register with a retired key was not reported")
		}
		time.Sleep(10 * time.Millisecond)
	}

	krNewNet(e, "other")
	k2 := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "other", cc.AuthKeyCreate{}))
	must[*cc.RegisterResponse](t)(e.client(k2.Key).Register(ctx, cc.RegisterRequest{PublicKey: a.Node.PublicKey}))
}

// Key expiry: out of the maps and the relay, 403 key_expired, not deleted,
// reported once; renew brings it back.
func TestKR_ExpiryAndRenew(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("1h")}))
	a := n.reg("a", false)
	e.clock.Advance(30 * time.Minute)
	b := n.reg("b", false)
	if a.Node.KeyExpiresAt == nil || !a.Node.KeyExpiresAt.Equal(testEpoch.Add(time.Hour)) || a.Node.KeyStatus != "active" {
		t.Fatalf("a: key_expires_at %v status %q", a.Node.KeyExpiresAt, a.Node.KeyStatus)
	}
	if m := n.netmap(a.NodeKey); m.Key.ExpiresAt == nil || !m.Key.ExpiresAt.Equal(*a.Node.KeyExpiresAt) {
		t.Fatalf("netmap key %+v", m.Key)
	}
	conn, err := e.dialRelay(a.NodeKey)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30*time.Minute + time.Second)
	before := e.lastSeq()
	v := n.netmap(b.NodeKey).Version
	e.sweep()
	e.sweep()
	if evs := krEvents(e, before, "node.key_expired"); len(evs) != 1 || evs[0].Data["id"] != a.Node.ID {
		t.Fatalf("node.key_expired events: %+v", evs)
	}
	m := n.netmap(b.NodeKey)
	if m.Version <= v || krPeer(m, "a") != nil {
		t.Fatalf("b's map: version %d (was %d), a still there: %v", m.Version, v, krPeer(m, "a") != nil)
	}
	_, err = e.client(a.NodeKey).NetMap(ctx, -1, 0)
	wantCode(t, err, "key_expired")
	_, err = e.client(a.NodeKey).PatchSelf(ctx, cc.SelfUpdate{})
	wantCode(t, err, "key_expired")
	if _, _, _, err := relayRecv(conn, 2*time.Second); err == nil {
		t.Fatal("the expired node's relay connection is still open")
	}
	if _, err := e.dialRelay(a.NodeKey); err == nil {
		t.Fatal("expired node got back on the relay")
	}
	got := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", a.Node.ID))
	if got.KeyStatus != "expired" {
		t.Fatalf("key_status %q", got.KeyStatus)
	}

	r := must[*cc.Node](t)(e.admin.RenewNode(ctx, "lab", a.Node.ID))
	if r.KeyStatus != "active" || !r.KeyExpiresAt.Equal(e.clock.Now().Add(time.Hour).Truncate(time.Millisecond)) {
		t.Fatalf("renewed: %+v", r)
	}
	am := n.netmap(a.NodeKey)
	if am.Self.IP != a.Node.IP || krPeer(am, "b") == nil || krPeer(n.netmap(b.NodeKey), "a") == nil {
		t.Fatal("renewed node not back in the maps")
	}
	// Expiring again is reported again.
	e.clock.Advance(time.Hour + time.Second)
	before = e.lastSeq()
	e.sweep()
	if len(krEvents(e, before, "node.key_expired")) != 2 { // a and b
		t.Fatal("second expiry not reported")
	}
}

// Rotation renews the expiry; key_expiry changes recompute it from the
// last rotation or renewal, whichever is later; turning the expiry on gives
// nodes that had none a 7-day grace.
func TestKR_ExpiryFollowsRotationAndNetworkChanges(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	if a.Node.KeyExpiresAt != nil {
		t.Fatal("machines do not expire by default")
	}
	expires := func() *time.Time { return must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", a.Node.ID)).KeyExpiresAt }
	want := func(step string, d time.Duration) {
		t.Helper()
		if got := expires(); got == nil || !got.Equal(testEpoch.Add(d)) {
			t.Fatalf("%s: key_expires_at %v, want epoch+%v", step, got, d)
		}
	}
	// Turning it on: a would be expired since long ago; it gets 7 days.
	e.clock.Advance(10 * time.Hour)
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("2h")}))
	want("turned on", 10*time.Hour+7*24*time.Hour)
	if got := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", a.Node.ID)); got.KeyStatus != "active" {
		t.Fatalf("key_status %q after turning expiry on", got.KeyStatus)
	}
	// Once it has an expiry, changes count from the last rotation.
	e.clock.Advance(time.Hour) // epoch+11h
	r, _ := n.rotate(a.NodeKey)
	if r.Node.KeyExpiresAt == nil || !r.Node.KeyExpiresAt.Equal(testEpoch.Add(13*time.Hour)) {
		t.Fatalf("after rotating: %v", r.Node.KeyExpiresAt)
	}
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("4h")}))
	want("4h after rotation", 15*time.Hour)
	// ... or from a later renewal, which a later change must not undo.
	e.clock.Advance(time.Hour) // epoch+12h
	must[*cc.Node](t)(e.admin.RenewNode(ctx, "lab", a.Node.ID))
	want("renewed", 16*time.Hour)
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("3h")}))
	want("3h after renewal", 15*time.Hour)
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Null[string]()}))
	if got := expires(); got != nil {
		t.Fatalf("after turning it off: %v", got)
	}
}

// An ended overlap is a retired key at once, before any sweep.
func TestKR_EndedOverlapIsReuseWithoutSweep(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("a", false)
	r, _ := n.rotate(a.NodeKey)
	must[*cc.Node](t)(e.client(r.NodeKey).Self(ctx)) // commit: 5 more minutes
	before := e.lastSeq()
	e.clock.Advance(5*time.Minute + time.Second)
	_, err := e.client(a.NodeKey).Self(ctx)
	wantCode(t, err, "key_reused")
	if len(krEvents(e, before, "node.key_reuse_detected")) != 1 {
		t.Fatal("no node.key_reuse_detected")
	}
	e.sweep() // the sweep finds nothing left to do
	_, err = e.client(a.NodeKey).Self(ctx)
	wantCode(t, err, "key_reused")
	must[*cc.Node](t)(e.client(r.NodeKey).Self(ctx))
}

// An admin may ask an ephemeral node to rotate (they never rotate on
// their own).
func TestKR_AdminRotatesEphemeral(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	a := n.reg("eph", true)
	must[*cc.Node](t)(e.admin.RotateNode(ctx, "lab", a.Node.ID))
	if !n.netmap(a.NodeKey).Key.Rotate {
		t.Fatal("ephemeral node not asked to rotate")
	}
	r, _ := n.rotate(a.NodeKey)
	if r.Node.Name != "eph" || n.netmap(r.NodeKey).Key.Rotate {
		t.Fatalf("after rotating: %+v", r.Node)
	}
}

// Cadence: the map says rotate once key_rotation (+ the node's offset of
// up to 10 min) has passed; the sweep pushes it; rotating clears it;
// ephemeral nodes never rotate on their own.
func TestKR_Cadence(t *testing.T) {
	e := newEnv(t, func(c *control.Config) { c.Inactivity = 10000 * time.Hour })
	ctx := context.Background()
	n := krNewNet(e, "lab")
	if net := must[*cc.Network](t)(e.admin.GetNetwork(ctx, "lab")); net.KeyRotation == nil || *net.KeyRotation != "90d" {
		t.Fatalf("default key_rotation %v", net.KeyRotation)
	}
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyRotation: cc.Some("1h")}))
	a, eph := n.reg("a", false), n.reg("eph", true)
	if n.netmap(a.NodeKey).Key.Rotate {
		t.Fatal("rotate at once")
	}
	e.clock.Advance(time.Hour - time.Second)
	e.sweep()
	if n.netmap(a.NodeKey).Key.Rotate {
		t.Fatal("rotate before key_rotation")
	}
	e.clock.Advance(10*time.Minute + time.Second)
	v := n.netmap(a.NodeKey).Version
	e.sweep()
	m := n.netmap(a.NodeKey)
	if !m.Key.Rotate || m.Version <= v {
		t.Fatalf("after key_rotation + 10 min: rotate %v, version %d (was %d)", m.Key.Rotate, m.Version, v)
	}
	if must[*cc.NetMap](t)(e.client(eph.NodeKey).NetMap(ctx, -1, 0)).Key.Rotate {
		t.Fatal("an ephemeral node was asked to rotate")
	}
	// Only once: a second sweep does not bump again.
	e.sweep()
	if n.netmap(a.NodeKey).Version != m.Version {
		t.Fatal("the sweep bumped twice")
	}
	r, _ := n.rotate(a.NodeKey)
	if m := n.netmap(r.NodeKey); m.Key.Rotate {
		t.Fatal("still rotate after rotating")
	}
	// Off: never.
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyRotation: cc.Null[string]()}))
	e.clock.Advance(1000 * time.Hour)
	e.sweep()
	if n.netmap(r.NodeKey).Key.Rotate {
		t.Fatal("rotate with key_rotation off")
	}
}

// The per-node offset spreads a network's rotations over 10 minutes.
func TestKR_CadenceOffsetsDiffer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyRotation: cc.Some("1h")}))
	var tokens []string
	for i := range 20 {
		tokens = append(tokens, n.reg("n"+string(rune('a'+i)), false).NodeKey)
	}
	e.clock.Advance(time.Hour + 5*time.Minute)
	due := 0
	for _, tok := range tokens {
		if n.netmap(tok).Key.Rotate {
			due++
		}
	}
	if due == 0 || due == len(tokens) {
		t.Fatalf("%d of %d due halfway through the window", due, len(tokens))
	}
}

func TestKR_AdminRotateRequest(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := krNewNet(e, "lab")
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyRotation: cc.Null[string]()}))
	a := n.reg("a", false)
	v := n.netmap(a.NodeKey).Version
	var node cc.Node
	status := must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/nodes/"+a.Node.ID+"/rotate", nil, &node, nil))
	if status != http.StatusAccepted || node.ID != a.Node.ID {
		t.Fatalf("rotate request: %d %+v", status, node)
	}
	m := n.netmap(a.NodeKey)
	if !m.Key.Rotate || m.Version <= v {
		t.Fatalf("map after the request: %+v", m.Key)
	}
	r, _ := n.rotate(a.NodeKey)
	if n.netmap(r.NodeKey).Key.Rotate {
		t.Fatal("request not cleared by the rotation")
	}
	// Scope: a token of another network does not see the node.
	krNewNet(e, "other")
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "other"}, &tok, nil))
	_, err := e.client(tok.Token).RotateNode(ctx, "lab", a.Node.ID)
	wantCode(t, err, "not_found")
	_, err = e.client(tok.Token).RenewNode(ctx, "lab", a.Node.ID)
	wantCode(t, err, "not_found")
}

func TestKR_APITokenRotation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	krNewNet(e, "a")
	krNewNet(e, "b")
	type tok struct{ ID, Token string }
	var srv, netA, netB tok
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{}, &srv, nil))
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &netA, nil))
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "b"}, &netB, nil))

	// Scope: a network token rotates its own network's tokens only.
	_, err := e.client(netA.Token).RotateAPIToken(ctx, srv.ID, "")
	wantCode(t, err, "forbidden")
	_, err = e.client(netA.Token).RotateAPIToken(ctx, netB.ID, "")
	wantCode(t, err, "forbidden")
	_, err = e.admin.RotateAPIToken(ctx, "tok_nope", "")
	wantCode(t, err, "not_found")
	_, err = e.admin.RotateAPIToken(ctx, srv.ID, "8d")
	wantCode(t, err, "validation_failed")
	_, err = e.admin.RotateAPIToken(ctx, srv.ID, "soon")
	wantCode(t, err, "validation_failed")

	// Default grace 1 h; event without the secret.
	before := e.lastSeq()
	rot := must[*cc.APIToken](t)(e.client(netA.Token).RotateAPIToken(ctx, netA.ID, ""))
	if rot.Token == "" || rot.Token == netA.Token || rot.RotatedAt == nil || rot.ID != netA.ID {
		t.Fatalf("rotate: %+v", rot)
	}
	evs := krEvents(e, before, "api_token.rotated")
	if len(evs) != 1 || evs[0].Data["id"] != netA.ID || evs[0].Data["token"] != nil || evs[0].NetworkID == nil {
		t.Fatalf("api_token.rotated: %+v", evs)
	}
	must[[]cc.Network](t)(e.client(netA.Token).ListNetworks(ctx))
	e.clock.Advance(59 * time.Minute)
	e.sweep()
	must[[]cc.Network](t)(e.client(netA.Token).ListNetworks(ctx))
	e.clock.Advance(2 * time.Minute)
	_, err = e.client(netA.Token).ListNetworks(ctx)
	wantCode(t, err, "unauthorized")
	e.sweep()
	_, err = e.client(netA.Token).ListNetworks(ctx)
	wantCode(t, err, "unauthorized")
	must[[]cc.Network](t)(e.client(rot.Token).ListNetworks(ctx))

	// Explicit grace; a server-level event for a server token.
	before = e.lastSeq()
	rs := must[*cc.APIToken](t)(e.admin.RotateAPIToken(ctx, srv.ID, "7d"))
	e.clock.Advance(7*24*time.Hour - time.Minute)
	must[[]cc.Network](t)(e.client(srv.Token).ListNetworks(ctx))
	must[[]cc.Network](t)(e.client(rs.Token).ListNetworks(ctx))
	if evs := krEvents(e, before, "api_token.rotated"); len(evs) != 1 || evs[0].NetworkID != nil {
		t.Fatalf("server token rotation event: %+v", evs)
	}
}

// keyRotReuse must not turn a stranger's random rln_ into an event.
func TestKR_UnknownNodeKeyIsPlain401(t *testing.T) {
	e := newEnv(t)
	before := e.lastSeq()
	_, err := e.client("rln_doesnotexist").Self(context.Background())
	var ce *cc.Error
	if !errors.As(err, &ce) || ce.Status != 401 || ce.Code != "unauthorized" {
		t.Fatalf("got %v", err)
	}
	if len(krEvents(e, before, "node.key_reuse_detected")) != 0 {
		t.Fatal("event for an unknown key")
	}
}
