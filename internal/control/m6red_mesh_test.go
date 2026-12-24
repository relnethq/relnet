//go:build m6red

package control

// M6 stream M contract tests written at F0, red until the
// relay mesh lands. They need the instances' internals (relay stats, mode),
// so they live in package control next to the HA tests (cluster_test.go);
// the rest of the M6 reds are in m6red_test.go. PostgreSQL only: they skip
// without RELNET_TEST_PG.
// go test -tags m6red ./internal/control -run 'TestM6Red_M_'

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

var m6SecretKey = func() []byte { k := make([]byte, 32); k[0] = 6; return k }()

// m6Mesh starts instances ids on one PostgreSQL schema, every one with the
// relay and (if mesh[i]) the relay mesh, and a network "lab" (open) with a
// reusable key.
func m6Mesh(t *testing.T, ids []string, mesh []bool) ([]*haNode, *cc.Client, string) {
	t.Helper()
	dsn := haDSN(t)
	var ns []*haNode
	for i, id := range ids {
		ns = append(ns, haStart(t, dsn, Config{InstanceID: id, SecretKey: m6SecretKey, Relay: RelayConfig{Enabled: true}, RelayMesh: mesh[i]}, true))
	}
	haWait(t, "a leader", 5*time.Second, func() bool { return len(haLeaders(ns...)) == 1 })
	adm := haBootstrap(t, ns[0])
	ctx := context.Background()
	if _, err := adm.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "open"}); err != nil {
		t.Fatal(err)
	}
	ak, err := adm.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	return ns, adm, ak.Key
}

func m6WaitMesh(t *testing.T, ns ...*haNode) {
	t.Helper()
	haWait(t, "mesh mode and links up", 10*time.Second, func() bool {
		for _, n := range ns {
			if n.s.relayMode() != relayModeMesh || n.s.relayLinksUp() != len(ns)-1 {
				return false
			}
		}
		return true
	})
}

// Two instances in mesh mode: each serves its own agents (no proxy) and a
// packet from x (on a) reaches y (on b) and back.
func TestM6Red_M_ForwardAcrossInstances(t *testing.T) {
	ns, _, key := m6Mesh(t, []string{"a", "b"}, []bool{true, true})
	a, b := ns[0], ns[1]
	m6WaitMesh(t, a, b)
	reg := &cc.Client{BaseURL: a.url, Token: key}
	x, y := haRegister(t, reg, "x"), haRegister(t, reg, "y")
	xc, err := haDial(a.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	yc, err := haDial(b.url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer yc.Close()
	if a.s.relay.srv.Stats().Conns != 1 || b.s.relay.srv.Stats().Conns != 1 {
		t.Fatalf("conns a=%d b=%d: each instance serves its own agent", a.s.relay.srv.Stats().Conns, b.s.relay.srv.Stats().Conns)
	}
	time.Sleep(200 * time.Millisecond) // presence deltas (SP2: < 2 s)
	haPass(t, xc, yc, y.wg, x.wg)
	haPass(t, yc, xc, x.wg, y.wg)
}

// Three instances: x on a, y on b. Every packet goes over the a–b link
// exactly once; nothing crosses c (a FWD received is never forwarded).
// Then y moves to c: packets reach it there, never through b.
func TestM6Red_M_FWDNeverForwarded(t *testing.T) {
	ns, _, key := m6Mesh(t, []string{"a", "b", "c"}, []bool{true, true, true})
	a, b, c := ns[0], ns[1], ns[2]
	m6WaitMesh(t, a, b, c)
	reg := &cc.Client{BaseURL: a.url, Token: key}
	x, y := haRegister(t, reg, "x"), haRegister(t, reg, "y")
	xc, err := haDial(a.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	yc, err := haDial(b.url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	recv := func(n *haNode) (r uint64) {
		for _, l := range n.s.relayLinkStats() {
			r += l.Received
		}
		return r
	}
	before := recv(c)
	const N = 500
	var got atomic.Int64
	go func() {
		for {
			if _, _, err := yc.Recv(); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	for i := range N {
		if err := xc.Send(y.wg, []byte(strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	haWait(t, "y gets every packet", 5*time.Second, func() bool { return got.Load() >= N })
	time.Sleep(200 * time.Millisecond)
	if n := got.Load(); n != N {
		t.Fatalf("y got %d of %d (duplicates)", n, N)
	}
	if d := recv(c) - before; d > 20 { // pings only
		t.Fatalf("c received %d frames while x talked to y", d)
	}
	yc.Close()
	yc2, err := haDial(c.url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer yc2.Close()
	time.Sleep(2 * time.Second) // presence converges (SP2)
	haPass(t, xc, yc2, y.wg, x.wg)
	if b.s.relay.srv.Stats().Conns != 0 {
		t.Fatalf("b still serves y")
	}
}

// An instance without the mesh (M5.1) makes everyone fall back to leader
// mode: the follower proxies to the leader, as in M5.
func TestM6Red_M_MixedModeProxiesToLeader(t *testing.T) {
	ns, adm, key := m6Mesh(t, []string{"a", "b"}, []bool{true, false})
	a, b := ns[0], ns[1]
	time.Sleep(300 * time.Millisecond) // a few heartbeats
	if a.s.relayMode() != relayModeLeader || b.s.relayMode() != relayModeLeader {
		t.Fatalf("modes a=%s b=%s", a.s.relayMode(), b.s.relayMode())
	}
	st, err := adm.RelayStatus(context.Background())
	if err != nil || st.Mode != relayModeLeader || len(st.Instances) != 2 {
		t.Fatalf("GET /v1/server/relay: %+v %v", st, err)
	}
	leader, follower := a, b
	if !a.s.isLeader() {
		leader, follower = b, a
	}
	reg := &cc.Client{BaseURL: a.url, Token: key}
	x, y := haRegister(t, reg, "x"), haRegister(t, reg, "y")
	for _, p := range []haPeer{x, y} {
		c, err := haDial(follower.url, p, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	if leader.s.relay.srv.Stats().Conns != 2 || follower.s.relay.srv.Stats().Conns != 0 {
		t.Fatalf("mixed mode: leader %d, follower %d", leader.s.relay.srv.Stats().Conns, follower.s.relay.srv.Stats().Conns)
	}
	// And the link endpoint refuses: 409 relay_mode_leader.
	req, _ := http.NewRequest("GET", a.url+"/v1/cluster/relay", nil)
	req.Header.Set("Authorization", m6ClusterAuth(m6SecretKey, "b", "a", time.Now()))
	m6Upgrade(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("cluster relay in mixed mode: %v %v", resp, err)
	}
	resp.Body.Close()
}

// m6ClusterAuth is the Authorization header of a link from id to peer at
// ts (PROTOCOL-M6 "Relay en malla"): K = HMAC-SHA256(SecretKey, "relnet
// cluster v1"), mac = HMAC-SHA256(K, "GET /v1/cluster/relay|id|peer|ts|nonce").
func m6ClusterAuth(secret []byte, id, peer string, ts time.Time) string {
	k := hmac.New(sha256.New, secret)
	k.Write([]byte("relnet cluster v1"))
	var n [16]byte
	_, _ = rand.Read(n[:])
	nonce := base64.RawURLEncoding.EncodeToString(n[:])
	sec := strconv.FormatInt(ts.Unix(), 10)
	m := hmac.New(sha256.New, k.Sum(nil))
	fmt.Fprintf(m, "GET /v1/cluster/relay|%s|%s|%s|%s", id, peer, sec, nonce)
	return fmt.Sprintf("Relnet-Cluster %s.%s.%s.%s", id, sec, nonce, base64.RawURLEncoding.EncodeToString(m.Sum(nil)))
}

func m6Upgrade(req *http.Request) {
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", "relnet-cluster-relay.v1")
}

// The link's auth: a clock outside ±60 s, a wrong key, an unknown
// instance, no header and a replayed nonce all get 401
// cluster_unauthorized before any upgrade.
func TestM6Red_M_ClusterAuth(t *testing.T) {
	ns, _, _ := m6Mesh(t, []string{"a", "b"}, []bool{true, true})
	a := ns[0]
	m6WaitMesh(t, ns...)
	other := make([]byte, 32)
	replay := m6ClusterAuth(m6SecretKey, "b", "a", time.Now())
	for _, c := range []struct{ name, auth string }{
		{"skew -2m", m6ClusterAuth(m6SecretKey, "b", "a", time.Now().Add(-2*time.Minute))},
		{"skew +2m", m6ClusterAuth(m6SecretKey, "b", "a", time.Now().Add(2*time.Minute))},
		{"wrong key", m6ClusterAuth(other, "b", "a", time.Now())},
		{"unknown instance", m6ClusterAuth(m6SecretKey, "zz", "a", time.Now())},
		{"for another peer", m6ClusterAuth(m6SecretKey, "b", "c", time.Now())},
		{"none", ""},
		{"bearer", "Bearer rlt_x"},
		{"first use", replay},
		{"replayed nonce", replay},
	} {
		req, _ := http.NewRequest("GET", a.url+"/v1/cluster/relay", nil)
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		m6Upgrade(req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resp.Body.Close()
		want := http.StatusUnauthorized
		if c.name == "first use" {
			want = http.StatusSwitchingProtocols
		}
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", c.name, resp.StatusCode, want)
		}
	}
}
