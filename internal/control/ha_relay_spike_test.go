package control

// SP4: relay only on the leader, the other instances proxy
// the WebSocket upgrade to it (Q1 a). Two Servers share one *sql.DB (the
// spike stands in for two instances on the same Postgres); B reverse-
// proxies /v1/relay to A with httputil.ReverseProxy until it is promoted.
// Measures the latency the proxy adds, a kick relayed "by bus" from the
// instance that deleted the node to the leader, and the failover time with
// the agent's real reconnect backoff (pathbind/relay.go).

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
)

type sp4Node struct {
	key string // node key
	wg  [32]byte
}

func sp4Key(t *testing.T) (string, [32]byte) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), k
}

func sp4Register(t *testing.T, c *cc.Client, name string) sp4Node {
	t.Helper()
	wg, k := sp4Key(t)
	probe, _ := sp4Key(t)
	r, err := c.Register(context.Background(), cc.RegisterRequest{PublicKey: wg, Name: name, ProbeKey: probe})
	if err != nil {
		t.Fatal(err)
	}
	return sp4Node{key: r.NodeKey, wg: k}
}

func sp4Dial(url, nodeKey string) (relay.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return relay.Dial(ctx, &http.Client{}, url+"/v1/relay", nodeKey)
}

// sp4RTT bounces n packets a→b→a and returns the sorted round trips.
func sp4RTT(t *testing.T, a, b relay.Conn, aKey, bKey [32]byte, n int) []time.Duration {
	t.Helper()
	go func() {
		for {
			src, p, err := b.Recv()
			if err != nil {
				return
			}
			_ = b.Send(src, p)
		}
	}()
	var out []time.Duration
	for i := range n {
		start := time.Now()
		if err := a.Send(bKey, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		_, _, ok, err := sp4Recv(a, 2*time.Second)
		if !ok {
			t.Fatalf("packet %d lost: %v", i, err)
		}
		out = append(out, time.Since(start))
	}
	slices.Sort(out)
	return out
}

func sp4Recv(c relay.Conn, d time.Duration) ([32]byte, []byte, bool, error) {
	type res struct {
		src [32]byte
		p   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { s, p, err := c.Recv(); ch <- res{s, p, err} }()
	select {
	case r := <-ch:
		return r.src, r.p, r.err == nil, r.err
	case <-time.After(d):
		return [32]byte{}, nil, false, nil
	}
}

func pct(d []time.Duration, p float64) time.Duration {
	return d[int(math.Min(float64(len(d)-1), p*float64(len(d))))]
}

// sp4Backoff is pathbind's backoff(n) (pathbind/relay.go): 100 ms doubling
// to 30 s, uniform in [d/2, d).
func sp4Backoff(n int) time.Duration {
	const lo, hi = 100 * time.Millisecond, 30 * time.Second
	d := hi
	if n < 20 {
		d = min(hi, lo<<(n-1))
	}
	return d/2 + mrand.N(d/2)
}

// sp4Reconnect dials until it succeeds with pathbind's backoff; it returns
// the connection and when it came up.
func sp4Reconnect(url, key string) (relay.Conn, time.Time) {
	for fails := 1; ; fails++ {
		if c, err := sp4Dial(url, key); err == nil {
			return c, time.Now()
		}
		time.Sleep(sp4Backoff(fails))
	}
}

func TestSP4RelayOnLeader(t *testing.T) {
	if testing.Short() {
		t.Skip("spike")
	}
	db, err := OpenDB(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Every relay connection is closed before the test returns: an open
	// one keeps its readLoop (and sp4RTT's echo goroutine) running into
	// the tests that come after.
	var conns []relay.Conn
	keep := func(c relay.Conn) relay.Conn {
		if c != nil {
			conns = append(conns, c)
		}
		return c
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	quiet := log.New(io.Discard, "", 0)
	sA := New(Config{DB: db, Logger: quiet, Relay: RelayConfig{Enabled: true}})
	sB := New(Config{DB: db, Logger: quiet, Relay: RelayConfig{Enabled: true}})
	hsA := httptest.NewServer(sA.Handler())
	uA, _ := url.Parse(hsA.URL)

	// B: proxy /v1/relay to the leader until promoted.
	var bLeader atomic.Bool
	proxy := httputil.NewSingleHostReverseProxy(uA)
	proxy.ErrorLog = quiet
	hB := sB.Handler()
	hsB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/relay" && !bLeader.Load() {
			proxy.ServeHTTP(w, r)
			return
		}
		hB.ServeHTTP(w, r)
	}))
	defer hsB.Close()

	ctx := context.Background()
	tok, err := sA.Bootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admA := &cc.Client{BaseURL: hsA.URL, Token: tok}
	admB := &cc.Client{BaseURL: hsB.URL, Token: tok}
	if _, err := admA.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "open"}); err != nil {
		t.Fatal(err)
	}
	ak, err := admA.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	ka := &cc.Client{BaseURL: hsA.URL, Token: ak.Key}
	x, y, z, w := sp4Register(t, ka, "x"), sp4Register(t, ka, "y"), sp4Register(t, ka, "z"), sp4Register(t, ka, "w")

	// Latency: both on A (direct) vs Y through B's proxy.
	const n = 400
	xd, err := sp4Dial(hsA.URL, x.key)
	if err != nil {
		t.Fatal(err)
	}
	keep(xd)
	yd, err := sp4Dial(hsA.URL, y.key)
	if err != nil {
		t.Fatal(err)
	}
	keep(yd)
	direct := sp4RTT(t, xd, yd, x.wg, y.wg, n)
	xd.Close()
	yd.Close()
	xc, err := sp4Dial(hsA.URL, x.key)
	if err != nil {
		t.Fatal(err)
	}
	keep(xc)
	yc, err := sp4Dial(hsB.URL, y.key)
	if err != nil {
		t.Fatalf("relay through the proxy: %v", err)
	}
	keep(yc)
	proxied := sp4RTT(t, xc, yc, x.wg, y.wg, n)
	t.Logf("SP4 RTT direct  p50=%v p99=%v", pct(direct, .5), pct(direct, .99))
	t.Logf("SP4 RTT proxied p50=%v p99=%v (added p50=%v)", pct(proxied, .5), pct(proxied, .99), pct(proxied, .5)-pct(direct, .5))

	// Kick by bus: z (connected through B's proxy) is deleted through B's
	// API; B publishes its key and the leader's relay kicks it.
	zc, err := sp4Dial(hsB.URL, z.key)
	if err != nil {
		t.Fatal(err)
	}
	keep(zc)
	nodes, err := admB.ListNodes(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	var zID string
	for _, nd := range nodes {
		if nd.Name == "z" {
			zID = nd.ID
		}
	}
	if err := admB.DeleteNode(ctx, "lab", zID); err != nil {
		t.Fatal(err)
	}
	bus := func(keys [][32]byte) { sA.onNodesRemoved(keys) } // in-memory bus to the leader
	kstart := time.Now()
	bus([][32]byte{z.wg})
	if _, _, ok, err := sp4Recv(zc, 2*time.Second); ok || err == nil {
		t.Fatalf("z not kicked through the proxy (ok=%v err=%v)", ok, err)
	}
	t.Logf("SP4 kick via bus → proxied conn closed in %v", time.Since(kstart))
	if c, err := sp4Dial(hsB.URL, z.key); err == nil {
		_ = c.Close()
		t.Fatal("deleted z redialed through the proxy")
	}

	// Failover: A dies; B becomes leader after gap (lease expiry in real
	// life, up to 15 s; 2 s here). X and Y reconnect to B (the balancer)
	// with pathbind's backoff.
	const gap = 2 * time.Second
	if wc, err := sp4Dial(hsA.URL, w.key); err == nil {
		keep(wc)
	}
	kill := time.Now()
	_ = sA.relay.srv.Close()
	hsA.CloseClientConnections()
	hsA.Close()
	time.AfterFunc(gap, func() { bLeader.Store(true) })
	type up struct {
		c  relay.Conn
		at time.Time
	}
	xr, yr := make(chan up), make(chan up)
	for _, p := range []struct {
		c   relay.Conn
		key string
		ch  chan up
	}{{xc, x.key, xr}, {yc, y.key, yr}} {
		go func() {
			for { // wait until the old connection notices
				if _, _, _, err := sp4Recv(p.c, time.Second); err != nil {
					break
				}
			}
			c, at := sp4Reconnect(hsB.URL, p.key)
			p.ch <- up{c, at}
		}()
	}
	ux, uy := <-xr, <-yr
	keep(ux.c)
	keep(uy.c)
	last := ux.at
	if uy.at.After(last) {
		last = uy.at
	}
	rtt := sp4RTT(t, ux.c, uy.c, x.wg, y.wg, 5)
	t.Logf("SP4 failover: leader gap %v, both reconnected %v after kill (%v after promotion), first RTT %v",
		gap, last.Sub(kill), last.Sub(kill)-gap, rtt[0])

	// Monte Carlo of pathbind's backoff: time from the kill to the first
	// successful dial for a leader gap L (dial cost ignored).
	for _, L := range []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 15 * time.Second} {
		var res []time.Duration
		for range 20000 {
			var t0 time.Duration
			for fails := 1; t0 < L; fails++ {
				t0 += sp4Backoff(fails)
			}
			res = append(res, t0)
		}
		slices.Sort(res)
		t.Logf("SP4 backoff model: leader gap %v → reconnect p50=%v p99=%v max=%v",
			L, pct(res, .5).Round(10*time.Millisecond), pct(res, .99).Round(10*time.Millisecond), res[len(res)-1].Round(10*time.Millisecond))
	}
}
