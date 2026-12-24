package control_test

// NAT traversal wiring of the control server (M3 stream C, block C1):
// probe_key, discovered_endpoints, the endpoint merge, direct_first and the
// rate limit of PATCH /v1/self.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// travPair is two nodes of an open network; a is the one being changed,
// b watches it through its netmap.
func travPair(t *testing.T, e *env, aReq cc.RegisterRequest) (a, b *cc.Client, aReg *cc.RegisterResponse) {
	t.Helper()
	aReg, bReg := twoNodes(t, e, aReq)
	return e.client(aReg.NodeKey), e.client(bReg.NodeKey), aReg
}

func travVersion(t *testing.T, c *cc.Client) int64 {
	t.Helper()
	return must[*cc.NetMap](t)(c.NetMap(context.Background(), -1, 0)).Version
}

func TestTravRegisterStoresProbeKeyAndDiscovered(t *testing.T) {
	e := newEnv(t)
	probe := wgKey(t)
	a, b, reg := travPair(t, e, cc.RegisterRequest{
		ProbeKey: probe, DiscoveredEndpoints: []string{"192.168.1.10:51820", "198.51.100.7:40000"},
	})
	if reg.Node.ProbeKey == nil || *reg.Node.ProbeKey != probe ||
		!slices.Equal(reg.Node.DiscoveredEndpoints, []string{"192.168.1.10:51820", "198.51.100.7:40000"}) {
		t.Fatalf("registered node: %+v", reg.Node)
	}
	self := must[*cc.Node](t)(a.Self(context.Background()))
	if self.ProbeKey == nil || *self.ProbeKey != probe {
		t.Fatalf("GET /v1/self: %+v", self)
	}
	p := peerByName(t, must[*cc.NetMap](t)(b.NetMap(context.Background(), -1, 0)), "db")
	if p.ProbeKey == nil || *p.ProbeKey != probe || p.DirectFirst {
		t.Fatalf("b's view of a: %+v", p)
	}
	// Public discovered endpoints before private ones.
	if !slices.Equal(p.Endpoints, []string{"198.51.100.7:40000", "192.168.1.10:51820"}) {
		t.Fatalf("endpoints %v", p.Endpoints)
	}
}

func TestTravProbeKeyValidated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _, reg := travPair(t, e, cc.RegisterRequest{})
	bad := []string{"", "not base64!", "AAAA", wgKey(t)[:40] + "==", reg.Node.PublicKey}
	for _, k := range bad {
		_, err := a.PatchSelf(ctx, cc.SelfUpdate{ProbeKey: &k})
		wantCode(t, err, "validation_failed")
	}
	// At registration too, including a probe key equal to the WireGuard key.
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "other"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "other", cc.AuthKeyCreate{Reusable: true}))
	wg := wgKey(t)
	_, err := e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wg, ProbeKey: wg})
	wantCode(t, err, "validation_failed")
	_, err = e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), ProbeKey: "AAAA"})
	wantCode(t, err, "validation_failed")
	// null clears it.
	pk := wgKey(t)
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{ProbeKey: &pk}))
	must[int](t)(a.Do(ctx, "PATCH", "/v1/self", map[string]any{"probe_key": nil}, nil, nil))
	if n := must[*cc.Node](t)(a.Self(ctx)); n.ProbeKey != nil {
		t.Fatalf("probe_key not cleared: %v", *n.ProbeKey)
	}
}

func TestTravDiscoveredValidated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _, _ := travPair(t, e, cc.RegisterRequest{})
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = "198.51.100.7:" + strconv.Itoa(40000+i)
	}
	for _, eps := range [][]string{nine, {"[fe80::1%en0]:51820"}, {"0.0.0.0:1"}, {"198.51.100.7:0"}, {"nope"}} {
		_, err := a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: eps})
		wantCode(t, err, "validation_failed")
	}
	// IPv6 underlay endpoints are fine; v4-mapped ones are unmapped.
	n := must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: []string{
		"[2001:db8::1]:51820", "[::ffff:198.51.100.7]:40000", "198.51.100.7:40000",
	}}))
	if !slices.Equal(n.DiscoveredEndpoints, []string{"[2001:db8::1]:51820", "198.51.100.7:40000"}) {
		t.Fatalf("discovered %v", n.DiscoveredEndpoints)
	}
	// [] clears; absent keeps.
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{}))
	if n := must[*cc.Node](t)(a.Self(ctx)); len(n.DiscoveredEndpoints) != 2 {
		t.Fatalf("absent field changed discovered: %v", n.DiscoveredEndpoints)
	}
	n = must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: []string{}}))
	if n.DiscoveredEndpoints == nil || len(n.DiscoveredEndpoints) != 0 {
		t.Fatalf("discovered not cleared: %#v", n.DiscoveredEndpoints)
	}
}

// NetMapPeer.endpoints: advertised → observed_ip:listen_port → discovered
// public → discovered private, deduplicated, at most 16; direct_first iff
// the peer advertised endpoints.
func TestTravEndpointMerge(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var adv []string
	for i := range 8 {
		adv = append(adv, "203.0.113.7:"+strconv.Itoa(51820+i))
	}
	a, b, _ := travPair(t, e, cc.RegisterRequest{ListenPort: 51820, Endpoints: adv[:2]})
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: []string{
		"10.0.0.5:51820", "[fd00::5]:51820", "100.100.1.1:51820", "198.51.100.7:40000", "203.0.113.7:51821", "[2001:db8::1]:51820",
	}}))
	p := peerByName(t, must[*cc.NetMap](t)(b.NetMap(ctx, -1, 0)), "db")
	want := []string{
		"203.0.113.7:51820", "203.0.113.7:51821", // advertised
		"127.0.0.1:51820",                           // observed_ip:listen_port (the test's loopback)
		"198.51.100.7:40000", "[2001:db8::1]:51820", // discovered public (dup of an advertised one dropped)
		"10.0.0.5:51820", "[fd00::5]:51820", "100.100.1.1:51820", // discovered private (RFC 1918, ULA, CGNAT)
	}
	if !slices.Equal(p.Endpoints, want) || !p.DirectFirst {
		t.Fatalf("endpoints %v direct_first %v\nwant %v", p.Endpoints, p.DirectFirst, want)
	}

	// 8 advertised + guess + 8 discovered = 17 → capped at 16, LAN last.
	var disc []string
	for i := range 8 {
		disc = append(disc, "192.168.0."+strconv.Itoa(i+1)+":51820")
	}
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{Endpoints: adv, DiscoveredEndpoints: disc}))
	p = peerByName(t, must[*cc.NetMap](t)(b.NetMap(ctx, -1, 0)), "db")
	if len(p.Endpoints) != 16 || !slices.Equal(p.Endpoints[:8], adv) || p.Endpoints[8] != "127.0.0.1:51820" ||
		p.Endpoints[15] != "192.168.0.7:51820" {
		t.Fatalf("capped endpoints %v", p.Endpoints)
	}

	// No advertised endpoints: relay first.
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{Endpoints: []string{}}))
	if p = peerByName(t, must[*cc.NetMap](t)(b.NetMap(ctx, -1, 0)), "db"); p.DirectFirst {
		t.Fatalf("direct_first without advertised endpoints: %+v", p)
	}
}

func TestTravIdenticalPatchDoesNotBump(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b, _ := travPair(t, e, cc.RegisterRequest{})
	pk := wgKey(t)
	up := cc.SelfUpdate{ProbeKey: &pk, DiscoveredEndpoints: []string{"198.51.100.7:40000"}}
	v0, seq := travVersion(t, b), e.lastSeq()
	must[*cc.Node](t)(a.PatchSelf(ctx, up))
	v1 := travVersion(t, b)
	if v1 <= v0 || len(e.events(seq)) != 1 {
		t.Fatalf("first patch: version %d→%d, events %v", v0, v1, e.events(seq))
	}
	seq = e.lastSeq()
	for range 20 { // identical: no bump, no event, never rate limited
		must[*cc.Node](t)(a.PatchSelf(ctx, up))
	}
	if travVersion(t, b) != v1 || len(e.events(seq)) != 0 {
		t.Fatal("identical patch bumped the version or emitted events")
	}
	// A discovered endpoint that peers already see (same as the guess) is
	// a Node change (node.updated) but not a visible one (no bump).
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: []string{"198.51.100.7:40000", "198.51.100.7:40000"}}))
	port := 51820
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port}))
	v2 := travVersion(t, b)
	seq = e.lastSeq()
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: []string{"198.51.100.7:40000", "127.0.0.1:51820"}}))
	if travVersion(t, b) != v2 {
		t.Fatal("an invisible change bumped the version")
	}
	if evs := e.events(seq); len(evs) != 1 || evs[0].Type != "node.updated" {
		t.Fatalf("events %+v", evs)
	}
}

// A new probe key wakes the peer's long-poll at once.
func TestTravProbeKeyWakesPeer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b, _ := travPair(t, e, cc.RegisterRequest{})
	v := travVersion(t, b)
	got := make(chan *cc.NetMap, 1)
	go func() {
		m, _ := b.NetMap(ctx, v, 30*time.Second)
		got <- m
	}()
	time.Sleep(50 * time.Millisecond)
	pk := wgKey(t)
	start := time.Now()
	must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{ProbeKey: &pk}))
	select {
	case m := <-got:
		if p := peerByName(t, m, "db"); p.ProbeKey == nil || *p.ProbeKey != pk {
			t.Fatalf("woken map: %+v", p)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("long-poll woke after %s", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long-poll not woken by a new probe key")
	}
}

// Visible changes faster than one every 5 s (beyond a small burst) get 429
// rate_limited with Retry-After, and do not bump the map.
func TestTravPatchRateLimited(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b, reg := travPair(t, e, cc.RegisterRequest{})
	v0 := travVersion(t, b)
	ok, limited := 0, 0
	deadline := time.Now().Add(time.Second)
	for i := 0; i < 100 && time.Now().Before(deadline); i++ {
		eps := []string{"198.51.100.7:" + strconv.Itoa(40000+i%2)} // alternate
		_, err := a.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: eps})
		var ce *cc.Error
		switch {
		case err == nil:
			ok++
		case errors.As(err, &ce) && ce.Status == http.StatusTooManyRequests && ce.Code == "rate_limited":
			limited++
		default:
			t.Fatal(err)
		}
	}
	bumps := travVersion(t, b) - v0
	if limited == 0 || bumps > 5 { // accepted ones include no-ops (back to the current value)
		t.Fatalf("%d accepted, %d limited, %d bumps", ok, limited, bumps)
	}
	// The raw answer carries Retry-After and a problem body.
	req, _ := http.NewRequest("PATCH", e.url+"/v1/self", strings.NewReader(`{"discovered_endpoints":["198.51.100.9:1"]}`))
	req.Header.Set("Authorization", "Bearer "+reg.NodeKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	ra, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	if resp.StatusCode != http.StatusTooManyRequests || ra < 1 || ra > 5 {
		t.Fatalf("status %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("429 Content-Type %q", ct)
	}
	// Invisible patches are never limited; other nodes are not affected.
	for range 10 {
		must[*cc.Node](t)(a.PatchSelf(ctx, cc.SelfUpdate{}))
	}
	pk := wgKey(t)
	must[*cc.Node](t)(b.PatchSelf(ctx, cc.SelfUpdate{ProbeKey: &pk}))
}
