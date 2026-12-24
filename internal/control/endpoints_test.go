package control_test

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// twoNodes registers db (with endpoints) and web in network lab.
func twoNodes(t *testing.T, e *env, dbReq cc.RegisterRequest) (db, web *cc.RegisterResponse) {
	t.Helper()
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	dbReq.PublicKey, dbReq.Name = wgKey(t), "db"
	db = must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, dbReq))
	web = must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "web"}))
	return db, web
}

func peerByName(t *testing.T, m *cc.NetMap, name string) cc.NetMapPeer {
	t.Helper()
	for _, p := range m.Peers {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no peer %s in %v", name, peerNames(m))
	return cc.NetMapPeer{}
}

func TestRegisterEndpointsReachPeers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	db, web := twoNodes(t, e, cc.RegisterRequest{ListenPort: 51820, Endpoints: []string{"203.0.113.7:51820", "[2001:db8::1]:51820"}})
	if db.Node.ListenPort == nil || *db.Node.ListenPort != 51820 || db.Node.ObservedIP == nil || *db.Node.ObservedIP != "127.0.0.1" {
		t.Fatalf("registered node: %+v", db.Node)
	}
	m := must[*cc.NetMap](t)(e.client(web.NodeKey).NetMap(ctx, -1, 0))
	p := peerByName(t, m, "db")
	want := []string{"203.0.113.7:51820", "[2001:db8::1]:51820", "127.0.0.1:51820"}
	if !slices.Equal(p.Endpoints, want) || !slices.Equal(p.AllowedIPs, []string{db.Node.IP + "/32"}) {
		t.Fatalf("db as seen by web: endpoints %v allowed_ips %v", p.Endpoints, p.AllowedIPs)
	}
	// web advertised nothing and has no listen port: no endpoints at all.
	if p := peerByName(t, must[*cc.NetMap](t)(e.client(db.NodeKey).NetMap(ctx, -1, 0)), "web"); len(p.Endpoints) != 0 || p.Endpoints == nil {
		t.Fatalf("web endpoints: %#v", p.Endpoints)
	}
}

func TestPatchSelfEndpointsValidated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	db, _ := twoNodes(t, e, cc.RegisterRequest{})
	node := e.client(db.NodeKey)
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 51820).String()
	}
	for _, eps := range [][]string{
		{"0.0.0.0:51820"},
		{"[::]:51820"},
		{"224.0.0.1:51820"},
		{"[ff02::1]:51820"},
		{"255.255.255.255:51820"},
		{"203.0.113.7:0"},
		{"example.com:51820"},
		{"203.0.113.7"},
		{"[fe80::1%en0]:51820"},
		nine,
	} {
		_, err := node.PatchSelf(ctx, cc.SelfUpdate{Endpoints: eps})
		wantCode(t, err, "validation_failed")
	}
	for _, p := range []int{0, 70000} {
		_, err := node.Do(ctx, "PATCH", "/v1/self", map[string]any{"listen_port": p}, nil, nil)
		wantCode(t, err, "validation_failed")
	}
	_, err := e.client(must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})).Key).
		Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Endpoints: []string{"0.0.0.0:1"}})
	wantCode(t, err, "validation_failed")

	// Valid: normalized (4in6 unmapped), deduplicated, order kept; loopback is fine (tests, same host).
	n := must[*cc.Node](t)(node.PatchSelf(ctx, cc.SelfUpdate{Endpoints: []string{"[::ffff:203.0.113.7]:51820", "127.0.0.1:5000", "203.0.113.7:51820"}}))
	if !slices.Equal(n.Endpoints, []string{"203.0.113.7:51820", "127.0.0.1:5000"}) {
		t.Fatalf("endpoints %v", n.Endpoints)
	}
}

func TestPatchSelfBumpsOnlyOnVisibleChange(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	db, web := twoNodes(t, e, cc.RegisterRequest{})
	node, peer := e.client(db.NodeKey), e.client(web.NodeKey)
	version := func() int64 { return must[*cc.NetMap](t)(peer.NetMap(ctx, -1, 0)).Version }

	v0, seq := version(), e.lastSeq()
	port := 51820
	n := must[*cc.Node](t)(node.PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port, Endpoints: []string{"203.0.113.7:51820"}}))
	if *n.ListenPort != 51820 || !slices.Equal(n.Endpoints, []string{"203.0.113.7:51820"}) {
		t.Fatalf("patched node %+v", n)
	}
	v1 := version()
	if v1 <= v0 {
		t.Fatal("a real change did not bump the map version")
	}
	evs := e.events(seq)
	if len(evs) != 1 || evs[0].Type != "node.updated" || evs[0].Data["listen_port"] != float64(51820) {
		t.Fatalf("events %+v", evs)
	}

	// Same values again, or an empty patch: nothing changes.
	seq = e.lastSeq()
	must[*cc.Node](t)(node.PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port, Endpoints: []string{"203.0.113.7:51820"}}))
	must[*cc.Node](t)(node.PatchSelf(ctx, cc.SelfUpdate{}))
	if version() != v1 || len(e.events(seq)) != 0 {
		t.Fatal("identical patch bumped the version or emitted events")
	}

	// Absent fields are kept; null clears listen_port (and the guessed endpoint).
	must[int](t)(node.Do(ctx, "PATCH", "/v1/self", map[string]any{"listen_port": nil}, nil, nil))
	n = must[*cc.Node](t)(node.Self(ctx))
	if n.ListenPort != nil || !slices.Equal(n.Endpoints, []string{"203.0.113.7:51820"}) {
		t.Fatalf("after null: %+v", n)
	}
	if version() <= v1 {
		t.Fatal("clearing listen_port did not bump")
	}
	// [] clears the endpoints.
	n = must[*cc.Node](t)(node.PatchSelf(ctx, cc.SelfUpdate{Endpoints: []string{}}))
	if n.Endpoints == nil || len(n.Endpoints) != 0 {
		t.Fatalf("endpoints not cleared: %#v", n.Endpoints)
	}
}

func patchWithXFF(t *testing.T, e *env, token, xff string) *cc.Node {
	t.Helper()
	var n cc.Node
	h := http.Header{}
	h.Set("X-Forwarded-For", xff)
	must[int](t)(e.client(token).Do(context.Background(), "PATCH", "/v1/self", map[string]any{}, &n, h))
	return &n
}

func TestXFFIgnoredWithoutTrustedProxy(t *testing.T) {
	e := newEnv(t)
	db, _ := twoNodes(t, e, cc.RegisterRequest{})
	if n := patchWithXFF(t, e, db.NodeKey, "198.51.100.9"); n.ObservedIP == nil || *n.ObservedIP != "127.0.0.1" {
		t.Fatalf("observed_ip %v: X-Forwarded-For believed from an untrusted peer", n.ObservedIP)
	}
}

func TestXFFFromTrustedProxy(t *testing.T) {
	e := newEnv(t, func(c *control.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8")}
	})
	ctx := context.Background()
	db, web := twoNodes(t, e, cc.RegisterRequest{ListenPort: 51820})
	// The rightmost untrusted hop is the client; a client-supplied left part is not believed.
	n := patchWithXFF(t, e, db.NodeKey, "6.6.6.6, 198.51.100.9, 10.1.2.3")
	if n.ObservedIP == nil || *n.ObservedIP != "198.51.100.9" {
		t.Fatalf("observed_ip %v", n.ObservedIP)
	}
	p := peerByName(t, must[*cc.NetMap](t)(e.client(web.NodeKey).NetMap(ctx, -1, 0)), "db")
	if !slices.Equal(p.Endpoints, []string{"198.51.100.9:51820"}) {
		t.Fatalf("endpoints %v", p.Endpoints)
	}
}
