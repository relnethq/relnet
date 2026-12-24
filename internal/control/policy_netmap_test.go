package control_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// grantsNet creates network lab with policy grants and registers the named
// nodes (tags per name, optional).
func grantsNet(t *testing.T, e *env, policy string, names ...string) map[string]*cc.RegisterResponse {
	t.Helper()
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: policy}))
	out := map[string]*cc.RegisterResponse{}
	for _, n := range names {
		out[n] = register(t, e, n)
	}
	return out
}

func register(t *testing.T, e *env, name string, tags ...string) *cc.RegisterResponse {
	t.Helper()
	ctx := context.Background()
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: tags}))
	return must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: name}))
}

func netmapOf(t *testing.T, e *env, r *cc.RegisterResponse) *cc.NetMap {
	t.Helper()
	return must[*cc.NetMap](t)(e.client(r.NodeKey).NetMap(context.Background(), -1, 0))
}

func ruleSummary(rs []cc.Rule) []string {
	out := []string{}
	for _, r := range rs {
		if r.All {
			out = append(out, "all")
		} else {
			out = append(out, fmt.Sprint(r.Ports))
		}
	}
	return out
}

func TestGrantNodeToNodeInGrantsNetwork(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := grantsNet(t, e, "grants", "a", "b", "c")
	for _, name := range []string{"a", "b", "c"} {
		if m := netmapOf(t, e, n[name]); len(m.Peers) != 0 || m.Policy != "grants" || m.NextChangeAt != nil {
			t.Fatalf("%s sees %v before any grant", name, peerNames(m))
		}
	}
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{5432}, TTL: "1h"}))
	if !acc.Effective || len(acc.Warnings) != 0 || !slices.Equal(acc.TargetIPs, []string{n["b"].Node.IP}) {
		t.Fatalf("access %+v", acc)
	}

	ma := netmapOf(t, e, n["a"])
	pb := peerByName(t, ma, "b")
	if len(ma.Peers) != 1 || len(pb.AllowedIn) != 0 || len(pb.AllowedOut) != 1 {
		t.Fatalf("a sees %+v", ma.Peers)
	}
	r := pb.AllowedOut[0]
	if r.All || !slices.Equal(r.Ports, []int{5432}) || r.AccessID == nil || *r.AccessID != acc.ID ||
		r.ExpiresAt == nil || !r.ExpiresAt.Equal(acc.ExpiresAt) {
		t.Fatalf("a→b rule %+v", r)
	}
	if ma.NextChangeAt == nil || !ma.NextChangeAt.Equal(acc.ExpiresAt) {
		t.Fatalf("next_change_at %v", ma.NextChangeAt)
	}
	mb := netmapOf(t, e, n["b"])
	pa := peerByName(t, mb, "a")
	if len(mb.Peers) != 1 || len(pa.AllowedOut) != 0 || len(pa.AllowedIn) != 1 || !slices.Equal(pa.AllowedIn[0].Ports, []int{5432}) {
		t.Fatalf("b sees %+v", mb.Peers)
	}
	if m := netmapOf(t, e, n["c"]); len(m.Peers) != 0 {
		t.Fatalf("c sees %v", peerNames(m))
	}

	// Revoking takes the rules away at once.
	must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", acc.ID))
	if err := e.admin.RevokeAccess(ctx, "lab", acc.ID); err != nil {
		t.Fatal(err)
	}
	if m := netmapOf(t, e, n["a"]); len(m.Peers) != 0 {
		t.Fatalf("a still sees %v after revoke", peerNames(m))
	}
}

func TestTagGrantFollowsNewNodes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	grantsNet(t, e, "grants")
	ci := register(t, e, "ci", "ci")
	db1 := register(t, e, "db1", "db")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432}}))
	if !slices.Equal(acc.TargetIPs, []string{db1.Node.IP}) {
		t.Fatalf("target_ips %v", acc.TargetIPs)
	}
	m := netmapOf(t, e, ci)
	if !slices.Equal(peerNames(m), []string{"db1"}) {
		t.Fatalf("ci sees %v", peerNames(m))
	}

	// A new db node joins: ci's long-poll wakes and the grant covers it.
	got := make(chan *cc.NetMap, 1)
	go func() {
		m2, err := e.client(ci.NodeKey).NetMap(ctx, m.Version, 5*time.Second)
		if err != nil {
			t.Error(err)
		}
		got <- m2
	}()
	time.Sleep(100 * time.Millisecond)
	db2 := register(t, e, "db2", "db")
	m2 := <-got
	if m2 == nil || !slices.Equal(peerNames(m2), []string{"db1", "db2"}) {
		t.Fatalf("after db2 joined ci sees %v", m2)
	}
	if got := peerByName(t, netmapOf(t, e, db2), "ci"); !slices.Equal(got.AllowedIn[0].Ports, []int{5432}) {
		t.Fatalf("db2 sees ci with %+v", got.AllowedIn)
	}
	a := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", acc.ID))
	if len(a.TargetIPs) != 2 {
		t.Fatalf("target_ips %v", a.TargetIPs)
	}
}

func TestAccessExpiryWakesLongPollAndRemovesPeer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := grantsNet(t, e, "grants", "a", "b")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{22}, TTL: "10m"}))
	mb := netmapOf(t, e, n["b"])
	if len(mb.Peers) != 1 {
		t.Fatalf("b sees %v", peerNames(mb))
	}
	seq := e.lastSeq()

	got := make(chan *cc.NetMap, 1)
	go func() {
		m, err := e.client(n["b"].NodeKey).NetMap(ctx, mb.Version, 5*time.Second)
		if err != nil {
			t.Error(err)
		}
		got <- m
	}()
	time.Sleep(100 * time.Millisecond)
	e.clock.Advance(11 * time.Minute)
	e.sweep()
	select {
	case m := <-got:
		if m == nil || len(m.Peers) != 0 || m.Version <= mb.Version {
			t.Fatalf("after expiry: %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expiry did not wake the long-poll")
	}
	e.sweep()
	var types []string
	for _, ev := range e.events(seq) {
		types = append(types, ev.Type)
		if ev.Type == "access.expired" && (ev.Data["id"] != acc.ID || ev.Data["status"] != "expired") {
			t.Fatalf("access.expired data %v", ev.Data)
		}
	}
	if !slices.Equal(types, []string{"access.expired"}) {
		t.Fatalf("events %v", types)
	}
}

func TestJoinKeyNodeSeesOnlyTargets(t *testing.T) {
	for _, policy := range []string{"open", "grants"} {
		t.Run(policy, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			n := grantsNet(t, e, policy, "a", "b", "c")
			acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:b", Ports: []int{5432}}))
			if !acc.Effective || len(acc.Warnings) != 0 {
				t.Fatalf("identity grant: %+v", acc)
			}
			// A second grant for the same subject: the bot that joined with the first does not get it (P27).
			must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:c", Ports: []int{22}}))
			bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))

			mbot := netmapOf(t, e, bot)
			if !slices.Equal(peerNames(mbot), []string{"b"}) {
				t.Fatalf("bot sees %v", peerNames(mbot))
			}
			if p := mbot.Peers[0]; len(p.AllowedIn) != 0 || !slices.Equal(p.AllowedOut[0].Ports, []int{5432}) {
				t.Fatalf("bot→b %+v", p)
			}
			pbot := peerByName(t, netmapOf(t, e, n["b"]), "bot")
			if len(pbot.AllowedOut) != 0 || !slices.Equal(pbot.AllowedIn[0].Ports, []int{5432}) {
				t.Fatalf("b sees bot with %+v", pbot)
			}
			for _, other := range []string{"a", "c"} {
				if slices.Contains(peerNames(netmapOf(t, e, n[other])), "bot") {
					t.Fatalf("%s sees the bot", other)
				}
			}
		})
	}
}

func TestPatchNetworkPolicy(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := grantsNet(t, e, "", "a", "b")
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "other"))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{22}}))
	if acc.Effective || len(acc.Warnings) != 1 || acc.Warnings[0].Code != "grant_not_enforced" {
		t.Fatalf("node grant in an open network (P26): %+v", acc)
	}
	m0 := netmapOf(t, e, n["a"])
	if m0.Policy != "open" || len(m0.Peers) != 1 || !m0.Peers[0].AllowedIn[0].All {
		t.Fatalf("open map %+v", m0)
	}

	// A network-scoped token may change its own network (P25)...
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "lab"}, &tok, nil))
	scoped := e.client(tok.Token)
	seq := e.lastSeq()
	nw := must[*cc.Network](t)(scoped.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{Policy: "grants"}))
	if nw.Policy != "grants" {
		t.Fatalf("network %+v", nw)
	}
	m1 := netmapOf(t, e, n["a"])
	if m1.Version <= m0.Version || m1.Policy != "grants" || ruleSummary(m1.Peers[0].AllowedOut)[0] == "all" {
		t.Fatalf("grants map %+v", m1)
	}
	evs := e.events(seq)
	if len(evs) != 1 || evs[0].Type != "network.updated" || evs[0].Data["policy"] != "grants" {
		t.Fatalf("events %+v", evs)
	}
	if a := must[*cc.Access](t)(e.admin.GetAccess(ctx, "lab", acc.ID)); !a.Effective || len(a.Warnings) != 0 {
		t.Fatalf("grant under grants policy: %+v", a)
	}

	// ...but not another one (404), and an identical patch changes nothing.
	_, err := scoped.UpdateNetwork(ctx, "other", cc.NetworkUpdate{Policy: "grants"})
	wantCode(t, err, "not_found")
	seq = e.lastSeq()
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{Policy: "grants"}))
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{}))
	if netmapOf(t, e, n["a"]).Version != m1.Version || len(e.events(seq)) != 0 {
		t.Fatal("identical patch bumped or emitted")
	}
	_, err = e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{Policy: "closed"})
	wantCode(t, err, "validation_failed")
	_, err = e.admin.Do(ctx, "PATCH", "/v1/networks/lab", map[string]any{"policy": nil}, nil, nil)
	wantCode(t, err, "validation_failed")
	_, err = e.admin.Do(ctx, "PATCH", "/v1/networks/lab", map[string]any{"name": "x"}, nil, nil)
	wantCode(t, err, "invalid_request")
}

func TestRevokeEndsGrantOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	grantsNet(t, e, "grants", "a", "b")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{22}, TTL: "10m"}))
	seq := e.lastSeq()
	for range 2 {
		if err := e.admin.RevokeAccess(ctx, "lab", acc.ID); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.Advance(time.Hour)
	e.sweep() // already ended: no access.expired
	var types []string
	for _, ev := range e.events(seq) {
		types = append(types, ev.Type)
	}
	if !slices.Equal(types, []string{"access.revoked"}) {
		t.Fatalf("events %v", types)
	}
	var ended *int64
	if err := e.db.QueryRow(`SELECT ended_at FROM access WHERE id = ?`, acc.ID).Scan(&ended); err != nil || ended == nil {
		t.Fatalf("ended_at %v %v", ended, err)
	}
}
