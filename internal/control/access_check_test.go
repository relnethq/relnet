package control_test

import (
	"context"
	"slices"
	"testing"

	cc "relnet/internal/controlclient"
)

// ruleAllows reports whether rules allow port.
func ruleAllows(rs []cc.Rule, port int) bool {
	for _, r := range rs {
		if r.All || slices.Contains(r.Ports, port) {
			return true
		}
	}
	return false
}

// TestAccessCheckAgreesWithNetMap: for every ordered pair of nodes and a set
// of ports, in both policies, access/check gives the verdict the target's
// network map enforces (its In rules for the source), and the source's map
// mirrors it (Out).
func TestAccessCheckAgreesWithNetMap(t *testing.T) {
	for _, policy := range []string{"open", "grants"} {
		t.Run(policy, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			nodes := grantsNet(t, e, policy, "a", "b", "c")
			nodes["ci"] = register(t, e, "ci", "ci")
			nodes["db"] = register(t, e, "db", "db")
			g1 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}}))
			g2 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:c", Ports: []int{22}}))
			g3 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{22}}))
			g4 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432, 5433}}))
			g5 := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "node:db", Ports: []int{5432}}))
			expired := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:c", Target: "node:a", Ports: []int{80}}))
			if err := e.admin.RevokeAccess(ctx, "lab", expired.ID); err != nil {
				t.Fatal(err)
			}
			nodes["bot"] = must[*cc.RegisterResponse](t)(e.client(g1.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))

			maps := map[string]*cc.NetMap{}
			for name, r := range nodes {
				maps[name] = netmapOf(t, e, r)
			}
			view := func(of, peer string) *cc.NetMapPeer {
				for _, p := range maps[of].Peers {
					if p.Name == peer {
						return &p
					}
				}
				return nil
			}
			check := func(from, to string, port int) *cc.AccessCheckResult {
				t.Helper()
				return must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: from, To: to, Port: port}))
			}
			for from := range nodes {
				for to := range nodes {
					for _, port := range []int{22, 80, 5432, 5433} {
						res := check("node:"+from, "node:"+to, port)
						if res.Policy != policy {
							t.Fatalf("policy %s", res.Policy)
						}
						if from == to {
							if !res.Allowed || res.Reason != "same_node" {
								t.Fatalf("%s→itself: %+v", from, res)
							}
							continue
						}
						in, out := view(to, from), view(from, to)
						want := in != nil && ruleAllows(in.AllowedIn, port)
						mirror := out != nil && ruleAllows(out.AllowedOut, port)
						if res.Allowed != want || want != mirror {
							t.Errorf("%s→%s:%d check %+v, target map allows %v, source map %v", from, to, port, res, want, mirror)
						}
						if res.Allowed != (len(res.AccessIDs) > 0 || res.Reason == "open_mesh") || (res.Reason != "grant") != (len(res.AccessIDs) == 0) {
							t.Errorf("%s→%s:%d inconsistent result %+v", from, to, port, res)
						}
						// By ID too.
						if byID := check("node:"+nodes[from].Node.ID, "node:"+nodes[to].Node.ID, port); byID.Allowed != res.Allowed {
							t.Errorf("by ID %+v vs by name %+v", byID, res)
						}
					}
				}
			}

			type tc struct {
				from, to string
				port     int
				allowed  bool
				reason   string
				ids      []string
			}
			cases := []tc{
				{"node:bot", "node:db", 5432, true, "grant", []string{g1.ID}},
				{"node:bot", "node:db", 22, false, map[string]string{"open": "identity_restricted", "grants": "no_grant"}[policy], nil},
				{"node:bot", "node:c", 22, false, map[string]string{"open": "identity_restricted", "grants": "no_grant"}[policy], nil}, // P27
				{"agent:bot", "node:c", 22, true, "grant", []string{g2.ID}},                                                            // a node joining with g2
				{"agent:bot", "node:db", 5432, true, "grant", []string{g1.ID}},
				{"agent:nobody", "node:db", 5432, false, map[string]string{"open": "identity_restricted", "grants": "no_grant"}[policy], nil},
				{"node:db", "node:bot", 5432, false, map[string]string{"open": "identity_restricted", "grants": "no_grant"}[policy], nil}, // one-way
				{"node:c", "node:a", 80, policy == "open", map[string]string{"open": "open_mesh", "grants": "no_grant"}[policy], nil},     // revoked
			}
			if policy == "open" {
				cases = append(cases,
					tc{"node:a", "node:b", 9999, true, "open_mesh", nil},
					tc{"node:ci", "node:db", 5432, true, "open_mesh", nil})
			} else {
				cases = append(cases,
					tc{"node:a", "node:b", 22, true, "grant", []string{g3.ID}},
					tc{"node:b", "node:a", 22, false, "no_grant", nil},
					tc{"node:ci", "node:db", 5432, true, "grant", sorted(g4.ID, g5.ID)},
					tc{"node:ci", "node:db", 5433, true, "grant", []string{g4.ID}})
			}
			for _, c := range cases {
				res := check(c.from, c.to, c.port)
				ids := c.ids
				if ids == nil {
					ids = []string{}
				}
				if res.Allowed != c.allowed || res.Reason != c.reason || !slices.Equal(res.AccessIDs, ids) {
					t.Errorf("%s→%s:%d = %+v, want %v %s %v", c.from, c.to, c.port, res, c.allowed, c.reason, ids)
				}
			}
		})
	}
}

func sorted(s ...string) []string { slices.Sort(s); return s }

func TestAccessCheckValidationAndNoSideEffects(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	grantsNet(t, e, "grants", "a", "b")
	seq := e.lastSeq()
	for _, req := range []cc.AccessCheck{
		{From: "tag:ci", To: "node:a", Port: 22},
		{From: "node:", To: "node:a", Port: 22},
		{From: "bogus", To: "node:a", Port: 22},
		{From: "node:a", To: "tag:x", Port: 22},
		{From: "node:a", To: "node:b", Port: 0},
		{From: "node:a", To: "node:ghost", Port: 22},
		{From: "node:ghost", To: "node:a", Port: 22},
	} {
		_, err := e.admin.CheckAccess(ctx, "lab", req)
		wantCode(t, err, "validation_failed")
	}
	must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:a", To: "node:b", Port: 22}))
	if evs := e.events(seq); len(evs) != 0 {
		t.Fatalf("check emitted %+v", evs)
	}
	_, err := e.admin.CheckAccess(ctx, "nope", cc.AccessCheck{From: "node:a", To: "node:b", Port: 22})
	wantCode(t, err, "not_found")
}
