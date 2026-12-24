package control_test

import (
	"context"
	"slices"
	"testing"

	cc "relnet/internal/controlclient"
)

func ptr[T any](v T) *T { return &v }

func TestUpdateNodeRename(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := grantsNet(t, e, "grants", "a", "b", "c")
	seq := e.lastSeq()
	v0 := netmapOf(t, e, n["b"]).Version

	got := must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", n["a"].Node.ID, cc.NodeUpdate{Name: ptr("alpha")}))
	if got.Name != "alpha" || got.FQDN != "alpha.mesh" {
		t.Fatalf("renamed node %+v", got)
	}
	if v := netmapOf(t, e, n["b"]).Version; v <= v0 {
		t.Fatal("rename did not bump the map version")
	}
	evs := e.events(seq)
	if len(evs) != 1 || evs[0].Type != "node.updated" || evs[0].Data["name"] != "alpha" {
		t.Fatalf("events %+v", evs)
	}

	// No auto-suffix: a taken name is 409 name_taken.
	_, err := e.admin.UpdateNode(ctx, "lab", n["b"].Node.ID, cc.NodeUpdate{Name: ptr("c")})
	wantCode(t, err, "name_taken")

	// Identical patch: nothing happens.
	seq, v1 := e.lastSeq(), netmapOf(t, e, n["b"]).Version
	must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", n["a"].Node.ID, cc.NodeUpdate{Name: ptr("alpha"), Tags: &[]string{}}))
	if len(e.events(seq)) != 0 || netmapOf(t, e, n["b"]).Version != v1 {
		t.Fatal("identical patch emitted or bumped")
	}

	// Referenced by an active grant, as target or as subject: 409 node_referenced.
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:b", Target: "node:c", Ports: []int{22}}))
	_, err = e.admin.UpdateNode(ctx, "lab", n["c"].Node.ID, cc.NodeUpdate{Name: ptr("gamma")})
	wantCode(t, err, "node_referenced")
	_, err = e.admin.UpdateNode(ctx, "lab", n["b"].Node.ID, cc.NodeUpdate{Name: ptr("beta")})
	wantCode(t, err, "node_referenced")
	// Tags can still change; once the grant ends the rename works.
	must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", n["b"].Node.ID, cc.NodeUpdate{Tags: &[]string{"web"}}))
	if err := e.admin.RevokeAccess(ctx, "lab", acc.ID); err != nil {
		t.Fatal(err)
	}
	must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", n["b"].Node.ID, cc.NodeUpdate{Name: ptr("beta")}))

	// Validation and scope.
	for _, body := range []map[string]any{{}, {"name": "Bad_Name"}, {"name": nil}, {"tags": []string{"UP"}}} {
		_, err := e.admin.Do(ctx, "PATCH", "/v1/networks/lab/nodes/"+n["b"].Node.ID, body, nil, nil)
		wantCode(t, err, "validation_failed")
	}
	_, err = e.admin.Do(ctx, "PATCH", "/v1/networks/lab/nodes/"+n["b"].Node.ID, map[string]any{"ip": "1.2.3.4"}, nil, nil)
	wantCode(t, err, "invalid_request")
	_, err = e.admin.UpdateNode(ctx, "lab", "node_ghost", cc.NodeUpdate{Name: ptr("x")})
	wantCode(t, err, "not_found")
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "other"))
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "other"}, &tok, nil))
	_, err = e.client(tok.Token).UpdateNode(ctx, "lab", n["b"].Node.ID, cc.NodeUpdate{Name: ptr("x")})
	wantCode(t, err, "not_found")
}

// Every .../nodes/{id} route takes the node id or its name; a ref with the
// id prefix (node_) is only ever an id.
func TestNodeRefByName(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := grantsNet(t, e, "grants", "a", "b")
	a := n["a"].Node

	got := must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", "a", cc.NodeUpdate{Tags: &[]string{"web"}}))
	if got.ID != a.ID || !slices.Equal(got.Tags, []string{"web"}) {
		t.Fatalf("PATCH by name: %+v", got)
	}
	got = must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", "a", cc.NodeUpdate{Name: ptr("alpha")}))
	if got.ID != a.ID || got.Name != "alpha" {
		t.Fatalf("rename by name: %+v", got)
	}
	_, err := e.admin.UpdateNode(ctx, "lab", "a", cc.NodeUpdate{Tags: &[]string{}})
	wantCode(t, err, "not_found") // the old name is gone

	if got := must[*cc.Node](t)(e.admin.RotateNode(ctx, "lab", "alpha")); got.ID != a.ID {
		t.Fatalf("rotate by name: %+v", got)
	}
	if got := must[*cc.Node](t)(e.admin.RenewNode(ctx, "lab", "alpha")); got.ID != a.ID {
		t.Fatalf("renew by name: %+v", got)
	}
	if got := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "alpha")); got.ID != a.ID {
		t.Fatalf("get by name: %+v", got)
	}
	// Ids still work, and an unknown node_ ref is never read as a name.
	must[*cc.Node](t)(e.admin.RotateNode(ctx, "lab", a.ID))
	must[*cc.Node](t)(e.admin.RenewNode(ctx, "lab", a.ID))
	for _, ref := range []string{"node_ghost", "ghost"} {
		_, err = e.admin.RotateNode(ctx, "lab", ref)
		wantCode(t, err, "not_found")
		_, err = e.admin.RenewNode(ctx, "lab", ref)
		wantCode(t, err, "not_found")
		_, err = e.admin.UpdateNode(ctx, "lab", ref, cc.NodeUpdate{Tags: &[]string{}})
		wantCode(t, err, "not_found")
	}
}

func TestUpdateNodeTagsMoveTagGrants(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	grantsNet(t, e, "grants")
	ci := register(t, e, "ci", "ci")
	db := register(t, e, "db")
	must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "tag:db", Ports: []int{5432}}))
	if m := netmapOf(t, e, ci); len(m.Peers) != 0 {
		t.Fatalf("ci sees %v before db has the tag", peerNames(m))
	}
	got := must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", db.Node.ID, cc.NodeUpdate{Tags: &[]string{"db", "pg", "db"}}))
	if !slices.Equal(got.Tags, []string{"db", "pg"}) {
		t.Fatalf("tags %v", got.Tags)
	}
	if m := netmapOf(t, e, ci); !slices.Equal(peerNames(m), []string{"db"}) {
		t.Fatalf("ci sees %v after db got the tag", peerNames(m))
	}
	// [] clears the tags and the grant no longer applies.
	must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", db.Node.ID, cc.NodeUpdate{Tags: &[]string{}}))
	if m := netmapOf(t, e, ci); len(m.Peers) != 0 {
		t.Fatalf("ci sees %v after db lost the tag", peerNames(m))
	}
}
