package control_test

import (
	"context"
	"testing"

	cc "relnet/internal/controlclient"
)

// A name an active grant still points at (node:<name>) is reserved after its
// node is gone: a new node registering with it gets a suffix, and renaming
// another node to it is 409 node_referenced. Otherwise the grant would be
// captured by a node it was never meant for.
func TestGrantedNameIsNotCapturedAfterDelete(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	grantsNet(t, e, "grants")
	ci := register(t, e, "ci")
	db := register(t, e, "db")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:ci", Target: "node:db", Ports: []int{5432}}))
	if err := e.admin.DeleteNode(ctx, "lab", db.Node.ID); err != nil {
		t.Fatal(err)
	}

	again := register(t, e, "db")
	if again.Node.Name != "db-2" {
		t.Fatalf("new node took the granted name: %q", again.Node.Name)
	}
	if m := netmapOf(t, e, ci); len(m.Peers) != 0 {
		t.Fatalf("grant was captured: ci sees %v", peerNames(m))
	}
	other := register(t, e, "web")
	_, err := e.admin.UpdateNode(ctx, "lab", other.Node.ID, cc.NodeUpdate{Name: ptr("db")})
	wantCode(t, err, "node_referenced")

	// Once the grant ends the name is free again.
	if err := e.admin.RevokeAccess(ctx, "lab", acc.ID); err != nil {
		t.Fatal(err)
	}
	must[*cc.Node](t)(e.admin.UpdateNode(ctx, "lab", other.Node.ID, cc.NodeUpdate{Name: ptr("db")}))
}

// A node that joined as an identity only reaches its own grant's targets and
// is never matched by node:/tag: selectors (P2), so a grant naming it would
// never have any effect: 422 on both subject and target.
func TestGrantNamingIdentityNodeIsRejected(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	grantsNet(t, e, "grants")
	register(t, e, "db")
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}}))
	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	name := bot.Node.Name

	_, err := e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:db", Target: "node:" + name, Ports: []int{22}})
	wantCode(t, err, "validation_failed")
	_, err = e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "node:" + name, Target: "node:db", Ports: []int{22}})
	wantCode(t, err, "validation_failed")
}
