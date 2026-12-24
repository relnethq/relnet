package control_test

// M7 stream I3 (PROTOCOL-M7 "Managed by"): who manages a node.

import (
	"context"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// A key created by a person (a relnet login / panel token): user:<email>;
// by an API token: token:<id>; a join key of POST .../access: whoever
// created the access; a node enrolled with a key and then owned through
// SSO: the owner. The key's created_by is shown on GET .../auth-keys.
func TestINV_ManagedBySources(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	person := s.api(s.adminToken("admin@x.com", "sub-admin").Token)
	must[*cc.Network](t)(s.admin.CreateNetwork(ctx, "lab"))

	pk := must[*cc.AuthKey](t)(person.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	if pk.CreatedBy == nil || *pk.CreatedBy != "user:admin@x.com" {
		t.Fatalf("person's key created_by %v", pk.CreatedBy)
	}
	if g := must[*cc.AuthKey](t)(s.admin.GetAuthKey(ctx, "lab", pk.ID)); g.CreatedBy == nil || *g.CreatedBy != "user:admin@x.com" {
		t.Fatalf("GET created_by %v", g.CreatedBy)
	}
	must[*cc.RegisterResponse](t)(s.api(pk.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "ci"}))

	tk := must[*cc.AuthKey](t)(s.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	must[*cc.RegisterResponse](t)(s.api(tk.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "srv"}))

	acc := must[*cc.Access](t)(person.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:srv", Ports: []int{22}}))
	must[*cc.RegisterResponse](t)(s.api(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "bot"}))

	for name, want := range map[string]string{"ci": "user:admin@x.com", "srv": "token:tok_", "bot": "user:admin@x.com"} {
		n := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", name))
		if n.ManagedBy == nil || !strings.HasPrefix(*n.ManagedBy, want) {
			t.Errorf("%s managed_by %v, want %s…", name, n.ManagedBy, want)
		}
	}
	// The list says the same as the single node.
	for _, n := range must[[]cc.Node](t)(s.admin.ListNodes(ctx, "lab")) {
		one := must[*cc.Node](t)(s.admin.GetNode(ctx, "lab", n.Name))
		if (n.ManagedBy == nil) != (one.ManagedBy == nil) || (n.ManagedBy != nil && *n.ManagedBy != *one.ManagedBy) {
			t.Errorf("%s: list %v, get %v", n.Name, n.ManagedBy, one.ManagedBy)
		}
	}
}
