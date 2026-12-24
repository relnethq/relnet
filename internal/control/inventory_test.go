package control_test

// M7 stream I (PROTOCOL-M7 "Inventario"): what the control does with the
// agent_version and os an agent reports.

import (
	"context"
	"testing"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// An M6 agent reports nothing: null. An M7 agent's report survives a PATCH
// without the fields, with null and with values that are empty once
// cleaned; a new value replaces it. None of it bumps the map or emits an
// event, nor touches the node's other fields.
func TestINV_InventoryKeptAndReplaced(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	old := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "old",
		Capabilities: m6Caps}))
	if old.Node.AgentVersion != nil || old.Node.OS != nil || old.Node.UpdateAvailable {
		t.Fatalf("M6 agent: %v %v", old.Node.AgentVersion, old.Node.OS)
	}
	m7 := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "new",
		Capabilities: agent.Capabilities, AgentVersion: "v0.7.0", OS: "darwin/arm64 · macOS 26.6.2 · 25.6.0"}))
	nk := m7.NodeKey
	port := 41641
	must[*cc.Node](t)(e.client(nk).PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port}))
	seq := e.lastSeq()
	mapBefore := must[*cc.NetMap](t)(e.client(old.NodeKey).NetMap(ctx, 0, 0)).Version

	check := func(what, ver, os string) {
		t.Helper()
		n := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "new"))
		if n.AgentVersion == nil || *n.AgentVersion != ver || n.OS == nil || *n.OS != os {
			t.Fatalf("%s: version %v os %v", what, n.AgentVersion, n.OS)
		}
	}
	must[*cc.Node](t)(e.client(nk).PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port}))
	check("without the fields", "v0.7.0", "darwin/arm64 · macOS 26.6.2 · 25.6.0")
	if _, err := e.client(nk).Do(ctx, "PATCH", "/v1/self", map[string]any{"agent_version": nil, "os": nil}, nil, nil); err != nil {
		t.Fatal(err)
	}
	check("null", "v0.7.0", "darwin/arm64 · macOS 26.6.2 · 25.6.0")
	must[*cc.Node](t)(e.client(nk).PatchSelf(ctx, cc.SelfUpdate{AgentVersion: " \x1b ", OS: "\n"}))
	check("empty once cleaned", "v0.7.0", "darwin/arm64 · macOS 26.6.2 · 25.6.0")
	must[*cc.Node](t)(e.client(nk).PatchSelf(ctx, cc.SelfUpdate{AgentVersion: "v0.7.1"}))
	check("version only", "v0.7.1", "darwin/arm64 · macOS 26.6.2 · 25.6.0")
	got := must[*cc.Node](t)(e.client(nk).PatchSelf(ctx, cc.SelfUpdate{OS: "linux/amd64 · Debian 12 · 6.1.0"}))
	if got.AgentVersion == nil || *got.AgentVersion != "v0.7.1" || got.OS == nil || *got.OS != "linux/amd64 · Debian 12 · 6.1.0" {
		t.Fatalf("PATCH answer: %v %v", got.AgentVersion, got.OS)
	}
	if n := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "new")); n.ListenPort == nil || *n.ListenPort != port || n.Name != "new" {
		t.Fatalf("other fields changed: %+v", n)
	}
	if ev := e.events(seq); len(ev) != 0 {
		t.Errorf("inventory emitted %+v", ev)
	}
	if v := must[*cc.NetMap](t)(e.client(old.NodeKey).NetMap(ctx, 0, 0)).Version; v != mapBefore {
		t.Errorf("inventory bumped the map: %d → %d", mapBefore, v)
	}
}
