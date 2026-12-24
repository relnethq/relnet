package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	cc "relnet/internal/controlclient"
)

// The panel's "Create your network" sends {"name", "policy"} with the policy
// picked in the form, "open" by default (dashboard/src/views/NetworkGeneral.tsx).
// With it, the first two machines see each other with no ACL; with "grants"
// and no ACL they don't, which is why the panel no longer proposes grants.
func TestPanelCreateNetworkDefaultLetsMachinesMeet(t *testing.T) {
	for _, tc := range []struct {
		policy string
		meet   bool
	}{{"open", true}, {"grants", false}} {
		t.Run(tc.policy, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			body, _ := json.Marshal(map[string]string{"name": "lab", "policy": tc.policy})
			req, _ := http.NewRequest(http.MethodPost, e.url+"/v1/networks", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+e.admin.Token)
			req.Header.Set("Content-Type", "application/json")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK {
				t.Fatalf("create network: %s", res.Status)
			}
			net := must[*cc.Network](t)(e.admin.GetNetwork(ctx, "lab"))
			if net.Policy != tc.policy {
				t.Fatalf("policy = %q, want %q", net.Policy, tc.policy)
			}
			key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, TTL: "1h"}))
			ra := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "alpha"}))
			must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "beta"}))
			m := must[*cc.NetMap](t)(e.client(ra.NodeKey).NetMap(ctx, -1, 0))
			if got := slices.Equal(peerNames(m), []string{"beta"}); got != tc.meet {
				t.Fatalf("alpha's peers = %v; want meeting = %v", peerNames(m), tc.meet)
			}
		})
	}
}
