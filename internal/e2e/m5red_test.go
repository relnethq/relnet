//go:build m5red

package e2e

// M5 end-to-end contract (stream E), red until R, F and C
// land: a router advertising 10.20.0.0/24 (auto-approved by tag) runs, its
// prefix becomes primary, and a client with -accept-routes and an ACL
// rule tag:ci → host:billing-db:5432 shows the route as accepted. The LAN
// behind the router (a second netstack NIC, SP8) is E1's to add.

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	fwdfake "relnet/internal/fwd/fake"
)

func TestM5Red_E_SubnetRoute(t *testing.T) {
	t.Parallel()
	m := newM4(t)
	m.network("lab", "grants")
	m.putACL("lab", map[string]any{
		"tag_owners":     labTags(), // declared before any node carries them
		"hosts":          map[string]string{"host:billing-db": "10.20.0.5/32"},
		"auto_approvers": map[string]any{"routes": map[string][]string{"10.20.0.0/16": {"tag:router"}}},
		"rules":          []map[string]any{{"src": []string{"tag:ci"}, "dst": []string{"host:billing-db"}, "ports": []int{5432}}},
	})
	router := m.up4("router", m.authKey("lab", "router"), m4Opts{
		advertise: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, fwd: &fwdfake.Forwarder{}})
	ci := m.up4("ci", m.authKey("lab", "ci"), m4Opts{acceptRoutes: true})
	router.waitRunning()
	ci.waitRunning()
	n := m.apiNode("lab", "router")
	if !slices.Equal(n.Routes.Primary, []string{"10.20.0.0/24"}) {
		t.Fatalf("router routes %+v", n.Routes)
	}
	nm, err := m.admin.ListRoutes(context.Background(), "lab")
	if err != nil || len(nm) != 1 || !nm[0].Primary {
		t.Fatalf("routes %+v %v", nm, err)
	}
}
