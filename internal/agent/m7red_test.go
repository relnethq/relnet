package agent

// M7 contract tests of stream F written at F0; red
// until F landed, green since the integration (build tag m7red dropped).
// go test ./internal/agent -run 'TestM7Red_F_'.

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	filterfake "relnet/internal/filter/fake"
	fwdfake "relnet/internal/fwd/fake"
)

// -snat-subnet-routes=false: the forwarder still masquerades (the exit
// always does) but not towards the router's routes (Q8-Q9).
func TestM7Red_F_SNATRoutesForwarder(t *testing.T) {
	s := newStub(t)
	fw := &fwdfake.Forwarder{}
	o := routerOpts(s.hs.URL)
	o.SNAT, o.SNATSubnetRoutes = false, false
	newNode(t, o).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}), withForwarder(fw))
	b, _ := mkPeer("node_b", "100.64.0.2")
	b.AllowedIn = []cc.Rule{{Ports: []int{443}, Source: "acl", Dst: []string{"10.20.0.5/32"}}}
	s.set(1, b)
	eventually(t, 2*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	c := fw.Config()
	if !c.SNAT || c.SNATRoutes || !slices.Equal(c.Routes, []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.0/16")}) {
		t.Fatalf("forwarder config %+v", c)
	}
}

// allowed_in with src_lan and dst (site-to-site keeping the source) goes to
// the Site filter, with the MSS clamp.
func TestM7Red_F_SiteRules(t *testing.T) {
	s := newStub(t)
	site := &filterfake.Site{}
	o := routerOpts(s.hs.URL)
	newNode(t, o).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}),
		withForwarder(&fwdfake.Forwarder{}), withSite(site.New()))
	r1, _ := mkPeer("node_r1", "100.64.0.2")
	r1.AllowedIn = []cc.Rule{{Ports: []int{443}, Source: "acl", SrcLAN: []string{"10.1.0.0/24"}, Dst: []string{"10.20.0.0/24"}, KeepSrc: true}}
	r1.ReturnRoutes = []string{"10.1.0.0/24"}
	s.set(1, r1)
	eventually(t, 2*time.Second, "site rules", func() bool { return len(site.Sets()) > 0 })
	got := site.Sets()[len(site.Sets())-1]
	if !got.ClampMSS || len(got.Rules) != 1 || got.Rules[0].SrcPrefix != netip.MustParsePrefix("10.1.0.0/24") ||
		got.Rules[0].Dst != netip.MustParsePrefix("10.20.0.0/24") || got.Rules[0].Src != netip.MustParseAddr("100.64.0.2") {
		t.Fatalf("site %+v", got)
	}
}
