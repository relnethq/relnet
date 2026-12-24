package control_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

// M8 stream A (A3): sites, via addresses and IPv6 LANs on the control
// (docs/PROTOCOL-M8.md §7, §8.2-§8.5).

// via8 registers name with caps and (routes) approved routes.
func (n *m4net) via8(name string, caps []string, tag string, routes ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: []string{tag}}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: caps, AgentVersion: "v0.8.0", OS: "linux/amd64"}))
	n.nodes[name] = r
	if len(routes) > 0 {
		n.announce(name, routes...)
		must[*cc.Node](n.e.t)(n.approve(name, routes...))
	}
	return r
}

func (n *m4net) setSite(name string, site uint32) (*cc.Node, error) { // 0 = none
	v := cc.Some(site)
	if site == 0 {
		v = cc.Null[uint32]()
	}
	return n.e.admin.PutNodeRoutes(context.Background(), n.name, n.id(name), cc.NodeRoutesUpdate{SiteID: v})
}

func viaNet(t *testing.T) *m4net {
	t.Helper()
	n := rtNet(t, newEnv(t), "grants")
	must[*cc.Network](t)(n.e.admin.UpdateNetwork(context.Background(), n.name, cc.NetworkUpdate{IPv6: bptr(true)}))
	return n
}

const officeLAN = "192.168.1.0/24"

// seen renders what self routes: "peer:plain,..|via,.." per peer.
func (n *m4net) seen(self string) string {
	var out []string
	for _, p := range n.netmap(self).Peers {
		var vs []string
		for _, v := range p.ViaRoutes {
			vs = append(vs, v[strings.Index(v, ":0:")+1:])
		}
		out = append(out, p.Name+":"+strings.Join(p.Routes, ",")+"|"+strings.Join(vs, ","))
	}
	return strings.Join(out, " ")
}

const bothACL = `{"rules": [{"id": "plain", "src": ["tag:laptop"], "dst": ["192.168.1.0/24"], "ports": [80]},
	{"id": "s7", "src": ["tag:laptop"], "dst": ["192.168.1.0/24@site:7"], "ports": [80]},
	{"id": "s8", "src": ["tag:laptop"], "dst": ["192.168.1.0/24@site:8"], "ports": [80]}]}`

// Every row of PROTOCOL-M8 §8.2 as the routers get their sites, with the
// failover inside a site and between none.
func TestVIA_SitesAndHA(t *testing.T) {
	n := viaNet(t)
	for _, r := range []string{"a", "b", "c"} {
		n.via8(r, m8Caps, "router", officeLAN)
	}
	n.via8("laptop", m8Caps, "laptop")
	n.via8("old", m7Caps, "laptop")
	n.acl(bothACL)
	step := func(what, laptop, old string, primary ...string) {
		t.Helper()
		if got := n.seen("laptop"); got != laptop {
			t.Errorf("%s: laptop %q, want %q", what, got, laptop)
		}
		if got := n.seen("old"); got != old {
			t.Errorf("%s: old %q, want %q", what, got, old)
		}
		var prim []string
		for _, r := range must[[]cc.Route](t)(n.e.admin.ListRoutes(context.Background(), n.name)) {
			if r.Primary {
				prim = append(prim, r.Node)
			}
			if has := slices.Equal(n.routesOf(r.Node).Primary, []string{officeLAN}); has != r.Primary {
				t.Errorf("%s: %s: Node.routes.primary %v, Route.primary %v", what, r.Node, has, r.Primary)
			}
		}
		if !slices.Equal(prim, primary) {
			t.Errorf("%s: primary %q, want %q", what, prim, primary)
		}
	}
	const plainA = "a:192.168.1.0/24|"
	step("no site: HA as in M7", plainA, plainA, "a")

	must[*cc.Node](t)(n.setSite("a", 7))
	step("one with a site, two without: nobody", "a:|0:7:c0a8:100/120", "")
	must[*cc.Node](t)(n.setSite("b", 8))
	step("7, 8 and none: nobody", "a:|0:7:c0a8:100/120 b:|0:8:c0a8:100/120", "")
	must[*cc.Node](t)(n.setSite("c", 8))
	step("7 and 8 (two routers)", "a:|0:7:c0a8:100/120 b:|0:8:c0a8:100/120", "")

	// b goes silent: c takes over in site 8, a does not.
	alive := func(names ...string) {
		for range 3 {
			n.e.clock.Advance(10 * time.Second)
			for _, r := range names {
				n.poll(r)
			}
			n.e.sweep()
		}
	}
	alive("a", "c", "laptop", "old")
	step("failover inside site 8", "a:|0:7:c0a8:100/120 c:|0:8:c0a8:100/120", "")
	// The whole site 8 goes silent: it is still configured, so nobody
	// serves the plain prefix (nobody ends up in the wrong office).
	alive("a", "laptop", "old")
	step("site 8 down", "a:|0:7:c0a8:100/120", "")
	// Its routes taken back, only one office is left; its event says so.
	seq := n.e.lastSeq()
	for _, r := range []string{"b", "c"} {
		must[*cc.Node](t)(n.approve(r))
	}
	step("site 8 without the route", "a:192.168.1.0/24|0:7:c0a8:100/120", plainA, "a")
	if !slices.ContainsFunc(n.e.events(seq), func(ev storedEvent) bool {
		return ev.Type == "node.routes_changed" && strings.Contains(fmt.Sprint(ev.Data["primary"]), officeLAN)
	}) {
		t.Errorf("no node.routes_changed for a's plain primary: %+v", n.e.events(seq))
	}
	for _, r := range []string{"b", "c"} {
		must[*cc.Node](t)(n.approve(r, officeLAN))
	}
	alive("a", "b", "c", "laptop", "old")
	step("site 8 back: b, the first one", "a:|0:7:c0a8:100/120 b:|0:8:c0a8:100/120", "")

	n.acl(strings.ReplaceAll(bothACL, "@site:8", "@site:7")) // site 8 goes away

	for _, r := range []string{"b", "c"} {
		must[*cc.Node](t)(n.setSite(r, 7))
	}
	if t.Failed() {
		t.FailNow()
	}
	// All in one site: one primary for the plain prefix and the site.
	if got := n.seen("old"); strings.Count(got, officeLAN) != 1 {
		t.Errorf("all in site 7: old %q", got)
	}
}

// A wider route of another router gets the normal addresses of a network
// repeated in two offices, as any address nobody serves more specifically
// since M5 (decided: only warned about). An exit node does not count.
func TestVIA_WiderRouteOfAnotherRouter(t *testing.T) {
	n := viaNet(t)
	ctx := context.Background()
	for name, site := range map[string]uint32{"a": 7, "b": 8} {
		n.via8(name, m8Caps, "router", officeLAN)
		must[*cc.Node](t)(n.setSite(name, site))
	}
	n.via8("exit", m8Caps, "exit", "0.0.0.0/0")
	n.via8("laptop", m8Caps, "laptop")
	n.via8("old", m7Caps, "laptop")
	n.acl(bothACL)
	warned := func() string {
		t.Helper()
		v := must[*cc.ACLValidation](t)(n.e.admin.ValidateACL(ctx, n.name, []byte(bothACL)))
		if len(v.Warnings) != 1 || v.Warnings[0].Code != "routes_overlap_no_site" {
			t.Fatalf("warnings %+v", v.Warnings)
		}
		return v.Warnings[0].Message
	}
	const sites = "a:|0:7:c0a8:100/120 b:|0:8:c0a8:100/120"
	if got := n.seen("laptop"); got != sites {
		t.Fatalf("without the wider route: %q", got)
	}
	if w := warned(); !strings.Contains(w, "nobody serves it") {
		t.Errorf("without the wider route: %q", w)
	}

	n.via8("hq", m8Caps, "router", "192.168.0.0/16")
	if got, want := n.seen("laptop"), sites+" hq:192.168.1.0/24|"; got != want {
		t.Errorf("laptop %q, want %q", got, want)
	}
	if got, want := n.seen("old"), "hq:192.168.1.0/24|"; got != want {
		t.Errorf("old %q, want %q", got, want)
	}
	for to, via := range map[string]string{"192.168.1.10": "hq", "192.168.1.10@site:7": "a", "192.168.1.10@site:8": "b"} {
		if r := n.check("node:laptop", to, 80); r.Via == nil || *r.Via != via {
			t.Errorf("check %s: via %v, want %s", to, r.Via, via)
		}
	}
	if w := warned(); !strings.Contains(w, "go to none of them but to hq, which offers 192.168.0.0/16") {
		t.Errorf("with the wider route: %q", w)
	}
	for _, r := range must[[]cc.Route](t)(n.e.admin.ListRoutes(ctx, n.name)) {
		if want := r.Prefix == officeLAN; (r.Warning != nil) != want {
			t.Errorf("%s of %s: warning %v", r.Prefix, r.Node, r.Warning)
		}
	}
}

// Who serves the plain prefix may change on a router nobody touched, when
// the other office's is disabled, enabled, removed or expires: that router
// gets one node.routes_changed, and nobody gets two.
func TestVIA_EventOfTheOtherOffice(t *testing.T) {
	n := viaNet(t)
	ctx := context.Background()
	n.via8("a", m8Caps, "router", officeLAN)
	offices := func(b string) {
		t.Helper()
		n.via8(b, m8Caps, "router", officeLAN)
		must[*cc.Node](t)(n.setSite(b, 8))
	}
	must[*cc.Node](t)(n.setSite("a", 7))
	offices("b")
	// events runs change and checks the node.routes_changed it causes:
	// "node: plain prefixes it is primary of", sorted.
	events := func(what string, change func(), want ...string) {
		t.Helper()
		seq := n.e.lastSeq()
		change()
		n.e.sweep() // the sweeper has nothing to add
		var got []string
		for _, ev := range n.e.events(seq) {
			if ev.Type == "node.routes_changed" {
				got = append(got, fmt.Sprintf("%v: %v", ev.Data["node"].(map[string]any)["name"], ev.Data["primary"]))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: events %q, want %q", what, got, want)
		}
	}
	const serves, none = "a: [" + officeLAN + "]", "a: []"
	disable := func() { must[*cc.Node](t)(n.e.admin.DisableNode(ctx, n.name, "b")) }
	enable := func() { must[*cc.Node](t)(n.e.admin.EnableNode(ctx, n.name, "b")) }
	events("disable b", disable, serves, "b: []")
	events("disable it again", disable)
	events("enable b", enable, none, "b: []")
	// b is down: it loses its mark first, and only then is it disabled.
	for range 4 {
		n.e.clock.Advance(10 * time.Second)
		n.poll("a")
		n.e.sweep()
	}
	events("disable b, already down", disable, serves)
	events("enable b, still down", enable, none)
	events("remove b", func() {
		if err := n.e.admin.DeleteNode(ctx, n.name, n.id("b")); err != nil {
			t.Fatal(err)
		}
	}, serves)
	offices("c")
	events("remove c, alive", func() {
		if err := n.e.admin.DeleteNode(ctx, n.name, n.id("c")); err != nil {
			t.Fatal(err)
		}
	}, serves)
	offices("d")
	if _, err := n.e.db.Exec(`UPDATE nodes SET expires_at = 1 WHERE name = 'd'`); err != nil {
		t.Fatal(err)
	}
	events("d expires", func() {}, serves)
	if t.Failed() {
		return
	}
	n.via8("laptop", m8Caps, "laptop")
	n.acl(bothACL)
	if got, want := n.seen("laptop"), "a:192.168.1.0/24|0:7:c0a8:100/120"; got != want {
		t.Fatalf("laptop %q, want %q", got, want)
	}
}

// site_conflict is about the last live router of a site the rules name.
func TestVIA_SiteConflict(t *testing.T) {
	n := viaNet(t)
	n.via8("a", m8Caps, "router", officeLAN)
	n.via8("b", m8Caps, "router", officeLAN)
	for _, r := range []string{"a", "b"} {
		must[*cc.Node](t)(n.setSite(r, 8))
	}
	n.via8("x", m8Caps, "x")
	n.acl(`{"rules": [{"src": ["*"], "dst": ["192.168.1.0/24@site:8"], "ports": [80]}],
		"tests": [{"from": "tag:x", "to": "192.168.1.0/24@site:9", "port": 80, "expect": "deny"}]}`)
	must[*cc.Node](t)(n.setSite("b", 9)) // a is left in 8
	must[*cc.Node](t)(n.setSite("b", 0)) // only a test names 9
	_, err := n.setSite("a", 0)
	wantCode(t, err, "site_conflict")
	_, err = n.setSite("a", 7)
	wantCode(t, err, "site_conflict")
	if got := n.routesOf("a").SiteID; got == nil || *got != 8 {
		t.Fatalf("site changed by a refused request: %v", got)
	}
	v := n.netmap("a").Version
	must[*cc.Node](t)(n.setSite("a", 8)) // the same one: nothing
	if got := n.netmap("a").Version; got != v {
		t.Fatalf("same site bumped the map: %d → %d", v, got)
	}
	n.acl(`{}`)
	must[*cc.Node](t)(n.setSite("a", 0))
}

func TestVIA_PutSiteValidation(t *testing.T) {
	n := viaNet(t)
	n.via8("a", m8Caps, "router", officeLAN)
	ctx := context.Background()
	path := "/v1/networks/lab/nodes/" + n.id("a") + "/routes"
	for _, bad := range []string{`{"site_id": 0}`, `{"site_id": -1}`, `{"site_id": 4294967296}`, `{"site_id": 1.5}`, `{"site_id": "8"}`, `{}`} {
		if _, err := n.e.admin.Do(ctx, "PUT", path, rawJSON(bad), nil, nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// Both at once, and one leaves the other alone.
	r := must[*cc.Node](t)(n.e.admin.PutNodeRoutes(ctx, "lab", n.id("a"), cc.NodeRoutesUpdate{Approved: []string{}, SiteID: cc.Some(uint32(4294967295))})).Routes
	if len(r.Approved) != 0 || r.SiteID == nil || *r.SiteID != 4294967295 {
		t.Fatalf("both: %+v", r)
	}
	r = must[*cc.Node](t)(n.approve("a", officeLAN)).Routes
	if !slices.Equal(r.Primary, []string{officeLAN}) || r.SiteID == nil {
		t.Fatalf("approved only: %+v", r)
	}
	r = must[*cc.Node](t)(n.setSite("a", 0)).Routes
	if !slices.Equal(r.Approved, []string{officeLAN}) || r.SiteID != nil {
		t.Fatalf("site only: %+v", r)
	}
}

// Route.warning and the ACL's warning.
func TestVIA_Warnings(t *testing.T) {
	n := viaNet(t)
	ctx := context.Background()
	n.via8("a", m8Caps, "router", officeLAN, "10.1.0.0/24", "0.0.0.0/0")
	n.via8("b", m7Caps, "router", officeLAN, "10.2.0.0/24", "0.0.0.0/0")
	n.via8("laptop", m8Caps, "laptop")
	warned := func() string {
		var out []string
		for _, r := range must[[]cc.Route](t)(n.e.admin.ListRoutes(ctx, "lab")) {
			if r.Warning != nil {
				out = append(out, r.Node+" "+r.Prefix)
			}
		}
		return strings.Join(out, ", ")
	}
	acl := func(dst string) []string {
		v := must[*cc.ACLValidation](t)(n.e.admin.ValidateACL(ctx, "lab", []byte(
			fmt.Sprintf(`{"rules": [{"src": ["tag:laptop"], "dst": [%q], "ports": [80]}]}`, dst))))
		if !v.Valid {
			t.Fatalf("%s: %+v", dst, v)
		}
		var out []string
		for _, w := range v.Warnings {
			out = append(out, w.Code)
		}
		return out
	}
	const both = "a 192.168.1.0/24, b 192.168.1.0/24"
	if got := warned(); got != both {
		t.Errorf("two routers without a site: %q", got)
	}
	if got := acl(officeLAN); len(got) != 0 { // still HA as in M7: it works
		t.Errorf("ACL without sites: %q", got)
	}
	must[*cc.Node](t)(n.setSite("a", 7))
	if got := warned(); got != both {
		t.Errorf("one with a site: %q", got)
	}
	for dst, want := range map[string]int{officeLAN: 1, "192.168.1.10/32": 1, "192.168.0.0/16": 1, "10.1.0.0/24": 0, "192.168.1.0/24@site:7": 0, "*": 0} {
		if got := acl(dst); len(got) != want || (want == 1 && got[0] != "routes_overlap_no_site") {
			t.Errorf("ACL dst %s: warnings %q, want %d", dst, got, want)
		}
	}
	must[*cc.Node](t)(n.setSite("b", 7))
	if got := warned(); got != "" {
		t.Errorf("one site: %q", got)
	}
	if got := acl(officeLAN); len(got) != 0 {
		t.Errorf("ACL with one site: %q", got)
	}
	// More specific and not shared: served, no warning.
	must[*cc.Node](t)(n.setSite("b", 8))
	n.via8("c", m8Caps, "router", "192.168.1.0/28")
	if got := acl("192.168.1.10/32"); len(got) != 0 {
		t.Errorf("host with its own route: %q", got)
	}
}

// Nobody writes a via or mesh address in the ACL; the message says how.
func TestVIA_ACLMeshAddresses(t *testing.T) {
	n := viaNet(t)
	n.via8("a", m8Caps, "router", officeLAN)
	must[*cc.Node](t)(n.setSite("a", 8))
	via := n.netmap("a").Via
	if via == nil || via.Site != 8 {
		t.Fatalf("a's via %+v", via)
	}
	via64, mesh64 := netip.MustParsePrefix(via.Prefix), netip.PrefixFrom(netip.MustParseAddr(*n.netmap("a").Self.IP6), 64).Masked()
	net120 := netip.PrefixFrom(netip.MustParseAddr(strings.TrimSuffix(via.Route, ":/96")+"c0a8:100"), 120)
	for _, c := range []struct{ doc, msg string }{
		{fmt.Sprintf(`{"rules": [{"src": ["*"], "dst": [%q], "ports": [80]}]}`, net120), "write 192.168.1.0/24@site:8"},
		{fmt.Sprintf(`{"rules": [{"src": ["*"], "dst": [%q], "ports": [80]}]}`, via64), "write <prefix>@site:N"},
		{fmt.Sprintf(`{"rules": [{"src": ["*"], "dst": [%q], "ports": [80]}]}`, mesh64), "own IPv6 prefix"},
		{fmt.Sprintf(`{"rules": [{"src": [%q], "dst": ["*"], "ports": [80]}]}`, mesh64), "own IPv6 prefix"},
		{fmt.Sprintf(`{"hosts": {"host:p": %q}}`, net120), "write 192.168.1.0/24@site:8"},
	} {
		v, err := n.e.admin.ValidateACL(context.Background(), "lab", []byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", c.doc, err)
		}
		if v.Valid || len(v.Errors) == 0 || !strings.Contains(v.Errors[0].Message, c.msg) {
			t.Errorf("%s: %+v, want %q", c.doc, v.Errors, c.msg)
		}
	}
	// Routes inside the mesh are still refused, and temporary access takes
	// no site.
	_, err := n.e.client(n.nodes["a"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{AdvertisedRoutes: []string{net120.String()}})
	wantCode(t, err, "route_invalid")
	for _, target := range []string{"cidr:192.168.1.0/24@site:8", "host:p@site:8"} {
		if _, err := n.e.admin.CreateAccess(context.Background(), "lab", cc.AccessCreate{Subject: "tag:router", Target: target, Ports: []int{80}, TTL: "1h"}); err == nil {
			t.Errorf("access to %s accepted", target)
		}
	}
}

// access/check with sites, and what it says agrees with the maps.
func TestVIA_AccessCheck(t *testing.T) {
	n := viaNet(t)
	n.via8("r7", m8Caps, "router", officeLAN)
	n.via8("r8", m8Caps, "router", officeLAN)
	must[*cc.Node](t)(n.setSite("r7", 7))
	must[*cc.Node](t)(n.setSite("r8", 8))
	n.via8("laptop", m8Caps, "laptop")
	n.via8("old", m7Caps, "laptop")
	n.via8("no6", without(m8Caps, "ipv6"), "laptop")
	n.acl(`{"hosts": {"host:printer": "192.168.1.10/32", "host:v6": "fd00:20::/64"},
	 "rules": [{"id": "print", "src": ["tag:laptop", "user:ana@x.com"], "dst": ["host:printer@site:8"], "ports": [631]}]}`)
	addr := func(site, host string) string {
		return strings.TrimSuffix(n.netmap("r8").Via.Prefix, "::/64") + ":0:" + site + ":" + host
	}
	for _, c := range []struct {
		from, to string
		port     int
		allowed  bool
	}{
		{"laptop", "host:printer@site:8", 631, true},
		{"laptop", "192.168.1.10@site:8", 631, true},
		{"laptop", "192.168.1.10/32@site:8", 631, true},
		{"laptop", addr("8", "c0a8:10a"), 631, true},
		{"user:ana@x.com", "host:printer@site:8", 631, true},
		{"laptop", addr("7", "c0a8:10a"), 631, false},
		{"laptop", addr("8", "c0a8:10b"), 631, false},
		{"laptop", "192.168.1.0/24@site:8", 631, false},
		{"laptop", "host:printer@site:8", 22, false},
		{"laptop", "host:printer@site:7", 631, false},
		{"laptop", "host:printer@site:9", 631, false},
		{"laptop", "host:printer", 631, false},
		{"laptop", "r8", 631, false}, // the rule is about the LAN, not the router
		{"old", "host:printer@site:8", 631, false},
		{"no6", "host:printer@site:8", 631, false},
		{"user:eva@x.com", "host:printer@site:8", 631, false},
	} {
		r := n.check(c.from, c.to, c.port)
		if r.Allowed != c.allowed {
			t.Errorf("%s → %s:%d %+v", c.from, c.to, c.port, r)
		}
		if c.allowed && (r.Via == nil || *r.Via != "r8" || !slices.Equal(r.ACLRules, []string{"v1:print"}) ||
			r.SeenAs == nil || *r.SeenAs != n.nodes["r8"].Node.IP) {
			t.Errorf("%s → %s: via %v rules %v seen %v", c.from, c.to, r.Via, r.ACLRules, r.SeenAs)
		}
	}
	for _, bad := range []struct{ from, to string }{{"laptop", "host:nope@site:8"}, {"laptop", "host:printer@site:08"}, {"laptop", "host:v6@site:8"},
		{"laptop", "r8@site:8"}, {"laptop", "autogroup:internet@site:8"}, {"10.1.0.7", "host:printer@site:8"},
		{"laptop", strings.TrimSuffix(n.netmap("r8").Via.Prefix, "/64") + "1"}} {
		if r, err := n.e.admin.CheckAccess(context.Background(), "lab", cc.AccessCheck{From: bad.from, To: bad.to, Port: 631}); err == nil {
			t.Errorf("%s → %s: %+v", bad.from, bad.to, r)
		}
	}
}

// What an agent without one of the capabilities sees is what M7 gave it:
// the same bytes with and without the M8 rules, sites and IPv6 LANs.
func TestVIA_M7AgentsSeeNoDifference(t *testing.T) {
	for name, caps := range map[string][]string{"m7": m7Caps, "no ipv6": without(m8Caps, "ipv6"), "only update": append(slices.Clone(m7Caps), "self_update")} {
		t.Run(name, func(t *testing.T) {
			n := viaNet(t)
			n.via8("r8", m8Caps, "router", "10.1.0.0/24", "fd10:a::/64")
			must[*cc.Node](t)(n.lanIngress("r8", "10.1.0.0/24", "fd10:a::/64"))
			key := n.via8("me", caps, "laptop").NodeKey
			const m7Rules = `{"id": "a", "src": ["tag:laptop"], "dst": ["10.1.0.0/24"], "ports": [80]},
				{"id": "b", "src": ["10.1.0.8/32"], "dst": ["tag:laptop"], "ports": [514]}`
			n.acl(`{"rules": [` + m7Rules + `]}`)
			before := withoutVersion(t, rawNetMap(t, n.e, key))
			n.acl(`{"rules": [` + m7Rules + `,
				{"id": "c", "src": ["tag:laptop"], "dst": ["10.1.0.0/24@site:8"], "ports": [22]},
				{"id": "d", "src": ["fd10:a::8/128"], "dst": ["tag:laptop"], "ports": [514]}]}`)
			must[*cc.Node](t)(n.setSite("r8", 8))
			after := bytes.ReplaceAll(withoutVersion(t, rawNetMap(t, n.e, key)), []byte(`"v2:`), []byte(`"v1:`))
			if !bytes.Equal(before, after) {
				t.Fatalf("map changed:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

// dns.via and NetMap.via: who gets them.
func TestVIA_MapFields(t *testing.T) {
	n := viaNet(t)
	n.via8("r8", m8Caps, "router", officeLAN)
	n.via8("laptop", m8Caps, "laptop")
	n.via8("other", m8Caps, "other")
	n.acl(bothACL)
	fields := func(name string) string {
		m := n.netmap(name)
		return fmt.Sprintf("via %v dns %v", m.Via != nil, m.DNS != nil && m.DNS.Via != nil)
	}
	for _, name := range []string{"r8", "laptop", "other"} {
		if got := fields(name); got != "via false dns false" {
			t.Errorf("without sites, %s: %s", name, got)
		}
	}
	must[*cc.Node](t)(n.setSite("r8", 8))
	for name, want := range map[string]string{"r8": "via true dns true", "laptop": "via false dns true", "other": "via false dns false"} {
		if got := fields(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	// IPv6 off: no 4via6, and the plain route goes on.
	must[*cc.Network](t)(n.e.admin.UpdateNetwork(context.Background(), "lab", cc.NetworkUpdate{IPv6: bptr(false)}))
	if got := fields("r8") + " / " + fields("laptop") + " / " + n.seen("laptop"); got != "via false dns false / via false dns false / r8:192.168.1.0/24|" {
		t.Errorf("without IPv6: %s", got)
	}
}

// Removing the second office gives the plain prefix back to the first.
func TestVIA_RouterRemoved(t *testing.T) {
	n := viaNet(t)
	n.via8("r7", m8Caps, "router", officeLAN)
	n.via8("r8", m8Caps, "router", officeLAN)
	n.via8("old", m7Caps, "laptop")
	n.acl(bothACL)
	must[*cc.Node](t)(n.setSite("r7", 7))
	must[*cc.Node](t)(n.setSite("r8", 8))
	if got := n.seen("old"); got != "" {
		t.Fatalf("two sites: %q", got)
	}
	if err := n.e.admin.DeleteNode(context.Background(), "lab", n.id("r8")); err != nil {
		t.Fatal(err)
	}
	if got := n.seen("old"); got != "r7:192.168.1.0/24|" {
		t.Fatalf("one left: %q", got)
	}
}

// A site whose only router is down is still an office: the plain prefix
// stays unserved until an admin disables or deletes that router, or takes
// its route back. The same for an IPv6 prefix and for a LAN source.
func TestVIA_ConfiguredNotAlive(t *testing.T) {
	const lan6 = "fd10:a::/64"
	ctx := context.Background()
	const one = "r8:192.168.1.0/24,fd10:a::/64|0:8:c0a8:100/120"
	for name, free := range map[string]func(n *m4net) error{
		"disabled": func(n *m4net) error { _, err := n.e.admin.DisableNode(ctx, n.name, n.id("r7")); return err },
		"deleted":  func(n *m4net) error { return n.e.admin.DeleteNode(ctx, n.name, n.id("r7")) },
		"no route": func(n *m4net) error { _, err := n.approve("r7"); return err },
	} {
		t.Run(name, func(t *testing.T) {
			n := viaNet(t)
			for r, site := range map[string]uint32{"r7": 7, "r8": 8} {
				n.via8(r, m8Caps, "router", officeLAN, lan6)
				must[*cc.Node](t)(n.lanIngress(r, officeLAN, lan6))
				must[*cc.Node](t)(n.setSite(r, site))
			}
			n.via8("laptop", m8Caps, "laptop")
			n.via8("logs", m8Caps, "logs")
			n.acl(strings.Replace(bothACL, `{"rules": [`, `{"rules": [
				{"id": "six", "src": ["tag:laptop"], "dst": ["fd10:a::/64"], "ports": [80]},
				{"id": "log", "src": ["192.168.1.0/24", "fd10:a::/64"], "dst": ["tag:logs"], "ports": [514]},`, 1))
			is := func(what, laptop string, lanIn, plain bool) {
				t.Helper()
				if got := n.seen("laptop"); got != laptop {
					t.Errorf("%s: laptop %q, want %q", what, got, laptop)
				}
				if got := m4peer(n.netmap("logs"), "r8") != nil; got != lanIn {
					t.Errorf("%s: LAN source let in %v, want %v", what, got, lanIn)
				}
				for to, want := range map[string]bool{"192.168.1.10": plain, "fd10:a::5": plain, "192.168.1.10@site:8": true} {
					if got := n.check("laptop", to, 80).Allowed; got != want {
						t.Errorf("%s: check %s %v, want %v", what, to, got, want)
					}
				}
			}
			is("both up", "r7:|0:7:c0a8:100/120 r8:|0:8:c0a8:100/120", false, false)
			for range 3 { // r7 goes silent
				n.e.clock.Advance(10 * time.Second)
				for _, r := range []string{"r8", "laptop", "logs"} {
					n.poll(r)
				}
				n.e.sweep()
			}
			is("r7 down", "r8:|0:8:c0a8:100/120", false, false)
			if n.check("laptop", "192.168.1.10@site:7", 80).Allowed {
				t.Error("r7 down: @site:7 reaches somebody")
			}
			for _, r := range must[[]cc.Route](t)(n.e.admin.ListRoutes(ctx, n.name)) {
				if r.Primary || r.Warning == nil {
					t.Errorf("r7 down: %+v", r)
				}
			}
			if err := free(n); err != nil {
				t.Fatal(err)
			}
			is("r7 "+name, one, true, true)
			if got := n.routesOf("r8").Primary; !slices.Equal(got, []string{officeLAN, lan6}) {
				t.Errorf("r8 primary %q", got)
			}
			for _, r := range must[[]cc.Route](t)(n.e.admin.ListRoutes(ctx, n.name)) {
				if r.Warning != nil {
					t.Errorf("warning left: %+v", r)
				}
			}
		})
	}
}

// Every read of node_routes that PUT acl does may lose a SERIALIZABLE
// conflict; s.tx must see it and run the transaction again (the warnings'
// reads swallowed it: 25P02 and a 500). A view raises 40001 in the k-th
// row read, once, for every k: for a new version and for the same one.
func TestVIA_PutACLRetriesLostRead(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("PostgreSQL only (SQLite does not abort a transaction on a failed statement): " + pgdbtest.Env)
	}
	n := viaNet(t)
	n.via8("r7", m8Caps, "router", officeLAN)
	n.via8("r8", m8Caps, "router", officeLAN)
	must[*cc.Node](t)(n.setSite("r7", 7))
	for _, q := range []string{
		`CREATE SEQUENCE via_fault`,
		`CREATE TABLE via_fault_at (k bigint)`,
		`INSERT INTO via_fault_at VALUES (0)`,
		`CREATE FUNCTION via_fault() RETURNS boolean VOLATILE LANGUAGE plpgsql AS $f$
		BEGIN
			IF nextval('via_fault') = (SELECT k FROM via_fault_at) THEN
				RAISE EXCEPTION 'injected serialization failure' USING ERRCODE = '40001';
			END IF;
			RETURN true;
		END $f$`,
		`ALTER TABLE node_routes RENAME TO node_routes_real`,
		`CREATE VIEW node_routes AS SELECT * FROM node_routes_real WHERE via_fault()`,
	} {
		if _, err := n.e.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const doc = `{"rules": [{"id": "r%d", "src": ["*"], "dst": ["192.168.1.0/24"], "ports": [80]}]}`
	put := func(what string, k, version int) (fired bool) {
		t.Helper()
		for _, q := range []string{`ALTER SEQUENCE via_fault RESTART`, fmt.Sprintf(`UPDATE via_fault_at SET k = %d`, k)} {
			if _, err := n.e.db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		before := control.TxRetries(n.e.srv)
		a, err := putACL(t, n.e, n.name, fmt.Sprintf(doc, version))
		if err != nil {
			t.Fatalf("%s, conflict in read %d: %v", what, k, err)
		}
		if len(a.Warnings) == 0 || a.Warnings[len(a.Warnings)-1].Code != "routes_overlap_no_site" {
			t.Fatalf("%s, conflict in read %d: warnings %+v", what, k, a.Warnings)
		}
		return control.TxRetries(n.e.srv) > before
	}
	for _, same := range []bool{false, true} {
		what := map[bool]string{false: "new version", true: "same version"}[same]
		put(what, 0, 1000)
		k := 1
		for ; put(what, k, map[bool]int{false: k, true: 1000}[same]); k++ {
		}
		if k < 4 { // two rows for the policy input and two for the warnings
			t.Errorf("%s: only %d reads could fail", what, k-1)
		}
	}
}

// ---- IPv6 LANs ----

func TestSITE6_LANIngress(t *testing.T) {
	n := viaNet(t)
	n.via8("m7", m7Caps, "router", "fd10:a::/64")
	n.via8("m8", m8Caps, "router", "fd10:b::/64")
	_, err := n.lanIngress("m7", "fd10:a::/64")
	wantCode(t, err, "lan_ingress_not_advertised")
	_, err = n.lanIngress("m8", "fd10:c::/64")
	wantCode(t, err, "lan_ingress_not_advertised")
	if got := must[*cc.Node](t)(n.lanIngress("m8", "fd10:b::/64")).Routes.LANIngress; !slices.Equal(got, []string{"fd10:b::/64"}) {
		t.Fatalf("lan_ingress %q", got)
	}
}

// LAN6 → mesh and site6, in the maps and in access/check, with the source
// kept and masqueraded (the router's IPv6 address, not its IPv4).
func TestSITE6_MapsAndCheck(t *testing.T) {
	n := viaNet(t)
	ctx := context.Background()
	for name, p := range map[string]string{"r1": "fd10:a::/64", "r2": "fd10:b::/64"} {
		n.via8(name, m8Caps, "router", p)
		must[*cc.Node](t)(n.lanIngress(name, p))
	}
	n.via8("logs", m8Caps, "logs")
	n.via8("logs7", m7Caps, "logs")
	n.acl(`{"hosts": {"host:a6": "fd10:a::8/128"}, "rules": [
		{"id": "log", "src": ["host:a6"], "dst": ["tag:logs"], "ports": [514]},
		{"id": "s2s", "src": ["fd10:a::/64"], "dst": ["fd10:b::/64"], "ports": [443]}]}`)
	ip6 := func(name string) string { return *n.netmap(name).Self.IP6 }
	check := func(to string, port int, want string) {
		t.Helper()
		r := n.check("fd10:a::8", to, port)
		got := "no"
		if r.Allowed {
			got = strings.Join(r.ViaRouters, ",") + " " + *r.SeenAs
		}
		if got != want {
			t.Errorf("fd10:a::8 → %s:%d: %s, want %s", to, port, got, want)
		}
	}
	check("logs", 514, "r1 "+ip6("r1"))
	check("fd10:b::5", 443, "r1,r2 "+ip6("r2"))
	for _, name := range []string{"r1", "r2"} {
		must[*cc.Node](t)(n.e.client(n.nodes[name].NodeKey).PatchSelf(ctx, cc.SelfUpdate{SNATRoutes: bptr(false)}))
	}
	check("logs", 514, "r1 fd10:a::8")
	check("fd10:b::5", 443, "r1,r2 fd10:a::8")
	check("fd10:b::5", 22, "no")
	check("logs7", 514, "no") // an M7 agent stays as in M7
	if p := m4peer(n.netmap("logs"), "r1"); p == nil || !slices.Equal(p.ReturnRoutes, []string{"fd10:a::8/128"}) || len(p.AllowedIn) != 1 ||
		!slices.Equal(p.AllowedIn[0].SrcLAN, []string{"fd10:a::8/128"}) {
		t.Errorf("logs' r1 %+v", p)
	}
	if p := m4peer(n.netmap("logs7"), "r1"); p != nil {
		t.Errorf("M7 logs sees r1: %+v", p)
	}
	// One IP version to the other is a question without an answer.
	if _, err := n.e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "fd10:a::8", To: "10.2.0.5", Port: 443}); err == nil {
		t.Error("IPv6 LAN → IPv4 LAN accepted")
	}
}

// lan_src_unroutable and lan_overlap, with IPv6.
func TestSITE6_ACLRoutable(t *testing.T) {
	n := viaNet(t)
	n.via8("r1", m8Caps, "router", "fd10:a::/64")
	must[*cc.Node](t)(n.lanIngress("r1", "fd10:a::/64"))
	n.via8("r2", m7Caps, "router", "fd10:b::/64")
	put := func(src, dst string) (*cc.ACL, error) {
		return putACL(t, n.e, "lab", fmt.Sprintf(`{"rules": [{"src": [%q], "dst": [%q], "ports": [443]}]}`, src, dst))
	}
	_, err := put("fd10:a::/64", "fd10:a:0:0:8::/80")
	wantCode(t, err, "lan_overlap")
	_, err = put("fd10:c::/64", "*")
	wantCode(t, err, "lan_src_unroutable")
	_, err = put("fd10:a::/64", "fd10:c::/64")
	wantCode(t, err, "lan_src_unroutable")
	// r2 is an M7 agent: approved, but nothing gets through until it can.
	a := must[*cc.ACL](t)(put("fd10:a::/64", "fd10:b::/64"))
	if len(a.Warnings) != 1 || a.Warnings[0].Code != "lan_src_unroutable" {
		t.Fatalf("warnings %+v", a.Warnings)
	}
	must[*cc.Node](t)(n.e.client(n.nodes["r2"].NodeKey).PatchSelf(context.Background(), cc.SelfUpdate{Capabilities: m8Caps}))
	if a = must[*cc.ACL](t)(put("fd10:a::/64", "fd10:b::/64")); len(a.Warnings) != 0 {
		t.Fatalf("warnings with an M8 router %+v", a.Warnings)
	}
}

// The site survives what a router does on its own and is the network's: it
// lives in nodes.site_id.
func TestVIA_SiteStored(t *testing.T) {
	n := viaNet(t)
	n.via8("a", m8Caps, "router", officeLAN)
	must[*cc.Node](t)(n.setSite("a", 8))
	n.announce("a")
	n.announce("a", officeLAN)
	var site sql.NullInt64
	if err := n.e.db.QueryRow(`SELECT site_id FROM nodes WHERE name = 'a'`).Scan(&site); err != nil || site.Int64 != 8 {
		t.Fatalf("site_id %v %v", site, err)
	}
}
