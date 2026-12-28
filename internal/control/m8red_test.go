package control_test

// M8 contract tests written at F0; red until each
// stream landed, green since the integration (build tag m8red dropped).
// Filter by stream: go test ./internal/control -run 'TestM8Red_<R|A>_'.
//
// U, F and T have theirs in internal/agent and internal/filter. K has none:
// its contract (the relay connection survives a rotation) is already green
// (TestKR_SelfRotateKeepsIdentityAndEmitsEvent, internal/relay/rekey_test.go)
// and what is left is measured.

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
)

// ---- helpers ----

// regM8 registers name as an M8 agent that can do everything.
func (n *m4net) regM8(name, version, osName string, tags ...string) *cc.RegisterResponse {
	n.e.t.Helper()
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name,
		Capabilities: m8Caps, AgentVersion: version, OS: osName}))
	n.nodes[name] = r
	return r
}

// releaseDir writes r as a -update-source directory.
func releaseDir(t *testing.T, r *sigfake.Release) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{releasesig.ManifestName: r.Manifest, releasesig.SigName: r.Sig}
	for name, b := range r.Files {
		files[name] = b
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return "dir:" + dir
}

// updateEnv is a running control whose source has r; it trusts v.
func updateEnv(t *testing.T, r *sigfake.Release, v releasesig.Verifier) *env {
	t.Helper()
	e := newEnv(t, func(c *control.Config) {
		c.UpdateCheck, c.UpdateSource, c.UpdateVerifier, c.Version = true, releaseDir(t, r), v, "v0.8.0"
	})
	e.run()
	return e
}

// waitRelease advances the clock until GET /v1/server/release satisfies ok.
func waitRelease(t *testing.T, e *env, what string, ok func(*cc.Release) bool) *cc.Release {
	t.Helper()
	return waitReleaseStep(t, e, time.Hour+time.Minute, what, ok)
}

// waitReleaseStep is waitRelease with the clock step (short while an update
// is in flight: 10 minutes without progress fail it).
func waitReleaseStep(t *testing.T, e *env, step time.Duration, what string, ok func(*cc.Release) bool) *cc.Release {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		r := must[*cc.Release](t)(e.admin.Release(context.Background()))
		if ok(r) {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("release never %s: %+v", what, r)
		}
		e.clock.Advance(step)
		time.Sleep(20 * time.Millisecond)
	}
}

func stored(r *cc.Release) bool { return r.Manifest != nil && r.Verified && r.Cached }

var linuxBin = bytes.Repeat([]byte("relnet v0.8.1 linux/amd64\n"), 30_000) // ~3 chunks

// ---- R: signed releases and updates ----

// The whole way of a manual update: verified and stored, ordered, in the
// node's map, downloaded (with Range), reported and done.
func TestM8Red_R_UpdateRoundTrip(t *testing.T) {
	s := sigfake.NewSigner()
	rel := s.Release("v0.8.1", map[string][]byte{"linux/amd64": linuxBin})
	e := updateEnv(t, rel, s.Verifier())
	n := rtNet(t, e, "open")
	db := n.regM8("db", "v0.8.0", "linux/amd64 · Ubuntu 24.04")
	ctx := context.Background()
	r := waitRelease(t, e, "stored v0.8.1", stored)
	if *r.Manifest != "v0.8.1" || !r.Enabled || r.Latest == nil || *r.Latest != "v0.8.1" {
		t.Fatalf("release %+v", r)
	}
	if m := n.netmap("db"); m.Update != nil {
		t.Fatalf("update without an order (auto_update notify): %+v", m.Update)
	}
	seq := e.lastSeq()
	got := must[*cc.Node](t)(e.admin.RequestUpdate(ctx, "lab", "db", cc.NodeUpdateRequest{}))
	if got.UpdateBlocked != nil || got.Update.State != cc.UpdatePending || got.Update.Target == nil || *got.Update.Target != "v0.8.1" || got.Update.At == nil {
		t.Fatalf("ordered: %+v blocked %v", got.Update, got.UpdateBlocked)
	}
	u := n.netmap("db").Update
	if u == nil || u.Version != "v0.8.1" || !bytes.Equal(u.Manifest, rel.Manifest) || !bytes.Equal(u.Sig, rel.Sig) ||
		u.Size != int64(len(linuxBin)) || u.Downgrade {
		t.Fatalf("netmap update %+v", u)
	}
	c := e.client(db.NodeKey)
	for _, off := range []int64{0, 300_000} {
		body, resumed, err := c.UpdateBinary(ctx, u.URL, off)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(body)
		body.Close()
		if err != nil || resumed != (off > 0) || !bytes.Equal(b, linuxBin[off:]) {
			t.Fatalf("download from %d: %d bytes, resumed %v, %v", off, len(b), resumed, err)
		}
	}
	for _, st := range []string{cc.UpdateDownloading, cc.UpdateApplying} {
		must[*cc.Node](t)(c.PatchSelf(ctx, cc.SelfUpdate{UpdateStatus: &cc.UpdateReport{Order: u.Order, Target: "v0.8.1", State: st}}))
		if g := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "db")); g.Update.State != st {
			t.Fatalf("state %q, want %q", g.Update.State, st)
		}
	}
	// The new binary starts and says its version.
	must[*cc.Node](t)(c.PatchSelf(ctx, cc.SelfUpdate{AgentVersion: "v0.8.1"}))
	if g := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", "db")); g.Update.State != cc.UpdateDone || g.UpdateAvailable {
		t.Fatalf("after the new version: %+v available %v", g.Update, g.UpdateAvailable)
	}
	if m := n.netmap("db"); m.Update != nil {
		t.Fatalf("a done update is still in the map: %+v", m.Update)
	}
	var types []string
	for _, ev := range e.events(seq) {
		types = append(types, ev.Type)
	}
	if !slices.Contains(types, "node.update_requested") || !slices.Contains(types, "node.agent_updated") {
		t.Fatalf("events %q", types)
	}
}

// A manifest signed by another key: nothing is stored nor offered, and an
// order says bad_signature.
func TestM8Red_R_BadSignature(t *testing.T) {
	rel := sigfake.NewSigner().Release("v0.8.1", map[string][]byte{"linux/amd64": linuxBin})
	e := updateEnv(t, rel, sigfake.NewSigner().Verifier())
	n := rtNet(t, e, "open")
	n.regM8("db", "v0.8.0", "linux/amd64")
	r := waitRelease(t, e, "checked", func(r *cc.Release) bool { return r.Error != nil && strings.Contains(*r.Error, "signature") })
	if r.Verified || r.Cached || r.UpdateAvailable {
		t.Fatalf("release %+v", r)
	}
	_, err := e.admin.RequestUpdate(context.Background(), "lab", "db", cc.NodeUpdateRequest{})
	wantCode(t, err, "bad_signature")
	var files int
	if err := e.db.QueryRow(`SELECT count(*) FROM release_files WHERE verified_at IS NOT NULL`).Scan(&files); err != nil || files != 0 {
		t.Fatalf("%d files verified (%v)", files, err)
	}
}

// Node.update_blocked, and an order to a blocked node.
func TestM8Red_R_Blocked(t *testing.T) {
	s := sigfake.NewSigner()
	e := updateEnv(t, s.Release("v0.8.1", map[string][]byte{"linux/amd64": linuxBin}), s.Verifier())
	n := rtNet(t, e, "open")
	ctx := context.Background()
	n.regM8("ok", "v0.8.0", "linux/amd64")
	n.regM8("arm", "v0.8.0", "linux/arm64 · Debian 12")
	n.regM7("m7", "v0.7.0", nil)
	for name, v := range map[string]string{"byhand": "v0.8.0", "public": "v0.0.0"} { // the public releases started again
		n.regM8(name, v, "linux/amd64")
		must[*cc.Node](t)(e.client(n.nodes[name].NodeKey).PatchSelf(ctx, cc.SelfUpdate{Capabilities: without(m8Caps, "self_update")}))
	}
	waitRelease(t, e, "stored", stored)
	for name, want := range map[string]string{"ok": "", "arm": "no_asset", "m7": "no_capability", "byhand": "no_supervisor", "public": "no_supervisor"} {
		g := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", name))
		got := ""
		if g.UpdateBlocked != nil {
			got = *g.UpdateBlocked
		}
		if got != want {
			t.Errorf("%s: update_blocked %q, want %q", name, got, want)
		}
		if want != "" {
			_, err := e.admin.RequestUpdate(ctx, "lab", name, cc.NodeUpdateRequest{})
			wantCode(t, err, "update_not_available")
		}
	}
}

// auto: one canary, then the rest; a failure stops everything.
func TestM8Red_R_RolloutStopsAtFirstFailure(t *testing.T) {
	s := sigfake.NewSigner()
	e := updateEnv(t, s.Release("v0.8.1", map[string][]byte{"linux/amd64": linuxBin}), s.Verifier())
	n := rtNet(t, e, "open")
	ctx := context.Background()
	names := []string{"a", "b", "c", "d"}
	for _, name := range names {
		n.regM8(name, "v0.8.0", "linux/amd64")
	}
	waitRelease(t, e, "stored", stored) // an hour or more may have gone by
	online := func() {
		for _, name := range names {
			n.poll(name)
		}
	}
	online()
	must[*cc.Network](t)(e.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{AutoUpdate: "auto"}))
	pending := func() (out []string) {
		for _, nd := range must[[]cc.Node](t)(e.admin.ListNodes(ctx, "lab")) {
			if nd.Update.State == cc.UpdatePending {
				out = append(out, nd.Name)
			}
		}
		return out
	}
	waitReleaseStep(t, e, time.Second, "ordered one canary", func(*cc.Release) bool { online(); return len(pending()) > 0 })
	first := pending()
	if len(first) != 1 {
		t.Fatalf("canaries %q, want one", first)
	}
	must[*cc.Node](t)(e.client(n.nodes[first[0]].NodeKey).PatchSelf(ctx, cc.SelfUpdate{AgentVersion: "v0.8.1"}))
	waitReleaseStep(t, e, time.Second, "ordered the second", func(*cc.Release) bool { online(); return len(pending()) > 0 })
	second := pending()
	if len(second) != 1 || second[0] == first[0] {
		t.Fatalf("second batch %q after %q", second, first)
	}
	seq := e.lastSeq()
	must[*cc.Node](t)(e.client(n.nodes[second[0]].NodeKey).PatchSelf(ctx, cc.SelfUpdate{
		UpdateStatus: &cc.UpdateReport{Order: n.netmap(second[0]).Update.Order, Target: "v0.8.1", State: cc.UpdateFailed, Error: "crash_loop"}}))
	if evs := e.events(seq); !slices.ContainsFunc(evs, func(ev storedEvent) bool { return ev.Type == "node.update_failed" }) {
		t.Fatalf("no node.update_failed in %+v", evs)
	}
	for range 10 {
		e.clock.Advance(time.Hour)
		time.Sleep(60 * time.Millisecond) // a few ticks of Run
	}
	if p := pending(); len(p) != 0 {
		t.Fatalf("the rollout went on after a failure: %q", p)
	}
}

// ---- A: IPv6 between offices, sites ----

// v6On gives the network IPv6.
func (n *m4net) v6On() {
	n.e.t.Helper()
	on := true
	must[*cc.Network](n.e.t)(n.e.admin.UpdateNetwork(context.Background(), n.name, cc.NetworkUpdate{IPv6: &on}))
}

func (n *m4net) site(name string, site cc.Nullable[uint32]) (*cc.Node, error) {
	return n.e.admin.PutNodeRoutes(context.Background(), n.name, n.id(name), cc.NodeRoutesUpdate{SiteID: site})
}

// twoOffices: r7 and r8 route the same 192.168.1.0/24, sites 7 and 8.
func twoOffices(t *testing.T) *m4net {
	t.Helper()
	n := rtNet(t, newEnv(t), "grants")
	n.v6On()
	for _, name := range []string{"r7", "r8"} {
		n.regM8(name, "v0.8.0", "linux/amd64", "router")
		n.announce(name, "192.168.1.0/24")
		must[*cc.Node](t)(n.approve(name, "192.168.1.0/24"))
	}
	n.regM8("laptop", "v0.8.0", "darwin/arm64", "laptop")
	n.regM7("old", "v0.7.0", nil, "laptop")
	for name, site := range map[string]uint32{"r7": 7, "r8": 8} {
		if got := must[*cc.Node](t)(n.site(name, cc.Some(site))); got.Routes.SiteID == nil || *got.Routes.SiteID != site {
			t.Fatalf("%s site_id %v", name, got.Routes.SiteID)
		}
	}
	return n
}

const viaACL = `{"hosts": {"host:printer": "192.168.1.10/32"},
 "rules": [{"id": "print", "src": ["tag:laptop"], "dst": ["host:printer@site:8"], "ports": [631]}]}`

// Two offices with one network: the client reaches the printer of site 8
// through r8 only, by its via address; the plain prefix is nobody's.
func TestM8Red_A_TwoSitesSamePrefix(t *testing.T) {
	n := twoOffices(t)
	n.acl(viaACL)
	m := n.netmap("laptop")
	if p := m4peer(m, "r7"); p != nil && (len(p.ViaRoutes) > 0 || len(p.Routes) > 0) {
		t.Fatalf("laptop's r7 %+v: no rule reaches site 7", p)
	}
	p := m4peer(m, "r8")
	if p == nil || len(p.Routes) != 0 || len(p.ViaRoutes) != 1 || !strings.HasSuffix(p.ViaRoutes[0], ":0:8:c0a8:10a/128") {
		t.Fatalf("laptop's r8 %+v, want only the via /128 of 192.168.1.10 in site 8", p)
	}
	if m.DNS == nil || m.DNS.Via == nil || m.DNS.Via.Suffix != "mesh" {
		t.Fatalf("dns.via %+v", m.DNS)
	}
	r8 := n.netmap("r8")
	if r8.Via == nil || r8.Via.Site != 8 || r8.Via.Prefix != m.DNS.Via.Prefix || !strings.HasSuffix(r8.Via.Route, "/96") {
		t.Fatalf("r8's via %+v", r8.Via)
	}
	if q := m4peer(r8, "laptop"); q == nil || !slices.ContainsFunc(q.AllowedIn, func(r cc.Rule) bool {
		return slices.Equal(r.Dst, p.ViaRoutes) && slices.Equal(r.Ports, []int{631})
	}) {
		t.Fatalf("r8's laptop %+v", q)
	}
	// An M7 agent under the same rule sees nothing it would misread.
	if q := m4peer(n.netmap("old"), "r8"); q != nil && (len(q.ViaRoutes) > 0 || slices.ContainsFunc(q.AllowedOut, func(r cc.Rule) bool { return len(r.Dst) == 0 })) {
		t.Fatalf("M7 laptop's r8 %+v", q)
	}
	for _, r := range must[[]cc.Route](t)(n.e.admin.ListRoutes(context.Background(), "lab")) {
		if r.Primary || r.SiteID == nil || r.Warning == nil || *r.Warning != "routes_overlap_no_site" {
			t.Errorf("route %+v: want its site, not primary of the plain prefix, and the warning", r)
		}
	}
}

// access/check with @site:N agrees with the map.
func TestM8Red_A_CheckSite(t *testing.T) {
	n := twoOffices(t)
	n.acl(viaACL)
	if c := n.check("node:laptop", "host:printer@site:8", 631); !c.Allowed {
		t.Fatalf("printer of site 8: %+v", c)
	}
	for _, c := range []struct {
		to   string
		port int
	}{{"host:printer@site:8", 22}, {"host:printer@site:7", 631}, {"192.168.1.11@site:8", 631}, {"192.168.1.10", 631}} {
		if got := n.check("node:laptop", c.to, c.port); got.Allowed {
			t.Errorf("%s:%d allowed: %+v", c.to, c.port, got)
		}
	}
}

// Taking away the site an ACL names: 409 site_conflict.
func TestM8Red_A_SiteConflict(t *testing.T) {
	n := twoOffices(t)
	n.acl(viaACL)
	_, err := n.site("r8", cc.Null[uint32]())
	wantCode(t, err, "site_conflict")
	must[*cc.Node](t)(n.site("r7", cc.Null[uint32]())) // nobody names site 7
}

// @site:N only in dst, with a canonical site, and tests take it.
func TestM8Red_A_ACLSiteSelector(t *testing.T) {
	e := newEnv(t)
	rtNet(t, e, "grants")
	ok := `{"hosts": {"host:p": "192.168.1.10/32"}, "rules": [{"src": ["*"], "dst": ["192.168.1.0/24@site:8"], "ports": [80]}],
	 "tests": [{"from": "node:x", "to": "host:p@site:8", "port": 80, "expect": "allow"},
	           {"from": "node:x", "to": "host:p@site:7", "port": 80, "expect": "deny"},
	           {"from": "node:x", "to": "host:p", "port": 80, "expect": "deny"}]}`
	if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(context.Background(), "lab", []byte(ok))); !v.Valid {
		t.Fatalf("valid document refused: %+v", v)
	}
	for _, bad := range []string{
		`{"rules": [{"src": ["192.168.1.0/24@site:8"], "dst": ["*"], "ports": [80]}]}`,
		`{"rules": [{"src": ["*"], "dst": ["192.168.1.0/24@site:0"], "ports": [80]}]}`,
		`{"rules": [{"src": ["*"], "dst": ["192.168.1.0/24@site:08"], "ports": [80]}]}`,
		`{"rules": [{"src": ["*"], "dst": ["192.168.1.0/24@site:4294967296"], "ports": [80]}]}`,
		`{"rules": [{"src": ["*"], "dst": ["fd00:20::/64@site:8"], "ports": [80]}]}`,
		`{"rules": [{"src": ["*"], "dst": ["tag:x@site:8"], "ports": [80]}]}`,
		`{"hosts": {"host:p": "192.168.1.10/32@site:8"}}`,
	} {
		if v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(context.Background(), "lab", []byte(bad))); v.Valid {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// Site-to-site between IPv6 LANs: the M7 contract with fd10:a::/64 →
// fd10:b::/64.
func TestM8Red_A_Site6(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "grants")
	n.v6On()
	ctx := context.Background()
	for name, p := range map[string]string{"r1": "fd10:a::/64", "r2": "fd10:b::/64"} {
		r := n.regM8(name, "v0.8.0", "linux/amd64", "router")
		n.announce(name, p)
		must[*cc.Node](t)(n.approve(name, p))
		must[*cc.Node](t)(e.client(r.NodeKey).PatchSelf(ctx, cc.SelfUpdate{LANIngress: []string{p}, SNATRoutes: bptr(false)}))
	}
	n.acl(`{"rules": [{"id": "s2s", "src": ["fd10:a::/64"], "dst": ["fd10:b::/64"], "ports": [443]}]}`)
	p := m4peer(n.netmap("r1"), "r2")
	if p == nil || !slices.Equal(p.SiteRoutes, []string{"fd10:b::/64"}) || !slices.ContainsFunc(p.AllowedOut, func(r cc.Rule) bool {
		return slices.Equal(r.SrcLAN, []string{"fd10:a::/64"}) && slices.Equal(r.Dst, []string{"fd10:b::/64"}) && r.KeepSrc
	}) {
		t.Fatalf("r1's r2 %+v", p)
	}
	if q := m4peer(n.netmap("r2"), "r1"); q == nil || !slices.Equal(q.ReturnRoutes, []string{"fd10:a::/64"}) {
		t.Fatalf("r2's r1 %+v", q)
	}
}
