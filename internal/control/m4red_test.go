package control_test

// M4 contract tests written at F0, red until each stream
// landed; since the integration they run with the rest (no build tag).
// Filter by stream: go test ./internal/control -run 'TestM4Red_<D|A|K|S>_'.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/oidc/oidctest"
)

// ---- helpers ----

// m4net is a network with registered nodes, by name.
type m4net struct {
	e     *env
	name  string
	nodes map[string]*cc.RegisterResponse
}

func newM4Net(e *env, name, policy string) *m4net {
	must[*cc.Network](e.t)(e.admin.CreateNetworkWith(context.Background(), cc.NetworkCreate{Name: name, Policy: policy}))
	return &m4net{e: e, name: name, nodes: map[string]*cc.RegisterResponse{}}
}

func (n *m4net) reg(name string, tags ...string) *cc.RegisterResponse {
	ctx := context.Background()
	k := must[*cc.AuthKey](n.e.t)(n.e.admin.CreateAuthKey(ctx, n.name, cc.AuthKeyCreate{Tags: tags}))
	r := must[*cc.RegisterResponse](n.e.t)(n.e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(n.e.t), Name: name}))
	n.nodes[name] = r
	return r
}

func (n *m4net) netmap(name string) *cc.NetMap {
	return must[*cc.NetMap](n.e.t)(n.e.client(n.nodes[name].NodeKey).NetMap(context.Background(), -1, 0))
}

func (n *m4net) grant(subject, target string, ports ...int) *cc.Access {
	return must[*cc.Access](n.e.t)(n.e.admin.CreateAccess(context.Background(), n.name, cc.AccessCreate{Subject: subject, Target: target, Ports: ports, TTL: "1h"}))
}

// own makes node name a machine of person email enrolled through SSO, as S3
// will (users row + nodes.owner_user_pk), so A can be tested without S.
func (n *m4net) own(name, email string) {
	n.e.t.Helper()
	id := "usr_" + strings.NewReplacer("@", "_", ".", "_").Replace(email)
	if _, err := n.e.db.Exec(`INSERT INTO users (id, issuer, sub, email, created_at) VALUES (?, 'https://idp.test', ?, ?, 1) ON CONFLICT DO NOTHING`, id, id, email); err != nil {
		n.e.t.Fatal(err)
	}
	if _, err := n.e.db.Exec(`UPDATE nodes SET owner_user_pk = (SELECT pk FROM users WHERE id = ?) WHERE id = ?`, id, n.nodes[name].Node.ID); err != nil {
		n.e.t.Fatal(err)
	}
}

func m4peer(m *cc.NetMap, name string) *cc.NetMapPeer {
	for i := range m.Peers {
		if m.Peers[i].Name == name {
			return &m.Peers[i]
		}
	}
	return nil
}

func dnsRecord(m *cc.NetMap, name, typ string) (string, bool) {
	if m.DNS == nil {
		return "", false
	}
	for _, r := range m.DNS.Records {
		if r.Name == name && r.Type == typ {
			return r.Value, true
		}
	}
	return "", false
}

func putACL(t *testing.T, e *env, network, doc string) (*cc.ACL, error) {
	t.Helper()
	return e.admin.PutACL(context.Background(), network, []byte(doc), 0)
}

func hasEvent(e *env, after int64, typ string) bool {
	for _, ev := range e.events(after) {
		if ev.Type == typ {
			return true
		}
	}
	return false
}

// ---- D: DNS ----

func TestM4Red_D_NetmapDNSHasVisiblePeersOnly(t *testing.T) {
	e := newEnv(t)
	n := newM4Net(e, "lab", "grants")
	n.reg("ci", "ci")
	db := n.reg("db", "db")
	n.reg("other")
	n.grant("tag:ci", "tag:db", 5432)
	m := n.netmap("ci")
	if m.DNS == nil || m.DNS.Suffix != "mesh" || !slices.Equal(m.DNS.Domains, []string{"mesh", "lab.mesh"}) {
		t.Fatalf("netmap dns %+v", m.DNS)
	}
	for _, name := range []string{"db.mesh", "db.lab.mesh"} {
		if ip, ok := dnsRecord(m, name, "A"); !ok || ip != db.Node.IP {
			t.Errorf("%s A = %q, %v; want %s", name, ip, ok, db.Node.IP)
		}
	}
	if _, ok := dnsRecord(m, "ci.mesh", "A"); !ok {
		t.Error("self missing from the zone")
	}
	if _, ok := dnsRecord(m, "other.mesh", "A"); ok {
		t.Error("invisible node in the zone")
	}
}

func TestM4Red_D_AliasToInvisibleNodeAbsent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := newM4Net(e, "lab", "grants")
	n.reg("ci", "ci")
	n.reg("db", "db")
	n.reg("other")
	n.grant("tag:ci", "tag:db", 5432)
	must[*cc.DNSConfig](t)(e.admin.PutDNS(ctx, "lab", cc.DNSConfig{Aliases: []cc.DNSAlias{
		{Name: "pg", Target: "node:db"}, {Name: "secret", Target: "node:other"},
	}}))
	m := n.netmap("ci")
	if v, ok := dnsRecord(m, "pg.mesh", "CNAME"); !ok || v != "db.mesh" {
		t.Errorf("pg.mesh CNAME = %q, %v", v, ok)
	}
	if _, ok := dnsRecord(m, "secret.mesh", "CNAME"); ok {
		t.Error("alias to an invisible node is in the zone")
	}
	// Alias names and node names share one space.
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	_, err := e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "pg"})
	wantCode(t, err, "name_taken")
}

func TestM4Red_D_NetworkTokenCannotSeeOtherNetworkDNS(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "a", "open")
	newM4Net(e, "b", "open")
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &tok, nil))
	scoped := e.client(tok.Token)
	if _, err := scoped.GetDNS(ctx, "a"); err != nil {
		t.Fatalf("own network: %v", err)
	}
	_, err := scoped.GetDNS(ctx, "b")
	wantCode(t, err, "not_found")
}

// ---- A: ACL ----

const aclCIDB = `{"rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}],
 "tests": [{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
           {"from": "tag:ci", "to": "tag:db", "port": 22, "expect": "deny"}]}`

func TestM4Red_A_ACLRuleInNetmapAndAccessCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := newM4Net(e, "lab", "grants")
	n.reg("ci", "ci")
	n.reg("db", "db")
	before := e.lastSeq()
	a, err := putACL(t, e, "lab", aclCIDB)
	if err != nil {
		t.Fatal(err)
	}
	if a.Version != 1 || !hasEvent(e, before, "acl.updated") {
		t.Fatalf("PUT acl: %+v", a)
	}
	p := m4peer(n.netmap("db"), "ci")
	if p == nil || len(p.AllowedIn) != 1 {
		t.Fatalf("db's map: ci %+v", p)
	}
	r := p.AllowedIn[0]
	if r.Source != "acl" || r.AccessID != nil || r.ACLRule == nil || *r.ACLRule != "v1:ci-db" || !slices.Equal(r.Ports, []int{5432}) {
		t.Fatalf("rule %+v", r)
	}
	res := must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:ci", To: "node:db", Port: 5432}))
	if !res.Allowed || res.Reason != "acl" || !slices.Equal(res.ACLRules, []string{"v1:ci-db"}) {
		t.Fatalf("check 5432: %+v", res)
	}
	res = must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "node:ci", To: "node:db", Port: 22}))
	if res.Allowed {
		t.Fatalf("check 22: %+v", res)
	}
}

func TestM4Red_A_FailedTestRejectsWithoutBump(t *testing.T) {
	e := newEnv(t)
	n := newM4Net(e, "lab", "grants")
	n.reg("ci", "ci")
	n.reg("db", "db")
	v := n.netmap("db").Version
	_, err := putACL(t, e, "lab", `{"rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}],
		"tests": [{"from": "tag:ci", "to": "tag:db", "port": 22, "expect": "allow"}]}`)
	wantCode(t, err, "acl_test_failed")
	if got := n.netmap("db").Version; got != v {
		t.Fatalf("netmap version %d → %d after a rejected ACL", v, got)
	}
}

func TestM4Red_A_ValidateGivesDiff(t *testing.T) {
	e := newEnv(t)
	n := newM4Net(e, "lab", "grants")
	n.reg("ci", "ci")
	n.reg("db", "db")
	v := must[*cc.ACLValidation](t)(e.admin.ValidateACL(context.Background(), "lab", []byte(aclCIDB)))
	if !v.Valid || len(v.Diff.Added) != 1 || v.Diff.Added[0].From != "ci" || v.Diff.Added[0].To != "db" || len(v.Diff.Removed) != 0 {
		t.Fatalf("validate: %+v", v)
	}
}

// Q3: user:<email> is a person and matches their untagged SSO machines,
// both in grants and in ACL rules.
func TestM4Red_A_UserMatchesOwnersUntaggedMachines(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := newM4Net(e, "lab", "grants")
	n.reg("db1", "db")
	n.reg("lap-a")
	n.reg("lap-a-db", "dev")
	n.reg("lap-b")
	n.own("lap-a", "alice@x.com")
	n.own("lap-a-db", "alice@x.com")
	n.own("lap-b", "bob@x.com")
	acc := n.grant("user:alice@x.com", "tag:db", 5432)
	if acc.JoinKey != "" {
		t.Fatalf("user: grant minted a join key")
	}
	if p := m4peer(n.netmap("lap-a"), "db1"); p == nil || len(p.AllowedOut) != 1 || p.AllowedOut[0].Source != "access" {
		t.Fatalf("alice's laptop does not reach db1: %+v", p)
	}
	for _, other := range []string{"lap-a-db", "lap-b"} {
		if p := m4peer(n.netmap(other), "db1"); p != nil {
			t.Errorf("%s sees db1 through alice's grant", other)
		}
	}
	if m := n.netmap("lap-a"); m.Self.Owner == nil || *m.Self.Owner != "user:alice@x.com" {
		t.Errorf("self owner %v", m.Self.Owner)
	}
	res := must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "user:alice@x.com", To: "node:db1", Port: 5432}))
	if !res.Allowed || res.Reason != "grant" {
		t.Fatalf("check user: grant: %+v", res)
	}

	// The same through the ACL, via a group.
	must[*cc.ACL](t)(putACL(t, e, "lab", `{"groups": {"group:dbas": ["user:bob@x.com"]},
		"rules": [{"id": "dbas", "src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]}]}`))
	if p := m4peer(n.netmap("lap-b"), "db1"); p == nil || p.AllowedOut[0].Source != "acl" {
		t.Fatalf("bob's laptop does not reach db1 through the ACL: %+v", p)
	}
	res = must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "user:bob@x.com", To: "node:db1", Port: 5432}))
	if !res.Allowed || res.Reason != "acl" {
		t.Fatalf("check user: acl: %+v", res)
	}
}

// Q29: identities (join keys) are outside the ACL, even for "*".
func TestM4Red_A_ACLNeverMatchesIdentities(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := newM4Net(e, "lab", "grants")
	n.reg("db1", "db")
	n.reg("srv")
	acc := n.grant("agent:bot", "node:srv", 22)
	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	must[*cc.ACL](t)(putACL(t, e, "lab", `{"rules": [{"src": ["*"], "dst": ["tag:db"], "all_ports": true}]}`))
	if p := m4peer(n.netmap("srv"), "db1"); p == nil {
		t.Fatal("* does not reach db1")
	}
	m := must[*cc.NetMap](t)(e.client(bot.NodeKey).NetMap(ctx, -1, 0))
	if m4peer(m, "db1") != nil {
		t.Fatal("identity node reaches db1 through *")
	}
	res := must[*cc.AccessCheckResult](t)(e.admin.CheckAccess(ctx, "lab", cc.AccessCheck{From: "agent:bot", To: "node:db1", Port: 5432}))
	if res.Allowed {
		t.Fatalf("check agent: %+v", res)
	}
}

func TestM4Red_A_NetworkTokenCannotSeeOtherNetworkACL(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "a", "open")
	newM4Net(e, "b", "open")
	var tok struct{ Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &tok, nil))
	scoped := e.client(tok.Token)
	if _, err := scoped.GetACL(ctx, "a"); err != nil {
		t.Fatalf("own network: %v", err)
	}
	_, err := scoped.GetACL(ctx, "b")
	wantCode(t, err, "not_found")
}

// ---- K: rotation and expiry ----

func rotIdem(pub string) string {
	h := sha256.Sum256([]byte(pub))
	return "rot-" + base64.StdEncoding.EncodeToString(h[:])[:16]
}

func TestM4Red_K_SelfRotateChangesPeerMapAndKicksRelay(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	n := newM4Net(e, "lab", "open")
	a := n.reg("a")
	b := n.reg("b")
	conn, err := e.dialRelay(a.NodeKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := wgKey(t)
	before := e.lastSeq()
	r := must[*cc.RegisterResponse](t)(e.client(a.NodeKey).RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdem(pub)))
	if r.NodeKey == "" || r.NodeKey == a.NodeKey || r.Node.PublicKey != pub || r.Node.IP != a.Node.IP {
		t.Fatalf("rotate: %+v", r)
	}
	if p := m4peer(n.netmap("b"), "a"); p == nil || p.PublicKey != pub {
		t.Fatalf("b's map has a as %+v", p)
	}
	if !hasEvent(e, before, "node.key_rotated") {
		t.Fatal("no node.key_rotated")
	}
	// M8 (PROTOCOL-M4 "Rotación", changed): the relay connection is not
	// kicked any more; it moves to the new key.
	wantRelayMoved(t, e, conn, b, a.Node.PublicKey, pub)
}

// The old node key works until the new one is first used, then for 5 more
// minutes; after that it is retired: 401 key_reused + event.
func TestM4Red_K_OldKeyUntilCommitThenReuse(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := newM4Net(e, "lab", "open")
	a := n.reg("a")
	n.reg("b")
	pub := wgKey(t)
	r := must[*cc.RegisterResponse](t)(e.client(a.NodeKey).RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdem(pub)))
	old, cur := e.client(a.NodeKey), e.client(r.NodeKey)

	// Before the commit (24 h at most): the old key works, no event.
	e.clock.Advance(time.Hour)
	before := e.lastSeq()
	must[*cc.Node](t)(old.PatchSelf(ctx, cc.SelfUpdate{}))
	must[*cc.NetMap](t)(old.NetMap(ctx, -1, 0))
	if hasEvent(e, before, "node.key_reuse_detected") {
		t.Fatal("reuse event during the overlap")
	}
	// Replaying the same rotation with the old key is idempotent.
	again := must[*cc.RegisterResponse](t)(old.RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdem(pub)))
	if again.NodeKey != r.NodeKey {
		t.Fatal("replay gave another node key")
	}
	// A different rotation with the old key is refused.
	other := wgKey(t)
	if _, err := old.RotateSelf(ctx, cc.SelfRotate{PublicKey: other}, rotIdem(other)); err == nil {
		t.Fatal("the old key started a new rotation")
	}

	// Commit: requests in flight with the old key still work for 5 min.
	must[*cc.NetMap](t)(cur.NetMap(ctx, -1, 0))
	e.clock.Advance(4 * time.Minute)
	must[*cc.Node](t)(old.PatchSelf(ctx, cc.SelfUpdate{}))
	if hasEvent(e, before, "node.key_reuse_detected") {
		t.Fatal("reuse event within 5 min of the commit")
	}

	e.clock.Advance(2 * time.Minute)
	e.sweep()
	before = e.lastSeq()
	_, err := old.NetMap(ctx, -1, 0)
	wantCode(t, err, "key_reused")
	if !hasEvent(e, before, "node.key_reuse_detected") {
		t.Fatal("no node.key_reuse_detected")
	}
	must[*cc.NetMap](t)(cur.NetMap(ctx, -1, 0))

	// The retired WireGuard key cannot come back.
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	_, err = e.client(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: a.Node.PublicKey, Name: "thief"})
	wantCode(t, err, "key_reused")
}

// An expired key: out of every map, 403 key_expired (not 401), not
// deleted; renew brings it back with the same IP.
func TestM4Red_K_ExpiredKeyLeavesMapsWith403(t *testing.T) {
	e := newEnv(t, withRelay)
	ctx := context.Background()
	n := newM4Net(e, "lab", "open")
	if _, err := e.admin.Do(ctx, "PATCH", "/v1/networks/lab", cc.NetworkUpdate{KeyExpiry: cc.Some("1h")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	a := n.reg("a")
	if a.Node.KeyExpiresAt == nil {
		t.Fatal("no key_expires_at")
	}
	// b joins later, so its key is still valid when a's expires.
	e.clock.Advance(30 * time.Minute)
	n.reg("b")
	e.clock.Advance(30*time.Minute + time.Second)
	e.sweep()
	if m4peer(n.netmap("b"), "a") != nil {
		t.Fatal("expired node still in b's map")
	}
	_, err := e.client(a.NodeKey).NetMap(ctx, -1, 0)
	wantCode(t, err, "key_expired")
	vis, err := e.srv.VisibleTo(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	if len(vis[mustKey(t, a.Node.PublicKey)]) != 0 {
		t.Fatal("expired node keeps relay peers")
	}
	got := must[*cc.Node](t)(e.admin.GetNode(ctx, "lab", a.Node.ID))
	if got.KeyStatus != "expired" {
		t.Fatalf("key_status %q", got.KeyStatus)
	}
	must[*cc.Node](t)(e.admin.RenewNode(ctx, "lab", a.Node.ID))
	if m := must[*cc.NetMap](t)(e.client(a.NodeKey).NetMap(ctx, -1, 0)); m.Self.IP != a.Node.IP || m4peer(m, "b") == nil {
		t.Fatalf("after renew: %+v", m)
	}
}

// A network token cannot rotate a server token.
func TestM4Red_K_NetworkTokenCannotRotateServerToken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "a", "open")
	var srvTok, netTok struct{ ID, Token string }
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{}, &srvTok, nil))
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &netTok, nil))
	_, err := e.client(netTok.Token).RotateAPIToken(ctx, srvTok.ID, "")
	wantCode(t, err, "forbidden")
	// The server token rotates; the old secret works during the grace.
	rot := must[*cc.APIToken](t)(e.admin.RotateAPIToken(ctx, srvTok.ID, "1h"))
	if rot.Token == "" || rot.Token == srvTok.Token {
		t.Fatalf("rotate: %+v", rot)
	}
	must[[]cc.Network](t)(e.client(srvTok.Token).ListNetworks(ctx))
	e.clock.Advance(time.Hour + time.Second)
	_, err = e.client(srvTok.Token).ListNetworks(ctx)
	wantCode(t, err, "unauthorized")
	must[[]cc.Network](t)(e.client(rot.Token).ListNetworks(ctx))
}

// ---- S: SSO ----

// ssoEnv is a control server with SSO against an oidctest provider, at a
// URL known before control.New (the provider redirects to PublicURL).
type ssoEnv struct {
	*env
	idp     *oidctest.IdP
	browser *http.Client
}

func newSSOEnv(t *testing.T) *ssoEnv {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	hs := httptest.NewUnstartedServer(nil)
	public := "http://" + hs.Listener.Addr().String()
	idp.SetRedirectURIs(public + "/v1/auth/oidc/callback")
	e := newEnv(t, func(c *control.Config) {
		c.OIDC = &control.OIDCConfig{
			Issuer: idp.URL(), ClientID: "relnet", ClientSecret: "secret", PublicURL: public,
			Admins: []string{"admin@x.com"}, Insecure: true, HTTPClient: idp.Client(),
		}
	})
	hs.Config.Handler = e.srv.Handler()
	hs.Start()
	t.Cleanup(hs.Close)
	e.url = public
	e.admin.BaseURL = public
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host != hs.Listener.Addr().String() && r.URL.Host != strings.TrimPrefix(idp.URL(), "http://") {
			return http.ErrUseLastResponse // the CLI's loopback redirect
		}
		return nil
	}}
	return &ssoEnv{env: e, idp: idp, browser: browser}
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("v", 43)
	h := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(h[:])
}

func TestM4Red_S_AdminLoginGivesToken(t *testing.T) {
	s := newSSOEnv(t)
	ctx := context.Background()
	s.idp.SetUser("admin@x.com", "sub-admin", true)
	verifier, challenge := pkce()
	cli := s.client("")
	started := must[*cc.LoginStarted](t)(cli.StartLogin(ctx, cc.LoginStart{RedirectURI: "http://127.0.0.1:1/callback", CodeChallenge: challenge, State: "cli-state"}))
	resp, err := s.browser.Get(started.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Host != "127.0.0.1:1" || loc.Query().Get("state") != "cli-state" {
		t.Fatalf("browser ended at %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	tok := must[*cc.LoginTokenResult](t)(cli.FinishLogin(ctx, started.ID, cc.LoginToken{Code: loc.Query().Get("code"), PKCEVerifier: verifier}))
	if !strings.HasPrefix(tok.Token, "rlt_") || tok.User.Email != "admin@x.com" {
		t.Fatalf("token %+v", tok)
	}
	w := must[*cc.Whoami](t)(s.client(tok.Token).Whoami(ctx))
	if w.User == nil || w.User.Email != "admin@x.com" || w.NetworkID != nil {
		t.Fatalf("whoami %+v", w)
	}
	// Once only.
	_, err = cli.FinishLogin(ctx, started.ID, cc.LoginToken{Code: loc.Query().Get("code"), PKCEVerifier: verifier})
	wantCode(t, err, "login_expired")
}

func TestM4Red_S_UnverifiedEmailDenied(t *testing.T) {
	s := newSSOEnv(t)
	s.idp.SetUser("admin@x.com", "sub-admin", false)
	_, challenge := pkce()
	started := must[*cc.LoginStarted](t)(s.client("").StartLogin(context.Background(), cc.LoginStart{RedirectURI: "http://127.0.0.1:1/callback", CodeChallenge: challenge}))
	resp, err := s.browser.Get(started.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unverified email: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestM4Red_S_InteractiveRegisterGivesOwnedNode(t *testing.T) {
	s := newSSOEnv(t)
	ctx := context.Background()
	newM4Net(s.env, "lab", "grants")
	must[*cc.ACL](t)(s.admin.PutACL(ctx, "lab", []byte(`{"members": ["user:alice@x.com"], "rules": []}`), 0))
	s.idp.SetUser("alice@x.com", "sub-alice", true)
	pub := wgKey(t)
	st := must[*cc.InteractiveStarted](t)(s.client("").RegisterInteractive(ctx, cc.InteractiveRegister{Network: "lab", PublicKey: pub, Name: "laptop"}))
	if len(st.Code) != 6 || !strings.HasPrefix(st.PollToken, "rlr_") {
		t.Fatalf("started %+v", st)
	}
	pending := must[*cc.InteractiveResult](t)(s.client("").PollInteractive(ctx, st.ID, st.PollToken, 0))
	if pending.Register != nil || pending.Node != nil {
		t.Fatalf("result before approval: %+v", pending)
	}
	resp, err := s.browser.Get(st.URL)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := csrfRe.FindSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil || !strings.Contains(string(page), st.Code) {
		t.Fatalf("confirmation page %d:\n%s", resp.StatusCode, page)
	}
	resp, err = s.browser.PostForm(s.url+"/v1/auth/login/"+st.ID+"/approve", url.Values{"csrf": {string(m[1])}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve: %d", resp.StatusCode)
	}
	res := must[*cc.InteractiveResult](t)(s.client("").PollInteractive(ctx, st.ID, st.PollToken, 5*time.Second))
	if res.Register == nil || res.Register.Node.Owner == nil || *res.Register.Node.Owner != "user:alice@x.com" ||
		res.Register.Node.PublicKey != pub || res.Register.Node.Ephemeral {
		t.Fatalf("result %+v", res)
	}
	// Delivered once.
	_, err = s.client("").PollInteractive(ctx, st.ID, st.PollToken, 0)
	if err == nil {
		t.Fatal("result delivered twice")
	}
}

func TestM4Red_S_NetworkTokenForbiddenOnUsers(t *testing.T) {
	s := newSSOEnv(t)
	ctx := context.Background()
	newM4Net(s.env, "a", "open")
	var tok struct{ Token string }
	must[int](t)(s.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "a"}, &tok, nil))
	_, err := s.client(tok.Token).ListUsers(ctx)
	wantCode(t, err, "forbidden")
	if _, err := s.admin.ListUsers(ctx); err != nil {
		t.Fatalf("server token: %v", err)
	}
}
