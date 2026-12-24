package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/oidc/oidctest"
)

// G1: the groups claim (docs/PROTOCOL-M5.md "Groups"), from the id_token or
// the userinfo fallback, and everything that must give no groups at all.

func discoverGroups(t *testing.T, hc *http.Client, issuer string, clk *fake.Clock, o Options) *provider {
	t.Helper()
	p, err := DiscoverWith(context.Background(), hc, issuer, "relnet", "secret", testRedirect, true, clk, o)
	if err != nil {
		t.Fatal(err)
	}
	return p.(*provider)
}

func TestGroupsFromIDToken(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverGroups(t, idp.Client(), idp.URL(), clk, Options{GroupsClaim: "groups"})
	// Exactly as sent: Keycloak's full path stays, case is kept, repeats go.
	idp.SetUser("alice@example.com", "alice", true, "dba-team", "/eng/ops", "DBA-team", "dba-team")
	c, err := login(t, idp, p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Groups, []string{"dba-team", "/eng/ops", "DBA-team"}) {
		t.Fatalf("groups %q", c.Groups)
	}
	// No claim → nil (no groups).
	idp.SetGroups()
	if c, err := login(t, idp, p); err != nil || c.Groups != nil {
		t.Fatalf("no claim: %q %v", c.Groups, err)
	}
	// Groups off: the claim is never read.
	idp.SetGroups("dba-team")
	off := discoverGroups(t, idp.Client(), idp.URL(), clk, Options{})
	if c, err := login(t, idp, off); err != nil || c.Groups != nil {
		t.Fatalf("groups off: %q %v", c.Groups, err)
	}
	// Another claim name than the one the provider fills: nothing.
	roles := discoverGroups(t, idp.Client(), idp.URL(), clk, Options{GroupsClaim: "roles"})
	if c, err := login(t, idp, roles); err != nil || c.Groups != nil {
		t.Fatalf("other claim: %q %v", c.Groups, err)
	}
}

// Forged groups: an id_token that does not verify never yields groups,
// because it never yields claims.
func TestGroupsForgedIDToken(t *testing.T) {
	for _, a := range []oidctest.Attack{oidctest.BadSignature, oidctest.ForeignIssuer, oidctest.ForeignAudience,
		oidctest.AlgNone, oidctest.HS256Confusion, oidctest.EmbeddedJWK, oidctest.BadNonce} {
		idp, clk := newFakeIdP(t)
		p := discoverGroups(t, idp.Client(), idp.URL(), clk, Options{GroupsClaim: "groups"})
		idp.SetUser("mallory@example.com", "mallory", true, "relnet-admins")
		idp.SetAttack(a)
		if c, err := login(t, idp, p); err == nil {
			t.Errorf("attack %v: signed in with groups %q", a, c.Groups)
		}
	}
}

func TestGroupsMalformedAndOverage(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverGroups(t, idp.Client(), idp.URL(), clk, Options{GroupsClaim: "groups"})
	idp.SetUser("alice@example.com", "alice", true, "dba-team", "ops")
	idp.SetGroupsClaim("groups", oidctest.GroupsMalformed) // "dba-team,ops"
	if c, err := login(t, idp, p); err != nil || c.Groups != nil {
		t.Fatalf("malformed: %q %v", c.Groups, err)
	}
	// Entra overage: no groups, and userinfo is not asked instead.
	idp.SetGroupsClaim("groups", oidctest.GroupsOverage)
	if c, err := login(t, idp, p); err != nil || c.Groups != nil {
		t.Fatalf("overage: %q %v", c.Groups, err)
	}
}

func TestParseGroups(t *testing.T) {
	many := func(n int) string {
		gs := make([]string, n)
		for i := range gs {
			gs[i] = fmt.Sprintf("g%d", i)
		}
		b, _ := json.Marshal(gs)
		return string(b)
	}
	for _, tc := range []struct {
		raw  string
		want []string // nil = no groups
	}{
		{`["a","/b","C"]`, []string{"a", "/b", "C"}},
		{`[]`, []string{}},
		{`["a","a","","b"]`, []string{"a", "b"}},
		{`["` + strings.Repeat("x", 257) + `","ok"]`, []string{"ok"}},
		{`"a,b"`, nil},
		{`["a",1]`, nil},
		{`["a",null]`, nil},
		{`[["a"]]`, nil},
		{`{"a":true}`, nil},
		{`true`, nil},
		{many(MaxGroups + 1), nil},
	} {
		got := parseGroups(json.RawMessage(tc.raw))
		if (got == nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
			t.Errorf("%.40s: %q, want %q", tc.raw, got, tc.want)
		}
	}
	if got := parseGroups(json.RawMessage(many(MaxGroups))); len(got) != MaxGroups {
		t.Errorf("%d groups: %d", MaxGroups, len(got))
	}
}

// uiIdP is oidctest behind a server whose /userinfo the test can replace.
type uiIdP struct {
	*oidctest.IdP
	srv   *httptest.Server
	mu    sync.Mutex
	serve http.HandlerFunc // nil = the fake provider's own
	calls int
}

func newUIIdP(t *testing.T) (*uiIdP, *fake.Clock) {
	u := &uiIdP{}
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/userinfo" {
			u.mu.Lock()
			u.calls++
			f := u.serve
			u.mu.Unlock()
			if f != nil {
				f(w, r)
				return
			}
		}
		u.IdP.ServeHTTP(w, r)
	}))
	u.srv.Start()
	t.Cleanup(u.srv.Close)
	u.IdP = oidctest.NewHandler(u.srv.URL)
	clk := fake.New(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	u.SetClock(clk)
	return u, clk
}

func (u *uiIdP) set(f http.HandlerFunc) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.serve, u.calls = f, 0
}

func (u *uiIdP) nCalls() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

// loginUI is login against u's server.
func loginUI(t *testing.T, u *uiIdP, p Provider) (*Claims, error) {
	t.Helper()
	verifier, challenge := NewPKCE()
	state, nonce := RandomString(16), RandomString(16)
	hc := u.srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(p.AuthURL(state, nonce, challenge))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return p.Exchange(context.Background(), loc.Query().Get("code"), verifier, nonce)
}

func jsonAnswer(v any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(v)
	}
}

func TestGroupsFromUserinfo(t *testing.T) {
	u, clk := newUIIdP(t)
	u.SetUser("alice@example.com", "alice", true, "dba-team")
	u.SetGroupsClaim("groups", oidctest.GroupsInUserinfo) // Authentik
	p := discoverGroups(t, u.srv.Client(), u.srv.URL, clk, Options{GroupsClaim: "groups"})
	c, err := loginUI(t, u, p)
	if err != nil || !slices.Equal(c.Groups, []string{"dba-team"}) || u.nCalls() != 1 {
		t.Fatalf("userinfo groups %q %v (calls %d)", c.Groups, err, u.nCalls())
	}
	// The id_token wins when it has the claim: userinfo is not called.
	u.SetGroupsClaim("groups", oidctest.GroupsInIDToken)
	u.set(nil)
	if c, err := loginUI(t, u, p); err != nil || !slices.Equal(c.Groups, []string{"dba-team"}) || u.nCalls() != 0 {
		t.Fatalf("id_token groups %q %v (userinfo calls %d)", c.Groups, err, u.nCalls())
	}
	// Groups off: userinfo is never called.
	u.SetGroupsClaim("groups", oidctest.GroupsInUserinfo)
	off := discoverGroups(t, u.srv.Client(), u.srv.URL, clk, Options{})
	if c, err := loginUI(t, u, off); err != nil || c.Groups != nil || u.nCalls() != 0 {
		t.Fatalf("groups off: %q %v (userinfo calls %d)", c.Groups, err, u.nCalls())
	}
}

// Every userinfo answer that is not about this person, from this
// provider, for this client, as plain JSON, gives no groups (the sign-in
// itself still works: it rests on the id_token).
func TestGroupsUserinfoRefusals(t *testing.T) {
	u, clk := newUIIdP(t)
	u.SetUser("alice@example.com", "alice", true, "dba-team")
	u.SetGroupsClaim("groups", oidctest.GroupsInUserinfo)
	p := discoverGroups(t, u.srv.Client(), u.srv.URL, clk, Options{GroupsClaim: "groups"})
	evil := httptest.NewServer(jsonAnswer(map[string]any{"sub": "alice", "groups": []string{"relnet-admins"}}))
	t.Cleanup(evil.Close)
	for name, f := range map[string]http.HandlerFunc{
		"another subject":  jsonAnswer(map[string]any{"sub": "mallory", "groups": []string{"dba-team"}}),
		"no subject":       jsonAnswer(map[string]any{"groups": []string{"dba-team"}}),
		"numeric subject":  jsonAnswer(map[string]any{"sub": 1, "groups": []string{"dba-team"}}),
		"another issuer":   jsonAnswer(map[string]any{"sub": "alice", "iss": "https://evil.example", "groups": []string{"dba-team"}}),
		"another audience": jsonAnswer(map[string]any{"sub": "alice", "aud": "someone-else", "groups": []string{"dba-team"}}),
		"malformed":        jsonAnswer(map[string]any{"sub": "alice", "groups": "dba-team"}),
		"too many": jsonAnswer(map[string]any{"sub": "alice", "groups": func() []string {
			g := make([]string, MaxGroups+1)
			for i := range g {
				g[i] = fmt.Sprint(i)
			}
			return g
		}()}),
		"signed JWT answer": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/jwt")
			fmt.Fprint(w, `{"sub":"alice","groups":["dba-team"]}`)
		},
		"error status": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"sub":"alice","groups":["dba-team"]}`)
		},
		"redirect elsewhere": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/userinfo", http.StatusFound)
		},
		"not JSON": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `<html>`)
		},
	} {
		u.set(f)
		c, err := loginUI(t, u, p)
		if err != nil {
			t.Errorf("%s: sign-in failed: %v", name, err)
			continue
		}
		if c.Groups != nil || u.nCalls() != 1 {
			t.Errorf("%s: groups %q (userinfo calls %d)", name, c.Groups, u.nCalls())
		}
	}
	// Matching iss and aud (string or list) are fine.
	u.set(jsonAnswer(map[string]any{"sub": "alice", "iss": u.srv.URL, "aud": []string{"x", "relnet"}, "groups": []string{"ok"}}))
	if c, err := loginUI(t, u, p); err != nil || !slices.Equal(c.Groups, []string{"ok"}) {
		t.Fatalf("matching iss/aud: %q %v", c.Groups, err)
	}
	// The bearer is the access token of the same answer.
	var auth string
	u.set(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		u.IdP.ServeHTTP(w, r)
	})
	if c, err := loginUI(t, u, p); err != nil || !slices.Equal(c.Groups, []string{"dba-team"}) || !strings.HasPrefix(auth, "Bearer ") {
		t.Fatalf("bearer: %q %v %q", c.Groups, err, auth)
	}
}

// Not a bearer access token, or none: userinfo is not called.
func TestGroupsUserinfoNeedsBearer(t *testing.T) {
	u, clk := newUIIdP(t)
	u.SetGroupsClaim("groups", oidctest.GroupsInUserinfo)
	u.set(jsonAnswer(map[string]any{"sub": "alice", "groups": []string{"dba-team"}}))
	p := discoverGroups(t, u.srv.Client(), u.srv.URL, clk, Options{GroupsClaim: "groups"})
	payload := []byte(`{"sub":"alice"}`)
	if g := p.groups(context.Background(), payload, "tok", "MAC", "alice"); g != nil {
		t.Errorf("MAC token: %q", g)
	}
	if g := p.groups(context.Background(), payload, "", "Bearer", "alice"); g != nil {
		t.Errorf("no access token: %q", g)
	}
	if u.nCalls() != 0 {
		t.Errorf("userinfo called %d times", u.nCalls())
	}
	if g := p.groups(context.Background(), payload, "tok", "bearer", "alice"); !slices.Equal(g, []string{"dba-team"}) {
		t.Errorf("bearer (any case): %q", g)
	}
	// An id_token claim of null counts as absent (userinfo asked).
	if g := p.groups(context.Background(), []byte(`{"sub":"alice","groups":null}`), "tok", "Bearer", "alice"); !slices.Equal(g, []string{"dba-team"}) {
		t.Errorf("null claim: %q", g)
	}
}

func TestDiscoverWithOptions(t *testing.T) {
	clk := fake.New(time.Unix(1_800_000_000, 0))
	c := newCraftIdP(t)
	ctx := context.Background()
	dw := func(o Options) (Provider, error) {
		return DiscoverWith(ctx, c.srv.Client(), c.srv.URL, "relnet", "s", testRedirect, true, clk, o)
	}
	scope := func(p Provider) string {
		u, _ := url.Parse(p.AuthURL("s", "n", "c"))
		return u.Query().Get("scope")
	}
	p, err := dw(Options{GroupsClaim: "groups", ExtraScopes: []string{"groups", "openid", "groups", "offline_access"}})
	if err != nil || scope(p) != "openid email profile groups offline_access" {
		t.Fatalf("scope %q %v", scope(p), err)
	}
	if p, _ := c.discover(clk); scope(p) != "openid email profile" {
		t.Fatalf("Discover scope %q", scope(p))
	}
	for _, sc := range []string{"", "a b", `a"b`, `a\b`, "grüpos", "a\x00"} {
		if _, err := dw(Options{ExtraScopes: []string{sc}}); err == nil {
			t.Errorf("extra scope %q accepted", sc)
		}
	}
	for _, claim := range []string{"gr oups", "a\nb", strings.Repeat("g", 257)} {
		if _, err := dw(Options{GroupsClaim: claim}); err == nil {
			t.Errorf("groups claim %q accepted", claim)
		}
	}
	// The userinfo endpoint follows the issuer rules, but only matters
	// with groups on.
	c.set("userinfo_endpoint", "http://evil.example/userinfo")
	if _, err := dw(Options{GroupsClaim: "groups"}); err == nil {
		t.Error("http userinfo off loopback accepted")
	}
	if _, err := dw(Options{}); err != nil {
		t.Errorf("groups off, bad userinfo: %v", err)
	}
	c.set("userinfo_endpoint", nil)
	if p, err := dw(Options{GroupsClaim: "groups"}); err != nil || p.(*provider).userinfoEP != "" {
		t.Errorf("no userinfo endpoint: %v", err)
	}
}
