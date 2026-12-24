package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/oidc/oidctest"
)

// G1 (M6): offline_access, AuthParams, ExchangeTokens and Refresh against
// oidctest (docs/PROTOCOL-M6.md "Refresco de grupos", SP9).

func discoverRefresh(t *testing.T, hc *http.Client, issuer string, clk *fake.Clock, o Options) *provider {
	t.Helper()
	o.Refresh = true
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	return discoverGroups(t, hc, issuer, clk, o)
}

// loginTokens runs the code flow and ExchangeTokens.
func loginTokens(t *testing.T, hc *http.Client, p *provider) *Tokens {
	t.Helper()
	verifier, challenge := NewPKCE()
	state, nonce := RandomString(16), RandomString(16)
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(p.AuthURL(state, nonce, challenge))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	tok, err := p.ExchangeTokens(context.Background(), loc.Query().Get("code"), verifier, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestGRF_AuthURLOfflineAndParams(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverRefresh(t, idp.Client(), idp.URL(), clk, Options{AuthParams: map[string]string{
		"access_type": "offline", "prompt": "consent", "state": "evil", "redirect_uri": "https://evil.example", "": "x"}})
	u, _ := url.Parse(p.AuthURL("st", "no", "ch"))
	q := u.Query()
	if !slices.Contains(strings.Fields(q.Get("scope")), "offline_access") {
		t.Fatalf("scope %q without offline_access", q.Get("scope"))
	}
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
		t.Fatalf("auth params missing: %v", q)
	}
	if q.Get("state") != "st" || q.Get("redirect_uri") != testRedirect || q.Has("") {
		t.Fatalf("auth params overrode the flow: %v", q)
	}
	// Without Refresh: no offline_access (M5 behaviour).
	p5 := discoverGroups(t, idp.Client(), idp.URL(), clk, Options{GroupsClaim: "groups"})
	u5, _ := url.Parse(p5.AuthURL("st", "no", "ch"))
	if strings.Contains(u5.Query().Get("scope"), "offline_access") {
		t.Fatal("offline_access without Refresh")
	}
}

func TestGRF_ExchangeTokensAndRefresh(t *testing.T) {
	idp, clk := newFakeIdP(t)
	idp.SetUser("alice@example.com", "alice", true, "eng", "dba")
	p := discoverRefresh(t, idp.Client(), idp.URL(), clk, Options{})
	tok := loginTokens(t, idp.Client(), p)
	if tok.Refresh == "" || !slices.Equal(tok.Claims.Groups, []string{"eng", "dba"}) {
		t.Fatalf("login tokens %v groups %v", tok, tok.Claims.Groups)
	}
	if strings.Contains(tok.String(), tok.Refresh) || strings.Contains(fmt.Sprintf("%v %+v", tok, *tok), tok.Refresh) {
		t.Fatal("Tokens prints the refresh token")
	}
	ctx := context.Background()
	idp.SetGroups("eng")
	r, err := p.Refresh(ctx, tok.Refresh, "alice")
	if err != nil || !slices.Equal(r.Claims.Groups, []string{"eng"}) || r.Claims.Subject != "alice" || r.Claims.Email != "alice@example.com" {
		t.Fatalf("refresh: %v %v", r, err)
	}
	if r.Refresh != "" {
		t.Fatal("no rotation: no new refresh token expected")
	}
	// SP9: the last group goes, the claim disappears: [] (not nil).
	idp.SetGroups()
	r, err = p.Refresh(ctx, tok.Refresh, "alice")
	if err != nil || r.Claims.Groups == nil || len(r.Claims.Groups) != 0 {
		t.Fatalf("refresh without the claim: %v %#v", err, r)
	}
	// The id_token is checked: a bad signature is temporary, never invalid_grant.
	idp.SetAttack(oidctest.BadSignature)
	_, err = p.Refresh(ctx, tok.Refresh, "alice")
	if err == nil || errors.Is(err, ErrInvalidGrant) || !errors.Is(err, ErrRefresh) {
		t.Fatalf("bad signature: %v", err)
	}
	idp.SetAttack(oidctest.ForeignAudience)
	if _, err = p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrRefresh) {
		t.Fatalf("foreign aud: %v", err)
	}
	idp.SetAttack(oidctest.None)
	// Another subject: ErrSubjectMismatch.
	if _, err = p.Refresh(ctx, tok.Refresh, "bob"); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("subject mismatch: %v", err)
	}
	idp.SetAttack(oidctest.Expired)
	if _, err = p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrRefresh) {
		t.Fatalf("expired id_token: %v", err)
	}
	idp.SetAttack(oidctest.None)
}

func TestGRF_RefreshRotation(t *testing.T) {
	idp, clk := newFakeIdP(t)
	idp.SetRefreshRotation(true)
	p := discoverRefresh(t, idp.Client(), idp.URL(), clk, Options{})
	tok := loginTokens(t, idp.Client(), p)
	ctx := context.Background()
	r, err := p.Refresh(ctx, tok.Refresh, "alice")
	if err != nil || r.Refresh == "" || r.Refresh == tok.Refresh {
		t.Fatalf("rotation: %v %v", r, err)
	}
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("old token after rotation: %v", err)
	}
	if _, err := p.Refresh(ctx, r.Refresh, "alice"); err != nil {
		t.Fatalf("new token: %v", err)
	}
}

func TestGRF_RefreshInvalidGrantAndTemporary(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverRefresh(t, idp.Client(), idp.URL(), clk, Options{})
	tok := loginTokens(t, idp.Client(), p)
	ctx := context.Background()
	for _, st := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusUnauthorized} {
		idp.SetRefreshFailure(st)
		_, err := p.Refresh(ctx, tok.Refresh, "alice")
		if err == nil || errors.Is(err, ErrInvalidGrant) || !errors.Is(err, ErrRefresh) {
			t.Fatalf("%d: %v", st, err)
		}
		if strings.Contains(err.Error(), tok.Refresh) {
			t.Fatalf("%d: the error shows the refresh token", st)
		}
	}
	// 403 with another code is still temporary; access_denied (Pocket ID:
	// the person was taken out of the client's allowed groups) is not.
	idp.SetRefreshError(http.StatusForbidden, "temporarily_unavailable")
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); err == nil || errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("403 temporarily_unavailable: %v", err)
	}
	idp.SetRefreshError(http.StatusForbidden, "access_denied")
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("403 access_denied: %v", err)
	}
	idp.SetRefreshFailure(0)
	idp.DisableUser("alice")
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("disabled: %v", err)
	}
	idp.EnableUser("alice")
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); err != nil {
		t.Fatalf("enabled again: %v", err)
	}
	idp.RevokeRefresh("alice")
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := p.Refresh(ctx, "", "alice"); err == nil || errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("empty token: %v", err)
	}
	// The provider unreachable: temporary.
	idp.Close()
	_, err := p.Refresh(ctx, tok.Refresh, "alice")
	if !errors.Is(err, ErrRefresh) || strings.Contains(err.Error(), tok.Refresh) {
		t.Fatalf("down: %v", err)
	}
}

// Without an id_token in the refresh answer the groups come from userinfo;
// a userinfo that fails is temporary (never "no groups").
func TestGRF_RefreshUserinfo(t *testing.T) {
	idp := oidctest.NewHandler("")
	var uiDown atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/userinfo" && uiDown.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		idp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)
	clk := fake.New(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	idp.SetClock(clk)
	idp.SetGroupsClaim("groups", oidctest.GroupsInUserinfo)
	idp.SetUser("alice@example.com", "alice", true, "eng")
	p := discoverRefresh(t, srv.Client(), srv.URL, clk, Options{})
	tok := loginTokens(t, srv.Client(), p)
	if !slices.Equal(tok.Claims.Groups, []string{"eng"}) {
		t.Fatalf("login groups %v", tok.Claims.Groups)
	}
	idp.SetRefreshIDToken(false)
	ctx := context.Background()
	idp.SetGroups("ops")
	r, err := p.Refresh(ctx, tok.Refresh, "alice")
	if err != nil || !slices.Equal(r.Claims.Groups, []string{"ops"}) || r.Claims.Subject != "alice" {
		t.Fatalf("userinfo refresh: %v %v", r, err)
	}
	if _, err := p.Refresh(ctx, tok.Refresh, "bob"); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("userinfo of another subject: %v", err)
	}
	uiDown.Store(true)
	if _, err := p.Refresh(ctx, tok.Refresh, "alice"); !errors.Is(err, ErrRefresh) {
		t.Fatalf("userinfo down: %v", err)
	}
	uiDown.Store(false)
	idp.SetGroups()
	r, err = p.Refresh(ctx, tok.Refresh, "alice")
	if err != nil || r.Claims.Groups == nil || len(r.Claims.Groups) != 0 {
		t.Fatalf("userinfo without the claim: %v %#v", err, r)
	}
}

// Without a groups claim configured, a refresh only proves the person is
// still active: no groups (nil), no userinfo call.
func TestGRF_RefreshWithoutGroups(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p, err := DiscoverWith(context.Background(), idp.Client(), idp.URL(), "relnet", "secret", testRedirect, true, clk, Options{Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	pp := p.(*provider)
	tok := loginTokens(t, idp.Client(), pp)
	idp.SetRefreshIDToken(false)
	r, err := pp.Refresh(context.Background(), tok.Refresh, "alice")
	if err != nil || r.Claims.Groups != nil || r.Claims.Subject != "alice" {
		t.Fatalf("refresh without groups: %v %v", r, err)
	}
}
