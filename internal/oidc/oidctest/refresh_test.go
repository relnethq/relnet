package oidctest

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// tokenAnswer is a /token response (M6).
type tokenAnswer struct {
	Status       int
	IDToken      string `json:"id_token"`
	Refresh      string `json:"refresh_token"`
	Error        string `json:"error"`
	ErrorDetails string `json:"error_description"`
}

func postToken(t *testing.T, p *IdP, form url.Values) tokenAnswer {
	t.Helper()
	req, _ := http.NewRequest("POST", p.URL()+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(p.ClientID, p.ClientSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var a tokenAnswer
	_ = json.NewDecoder(resp.Body).Decode(&a)
	a.Status = resp.StatusCode
	return a
}

// loginScope signs in with scope and returns the /token answer.
func loginScope(t *testing.T, p *IdP, scope string) tokenAnswer {
	t.Helper()
	verifier := "verifier-verifier-verifier-verifier-verifier"
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {p.ClientID}, "redirect_uri": {"http://127.0.0.1:1/cb"},
		"scope": {scope}, "state": {"st"}, "nonce": {"n"},
		"code_challenge": {b64u.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(p.URL() + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return postToken(t, p, url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {"http://127.0.0.1:1/cb"}, "code_verifier": {verifier}})
}

func refresh(t *testing.T, p *IdP, rt string) tokenAnswer {
	t.Helper()
	return postToken(t, p, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
}

// M6: refresh tokens only with offline_access; a refresh answers the
// user's current groups with an id_token without nonce; no groups = no
// claim (SP9, Keycloak); rotation invalidates the old token.
func TestRefresh(t *testing.T) {
	p := New()
	defer p.Close()
	p.SetUser("alice@example.com", "alice", true, "dba")
	if a := loginScope(t, p, "openid email profile"); a.Status != 200 || a.Refresh != "" {
		t.Fatalf("without offline_access: %+v", a)
	}
	a := loginScope(t, p, "openid email profile offline_access")
	if a.Status != 200 || a.Refresh == "" {
		t.Fatalf("with offline_access: %+v", a)
	}
	_, c, err := check(t, p, a.IDToken)
	if err != nil || c["nonce"] != "n" {
		t.Fatalf("login id_token %v %v", c, err)
	}

	p.SetGroups("dba", "ops")
	r := refresh(t, p, a.Refresh)
	if r.Status != 200 || r.Refresh != "" {
		t.Fatalf("refresh: %+v", r)
	}
	_, c, err = check(t, p, r.IDToken)
	if err != nil || c["sub"] != "alice" || c["aud"] != p.ClientID {
		t.Fatalf("refresh id_token %v %v", c, err)
	}
	if _, ok := c["nonce"]; ok {
		t.Fatal("refresh id_token has a nonce")
	}
	if g, _ := c["groups"].([]any); len(g) != 2 {
		t.Fatalf("groups %v", c["groups"])
	}

	p.SetGroups()
	_, c, _ = check(t, p, refresh(t, p, a.Refresh).IDToken)
	if _, ok := c["groups"]; ok {
		t.Fatalf("groups claim present without groups: %v", c["groups"])
	}

	p.SetRefreshIDToken(false)
	if r := refresh(t, p, a.Refresh); r.Status != 200 || r.IDToken != "" {
		t.Fatalf("without id_token: %+v", r)
	}
	p.SetRefreshIDToken(true)

	p.SetRefreshRotation(true)
	r = refresh(t, p, a.Refresh)
	if r.Status != 200 || r.Refresh == "" || r.Refresh == a.Refresh {
		t.Fatalf("rotation: %+v", r)
	}
	if old := refresh(t, p, a.Refresh); old.Status != 400 || old.Error != "invalid_grant" {
		t.Fatalf("old token after rotation: %+v", old)
	}
	if p.RefreshRequests() != 5 {
		t.Fatalf("refresh requests %d", p.RefreshRequests())
	}
}

// M6: invalid_grant (disabled, revoked, garbage) and temporary failures.
func TestRefreshFailures(t *testing.T) {
	p := New()
	defer p.Close()
	rt := loginScope(t, p, "openid offline_access").Refresh

	p.SetRefreshFailure(http.StatusServiceUnavailable)
	if r := refresh(t, p, rt); r.Status != 503 || r.Error == "invalid_grant" {
		t.Fatalf("5xx: %+v", r)
	}
	p.SetRefreshFailure(0)

	p.DisableUser("alice")
	if r := refresh(t, p, rt); r.Status != 400 || r.Error != "invalid_grant" || r.ErrorDetails != "User disabled" {
		t.Fatalf("disabled: %+v", r)
	}
	p.EnableUser("alice")
	if r := refresh(t, p, rt); r.Status != 200 {
		t.Fatalf("enabled again: %+v", r)
	}

	p.RevokeRefresh("alice")
	if r := refresh(t, p, rt); r.Status != 400 || r.Error != "invalid_grant" {
		t.Fatalf("revoked: %+v", r)
	}
	if r := refresh(t, p, "garbage"); r.Status != 400 || r.Error != "invalid_grant" {
		t.Fatalf("garbage: %+v", r)
	}
}
