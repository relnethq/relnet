package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
)

// login runs /authorize + /token like a relying party and returns the ID
// token (or the error the provider answered).
func login(t *testing.T, p *IdP, nonce string) (string, error) {
	t.Helper()
	id, _, err := loginTokens(t, p, nonce)
	return id, err
}

// loginTokens is login returning the access token too (M5: userinfo).
func loginTokens(t *testing.T, p *IdP, nonce string) (string, string, error) {
	t.Helper()
	verifier := "verifier-verifier-verifier-verifier-verifier"
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {p.ClientID}, "redirect_uri": {"http://127.0.0.1:1/cb"},
		"scope": {"openid email profile"}, "state": {"st"}, "nonce": {nonce},
		"code_challenge": {b64u.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(p.URL() + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("authorize: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if loc.Query().Get("state") != "st" || loc.Query().Get("error") != "" {
		return "", "", fmt.Errorf("authorize: %s", loc.RawQuery)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {"http://127.0.0.1:1/cb"}, "code_verifier": {verifier}}
	req, _ := http.NewRequest("POST", p.URL()+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(p.ClientID, p.ClientSecret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("token: %d %s", resp.StatusCode, body)
	}
	var tok struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	return tok.IDToken, tok.AccessToken, nil
}

// check verifies tok against the provider's JWKS (the key of the header's
// kid, algorithm implied by the key type) and returns header and claims.
func check(t *testing.T, p *IdP, tok string) (map[string]any, map[string]any, error) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("not a JWS")
	}
	var h, c map[string]any
	hb, _ := b64u.DecodeString(parts[0])
	cb, _ := b64u.DecodeString(parts[1])
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil {
		return nil, nil, errors.New("bad JSON")
	}
	resp, err := http.Get(p.URL() + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return h, c, fmt.Errorf("jwks: %d", resp.StatusCode)
	}
	var set struct{ Keys []map[string]string }
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	sig, _ := b64u.DecodeString(parts[2])
	in := []byte(parts[0] + "." + parts[1])
	sum := sha256.Sum256(in)
	for _, k := range set.Keys {
		if k["kid"] != h["kid"] {
			continue
		}
		d := func(s string) []byte { b, _ := b64u.DecodeString(s); return b }
		var ok bool
		switch k["kty"] {
		case "RSA":
			ok = h["alg"] == RS256 && rsa.VerifyPKCS1v15(&rsa.PublicKey{N: new(big.Int).SetBytes(d(k["n"])), E: 65537}, crypto.SHA256, sum[:], sig) == nil
		case "EC":
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, d(k["x"])...), d(k["y"])...))
			ok = err == nil && h["alg"] == ES256 && len(sig) == 64 &&
				ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		case "OKP":
			ok = h["alg"] == EdDSA && ed25519.Verify(d(k["x"]), in, sig)
		}
		if ok {
			return h, c, nil
		}
		return h, c, errors.New("bad signature")
	}
	return h, c, fmt.Errorf("unknown kid %v", h["kid"])
}

func TestDiscovery(t *testing.T) {
	p := New()
	defer p.Close()
	resp, err := http.Get(p.URL() + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	if d["issuer"] != p.URL() || d["jwks_uri"] != p.URL()+"/jwks" || d["token_endpoint"] != p.URL()+"/token" {
		t.Fatalf("discovery: %v", d)
	}
}

func TestLoginEveryAlgorithm(t *testing.T) {
	p := New()
	defer p.Close()
	clk := fake.New(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	p.SetClock(clk)
	p.SetUser("bob@example.com", "sub-bob", true)
	for _, alg := range []string{RS256, ES256, EdDSA} {
		p.SetAlg(alg)
		tok, err := login(t, p, "n-"+alg)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		h, c, err := check(t, p, tok)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if h["alg"] != alg || c["iss"] != p.URL() || c["aud"] != "relnet" || c["sub"] != "sub-bob" ||
			c["email"] != "bob@example.com" || c["email_verified"] != true || c["nonce"] != "n-"+alg ||
			c["exp"].(float64) != float64(clk.Now().Add(10*time.Minute).Unix()) {
			t.Fatalf("%s: %v %v", alg, h, c)
		}
	}
	if p.TokenRequests() != 3 || len(p.AuthRequests()) != 3 {
		t.Fatalf("counters %d %d", p.TokenRequests(), len(p.AuthRequests()))
	}
}

func TestTokenEndpointChecks(t *testing.T) {
	p := New()
	defer p.Close()
	post := func(form url.Values, user, pass string) int {
		req, _ := http.NewRequest("POST", p.URL()+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := post(url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}, "relnet", "wrong"); s != 401 {
		t.Fatalf("bad secret: %d", s)
	}
	if s := post(url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {"relnet"}, "client_secret": {"secret"}}, "", ""); s != 400 {
		t.Fatalf("unknown code: %d", s)
	}
	// A wrong PKCE verifier: invalid_grant, and the code is burnt.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q := url.Values{"response_type": {"code"}, "client_id": {"relnet"}, "redirect_uri": {"http://127.0.0.1:1/cb"},
		"scope": {"openid"}, "state": {"s"}, "nonce": {"n"}, "code_challenge": {"abc"}, "code_challenge_method": {"S256"}}
	resp, err := hc.Get(p.URL() + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"http://127.0.0.1:1/cb"}, "code_verifier": {"nope"}}
	if s := post(form, "relnet", "secret"); s != 400 {
		t.Fatalf("bad verifier: %d", s)
	}
	// /authorize without PKCE is refused (error in the redirect).
	q.Del("code_challenge")
	resp, _ = hc.Get(p.URL() + "/authorize?" + q.Encode())
	resp.Body.Close()
	if loc, _ := url.Parse(resp.Header.Get("Location")); loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("no PKCE: %s", resp.Header.Get("Location"))
	}
}

func TestAttacks(t *testing.T) {
	p := New()
	defer p.Close()
	clk := fake.New(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	p.SetClock(clk)
	now := float64(clk.Now().Unix())
	cases := []struct {
		a    Attack
		want func(h, c map[string]any, verr error) bool
	}{
		{BadSignature, func(h, c map[string]any, e error) bool { return e != nil && e.Error() == "bad signature" }},
		{AlgNone, func(h, c map[string]any, e error) bool { return h["alg"] == "none" && e != nil }},
		{HS256Confusion, func(h, c map[string]any, e error) bool { return h["alg"] == "HS256" && e != nil }},
		{ForeignAudience, func(h, c map[string]any, e error) bool { return e == nil && c["aud"] == "someone-else" }},
		{ForeignIssuer, func(h, c map[string]any, e error) bool { return e == nil && c["iss"] == "https://evil.example" }},
		{Expired, func(h, c map[string]any, e error) bool { return e == nil && c["exp"].(float64) == now-120 }},
		{NotYetValid, func(h, c map[string]any, e error) bool { return e == nil && c["nbf"].(float64) == now+120 }},
		{BadNonce, func(h, c map[string]any, e error) bool { return e == nil && c["nonce"] == "not-n" }},
		{UnknownKid, func(h, c map[string]any, e error) bool { return h["kid"] == "unknown" && e != nil }},
		{EmbeddedJWK, func(h, c map[string]any, e error) bool { return h["jwk"] != nil && e != nil }},
		{MultipleAudNoAzp, func(h, c map[string]any, e error) bool {
			_, many := c["aud"].([]any)
			return e == nil && many && c["azp"] == nil
		}},
	}
	for _, tc := range cases {
		p.SetAttack(tc.a)
		tok, err := login(t, p, "n")
		if err != nil {
			t.Fatalf("attack %d: %v", tc.a, err)
		}
		h, c, verr := check(t, p, tok)
		if !tc.want(h, c, verr) {
			t.Errorf("attack %d: header %v claims %v verify %v", tc.a, h, c, verr)
		}
	}
	p.SetAttack(JWKSDown)
	tok, _ := login(t, p, "n")
	if _, _, err := check(t, p, tok); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("JWKS down: %v", err)
	}
	p.SetAttack(None)
	p.SetUser("eve@example.com", "eve", false)
	tok, _ = login(t, p, "n")
	if _, c, err := check(t, p, tok); err != nil || c["email_verified"] != false {
		t.Fatalf("unverified: %v %v", c, err)
	}
}

func TestRotateKeys(t *testing.T) {
	p := New()
	defer p.Close()
	old, err := login(t, p, "n")
	if err != nil {
		t.Fatal(err)
	}
	kid := p.Kid(RS256)
	p.RotateKeys()
	if p.Kid(RS256) == kid {
		t.Fatal("kid did not change")
	}
	if _, _, err := check(t, p, old); err == nil {
		t.Fatal("token signed with a rotated-out key still verifies")
	}
	tok, _ := login(t, p, "n")
	if _, _, err := check(t, p, tok); err != nil {
		t.Fatalf("new key: %v", err)
	}
}

func TestRedirectURIAllowlist(t *testing.T) {
	p := New()
	defer p.Close()
	p.SetRedirectURIs("http://127.0.0.1:7070/v1/auth/oidc/callback")
	resp, err := http.Get(p.URL() + "/authorize?redirect_uri=" + url.QueryEscape("https://evil.example/cb"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("foreign redirect_uri: %d", resp.StatusCode)
	}
}

// M5: groups in the id_token (default), in userinfo only, malformed, or as
// an Entra overage; none = no claim.
func TestGroups(t *testing.T) {
	p := New()
	defer p.Close()
	userinfo := func(access string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest("GET", p.URL()+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+access)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&m) != nil {
			t.Fatalf("userinfo: %d", resp.StatusCode)
		}
		return m
	}
	claims := func() (map[string]any, map[string]any) {
		t.Helper()
		id, access, err := loginTokens(t, p, "n")
		if err != nil {
			t.Fatal(err)
		}
		_, c, err := check(t, p, id)
		if err != nil {
			t.Fatal(err)
		}
		return c, userinfo(access)
	}
	if c, u := claims(); c["groups"] != nil || u["groups"] != nil {
		t.Fatalf("groups without SetUser groups: %v %v", c["groups"], u["groups"])
	}
	p.SetUser("bob@example.com", "bob", true, "dba-team", "/eng/ops")
	if c, u := claims(); fmt.Sprint(c["groups"]) != "[dba-team /eng/ops]" || u["groups"] != nil || u["email"] != "bob@example.com" {
		t.Fatalf("id_token groups: %v, userinfo %v", c["groups"], u)
	}
	p.SetGroupsClaim("roles", GroupsInUserinfo)
	if c, u := claims(); c["roles"] != nil || fmt.Sprint(u["roles"]) != "[dba-team /eng/ops]" {
		t.Fatalf("userinfo groups: %v / %v", c["roles"], u["roles"])
	}
	p.SetGroupsClaim("groups", GroupsMalformed)
	if c, _ := claims(); c["groups"] != "dba-team,/eng/ops" {
		t.Fatalf("malformed: %#v", c["groups"])
	}
	p.SetGroupsClaim("groups", GroupsOverage)
	if c, _ := claims(); c["groups"] != nil || c["_claim_names"] == nil {
		t.Fatalf("overage: %v", c)
	}
	p.SetGroupsClaim("groups", GroupsInIDToken)
	p.SetGroups()
	if c, _ := claims(); c["groups"] != nil {
		t.Fatalf("SetGroups() kept %v", c["groups"])
	}
	req, _ := http.NewRequest("GET", p.URL()+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer forged")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 401 {
		t.Fatalf("forged access token: %v %v", resp, err)
	}
}
