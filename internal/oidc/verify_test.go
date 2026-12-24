package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/oidc/oidctest"
)

// S1: the stdlib verifier against the RFC vectors (SP5) and against the
// fake provider with every attack knob.

func keySet(t *testing.T, jwks ...string) []verifyKey {
	t.Helper()
	keys, err := parseKeySet([]byte(`{"keys":[` + strings.Join(jwks, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func checkJWS(token string, keys []verifyKey) ([]byte, error) {
	h, err := parseJWSHeader(token)
	if err != nil {
		return nil, err
	}
	return verifyJWS(token, h, keys)
}

func TestVerifyRFCVectors(t *testing.T) {
	all := keySet(t, rfcRSA, rfcEC, rfcEd25519)
	want := `{"iss":"joe",` + "\r\n" + ` "exp":1300819380,` + "\r\n" + ` "http://example.com/is_root":true}`
	for name, tc := range map[string]struct{ token, want string }{
		"RS256 (RFC 7515 A.2)": {rfcRS256, want},
		"ES256 (RFC 7515 A.3)": {rfcES256, want},
		"EdDSA (RFC 8037 A.4)": {rfcEdDSA, "Example of Ed25519 signing"},
	} {
		got, err := checkJWS(tc.token, all)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if _, err := checkJWS(rfcRS256, keySet(t, rfcEC, rfcEd25519)); err == nil {
		t.Error("RS256 verified without an RSA key")
	}
	if _, err := checkJWS(rfcES256, keySet(t, rfcRSA)); err == nil {
		t.Error("ES256 verified with an RSA key")
	}
	if _, err := checkJWS(rfcEdDSA, keySet(t, rfcRSA, rfcEC)); err == nil {
		t.Error("EdDSA verified without an Ed25519 key")
	}
	// RFC 7517 A.1: the enc key is skipped, the RS256 key kept.
	keys, err := parseKeySet([]byte(rfcJWKS))
	if err != nil || len(keys) != 1 || keys[0].kid != "2011-04-29" || keys[0].alg != algRS256 {
		t.Fatalf("RFC 7517 A.1: %+v %v", keys, err)
	}
}

func TestVerifyJWSAttacks(t *testing.T) {
	idp, _ := rsa.GenerateKey(rand.Reader, 2048)
	evil, _ := rsa.GenerateKey(rand.Reader, 2048)
	keys := keySet(t, rsaJWK("k1", &idp.PublicKey))
	payload := `{"iss":"https://idp.example","sub":"1","aud":"relnet"}`
	good := signRS256(t, idp, `{"alg":"RS256","kid":"k1"}`, payload)
	if _, err := checkJWS(good, keys); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	none := func(h string) string {
		return b64url.EncodeToString([]byte(h)) + "." + b64url.EncodeToString([]byte(payload)) + "."
	}
	for name, token := range map[string]string{
		"alg none":            none(`{"alg":"none","kid":"k1"}`),
		"alg None":            none(`{"alg":"None"}`),
		"HS256":               none(`{"alg":"HS256","kid":"k1"}`) + "c2ln",
		"crit":                signRS256(t, idp, `{"alg":"RS256","kid":"k1","crit":["exp"],"exp":1}`, payload),
		"b64 false":           signRS256(t, idp, `{"alg":"RS256","kid":"k1","b64":false}`, payload),
		"jwk in header":       signRS256(t, evil, `{"alg":"RS256","kid":"k1","jwk":`+rsaJWK("k1", &evil.PublicKey)+`}`, payload),
		"jwk in header, own":  signRS256(t, idp, `{"alg":"RS256","kid":"k1","jwk":`+rsaJWK("k1", &idp.PublicKey)+`}`, payload),
		"jku":                 signRS256(t, idp, `{"alg":"RS256","kid":"k1","jku":"https://evil.example/"}`, payload),
		"x5u":                 signRS256(t, idp, `{"alg":"RS256","kid":"k1","x5u":"https://evil.example/"}`, payload),
		"x5c":                 signRS256(t, idp, `{"alg":"RS256","kid":"k1","x5c":["MIIB"]}`, payload),
		"other key same kid":  signRS256(t, evil, `{"alg":"RS256","kid":"k1"}`, payload),
		"ES256 header on RSA": signRS256(t, idp, `{"alg":"ES256","kid":"k1"}`, payload),
		"truncated signature": parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-8],
		"empty signature":     parts[0] + "." + parts[1] + ".",
		"padded signature":    parts[0] + "." + parts[1] + "." + parts[2] + "==",
		"tampered payload":    parts[0] + "." + b64url.EncodeToString([]byte(`{"sub":"2"}`)) + "." + parts[2],
		"four parts":          good + ".x",
		"two parts":           parts[0] + "." + parts[1],
		"header not JSON":     b64url.EncodeToString([]byte("nope")) + "." + parts[1] + "." + parts[2],
	} {
		if _, err := checkJWS(token, keys); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: %v does not wrap ErrInvalidToken", name, err)
		}
	}
}

func TestParseKeySet(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := parseKeySet([]byte(`{"keys":[` + rsaJWK("s", &small.PublicKey) + `]}`)); err == nil {
		t.Error("1024-bit RSA key accepted")
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	j := rsaJWK("k", &k.PublicKey)
	for name, tc := range map[string]struct {
		jwk  string
		keep bool
	}{
		"plain":             {j, true},
		"use sig":           {strings.Replace(j, `{"kty"`, `{"use":"sig","kty"`, 1), true},
		"use enc":           {strings.Replace(j, `{"kty"`, `{"use":"enc","kty"`, 1), false},
		"key_ops verify":    {strings.Replace(j, `{"kty"`, `{"key_ops":["verify"],"kty"`, 1), true},
		"key_ops encrypt":   {strings.Replace(j, `{"kty"`, `{"key_ops":["encrypt"],"kty"`, 1), false},
		"alg RS256":         {strings.Replace(j, `{"kty"`, `{"alg":"RS256","kty"`, 1), true},
		"alg PS256 (other)": {strings.Replace(j, `{"kty"`, `{"alg":"PS256","kty"`, 1), false},
		"symmetric":         {`{"kty":"oct","k":"c2VjcmV0"}`, false},
		"EC P-384":          {`{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}`, false},
		"OKP X25519":        {`{"kty":"OKP","crv":"X25519","x":"AA"}`, false},
	} {
		keys, err := parseKeySet([]byte(`{"keys":[` + tc.jwk + `]}`))
		if err != nil || (len(keys) == 1) != tc.keep {
			t.Errorf("%s: kept %d, err %v", name, len(keys), err)
		}
	}
	// A P-256 point off the curve is an error, not a usable key.
	if _, err := parseKeySet([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"` + b64url.EncodeToString(make([]byte, 32)) + `","y":"` + b64url.EncodeToString(make([]byte, 32)) + `"}]}`)); err == nil {
		t.Error("point off the curve accepted")
	}
}

// ---- against oidctest ----

// login runs the code flow against the fake provider as a browser would
// and exchanges the code.
func login(t *testing.T, idp *oidctest.IdP, p Provider) (*Claims, error) {
	t.Helper()
	verifier, challenge := NewPKCE()
	state, nonce := RandomString(16), RandomString(16)
	hc := idp.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(p.AuthURL(state, nonce, challenge))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("state") != state || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return p.Exchange(context.Background(), loc.Query().Get("code"), verifier, nonce)
}

const testRedirect = "https://relnet.example/v1/auth/oidc/callback"

func discoverFake(t *testing.T, idp *oidctest.IdP, clk *fake.Clock) Provider {
	t.Helper()
	p, err := Discover(context.Background(), idp.Client(), idp.URL(), "relnet", "secret", testRedirect, true, clk)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func newFakeIdP(t *testing.T) (*oidctest.IdP, *fake.Clock) {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	clk := fake.New(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	idp.SetClock(clk)
	return idp, clk
}

func TestExchangeEveryAlgorithm(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverFake(t, idp, clk)
	for _, alg := range []string{oidctest.RS256, oidctest.ES256, oidctest.EdDSA} {
		idp.SetAlg(alg)
		idp.SetUser("Alice@Example.COM", "sub-1", true)
		c, err := login(t, idp, p)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if c.Issuer != idp.URL() || c.Subject != "sub-1" || c.Email != "alice@example.com" || !c.EmailVerified {
			t.Fatalf("%s: claims %+v", alg, c)
		}
	}
	idp.SetUser("bob@example.com", "sub-2", false)
	if c, err := login(t, idp, p); err != nil || c.EmailVerified {
		t.Fatalf("unverified email: %+v %v", c, err)
	}
	q := idp.AuthRequests()[0]
	if q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid email profile" ||
		q.Get("redirect_uri") != testRedirect || q.Get("client_id") != "relnet" || q.Get("nonce") == "" {
		t.Fatalf("authorize request %v", q)
	}
}

func TestExchangeAttacks(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverFake(t, idp, clk)
	for _, tc := range []struct {
		name   string
		attack oidctest.Attack
	}{
		{"bad signature", oidctest.BadSignature},
		{"alg none", oidctest.AlgNone},
		{"HS256 confusion", oidctest.HS256Confusion},
		{"foreign audience", oidctest.ForeignAudience},
		{"foreign issuer", oidctest.ForeignIssuer},
		{"expired", oidctest.Expired},
		{"not yet valid", oidctest.NotYetValid},
		{"bad nonce", oidctest.BadNonce},
		{"unknown kid", oidctest.UnknownKid},
		{"embedded jwk", oidctest.EmbeddedJWK},
		{"several audiences without azp", oidctest.MultipleAudNoAzp},
	} {
		for _, alg := range []string{oidctest.RS256, oidctest.ES256, oidctest.EdDSA} {
			t.Run(tc.name+"/"+alg, func(t *testing.T) {
				idp.SetAttack(oidctest.None)
				clk.Advance(jwksRefreshEvery) // an unknown kid may refresh
				idp.SetAlg(alg)
				idp.SetAttack(tc.attack)
				if c, err := login(t, idp, p); err == nil {
					t.Fatalf("accepted: %+v", c)
				} else if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("%v does not wrap ErrInvalidToken", err)
				}
			})
		}
	}
}

func TestExchangeClockSkew(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverFake(t, idp, clk).(*provider)
	issue := func() string {
		return idp.IDToken(oidctest.User{Email: "a@x.com", Subject: "a", EmailVerified: true}, "n")
	}
	ctx := context.Background()

	tok := issue() // exp = now + 10 min
	clk.Advance(10*time.Minute + 59*time.Second)
	if _, err := p.verifyIDToken(ctx, tok, "n"); err != nil {
		t.Fatalf("within the skew after exp: %v", err)
	}
	clk.Advance(2 * time.Second)
	if _, err := p.verifyIDToken(ctx, tok, "n"); err == nil {
		t.Fatal("accepted past exp + skew")
	}

	idp.SetClock(fake.New(clk.Now().Add(59 * time.Second))) // nbf/iat 59 s ahead
	if _, err := p.verifyIDToken(ctx, issue(), "n"); err != nil {
		t.Fatalf("nbf within skew: %v", err)
	}
	idp.SetClock(fake.New(clk.Now().Add(61 * time.Second)))
	if _, err := p.verifyIDToken(ctx, issue(), "n"); err == nil {
		t.Fatal("accepted nbf/iat beyond the skew")
	}
	idp.SetClock(clk)
	if _, err := p.verifyIDToken(ctx, issue(), ""); err == nil {
		t.Fatal("accepted an empty expected nonce")
	}
	if _, err := p.verifyIDToken(ctx, issue(), "other"); err == nil {
		t.Fatal("accepted another nonce")
	}
}

func TestExchangeKeyRotation(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverFake(t, idp, clk)
	if _, err := login(t, idp, p); err != nil {
		t.Fatal(err)
	}
	// A new kid refreshes the JWKS, at most once a minute.
	idp.RotateKeys()
	if _, err := login(t, idp, p); err == nil {
		t.Fatal("refreshed the JWKS twice within a minute")
	}
	clk.Advance(jwksRefreshEvery)
	if _, err := login(t, idp, p); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	// JWKS down: a token with a new kid cannot be verified (the old keys
	// stay for tokens they signed).
	idp.RotateKeys()
	clk.Advance(jwksRefreshEvery)
	idp.SetAttack(oidctest.JWKSDown)
	if _, err := login(t, idp, p); err == nil {
		t.Fatal("verified with the JWKS down")
	}
	idp.SetAttack(oidctest.None)
	clk.Advance(jwksRefreshEvery)
	if _, err := login(t, idp, p); err != nil {
		t.Fatalf("JWKS back: %v", err)
	}
}

func TestExchangeRefusesBadCodes(t *testing.T) {
	idp, clk := newFakeIdP(t)
	p := discoverFake(t, idp, clk)
	hc := idp.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	verifier, challenge := NewPKCE()
	resp, err := hc.Get(p.AuthURL("s", "n", challenge))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	ctx := context.Background()
	other, _ := NewPKCE()
	if _, err := p.Exchange(ctx, code, other, "n"); err == nil || !errors.Is(err, ErrExchange) {
		t.Fatalf("wrong PKCE verifier: %v", err)
	}
	// The code was spent by the failed attempt (single use at the provider).
	if _, err := p.Exchange(ctx, code, verifier, "n"); err == nil {
		t.Fatal("code used twice")
	}
	if _, err := p.Exchange(ctx, "", verifier, "n"); err == nil {
		t.Fatal("empty code")
	}
}

func TestPKCE(t *testing.T) {
	v, c := NewPKCE()
	if len(v) != 43 || len(c) != 43 || !PKCEMatches(v, c) {
		t.Fatalf("%q %q", v, c)
	}
	// RFC 7636 B: dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk → E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM.
	if PKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal("RFC 7636 appendix B vector")
	}
	other, _ := NewPKCE()
	short := v[:42]
	for name, ver := range map[string]string{"other": other, "short": short, "empty": "", "long": strings.Repeat("a", 129)} {
		if PKCEMatches(ver, c) {
			t.Errorf("%s verifier matched", name)
		}
	}
	if PKCEMatches(strings.Repeat("a", 129), PKCEChallenge(strings.Repeat("a", 129))) {
		t.Error("129-character verifier accepted")
	}
}

// ---- discovery and crafted claims (a hand-made provider) ----

// craftIdP serves a discovery document and JWKS the test controls, and
// signs arbitrary claims with its RSA key.
type craftIdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey
	mu  sync.Mutex
	doc map[string]any
	// token endpoint: the id_token to return, and the last request
	token   string
	lastReq *http.Request
	form    url.Values
}

func newCraftIdP(t *testing.T) *craftIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := &craftIdP{t: t, key: key}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(c.doc)
		case "/jwks":
			fmt.Fprintf(w, `{"keys":[%s]}`, rsaJWK("k", &c.key.PublicKey))
		case "/token":
			_ = r.ParseForm()
			c.lastReq, c.form = r, r.PostForm
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": c.token, "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.srv.Close)
	iss := c.srv.URL
	c.doc = map[string]any{
		"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks",
	}
	return c
}

func (c *craftIdP) set(k string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v == nil {
		delete(c.doc, k)
		return
	}
	c.doc[k] = v
}

func (c *craftIdP) discover(clk *fake.Clock) (Provider, error) {
	return Discover(context.Background(), c.srv.Client(), c.srv.URL, "relnet", "s3cr:et", testRedirect, true, clk)
}

func (c *craftIdP) sign(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	in := b64url.EncodeToString([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64url.EncodeToString(b)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
	if err != nil {
		c.t.Fatal(err)
	}
	return in + "." + b64url.EncodeToString(sig)
}

func TestDiscover(t *testing.T) {
	clk := fake.New(time.Unix(1_800_000_000, 0))
	c := newCraftIdP(t)
	if _, err := c.discover(clk); err != nil {
		t.Fatalf("good document: %v", err)
	}
	ctx := context.Background()
	// http issuers: only loopback, only with insecure.
	if _, err := Discover(ctx, c.srv.Client(), c.srv.URL, "relnet", "s", testRedirect, false, clk); err == nil {
		t.Error("http issuer without insecure")
	}
	if _, err := Discover(ctx, nil, "http://idp.example", "relnet", "s", testRedirect, true, clk); err == nil {
		t.Error("http non-loopback issuer with insecure")
	}
	if _, err := Discover(ctx, c.srv.Client(), c.srv.URL, "", "s", testRedirect, true, clk); err == nil {
		t.Error("empty client ID")
	}
	for name, tc := range map[string]struct {
		k string
		v any
	}{
		"other issuer":            {"issuer", "https://evil.example"},
		"issuer with slash":       {"issuer", c.srv.URL + "/"},
		"http jwks off loopback":  {"jwks_uri", "http://evil.example/jwks"},
		"no jwks_uri":             {"jwks_uri", nil},
		"no token endpoint":       {"token_endpoint", nil},
		"plain PKCE only":         {"code_challenge_methods_supported", []string{"plain"}},
		"no usable client auth":   {"token_endpoint_auth_methods_supported", []string{"private_key_jwt"}},
		"jwks without good keys":  {"jwks_uri", c.srv.URL + "/nothing"},
		"authorize not absolute":  {"authorization_endpoint", "/authorize"},
		"token endpoint userinfo": {"token_endpoint", "http://u:p@127.0.0.1/token"},
	} {
		c2 := newCraftIdP(t)
		c2.set(tc.k, tc.v)
		if _, err := c2.discover(clk); err == nil {
			t.Errorf("%s: discovered", name)
		}
	}
}

func TestExchangeClientAuth(t *testing.T) {
	clk := fake.New(time.Unix(1_800_000_000, 0))
	for _, methods := range [][]string{nil, {"client_secret_basic", "client_secret_post"}, {"client_secret_post"}} {
		c := newCraftIdP(t)
		if methods != nil {
			c.set("token_endpoint_auth_methods_supported", methods)
		}
		p, err := c.discover(clk)
		if err != nil {
			t.Fatal(err)
		}
		now := clk.Now().Unix()
		c.token = c.sign(map[string]any{"iss": c.srv.URL, "sub": "s", "aud": "relnet", "exp": now + 60, "iat": now, "nonce": "n"})
		if _, err := p.Exchange(context.Background(), "code", strings.Repeat("v", 43), "n"); err != nil {
			t.Fatal(err)
		}
		id, secret, basic := c.lastReq.BasicAuth()
		post := len(methods) == 1
		switch {
		case post && (basic || c.form.Get("client_id") != "relnet" || c.form.Get("client_secret") != "s3cr:et"):
			t.Errorf("%v: want client_secret_post, got form %v", methods, c.form)
		case !post && (!basic || id != "relnet" || secret != url.QueryEscape("s3cr:et") || c.form.Has("client_secret")):
			t.Errorf("%v: want client_secret_basic, got %q %q", methods, id, secret)
		}
		if c.form.Get("code_verifier") != strings.Repeat("v", 43) || c.form.Get("redirect_uri") != testRedirect || c.form.Get("grant_type") != "authorization_code" {
			t.Errorf("token request %v", c.form)
		}
	}
}

func TestClaims(t *testing.T) {
	clk := fake.New(time.Unix(1_800_000_000, 0))
	c := newCraftIdP(t)
	p, err := c.discover(clk)
	if err != nil {
		t.Fatal(err)
	}
	pr := p.(*provider)
	now := clk.Now().Unix()
	base := func() map[string]any {
		return map[string]any{"iss": c.srv.URL, "sub": "s", "aud": "relnet", "exp": now + 60, "iat": now, "nonce": "n",
			"email": "Bob@X.com", "email_verified": true}
	}
	ok := func(name string, f func(m map[string]any)) *Claims {
		t.Helper()
		m := base()
		f(m)
		cl, err := pr.verifyIDToken(context.Background(), c.sign(m), "n")
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		return cl
	}
	bad := func(name string, f func(m map[string]any)) {
		t.Helper()
		m := base()
		f(m)
		if _, err := pr.verifyIDToken(context.Background(), c.sign(m), "n"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if cl := ok("base", func(map[string]any) {}); cl == nil || cl.Email != "bob@x.com" || !cl.EmailVerified {
		t.Fatalf("claims %+v", cl)
	}
	ok("aud array", func(m map[string]any) { m["aud"] = []string{"relnet"} })
	ok("several aud with azp", func(m map[string]any) { m["aud"] = []string{"relnet", "x"}; m["azp"] = "relnet" })
	ok("fractional exp", func(m map[string]any) { m["exp"] = float64(now) + 60.5 })
	if cl := ok("email_verified string", func(m map[string]any) { m["email_verified"] = "true" }); cl == nil || !cl.EmailVerified {
		t.Error("email_verified \"true\" not read")
	}
	if cl := ok("email_verified false", func(m map[string]any) { m["email_verified"] = false }); cl == nil || cl.EmailVerified {
		t.Error("email_verified false read as true")
	}
	if cl := ok("no email_verified", func(m map[string]any) { delete(m, "email_verified") }); cl == nil || cl.EmailVerified {
		t.Error("missing email_verified read as true")
	}
	bad("several aud, other azp", func(m map[string]any) { m["aud"] = []string{"relnet", "x"}; m["azp"] = "x" })
	bad("azp of another client", func(m map[string]any) { m["azp"] = "x" })
	bad("aud missing", func(m map[string]any) { delete(m, "aud") })
	bad("aud number", func(m map[string]any) { m["aud"] = 1 })
	bad("aud other", func(m map[string]any) { m["aud"] = "relnet2" })
	bad("iss other", func(m map[string]any) { m["iss"] = c.srv.URL + "/" })
	bad("sub missing", func(m map[string]any) { delete(m, "sub") })
	bad("exp missing", func(m map[string]any) { delete(m, "exp") })
	bad("exp string", func(m map[string]any) { m["exp"] = "soon" })
	bad("exp negative", func(m map[string]any) { m["exp"] = -1 })
	bad("iat missing", func(m map[string]any) { delete(m, "iat") })
	bad("nbf malformed", func(m map[string]any) { m["nbf"] = "x" })
	bad("nonce missing", func(m map[string]any) { delete(m, "nonce") })
	bad("not an object", func(m map[string]any) { clear(m); m["x"] = nil })
}

func TestExchangeTokenErrors(t *testing.T) {
	clk := fake.New(time.Unix(1_800_000_000, 0))
	c := newCraftIdP(t)
	p, err := c.discover(clk)
	if err != nil {
		t.Fatal(err)
	}
	c.token = "" // the provider answers without an id_token
	if _, err := p.Exchange(context.Background(), "code", strings.Repeat("v", 43), "n"); !errors.Is(err, ErrExchange) {
		t.Fatalf("no id_token: %v", err)
	}
	c.token = strings.Repeat("a", maxTokenBytes+1)
	if _, err := p.Exchange(context.Background(), "code", strings.Repeat("v", 43), "n"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("oversized id_token: %v", err)
	}
}
