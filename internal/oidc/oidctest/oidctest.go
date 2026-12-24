// Package oidctest is a complete fake OpenID Connect provider for tests of
// relnet's SSO (stream S) and the M4 e2e/demo: discovery, a rotatable JWKS,
// an /authorize endpoint that signs in at once as the configured user, and
// a /token endpoint that checks the client secret and PKCE (S256) and
// returns a signed ID token (RS256, ES256 or EdDSA). Knobs reproduce the
// attacks the verifier must refuse (Attack).
//
// Frozen in M4 F0 (only the integrator changes it). Test-only: never
// import it from non-test code (the demo runs it through ./cmd).
//
// M6 F0 (docs/PROTOCOL-M6.md "Refresco de grupos", SP9): refresh tokens.
// A code exchange whose authorization asked for "offline_access" also
// returns a refresh_token; grant_type=refresh_token answers with the
// user's CURRENT state (SetUser/SetGroups of the same subject apply), an
// id_token without nonce (SetRefreshIDToken) and, with SetRefreshRotation,
// a new refresh token that invalidates the old one. As Keycloak (SP9), a
// user without groups gets no groups claim at all. DisableUser and
// RevokeRefresh make refreshes fail with invalid_grant; SetRefreshFailure
// makes them fail with an HTTP status (5xx, 429: temporary errors).
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"relnet/internal/clock"
)

// Signing algorithms (one key of each kind is always published).
const (
	RS256 = "RS256"
	ES256 = "ES256"
	EdDSA = "EdDSA"
)

// Attack makes the provider misbehave in one way.
type Attack int

const (
	None             Attack = iota
	BadSignature            // a byte of the signature flipped
	AlgNone                 // {"alg":"none"} and no signature
	HS256Confusion          // HS256 signed with the RSA public key (PEM) as secret
	ForeignAudience         // aud is another client
	ForeignIssuer           // iss is another provider
	Expired                 // exp two minutes in the past (beyond the 60 s skew)
	NotYetValid             // nbf and iat two minutes in the future
	BadNonce                // nonce is not the one of the request
	UnknownKid              // kid not in the JWKS
	EmbeddedJWK             // signed by an attacker key carried in the header (jwk)
	JWKSDown                // the JWKS endpoint answers 503
	MultipleAudNoAzp        // aud has the client and another one, without azp
)

// User is who /authorize signs in as. Groups (M5) go in the groups claim
// (see SetGroupsClaim); nil = no claim at all.
type User struct {
	Email, Subject, Name string
	EmailVerified        bool
	Groups               []string
}

// Where the groups claim goes (SetGroupsClaim, M5 F0; SP10: Authentik and
// some Okta flows only put it in userinfo).
const (
	GroupsInIDToken  = "id_token" // default
	GroupsInUserinfo = "userinfo"
	GroupsMalformed  = "malformed" // id_token, as a string instead of a list
	GroupsOverage    = "overage"   // id_token without groups, with Entra's _claim_names/_claim_sources
)

// IdP is the fake provider. Create it with New (httptest server) or
// NewHandler (serve it yourself), then configure it with the setters; all
// of them are safe to call concurrently with requests.
type IdP struct {
	ClientID, ClientSecret string

	srv *httptest.Server

	mu       sync.Mutex
	issuer   string
	clk      clock.Clock
	user     User
	alg      string
	attack   Attack
	keys     []*signer // current keys, one per algorithm
	gen      int       // kid generation
	codes    map[string]*grant
	redirect []string // allowed redirect URIs (empty = any)
	authReqs []url.Values
	tokens   int
	// M5: the groups claim's name and placement, and the users of the
	// access tokens issued (userinfo).
	groupsClaim string
	groupsIn    string
	access      map[string]User
	// M6: refresh tokens → subject; the directory of users by subject
	// (what a refresh answers); disabled subjects; refresh knobs.
	refresh       map[string]string
	directory     map[string]User
	disabled      map[string]bool
	rotate        bool
	noRefreshID   bool
	refreshStatus int
	refreshCode   string
	refreshes     int
}

type signer struct {
	kid string
	alg string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

type grant struct {
	user                   User
	nonce, challenge, redi string
	issued                 time.Time
	offline                bool // M6: the authorization asked for offline_access
}

// New starts the provider on an httptest server (issuer = its URL) with
// client "relnet"/"secret", user alice@example.com (verified, sub "alice")
// and RS256. Close it at the end.
func New() *IdP {
	p := NewHandler("")
	p.srv = httptest.NewServer(p)
	p.issuer = p.srv.URL
	return p
}

// NewHandler returns the provider without a server; issuer is the URL it
// will be reached at (set it later with SetIssuer if unknown yet).
func NewHandler(issuer string) *IdP {
	p := &IdP{
		ClientID:     "relnet",
		ClientSecret: "secret",
		issuer:       strings.TrimSuffix(issuer, "/"),
		clk:          clock.Real(),
		user:         User{Email: "alice@example.com", Subject: "alice", Name: "Alice", EmailVerified: true},
		alg:          RS256,
		codes:        map[string]*grant{},
		groupsClaim:  "groups",
		groupsIn:     GroupsInIDToken,
		access:       map[string]User{},
		refresh:      map[string]string{},
		directory:    map[string]User{},
		disabled:     map[string]bool{},
	}
	p.directory[p.user.Subject] = p.user
	p.rotateLocked()
	return p
}

// URL is the issuer.
func (p *IdP) URL() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.issuer
}

// SetIssuer changes the issuer (NewHandler users, once listening).
func (p *IdP) SetIssuer(issuer string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.issuer = strings.TrimSuffix(issuer, "/")
}

// Close stops the httptest server (New only).
func (p *IdP) Close() {
	if p.srv != nil {
		p.srv.Close()
	}
}

// Client is an HTTP client for the provider's server (New only).
func (p *IdP) Client() *http.Client { return p.srv.Client() }

// SetClock sets the clock of iat/nbf/exp (default real time).
func (p *IdP) SetClock(c clock.Clock) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clk = c
}

// SetUser sets who signs in from now on, with the provider groups given (M5;
// none = no groups claim).
func (p *IdP) SetUser(email, sub string, verified bool, groups ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user = User{Email: email, Subject: sub, Name: strings.Split(email, "@")[0], EmailVerified: verified, Groups: groups}
	p.directory[sub] = p.user
}

// SetGroups changes the groups of the user who signs in from now on (M5;
// none = no groups claim; the demo's "removed from the group").
func (p *IdP) SetGroups(groups ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user.Groups = groups
	p.directory[p.user.Subject] = p.user
}

// SetGroupsClaim sets the groups claim's name (default "groups") and where
// it goes: GroupsInIDToken (default), GroupsInUserinfo, GroupsMalformed or
// GroupsOverage (M5).
func (p *IdP) SetGroupsClaim(name, where string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.groupsClaim, p.groupsIn = name, where
}

// SetAlg picks the signing algorithm (RS256, ES256, EdDSA).
func (p *IdP) SetAlg(alg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.alg = alg
}

// SetAttack sets the misbehaviour of the next tokens (None restores).
func (p *IdP) SetAttack(a Attack) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attack = a
}

// SetRedirectURIs restricts the redirect URIs /authorize accepts (none =
// any).
func (p *IdP) SetRedirectURIs(uris ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.redirect = uris
}

// RotateKeys replaces every signing key with new ones (new kids); the old
// ones leave the JWKS at once.
func (p *IdP) RotateKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rotateLocked()
}

// Kid is the kid of the current key of alg.
func (p *IdP) Kid(alg string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keyLocked(alg).kid
}

// AuthRequests returns the query of every /authorize request so far.
func (p *IdP) AuthRequests() []url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]url.Values(nil), p.authReqs...)
}

// TokenRequests counts successful /token exchanges.
func (p *IdP) TokenRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokens
}

func (p *IdP) rotateLocked() {
	p.gen++
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	e, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	_, d, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	p.keys = []*signer{
		{kid: fmt.Sprintf("rsa-%d", p.gen), alg: RS256, rsa: r},
		{kid: fmt.Sprintf("ec-%d", p.gen), alg: ES256, ec: e},
		{kid: fmt.Sprintf("ed-%d", p.gen), alg: EdDSA, ed: d},
	}
}

func (p *IdP) keyLocked(alg string) *signer {
	for _, k := range p.keys {
		if k.alg == alg {
			return k
		}
	}
	panic("oidctest: unknown algorithm " + alg)
}

var b64u = base64.RawURLEncoding

// ServeHTTP serves discovery, /jwks, /authorize and /token.
func (p *IdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/.well-known/openid-configuration":
		p.discovery(w)
	case r.Method == http.MethodGet && r.URL.Path == "/jwks":
		p.jwks(w)
	case r.Method == http.MethodGet && r.URL.Path == "/authorize":
		p.authorize(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/token":
		p.token(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/userinfo":
		p.userinfo(w, r)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *IdP) discovery(w http.ResponseWriter) {
	iss := p.URL()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"jwks_uri":                              iss + "/jwks",
		"userinfo_endpoint":                     iss + "/userinfo",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{RS256, ES256, EdDSA},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"scopes_supported":                      []string{"openid", "email", "profile", "groups", "offline_access"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"claims_supported":                      []string{"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "email", "email_verified", "name", "azp", "groups"},
	})
}

// JWKS returns the current JWK Set document.
func (p *IdP) JWKS() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	var keys []map[string]string
	for _, k := range p.keys {
		j := map[string]string{"kid": k.kid, "alg": k.alg, "use": "sig"}
		switch {
		case k.rsa != nil:
			j["kty"], j["n"], j["e"] = "RSA", b64u.EncodeToString(k.rsa.N.Bytes()), b64u.EncodeToString(big.NewInt(int64(k.rsa.E)).Bytes())
		case k.ec != nil:
			raw, _ := k.ec.PublicKey.Bytes() // 0x04 || X || Y
			j["kty"], j["crv"], j["x"], j["y"] = "EC", "P-256", b64u.EncodeToString(raw[1:33]), b64u.EncodeToString(raw[33:])
		default:
			j["kty"], j["crv"], j["x"] = "OKP", "Ed25519", b64u.EncodeToString(k.ed.Public().(ed25519.PublicKey))
		}
		keys = append(keys, j)
	}
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

func (p *IdP) jwks(w http.ResponseWriter) {
	p.mu.Lock()
	down := p.attack == JWKSDown
	p.mu.Unlock()
	if down {
		http.Error(w, "jwks unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(p.JWKS())
}

// authorize signs in at once as the configured user and redirects to
// redirect_uri with code and state (OAuth errors also go there).
func (p *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	p.authReqs = append(p.authReqs, q)
	allowed := len(p.redirect) == 0
	for _, u := range p.redirect {
		allowed = allowed || u == q.Get("redirect_uri")
	}
	p.mu.Unlock()
	redi, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redi.Scheme == "" || !allowed {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	fail := func(code string) {
		v := redi.Query()
		v.Set("error", code)
		v.Set("state", q.Get("state"))
		redi.RawQuery = v.Encode()
		http.Redirect(w, r, redi.String(), http.StatusFound)
	}
	switch {
	case q.Get("client_id") != p.ClientID:
		fail("unauthorized_client")
		return
	case q.Get("response_type") != "code":
		fail("unsupported_response_type")
		return
	case !strings.Contains(" "+q.Get("scope")+" ", " openid "):
		fail("invalid_scope")
		return
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		fail("invalid_request")
		return
	}
	code := b64u.EncodeToString(randBytes(24))
	p.mu.Lock()
	p.codes[code] = &grant{user: p.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redi: q.Get("redirect_uri"), issued: p.clk.Now(),
		offline: strings.Contains(" "+q.Get("scope")+" ", " offline_access ")}
	p.mu.Unlock()
	v := redi.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	redi.RawQuery = v.Encode()
	http.Redirect(w, r, redi.String(), http.StatusFound)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// token redeems a code: client authentication (basic or post), redirect
// URI, PKCE S256; the code is single use and lives 1 minute.
func (p *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if r.PostForm.Get("grant_type") == "refresh_token" {
		p.refreshGrant(w, r.PostForm.Get("refresh_token"))
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	p.mu.Lock()
	g := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	now := p.clk.Now()
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case g == nil, now.Sub(g.issued) > time.Minute, g.redi != r.PostForm.Get("redirect_uri"),
		subtle.ConstantTimeCompare([]byte(b64u.EncodeToString(sum[:])), []byte(g.challenge)) != 1:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	idToken := p.IDToken(g.user, g.nonce)
	access := b64u.EncodeToString(randBytes(24))
	p.mu.Lock()
	p.tokens++
	p.access[access] = g.user
	out := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idToken,
	}
	if g.offline {
		rt := b64u.EncodeToString(randBytes(32))
		p.refresh[rt] = g.user.Subject
		out["refresh_token"] = rt
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// refreshGrant answers grant_type=refresh_token (M6) with the subject's
// current state.
func (p *IdP) refreshGrant(w http.ResponseWriter, rt string) {
	p.mu.Lock()
	p.refreshes++
	status, code := p.refreshStatus, p.refreshCode
	sub, ok := p.refresh[rt]
	u, known := p.directory[sub]
	disabled := p.disabled[sub]
	rotate, noID := p.rotate, p.noRefreshID
	p.mu.Unlock()
	switch {
	case status != 0:
		if code == "" {
			code = "temporarily_unavailable"
		}
		writeJSON(w, status, map[string]string{"error": code})
		return
	case !ok || !known:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "Invalid refresh token"})
		return
	case disabled:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "User disabled"})
		return
	}
	access := b64u.EncodeToString(randBytes(24))
	out := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600}
	if !noID {
		out["id_token"] = p.IDToken(u, "")
	}
	p.mu.Lock()
	p.access[access] = u
	if rotate {
		delete(p.refresh, rt)
		nt := b64u.EncodeToString(randBytes(32))
		p.refresh[nt] = sub
		out["refresh_token"] = nt
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// SetRefreshRotation (M6): on, every refresh returns a new refresh token
// and the old one stops working (off, the default: no refresh_token in the
// answer, keep the old one).
func (p *IdP) SetRefreshRotation(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rotate = on
}

// SetRefreshIDToken (M6): whether refresh answers carry an id_token
// (default true; false = the client must use userinfo).
func (p *IdP) SetRefreshIDToken(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.noRefreshID = !on
}

// SetRefreshFailure (M6) makes every refresh answer status (e.g. 503 or
// 429: temporary errors); 0 = answer normally.
func (p *IdP) SetRefreshFailure(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshStatus, p.refreshCode = status, ""
}

// SetRefreshError (M6) makes every refresh answer status with the OAuth
// error code (Pocket ID: 403 access_denied when the person is no longer
// allowed to use the client); 0 = answer normally.
func (p *IdP) SetRefreshError(status int, code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshStatus, p.refreshCode = status, code
}

// DisableUser (M6) disables subject sub: its refreshes get invalid_grant
// "User disabled" (Keycloak, SP9) until EnableUser.
func (p *IdP) DisableUser(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.disabled[sub] = true
}

// EnableUser (M6) undoes DisableUser (its refresh tokens work again, as
// in Keycloak).
func (p *IdP) EnableUser(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.disabled, sub)
}

// RevokeRefresh (M6) revokes every refresh token of subject sub (the
// person removed relnet's access, or was deleted): invalid_grant.
func (p *IdP) RevokeRefresh(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for rt, s := range p.refresh {
		if s == sub {
			delete(p.refresh, rt)
		}
	}
}

// RefreshRequests is how many refresh_token grants were asked (M6).
func (p *IdP) RefreshRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refreshes
}

// userinfo answers GET /userinfo for an access token it issued (M5): sub,
// email, email_verified, name and, with GroupsInUserinfo, the groups.
func (p *IdP) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	u, known := p.access[tok]
	claim, where := p.groupsClaim, p.groupsIn
	p.mu.Unlock()
	if !ok || !known {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	out := map[string]any{"sub": u.Subject, "email": u.Email, "email_verified": u.EmailVerified, "name": u.Name}
	if u.Groups != nil && where == GroupsInUserinfo {
		out[claim] = u.Groups
	}
	writeJSON(w, http.StatusOK, out)
}

// IDToken signs an ID token for u with nonce, applying the current
// algorithm and attack (also usable directly by verifier unit tests).
func (p *IdP) IDToken(u User, nonce string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clk.Now()
	claims := map[string]any{
		"iss":            p.issuer,
		"sub":            u.Subject,
		"aud":            p.ClientID,
		"iat":            now.Unix(),
		"nbf":            now.Unix(),
		"exp":            now.Add(10 * time.Minute).Unix(),
		"email":          u.Email,
		"email_verified": u.EmailVerified,
		"name":           u.Name,
	}
	if nonce != "" { // M6: refresh id_tokens carry none (SP9)
		claims["nonce"] = nonce
	}
	if u.Groups != nil {
		switch p.groupsIn {
		case GroupsInIDToken:
			claims[p.groupsClaim] = u.Groups
		case GroupsMalformed:
			claims[p.groupsClaim] = strings.Join(u.Groups, ",")
		case GroupsOverage:
			claims["_claim_names"] = map[string]string{p.groupsClaim: "src1"}
			claims["_claim_sources"] = map[string]any{"src1": map[string]string{"endpoint": p.issuer + "/groups"}}
		}
	}
	k := p.keyLocked(p.alg)
	header := map[string]any{"alg": k.alg, "kid": k.kid, "typ": "JWT"}
	switch p.attack {
	case ForeignAudience:
		claims["aud"] = "someone-else"
	case ForeignIssuer:
		claims["iss"] = "https://evil.example"
	case Expired:
		claims["iat"], claims["nbf"], claims["exp"] = now.Add(-time.Hour).Unix(), now.Add(-time.Hour).Unix(), now.Add(-2*time.Minute).Unix()
	case NotYetValid:
		claims["iat"], claims["nbf"] = now.Add(2*time.Minute).Unix(), now.Add(2*time.Minute).Unix()
	case BadNonce:
		claims["nonce"] = "not-" + nonce
	case UnknownKid:
		header["kid"] = "unknown"
	case MultipleAudNoAzp:
		claims["aud"] = []string{p.ClientID, "someone-else"}
	}
	payload, _ := json.Marshal(claims)
	switch p.attack {
	case AlgNone:
		h, _ := json.Marshal(map[string]any{"alg": "none", "kid": k.kid, "typ": "JWT"})
		return b64u.EncodeToString(h) + "." + b64u.EncodeToString(payload) + "."
	case HS256Confusion:
		rk := p.keyLocked(RS256)
		h, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": rk.kid, "typ": "JWT"})
		der, _ := x509.MarshalPKIXPublicKey(&rk.rsa.PublicKey)
		secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(payload)
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(in))
		return in + "." + b64u.EncodeToString(m.Sum(nil))
	case EmbeddedJWK:
		evil, _ := rsa.GenerateKey(rand.Reader, 2048)
		k = &signer{kid: k.kid, alg: RS256, rsa: evil}
		header["alg"] = RS256
		header["jwk"] = map[string]string{"kty": "RSA", "kid": k.kid, "n": b64u.EncodeToString(evil.N.Bytes()), "e": "AQAB"}
	}
	h, _ := json.Marshal(header)
	in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(payload)
	sig := k.sign([]byte(in))
	if p.attack == BadSignature {
		sig[len(sig)/2] ^= 0x01
	}
	return in + "." + b64u.EncodeToString(sig)
}

func (k *signer) sign(in []byte) []byte {
	sum := sha256.Sum256(in)
	switch {
	case k.rsa != nil:
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, sum[:])
		if err != nil {
			panic(err)
		}
		return sig
	case k.ec != nil:
		r, s, err := ecdsa.Sign(rand.Reader, k.ec, sum[:])
		if err != nil {
			panic(err)
		}
		out := make([]byte, 64) // JWS: R || S, 32 bytes each
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	default:
		return ed25519.Sign(k.ed, in)
	}
}

// Listen serves p on addr until the listener fails (for ./cmd).
func (p *IdP) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if p.URL() == "" {
		p.SetIssuer("http://" + ln.Addr().String())
	}
	return http.Serve(ln, p)
}
