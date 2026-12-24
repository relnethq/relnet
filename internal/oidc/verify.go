package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"relnet/internal/clock"
)

// Limits and timings of the verifier (PROTOCOL-M4 "OIDC").
const (
	// Skew is the clock tolerance on exp, nbf and iat.
	Skew = 60 * time.Second
	// jwksRefreshEvery is the least time between two JWKS fetches caused
	// by an unknown kid.
	jwksRefreshEvery = time.Minute
	maxDocBytes      = 1 << 20 // discovery document, JWKS, token response
	maxTokenBytes    = 64 << 10
	defaultTimeout   = 10 * time.Second
)

// Errors a login can fail with. Every verification failure wraps
// ErrInvalidToken; callers show a generic message.
var (
	ErrInvalidToken = errors.New("oidc: invalid ID token")
	ErrExchange     = errors.New("oidc: code exchange failed")
)

var b64url = base64.RawURLEncoding

// discoveryDoc is the part of the OpenID Provider Metadata relnet uses.
type discoveryDoc struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
}

// provider is a discovered OpenID provider (Provider).
type provider struct {
	hc                       *http.Client
	issuer, clientID, secret string
	redirect                 string
	authEP, tokenEP, jwksURI string
	basicAuth                bool
	clk                      clock.Clock
	// M5 (groups): the claim with the person's groups ("" = off), the
	// scope requested (openid email profile + Options.ExtraScopes) and
	// the userinfo endpoint ("" = none), the fallback when the id_token
	// lacks the claim.
	groupsClaim string
	scope       string
	userinfoEP  string
	// M6: extra authorization request parameters (Options.AuthParams).
	authParams map[string]string

	mu        sync.Mutex
	keys      []verifyKey
	lastFetch time.Time // last JWKS fetch attempt
	fetched   bool
}

// baseScope is what every sign-in asks for.
const baseScope = "openid email profile"

// DiscoverWith implements DiscoverWithFunc: Discover plus the M5 options.
// With o.GroupsClaim set, Claims.Groups comes from that claim of the
// id_token or, when the id_token does not have it, of the userinfo
// endpoint (docs/PROTOCOL-M5.md "Groups"). o.ExtraScopes must be valid
// OAuth scope tokens (RFC 6749 §3.3); they are asked for after
// "openid email profile".
//
// M6: o.Refresh adds "offline_access" to the scopes (a refresh token for
// Refresher.Refresh); o.AuthParams go in every authorization request
// except where the flow sets the parameter itself (flowParams).
func DiscoverWith(ctx context.Context, hc *http.Client, issuer, clientID, secret, redirect string, insecure bool, clk clock.Clock, o Options) (Provider, error) {
	extra := o.ExtraScopes
	if o.Refresh {
		extra = append(append([]string(nil), extra...), "offline_access")
	}
	scope, err := scopeWith(extra)
	if err != nil {
		return nil, err
	}
	if o.GroupsClaim != "" && (len(o.GroupsClaim) > 256 || strings.IndexFunc(o.GroupsClaim, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0) {
		return nil, fmt.Errorf("oidc: groups claim %q: no spaces or control characters, at most 256 bytes", o.GroupsClaim)
	}
	pr, err := Discover(ctx, hc, issuer, clientID, secret, redirect, insecure, clk)
	if err != nil {
		return nil, err
	}
	p := pr.(*provider)
	p.scope, p.groupsClaim = scope, o.GroupsClaim
	for k, v := range o.AuthParams {
		if k == "" || flowParams[k] {
			continue // never overrides what the flow sets
		}
		if p.authParams == nil {
			p.authParams = map[string]string{}
		}
		p.authParams[k] = v
	}
	if p.groupsClaim != "" && p.userinfoEP != "" {
		if err := checkURL(p.userinfoEP, insecure); err != nil {
			return nil, fmt.Errorf("oidc: discovery: userinfo_endpoint: %w", err)
		}
	} else {
		p.userinfoEP = "" // never called without groups
	}
	return p, nil
}

// scopeWith is baseScope plus extra, each a scope token (RFC 6749 §3.3:
// %x21 / %x23-5B / %x5D-7E), without repeats.
func scopeWith(extra []string) (string, error) {
	scope := strings.Fields(baseScope)
	for _, sc := range extra {
		ok := sc != ""
		for i := 0; i < len(sc) && ok; i++ {
			c := sc[i]
			ok = c == 0x21 || (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e)
		}
		if !ok {
			return "", fmt.Errorf("oidc: extra scope %q is not a scope token", sc)
		}
		if !contains(scope, sc) {
			scope = append(scope, sc)
		}
	}
	return strings.Join(scope, " "), nil
}

// Discover fetches the provider's discovery document and JWKS. issuer must
// be https, or http on a loopback host when insecure; the document's issuer
// must equal it exactly, and its endpoints follow the same rule. The JWKS
// is only ever read from the document's jwks_uri.
func Discover(ctx context.Context, hc *http.Client, issuer, clientID, secret, redirect string, insecure bool, clk clock.Clock) (Provider, error) {
	if clientID == "" {
		return nil, errors.New("oidc: client ID is required")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if err := checkURL(issuer, insecure); err != nil {
		return nil, fmt.Errorf("oidc: issuer: %w", err)
	}
	p := &provider{hc: noRedirects(hc), issuer: issuer, clientID: clientID, secret: secret, redirect: redirect, clk: clk, scope: baseScope}
	var doc discoveryDoc
	if err := p.getJSON(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	if doc.Issuer != issuer {
		return nil, fmt.Errorf("oidc: discovery: issuer %q is not the configured %q", doc.Issuer, issuer)
	}
	for _, ep := range []struct{ name, u string }{
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JWKSURI},
	} {
		if err := checkURL(ep.u, insecure); err != nil {
			return nil, fmt.Errorf("oidc: discovery: %s: %w", ep.name, err)
		}
	}
	if len(doc.CodeChallengeMethods) > 0 && !contains(doc.CodeChallengeMethods, "S256") {
		return nil, errors.New("oidc: discovery: the provider does not support PKCE S256")
	}
	switch {
	case len(doc.TokenAuthMethods) == 0 || contains(doc.TokenAuthMethods, "client_secret_basic"):
		p.basicAuth = true
	case contains(doc.TokenAuthMethods, "client_secret_post"):
	default:
		return nil, fmt.Errorf("oidc: discovery: no supported client authentication in %v", doc.TokenAuthMethods)
	}
	p.authEP, p.tokenEP, p.jwksURI = doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI
	p.userinfoEP = doc.UserinfoEndpoint // checked by DiscoverWith, only used with groups
	p.mu.Lock()
	err := p.refreshLocked(ctx)
	p.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	return p, nil
}

// checkURL accepts https URLs, and http on a loopback host when insecure.
func checkURL(raw string, insecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && insecure && loopbackHost(u.Hostname()):
		return nil
	case u.Scheme == "http" && insecure:
		return fmt.Errorf("%q: http is only allowed on loopback", raw)
	default:
		return fmt.Errorf("%q must be https", raw)
	}
}

func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// noRedirects copies hc (or a default client) so that it never follows a
// redirect: discovery, JWKS and token answers come from the URLs given.
func noRedirects(hc *http.Client) *http.Client {
	var c http.Client
	if hc != nil {
		c = *hc
	} else {
		c.Timeout = defaultTimeout
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (p *provider) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxDocBytes)).Decode(v)
}

// refreshLocked fetches the JWKS (p.mu held). Old keys are kept if the
// fetch fails.
func (p *provider) refreshLocked(ctx context.Context) error {
	p.lastFetch = p.clk.Now()
	var raw json.RawMessage
	if err := p.getJSON(ctx, p.jwksURI, &raw); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	keys, err := parseKeySet(raw)
	if err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	if len(keys) == 0 {
		return errors.New("jwks: no usable signing key (RS256, ES256 or EdDSA)")
	}
	p.keys, p.fetched = keys, true
	return nil
}

// keysFor returns the keys that may have signed a token with kid. An
// unknown kid refreshes the JWKS, at most once per jwksRefreshEvery.
func (p *provider) keysFor(ctx context.Context, kid string) ([]verifyKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ks := matchKid(p.keys, kid); len(ks) > 0 {
		return ks, nil
	}
	if p.fetched && p.clk.Now().Sub(p.lastFetch) < jwksRefreshEvery {
		return nil, fmt.Errorf("%w: unknown kid %q", ErrInvalidToken, kid)
	}
	if err := p.refreshLocked(ctx); err != nil {
		return nil, err
	}
	if ks := matchKid(p.keys, kid); len(ks) > 0 {
		return ks, nil
	}
	return nil, fmt.Errorf("%w: unknown kid %q", ErrInvalidToken, kid)
}

func matchKid(keys []verifyKey, kid string) []verifyKey {
	var out []verifyKey
	for _, k := range keys {
		if kid == "" || k.kid == kid {
			out = append(out, k)
		}
	}
	return out
}

// flowParams are the authorization request parameters AuthURL sets itself:
// Options.AuthParams never override them.
var flowParams = map[string]bool{
	"response_type": true, "client_id": true, "redirect_uri": true, "scope": true, "state": true,
	"nonce": true, "code_challenge": true, "code_challenge_method": true,
}

// AuthURL is the authorization endpoint with the code flow parameters (and,
// M6, the extra ones of Options.AuthParams).
func (p *provider) AuthURL(state, nonce, pkceChallenge string) string {
	u, _ := url.Parse(p.authEP) // checked at discovery
	q := u.Query()
	for k, v := range p.authParams {
		q.Set(k, v)
	}
	q.Set("response_type", "code")
	q.Set("client_id", p.clientID)
	q.Set("redirect_uri", p.redirect)
	q.Set("scope", p.scope)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String()
}

// Exchange redeems code and verifies the ID token it brings.
func (p *provider) Exchange(ctx context.Context, code, pkceVerifier, nonce string) (*Claims, error) {
	c, _, err := p.exchange(ctx, code, pkceVerifier, nonce)
	return c, err
}

// tokenResponse is the part of a token endpoint answer relnet reads. The
// refresh token is a secret: never log it.
type tokenResponse struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

// postToken posts form to the token endpoint with the client's
// authentication and decodes the answer (any status). Transport errors
// never carry the request (nor its secrets).
func (p *provider) postToken(ctx context.Context, form url.Values) (*http.Response, *tokenResponse, error) {
	if !p.basicAuth {
		form.Set("client_id", p.clientID)
		form.Set("client_secret", p.secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenEP, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.basicAuth {
		// RFC 6749 §2.3.1: both are form-encoded before Basic.
		req.SetBasicAuth(url.QueryEscape(p.clientID), url.QueryEscape(p.secret))
	}
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, nil, redactURLError(err)
	}
	defer resp.Body.Close()
	var tr tokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDocBytes)).Decode(&tr); err != nil {
		return resp, nil, fmt.Errorf("%s: unreadable answer", resp.Status)
	}
	return resp, &tr, nil
}

// exchange is Exchange that also returns the refresh token of the answer
// ("" = none).
func (p *provider) exchange(ctx context.Context, code, pkceVerifier, nonce string) (*Claims, string, error) {
	if code == "" || pkceVerifier == "" || nonce == "" {
		return nil, "", fmt.Errorf("%w: missing code, verifier or nonce", ErrExchange)
	}
	resp, tr, err := p.postToken(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.redirect},
		"code_verifier": {pkceVerifier},
	})
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrExchange, err)
	}
	if resp.StatusCode != http.StatusOK || tr.IDToken == "" {
		return nil, "", fmt.Errorf("%w: %s %s", ErrExchange, resp.Status, tr.Error)
	}
	c, payload, err := p.verifyIDTokenPayload(ctx, tr.IDToken, nonce)
	if err != nil {
		return nil, "", err
	}
	if p.groupsClaim != "" {
		c.Groups = p.groups(ctx, payload, tr.AccessToken, tr.TokenType, c.Subject)
	}
	return c, tr.RefreshToken, nil
}

// redactURLError keeps a transport error without the request URL.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		var ne net.Error
		if errors.As(ue.Err, &ne) && ne.Timeout() {
			return errors.New("timeout")
		}
		return ue.Err
	}
	return err
}

// verifyIDToken checks the signature of token against the provider's JWKS
// and its claims (iss, aud/azp, exp/nbf/iat with Skew, nonce, sub).
func (p *provider) verifyIDToken(ctx context.Context, token, nonce string) (*Claims, error) {
	c, _, err := p.verifyIDTokenPayload(ctx, token, nonce)
	return c, err
}

// verifyIDTokenPayload is verifyIDToken that also returns the verified
// payload (the groups claim is read from it).
func (p *provider) verifyIDTokenPayload(ctx context.Context, token, nonce string) (*Claims, []byte, error) {
	return p.verifyIDTokenWith(ctx, token, nonce, true)
}

// verifyIDTokenWith is verifyIDTokenPayload; without needNonce (M6, the
// id_token of a refresh: SP9, it carries none) the nonce is not checked.
func (p *provider) verifyIDTokenWith(ctx context.Context, token, nonce string, needNonce bool) (*Claims, []byte, error) {
	if len(token) > maxTokenBytes {
		return nil, nil, fmt.Errorf("%w: too long", ErrInvalidToken)
	}
	h, err := parseJWSHeader(token)
	if err != nil {
		return nil, nil, err
	}
	keys, err := p.keysFor(ctx, h.Kid)
	if err != nil {
		return nil, nil, err
	}
	payload, err := verifyJWS(token, h, keys)
	if err != nil {
		return nil, nil, err
	}
	c, err := checkClaimsWith(payload, p.issuer, p.clientID, nonce, needNonce, p.clk.Now())
	if err != nil {
		return nil, nil, err
	}
	return c, payload, nil
}

// idClaims are the ID token claims relnet reads.
type idClaims struct {
	Iss           string          `json:"iss"`
	Sub           string          `json:"sub"`
	Aud           json.RawMessage `json:"aud"`
	Azp           *string         `json:"azp"`
	Exp           *json.Number    `json:"exp"`
	Nbf           *json.Number    `json:"nbf"`
	Iat           *json.Number    `json:"iat"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	Name          string          `json:"name"`
}

func checkClaims(payload []byte, issuer, clientID, nonce string, now time.Time) (*Claims, error) {
	return checkClaimsWith(payload, issuer, clientID, nonce, true, now)
}

// checkClaimsWith is checkClaims; needNonce false skips the nonce (M6
// refresh).
func checkClaimsWith(payload []byte, issuer, clientID, nonce string, needNonce bool, now time.Time) (*Claims, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalidToken}, a...)...)
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	var c idClaims
	if err := dec.Decode(&c); err != nil {
		return nil, bad("claims: %v", err)
	}
	if c.Iss != issuer {
		return nil, bad("iss %q is not %q", c.Iss, issuer)
	}
	if c.Sub == "" || len(c.Sub) > 255 {
		return nil, bad("missing or oversized sub")
	}
	var aud []string
	if err := json.Unmarshal(c.Aud, &aud); err != nil {
		var one string
		if err := json.Unmarshal(c.Aud, &one); err != nil {
			return nil, bad("missing or malformed aud")
		}
		aud = []string{one}
	}
	if !contains(aud, clientID) {
		return nil, bad("aud does not contain the client")
	}
	if (len(aud) > 1 || c.Azp != nil) && (c.Azp == nil || *c.Azp != clientID) {
		return nil, bad("azp must be the client when there are several audiences")
	}
	exp, ok := unixTime(c.Exp)
	if !ok {
		return nil, bad("missing or malformed exp")
	}
	if !now.Before(exp.Add(Skew)) {
		return nil, bad("expired")
	}
	iat, ok := unixTime(c.Iat)
	if !ok {
		return nil, bad("missing or malformed iat")
	}
	if iat.After(now.Add(Skew)) {
		return nil, bad("issued in the future")
	}
	if c.Nbf != nil {
		nbf, ok := unixTime(c.Nbf)
		if !ok {
			return nil, bad("malformed nbf")
		}
		if nbf.After(now.Add(Skew)) {
			return nil, bad("not valid yet")
		}
	}
	if needNonce && (nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1) {
		return nil, bad("nonce mismatch")
	}
	verified := false
	switch string(c.EmailVerified) {
	case "true", `"true"`: // some providers send a string
		verified = true
	}
	return &Claims{
		Issuer: c.Iss, Subject: c.Sub, Email: strings.ToLower(strings.TrimSpace(c.Email)),
		Name: c.Name, EmailVerified: verified,
	}, nil
}

// unixTime reads a NumericDate (seconds, possibly fractional).
func unixTime(n *json.Number) (time.Time, bool) {
	if n == nil {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || f < 0 || f > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(0, 0).Add(time.Duration(f * float64(time.Second))), true
}

// ---- PKCE ----

// NewPKCE returns a random PKCE verifier (43 base64url characters) and its
// S256 challenge.
func NewPKCE() (verifier, challenge string) {
	verifier = RandomString(32)
	return verifier, PKCEChallenge(verifier)
}

// PKCEChallenge is the S256 challenge of verifier (RFC 7636).
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64url.EncodeToString(sum[:])
}

// PKCEMatches reports in constant time whether verifier is the one of
// challenge. Verifiers outside RFC 7636's 43-128 characters never match.
func PKCEMatches(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(PKCEChallenge(verifier)), []byte(challenge)) == 1
}

// ---- groups (M5, docs/PROTOCOL-M5.md "Groups") ----

// MaxGroups is the most groups a sign-in may carry; a longer list is
// ignored as a whole (no groups: fail closed).
const MaxGroups = 1000

// groups returns the person's groups: the configured claim of the verified
// id_token payload or, when the id_token does not have it at all (and has
// no Entra "overage" reference instead), of the userinfo endpoint called
// with the access token of the same answer. nil means no usable claim
// (missing, not a list of strings, over MaxGroups, an overage, or a
// userinfo answer that is not about this subject of this issuer for this
// client): the caller treats it as no groups.
func (p *provider) groups(ctx context.Context, idPayload []byte, accessToken, tokenType, subject string) []string {
	var id map[string]json.RawMessage
	if err := json.Unmarshal(idPayload, &id); err != nil {
		return nil
	}
	if raw, ok := id[p.groupsClaim]; ok && string(raw) != "null" {
		return parseGroups(raw)
	}
	// Entra's overage: the claim is replaced by a pointer to the Graph API
	// (_claim_names). Not supported in M5 (Q30): no groups.
	if names, ok := id["_claim_names"]; ok {
		var m map[string]json.RawMessage
		if json.Unmarshal(names, &m) != nil {
			return nil
		}
		if _, over := m[p.groupsClaim]; over {
			return nil
		}
	}
	if p.userinfoEP == "" || accessToken == "" || (tokenType != "" && !strings.EqualFold(tokenType, "bearer")) {
		return nil
	}
	ui, err := p.userinfo(ctx, accessToken)
	if err != nil {
		return nil
	}
	// OIDC Core §5.3.2/§5.3.4: the answer is only about this person if its
	// sub is the id_token's; iss and aud, when present, must be ours.
	var sub, iss string
	if json.Unmarshal(ui["sub"], &sub) != nil || sub != subject {
		return nil
	}
	if raw, ok := ui["iss"]; ok && (json.Unmarshal(raw, &iss) != nil || iss != p.issuer) {
		return nil
	}
	if raw, ok := ui["aud"]; ok {
		var aud []string
		if json.Unmarshal(raw, &aud) != nil {
			var one string
			if json.Unmarshal(raw, &one) != nil {
				return nil
			}
			aud = []string{one}
		}
		if !contains(aud, p.clientID) {
			return nil
		}
	}
	raw, ok := ui[p.groupsClaim]
	if !ok || string(raw) == "null" {
		return nil
	}
	return parseGroups(raw)
}

// userinfo fetches the userinfo endpoint with the access token. Only a
// JSON answer is used (a signed or encrypted JWT answer is not supported).
func (p *provider) userinfo(ctx context.Context, accessToken string) (map[string]json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userinfoEP, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, redactURLError(err)
	}
	defer resp.Body.Close()
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if resp.StatusCode != http.StatusOK || ct != "application/json" {
		return nil, fmt.Errorf("userinfo: %s %s", resp.Status, ct)
	}
	var m map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDocBytes)).Decode(&m); err != nil {
		return nil, fmt.Errorf("userinfo: %v", err)
	}
	return m, nil
}

// parseGroups reads a groups claim: a JSON array of strings, at most
// MaxGroups. Any other shape is nil. Repeats are dropped (first kept), as
// are entries that could never name a group in an ACL (empty, over 256
// bytes, invalid UTF-8); names are kept exactly as sent (Keycloak's
// "/dba-team" stays so).
func parseGroups(raw json.RawMessage) []string {
	var in []json.RawMessage
	if json.Unmarshal(raw, &in) != nil || len(in) > MaxGroups {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, e := range in {
		var g string
		if string(e) == "null" || json.Unmarshal(e, &g) != nil {
			return nil // not a list of strings
		}
		if g == "" || len(g) > 256 || !utf8.ValidString(g) || seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	return out
}
