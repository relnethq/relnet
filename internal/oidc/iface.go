// Package oidc signs people in through one OpenID Connect provider
// (authorization code + PKCE S256 + nonce + state) and verifies its ID
// tokens with the standard library only (Q5): RS256, ES256 and EdDSA,
// chosen by the JWKS key type, nothing else (docs/PROTOCOL-M4.md "OIDC").
// Identity is (iss, sub); the email is what rules and admins name.
//
// Frozen in M4 F0: only types here. Discover and the verifier (verify.go
// and the rest) belong to stream S (S1). oidc/oidctest is a complete fake
// identity provider with attack knobs.
// Extended in M5 F0: Claims.Groups and DiscoverWith/Options (groups claim,
// extra scopes); verify.go is stream G's (G1, docs/PROTOCOL-M5.md
// "Groups").
// Extended in M6 F0: Tokens, Refresher (refresh tokens), ErrInvalidGrant
// and Options.Refresh/AuthParams; verify.go and refresh.go are stream G's
// (G1, docs/PROTOCOL-M6.md "Refresco de grupos").
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"relnet/internal/clock"
)

// Claims are the verified facts of an ID token. Email is lowercase.
type Claims struct {
	Issuer, Subject, Email, Name string
	EmailVerified                bool
	// Groups (M5) are the provider's groups of the person, from the
	// configured claim of the id_token or, when absent there, of userinfo.
	// nil = no usable claim (missing, not a list of strings, or an Entra
	// overage): no groups, fail closed.
	Groups []string
}

// String identifies the person without anything secret (there is nothing
// secret in Claims; tokens never reach this type).
func (c Claims) String() string {
	return fmt.Sprintf("{%s|%s %s verified=%t groups=%d}", c.Issuer, c.Subject, c.Email, c.EmailVerified, len(c.Groups))
}

// Provider is a discovered identity provider.
type Provider interface {
	// AuthURL is where the browser goes to sign in: the provider's
	// authorization endpoint with response_type=code, client_id,
	// redirect_uri, scope "openid email profile", state, nonce and the
	// S256 PKCE challenge.
	AuthURL(state, nonce, pkceChallenge string) string
	// Exchange redeems code at the token endpoint (with the PKCE verifier
	// and the client secret) and verifies the returned id_token: signature
	// against the discovered JWKS, iss, aud/azp, exp/nbf/iat (±60 s), nonce.
	Exchange(ctx context.Context, code, pkceVerifier, nonce string) (*Claims, error)
}

// DiscoverFunc is the frozen signature of Discover: issuer must be https
// unless insecure (loopback only); redirect is the control server's
// callback URL (<public-url>/v1/auth/oidc/callback); clk drives token time
// checks.
type DiscoverFunc func(ctx context.Context, hc *http.Client, issuer, clientID, secret, redirect string, insecure bool, clk clock.Clock) (Provider, error)

// Options are the M5 options of DiscoverWith.
type Options struct {
	// GroupsClaim is the claim holding the groups ("" = no groups).
	GroupsClaim string
	// ExtraScopes are requested after "openid email profile".
	ExtraScopes []string
	// Refresh (M6) asks for a refresh token: "offline_access" is added to
	// the scopes. AuthParams are extra parameters of the authorization
	// request (Google: access_type=offline, prompt=consent; Q25); they
	// never override the ones the flow sets (state, nonce, PKCE...).
	Refresh    bool
	AuthParams map[string]string
}

// Tokens (M6) are the result of a code exchange or a refresh: the verified
// claims and the refresh token ("" = the provider gave none; on a refresh,
// keep the previous one). The refresh token is a secret: never log it.
type Tokens struct {
	Claims  *Claims
	Refresh string
}

// String never shows the refresh token.
func (t Tokens) String() string {
	c := "<nil>"
	if t.Claims != nil {
		c = t.Claims.String()
	}
	return fmt.Sprintf("{claims=%s refresh=%t}", c, t.Refresh != "")
}

// Refresher (M6) is implemented by the providers DiscoverWith returns.
type Refresher interface {
	// ExchangeTokens is Exchange that also returns the refresh token.
	ExchangeTokens(ctx context.Context, code, pkceVerifier, nonce string) (*Tokens, error)
	// Refresh redeems refresh (grant_type=refresh_token) and verifies the
	// new id_token like Exchange except nonce (absent or ignored), with
	// sub == subject; without an id_token, the claims come from userinfo
	// (sub checked too). Groups follow the M5 rules, except that a valid
	// answer without the groups claim means no groups (SP9: Keycloak drops
	// the claim when the last group goes). The provider's invalid_grant
	// is ErrInvalidGrant; anything else (network, 5xx, 429, a bad token)
	// is a temporary error.
	Refresh(ctx context.Context, refresh, subject string) (*Tokens, error)
}

// ErrInvalidGrant (M6) is the provider refusing a refresh token: the person
// was disabled or deleted there, or revoked relnet's access (Q10).
var ErrInvalidGrant = errors.New("oidc: invalid_grant")

// ErrSubjectMismatch (M6) is a refresh answer about another subject than
// the one the token was stored for: the caller drops the token (it is not
// this person's) but does not treat the person as inactive.
var ErrSubjectMismatch = errors.New("oidc: refresh answer is about another subject")

// ErrRefresh (M6) wraps every temporary refresh failure (network, 5xx,
// 429, 401 invalid_client, an answer that does not verify, userinfo down):
// the caller changes nothing and retries later.
var ErrRefresh = errors.New("oidc: refresh failed")

// DiscoverWithFunc is the frozen signature of DiscoverWith: Discover with
// Options (Discover = DiscoverWith with zero Options).
type DiscoverWithFunc func(ctx context.Context, hc *http.Client, issuer, clientID, secret, redirect string, insecure bool, clk clock.Clock, o Options) (Provider, error)

var (
	_ DiscoverFunc     = Discover
	_ DiscoverWithFunc = DiscoverWith
)
