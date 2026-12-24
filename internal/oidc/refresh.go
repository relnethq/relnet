package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Refresh tokens (M6, stream G1; docs/PROTOCOL-M6.md "Refresco de
// grupos"). Only ErrInvalidGrant (and ErrSubjectMismatch) are definitive:
// every other failure is temporary and the caller changes nothing.

var _ Refresher = (*provider)(nil)

// ExchangeTokens is Exchange that also returns the refresh token.
func (p *provider) ExchangeTokens(ctx context.Context, code, pkceVerifier, nonce string) (*Tokens, error) {
	c, rt, err := p.exchange(ctx, code, pkceVerifier, nonce)
	if err != nil {
		return nil, err
	}
	return &Tokens{Claims: c, Refresh: rt}, nil
}

// Refresh redeems refresh (grant_type=refresh_token, the scope of the
// sign-in) and returns the person's current claims and the new
// refresh token ("" = keep the old one). See Refresher.
func (p *provider) Refresh(ctx context.Context, refresh, subject string) (*Tokens, error) {
	temp := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrRefresh}, a...)...)
	}
	if refresh == "" || subject == "" {
		return nil, temp("no refresh token or subject")
	}
	// The scope of the sign-in again (RFC 6749 §6 allows it): with
	// "openid" in it Keycloak answers with an id_token (SP9).
	resp, tr, err := p.postToken(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "scope": {p.scope}})
	if err != nil {
		return nil, temp("%v", err)
	}
	if resp.StatusCode != http.StatusOK {
		// RFC 6749 §5.2: invalid_grant is a 400. Pocket ID answers 403
		// access_denied when the person may no longer use the client
		// (taken out of its allowed groups): the same verdict. Anything
		// else (401 invalid_client, 429, 5xx) is not the person's fault.
		if refusedGrant(resp.StatusCode, tr.Error) {
			return nil, ErrInvalidGrant
		}
		return nil, temp("%s %s", resp.Status, safeCode(tr.Error))
	}
	c := &Claims{Issuer: p.issuer, Subject: subject}
	var payload []byte
	if tr.IDToken != "" {
		// SP9: no nonce in a refresh id_token; iss, aud, times and the
		// signature as at sign-in. Entra: one that does not verify is
		// temporary, never invalid_grant.
		vc, pl, err := p.verifyIDTokenWith(ctx, tr.IDToken, "", false)
		if err != nil {
			return nil, temp("%v", err)
		}
		if vc.Subject != subject {
			return nil, ErrSubjectMismatch
		}
		c, payload = vc, pl
	}
	if p.groupsClaim != "" {
		gs, err := p.refreshGroups(ctx, payload, tr.AccessToken, tr.TokenType, subject)
		if err != nil {
			return nil, err
		}
		c.Groups = gs
	}
	return &Tokens{Claims: c, Refresh: tr.RefreshToken}, nil
}

// safeCode keeps an OAuth error code only if it looks like one (the
// provider's text never reaches logs unfiltered).
func safeCode(code string) string {
	if len(code) > 64 || strings.IndexFunc(code, func(r rune) bool { return !(r == '_' || r >= 'a' && r <= 'z') }) >= 0 {
		return ""
	}
	return code
}

// refreshGroups are the groups of a refresh answer: the claim of the
// verified id_token payload (nil payload = no id_token) or else of
// userinfo. Unlike at sign-in (groups), a missing claim means no groups
// ([], SP9: Keycloak drops it with the last group) and a userinfo that
// fails is a temporary error, never "no groups". A malformed claim or an
// Entra overage is nil (fail closed, as at sign-in).
func (p *provider) refreshGroups(ctx context.Context, idPayload []byte, accessToken, tokenType, subject string) ([]string, error) {
	if idPayload != nil {
		var id map[string]json.RawMessage
		if err := json.Unmarshal(idPayload, &id); err != nil {
			return nil, fmt.Errorf("%w: id_token claims: %v", ErrRefresh, err)
		}
		if raw, ok := id[p.groupsClaim]; ok && string(raw) != "null" {
			return parseGroups(raw), nil
		}
		if names, ok := id["_claim_names"]; ok {
			var m map[string]json.RawMessage
			if json.Unmarshal(names, &m) == nil {
				if _, over := m[p.groupsClaim]; over {
					return nil, nil
				}
			}
		}
	}
	if p.userinfoEP == "" {
		if idPayload == nil {
			return nil, fmt.Errorf("%w: no id_token and no userinfo endpoint", ErrRefresh)
		}
		return []string{}, nil
	}
	if accessToken == "" || (tokenType != "" && !strings.EqualFold(tokenType, "bearer")) {
		return nil, fmt.Errorf("%w: no bearer access token for userinfo", ErrRefresh)
	}
	ui, err := p.userinfo(ctx, accessToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRefresh, err)
	}
	var sub, iss string
	if json.Unmarshal(ui["sub"], &sub) != nil {
		return nil, fmt.Errorf("%w: userinfo without sub", ErrRefresh)
	}
	if sub != subject {
		return nil, ErrSubjectMismatch
	}
	if raw, ok := ui["iss"]; ok && (json.Unmarshal(raw, &iss) != nil || iss != p.issuer) {
		return nil, fmt.Errorf("%w: userinfo of another issuer", ErrRefresh)
	}
	if raw, ok := ui["aud"]; ok {
		var aud []string
		if json.Unmarshal(raw, &aud) != nil {
			var one string
			if json.Unmarshal(raw, &one) != nil {
				return nil, fmt.Errorf("%w: userinfo aud", ErrRefresh)
			}
			aud = []string{one}
		}
		if !contains(aud, p.clientID) {
			return nil, fmt.Errorf("%w: userinfo for another client", ErrRefresh)
		}
	}
	raw, ok := ui[p.groupsClaim]
	if !ok || string(raw) == "null" {
		return []string{}, nil
	}
	return parseGroups(raw), nil
}

// refusedGrant: the provider refuses this person's refresh token for good
// (invalid_grant, RFC 6749 §5.2), or refuses the person outright
// (access_denied, 400/401/403: Pocket ID).
func refusedGrant(status int, code string) bool {
	switch code {
	case "invalid_grant":
		return status == http.StatusBadRequest
	case "access_denied":
		return status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden
	}
	return false
}
