package control_test

// Stream S (SSO): admin login, users, enrolment by URL and reauth against
// the oidctest provider, with a browser that is an http.Client with a
// cookie jar. Every check of PROTOCOL-M4 §5-§7 has a negative test here.

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/oidc"
	"relnet/internal/oidc/oidctest"
)

// ssoT is a control server with SSO against an oidctest provider.
type ssoT struct {
	*env
	t      *testing.T
	idp    *oidctest.IdP
	hs     *httptest.Server
	public string
	logs   *ssoLogs
}

type ssoLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *ssoLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *ssoLogs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type ssoOpt func(*control.OIDCConfig, *control.Config)

func newSSO(t *testing.T, tls bool, opts ...ssoOpt) *ssoT {
	t.Helper()
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	hs := httptest.NewUnstartedServer(nil)
	public := "http://" + hs.Listener.Addr().String()
	if tls {
		public = "https://" + hs.Listener.Addr().String()
	}
	idp.SetRedirectURIs(public + "/v1/auth/oidc/callback")
	s := &ssoT{t: t, idp: idp, hs: hs, public: public, logs: &ssoLogs{}}
	s.env = newEnv(t, func(c *control.Config) {
		c.Logger = log.New(s.logs, "", 0)
		c.OIDC = &control.OIDCConfig{
			Issuer: idp.URL(), ClientID: "relnet", ClientSecret: "secret", PublicURL: public,
			Admins: []string{"admin@x.com"}, Insecure: true, HTTPClient: idp.Client(),
			GroupsClaim: "groups", // like relnet control's default (M5)
		}
		for _, o := range opts {
			o(c.OIDC, c)
		}
	})
	hs.Config.Handler = s.srv.Handler()
	if tls {
		hs.StartTLS()
	} else {
		hs.Start()
	}
	t.Cleanup(hs.Close)
	s.url = public
	s.admin.BaseURL, s.admin.HTTP = public, hs.Client()
	return s
}

func (s *ssoT) api(token string) *cc.Client {
	return &cc.Client{BaseURL: s.public, Token: token, HTTP: s.hs.Client()}
}

// setACL puts d as network's ACL (PUT /v1/networks/{n}/acl).
func (s *ssoT) setACL(network string, d *acl.Doc) {
	s.t.Helper()
	if _, err := s.admin.Do(context.Background(), "PUT", "/v1/networks/"+network+"/acl", d, nil, nil); err != nil {
		s.t.Fatalf("PUT acl: %v", err)
	}
}

// browser is a person's browser: a cookie jar that follows redirects
// between the control server and the provider, and stops at any other
// host (the CLI's loopback redirect) or where stop says.
func (s *ssoT) browser(stop func(*http.Request) bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	idpHost := strings.TrimPrefix(s.idp.URL(), "http://")
	return &http.Client{Transport: s.hs.Client().Transport, Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if (r.URL.Host != s.hs.Listener.Addr().String() && r.URL.Host != idpHost) || (stop != nil && stop(r)) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

func atCallback(r *http.Request) bool { return r.URL.Path == "/v1/auth/oidc/callback" }

// get fetches u in browser b and returns the last response and its body.
func get(t *testing.T, b *http.Client, u string) (*http.Response, string) {
	t.Helper()
	resp, err := b.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func (s *ssoT) startAdmin(state string) (*cc.LoginStarted, string) {
	s.t.Helper()
	verifier, challenge := oidc.NewPKCE()
	st := must[*cc.LoginStarted](s.t)(s.api("").StartLogin(context.Background(),
		cc.LoginStart{RedirectURI: "http://127.0.0.1:1/callback", CodeChallenge: challenge, State: state}))
	return st, verifier
}

// adminSignIn runs relnet login's browser part as email/sub and returns the
// login and the code the loopback redirect brought ("" if the browser
// did not get there).
func (s *ssoT) adminSignIn(email, sub string) (*cc.LoginStarted, string, string, *http.Response) {
	s.t.Helper()
	s.idp.SetUser(email, sub, true)
	st, verifier := s.startAdmin("cli-state")
	resp, _ := get(s.t, s.browser(nil), st.URL)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Host != "127.0.0.1:1" {
		return st, verifier, "", resp
	}
	if loc.Query().Get("state") != "cli-state" || loc.Path != "/callback" {
		s.t.Fatalf("loopback redirect %q", loc)
	}
	return st, verifier, loc.Query().Get("code"), resp
}

func (s *ssoT) adminToken(email, sub string) *cc.LoginTokenResult {
	s.t.Helper()
	st, verifier, code, resp := s.adminSignIn(email, sub)
	if code == "" {
		s.t.Fatalf("browser stopped at %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	return must[*cc.LoginTokenResult](s.t)(s.api("").FinishLogin(context.Background(), st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier}))
}

// ---- disabled ----

func TestSSO_RoutesWithoutOIDC(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for _, tc := range []struct{ method, path string }{
		{"POST", "/v1/auth/login"}, {"POST", "/v1/auth/login/lgn_x/token"}, {"POST", "/v1/register/interactive"},
		{"GET", "/v1/register/interactive/lgn_x"}, {"GET", "/v1/auth/oidc/start?login=x"}, {"GET", "/v1/auth/oidc/callback"},
		{"POST", "/v1/auth/login/lgn_x/approve"}, {"POST", "/v1/auth/login/lgn_x/deny"},
	} {
		_, err := e.client("").Do(ctx, tc.method, tc.path, nil, nil, nil)
		wantCode(t, err, "oidc_disabled")
	}
	// Users and whoami do not need OIDC: they answer for any token.
	if us := must[[]cc.User](t)(e.admin.ListUsers(ctx)); len(us) != 0 {
		t.Fatalf("users %+v", us)
	}
	w := must[*cc.Whoami](t)(e.admin.Whoami(ctx))
	if w.TokenID == "" || w.User != nil || w.NetworkID != nil {
		t.Fatalf("whoami %+v", w)
	}
}

// ---- admin login ----

func TestSSO_AdminLogin(t *testing.T) {
	for _, tls := range []bool{false, true} {
		t.Run(map[bool]string{false: "loopback insecure", true: "https"}[tls], func(t *testing.T) {
			s := newSSO(t, tls)
			ctx := context.Background()
			st, verifier, code, resp := s.adminSignIn("Admin@X.com", "sub-admin")
			if code == "" {
				t.Fatalf("browser stopped at %d", resp.StatusCode)
			}
			tok := must[*cc.LoginTokenResult](t)(s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier}))
			if !strings.HasPrefix(tok.Token, "rlt_") || tok.User.Email != "admin@x.com" || tok.User.Issuer != s.idp.URL() ||
				!tok.ExpiresAt.Equal(testEpoch.Add(12*time.Hour)) {
				t.Fatalf("token %+v", tok)
			}
			w := must[*cc.Whoami](t)(s.api(tok.Token).Whoami(ctx))
			if w.User == nil || w.User.ID != tok.User.ID || w.NetworkID != nil {
				t.Fatalf("whoami %+v", w)
			}
			// A server-scoped admin token.
			must[[]cc.User](t)(s.api(tok.Token).ListUsers(ctx))
			// Once only.
			_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier})
			wantCode(t, err, "login_expired")
			// 12 h later it is gone.
			s.clock.Advance(12*time.Hour + time.Second)
			_, err = s.api(tok.Token).Whoami(ctx)
			wantCode(t, err, "unauthorized")
		})
	}
}

func TestSSO_StateCookie(t *testing.T) {
	for _, tc := range []struct {
		tls          bool
		name         string
		secure, host bool
	}{{false, "relnet_login", false, false}, {true, "__Host-relnet_login", true, true}} {
		s := newSSO(t, tc.tls)
		st, _ := s.startAdmin("")
		b := s.browser(func(r *http.Request) bool { return true }) // stop at the provider
		resp, _ := get(t, b, st.URL)
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("start: %d", resp.StatusCode)
		}
		cs := resp.Cookies()
		if len(cs) != 1 {
			t.Fatalf("cookies %v", resp.Header.Values("Set-Cookie"))
		}
		c := cs[0]
		if c.Name != tc.name || c.Secure != tc.secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || len(c.Value) < 43 {
			t.Errorf("tls=%v: cookie %+v", tc.tls, c)
		}
		loc, _ := url.Parse(resp.Header.Get("Location"))
		q := loc.Query()
		if q.Get("state") != c.Value || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
			t.Errorf("authorize %v", q)
		}
	}
}

func TestSSO_AdminLoginRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("not an admin", func(t *testing.T) {
		s := newSSO(t, false)
		st, verifier, code, resp := s.adminSignIn("bob@x.com", "sub-bob")
		if code != "" || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("browser: %d code=%q", resp.StatusCode, code)
		}
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: "x", PKCEVerifier: verifier})
		wantCode(t, err, "not_admin")
	})
	t.Run("admin by iss|sub", func(t *testing.T) {
		var s *ssoT
		s = newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) { o.Admins = []string{o.Issuer + "|sub-carol"} })
		if tok := s.adminToken("carol@y.com", "sub-carol"); tok.User.Email != "carol@y.com" {
			t.Fatal(tok)
		}
		// The same email with another sub is not that admin.
		if _, _, code, _ := s.adminSignIn("dave@y.com", "sub-dave"); code != "" {
			t.Fatal("another sub got a code")
		}
	})
	t.Run("wrong verifier burns the login", func(t *testing.T) {
		s := newSSO(t, false)
		st, verifier, code, _ := s.adminSignIn("admin@x.com", "sub-admin")
		other, _ := oidc.NewPKCE()
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: code, PKCEVerifier: other})
		wantCode(t, err, "login_denied")
		_, err = s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier})
		wantCode(t, err, "login_denied")
	})
	t.Run("wrong code", func(t *testing.T) {
		s := newSSO(t, false)
		st, verifier, _, _ := s.adminSignIn("admin@x.com", "sub-admin")
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: "guess", PKCEVerifier: verifier})
		wantCode(t, err, "login_denied")
	})
	t.Run("token before the browser", func(t *testing.T) {
		s := newSSO(t, false)
		st, verifier := s.startAdmin("")
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: "x", PKCEVerifier: verifier})
		wantCode(t, err, "login_denied")
		_, err = s.api("").FinishLogin(ctx, "lgn_unknown", cc.LoginToken{Code: "x", PKCEVerifier: verifier})
		wantCode(t, err, "login_expired")
	})
	t.Run("expired", func(t *testing.T) {
		s := newSSO(t, false)
		st, verifier, code, _ := s.adminSignIn("admin@x.com", "sub-admin")
		s.clock.Advance(10*time.Minute + time.Second)
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier})
		wantCode(t, err, "login_expired")
		st2, _ := s.startAdmin("")
		s.clock.Advance(10*time.Minute + time.Second)
		if resp, _ := get(t, s.browser(nil), st2.URL); resp.StatusCode != http.StatusGone {
			t.Fatalf("start of an expired login: %d", resp.StatusCode)
		}
		// The sweep deletes them.
		s.sweep()
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM logins`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("logins left after sweep: %d %v", n, err)
		}
	})
}

func TestSSO_LoginStartValidation(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	_, challenge := oidc.NewPKCE()
	for _, ru := range []string{
		"http://evil.example:1/cb", "https://127.0.0.1:1/cb", "http://127.0.0.1/cb", "http://127.0.0.1:1",
		"http://127.0.0.1:1/", "http://127.0.0.1:1/cb#x", "http://u@127.0.0.1:1/cb", "http://10.0.0.1:1/cb",
		"http://127.0.0.1.evil.example:1/cb", "http://127.0.0.1:0/cb", "javascript:alert(1)", "",
	} {
		_, err := s.api("").StartLogin(ctx, cc.LoginStart{RedirectURI: ru, CodeChallenge: challenge})
		if err == nil {
			t.Errorf("redirect_uri %q accepted", ru)
			continue
		}
		wantCode(t, err, "validation_failed")
	}
	for _, ru := range []string{"http://127.0.0.1:53682/callback", "http://[::1]:9/cb", "http://localhost:9/cb?x=1"} {
		must[*cc.LoginStarted](t)(s.api("").StartLogin(ctx, cc.LoginStart{RedirectURI: ru, CodeChallenge: challenge}))
	}
	for _, ch := range []string{"", "short", strings.Repeat("a", 44), strings.Repeat("+", 43)} {
		_, err := s.api("").StartLogin(ctx, cc.LoginStart{RedirectURI: "http://127.0.0.1:1/cb", CodeChallenge: ch})
		wantCode(t, err, "validation_failed")
	}
	_, err := s.api("").StartLogin(ctx, cc.LoginStart{RedirectURI: "http://127.0.0.1:1/cb", CodeChallenge: challenge, State: strings.Repeat("s", 129)})
	wantCode(t, err, "validation_failed")
	_, err = s.api("").Do(ctx, "POST", "/v1/auth/login", map[string]any{"redirect_uri": "http://127.0.0.1:1/cb", "code_challenge": challenge, "x": 1}, nil, nil)
	wantCode(t, err, "invalid_request")
}

// The browser's state: single use, tied to the cookie of the browser that
// started the sign-in.
func TestSSO_StateChecks(t *testing.T) {
	s := newSSO(t, false)
	s.idp.SetUser("admin@x.com", "sub-admin", true)
	// Stop at the callback to replay or move it.
	callbackOf := func(b *http.Client) string {
		st, _ := s.startAdmin("")
		resp, _ := get(t, b, st.URL)
		if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "/v1/auth/oidc/callback") {
			t.Fatalf("not at the callback: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		return resp.Header.Get("Location")
	}
	b := s.browser(atCallback)
	cb := callbackOf(b)
	// Another browser (no cookie): refused, and the state stays unused.
	if resp, _ := get(t, s.browser(nil), cb); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback without the cookie: %d", resp.StatusCode)
	}
	// The browser that started it: fine, once.
	if resp, _ := get(t, b, cb); resp.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d", resp.StatusCode)
	}
	if resp, _ := get(t, b, cb); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback replayed: %d", resp.StatusCode)
	}
	// A browser holding the cookie of another sign-in.
	b1, b2 := s.browser(atCallback), s.browser(atCallback)
	cb1, cb2 := callbackOf(b1), callbackOf(b2)
	if resp, _ := get(t, b1, cb2); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback with another login's cookie: %d", resp.StatusCode)
	}
	// A state that is not the cookie's.
	u, _ := url.Parse(cb1)
	q := u.Query()
	q.Set("state", "forged")
	u.RawQuery = q.Encode()
	if resp, _ := get(t, b1, u.String()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged state: %d", resp.StatusCode)
	}
	// The provider's error.
	q.Set("state", u.Query().Get("state"))
	if resp, _ := get(t, b1, cb1+"&error=access_denied"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("provider error: %d", resp.StatusCode)
	}
}

// Every token attack of the provider fails the sign-in.
func TestSSO_TokenAttacks(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	for _, a := range []oidctest.Attack{
		oidctest.BadSignature, oidctest.AlgNone, oidctest.HS256Confusion, oidctest.ForeignAudience, oidctest.ForeignIssuer,
		oidctest.Expired, oidctest.NotYetValid, oidctest.BadNonce, oidctest.UnknownKid, oidctest.EmbeddedJWK, oidctest.MultipleAudNoAzp,
	} {
		s.idp.SetAttack(a)
		st, verifier, code, resp := s.adminSignIn("admin@x.com", "sub-admin")
		if code != "" || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("attack %d: browser %d code=%q", a, resp.StatusCode, code)
		}
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: "x", PKCEVerifier: verifier})
		wantCode(t, err, "login_denied")
	}
	s.idp.SetAttack(oidctest.None)
	s.adminToken("admin@x.com", "sub-admin")
}

// JWKS down: sign-ins fail, the network keeps working.
func TestSSO_JWKSDownLeavesNodesAlone(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	must[*cc.Network](t)(s.admin.CreateNetwork(ctx, "lab"))
	k := must[*cc.AuthKey](t)(s.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	a := must[*cc.RegisterResponse](t)(s.api(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"}))
	must[*cc.RegisterResponse](t)(s.api(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "b"}))
	s.adminToken("admin@x.com", "sub-admin") // discovered, keys cached
	s.idp.RotateKeys()
	s.idp.SetAttack(oidctest.JWKSDown)
	if _, _, code, resp := s.adminSignIn("admin@x.com", "sub-admin"); code != "" || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("signed in with the JWKS down: %d", resp.StatusCode)
	}
	m := must[*cc.NetMap](t)(s.api(a.NodeKey).NetMap(ctx, -1, 0))
	if len(m.Peers) != 1 {
		t.Fatalf("peers %v", peerNames(m))
	}
}

// Identity: (iss, sub), verified email, allowed domains, email conflicts.
func TestSSO_Identity(t *testing.T) {
	ctx := context.Background()
	t.Run("unverified email", func(t *testing.T) {
		s := newSSO(t, false)
		s.idp.SetUser("admin@x.com", "sub-admin", false)
		st, verifier := s.startAdmin("")
		if resp, _ := get(t, s.browser(nil), st.URL); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unverified: %d", resp.StatusCode)
		}
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: "x", PKCEVerifier: verifier})
		wantCode(t, err, "login_denied")
		if us := must[[]cc.User](t)(s.admin.ListUsers(ctx)); len(us) != 0 {
			t.Fatalf("user created for an unverified email: %+v", us)
		}
	})
	t.Run("unverified email with -oidc-trust-email", func(t *testing.T) {
		s := newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) { o.TrustEmail = true })
		s.idp.SetUser("admin@x.com", "sub-admin", false)
		st, verifier := s.startAdmin("cli")
		resp, _ := get(t, s.browser(nil), st.URL)
		loc, _ := url.Parse(resp.Header.Get("Location"))
		must[*cc.LoginTokenResult](t)(s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: loc.Query().Get("code"), PKCEVerifier: verifier}))
	})
	t.Run("allowed domains", func(t *testing.T) {
		s := newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) {
			o.AllowedDomains = []string{"x.com"}
			o.Admins = append(o.Admins, "admin@x.com.evil.com", "admin@evil.com", "admin@sub.x.com")
		})
		for _, email := range []string{"admin@x.com.evil.com", "admin@evil.com", "admin@sub.x.com"} {
			if _, _, code, resp := s.adminSignIn(email, "sub-"+email); code != "" || resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: %d code=%q", email, resp.StatusCode, code)
			}
		}
		s.adminToken("ADMIN@X.COM", "sub-admin")
	})
	t.Run("email conflict and change", func(t *testing.T) {
		s := newSSO(t, false, func(o *control.OIDCConfig, _ *control.Config) { o.Admins = []string{"admin@x.com", "new@x.com"} })
		first := s.adminToken("admin@x.com", "sub-1")
		// Same email, another sub: refused until an admin acts.
		st, verifier, code, resp := s.adminSignIn("admin@x.com", "sub-2")
		if code != "" || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("same email other sub: %d", resp.StatusCode)
		}
		_, err := s.api("").FinishLogin(ctx, st.ID, cc.LoginToken{Code: "x", PKCEVerifier: verifier})
		wantCode(t, err, "user_email_conflict")
		// Same sub, new email: the same user, updated.
		again := s.adminToken("new@x.com", "sub-1")
		if again.User.ID != first.User.ID || again.User.Email != "new@x.com" {
			t.Fatalf("email change: %+v vs %+v", again.User, first.User)
		}
		if us := must[[]cc.User](t)(s.admin.ListUsers(ctx)); len(us) != 1 || us[0].LastLoginAt == nil {
			t.Fatalf("users %+v", us)
		}
		// Now the old email is free for the other sub (an admin no more).
		if _, _, code, resp := s.adminSignIn("admin@x.com", "sub-2"); code == "" {
			t.Fatalf("freed email: %d", resp.StatusCode)
		}
	})
}

// Rate limit per client IP, behind a trusted proxy too (the proxy's own IP
// is never the key).
func TestSSO_RateLimitPerClientIP(t *testing.T) {
	s := newSSO(t, false, func(_ *control.OIDCConfig, c *control.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	ctx := context.Background()
	_, challenge := oidc.NewPKCE()
	start := func(ip string) error {
		_, err := s.api("").Do(ctx, "POST", "/v1/auth/login", cc.LoginStart{RedirectURI: "http://127.0.0.1:1/cb", CodeChallenge: challenge},
			nil, http.Header{"X-Forwarded-For": {ip}})
		return err
	}
	for i := range 30 {
		if err := start("203.0.113.1"); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	wantCode(t, start("203.0.113.1"), "rate_limited")
	if err := start("203.0.113.2"); err != nil {
		t.Fatalf("another client behind the proxy: %v", err)
	}
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	_, err := s.api("").Do(ctx, "POST", "/v1/register/interactive", cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t)},
		nil, http.Header{"X-Forwarded-For": {"203.0.113.1"}})
	wantCode(t, err, "rate_limited")
}

// Pending sign-ins are capped per network.
func TestSSO_PendingCapPerNetwork(t *testing.T) {
	s := newSSO(t, false, func(_ *control.OIDCConfig, c *control.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	ctx := context.Background()
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	var err error
	for i := range 51 {
		_, err = s.api("").Do(ctx, "POST", "/v1/register/interactive", cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t)},
			nil, http.Header{"X-Forwarded-For": {netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String()}})
		if i < 50 && err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	wantCode(t, err, "rate_limited")
}

// ---- users ----

func TestSSO_Users(t *testing.T) {
	s := newSSO(t, false)
	ctx := context.Background()
	tok := s.adminToken("admin@x.com", "sub-admin")
	us := must[[]cc.User](t)(s.admin.ListUsers(ctx))
	if len(us) != 1 || us[0].ID != tok.User.ID || us[0].Email != "admin@x.com" || us[0].Issuer != s.idp.URL() {
		t.Fatalf("users %+v", us)
	}
	if u := must[*cc.User](t)(s.admin.GetUser(ctx, tok.User.ID)); u.Email != "admin@x.com" {
		t.Fatalf("user %+v", u)
	}
	_, err := s.admin.GetUser(ctx, "usr_nobody")
	wantCode(t, err, "not_found")
	ev := s.events(0)
	if !slices.ContainsFunc(ev, func(e storedEvent) bool {
		return e.Type == "user.created" && e.NetworkID == nil && e.Data["email"] == "admin@x.com"
	}) {
		t.Fatalf("no server-level user.created: %+v", ev)
	}
	// A network token is refused.
	must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	var nt struct{ Token string }
	must[int](t)(s.admin.Do(ctx, "POST", "/v1/api-tokens", map[string]string{"network": "lab"}, &nt, nil))
	_, err = s.api(nt.Token).GetUser(ctx, tok.User.ID)
	wantCode(t, err, "forbidden")
	err = s.api(nt.Token).DeleteUser(ctx, tok.User.ID)
	wantCode(t, err, "forbidden")
	w := must[*cc.Whoami](t)(s.api(nt.Token).Whoami(ctx))
	if w.NetworkID == nil || w.User != nil {
		t.Fatalf("whoami of a network token %+v", w)
	}
	// Delete: tokens die, user.deleted.
	seq := s.lastSeq()
	if err := s.admin.DeleteUser(ctx, tok.User.ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.api(tok.Token).Whoami(ctx)
	wantCode(t, err, "unauthorized")
	if !hasEventAfter(s.env, seq, "user.deleted") {
		t.Fatal("no user.deleted")
	}
	err = s.admin.DeleteUser(ctx, tok.User.ID)
	wantCode(t, err, "not_found")
	// Signing in again makes a new user.
	if again := s.adminToken("admin@x.com", "sub-admin"); again.User.ID == tok.User.ID {
		t.Fatal("deleted user came back with its ID")
	}
}

func hasEventAfter(e *env, after int64, typ string) bool {
	return slices.ContainsFunc(e.events(after), func(ev storedEvent) bool { return ev.Type == typ })
}

// ---- enrolment by URL ----

var ssoCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// ssoNet makes network lab (grants) whose ACL lets alice in and own tag:db.
func (s *ssoT) ssoNet() {
	s.t.Helper()
	must[*cc.Network](s.t)(s.admin.CreateNetworkWith(context.Background(), cc.NetworkCreate{Name: "lab", Policy: "grants"}))
	s.setACL("lab", &acl.Doc{
		Groups:    map[string][]string{"group:dbas": {"user:alice@x.com"}},
		Members:   []string{"group:dbas", "user:bob@x.com"},
		TagOwners: map[string][]string{"tag:db": {"group:dbas"}},
	})
}

func (s *ssoT) enrol(req cc.InteractiveRegister) *cc.InteractiveStarted {
	s.t.Helper()
	if req.Network == "" {
		req.Network = "lab"
	}
	if req.PublicKey == "" {
		req.PublicKey = wgKey(s.t)
	}
	return must[*cc.InteractiveStarted](s.t)(s.api("").RegisterInteractive(context.Background(), req))
}

// confirm signs in as email in browser b and returns the confirmation
// page and its CSRF token.
func (s *ssoT) confirm(b *http.Client, st *cc.InteractiveStarted, email string) (*http.Response, string, string) {
	s.t.Helper()
	s.idp.SetUser(email, "sub-"+email, true)
	resp, page := get(s.t, b, st.URL)
	m := ssoCSRF.FindStringSubmatch(page)
	if m == nil {
		return resp, page, ""
	}
	return resp, page, m[1]
}

func postForm(t *testing.T, b *http.Client, u string, v url.Values) (int, string) {
	t.Helper()
	resp, err := b.PostForm(u, v)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(body)
}

func (s *ssoT) answer(b *http.Client, id, action, csrf string) int {
	s.t.Helper()
	status, _ := postForm(s.t, b, s.public+"/v1/auth/login/"+id+"/"+action, url.Values{"csrf": {csrf}})
	return status
}

func TestSSO_EnrolByURL(t *testing.T) {
	s := newSSO(t, false)
	s.ssoNet()
	ctx := context.Background()
	pub := wgKey(t)
	st := s.enrol(cc.InteractiveRegister{PublicKey: pub, Name: "laptop", Hostname: "alice-mbp", Tags: []string{"db"}, ListenPort: 51820})
	if len(st.Code) != 6 || !strings.HasPrefix(st.PollToken, "rlr_") || !strings.HasPrefix(st.URL, s.public+"/v1/auth/oidc/start?login=") ||
		!st.ExpiresAt.Equal(testEpoch.Add(10*time.Minute)) {
		t.Fatalf("started %+v", st)
	}
	if r := must[*cc.InteractiveResult](t)(s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)); r.Register != nil || r.Node != nil {
		t.Fatalf("result before approval: %+v", r)
	}
	b := s.browser(nil)
	resp, page, csrf := s.confirm(b, st, "alice@x.com")
	if resp.StatusCode != http.StatusOK || csrf == "" {
		t.Fatalf("confirmation page %d:\n%s", resp.StatusCode, page)
	}
	for _, want := range []string{st.Code, "lab", "laptop", "alice-mbp", "tag:db", "127.0.0.1", "user:alice@x.com"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "<script") || strings.Contains(page, "Warning") {
		t.Errorf("page has a script or an IP warning:\n%s", page)
	}
	h := resp.Header
	if h.Get("Content-Security-Policy") != "default-src 'none'; form-action 'self'; frame-ancestors 'none'" ||
		h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" || !strings.HasPrefix(h.Get("Content-Type"), "text/html") {
		t.Errorf("headers %v", h)
	}
	// The poll waits for the approval (long-poll wakes up).
	done := make(chan *cc.InteractiveResult, 1)
	go func() {
		r, err := s.api("").PollInteractive(ctx, st.ID, st.PollToken, 10*time.Second)
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	time.Sleep(50 * time.Millisecond)
	if status := s.answer(b, st.ID, "approve", csrf); status != http.StatusOK {
		t.Fatalf("approve: %d", status)
	}
	var res *cc.InteractiveResult
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("poll did not wake up")
	}
	if res == nil || res.Register == nil {
		t.Fatalf("result %+v", res)
	}
	n := res.Register.Node
	if n.Owner == nil || *n.Owner != "user:alice@x.com" || n.PublicKey != pub || n.Ephemeral || n.ExpiresAt != nil ||
		n.Name != "laptop" || !slices.Equal(n.Tags, []string{"db"}) || n.ListenPort == nil || *n.ListenPort != 51820 ||
		!strings.HasPrefix(res.Register.NodeKey, "rln_") {
		t.Fatalf("node %+v", res.Register)
	}
	// Delivered once.
	_, err := s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)
	wantCode(t, err, "login_expired")
	// The node works with its key; a second approval is refused.
	must[*cc.NetMap](t)(s.api(res.Register.NodeKey).NetMap(ctx, -1, 0))
	if status := s.answer(b, st.ID, "approve", csrf); status != http.StatusGone && status != http.StatusForbidden {
		t.Fatalf("second approve: %d", status)
	}
	if strings.Contains(s.logs.String(), res.Register.NodeKey) || strings.Contains(s.logs.String(), st.PollToken) {
		t.Fatal("a secret reached the log")
	}
}

func TestSSO_EnrolRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("approve without or with a wrong CSRF, or from another browser", func(t *testing.T) {
		s := newSSO(t, false)
		s.ssoNet()
		st := s.enrol(cc.InteractiveRegister{})
		b := s.browser(nil)
		_, _, csrf := s.confirm(b, st, "alice@x.com")
		wrong := "A" + csrf[1:]
		if wrong == csrf {
			wrong = "B" + csrf[1:]
		}
		for name, tc := range map[string]struct {
			b    *http.Client
			csrf string
		}{
			"no csrf":         {b, ""},
			"wrong csrf":      {b, wrong},
			"another browser": {s.browser(nil), csrf},
		} {
			for _, action := range []string{"approve", "deny"} {
				if status := s.answer(tc.b, st.ID, action, tc.csrf); status != http.StatusForbidden {
					t.Errorf("%s %s: %d", name, action, status)
				}
			}
		}
		if r := must[*cc.InteractiveResult](t)(s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)); r.Register != nil {
			t.Fatal("approved")
		}
		if status := s.answer(b, st.ID, "approve", csrf); status != http.StatusOK {
			t.Fatalf("real approve: %d", status)
		}
	})
	t.Run("deny", func(t *testing.T) {
		s := newSSO(t, false)
		s.ssoNet()
		st := s.enrol(cc.InteractiveRegister{})
		b := s.browser(nil)
		_, _, csrf := s.confirm(b, st, "alice@x.com")
		if status := s.answer(b, st.ID, "deny", csrf); status != http.StatusOK {
			t.Fatalf("deny: %d", status)
		}
		_, err := s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)
		wantCode(t, err, "login_denied")
		// The cookie is gone with the answer: refused either way.
		if status := s.answer(b, st.ID, "approve", csrf); status != http.StatusGone && status != http.StatusForbidden {
			t.Fatalf("approve after deny: %d", status)
		}
	})
	t.Run("not a member", func(t *testing.T) {
		s := newSSO(t, false)
		s.ssoNet()
		st := s.enrol(cc.InteractiveRegister{})
		if resp, _, csrf := s.confirm(s.browser(nil), st, "carol@x.com"); resp.StatusCode != http.StatusForbidden || csrf != "" {
			t.Fatalf("carol: %d", resp.StatusCode)
		}
		_, err := s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)
		wantCode(t, err, "not_member")
	})
	t.Run("tag not owned", func(t *testing.T) {
		s := newSSO(t, false)
		s.ssoNet()
		st := s.enrol(cc.InteractiveRegister{Tags: []string{"db"}})
		if resp, _, _ := s.confirm(s.browser(nil), st, "bob@x.com"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("bob with tag:db: %d", resp.StatusCode)
		}
		_, err := s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)
		wantCode(t, err, "tag_not_owned")
	})
	t.Run("membership checked again at approve", func(t *testing.T) {
		s := newSSO(t, false)
		s.ssoNet()
		st := s.enrol(cc.InteractiveRegister{})
		b := s.browser(nil)
		_, _, csrf := s.confirm(b, st, "bob@x.com")
		s.setACL("lab", &acl.Doc{Members: []string{"user:alice@x.com"}})
		if status := s.answer(b, st.ID, "approve", csrf); status != http.StatusForbidden {
			t.Fatalf("approve after removal: %d", status)
		}
		_, err := s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)
		wantCode(t, err, "not_member")
	})
	t.Run("no ACL: nobody", func(t *testing.T) {
		s := newSSO(t, false)
		must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "grants"}))
		st := s.enrol(cc.InteractiveRegister{})
		if resp, _, _ := s.confirm(s.browser(nil), st, "alice@x.com"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("no ACL: %d", resp.StatusCode)
		}
	})
	t.Run("open network", func(t *testing.T) {
		s := newSSO(t, false)
		must[*cc.Network](t)(s.admin.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "open"}))
		s.setACL("lab", &acl.Doc{Members: []string{"user:alice@x.com"}})
		_, err := s.api("").RegisterInteractive(ctx, cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t)})
		wantCode(t, err, "forbidden")
	})
	t.Run("bad requests", func(t *testing.T) {
		s := newSSO(t, false)
		s.ssoNet()
		k := must[*cc.AuthKey](t)(s.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
		used := wgKey(t)
		must[*cc.RegisterResponse](t)(s.api(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: used}))
		for name, tc := range map[string]struct {
			req  cc.InteractiveRegister
			code string
		}{
			"no network":      {cc.InteractiveRegister{PublicKey: wgKey(t)}, "validation_failed"},
			"unknown network": {cc.InteractiveRegister{Network: "nope", PublicKey: wgKey(t)}, "not_found"},
			"bad key":         {cc.InteractiveRegister{Network: "lab", PublicKey: "x"}, "validation_failed"},
			"bad name":        {cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t), Name: "Bad_Name"}, "validation_failed"},
			"bad tag":         {cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t), Tags: []string{"tag:db"}}, "validation_failed"},
			"bad hostname":    {cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t), Hostname: "a\x00b"}, "validation_failed"},
			"key taken":       {cc.InteractiveRegister{Network: "lab", PublicKey: used}, "conflict"},
		} {
			_, err := s.api("").RegisterInteractive(ctx, tc.req)
			if err == nil {
				t.Errorf("%s: accepted", name)
				continue
			}
			wantCode(t, err, tc.code)
		}
		_, err := s.api("").Do(ctx, "POST", "/v1/register/interactive", map[string]any{"network": "lab", "public_key": wgKey(t), "ephemeral": true}, nil, nil)
		wantCode(t, err, "invalid_request") // SSO machines are persistent (Q37)
	})
}

func TestSSO_PollTokens(t *testing.T) {
	s := newSSO(t, false)
	s.ssoNet()
	ctx := context.Background()
	a, b := s.enrol(cc.InteractiveRegister{}), s.enrol(cc.InteractiveRegister{})
	for _, tok := range []string{b.PollToken, "rlr_x", "rln_x", ""} { // another login's, garbage, a node key, none
		_, err := s.api("").PollInteractive(ctx, a.ID, tok, 0)
		wantCode(t, err, "unauthorized")
	}
	_, err := s.api("").Do(ctx, "GET", "/v1/register/interactive/"+a.ID+"?wait=61", nil, nil, nil)
	wantCode(t, err, "unauthorized") // the token is checked first
	_, err = (&cc.Client{BaseURL: s.public, Token: a.PollToken, HTTP: s.hs.Client()}).Do(ctx, "GET", "/v1/register/interactive/"+a.ID+"?wait=61", nil, nil, nil)
	wantCode(t, err, "invalid_request")
	// Admin logins are not polled.
	st, _ := s.startAdmin("")
	_, err = s.api("").PollInteractive(ctx, st.ID, a.PollToken, 0)
	wantCode(t, err, "unauthorized")
	// Expired.
	s.clock.Advance(10*time.Minute + time.Second)
	_, err = s.api("").PollInteractive(ctx, a.ID, a.PollToken, 0)
	wantCode(t, err, "login_expired")
	if resp, _, _ := s.confirm(s.browser(nil), b, "alice@x.com"); resp.StatusCode != http.StatusGone {
		t.Fatalf("expired start: %d", resp.StatusCode)
	}
}

// The confirmation page warns when the browser is not where the request
// came from; behind a trusted proxy both IPs are the clients'.
func TestSSO_ConfirmWarnsOnOtherIP(t *testing.T) {
	s := newSSO(t, false, func(_ *control.OIDCConfig, c *control.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	s.ssoNet()
	ctx := context.Background()
	var st cc.InteractiveStarted
	must[int](t)(s.api("").Do(ctx, "POST", "/v1/register/interactive", cc.InteractiveRegister{Network: "lab", PublicKey: wgKey(t)},
		&st, http.Header{"X-Forwarded-For": {"198.51.100.7"}}))
	b := s.browser(nil)
	b.Transport = xff{s.hs.Client().Transport, "203.0.113.9"}
	_, page, _ := s.confirm(b, &st, "alice@x.com")
	if !strings.Contains(page, "Warning") || !strings.Contains(page, "198.51.100.7") || !strings.Contains(page, "203.0.113.9") {
		t.Fatalf("no warning:\n%s", page)
	}
	if strings.Contains(page, "<td>127.0.0.1") || strings.Contains(page, "(127.0.0.1)") {
		t.Fatalf("the proxy's IP shown:\n%s", page)
	}
}

type xff struct {
	rt http.RoundTripper
	ip string
}

func (x xff) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", x.ip)
	return x.rt.RoundTrip(r)
}

// ---- reauth ----

func TestSSO_Reauth(t *testing.T) {
	s := newSSO(t, false)
	s.ssoNet()
	ctx := context.Background()
	st := s.enrol(cc.InteractiveRegister{Name: "laptop"})
	b := s.browser(nil)
	_, _, csrf := s.confirm(b, st, "alice@x.com")
	if s.answer(b, st.ID, "approve", csrf) != http.StatusOK {
		t.Fatal("approve")
	}
	reg := must[*cc.InteractiveResult](t)(s.api("").PollInteractive(ctx, st.ID, st.PollToken, 0)).Register
	node := s.api(reg.NodeKey)

	// Its key expires.
	if _, err := s.db.Exec(`UPDATE nodes SET key_expires_at = ? WHERE id = ?`, testEpoch.Add(-time.Second).UnixMilli(), reg.Node.ID); err != nil {
		t.Fatal(err)
	}
	_, err := node.Self(ctx)
	wantCode(t, err, "key_expired")

	// Another person cannot sign it in.
	ra := must[*cc.InteractiveStarted](t)(node.Reauth(ctx))
	if resp, page, _ := s.confirm(s.browser(nil), ra, "bob@x.com"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob reauths alice's machine: %d\n%s", resp.StatusCode, page)
	}
	_, err = s.api("").PollInteractive(ctx, ra.ID, ra.PollToken, 0)
	wantCode(t, err, "login_denied")

	// Its owner can.
	ra = must[*cc.InteractiveStarted](t)(node.Reauth(ctx))
	b = s.browser(nil)
	_, page, csrf := s.confirm(b, ra, "alice@x.com")
	if !strings.Contains(page, "laptop") || !strings.Contains(page, ra.Code) {
		t.Fatalf("reauth page:\n%s", page)
	}
	seq := s.lastSeq()
	if s.answer(b, ra.ID, "approve", csrf) != http.StatusOK {
		t.Fatal("approve reauth")
	}
	res := must[*cc.InteractiveResult](t)(s.api("").PollInteractive(ctx, ra.ID, ra.PollToken, 0))
	if res.Node == nil || res.Node.ID != reg.Node.ID || res.Node.IP != reg.Node.IP || res.Node.Name != "laptop" ||
		res.Node.PublicKey != reg.Node.PublicKey || res.Node.KeyStatus != "active" {
		t.Fatalf("reauth result %+v", res)
	}
	if self := must[*cc.Node](t)(node.Self(ctx)); self.ID != reg.Node.ID {
		t.Fatal(self)
	}
	if !hasEventAfter(s.env, seq, "node.updated") {
		t.Fatal("no node.updated")
	}

	// Machines enrolled with an auth key do not reauth.
	k := must[*cc.AuthKey](t)(s.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	m := must[*cc.RegisterResponse](t)(s.api(k.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	_, err = s.api(m.NodeKey).Reauth(ctx)
	wantCode(t, err, "forbidden")

	// Deleting the person removes the machine (user_deleted).
	seq = s.lastSeq()
	us := must[[]cc.User](t)(s.admin.ListUsers(ctx))
	for _, u := range us {
		if u.Email == "alice@x.com" {
			if err := s.admin.DeleteUser(ctx, u.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err = node.Self(ctx)
	wantCode(t, err, "unauthorized")
	if !slices.ContainsFunc(s.events(seq), func(e storedEvent) bool {
		return e.Type == "node.removed" && e.Data["reason"] == "user_deleted" && e.Data["id"] == reg.Node.ID
	}) {
		t.Fatal("no node.removed user_deleted")
	}
}

// Nothing secret reaches the log, even when sign-ins fail.
func TestSSO_NoSecretsInLogs(t *testing.T) {
	s := newSSO(t, false)
	s.ssoNet()
	st, verifier, code, _ := s.adminSignIn("admin@x.com", "sub-admin")
	tok := must[*cc.LoginTokenResult](t)(s.api("").FinishLogin(context.Background(), st.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier}))
	s.idp.SetAttack(oidctest.BadNonce)
	s.adminSignIn("admin@x.com", "sub-admin")
	s.idp.SetAttack(oidctest.None)
	e := s.enrol(cc.InteractiveRegister{})
	b := s.browser(nil)
	_, _, csrf := s.confirm(b, e, "alice@x.com")
	s.answer(b, e.ID, "approve", csrf)
	var cookies []string
	u, _ := url.Parse(s.public)
	for _, c := range b.Jar.Cookies(u) {
		cookies = append(cookies, c.Value)
	}
	logs := s.logs.String()
	if !strings.Contains(logs, "nonce") {
		t.Fatalf("the failed sign-in was not logged:\n%s", logs)
	}
	for _, secret := range append([]string{tok.Token, code, verifier, e.PollToken, csrf}, cookies...) {
		if secret != "" && strings.Contains(logs, secret) {
			t.Fatalf("log contains a secret %q:\n%s", secret, logs)
		}
	}
	for _, re := range []string{`rl[tnr]_[a-z0-9]{20,}`} {
		if regexp.MustCompile(re).MatchString(logs) {
			t.Fatalf("log matches %s:\n%s", re, logs)
		}
	}
}
