package control_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// browser is an HTTP client with a cookie jar, like the panel in a browser:
// it sends Origin on requests that change something (unless noOrigin).
type browser struct {
	t        *testing.T
	e        *env
	hc       *http.Client
	noOrigin bool
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: e.t, e: e, hc: &http.Client{Jar: jar}}
}

// do sends body (JSON) and decodes the answer into out (if not nil); it
// returns the status and the problem code ("" if none).
func (b *browser) do(method, path string, body, out any) (int, string) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, b.e.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && !b.noOrigin {
		req.Header.Set("Origin", b.e.url)
	}
	res, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 400 {
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &p)
		return res.StatusCode, p.Code
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			b.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return res.StatusCode, ""
}

func (b *browser) want(status int, method, path string, body, out any) {
	b.t.Helper()
	if got, code := b.do(method, path, body, out); got != status {
		b.t.Fatalf("%s %s = %d %s, want %d", method, path, got, code, status)
	}
}

func (b *browser) wantCode(status int, code, method, path string, body any) {
	b.t.Helper()
	if got, c := b.do(method, path, body, nil); got != status || c != code {
		b.t.Fatalf("%s %s = %d %q, want %d %q", method, path, got, c, status, code)
	}
}

type sessionOut struct {
	User struct {
		ID    string  `json:"id"`
		Email string  `json:"email"`
		Role  *string `json:"role"`
	} `json:"user"`
	ExpiresAt time.Time `json:"expires_at"`
}

const adminPass = "correct horse battery"

// setupAdmin creates the first admin account and returns its browser.
func setupAdmin(t *testing.T, e *env) *browser {
	t.Helper()
	code, err := e.srv.SetupCode(context.Background())
	if err != nil || code == "" {
		t.Fatalf("setup code %q %v", code, err)
	}
	b := e.browser()
	var out sessionOut
	b.want(201, "POST", "/v1/setup", map[string]string{"code": code, "email": "Admin@Example.com", "name": "Ada", "password": adminPass}, &out)
	if out.User.Email != "admin@example.com" || out.User.Role == nil || *out.User.Role != "admin" {
		t.Fatalf("setup user %+v", out.User)
	}
	return b
}

func TestLocal_Setup(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	var st struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	b.want(200, "GET", "/v1/setup", nil, &st)
	if !st.NeedsSetup {
		t.Fatal("a new server does not need setup")
	}
	code, _ := e.srv.SetupCode(context.Background())
	acct := map[string]string{"email": "a@example.com", "password": adminPass}
	acct["code"] = "wrong"
	b.wantCode(403, "setup_code_invalid", "POST", "/v1/setup", acct)
	acct["code"], acct["password"] = code, "short"
	b.wantCode(422, "validation_failed", "POST", "/v1/setup", acct)
	// A new code replaces the old one.
	newCode, _ := e.srv.SetupCode(context.Background())
	acct["password"] = adminPass
	b.wantCode(403, "setup_code_invalid", "POST", "/v1/setup", acct)
	acct["code"] = newCode
	b.want(201, "POST", "/v1/setup", acct, nil)

	// The cookie is a session: whoami (GET, no Origin needed) knows who.
	var who struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	b.want(200, "GET", "/v1/whoami", nil, &who)
	if who.User.Email != "a@example.com" {
		t.Fatalf("whoami %+v", who)
	}
	b.want(200, "GET", "/v1/setup", nil, &st)
	if st.NeedsSetup {
		t.Fatal("still needs setup")
	}
	e.browser().wantCode(409, "setup_done", "POST", "/v1/setup", acct)
	if c, err := e.srv.SetupCode(context.Background()); err != nil || c != "" {
		t.Fatalf("setup code after setup: %q %v", c, err)
	}
	// user.created, server-level.
	var n int
	if err := e.db.QueryRow(`SELECT count(*) FROM events WHERE type = 'user.created' AND network_id IS NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("user.created events: %d %v", n, err)
	}
}

func TestLocal_SessionCookieNeedsSameOrigin(t *testing.T) {
	e := newEnv(t)
	b := setupAdmin(t, e)
	b.noOrigin = true
	b.wantCode(403, "cross_origin", "POST", "/v1/networks", map[string]string{"name": "lab"})
	b.noOrigin = false
	b.want(201, "POST", "/v1/networks", map[string]string{"name": "lab"}, nil)
	// Another origin: refused too.
	req, _ := http.NewRequest("DELETE", e.url+"/v1/networks/lab", nil)
	req.Header.Set("Origin", "https://evil.example")
	res, err := b.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("cross-origin DELETE = %d", res.StatusCode)
	}
	// Bearer tokens (CLI) need no Origin.
	if _, err := e.admin.CreateNetwork(context.Background(), "prod"); err != nil {
		t.Fatal(err)
	}
}

func TestLocal_SignInAndOut(t *testing.T) {
	e := newEnv(t)
	setupAdmin(t, e)
	b := e.browser()
	b.wantCode(401, "unauthorized", "GET", "/v1/networks", nil)
	b.wantCode(401, "invalid_credentials", "POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": "wrong password"})
	b.wantCode(401, "invalid_credentials", "POST", "/v1/auth/session", map[string]string{"email": "nobody@example.com", "password": adminPass})
	var out sessionOut
	b.want(201, "POST", "/v1/auth/session", map[string]string{"email": " ADMIN@example.com ", "password": adminPass}, &out)
	if !out.ExpiresAt.Equal(testEpoch.Add(12 * time.Hour)) {
		t.Fatalf("expires %v", out.ExpiresAt)
	}
	b.want(200, "GET", "/v1/networks", nil, nil)
	b.want(204, "DELETE", "/v1/auth/session", nil, nil)
	b.wantCode(401, "unauthorized", "GET", "/v1/networks", nil)

	// Sessions last 12 h.
	b.want(201, "POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": adminPass}, nil)
	e.clock.Advance(12*time.Hour - time.Minute)
	b.want(200, "GET", "/v1/networks", nil, nil)
	e.clock.Advance(2 * time.Minute)
	b.wantCode(401, "unauthorized", "GET", "/v1/networks", nil)
}

// Guessing is rate limited (per IP and per email): a burst of wrong
// passwords, then 429 even for the right one.
func TestLocal_SignInRateLimited(t *testing.T) {
	e := newEnv(t)
	setupAdmin(t, e)
	b := e.browser()
	for i := 0; ; i++ {
		st, code := b.do("POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": "nope nope nope"}, nil)
		if st == 429 {
			break
		}
		if st != 401 || code != "invalid_credentials" || i > 10 {
			t.Fatalf("attempt %d: %d %q", i, st, code)
		}
	}
	b.wantCode(429, "rate_limited", "POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": adminPass})
}

func TestLocal_InviteFlow(t *testing.T) {
	e := newEnv(t, func(c *control.Config) { c.PublicURL = "https://ctl.example.com" })
	ctx := context.Background()
	admin := setupAdmin(t, e)
	admin.e.url = e.url
	if _, err := e.admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.CreateNetwork(ctx, "prod"); err != nil {
		t.Fatal(err)
	}
	var inv struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
		URL    string `json:"url"`
		Status string `json:"status"`
		Role   string `json:"role"`
	}
	admin.want(201, "POST", "/v1/networks/lab/invites", nil, &inv)
	if inv.Status != "pending" || inv.Role != "user" || !strings.HasPrefix(inv.Secret, "rli_") ||
		inv.URL != "https://ctl.example.com/invite#"+inv.Secret {
		t.Fatalf("invite %+v", inv)
	}

	guest := e.browser()
	var look struct {
		Network struct {
			Name string `json:"name"`
		} `json:"network"`
	}
	guest.want(200, "POST", "/v1/invites/lookup", map[string]string{"secret": inv.Secret}, &look)
	if look.Network.Name != "lab" {
		t.Fatalf("lookup %+v", look)
	}
	// The admin's email is taken.
	guest.wantCode(409, "user_email_conflict", "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "admin@example.com", "password": "guest password"})
	var acc sessionOut
	guest.want(201, "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "bea@example.com", "name": "Bea", "password": "guest password"}, &acc)
	if acc.User.Role == nil || *acc.User.Role != "user" {
		t.Fatalf("guest %+v", acc.User)
	}
	// Single use.
	e.browser().wantCode(404, "invite_invalid", "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "carl@example.com", "password": "guest password"})
	var invs struct {
		Data []struct {
			Status string  `json:"status"`
			UsedBy *string `json:"used_by"`
		} `json:"data"`
	}
	admin.want(200, "GET", "/v1/networks/lab/invites", nil, &invs)
	if len(invs.Data) != 1 || invs.Data[0].Status != "used" || invs.Data[0].UsedBy == nil || *invs.Data[0].UsedBy != "bea@example.com" {
		t.Fatalf("invites %+v", invs)
	}

	// A user is not an admin.
	guest.wantCode(403, "forbidden", "GET", "/v1/networks", nil)
	guest.wantCode(403, "forbidden", "POST", "/v1/networks/lab/auth-keys", map[string]any{})
	guest.want(200, "GET", "/v1/whoami", nil, nil)
	var me struct {
		Networks []struct {
			Name string `json:"name"`
		} `json:"networks"`
	}
	guest.want(200, "GET", "/v1/me", nil, &me)
	if len(me.Networks) != 1 || me.Networks[0].Name != "lab" {
		t.Fatalf("me %+v", me)
	}

	// Their own machine: a personal key enrolls a node they own.
	guest.wantCode(404, "not_found", "POST", "/v1/me/auth-keys", map[string]string{"network": "prod"})
	var key struct {
		Key       string    `json:"key"`
		Reusable  bool      `json:"reusable"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	guest.want(201, "POST", "/v1/me/auth-keys", map[string]string{"network": "lab"}, &key)
	if key.Reusable || !key.ExpiresAt.Equal(testEpoch.Add(time.Hour)) {
		t.Fatalf("personal key %+v", key)
	}
	reg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "bea-laptop"}))
	if reg.Node.Owner == nil || *reg.Node.Owner != "user:bea@example.com" {
		t.Fatalf("owner %v", reg.Node.Owner)
	}
	other := must[*cc.RegisterResponse](t)(e.client(must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})).Key).
		Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	var machines struct {
		Data []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	guest.want(200, "GET", "/v1/me/machines", nil, &machines)
	if len(machines.Data) != 1 || machines.Data[0].Name != "bea-laptop" {
		t.Fatalf("machines %+v", machines)
	}

	// Access grants that name them or their machines.
	for _, g := range []cc.AccessCreate{
		{Subject: "node:bea-laptop", Target: "node:db", Ports: []int{5432}},
		{Subject: "user:bea@example.com", Target: "node:db", Ports: []int{22}},
		{Subject: "node:db", Target: "node:db", Ports: []int{80}},
	} {
		if _, err := e.admin.CreateAccess(ctx, "lab", g); err != nil {
			t.Fatal(err)
		}
	}
	var access struct {
		Data []struct {
			Subject string `json:"subject"`
		} `json:"data"`
	}
	guest.want(200, "GET", "/v1/me/access", nil, &access)
	if len(access.Data) != 2 {
		t.Fatalf("access %+v", access)
	}

	// They delete their own machines only.
	guest.wantCode(404, "not_found", "DELETE", "/v1/me/machines/"+other.Node.ID, nil)
	guest.want(204, "DELETE", "/v1/me/machines/"+reg.Node.ID, nil, nil)
	guest.want(200, "GET", "/v1/me/machines", nil, &machines)
	if len(machines.Data) != 0 {
		t.Fatalf("machines after delete %+v", machines)
	}
}

func TestLocal_InviteRevokedOrExpired(t *testing.T) {
	e := newEnv(t)
	admin := setupAdmin(t, e)
	if _, err := e.admin.CreateNetwork(context.Background(), "lab"); err != nil {
		t.Fatal(err)
	}
	var a, b struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
		URL    string `json:"url"`
	}
	admin.want(201, "POST", "/v1/networks/lab/invites", map[string]string{"ttl": "1h"}, &a)
	admin.want(201, "POST", "/v1/networks/lab/invites", nil, &b)
	if a.URL != "" {
		t.Fatalf("url without a public URL: %q", a.URL)
	}
	admin.want(204, "DELETE", "/v1/networks/lab/invites/"+b.ID, nil, nil)
	g := e.browser()
	g.wantCode(404, "invite_invalid", "POST", "/v1/invites/lookup", map[string]string{"secret": b.Secret})
	e.clock.Advance(61 * time.Minute)
	g.wantCode(404, "invite_invalid", "POST", "/v1/invites/accept",
		map[string]string{"secret": a.Secret, "email": "x@example.com", "password": "guest password"})
	admin.wantCode(404, "not_found", "DELETE", "/v1/networks/lab/invites/inv_nope", nil)
}

func TestLocal_PasswordChangeAndReset(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := setupAdmin(t, e)
	other := e.browser()
	other.want(201, "POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": adminPass}, nil)

	a.wantCode(403, "invalid_credentials", "PUT", "/v1/me/password", map[string]string{"current": "wrong", "new": "a new password"})
	a.want(204, "PUT", "/v1/me/password", map[string]string{"current": adminPass, "new": "a new password"}, nil)
	a.wantCode(401, "unauthorized", "GET", "/v1/me", nil) // every session ends
	other.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	a.want(201, "POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": "a new password"}, nil)

	// The last admin cannot be deleted.
	var me struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	a.want(200, "GET", "/v1/me", nil, &me)
	a.wantCode(409, "last_admin", "DELETE", "/v1/users/"+me.User.ID, nil)

	// Recovery on the server.
	pw, err := control.ResetPassword(ctx, e.db, "ADMIN@example.com")
	if err != nil || len(pw) < 10 {
		t.Fatalf("reset: %q %v", pw, err)
	}
	a.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	e.browser().want(201, "POST", "/v1/auth/session", map[string]string{"email": "admin@example.com", "password": pw}, nil)
	if _, err := control.ResetPassword(ctx, e.db, "nobody@example.com"); err == nil {
		t.Fatal("reset of an unknown account")
	}
	// SetupCodeFor works offline and gives nothing once set up.
	if c, err := control.SetupCodeFor(ctx, e.db); err != nil || c != "" {
		t.Fatalf("offline setup code %q %v", c, err)
	}
	var hash sql.NullString
	if err := e.db.QueryRow(`SELECT password_hash FROM users WHERE email = 'admin@example.com'`).Scan(&hash); err != nil ||
		!strings.HasPrefix(hash.String, "pbkdf2-sha256$") {
		t.Fatalf("stored hash %q %v", hash.String, err)
	}
}

// With a panel, every path outside /v1 is the panel's; the API keeps its
// JSON 404s.
func TestLocal_PanelOwnsNonAPIPaths(t *testing.T) {
	e := newEnv(t, func(c *control.Config) {
		c.Panel = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "panel "+r.URL.Path) })
	})
	for path, want := range map[string]string{"/": "panel /", "/setup": "panel /setup", "/machines/db": "panel /machines/db"} {
		res, err := http.Get(e.url + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != want {
			t.Fatalf("GET %s = %q", path, b)
		}
	}
	res, err := http.Get(e.url + "/v1/nope")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 || res.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("GET /v1/nope = %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
}
