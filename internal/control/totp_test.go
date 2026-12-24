package control_test

import (
	"context"
	"database/sql"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
)

// RFC 6238 appendix B (SHA-1), last 6 digits.
func TestTOTP_RFC6238Vectors(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := control.TOTPCode(secret, time.Unix(at, 0)); got != want {
			t.Errorf("T=%d: %s, want %s", at, got, want)
		}
	}
}

func signIn(email, pw, code string) map[string]string {
	m := map[string]string{"email": email, "password": pw}
	if code != "" {
		m["code"] = code
	}
	return m
}

// enableTOTP turns two-factor on for b's person.
func enableTOTP(t *testing.T, e *env, b *browser, pw string) (secret string, recovery []string) {
	t.Helper()
	var start struct{ Secret, URI string }
	b.want(201, "POST", "/v1/me/totp", map[string]string{"password": pw}, &start)
	if !strings.HasPrefix(start.URI, "otpauth://totp/relnet:") || !strings.Contains(start.URI, "secret="+start.Secret+"&issuer=relnet") {
		t.Fatalf("uri %q", start.URI)
	}
	var done struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	b.want(200, "POST", "/v1/me/totp/confirm", map[string]string{"code": control.TOTPCode(start.Secret, e.clock.Now())}, &done)
	if len(done.RecoveryCodes) != 10 {
		t.Fatalf("recovery codes %v", done.RecoveryCodes)
	}
	return start.Secret, done.RecoveryCodes
}

func totpOn(b *browser) bool {
	b.t.Helper()
	var me struct {
		User struct {
			TOTPEnabled bool `json:"totp_enabled"`
		} `json:"user"`
	}
	b.want(200, "GET", "/v1/me", nil, &me)
	return me.User.TOTPEnabled
}

func TestTOTP_EnableSignInDisable(t *testing.T) {
	e := newEnv(t)
	a := setupAdmin(t, e)
	const email, path = "admin@example.com", "/v1/auth/session"
	other := e.browser()
	other.want(201, "POST", path, signIn(email, adminPass, ""), nil)

	a.wantCode(409, "totp_not_started", "POST", "/v1/me/totp/confirm", map[string]string{"code": "123456"})
	a.wantCode(403, "invalid_credentials", "POST", "/v1/me/totp", map[string]string{"password": "not my password"})
	// A setup that is not confirmed changes nothing.
	a.want(201, "POST", "/v1/me/totp", map[string]string{"password": adminPass}, nil)
	a.wantCode(403, "totp_invalid", "POST", "/v1/me/totp/confirm", map[string]string{"code": "nope"})
	e.browser().want(201, "POST", path, signIn(email, adminPass, ""), nil)
	if totpOn(a) {
		t.Fatal("on before it was confirmed")
	}

	secret, recovery := enableTOTP(t, e, a, adminPass)
	if !totpOn(a) {
		t.Fatal("not on")
	}
	other.wantCode(401, "unauthorized", "GET", "/v1/me", nil) // other sessions ended
	a.wantCode(409, "totp_enabled", "POST", "/v1/me/totp", map[string]string{"password": adminPass})

	b := e.browser()
	b.wantCode(401, "totp_required", "POST", path, signIn(email, adminPass, ""))
	b.wantCode(401, "unauthorized", "GET", "/v1/me", nil) // no session from the first factor
	// A wrong password never tells that there is a second factor.
	b.wantCode(401, "invalid_credentials", "POST", path, signIn(email, "wrong password", ""))
	// The database holds neither the secret nor the recovery codes.
	var sealed []byte
	var stored string
	if err := e.db.QueryRow(`SELECT totp_secret, totp_recovery FROM users WHERE email = ?`, email).Scan(&sealed, &stored); err != nil {
		t.Fatal(err)
	}
	raw, _ := base32.StdEncoding.DecodeString(secret)
	if strings.Contains(string(sealed), string(raw)) || strings.Contains(stored, recovery[0]) {
		t.Fatal("a secret in the clear in the database")
	}

}

func TestTOTP_TurnOffTakesBothFactors(t *testing.T) {
	e := newEnv(t)
	a := setupAdmin(t, e)
	_, recovery := enableTOTP(t, e, a, adminPass)
	// Turning it off takes both factors; a recovery code is one.
	a.wantCode(403, "totp_required", "POST", "/v1/me/totp/disable", map[string]string{"password": adminPass})
	a.wantCode(403, "invalid_credentials", "POST", "/v1/me/totp/disable", map[string]string{"password": "not my password", "code": recovery[0]})
	a.want(204, "POST", "/v1/me/totp/disable", map[string]string{"password": adminPass, "code": recovery[0]}, nil)
	if totpOn(a) {
		t.Fatal("still on")
	}
}

func TestTOTP_CodesWorkOnce(t *testing.T) {
	e := newEnv(t)
	const email, path = "admin@example.com", "/v1/auth/session"
	secret, _ := enableTOTP(t, e, setupAdmin(t, e), adminPass)
	b := e.browser()
	// The code that confirmed the setup is spent.
	b.wantCode(401, "totp_invalid", "POST", path, signIn(email, adminPass, control.TOTPCode(secret, e.clock.Now())))
	e.clock.Advance(30 * time.Second)
	code := control.TOTPCode(secret, e.clock.Now())
	b.want(201, "POST", path, signIn(email, adminPass, code[:3]+" "+code[3:]), nil)
	b.wantCode(401, "totp_invalid", "POST", path, signIn(email, adminPass, code))
	e.clock.Advance(5 * time.Minute)
	b.wantCode(401, "totp_invalid", "POST", path, signIn(email, adminPass, control.TOTPCode(secret, e.clock.Now().Add(-2*time.Minute))))
}

func TestTOTP_RecoveryCodesWorkOnce(t *testing.T) {
	e := newEnv(t)
	_, recovery := enableTOTP(t, e, setupAdmin(t, e), adminPass)
	b := e.browser()
	b.want(201, "POST", "/v1/auth/session", signIn("admin@example.com", adminPass, strings.ToUpper(recovery[3])), nil)
	b.wantCode(401, "totp_invalid", "POST", "/v1/auth/session", signIn("admin@example.com", adminPass, recovery[3]))
	b.want(201, "POST", "/v1/auth/session", signIn("admin@example.com", adminPass, recovery[4]), nil)
}

// Codes are limited per account on their own: past the burst even a right
// one waits.
func TestTOTP_RateLimited(t *testing.T) {
	e := newEnv(t)
	a := setupAdmin(t, e)
	secret, _ := enableTOTP(t, e, a, adminPass)
	pk := int64(0)
	if err := e.db.QueryRow(`SELECT pk FROM users`).Scan(&pk); err != nil {
		t.Fatal(err)
	}
	e.srv.SpendTOTPAttempts(pk)
	e.clock.Advance(time.Minute)
	e.browser().wantCode(429, "rate_limited", "POST", "/v1/auth/session",
		signIn("admin@example.com", adminPass, control.TOTPCode(secret, e.clock.Now())))
	a.wantCode(429, "rate_limited", "POST", "/v1/me/totp/disable",
		map[string]string{"password": adminPass, "code": control.TOTPCode(secret, e.clock.Now())})
}

func TestTOTP_ResetByAdminAndOnServer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := setupAdmin(t, e)
	if _, err := e.admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	var inv struct{ Secret string }
	admin.want(201, "POST", "/v1/networks/lab/invites", nil, &inv)
	bea := e.browser()
	var in sessionOut
	bea.want(201, "POST", "/v1/invites/accept", map[string]string{"secret": inv.Secret, "email": "bea@example.com", "password": adminPass}, &in)
	enableTOTP(t, e, bea, adminPass)
	enableTOTP(t, e, admin, adminPass)

	bea.wantCode(403, "forbidden", "DELETE", "/v1/users/"+in.User.ID+"/totp", nil)
	admin.want(204, "DELETE", "/v1/users/"+in.User.ID+"/totp", nil, nil)
	if totpOn(bea) {
		t.Fatal("still on after the admin's reset")
	}
	if ev := admin.lastEvent("user.totp_disabled"); ev["email"] != "bea@example.com" || ev["via"] != "admin" || ev["by"] != "user:admin@example.com" {
		t.Fatalf("event %v", ev)
	}
	if ev := admin.lastEvent("user.totp_enabled"); ev["email"] != "admin@example.com" || ev["via"] != "account" || ev["totp_enabled"] != true {
		t.Fatalf("event %v", ev)
	}
	// Nothing to turn off: no second event.
	admin.want(204, "DELETE", "/v1/users/"+in.User.ID+"/totp", nil, nil)
	var n int
	if err := e.db.QueryRow(`SELECT count(*) FROM events WHERE type = 'user.totp_disabled'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("user.totp_disabled events: %d %v", n, err)
	}
	// A link that sets a new password is not a way around the second factor.
	enableTOTP(t, e, bea, adminPass)
	link := admin.reset(in.User.ID)
	b2 := e.browser()
	b2.want(204, "POST", "/v1/password-resets/accept", map[string]string{"secret": link, "password": "another password"}, nil)
	b2.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	b2.wantCode(401, "totp_required", "POST", "/v1/auth/session", signIn("bea@example.com", "another password", ""))
	var adminID string
	if err := e.db.QueryRow(`SELECT id FROM users WHERE role = 'admin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	admin.wantCode(403, "admin_totp", "DELETE", "/v1/users/"+adminID+"/totp", nil)

	if err := control.ResetTOTP(ctx, e.db, "ADMIN@example.com"); err != nil {
		t.Fatal(err)
	}
	admin.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	e.browser().want(201, "POST", "/v1/auth/session", signIn("admin@example.com", adminPass, ""), nil)
	if err := control.ResetTOTP(ctx, e.db, "nobody@example.com"); err == nil {
		t.Fatal("reset of an unknown account")
	}
	var enabled sql.NullInt64
	if err := e.db.QueryRow(`SELECT totp_enabled_at FROM users WHERE role = 'admin'`).Scan(&enabled); err != nil || enabled.Valid {
		t.Fatalf("totp_enabled_at %v %v", enabled, err)
	}
}
