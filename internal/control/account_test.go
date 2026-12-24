package control_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
)

type sessionsOut struct {
	Data []struct {
		ID        string  `json:"id"`
		Current   bool    `json:"current"`
		IP        *string `json:"ip"`
		UserAgent *string `json:"user_agent"`
	} `json:"data"`
}

func (e *env) signIn(email, pw string) *browser {
	e.t.Helper()
	b := e.browser()
	b.want(201, "POST", "/v1/auth/session", obj{"email": email, "password": pw}, nil)
	return b
}

func (b *browser) reset(userID string) (secret string) {
	b.t.Helper()
	var out struct {
		Secret string `json:"secret"`
		UserID string `json:"user_id"`
	}
	b.want(201, "POST", "/v1/users/"+userID+"/password-reset", nil, &out)
	if !strings.HasPrefix(out.Secret, "rlp_") || out.UserID != userID {
		b.t.Fatalf("reset %+v", out)
	}
	return out.Secret
}

// lastEvent is the data of the newest event of typ.
func (b *browser) lastEvent(typ string) map[string]any {
	b.t.Helper()
	var out struct {
		Data []struct {
			Data json.RawMessage `json:"data"`
		} `json:"data"`
	}
	b.want(200, "GET", "/v1/events?type="+typ, nil, &out)
	if len(out.Data) == 0 {
		b.t.Fatalf("no %s", typ)
	}
	raw := out.Data[len(out.Data)-1].Data
	if strings.Contains(string(raw), "rlp_") || strings.Contains(string(raw), "pbkdf2") {
		b.t.Fatalf("%s carries a secret: %s", typ, raw)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

func TestAccount_Sessions(t *testing.T) {
	e, admin := rolesEnv(t)
	bea, _ := e.join(admin, "bea@example.com", "user")
	b2, b3 := e.signIn("bea@example.com", "guest password"), e.signIn("bea@example.com", "guest password")
	var ss, as sessionsOut
	bea.want(200, "GET", "/v1/me/sessions", nil, &ss)
	if len(ss.Data) != 3 || !ss.Data[2].Current || ss.Data[0].Current || ss.Data[0].IP == nil || *ss.Data[0].IP != "127.0.0.1" ||
		ss.Data[0].UserAgent == nil || !strings.HasPrefix(*ss.Data[0].UserAgent, "Go-http-client") {
		t.Fatalf("sessions %+v", ss)
	}
	// Nobody sees or ends somebody else's.
	admin.want(200, "GET", "/v1/me/sessions", nil, &as)
	if len(as.Data) != 1 {
		t.Fatalf("admin's sessions %+v", as)
	}
	bea.wantCode(404, "not_found", "DELETE", "/v1/me/sessions/"+as.Data[0].ID, nil)
	bea.want(204, "DELETE", "/v1/me/sessions/"+ss.Data[0].ID, nil, nil) // the newest: b3
	b3.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	b2.want(204, "DELETE", "/v1/me/sessions", nil, nil)
	b2.want(200, "GET", "/v1/me", nil, nil)
	bea.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	admin.want(200, "GET", "/v1/me", nil, nil)
}

func TestAccount_ChangePassword(t *testing.T) {
	e, admin := rolesEnv(t)
	bea, u := e.join(admin, "bea@example.com", "user")
	link := admin.reset(u.ID)
	bea.wantCode(422, "validation_failed", "PUT", "/v1/me/password", obj{"current": "guest password", "new": "guest password"})
	bea.want(204, "PUT", "/v1/me/password", obj{"current": "guest password", "new": "second password"}, nil)
	bea.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	e.browser().wantCode(404, "reset_invalid", "POST", "/v1/password-resets/lookup", obj{"secret": link})
	if ev := admin.lastEvent("user.password_changed"); ev["email"] != "bea@example.com" || ev["via"] != "account" || ev["by"] != "user:bea@example.com" {
		t.Fatalf("event %v", ev)
	}
	// Guessing with somebody's session stops, also with the right one, and
	// leaves sign-in and other people alone.
	thief := e.signIn("bea@example.com", "second password")
	for range 4 { // the fifth was the change above
		thief.wantCode(403, "invalid_credentials", "PUT", "/v1/me/password", obj{"current": "a guess", "new": "stolen password"})
	}
	thief.wantCode(429, "rate_limited", "PUT", "/v1/me/password", obj{"current": "second password", "new": "stolen password"})
	e.signIn("bea@example.com", "second password")
	admin.want(204, "PUT", "/v1/me/password", obj{"current": adminPass, "new": "another admin pass"}, nil)
}

func TestAccount_ResetLink(t *testing.T) {
	e, admin := rolesEnv(t)
	bea, u := e.join(admin, "bea@example.com", "user")
	old := admin.reset(u.ID)
	link := admin.reset(u.ID)
	if ev := admin.lastEvent("user.password_reset_created"); ev["email"] != "bea@example.com" || ev["by"] != "user:admin@example.com" {
		t.Fatalf("event %v", ev)
	}
	g := e.browser()
	g.wantCode(404, "reset_invalid", "POST", "/v1/password-resets/lookup", obj{"secret": old}) // replaced
	var look struct {
		Email string `json:"email"`
	}
	g.want(200, "POST", "/v1/password-resets/lookup", obj{"secret": link}, &look)
	if look.Email != "bea@example.com" {
		t.Fatalf("lookup %+v", look)
	}
	bea.want(200, "GET", "/v1/me", nil, nil) // nothing changes until it is used
	g.wantCode(422, "validation_failed", "POST", "/v1/password-resets/accept", obj{"secret": link, "password": "short"})
	g.want(204, "POST", "/v1/password-resets/accept", obj{"secret": link, "password": "recovered pass"}, nil)
	g.wantCode(401, "unauthorized", "GET", "/v1/me", nil) // it does not sign in
	bea.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	g.wantCode(404, "reset_invalid", "POST", "/v1/password-resets/accept", obj{"secret": link, "password": "once more pass"})
	e.browser().wantCode(401, "invalid_credentials", "POST", "/v1/auth/session", obj{"email": "bea@example.com", "password": "guest password"})
	e.signIn("bea@example.com", "recovered pass")
	if ev := admin.lastEvent("user.password_changed"); ev["via"] != "reset_link" || ev["by"] != "user:admin@example.com" {
		t.Fatalf("event %v", ev)
	}
	// Single sign-on people have no password here.
	e.addUser("usr_sso", "")
	admin.wantCode(409, "not_local_account", "POST", "/v1/users/usr_sso/password-reset", nil)
	admin.wantCode(404, "not_found", "POST", "/v1/users/usr_nope/password-reset", nil)
}

func TestAccount_ResetLinkEnds(t *testing.T) {
	e, admin := rolesEnv(t)
	_, bea := e.join(admin, "bea@example.com", "user")
	ex, exU := e.join(admin, "ex@example.com", "admin")
	g := e.browser()
	// Made by an admin who is not one any more, by deletion or by role.
	link := ex.reset(bea.ID)
	g.want(200, "POST", "/v1/password-resets/lookup", obj{"secret": link}, nil)
	e.setRole(exU.ID, "user")
	g.wantCode(404, "reset_invalid", "POST", "/v1/password-resets/accept", obj{"secret": link, "password": "a new password"})
	e.setRole(exU.ID, "admin")
	link = ex.reset(bea.ID)
	admin.want(204, "DELETE", "/v1/users/"+exU.ID, nil, nil)
	g.wantCode(404, "reset_invalid", "POST", "/v1/password-resets/accept", obj{"secret": link, "password": "a new password"})
	// With a server token, until the token goes.
	var tok struct{ ID, Token string }
	admin.want(201, "POST", "/v1/api-tokens", obj{}, &tok)
	req, _ := http.NewRequest("POST", e.url+"/v1/users/"+bea.ID+"/password-reset", nil)
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct{ Secret string }
	_ = json.NewDecoder(res.Body).Decode(&out)
	g.want(200, "POST", "/v1/password-resets/lookup", obj{"secret": out.Secret}, nil)
	admin.want(204, "DELETE", "/v1/api-tokens/"+tok.ID, nil, nil)
	g.wantCode(404, "reset_invalid", "POST", "/v1/password-resets/lookup", obj{"secret": out.Secret})
	// Expired.
	link = admin.reset(bea.ID)
	e.clock.Advance(24*time.Hour + time.Minute)
	g.wantCode(404, "reset_invalid", "POST", "/v1/password-resets/lookup", obj{"secret": link})
}

func TestAccount_ServerReset(t *testing.T) {
	e, admin := rolesEnv(t)
	_, u := e.join(admin, "bea@example.com", "user")
	link := admin.reset(u.ID)
	if _, err := control.ResetPassword(context.Background(), e.db, "bea@example.com"); err != nil {
		t.Fatal(err)
	}
	e.browser().wantCode(404, "reset_invalid", "POST", "/v1/password-resets/lookup", obj{"secret": link})
	if ev := admin.lastEvent("user.password_changed"); ev["via"] != "server" || ev["by"] != "server" {
		t.Fatalf("event %v", ev)
	}
}
