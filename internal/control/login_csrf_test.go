package control_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// S5: a cross-site HTML form (enctype=text/plain, no CORS preflight) could
// sign the victim's browser in to the attacker's account.
func TestLocalAuth_PublicRoutesRefuseCrossSiteForms(t *testing.T) {
	e := newEnv(t)
	setupAdmin(t, e)
	post := func(path, ctype, origin, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", e.url+path, strings.NewReader(body))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode, res.Header.Get("Set-Cookie")
	}
	// <form enctype="text/plain"><input name='{"email":"admin@example.com","password":"correct horse' value=' battery"}'>
	form := `{"email":"admin@example.com","password":"correct horse= battery"}`
	good := `{"email":"admin@example.com","password":"` + adminPass + `"}`
	for _, path := range []string{"/v1/auth/session", "/v1/setup", "/v1/invites/accept", "/v1/invites/lookup", "/v1/password-resets/accept"} {
		if st, cookie := post(path, "text/plain", "https://evil.example", form); st != http.StatusForbidden || cookie != "" {
			t.Errorf("%s text/plain from another origin: %d %q, want 403", path, st, cookie)
		}
		if st, _ := post(path, "text/plain", "", form); st != http.StatusUnsupportedMediaType {
			t.Errorf("%s text/plain without Origin: %d, want 415", path, st)
		}
		if st, _ := post(path, "application/json", "null", good); st != http.StatusForbidden {
			t.Errorf("%s from Origin null: %d, want 403", path, st)
		}
	}
	// The panel (its own origin) and the CLI (no Origin) still sign in.
	if st, cookie := post("/v1/auth/session", "application/json; charset=utf-8", e.url, good); st != http.StatusCreated || cookie == "" {
		t.Fatalf("panel sign-in: %d", st)
	}
	if st, _ := post("/v1/auth/session", "application/json", "", good); st != http.StatusCreated {
		t.Fatalf("CLI sign-in: %d", st)
	}
}
