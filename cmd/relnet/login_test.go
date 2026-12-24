package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/oidc/oidctest"
	"relnet/internal/pgdb/pgdbtest"
)

// S4: relnet login's loopback flow against a control server with SSO and
// the fake provider; the browser is an http.Client that follows every
// redirect, the CLI's loopback one included.
func ssoControl(t *testing.T) (*cc.Client, *oidctest.IdP) {
	t.Helper()
	db, err := control.OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	hs := httptest.NewUnstartedServer(nil)
	public := "http://" + hs.Listener.Addr().String()
	srv := control.New(control.Config{DB: db, Logger: log.New(io.Discard, "", 0), OIDC: &control.OIDCConfig{
		Issuer: idp.URL(), ClientID: "relnet", ClientSecret: "secret", PublicURL: public,
		Admins: []string{"admin@x.com"}, Insecure: true, HTTPClient: idp.Client(),
	}})
	hs.Config.Handler = srv.Handler()
	hs.Start()
	t.Cleanup(hs.Close)
	idp.SetUser("admin@x.com", "sub-admin", true)
	return &cc.Client{BaseURL: public}, idp
}

func browserOpen(t *testing.T) func(string) error {
	jar, _ := cookiejar.New(nil)
	b := &http.Client{Jar: jar}
	return func(u string) error {
		go func() {
			resp, err := b.Get(u)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
		return nil
	}
}

func TestLoginLoopback(t *testing.T) {
	c, _ := ssoControl(t)
	dir := t.TempDir()
	configDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { configDir = os.UserConfigDir })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	tok, err := login(ctx, c, browserOpen(t), &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.Token, "rlt_") || tok.User.Email != "admin@x.com" || !strings.Contains(out.String(), "/v1/auth/oidc/start?login=") {
		t.Fatalf("token %+v, out %q", tok, out.String())
	}
	if strings.Contains(out.String(), tok.Token) {
		t.Fatal("token printed")
	}
	p, err := saveLogin(&savedLogin{API: c.BaseURL, Token: tok.Token, Email: tok.User.Email, ExpiresAt: tok.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved login mode %v %v", fi.Mode(), err)
	}
	// Commands without a token use the saved one, for the same API only,
	// while it is valid.
	use := func(api string, now time.Time) string {
		x := &cc.Client{BaseURL: api}
		useSavedLogin(x, now)
		return x.Token
	}
	if use(c.BaseURL, time.Now()) != tok.Token || use(c.BaseURL+"/", time.Now()) != tok.Token {
		t.Fatal("saved token not used")
	}
	if use("https://other.example", time.Now()) != "" || use(c.BaseURL, tok.ExpiresAt) != "" {
		t.Fatal("saved token used for another API or after expiry")
	}
	explicit := &cc.Client{BaseURL: c.BaseURL, Token: "rlt_explicit"}
	if useSavedLogin(explicit, time.Now()); explicit.Token != "rlt_explicit" {
		t.Fatal("saved token replaced an explicit one")
	}
	// Every API command (apiFlags) falls back to it.
	t.Setenv("RELNET_API_TOKEN", "")
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	viaFlags, _ := apiFlags(fs)
	if err := fs.Parse([]string{"-api", c.BaseURL}); err != nil {
		t.Fatal(err)
	}
	if w, err := viaFlags.Whoami(ctx); err != nil || w.User == nil {
		t.Fatalf("apiFlags client without the saved token: %+v %v", w, err)
	}
	w, err := (&cc.Client{BaseURL: c.BaseURL, Token: tok.Token}).Whoami(ctx)
	if err != nil || w.User == nil || !strings.Contains(describeWhoami(w), "user:admin@x.com") {
		t.Fatalf("whoami %+v %v", w, err)
	}
	// logout revokes and forgets.
	if err := logout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("login file left")
	}
	if _, err := (&cc.Client{BaseURL: c.BaseURL, Token: tok.Token}).Whoami(ctx); err == nil {
		t.Fatal("token still valid after logout")
	}
}

// The loopback listener only takes the redirect of its own sign-in.
func TestLoginLoopbackRefusesOtherState(t *testing.T) {
	c, _ := ssoControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	open := func(u string) error {
		// Find the loopback port from the start request (the control
		// server only redirects there): try a forged state first.
		go func() {
			jar, _ := cookiejar.New(nil)
			var loopback string
			b := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
				if r.URL.Hostname() == "127.0.0.1" && r.URL.Path == "/callback" {
					loopback = r.URL.String()
					return http.ErrUseLastResponse
				}
				return nil
			}}
			resp, err := b.Get(u)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			forged := strings.Replace(loopback, "state=", "state=x", 1)
			if r, err := http.Get(forged); err != nil || r.StatusCode != http.StatusBadRequest {
				t.Errorf("forged state: %v %v", r, err)
			} else {
				r.Body.Close()
			}
			if r, err := http.Get(strings.Replace(loopback, "/callback", "/other", 1)); err != nil || r.StatusCode != http.StatusNotFound {
				t.Errorf("other path: %v %v", r, err)
			} else {
				r.Body.Close()
			}
			if r, err := http.Get(loopback); err != nil || r.StatusCode != http.StatusOK {
				t.Errorf("real redirect: %v %v", r, err)
			} else {
				r.Body.Close()
			}
		}()
		return nil
	}
	if _, err := login(ctx, c, open, &out); err != nil {
		t.Fatal(err)
	}
}

func TestLoginNotAdmin(t *testing.T) {
	c, idp := ssoControl(t)
	idp.SetUser("bob@x.com", "sub-bob", true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The browser stops at the 403 page: the CLI never gets a code.
	if _, err := login(ctx, c, browserOpen(t), io.Discard); err == nil {
		t.Fatal("signed in as a non-admin")
	}
}
