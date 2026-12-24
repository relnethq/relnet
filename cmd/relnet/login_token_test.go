package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// 4.3 (U3): a server with local accounts and no SSO. relnet login says how
// to use an API token from the panel, -token-stdin saves one, and a 401
// tells what to do.
func TestLoginWithoutSSO(t *testing.T) {
	admin := kControl(t)
	ctx := context.Background()
	dir := t.TempDir()
	configDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { configDir = os.UserConfigDir })

	// relnet login: oidc_disabled becomes the way to go on.
	_, err := login(ctx, &cc.Client{BaseURL: admin.BaseURL}, nil, &bytes.Buffer{})
	var ce *cc.Error
	if !errors.As(err, &ce) || ce.Code != "oidc_disabled" {
		t.Fatalf("login: %v", err)
	}
	msg := explainLoginError(err, admin.BaseURL+"/").Error()
	for _, want := range []string{admin.BaseURL + "/#/tokens", "relnet login -api " + admin.BaseURL + " -token-stdin", "RELNET_API_TOKEN"} {
		if !strings.Contains(msg, want) {
			t.Errorf("hint %q lacks %q", msg, want)
		}
	}
	if other := errors.New("boom"); explainLoginError(other, admin.BaseURL) != other {
		t.Error("other errors must pass unchanged")
	}

	// -token-stdin: refused when empty or unknown, saved when valid.
	if _, err := tokenLogin(ctx, admin.BaseURL, strings.NewReader("\n"), false, &bytes.Buffer{}); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := tokenLogin(ctx, admin.BaseURL, strings.NewReader("rlt_nope\n"), false, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("bad token: %v", err)
	}
	var prompt bytes.Buffer
	l, err := tokenLogin(ctx, admin.BaseURL, strings.NewReader(admin.Token+"\nignored\n"), true, &prompt)
	if err != nil {
		t.Fatal(err)
	}
	if l.Token != admin.Token || l.Source != "token" || !l.ExpiresAt.IsZero() || !strings.Contains(prompt.String(), "/#/tokens") {
		t.Fatalf("saved %+v, prompt %q", l, prompt.String())
	}
	if _, err := saveLogin(l); err != nil {
		t.Fatal(err)
	}

	// Commands without -api-token use it (no expiry known: still valid).
	c := &cc.Client{BaseURL: admin.BaseURL}
	useSavedLogin(c, time.Now().Add(1000*time.Hour))
	if c.Token != admin.Token {
		t.Fatalf("saved token not used: %q", c.Token)
	}
	if _, err := c.ListNetworks(ctx); err != nil {
		t.Fatal(err)
	}

	// logout forgets it but does not revoke a token the panel created.
	if err := logout(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := loadLogin(); l != nil {
		t.Fatal("still saved")
	}
	if _, err := admin.ListNetworks(ctx); err != nil {
		t.Fatalf("logout revoked the panel's token: %v", err)
	}

	// A 401 carries a hint; other errors none.
	_, err = (&cc.Client{BaseURL: admin.BaseURL}).ListNetworks(ctx)
	if h := failHint(err); !strings.Contains(h, "relnet login") || !strings.Contains(h, "-token-stdin") || !strings.Contains(h, "expired") {
		t.Fatalf("401 %v: hint %q", err, h)
	}
	if _, err := admin.GetNetwork(ctx, "nope"); err == nil || failHint(err) != "" {
		t.Fatalf("404 %v: hint %q", err, failHint(err))
	}
}
