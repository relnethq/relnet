package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// M4 F0: relnet control's SSO flags fail at start with a clear message.
func TestOIDCFlags(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := oidcFlags{issuer: "https://idp.example/", clientID: "relnet", secretFile: secret, publicURL: "https://relnet.example"}
	for _, tc := range []struct {
		name string
		f    func(*oidcFlags)
		err  string // "" = valid
	}{
		{"https", func(*oidcFlags) {}, ""},
		{"loopback insecure", func(f *oidcFlags) {
			f.issuer, f.publicURL, f.insecure = "http://127.0.0.1:9000", "http://localhost:7070", true
		}, ""},
		{"no client id", func(f *oidcFlags) { f.clientID = "" }, "-oidc-client-id"},
		{"no public url", func(f *oidcFlags) { f.publicURL = "" }, "-public-url"},
		{"http public url", func(f *oidcFlags) { f.publicURL = "http://relnet.example" }, "-public-url must be https"},
		{"http loopback without insecure", func(f *oidcFlags) { f.publicURL = "http://127.0.0.1:7070" }, "-public-url must be https"},
		{"http issuer", func(f *oidcFlags) { f.issuer = "http://idp.example" }, "-oidc-issuer must be https"},
		{"insecure off loopback", func(f *oidcFlags) { f.insecure = true }, "-oidc-insecure only"},
		{"missing secret file", func(f *oidcFlags) { f.secretFile = secret + ".nope" }, "-oidc-client-secret-file"},
		{"flags without issuer", func(f *oidcFlags) { f.issuer = "" }, "need -oidc-issuer"},
		// M5 (G): an idp: admin needs the groups claim.
		{"idp admin, groups on", func(f *oidcFlags) { f.admins, f.groupsClaim = []string{"idp:relnet-admins"}, "groups" }, ""},
		{"idp admin, groups off", func(f *oidcFlags) { f.admins = []string{"a@x.com", "idp:relnet-admins"} }, "needs the groups claim"},
		{"email admin, groups off", func(f *oidcFlags) { f.admins = []string{"a@x.com"} }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ok
			tc.f(&f)
			c, err := f.config()
			if tc.err == "" {
				if err != nil || c == nil {
					t.Fatalf("config: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
		})
	}
	c, err := ok.config()
	if err != nil || c.ClientSecret != "s3cret" || c.Issuer != "https://idp.example" {
		t.Fatalf("config %+v, %v", c, err)
	}
	if c, err := (oidcFlags{}).config(); c != nil || err != nil {
		t.Fatalf("no flags: %+v, %v", c, err)
	}
}
