package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"relnet/internal/control"
)

func TestSetupURLAndResetPassword(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "relnet.db")
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	o := accountsOpts{db: path, publicURL: "https://relnet.example.com"}
	var out bytes.Buffer
	code, err := setupURL(ctx, o, &out)
	if err != nil || code == "" || strings.TrimSpace(out.String()) != "https://relnet.example.com/setup#code="+code {
		t.Fatalf("setup-url: %q %q %v", out.String(), code, err)
	}
	if _, err := setupURL(ctx, accountsOpts{db: path, publicURL: "https://x.example.com/panel"}, &out); err == nil {
		t.Fatal("a public URL with a path")
	}
	if _, err := setupURL(ctx, accountsOpts{db: filepath.Join(t.TempDir(), "typo.db"), publicURL: o.publicURL}, &out); err == nil {
		t.Fatal("a missing SQLite file was created")
	}
	if err := resetPassword(ctx, o, "nobody@example.com", &out); err == nil || !strings.Contains(err.Error(), "no local account") {
		t.Fatalf("reset of an unknown account: %v", err)
	}
	if err := reset2FA(ctx, o, "nobody@example.com", &out); err == nil || !strings.Contains(err.Error(), "no local account") {
		t.Fatalf("2FA reset of an unknown account: %v", err)
	}
	for _, c := range []struct{ public, listen, want string }{
		{"", "localhost:7070", "http://localhost:7070"},
		{"", ":443", "http://localhost:443"},
		{"https://ctl.example.com/", ":443", "https://ctl.example.com"},
	} {
		if got := panelBase(c.public, c.listen, false); got != c.want {
			t.Errorf("panelBase(%q, %q) = %q, want %q", c.public, c.listen, got, c.want)
		}
	}
}
