package pgdb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cleanEnv clears the libpq variables that would change config's result.
func cleanEnv(t *testing.T) {
	for _, k := range []string{"PGPASSWORD", "PGPASSFILE", "PGSSLMODE", "PGSERVICE", "PGHOST", "PGUSER", "PGDATABASE"} {
		t.Setenv(k, "")
	}
	t.Setenv("PGPASSFILE", filepath.Join(t.TempDir(), "none"))
}

func TestPG_NoPasswordInDSN(t *testing.T) {
	cleanEnv(t)
	for _, dsn := range []string{
		"postgres://u:secret@h/db",
		"postgresql://u:secret@h/db",
		"postgres://u:@h/db",
		"postgres://u@h/db?password=secret",
		"postgres://u@h/db?sslmode=disable&PASSWORD=secret",
		"host=h user=u password=secret",
		"host=h user=u PASSWORD = secret",
		"password=secret host=h",
		"postgres://u:secret@h1:5432,h2:5432/db",
		"postgres://u:sec ret@h/db", // not a valid URL
	} {
		_, err := Open(dsn, "")
		if err == nil {
			t.Errorf("Open(%q) accepted a password", dsn)
			continue
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "sec ret") {
			t.Errorf("Open(%q): error repeats the password: %v", dsn, err)
		}
	}
	for _, dsn := range []string{
		"postgres://u@h/db",
		"postgres://u@h1:5432,h2:5432/db?sslmode=disable",
		"host=h user=u passwordless_note=x",
	} {
		if err := noPasswordInDSN(dsn); err != nil {
			t.Errorf("noPasswordInDSN(%q) = %v", dsn, err)
		}
	}
}

// A DSN pgx cannot parse is never repeated in the error (pgx redacts
// passwords best-effort only and its inner errors quote the input).
func TestPG_ParseErrorDoesNotEchoDSN(t *testing.T) {
	cleanEnv(t)
	for _, dsn := range []string{
		"postgres://u@h:notaport/db-NEEDLE",
		"postgres://u@h/db-NEEDLE?connect_timeout=xNEEDLE",
		"host=h port=NEEDLE",
	} {
		_, err := Open(dsn, "")
		if err == nil {
			t.Fatalf("Open(%q) succeeded", dsn)
		}
		if strings.Contains(err.Error(), "NEEDLE") {
			t.Errorf("Open(%q): %v", dsn, err)
		}
	}
}

func TestPG_PasswordSources(t *testing.T) {
	cleanEnv(t)
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const dsn = "postgres://u@db.example.com:5432/relnet"

	// -db-password-file: trailing newlines are not part of it.
	cfg, err := config(dsn, write("pw", "s3cret\r\n"))
	if err != nil || cfg.Password != "s3cret" {
		t.Fatalf("password file: %q %v", cfg.Password, err)
	}
	if _, err := config(dsn, write("empty", "\n")); err == nil {
		t.Fatal("empty password file accepted")
	}
	if _, err := config(dsn, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing password file accepted")
	}

	// ~/.pgpass (PGPASSFILE), matched by host, port, database and user.
	t.Setenv("PGPASSFILE", write("pgpass", "other.example.com:5432:*:u:nope\ndb.example.com:5432:relnet:u:frompgpass\n"))
	if cfg, err = config(dsn, ""); err != nil || cfg.Password != "frompgpass" {
		t.Fatalf("pgpass: %q %v", cfg.Password, err)
	}
	// PGPASSWORD wins over the file, the password file over both.
	t.Setenv("PGPASSWORD", "fromenv")
	if cfg, err = config(dsn, ""); err != nil || cfg.Password != "fromenv" {
		t.Fatalf("PGPASSWORD: %q %v", cfg.Password, err)
	}
	if cfg, err = config(dsn, write("pw2", "fromfile")); err != nil || cfg.Password != "fromfile" {
		t.Fatalf("password file over env: %q %v", cfg.Password, err)
	}
}

// Across a network the default is sslmode=require (TLS, no clear-text
// fallback); local servers keep libpq's "prefer"; an explicit sslmode wins.
func TestPG_SSLMode(t *testing.T) {
	type want int
	const (
		require want = iota // TLS, no fallback
		prefer              // TLS with a clear-text fallback
		disable             // clear text only
	)
	for _, c := range []struct {
		dsn  string
		env  string
		want want
	}{
		{"postgres://u@db.example.com/relnet", "", require},
		{"postgres://u@10.20.0.5:5432/relnet?connect_timeout=5", "", require},
		{"host=db.example.com user=u dbname=relnet", "", require},
		{"postgres://u@localhost/relnet", "", prefer},
		{"postgres://u@127.0.0.1:5432/relnet", "", prefer},
		{"postgres://u@[::1]:5432/relnet", "", prefer},
		{"host=/var/run/postgresql user=u", "", disable}, // pgx: no TLS on a Unix socket
		{"postgres://u@localhost,db.example.com/relnet", "", require},
		{"postgres://u@db.example.com/relnet?sslmode=disable", "", disable},
		{"postgres://u@db.example.com/relnet?sslmode=prefer", "", prefer},
		{"host=db.example.com user=u sslmode=disable", "", disable},
		{"postgres://u@db.example.com/relnet", "disable", disable},
	} {
		cleanEnv(t)
		t.Setenv("PGSSLMODE", c.env)
		cfg, err := config(c.dsn, "")
		if err != nil {
			t.Errorf("%s: %v", c.dsn, err)
			continue
		}
		var got want
		switch {
		case cfg.TLSConfig == nil:
			got = disable
		case len(cfg.Fallbacks) > 0 && cfg.Fallbacks[len(cfg.Fallbacks)-1].TLSConfig == nil:
			got = prefer
		default:
			got = require
		}
		if got != c.want {
			t.Errorf("%s (PGSSLMODE=%q): sslmode %d, want %d", c.dsn, c.env, got, c.want)
		}
	}
}

func TestPG_ConfigRuntimeParams(t *testing.T) {
	cleanEnv(t)
	cfg, err := config("postgres://u@localhost/relnet", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RuntimeParams["default_transaction_isolation"] != "serializable" || cfg.RuntimeParams["application_name"] != "relnet" {
		t.Fatalf("runtime params %v", cfg.RuntimeParams)
	}
	cfg, err = config("postgres://u@localhost/relnet?application_name=ctl1", "")
	if err != nil || cfg.RuntimeParams["application_name"] != "ctl1" {
		t.Fatalf("application_name %v %v", cfg.RuntimeParams, err)
	}
}
