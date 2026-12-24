package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"relnet/internal/control"
	"relnet/internal/panel"
)

// Self-hosted login on the server (local_auth.go): relnet control
// setup-url prints the link that creates the first admin account, relnet
// control reset-password sets a new password when it is lost (there is no
// email recovery), relnet control reset-2fa turns two-factor off. They run against the control's database, with the
// control running or not.

type accountsOpts struct {
	db, passwordFile, publicURL string
}

func (o *accountsOpts) flags(fs *flag.FlagSet) {
	fs.StringVar(&o.db, "db", "relnet.db", "the control's database: a SQLite path, or postgres://user@host/db (never with a password)")
	fs.StringVar(&o.passwordFile, "db-password-file", "", "file holding the PostgreSQL password (or PGPASSWORD / ~/.pgpass)")
}

func (o accountsOpts) open() (*sql.DB, error) {
	pg := strings.HasPrefix(o.db, "postgres://") || strings.HasPrefix(o.db, "postgresql://")
	if !pg {
		if o.passwordFile != "" {
			return nil, errors.New("-db-password-file is only for a postgres:// -db")
		}
		// A mistyped path must not create an empty database.
		if _, err := os.Stat(o.db); err != nil {
			return nil, fmt.Errorf("-db: %w", err)
		}
	}
	return control.OpenDBWith(o.db, control.DBOptions{PasswordFile: o.passwordFile})
}

func runControlSetupURL(args []string) {
	fs := flag.NewFlagSet("control setup-url", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: relnet control setup-url [-db relnet.db | -db postgres://... [-db-password-file FILE]] [-public-url URL]

Prints a new link that creates the first admin account of the web panel
(the previous link stops working). Prints nothing and exits 3 when the
server already has an admin account.

`)
		fs.PrintDefaults()
	}
	var o accountsOpts
	o.flags(fs)
	fs.StringVar(&o.publicURL, "public-url", "http://localhost:7070", "the URL browsers use to reach the control")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	code, err := setupURL(context.Background(), o, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "relnet control setup-url:", err)
		os.Exit(1)
	}
	if code == "" {
		fmt.Fprintln(os.Stderr, "this server already has an admin account: sign in, or use relnet control reset-password")
		os.Exit(3)
	}
}

// setupURL prints the setup link on w; it returns the code ("" = no setup
// needed).
func setupURL(ctx context.Context, o accountsOpts, w io.Writer) (string, error) {
	if err := checkPublicURL(o.publicURL); err != nil {
		return "", err
	}
	db, err := o.open()
	if err != nil {
		return "", err
	}
	defer db.Close()
	code, err := control.SetupCodeFor(ctx, db)
	if err != nil || code == "" {
		return "", err
	}
	fmt.Fprintln(w, control.SetupURL(o.publicURL, code))
	return code, nil
}

func runControlResetPassword(args []string) {
	fs := flag.NewFlagSet("control reset-password", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: relnet control reset-password [-db relnet.db | -db postgres://... [-db-password-file FILE]] EMAIL

Sets a new random password for the web panel account EMAIL, prints it once
on stdout and ends the account's sessions.

`)
		fs.PrintDefaults()
	}
	var o accountsOpts
	o.flags(fs)
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	if err := resetPassword(context.Background(), o, fs.Arg(0), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "relnet control reset-password:", err)
		os.Exit(1)
	}
}

func resetPassword(ctx context.Context, o accountsOpts, email string, w io.Writer) error {
	db, err := o.open()
	if err != nil {
		return err
	}
	defer db.Close()
	pw, err := control.ResetPassword(ctx, db, email)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "new password for %s (shown only once; change it in the panel):\n\n    %s\n\n", strings.ToLower(strings.TrimSpace(email)), pw)
	return nil
}

func runControlReset2FA(args []string) {
	fs := flag.NewFlagSet("control reset-2fa", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: relnet control reset-2fa [-db relnet.db | -db postgres://... [-db-password-file FILE]] EMAIL

Turns two-factor sign-in off for the web panel account EMAIL (lost
authenticator app and recovery codes) and ends the account's sessions. The
password stays the same.

`)
		fs.PrintDefaults()
	}
	var o accountsOpts
	o.flags(fs)
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	if err := reset2FA(context.Background(), o, fs.Arg(0), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "relnet control reset-2fa:", err)
		os.Exit(1)
	}
}

func reset2FA(ctx context.Context, o accountsOpts, email string, w io.Writer) error {
	db, err := o.open()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := control.ResetTOTP(ctx, db, email); err != nil {
		return err
	}
	fmt.Fprintf(w, "two-factor sign-in is off for %s; turn it on again in the panel\n", strings.ToLower(strings.TrimSpace(email)))
	return nil
}

// checkPublicURL accepts an http(s) URL with a host and no path.
func checkPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || strings.Trim(u.Path, "/") != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("-public-url %q must be an http(s) URL like https://relnet.example.com", raw)
	}
	return nil
}

// panelBase is where browsers reach the panel: -public-url, else the
// listen address (localhost for an unspecified host).
func panelBase(publicURL, listen string, tls bool) string {
	if publicURL != "" {
		return strings.TrimSuffix(publicURL, "/")
	}
	scheme := "http"
	if tls {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return scheme + "://" + listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// panelHandler is the embedded web panel, or nil with -panel=false.
func panelHandler(on bool) http.Handler {
	if !on {
		return nil
	}
	if !panel.Built() {
		log.Print("this binary has no web panel built in (scripts/build.sh); / shows a placeholder")
	}
	return panel.Handler()
}
