package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"relnet/internal/control"
)

// relnet control reset-admin-token (M5.1): recovery when the server admin
// token is lost. Runs on the server against the control's database (the
// same -db / -db-password-file as relnet control), with the controls
// running or not: it revokes every server admin token, creates a new one
// and records api_token.reset (control.ResetAdminToken).
func runControlResetAdminToken(args []string) {
	fs := flag.NewFlagSet("control reset-admin-token", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: relnet control reset-admin-token [-db relnet.db | -db postgres://USER@HOST/DB [-db-password-file FILE]] [-yes]

Revokes every server admin token (network-scoped tokens and relnet login
tokens stay), creates a new one and prints it once on stdout. Records the
event api_token.reset. Safe while controls run on the same database: the
old tokens get 401 on every instance at once.

`)
		fs.PrintDefaults()
	}
	o := resetOpts{}
	fs.StringVar(&o.db, "db", "relnet.db", "the control's database: a SQLite path, or postgres://user@host/db (never with a password)")
	fs.StringVar(&o.passwordFile, "db-password-file", "", "file holding the PostgreSQL password (or PGPASSWORD / ~/.pgpass)")
	fs.BoolVar(&o.yes, "yes", false, "do not ask for confirmation (required without a terminal)")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	if err := resetAdminToken(context.Background(), o, os.Stdin, stdinIsTerminal(), os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "relnet control reset-admin-token:", err)
		os.Exit(1)
	}
}

type resetOpts struct {
	db, passwordFile string
	yes              bool
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// resetAdminToken is the command with its terminal passed in (tests).
func resetAdminToken(ctx context.Context, o resetOpts, in io.Reader, tty bool, stdout, stderr io.Writer) error {
	if !o.yes && !tty {
		return errors.New("stdin is not a terminal: run again with -yes to revoke the admin tokens")
	}
	pg := strings.HasPrefix(o.db, "postgres://") || strings.HasPrefix(o.db, "postgresql://")
	if !pg {
		if o.passwordFile != "" {
			return errors.New("-db-password-file is only for a postgres:// -db")
		}
		// A mistyped path must not create an empty database.
		if _, err := os.Stat(o.db); err != nil {
			return fmt.Errorf("-db: %w", err)
		}
	}
	db, err := control.OpenDBWith(o.db, control.DBOptions{PasswordFile: o.passwordFile})
	if err != nil {
		return err
	}
	defer db.Close()
	n, err := control.ServerAdminTokens(ctx, db)
	if err != nil {
		return err
	}
	if !o.yes {
		fmt.Fprintf(stderr, "revoke the %d server admin token(s) of this database and create a new one? [y/N] ", n)
		answer, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && answer == "" {
			// /dev/null passes for a terminal (a character device).
			fmt.Fprintln(stderr)
			return errors.New("no answer on stdin: nothing changed (run again with -yes without a terminal)")
		}
		answer = strings.TrimSpace(answer)
		if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
			return errors.New("nothing changed")
		}
	}
	secret, revoked, err := control.ResetAdminToken(ctx, db)
	if err != nil {
		return err
	}
	if len(revoked) > 0 {
		fmt.Fprintf(stderr, "WARNING: revoked %d server admin token(s) (%s): they get 401 now on every instance; network-scoped tokens and relnet login tokens are unchanged\n",
			len(revoked), strings.Join(revoked, ", "))
	} else {
		fmt.Fprintln(stderr, "WARNING: there was no server admin token to revoke")
	}
	fmt.Fprintf(stdout, "created server-scoped API token (shown only once):\n\n    %s\n\n", secret)
	return nil
}
