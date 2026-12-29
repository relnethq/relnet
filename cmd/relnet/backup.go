package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"relnet/internal/backup"
)

// relnet control backup and restore (internal/backup): the whole state of a
// control server that uses SQLite, in one file.

type backupOpts struct {
	db, keyFile, passphraseFile string
	out                         string // backup
	envFile                     string // backup; the installer's, tests set another
}

func (o *backupOpts) flags(fs *flag.FlagSet) {
	fs.StringVar(&o.db, "db", "relnet.db", "the control's SQLite database")
	fs.StringVar(&o.keyFile, "secret-key-file", "", "the control's master key (default relnet.key next to the database)")
	fs.StringVar(&o.passphraseFile, "passphrase-file", "", "file holding the passphrase that encrypts the backup")
}

// prepare checks the database is SQLite, sets the default key file and
// reads the passphrase (nil = none).
func (o *backupOpts) prepare() ([]byte, error) {
	if strings.HasPrefix(o.db, "postgres://") || strings.HasPrefix(o.db, "postgresql://") {
		return nil, errors.New("only for SQLite: with PostgreSQL use pg_dump and pg_restore, and keep a copy of the -secret-key-file with the dump")
	}
	if o.keyFile == "" {
		o.keyFile = filepath.Join(filepath.Dir(o.db), "relnet.key")
	}
	if o.passphraseFile == "" {
		return nil, nil
	}
	p, err := backup.ReadPassphrase(o.passphraseFile)
	if err != nil {
		return nil, fmt.Errorf("-passphrase-file: %w", err)
	}
	return p, nil
}

func runControlBackup(args []string) {
	fs := flag.NewFlagSet("control backup", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: relnet control backup -o FILE [-db relnet.db] [-secret-key-file FILE] [-passphrase-file FILE]

Writes the SQLite database, the master key and the installer's control.env
to one new file, readable only by you. The control may be running. Without
-passphrase-file it is a plain tar archive and holds the master key as is.
Needs free space for a copy of the database in /var/tmp (or TMPDIR).

`)
		fs.PrintDefaults()
	}
	o := backupOpts{envFile: backup.ControlEnv}
	o.flags(fs)
	fs.StringVar(&o.out, "o", "", "the file to write; it must not exist")
	_ = fs.Parse(args)
	if fs.NArg() > 0 || o.out == "" {
		fs.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := controlBackup(ctx, o, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "relnet control backup:", err)
		os.Exit(1)
	}
}

func controlBackup(ctx context.Context, o backupOpts, stdout, stderr io.Writer) error {
	passphrase, err := o.prepare()
	if err != nil {
		return err
	}
	m, info, err := backup.Create(ctx, backup.CreateOptions{
		DB: o.db, KeyFile: o.keyFile, EnvFile: o.envFile, Passphrase: passphrase, Version: version,
	}, o.out)
	if err != nil {
		return err
	}
	warnStale(stderr, info.Stale)
	if passphrase == nil {
		fmt.Fprintf(stderr, "WARNING: %s is not encrypted and holds the master key: whoever reads it controls the network. Keep it somewhere safe, or use -passphrase-file\n", o.out)
	}
	fmt.Fprintf(stdout, "backup written to %s (relnet %s, database schema v%d)\n", o.out, m.RelnetVersion, m.SchemaVersion)
	return nil
}

func warnStale(w io.Writer, n int) {
	if n > 0 {
		fmt.Fprintf(w, "WARNING: %d secret(s) in the database were sealed with another master key and cannot be opened\n", n)
	}
}

func runControlRestore(args []string) {
	fs := flag.NewFlagSet("control restore", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: relnet control restore FILE [-db relnet.db] [-secret-key-file FILE] [-passphrase-file FILE]

Puts the database and the master key of a backup in place. Stop the control
first. The backup is checked before anything changes; the files there now
are renamed to *.before-restore-<date>, not deleted. The backup's control.env
is left next to the database, for you to compare with the one in use.

`)
		fs.PrintDefaults()
	}
	var o backupOpts
	o.flags(fs)
	rest := parseInterleaved(fs, args)
	if len(rest) != 1 {
		fs.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := controlRestore(ctx, rest[0], o, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "relnet control restore:", err)
		os.Exit(1)
	}
}

func controlRestore(ctx context.Context, file string, o backupOpts, stdout, stderr io.Writer) error {
	passphrase, err := o.prepare()
	if err != nil {
		return err
	}
	r, err := backup.Restore(ctx, file, backup.RestoreOptions{DB: o.db, KeyFile: o.keyFile, Passphrase: passphrase})
	if err != nil {
		return err
	}
	warnStale(stderr, r.Info.Stale)
	fmt.Fprintf(stdout, "restored %s and %s from the backup of %s (relnet %s)\n",
		o.db, o.keyFile, r.Manifest.CreatedAt.Format("2006-01-02 15:04:05 UTC"), r.Manifest.RelnetVersion)
	for _, p := range r.Aside {
		fmt.Fprintf(stdout, "  before: %s\n", p)
	}
	if r.EnvFile != "" {
		fmt.Fprintf(stdout, "  the backup's control.env, not applied: %s\n", r.EnvFile)
	}
	fmt.Fprintln(stdout, "start the control server again")
	return nil
}
