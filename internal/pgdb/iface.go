// Package pgdb is relnet's optional PostgreSQL backend (M5): a database/sql
// connector on top of pgx whose connections rewrite SQLite placeholders
// (?, ?NNN) to PostgreSQL's ($1, $NNN), so the control server runs the same
// queries on both engines without touching a call site; numbered schema
// migrations under an advisory lock; the retryable-error test of the
// SERIALIZABLE transactions; and LISTEN for the cross-instance bus.
//
// Frozen in M5 F0: only types and signatures here (docs/PROTOCOL-M5.md
// "Transactions", "Bus"). Implementation (stream P): driver.go (P1),
// schema.go (P2). Test helper: pgdb/pgdbtest.
package pgdb

import (
	"context"
	"database/sql"
)

// OpenFunc is the frozen signature of Open: a pool on the PostgreSQL
// database dsn ("postgres://user@host:5432/db?sslmode=..."). The password
// never comes in dsn (Q22: error if it does): it is read from
// passwordFile when not empty, else PGPASSWORD or ~/.pgpass (pgx's usual
// lookup). Every transaction of the pool is SERIALIZABLE.
type OpenFunc func(dsn, passwordFile string) (*sql.DB, error)

// Step is one schema migration: SQL takes the database to Version. The
// first step of a fresh database may be a baseline that jumps several
// versions at once (PostgreSQL starts at the SQLite v5 schema; the
// numbering is shared with SQLite's user_version).
type Step struct {
	Version int
	SQL     string
}

// MigrateFunc is the frozen signature of Migrate: apply, under a
// pg_advisory_lock (N instances start at once), every step whose Version
// is above the one recorded in the relnet_schema table, each in its own
// transaction with the version bump. A database newer than the last step
// is an error (the binary is too old).
type MigrateFunc func(db *sql.DB, steps []Step) error

// RetryableFunc is the frozen signature of Retryable: err is a
// serialization failure (SQLSTATE 40001) or a deadlock (40P01), i.e. the
// whole transaction may be run again from scratch.
type RetryableFunc func(err error) bool

// IsFunc is the frozen signature of Is: db was opened by Open.
type IsFunc func(db *sql.DB) bool

// Listener receives the notifications of one PostgreSQL channel on a
// connection of its own.
type Listener interface {
	// Listen runs LISTEN ch and calls f with the payload of every
	// notification until ctx is done (nil) or the connection fails (the
	// error; the caller reconnects and must assume it missed
	// notifications).
	Listen(ctx context.Context, ch string, f func(payload string)) error
}

// NewListenerFunc is the frozen signature of NewListener.
type NewListenerFunc func(db *sql.DB) Listener

var (
	_ OpenFunc        = Open
	_ MigrateFunc     = Migrate
	_ RetryableFunc   = Retryable
	_ IsFunc          = Is
	_ NewListenerFunc = NewListener
)
