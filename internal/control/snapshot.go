package control

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// What relnet control backup and restore need from a SQLite database
// (internal/backup). Nothing here migrates or writes to it, unlike OpenDB.

// ErrWrongKey: the master key opens none of the secrets of a database.
var ErrWrongKey = errors.New("the master key does not open the secrets sealed in this database")

// ParseSecretKey reads the contents of a -secret-key-file: 32 bytes in base64.
func ParseSecretKey(data []byte) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("want a base64-encoded 32-byte key")
	}
	return key, nil
}

// SnapshotSQLite writes a consistent copy of the SQLite database at path to
// dst, an absolute path that does not exist or is an empty file. A control
// may be using the database meanwhile, and writing to it.
func SnapshotSQLite(ctx context.Context, path, dst string) error {
	// A mistyped path must not create an empty database.
	if _, err := os.Stat(path); err != nil {
		return err
	}
	// Read-only: not even a checkpoint of the -wal when it closes.
	db, err := sql.Open("sqlite", "file:"+fileURIPath(path)+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dst); err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	return nil
}

// SnapshotInfo is what CheckSnapshot found.
type SnapshotInfo struct {
	Schema int // its schema version; older than SchemaVersion is fine
	Stale  int // sealed values key does not open, while it opens others
}

// CheckSnapshot verifies a copy made by SnapshotSQLite, which nobody else
// has open: that it is a control database this binary understands, its
// integrity, and that key opens what is sealed in it. It fails with
// ErrWrongKey when key opens none of it; values sealed with an older key are
// only counted (the control that wrote them could not open them either).
func CheckSnapshot(ctx context.Context, path string, key []byte) (SnapshotInfo, error) {
	var info SnapshotInfo
	box, err := newSecretBox(key)
	if err != nil {
		return info, err
	}
	// immutable: no locks and no -wal or -shm next to the copy.
	db, err := sql.Open("sqlite", "file:"+fileURIPath(path)+"?mode=ro&immutable=1")
	if err != nil {
		return info, err
	}
	defer db.Close()
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&info.Schema); err != nil {
		return info, fmt.Errorf("read schema version: %w", err)
	}
	if info.Schema > SchemaVersion {
		return info, fmt.Errorf("database schema v%d is newer than this binary (v%d)", info.Schema, SchemaVersion)
	}
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('networks', 'api_tokens')`).Scan(&tables); err != nil {
		return info, err
	}
	if tables != 2 {
		return info, errors.New("not a relnet control database")
	}
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&res); err != nil {
		return info, fmt.Errorf("integrity check: %w", err)
	}
	if res != "ok" {
		return info, fmt.Errorf("integrity check: %s", res)
	}
	opened := 0
	for _, c := range sealedColumns {
		// The database may be older than the column.
		var has int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&has); err != nil {
			return info, err
		}
		if has == 0 {
			continue
		}
		ok, failed, err := openSealed(ctx, db, box, c)
		if err != nil {
			return info, fmt.Errorf("%s.%s: %w", c.table, c.column, err)
		}
		opened += ok
		info.Stale += failed
	}
	if info.Stale > 0 && opened == 0 {
		return info, ErrWrongKey
	}
	return info, nil
}

// sealedColumn is a column sealed with the master key; a and b are the
// values of the row its additional data is made of.
type sealedColumn struct {
	table, column, a, b string
	ad                  func(a, b string) []byte
}

// sealedColumns: every use of secretBox.seal needs its line here.
var sealedColumns = []sealedColumn{
	{"webhooks", "secret", "id", "''", func(id, _ string) []byte { return []byte(id) }},
	{"users", "totp_secret", "pk", "''", func(pk, _ string) []byte { return totpAD(atoi64(pk)) }},
	{"users", "idp_refresh", "pk", "''", func(pk, _ string) []byte { return refreshAD(atoi64(pk)) }},
	{"logins", "verifier", "'verifier'", "id", loginAD},
	{"logins", "result", "kind", "id", loginAD},
	{"idempotency", "body", "scope", "key", idempotencyAD},
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func openSealed(ctx context.Context, db *sql.DB, box *secretBox, c sealedColumn) (opened, failed int, err error) {
	rows, err := db.QueryContext(ctx, `SELECT `+c.a+`, `+c.b+`, `+c.column+` FROM `+c.table+` WHERE length(`+c.column+`) > 0`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b string
		var v []byte
		if err := rows.Scan(&a, &b, &v); err != nil {
			return 0, 0, err
		}
		if c.table == "idempotency" && v[0] != sealedV1 {
			continue // stored before bodies were sealed (openIdempotency)
		}
		if _, err := box.open(v, c.ad(a, b)); err != nil {
			failed++
		} else {
			opened++
		}
	}
	return opened, failed, rows.Err()
}
