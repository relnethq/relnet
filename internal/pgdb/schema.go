package pgdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
)

// Schema migrations of PostgreSQL (stream P, P2; PROTOCOL-M5 §1.2).

// migrateLock is the pg_advisory_lock key of schema migrations ("relnet"
// in ASCII). It is database-wide: instances starting at once (even on
// different schemas) take turns.
const migrateLock = 0x72656c6e6574

// Migrate implements MigrateFunc. The version lives in the one-row table
// relnet_schema of the current schema (search_path). Each step runs in its
// own transaction together with the version bump, so a crash leaves the
// database at a well-defined version; the lock is a session lock held
// across all of them.
func Migrate(db *sql.DB, steps []Step) error {
	if len(steps) == 0 {
		return errors.New("migrate: no schema steps")
	}
	for i := 1; i < len(steps); i++ {
		if steps[i].Version <= steps[i-1].Version {
			return fmt.Errorf("migrate: step versions not increasing (v%d after v%d)", steps[i].Version, steps[i-1].Version)
		}
	}
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock(?)`, int64(migrateLock)); err != nil {
		_ = c.Raw(func(any) error { return driver.ErrBadConn })
		return fmt.Errorf("schema lock: %w", err)
	}
	defer func() {
		// A failed unlock would leave the lock to a pooled session: drop it.
		if _, err := c.ExecContext(ctx, `SELECT pg_advisory_unlock(?)`, int64(migrateLock)); err != nil {
			_ = c.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()

	if _, err := c.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS relnet_schema (version INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("schema version table: %w", err)
	}
	v, fresh, err := version(ctx, c)
	if err != nil {
		return err
	}
	if last := steps[len(steps)-1].Version; v > last {
		return fmt.Errorf("database schema v%d is newer than this binary (v%d): upgrade relnet", v, last)
	}
	for _, st := range steps {
		if st.Version <= v {
			continue
		}
		tx, err := c.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, st.SQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("migrate schema to v%d: %w", st.Version, err)
		}
		q := `UPDATE relnet_schema SET version = ?`
		if fresh {
			q = `INSERT INTO relnet_schema (version) VALUES (?)`
		}
		if _, err := tx.ExecContext(ctx, q, st.Version); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migrate schema to v%d: %w", st.Version, err)
		}
		v, fresh = st.Version, false
	}
	return nil
}

// version reads relnet_schema: the version and whether it has no row yet.
func version(ctx context.Context, c *sql.Conn) (v int, fresh bool, err error) {
	rows, err := c.QueryContext(ctx, `SELECT version FROM relnet_schema`)
	if err != nil {
		return 0, false, fmt.Errorf("read schema version: %w", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		if err := rows.Scan(&v); err != nil {
			return 0, false, fmt.Errorf("read schema version: %w", err)
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return 0, false, fmt.Errorf("read schema version: %w", err)
	}
	if n > 1 {
		return 0, false, fmt.Errorf("relnet_schema has %d rows, want 1", n)
	}
	return v, n == 0, nil
}
