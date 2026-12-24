package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"relnet/internal/control"
)

// relnet control migrate -from DSN -to DSN [-db-password-file F] (M5 stream
// P): copies a whole control database between SQLite and
// PostgreSQL (either way), offline: every control must be stopped. The
// target must be empty (fresh schema); the copy is one transaction,
// checked by row count and content hash per table before it commits.
func runControlMigrate(args []string) {
	fs := flag.NewFlagSet("control migrate", flag.ExitOnError)
	from := fs.String("from", "", "source database (SQLite path or postgres://)")
	to := fs.String("to", "", "target database, empty (SQLite path or postgres://)")
	pw := fs.String("db-password-file", "", "PostgreSQL password file (for whichever side is PostgreSQL)")
	_ = fs.Parse(args)
	if *from == "" || *to == "" {
		fs.Usage()
		os.Exit(2)
	}
	if err := migrateDB(context.Background(), *from, *to, *pw); err != nil {
		log.Fatalf("relnet control migrate: %v", err)
	}
	log.Printf("relnet control migrate: done; start the controls on the new database with the same -secret-key-file")
}

// migrateLiveWindow: an instance seen this recently may still be running
// (stream H renews instances.seen_at every few seconds).
const migrateLiveWindow = time.Minute

// migrateDB copies database from into the empty database to. Both are
// opened as a control would, so from is first brought to
// this binary's schema (migrations only add) and to gets a fresh one.
// Tables go parents first in one transaction of to; identity counters are
// carried over (a new row never reuses a key or an event seq the source
// handed out); before committing, every table's row count and content hash
// must match the source. Data sealed with the control's secret key
// (webhook secrets, logins) is copied as is: the controls on to need the
// same -secret-key-file.
func migrateDB(ctx context.Context, from, to, passwordFile string) error {
	if from == to {
		return errors.New("-from and -to are the same database")
	}
	src, err := control.OpenDBWith(from, control.DBOptions{PasswordFile: passwordFile})
	if err != nil {
		return fmt.Errorf("open -from: %w", err)
	}
	defer src.Close()
	dst, err := control.OpenDBWith(to, control.DBOptions{PasswordFile: passwordFile})
	if err != nil {
		return fmt.Errorf("open -to: %w", err)
	}
	defer dst.Close()
	for _, side := range []struct {
		name string
		db   *sql.DB
	}{{"-from", src}, {"-to", dst}} {
		if err := checkTables(ctx, side.db); err != nil {
			return fmt.Errorf("%s: %w", side.name, err)
		}
		if err := checkStopped(ctx, side.db); err != nil {
			return fmt.Errorf("%s: %w", side.name, err)
		}
	}

	// A read transaction on the source: one consistent snapshot.
	stx, err := src.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer stx.Rollback()
	dtx, err := dst.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer dtx.Rollback()

	// M6: opening -to wrote its own meta.ula48 (the mesh's IPv6 /48);
	// the copy brings the one of -from instead, so addresses stay. M8: the
	// same for meta.via_subnet (the 4via6 /64).
	if _, err := dtx.ExecContext(ctx, `DELETE FROM meta WHERE key IN ('ula48', 'via_subnet')`); err != nil {
		return fmt.Errorf("-to: %w", err)
	}
	for _, t := range control.Tables {
		var n int64
		if err := dtx.QueryRowContext(ctx, `SELECT count(*) FROM `+t.Name).Scan(&n); err != nil {
			return fmt.Errorf("-to: %w", err)
		}
		if n != 0 {
			return fmt.Errorf("-to is not empty (%s has %d rows): migrate only into a new database", t.Name, n)
		}
	}
	type sum struct {
		rows int64
		hash string
	}
	copied := map[string]sum{}
	for _, t := range control.Tables {
		cols, kinds, err := columns(ctx, stx, dtx, t.Name)
		if err != nil {
			return err
		}
		n, h, err := copyTable(ctx, stx, dtx, t.Name, cols, kinds)
		if err != nil {
			return fmt.Errorf("copy %s: %w", t.Name, err)
		}
		copied[t.Name] = sum{n, h}
		if t.Identity != "" {
			hi, err := control.IdentityHigh(ctx, src, stx, t.Name, t.Identity)
			if err != nil {
				return fmt.Errorf("-from: %w", err)
			}
			if err := control.SetIdentity(ctx, dst, dtx, t.Name, t.Identity, hi); err != nil {
				return fmt.Errorf("-to: identity of %s: %w", t.Name, err)
			}
		}
	}
	// Read everything back through the target's transaction.
	var report []string
	for _, t := range control.Tables {
		cols, kinds, err := columns(ctx, stx, dtx, t.Name)
		if err != nil {
			return err
		}
		n, h, err := hashTable(ctx, dtx, t.Name, cols, kinds)
		if err != nil {
			return fmt.Errorf("-to: check %s: %w", t.Name, err)
		}
		if want := copied[t.Name]; n != want.rows || h != want.hash {
			return fmt.Errorf("check %s: %d rows (hash %.12s) in -to, %d (hash %.12s) in -from", t.Name, n, h, want.rows, want.hash)
		}
		report = append(report, fmt.Sprintf("%s=%d", t.Name, n))
	}
	if err := dtx.Commit(); err != nil {
		return fmt.Errorf("-to: commit: %w", err)
	}
	log.Printf("relnet control migrate: copied %s", strings.Join(report, " "))
	return nil
}

// checkTables: the database has exactly the tables control.Tables knows
// (a newer schema would lose data silently otherwise).
func checkTables(ctx context.Context, db *sql.DB) error {
	have, err := control.SchemaTables(ctx, db)
	if err != nil {
		return err
	}
	var want []string
	for _, t := range control.Tables {
		want = append(want, t.Name)
	}
	slices.Sort(want)
	if !slices.Equal(have, want) {
		return fmt.Errorf("tables %v, this binary copies %v", have, want)
	}
	return nil
}

// checkStopped refuses a database a control instance used in the last
// minute (the copy must be offline).
func checkStopped(ctx context.Context, db *sql.DB) error {
	var id string
	var seen int64
	err := db.QueryRowContext(ctx, `SELECT id, seen_at FROM instances WHERE seen_at > ? ORDER BY seen_at DESC LIMIT 1`,
		time.Now().Add(-migrateLiveWindow).UnixMilli()).Scan(&id, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("control instance %q was alive %s ago: stop every control first (or wait a minute after stopping it)",
		id, time.Since(time.UnixMilli(seen)).Round(time.Second))
}

// Column kinds: the class of a column's values in the target.
const (
	kindInt   = 'i'
	kindText  = 't'
	kindBytes = 'b'
)

// columns are the column names of table (the target's order, checked
// against the source's) and their kinds in the target.
func columns(ctx context.Context, stx, dtx *sql.Tx, table string) ([]string, []byte, error) {
	names := func(tx *sql.Tx) ([]*sql.ColumnType, error) {
		rows, err := tx.QueryContext(ctx, `SELECT * FROM `+table+` WHERE 1 = 0`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return rows.ColumnTypes()
	}
	dt, err := names(dtx)
	if err != nil {
		return nil, nil, fmt.Errorf("-to: %s: %w", table, err)
	}
	st, err := names(stx)
	if err != nil {
		return nil, nil, fmt.Errorf("-from: %s: %w", table, err)
	}
	var cols, scols []string
	kinds := make([]byte, len(dt))
	for i, c := range dt {
		cols = append(cols, c.Name())
		switch t := strings.ToUpper(c.DatabaseTypeName()); t {
		case "INTEGER", "BIGINT", "INT8", "INT4", "INT":
			kinds[i] = kindInt
		case "TEXT":
			kinds[i] = kindText
		case "BLOB", "BYTEA":
			kinds[i] = kindBytes
		default:
			return nil, nil, fmt.Errorf("%s.%s: unexpected type %q", table, c.Name(), t)
		}
	}
	for _, c := range st {
		scols = append(scols, c.Name())
	}
	a, b := slices.Clone(cols), slices.Clone(scols)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		return nil, nil, fmt.Errorf("%s: columns %v in -from, %v in -to", table, scols, cols)
	}
	return cols, kinds, nil
}

func quoteCols(cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = `"` + c + `"`
	}
	return strings.Join(q, ", ")
}

// convert is v as the target column of kind k stores it.
func convert(v any, k byte) (any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case int64:
		if k == kindInt {
			return x, nil
		}
	case string:
		switch k {
		case kindText:
			return x, nil
		case kindBytes:
			return []byte(x), nil
		}
	case []byte:
		switch k {
		case kindText:
			return string(x), nil
		case kindBytes:
			return slices.Clone(x), nil
		}
	}
	return nil, fmt.Errorf("value of type %T in a %s column", v, map[byte]string{kindInt: "integer", kindText: "text", kindBytes: "binary"}[k])
}

// canon is the engine-neutral text of a converted value, for the hash.
func canon(v any) string {
	switch x := v.(type) {
	case nil:
		return "N"
	case int64:
		return "I" + strconv.FormatInt(x, 10)
	case string:
		return "S" + hex.EncodeToString([]byte(x))
	case []byte:
		return "S" + hex.EncodeToString(x)
	}
	return fmt.Sprintf("?%T", v)
}

// rowHasher hashes a table independently of row order (engines sort text
// differently): the hash of the sorted row hashes.
type rowHasher struct{ rows []string }

func (h *rowHasher) add(vals []any) {
	var b strings.Builder
	for _, v := range vals {
		b.WriteString(canon(v))
		b.WriteByte('|')
	}
	s := sha256.Sum256([]byte(b.String()))
	h.rows = append(h.rows, string(s[:]))
}

func (h *rowHasher) sum() string {
	slices.Sort(h.rows)
	all := sha256.New()
	for _, r := range h.rows {
		all.Write([]byte(r))
	}
	return hex.EncodeToString(all.Sum(nil))
}

// scanAll calls f with every row of table (columns cols, converted to the
// target kinds).
func scanAll(ctx context.Context, tx *sql.Tx, table string, cols []string, kinds []byte, f func([]any) error) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+quoteCols(cols)+` FROM `+table)
	if err != nil {
		return err
	}
	defer rows.Close()
	raw := make([]any, len(cols))
	ptr := make([]any, len(cols))
	for i := range raw {
		ptr[i] = &raw[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptr...); err != nil {
			return err
		}
		vals := make([]any, len(cols))
		for i, v := range raw {
			if vals[i], err = convert(v, kinds[i]); err != nil {
				return fmt.Errorf("%s.%s: %w", table, cols[i], err)
			}
		}
		if err := f(vals); err != nil {
			return err
		}
	}
	return rows.Err()
}

// copyTable inserts every row of table from stx into dtx, in batches; it
// returns the row count and content hash of what it read.
func copyTable(ctx context.Context, stx, dtx *sql.Tx, table string, cols []string, kinds []byte) (int64, string, error) {
	// At most ~4000 parameters per statement (SQLite allows 32766,
	// PostgreSQL 65535).
	per := max(1, min(200, 4000/len(cols)))
	one := "(" + strings.TrimSuffix(strings.Repeat("?, ", len(cols)), ", ") + ")"
	head := `INSERT INTO ` + table + ` (` + quoteCols(cols) + `) VALUES `
	var (
		h     rowHasher
		n     int64
		batch []any
	)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		rows := len(batch) / len(cols)
		q := head + strings.TrimSuffix(strings.Repeat(one+", ", rows), ", ")
		_, err := dtx.ExecContext(ctx, q, batch...)
		batch = batch[:0]
		return err
	}
	err := scanAll(ctx, stx, table, cols, kinds, func(vals []any) error {
		h.add(vals)
		n++
		batch = append(batch, vals...)
		if len(batch)/len(cols) >= per {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	return n, h.sum(), err
}

// hashTable is the row count and content hash of table in tx.
func hashTable(ctx context.Context, tx *sql.Tx, table string, cols []string, kinds []byte) (int64, string, error) {
	var h rowHasher
	var n int64
	err := scanAll(ctx, tx, table, cols, kinds, func(vals []any) error {
		h.add(vals)
		n++
		return nil
	})
	return n, h.sum(), err
}
