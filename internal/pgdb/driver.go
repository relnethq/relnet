package pgdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// The connector of PROTOCOL-M5 §1.1 (stream P, P1). The password never
// comes in the DSN (Q22) and parse errors never repeat it; a server across
// the network gets TLS unless the DSN says otherwise; every connection
// rewrites SQLite placeholders (rebind.go) and runs SERIALIZABLE.

// Open implements OpenFunc.
func Open(dsn, passwordFile string) (*sql.DB, error) {
	cfg, err := config(dsn, passwordFile)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(&connector{inner: stdlib.GetConnector(*cfg)})
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	return db, nil
}

// config is the pgx configuration of Open: dsn (without a password); the
// password from passwordFile, else PGPASSWORD, else PGPASSFILE or
// ~/.pgpass (pgx's own lookup, as libpq); sslmode=require when nothing
// chooses an sslmode and some host is not local; SERIALIZABLE.
func config(dsn, passwordFile string) (*pgx.ConnConfig, error) {
	if err := noPasswordInDSN(dsn); err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, redact(err)
	}
	if !sslModeSet(dsn) && !allLocal(cfg) {
		// pgx, like libpq, defaults to "prefer": TLS if the server offers
		// it and silently in clear if not. Across a network relnet asks
		// for TLS (fail closed); an explicit sslmode in the DSN or
		// PGSSLMODE wins.
		if cfg, err = pgx.ParseConfig(withSSLRequire(dsn)); err != nil {
			return nil, redact(err)
		}
	}
	if passwordFile != "" {
		b, err := os.ReadFile(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("db password file: %w", err)
		}
		pw := strings.TrimRight(string(b), "\r\n")
		if pw == "" {
			return nil, fmt.Errorf("db password file %s is empty", passwordFile)
		}
		cfg.Password = pw
	}
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	// PROTOCOL-M5 "Transactions": every transaction is SERIALIZABLE (Q3);
	// s.tx retries serialization failures.
	cfg.RuntimeParams["default_transaction_isolation"] = "serializable"
	if cfg.RuntimeParams["application_name"] == "" {
		cfg.RuntimeParams["application_name"] = "relnet"
	}
	return cfg, nil
}

var (
	errPasswordInDSN = errors.New("postgres dsn must not contain a password: use -db-password-file, PGPASSWORD or ~/.pgpass")
	kvPassword       = regexp.MustCompile(`(?i)(^|\s)password\s*=`)
	kvSSLMode        = regexp.MustCompile(`(?i)(^|\s)(sslmode|service)\s*=`)
	urlUserPassword  = regexp.MustCompile(`^postgres(ql)?://[^/?#@]*:[^/?#@]*@`)
)

// noPasswordInDSN refuses a password inside dsn, URL or key=value (Q22:
// it would show in ps and in logs).
func noPasswordInDSN(dsn string) error {
	if !isURL(dsn) {
		if kvPassword.MatchString(dsn) {
			return errPasswordInDSN
		}
		return nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		// url.Error quotes its input: never return it. pgx parses some
		// URLs that net/url does not (several hosts): check by hand.
		if urlUserPassword.MatchString(dsn) || strings.Contains(strings.ToLower(dsn), "password=") {
			return errPasswordInDSN
		}
		return nil
	}
	if _, ok := u.User.Password(); ok {
		return errPasswordInDSN
	}
	for k := range u.Query() {
		if strings.EqualFold(k, "password") {
			return errPasswordInDSN
		}
	}
	return nil
}

func isURL(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

// sslModeSet: the DSN, PGSSLMODE or a service definition chooses the
// sslmode.
func sslModeSet(dsn string) bool {
	if os.Getenv("PGSSLMODE") != "" || os.Getenv("PGSERVICE") != "" {
		return true
	}
	if !isURL(dsn) {
		return kvSSLMode.MatchString(dsn)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		lower := strings.ToLower(dsn)
		return strings.Contains(lower, "sslmode=") || strings.Contains(lower, "service=")
	}
	q := u.Query()
	return q.Has("sslmode") || q.Has("ssl") || q.Has("service")
}

// withSSLRequire is dsn with sslmode=require.
func withSSLRequire(dsn string) string {
	if !isURL(dsn) {
		return dsn + " sslmode=require"
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "sslmode=require"
}

// allLocal: every host of cfg is a Unix socket or a loopback address.
func allLocal(cfg *pgx.ConnConfig) bool {
	hosts := []string{cfg.Host}
	for _, f := range cfg.Fallbacks {
		hosts = append(hosts, f.Host)
	}
	for _, h := range hosts {
		if strings.HasPrefix(h, "/") || strings.EqualFold(h, "localhost") {
			continue
		}
		if ip, err := netip.ParseAddr(h); err == nil && ip.Unmap().IsLoopback() {
			continue
		}
		return false
	}
	return true
}

// redact turns a pgx parse error into one that never repeats the DSN:
// pgx masks passwords on a best-effort basis only, and its inner errors
// (url.Parse, strconv) quote their input.
func redact(err error) error {
	var pe *pgconn.ParseConfigError
	if errors.As(err, &pe) {
		return errors.New("postgres dsn: cannot parse it (not repeated here; check its syntax)")
	}
	return fmt.Errorf("postgres dsn: %w", err)
}

// Is implements IsFunc.
func Is(db *sql.DB) bool {
	_, ok := db.Driver().(rebindDriver)
	return ok
}

// Retryable implements RetryableFunc.
func Retryable(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40001" || pe.Code == "40P01")
}

// UniqueViolation reports a UNIQUE constraint violation (23505).
func UniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// connector wraps pgx's stdlib connector: its connections rewrite
// placeholders and turn bool arguments into integers (booleans are INTEGER
// columns on both engines).
type connector struct{ inner driver.Connector }

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	cn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &conn{Conn: cn.(*stdlib.Conn)}, nil
}

func (c *connector) Driver() driver.Driver { return rebindDriver{} }

// rebindDriver only marks a pool as PostgreSQL (Is); connections come from
// the connector.
type rebindDriver struct{}

func (rebindDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("pgdb: use pgdb.Open")
}

type conn struct{ *stdlib.Conn }

var (
	_ driver.ConnPrepareContext = (*conn)(nil)
	_ driver.ExecerContext      = (*conn)(nil)
	_ driver.QueryerContext     = (*conn)(nil)
	_ driver.NamedValueChecker  = (*conn)(nil)
	_ driver.ConnBeginTx        = (*conn)(nil)
	_ driver.SessionResetter    = (*conn)(nil)
	_ driver.Pinger             = (*conn)(nil)
)

// BeginTx: a read-only transaction that asks for no isolation level runs
// REPEATABLE READ instead of the SERIALIZABLE default. It still reads one
// consistent snapshot, and PostgreSQL never fails it with a serialization
// error (40001): the readers (network maps, ACL reads, access checks) are
// not retried like s.tx, so under load a SERIALIZABLE read-only
// transaction could turn a write conflict elsewhere into a 500. Writes stay
// SERIALIZABLE.
func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.ReadOnly && sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
		opts.Isolation = driver.IsolationLevel(sql.LevelRepeatableRead)
	}
	return c.Conn.BeginTx(ctx, opts)
}

func (c *conn) Prepare(q string) (driver.Stmt, error) { return c.Conn.Prepare(Rebind(q)) }
func (c *conn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	return c.Conn.PrepareContext(ctx, Rebind(q))
}
func (c *conn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.ExecContext(ctx, Rebind(q), args)
}
func (c *conn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	return c.Conn.QueryContext(ctx, Rebind(q), args)
}

// CheckNamedValue maps bool to 0/1: SQLite stores booleans as INTEGER and
// the PostgreSQL schema keeps those columns INTEGER so queries are shared.
func (c *conn) CheckNamedValue(nv *driver.NamedValue) error {
	if b, ok := nv.Value.(bool); ok {
		nv.Value = int64(0)
		if b {
			nv.Value = int64(1)
		}
	}
	return nil
}

// NewListener implements NewListenerFunc.
func NewListener(db *sql.DB) Listener { return listener{db} }

type listener struct{ db *sql.DB }

func (l listener) Listen(ctx context.Context, ch string, f func(payload string)) error {
	c, err := l.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	var res error
	_ = c.Raw(func(dc any) error {
		pc := dc.(*conn).Conn.Conn()
		// Never back to the pool: it would keep listening (or be broken).
		// Closed here, and ErrBadConn makes database/sql discard it.
		defer pc.Close(context.Background())
		res = listenLoop(ctx, pc, ch, f)
		return driver.ErrBadConn
	})
	return res
}

func listenLoop(ctx context.Context, pc *pgx.Conn, ch string, f func(payload string)) error {
	if _, err := pc.Exec(ctx, "LISTEN "+pgx.Identifier{ch}.Sanitize()); err != nil {
		return err
	}
	for {
		n, err := pc.WaitForNotification(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		f(n.Payload)
	}
}
