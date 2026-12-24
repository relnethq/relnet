package control

import (
	"context"
	"database/sql"
	"log"
	"slices"
	"time"

	"relnet/internal/pgdb"
)

// ---- relnet control reset-admin-token (M5.1) ----
//
// Recovery when every server admin token is lost: run on the server with
// direct access to the database, it revokes (deletes) every server admin
// token (api_tokens with neither network nor SSO user: the bootstrap token
// and those created with POST /v1/api-tokens without a network), creates a
// new one and records api_token.reset. Network-scoped tokens and the 12 h
// tokens of relnet login (user_pk set) are left alone.
//
// It is safe with controls running on the same database: the change goes
// through s.tx like any API write (SQLite: one transaction whose first
// statement writes, so it waits on busy_timeout instead of failing;
// PostgreSQL: the cluster-wide writer lock of beginWrite, then the events
// lock). Tokens are never cached: every request looks its token up in the
// database (Server.admin), so a revoked token gets 401 on every instance
// from the commit on.

// resetInstanceID is the instance id the reset publishes its bus topics
// under: not a real instance, so every running one acts on them.
const resetInstanceID = "reset-admin-token"

// apiTokenResetJSON is the data of api_token.reset (no secret).
type apiTokenResetJSON struct {
	Token   apiTokenJSON `json:"token"`
	Revoked []string     `json:"revoked"`
}

// ServerAdminTokens counts the server admin tokens ResetAdminToken would
// revoke.
func ServerAdminTokens(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE network_pk IS NULL AND user_pk IS NULL`).Scan(&n)
	return n, err
}

// ResetAdminToken revokes every server admin token of db (opened with
// OpenDB) and creates a new one: it returns the new token's secret (shown
// only once) and the IDs of the revoked tokens. It does not start a
// control: no cluster join, lease or LISTEN.
func ResetAdminToken(ctx context.Context, db *sql.DB) (secret string, revoked []string, err error) {
	s := offlineServer(ctx, db)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		revoked = nil
		// The DELETE first: on SQLite the transaction takes the write
		// lock with its first statement (waiting on busy_timeout), never
		// upgrading a read snapshot another writer may have outdated.
		rows, err := tx.QueryContext(ctx, `DELETE FROM api_tokens WHERE network_pk IS NULL AND user_pk IS NULL RETURNING id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			revoked = append(revoked, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		slices.Sort(revoked)
		var hash []byte
		secret, hash = newSecret("rlt")
		var pk int64
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO api_tokens (id, description, hash, created_at) VALUES (?, 'reset-admin-token', ?, ?) RETURNING pk`,
			newID("tok"), hash, ms(s.now())).Scan(&pk); err != nil {
			return err
		}
		_, out, err := scanAPIToken(tx.QueryRowContext(ctx, `SELECT `+apiTokenCols+` WHERE t.pk = ?`, pk))
		if err != nil {
			return err
		}
		if revoked == nil {
			revoked = []string{}
		}
		ch.emit(nil, EventAPITokenReset, apiTokenResetJSON{Token: out, Revoked: revoked})
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return secret, revoked, nil
}

// offlineServer is the part of a Server that s.tx needs, for a command
// that writes to a control's database without being a control.
func offlineServer(ctx context.Context, db *sql.DB) *Server {
	s := &Server{
		db: db, now: time.Now, log: log.Default(),
		notify: newNotifier(), evNotify: newNotifier(),
		dialect: dialectSQLite, writeSem: make(chan struct{}, 1),
		cluster: &clusterState{id: resetInstanceID},
	}
	if pgdb.Is(db) {
		s.dialect = dialectPostgres
		s.cluster.pg = true
		s.cluster.channel = busChannel(ctx, db)
	}
	return s
}
