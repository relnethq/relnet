package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
)

// The signed-in person's sessions and password (/v1/me), and the one-time
// links an admin gives to somebody who forgot theirs.

const passwordResetTTL = 24 * time.Hour

var errResetInvalid = errf(http.StatusNotFound, "reset_invalid", "this link does not exist, was used, replaced or expired")

// How a password changed (data.via of user.password_changed).
const (
	viaAccount   = "account"    // its owner, with the current one
	viaResetLink = "reset_link" // with an admin's link
	viaServer    = "server"     // relnet control reset-password
)

// passwordEvent is the data of user.password_changed, user.totp_enabled and
// user.totp_disabled.
type passwordEvent struct {
	*userJSON
	By  string `json:"by"`
	Via string `json:"via"`
}

// userByEvent is the data of user.password_reset_created.
type userByEvent struct {
	*userJSON
	By string `json:"by"`
}

// passwordChanged ends every session of the person and drops their pending
// reset link, in the transaction that wrote the new hash.
func (s *Server) passwordChanged(ctx context.Context, tx *sql.Tx, ch *txState, userPK int64, by, via string) error {
	for _, q := range []string{`DELETE FROM api_tokens WHERE user_pk = ?`, `DELETE FROM password_resets WHERE user_pk = ?`} {
		if _, err := tx.ExecContext(ctx, q, userPK); err != nil {
			return err
		}
	}
	u, err := s.userByPK(ctx, tx, userPK)
	if err != nil {
		return err
	}
	if by == "" {
		by = "user:" + u.Email
	}
	ch.emit(nil, EventUserPasswordChanged, passwordEvent{u, by, via})
	return nil
}

// changeMyPassword is PUT /v1/me/password {current, new}. Every session of
// the person ends, this one too: they sign in with the new password.
func (s *Server) changeMyPassword(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	checkNewPassword(&v, "new", req.New)
	if req.New == req.Current {
		v.add("new", "must be different from the current one")
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	// Per account: whoever took a session cannot try passwords with it. Not
	// the limit of sign-in, or they could lock its owner out.
	if d := s.local.changeLimit.take(c.user.ID, time.Now()); d > 0 {
		e := tooManyLogins(d)
		e.Detail = "too many attempts to change the password; try again later"
		return 0, nil, e
	}
	ctx := r.Context()
	errWrong := errf(http.StatusForbidden, "invalid_credentials", "the current password is wrong")
	var stored sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE pk = ?`, c.user.pk).Scan(&stored); err != nil {
		return 0, nil, err
	}
	if !stored.Valid || len(req.Current) > maxPassword || !checkPassword(stored.String, req.Current) {
		return 0, nil, errWrong
	}
	hash, err := hashPassword(req.New)
	if err != nil {
		return 0, nil, err
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// Only over the password that was checked: a reset may have won.
		res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE pk = ? AND password_hash = ?`, hash, c.user.pk, stored.String)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return errWrong
		}
		return s.passwordChanged(ctx, tx, ch, c.user.pk, "", viaAccount)
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// ---- sessions ----

// mySessionJSON is the Session of /v1/me/sessions.
type mySessionJSON struct {
	ID         string     `json:"id"`
	Current    bool       `json:"current"`
	IP         *string    `json:"ip"`
	UserAgent  *string    `json:"user_agent"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

// listMySessions is GET /v1/me/sessions, newest first.
func (s *Server) listMySessions(r *http.Request, c *caller) (int, any, error) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, session_ip, session_agent, created_at, last_used_at, expires_at
		FROM api_tokens WHERE user_pk = ? AND (expires_at IS NULL OR expires_at > ?) ORDER BY pk DESC LIMIT 200`, c.user.pk, ms(s.now()))
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	items := []mySessionJSON{}
	for rows.Next() {
		var (
			it            mySessionJSON
			ip, agent     sql.NullString
			created       int64
			used, expires sql.NullInt64
		)
		if err := rows.Scan(&it.ID, &ip, &agent, &created, &used, &expires); err != nil {
			return 0, nil, err
		}
		it.Current, it.IP, it.UserAgent = it.ID == c.scope, optString(ip), optString(agent)
		it.CreatedAt, it.LastUsedAt, it.ExpiresAt = fromMS(created), optTime(used), optTime(expires)
		items = append(items, it)
	}
	return http.StatusOK, list[mySessionJSON]{Data: items}, rows.Err()
}

// endMySession is DELETE /v1/me/sessions/{id}.
func (s *Server) endMySession(r *http.Request, c *caller) (int, any, error) {
	res, err := s.execRetry(r.Context(), `DELETE FROM api_tokens WHERE user_pk = ? AND id = ?`, c.user.pk, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return 0, nil, notFound("session")
	}
	return http.StatusNoContent, nil, nil
}

// endMyOtherSessions is DELETE /v1/me/sessions: all but the caller's.
func (s *Server) endMyOtherSessions(r *http.Request, c *caller) (int, any, error) {
	_, err := s.execRetry(r.Context(), `DELETE FROM api_tokens WHERE user_pk = ? AND pk <> ?`, c.user.pk, c.tokenPK)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// ---- password reset links ----

type passwordResetJSON struct {
	UserID    string    `json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// The secret and, with a public URL, <public URL>/reset#<secret>.
	// Only here: never stored nor shown again.
	Secret string `json:"secret"`
	URL    string `json:"url,omitempty"`
}

// createPasswordReset is POST /v1/users/{id}/password-reset (admins): a
// link that sets a new password once, for 24 h. It replaces the previous
// one. The current password works until the link is used.
func (s *Server) createPasswordReset(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	secret, hash := newSecret("rlp")
	now := fromMS(ms(s.now()))
	out := passwordResetJSON{CreatedAt: now, ExpiresAt: now.Add(passwordResetTTL), Secret: secret}
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` WHERE id = ?`, r.PathValue("id")))
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("user")
		}
		if err != nil {
			return err
		}
		if u.Role == nil {
			return errf(http.StatusConflict, "not_local_account", "this person signs in with the identity provider: they have no password here")
		}
		out.UserID = u.ID
		if _, err := tx.ExecContext(ctx, `INSERT INTO password_resets (user_pk, hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (user_pk) DO UPDATE SET hash = excluded.hash, created_by = excluded.created_by,
				created_at = excluded.created_at, expires_at = excluded.expires_at`,
			u.pk, hash, c.aclAuthor(), ms(now), ms(out.ExpiresAt)); err != nil {
			return err
		}
		ch.emit(nil, EventUserPasswordResetCreated, userByEvent{u, c.aclAuthor()})
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	if s.basePublicURL != "" {
		out.URL = s.basePublicURL + "/reset#" + secret
	}
	return http.StatusCreated, out, nil
}

// pendingReset finds a link that can be used now. Whoever made it must
// still be an admin: one who is not any more cannot come back through
// somebody else's account.
func (s *Server) pendingReset(ctx context.Context, q querier, secret string) (u *userJSON, by string, expires time.Time, err error) {
	var pk, exp int64
	err = q.QueryRowContext(ctx, `SELECT user_pk, created_by, expires_at FROM password_resets WHERE hash = ? AND expires_at > ?`,
		hashSecret(secret), ms(s.now())).Scan(&pk, &by, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", expires, errResetInvalid
	}
	if err != nil {
		return nil, "", expires, err
	}
	var n int
	if email, person := strings.CutPrefix(by, "user:"); person {
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email = ? AND (role IS NULL OR role = ?)`, email, roleAdmin).Scan(&n)
	} else {
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE id = ? AND network_pk IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
			strings.TrimPrefix(by, "token:"), ms(s.now())).Scan(&n)
	}
	if err != nil {
		return nil, "", expires, err
	}
	if n == 0 {
		return nil, "", expires, errResetInvalid
	}
	u, err = s.userByPK(ctx, q, pk)
	return u, by, fromMS(exp), err
}

// lookupPasswordReset is POST /v1/password-resets/lookup {secret}: whose
// password the link sets, for the panel's page.
func (s *Server) lookupPasswordReset(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if err := s.limitLocal(r); err != nil {
		return 0, nil, err
	}
	var req struct {
		Secret string `json:"secret"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	u, _, expires, err := s.pendingReset(r.Context(), s.db, req.Secret)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		Email     string    `json:"email"`
		ExpiresAt time.Time `json:"expires_at"`
	}{u.Email, expires}, nil
}

// acceptPasswordReset is POST /v1/password-resets/accept {secret,
// password}. It does not sign in: the person does, with the new password.
func (s *Server) acceptPasswordReset(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if err := s.limitLocal(r); err != nil {
		return 0, nil, err
	}
	var req struct {
		Secret   string `json:"secret"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	checkNewPassword(&v, "password", req.Password)
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	if _, _, _, err := s.pendingReset(ctx, s.db, req.Secret); err != nil {
		return 0, nil, err // before the cost of hashing
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		return 0, nil, err
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		u, by, _, err := s.pendingReset(ctx, tx, req.Secret)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE pk = ?`, hash, u.pk); err != nil {
			return err
		}
		return s.passwordChanged(ctx, tx, ch, u.pk, by, viaResetLink)
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}
