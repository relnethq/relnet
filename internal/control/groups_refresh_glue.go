package control

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"relnet/internal/oidc"
)

// Group refresh glue (M6, stream G; docs/PROTOCOL-M6.md "Refresco de
// grupos", Q9, Q10, Q23, Q24). Signatures frozen by the assertions in
// server.go.
//
// A person's refresh token (users.idp_refresh) is sealed with the master
// key (AAD "user:<pk>") and never leaves this file: not in logs, events,
// errors or the API. idp_refresh_due_at is when it is next refreshed. A
// refresh first claims the row (due_at = -(now+refreshClaim): negative =
// in flight until that time; fenced by the leader's epoch in the sweep),
// so two instances, or the sweep and
// POST /v1/users/{id}/refresh, never redeem the same token at once; its
// result is applied only if the stored token is still the one redeemed
// (a sign-in meanwhile wins: its groups are fresher).
//
// Only the provider's invalid_grant (and, with -oidc-groups-max-stale,
// failing for that long) makes the person inactive; every other failure
// changes nothing but the failure count and the next attempt (Q23).

const (
	// refreshBatch is the most users one sweep refreshes.
	refreshBatch = 50
	// refreshPace is the least time between two refresh requests of this
	// instance to the provider (5/s).
	refreshPace = 200 * time.Millisecond
	// refreshJitter spreads the next refresh ±10 % of the interval.
	refreshJitter = 0.10
	// refreshRetryMin/Max: the wait after a temporary failure doubles
	// from Min up to Max.
	refreshRetryMin = 5 * time.Minute
	refreshRetryMax = 6 * time.Hour
	// refreshClaim is how long a refresh stays in flight (a crash in
	// between delays that user by this much).
	refreshClaim = 10 * time.Minute
	// refreshFailedEvery: user.groups_refresh_failed at most this often
	// per user.
	refreshFailedEvery = 24 * time.Hour
)

var (
	errNoRefreshToken = errf(http.StatusConflict, "no_refresh_token",
		"there is no refresh token for this user (signed in before M6, refresh is off, or the provider gave none); "+
			"the groups are refreshed at the next sign-in")
	// errRefreshBusy: another refresh of the same user is in flight, or a
	// sign-in replaced the token meanwhile.
	errRefreshBusy = errors.New("refresh: the user changed meanwhile")
	// errRefreshTemporary wraps a temporary provider failure (recorded).
	errRefreshTemporary = errors.New("refresh failed")
)

// refreshOn reports whether group refresh is configured (SSO and
// -oidc-groups-refresh > 0).
func (s *Server) refreshOn() bool { return s.oidcCfg != nil && s.oidcCfg.GroupsRefresh > 0 }

func refreshAD(userPK int64) []byte { return []byte("user:" + strconv.FormatInt(userPK, 10)) }

// nextRefresh is when a user refreshed now is due again: the interval
// ±refreshJitter.
func (s *Server) nextRefresh(now time.Time) time.Time {
	d := s.oidcCfg.GroupsRefresh
	j := time.Duration((rand.Float64()*2 - 1) * refreshJitter * float64(d))
	return now.Add(d + j)
}

// refreshBackoff is the wait after the failures-th temporary failure in a
// row (1 = first).
func refreshBackoff(failures int) time.Duration {
	d := refreshRetryMin
	for i := 1; i < failures && d < refreshRetryMax; i++ {
		d *= 2
	}
	return min(d, refreshRetryMax)
}

// storeRefreshToken keeps the refresh token the provider gave at a sign-in
// of user userPK (admin login, enrolment by URL, reauth), sealed with the
// master key (AAD "user:<pk>") in users.idp_refresh, and schedules its
// first refresh (idp_refresh_due_at). refresh "" (the provider gave none,
// or refresh is off) leaves what is stored.
func (s *Server) storeRefreshToken(ctx context.Context, tx *sql.Tx, ch *txState, userPK int64, refresh string) error {
	if refresh == "" || !s.refreshOn() {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE users SET idp_refresh = ?, idp_refresh_due_at = ?, idp_refresh_error = NULL,
		idp_refresh_failures = 0 WHERE pk = ?`,
		s.wh.box.seal([]byte(refresh), refreshAD(userPK)), ms(s.nextRefresh(s.now())), userPK)
	return err
}

// sweepGroups runs on the leader (leaderOnly, every minute): it refreshes
// the groups of the users whose idp_refresh_due_at has come (≤50 per run,
// ≤5 requests/s to the provider, jitter ±10 %) through
// userGroupsSeen(source=refresh); invalid_grant → idp_user_inactive.
// Every claim is fenced by the leader's epoch: a former leader still
// running refreshes nobody.
func (s *Server) sweepGroups(ctx context.Context) error {
	if !s.refreshOn() || !s.isLeader() {
		return nil
	}
	epoch := s.leaderEpoch()
	rows, err := s.db.QueryContext(ctx, `SELECT pk FROM users WHERE idp_refresh IS NOT NULL AND idp_refresh_due_at <= ?
		AND issuer = ? ORDER BY idp_refresh_due_at, pk LIMIT ?`, ms(s.now()), s.oidcCfg.Issuer, refreshBatch)
	if err != nil {
		return err
	}
	var pks []int64
	for rows.Next() {
		var pk int64
		if err := rows.Scan(&pk); err != nil {
			rows.Close()
			return err
		}
		pks = append(pks, pk)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, pk := range pks {
		_, err := s.refreshUser(ctx, pk, epoch)
		switch {
		case errors.Is(err, errLeaseLost):
			return nil
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil && !errors.Is(err, errRefreshTemporary) && !errors.Is(err, errRefreshBusy) && !errors.Is(err, errNoRefreshToken):
			s.log.Printf("groups refresh: user %d: %v", pk, err)
		}
	}
	return nil
}

// refreshRow is what a refresh reads of a user.
type refreshRow struct {
	sub, issuer string
	sealed      []byte
	dueAt       int64
	failures    int
	lastGood    int64 // the later of idp_refreshed_at and last_login_at (ms)
}

func (s *Server) readRefreshRow(ctx context.Context, q querier, pk int64) (*refreshRow, error) {
	var (
		r               refreshRow
		due, good, last sql.NullInt64
	)
	err := q.QueryRowContext(ctx, `SELECT sub, issuer, idp_refresh, idp_refresh_due_at, idp_refresh_failures,
		idp_refreshed_at, last_login_at FROM users WHERE pk = ?`, pk).Scan(&r.sub, &r.issuer, &r.sealed, &due,
		&r.failures, &good, &last)
	if err != nil {
		return nil, err
	}
	r.dueAt, r.lastGood = due.Int64, max(good.Int64, last.Int64)
	return &r, nil
}

// refreshUser refreshes the groups of user pk now (the sweep with the
// leader's epoch, POST .../refresh with 0 = unfenced) and returns the user
// afterwards. Errors: errNoRefreshToken, errRefreshBusy, errLeaseLost (the
// sweep's fence), errRefreshTemporary (recorded: failures, next attempt).
func (s *Server) refreshUser(ctx context.Context, pk, epoch int64) (*userJSON, error) {
	r, err := s.readRefreshRow(ctx, s.db, pk)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("user")
	}
	if err != nil {
		return nil, err
	}
	if r.sealed == nil || r.issuer != s.oidcCfg.Issuer {
		return nil, errNoRefreshToken
	}
	// Claim: nobody else redeems this token until we are done. Only a row
	// not in flight (due_at >= 0) or whose claim expired (-due_at <= now).
	now := s.now()
	claim := -ms(now.Add(refreshClaim))
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		fence, args := "", []any{}
		if epoch > 0 {
			if fence, _ = s.leaderFence(); fence != "" {
				args = []any{epoch}
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET idp_refresh_due_at = ? WHERE pk = ? AND idp_refresh = ?
			AND idp_refresh_due_at = ? AND idp_refresh_due_at >= ?`+fence,
			append([]any{claim, pk, r.sealed, r.dueAt, -ms(now)}, args...)...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if epoch > 0 && !s.isLeader() {
				return errLeaseLost
			}
			return errRefreshBusy
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	plain, oerr := s.wh.box.open(r.sealed, refreshAD(pk))
	var (
		tok  *oidc.Tokens
		rerr error
	)
	switch {
	case oerr != nil:
		// Sealed with another master key: useless, but not the person's
		// fault. Drop it; the next sign-in stores a new one.
		rerr = oidc.ErrSubjectMismatch
		s.log.Printf("groups refresh: user %d: the stored refresh token does not open with this master key; dropped", pk)
	default:
		tok, rerr = s.redeem(ctx, string(plain), r.sub)
	}
	var (
		out       *userJSON
		temporary bool
	)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		out, temporary = nil, false
		now := s.now()
		cur, err := s.readRefreshRow(ctx, tx, pk)
		if err != nil {
			return err
		}
		if !bytes.Equal(cur.sealed, r.sealed) || cur.dueAt != claim {
			// A sign-in stored a new token meanwhile (its groups win), or
			// our claim expired and someone else took it.
			return errRefreshBusy
		}
		inactive := errors.Is(rerr, oidc.ErrInvalidGrant)
		if rerr != nil && !inactive && !errors.Is(rerr, oidc.ErrSubjectMismatch) && s.oidcCfg.GroupsMaxStale > 0 &&
			cur.lastGood > 0 && now.Sub(fromMS(cur.lastGood)) >= s.oidcCfg.GroupsMaxStale {
			inactive = true // Q23 (b): failing for longer than -oidc-groups-max-stale
		}
		switch {
		case rerr == nil:
			if s.groupsOn() {
				if err := s.userGroupsSeen(ctx, tx, ch, pk, tok.Claims.Groups, GroupsSourceRefresh); err != nil {
					return err
				}
			}
			sealed := cur.sealed
			if tok.Refresh != "" { // rotated: the old one no longer works
				sealed = s.wh.box.seal([]byte(tok.Refresh), refreshAD(pk))
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET idp_refresh = ?, idp_refresh_due_at = ?, idp_refreshed_at = ?,
				idp_refresh_error = NULL, idp_refresh_failures = 0 WHERE pk = ?`,
				sealed, ms(s.nextRefresh(now)), ms(now), pk); err != nil {
				return err
			}
			u, err := s.userByPK(ctx, tx, pk)
			if err != nil {
				return err
			}
			// Q24: someone who is no longer an admin (e.g. left the
			// -oidc-admin idp: group) keeps no relnet login token.
			if !s.isOIDCAdmin(u, u.Groups) {
				if err := s.revokeLoginTokens(ctx, tx, ch, pk); err != nil {
					return err
				}
			}
		case inactive:
			// Q10: inactive at the provider: no groups (nodes disabled
			// where that ends the membership, idp_user_inactive), the
			// token goes, and so do their relnet login tokens.
			if s.groupsOn() {
				if err := s.userGroupsSeenWith(ctx, tx, ch, pk, []string{}, GroupsSourceRefresh, DisabledIdPUserInactive); err != nil {
					return err
				}
			}
			msg := "invalid_grant: the identity provider refused the refresh token (person disabled or deleted there)"
			if !errors.Is(rerr, oidc.ErrInvalidGrant) {
				msg = "inactive: no successful refresh for -oidc-groups-max-stale (" + errText(rerr) + ")"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET idp_refresh = NULL, idp_refresh_due_at = NULL,
				idp_refresh_error = ?, idp_refresh_failures = idp_refresh_failures + 1 WHERE pk = ?`, msg, pk); err != nil {
				return err
			}
			if err := s.revokeLoginTokens(ctx, tx, ch, pk); err != nil {
				return err
			}
			s.log.Printf("groups refresh: user %d is inactive at the identity provider: groups cleared, login tokens revoked", pk)
		case errors.Is(rerr, oidc.ErrSubjectMismatch):
			// Not this person's token (or unreadable): drop it, nothing else.
			if _, err := tx.ExecContext(ctx, `UPDATE users SET idp_refresh = NULL, idp_refresh_due_at = NULL,
				idp_refresh_error = ?, idp_refresh_failures = idp_refresh_failures + 1 WHERE pk = ?`,
				"the stored refresh token is not usable for this person; dropped until the next sign-in", pk); err != nil {
				return err
			}
		default:
			temporary = true
			failures := cur.failures + 1
			msg := errText(rerr)
			if _, err := tx.ExecContext(ctx, `UPDATE users SET idp_refresh_due_at = ?, idp_refresh_error = ?,
				idp_refresh_failures = ? WHERE pk = ?`, ms(now.Add(refreshBackoff(failures))), msg, failures, pk); err != nil {
				return err
			}
			if err := s.refreshFailedEvent(ctx, tx, ch, pk, msg, failures); err != nil {
				return err
			}
		}
		out, err = s.userByPK(ctx, tx, pk)
		return err
	})
	if err != nil {
		return nil, err
	}
	if temporary {
		return out, fmt.Errorf("%w: %s", errRefreshTemporary, errText(rerr))
	}
	return out, nil
}

// errText is a provider error for users.idp_refresh_error and events: oidc
// never puts a token in its errors.
func errText(err error) string {
	m := err.Error()
	if len(m) > 300 {
		m = m[:300]
	}
	return m
}

// redeem asks the provider, at most 5 requests/s from this instance.
func (s *Server) redeem(ctx context.Context, refresh, sub string) (*oidc.Tokens, error) {
	p, err := s.ssoProvider(ctx)
	if err != nil {
		return nil, fmt.Errorf("identity provider: %w", err)
	}
	rp, ok := p.(oidc.Refresher)
	if !ok {
		return nil, errors.New("the identity provider client cannot refresh")
	}
	if err := s.groups.pace(ctx); err != nil {
		return nil, err
	}
	return rp.Refresh(ctx, refresh, sub)
}

// pace waits for this instance's next refresh slot (refreshPace apart).
func (g *groupsState) pace(ctx context.Context) error {
	g.mu.Lock()
	now := time.Now()
	at := now
	if g.next.After(now) {
		at = g.next
	}
	g.next = at.Add(refreshPace)
	g.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// refreshFailedEvent emits user.groups_refresh_failed {user, error,
// failures}, at most once per refreshFailedEvery per user (Q23).
func (s *Server) refreshFailedEvent(ctx context.Context, tx *sql.Tx, ch *txState, pk int64, msg string, failures int) error {
	u, err := s.userByPK(ctx, tx, pk)
	if err != nil {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE type = ? AND created_at > ? AND data LIKE ?`,
		EventUserGroupsRefreshFailed, ms(s.now().Add(-refreshFailedEvery)), `%"id":"`+u.ID+`"%`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		ch.emit(nil, EventUserGroupsRefreshFailed, struct {
			User     *userJSON `json:"user"`
			Error    string    `json:"error"`
			Failures int       `json:"failures"`
		}{u, msg, failures})
	}
	return nil
}

// revokeLoginTokens deletes the relnet login tokens (server-scoped, issued
// to user pk) with api_token.revoked each (Q10, Q24).
func (s *Server) revokeLoginTokens(ctx context.Context, tx *sql.Tx, ch *txState, pk int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+apiTokenCols+` WHERE t.user_pk = ? AND t.network_pk IS NULL ORDER BY t.pk`, pk)
	if err != nil {
		return err
	}
	var (
		pks  []int64
		toks []apiTokenJSON
	)
	for rows.Next() {
		tpk, t, err := scanAPIToken(rows)
		if err != nil {
			rows.Close()
			return err
		}
		pks, toks = append(pks, tpk), append(toks, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for i, tpk := range pks {
		if _, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE pk = ?`, tpk); err != nil {
			return err
		}
		ch.emit(nil, EventAPITokenRevoked, toks[i])
	}
	return nil
}
