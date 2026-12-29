package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// SSO users (stream S). Signatures frozen in server.go; bodies
// are S's.

// userJSON is the User schema; pk and sub stay inside.
type userJSON struct {
	pk          int64
	sub         string
	ID          string     `json:"id"`
	Email       string     `json:"email"`
	Issuer      string     `json:"issuer"`
	Name        string     `json:"name"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
	// M5: the identity provider groups of the last sign-in (users.groups;
	// written by s.userGroupsSeen, stream G).
	Groups          []string   `json:"groups"`
	GroupsUpdatedAt *time.Time `json:"groups_updated_at"`
	// M6 (stream G): where the groups came from last (login | refresh),
	// the last successful refresh and the state of the periodic refresh.
	GroupsSource      string          `json:"groups_source"`
	GroupsRefreshedAt *time.Time      `json:"groups_refreshed_at"`
	Refresh           userRefreshJSON `json:"refresh"`

	// Self-hosted login: admin or user for a local account (email and
	// password), or the id of a custom role (roles.go); null for an SSO
	// user. RoleName is what to show ("" for SSO).
	Role     *string `json:"role"`
	RoleName string  `json:"role_name"`
	// Two-factor sign-in is on (local accounts, totp.go).
	TOTPEnabled bool `json:"totp_enabled"`
}

// userRefreshJSON is User.refresh (M6): enabled = a refresh token is
// stored (the leader refreshes it while -oidc-groups-refresh is on).
type userRefreshJSON struct {
	Enabled  bool       `json:"enabled"`
	NextAt   *time.Time `json:"next_at"`
	Error    *string    `json:"error"`
	Failures int        `json:"failures"`
}

// roleLabel is the display name of a role id; custom is its name in roles.
func roleLabel(id, custom string) string {
	switch id {
	case "":
		return ""
	case roleAdmin:
		return "Admin"
	case roleUser:
		return "User"
	}
	return custom
}

const userCols = `pk, id, issuer, sub, email, name, created_at, last_login_at, groups, groups_updated_at,
	groups_source, idp_refreshed_at, CASE WHEN idp_refresh IS NULL THEN 0 ELSE 1 END, idp_refresh_due_at,
	idp_refresh_error, idp_refresh_failures, role,
	(SELECT name FROM roles WHERE roles.id = users.role), CASE WHEN totp_enabled_at IS NULL THEN 0 ELSE 1 END FROM users`

func scanUser(sc interface{ Scan(...any) error }) (*userJSON, error) {
	u := &userJSON{}
	var created int64
	var last sql.NullInt64
	var groups string
	var groupsAt sql.NullInt64
	var refreshedAt, dueAt sql.NullInt64
	var refreshErr, role, roleName sql.NullString
	if err := sc.Scan(&u.pk, &u.ID, &u.Issuer, &u.sub, &u.Email, &u.Name, &created, &last, &groups, &groupsAt,
		&u.GroupsSource, &refreshedAt, &u.Refresh.Enabled, &dueAt, &refreshErr, &u.Refresh.Failures, &role, &roleName, &u.TOTPEnabled); err != nil {
		return nil, err
	}
	u.GroupsRefreshedAt, u.Refresh.Error = optTime(refreshedAt), optString(refreshErr)
	if u.Refresh.Enabled {
		if dueAt.Int64 < 0 { // M6: a refresh in flight until -due_at
			dueAt.Int64 = -dueAt.Int64
		}
		u.Refresh.NextAt = optTime(dueAt)
	}
	u.GroupsUpdatedAt, u.Role = optTime(groupsAt), optString(role)
	u.RoleName = roleLabel(role.String, roleName.String)
	if err := json.Unmarshal([]byte(groups), &u.Groups); err != nil || u.Groups == nil {
		u.Groups = []string{}
	}
	u.CreatedAt, u.LastLoginAt = fromMS(created), optTime(last)
	return u, nil
}

// userView fixes what scanUser cannot know (M6): User.refresh.enabled is
// "a refresh token is stored and refresh is on".
func (s *Server) userView(u *userJSON) *userJSON {
	if u != nil && !s.refreshOn() {
		u.Refresh.Enabled, u.Refresh.NextAt = false, nil
	}
	return u
}

func (s *Server) userByPK(ctx context.Context, q querier, pk int64) (*userJSON, error) {
	u, err := scanUser(q.QueryRowContext(ctx, `SELECT `+userCols+` WHERE pk = ?`, pk))
	return s.userView(u), err
}

func (s *Server) pathUser(r *http.Request) (*userJSON, error) {
	u, err := scanUser(s.db.QueryRowContext(r.Context(), `SELECT `+userCols+` WHERE id = ?`, r.PathValue("id")))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("user")
	}
	return s.userView(u), err
}

// listUsers is GET /v1/users (server-scoped tokens only).
func (s *Server) listUsers(r *http.Request, c *caller) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT `+userCols+` WHERE pk > ? ORDER BY pk LIMIT ?`, p.after, p.limit+1)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []userJSON
		pks   []int64
	)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return 0, nil, err
		}
		s.userView(u)
		items, pks = append(items, *u), append(pks, u.pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

// getUser is GET /v1/users/{id}.
func (s *Server) getUser(r *http.Request, c *caller) (int, any, error) {
	u, err := s.pathUser(r)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, u, nil
}

// deleteUser is DELETE /v1/users/{id}: revokes its tokens and removes its
// nodes (reason user_deleted), user.deleted.
func (s *Server) deleteUser(r *http.Request, c *caller) (int, any, error) {
	u, err := s.pathUser(r)
	if err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// Read again here: its role may have changed since pathUser.
		u, err := s.userByPK(ctx, tx, u.pk)
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("user")
		}
		if err != nil {
			return err
		}
		// users:write deletes invited people; anybody with a role of their
		// own (or an SSO person, maybe an admin) takes an admin.
		if !c.isAdmin() && (u.Role == nil || *u.Role != roleUser) {
			return errForbidden
		}
		if err := keepAnAdmin(ctx, tx, u); err != nil {
			return err
		}
		// Snapshot every node it owns (live or not) for node.removed.
		rows, err := tx.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.owner_user_pk = ?`, u.pk)
		if err != nil {
			return err
		}
		var nodes []*nodeRow
		for rows.Next() {
			n, err := s.scanNode(rows)
			if err != nil {
				rows.Close()
				return err
			}
			nodes = append(nodes, n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		before, err := plainBefore(ctx, tx, nodes...)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE pk = ?`, n.pk); err != nil {
				return err
			}
			ch.bump(n.networkPK)
			ch.emitNodeRemoved(n, ReasonUserDeleted)
		}
		if err := s.routesNodesRemoved(ctx, tx, ch, before); err != nil {
			return err
		}
		// Nobody approves a request of somebody who is gone.
		if err := s.cancelRequestsOf(ctx, tx, ch, "requester_user_pk", u.pk, c.aclAuthor()); err != nil {
			return err
		}
		// Its tokens and login flows go with it (ON DELETE CASCADE); said
		// explicitly for the tokens.
		if _, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE user_pk = ?`, u.pk); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE pk = ?`, u.pk); err != nil {
			return err
		}
		// M5: ACLs resolved with their provider groups name them; whoever
		// signs in next with the same email must not inherit them.
		if len(u.Groups) > 0 {
			if err := s.bumpIdPGroupsVersion(ctx, tx); err != nil {
				return err
			}
		}
		ch.emit(nil, EventUserDeleted, u)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// whoami is GET /v1/whoami ({token_id, network_id, user?, subject?} of the
// caller's own token).
func (s *Server) whoami(r *http.Request, c *caller) (int, any, error) {
	out := struct {
		TokenID   string    `json:"token_id"`
		NetworkID *string   `json:"network_id"`
		User      *userJSON `json:"user"`
		// Admin: may do everything in the token's scope. Permissions is
		// what it may do otherwise (all of them for an admin).
		Admin       bool     `json:"admin"`
		Permissions []string `json:"permissions"`
		// Subject is agent:<name> for an agent token, else null.
		Subject *string `json:"subject"`
	}{TokenID: c.scope, Admin: c.isAdmin(), Permissions: c.perms}
	if out.Admin {
		out.Permissions = Permissions
	} else if out.Permissions == nil {
		out.Permissions = []string{}
	}
	if c.subject != "" {
		out.Subject = &c.subject
	}
	ctx := r.Context()
	if c.tokenNetwork != nil {
		var id string
		if err := s.db.QueryRowContext(ctx, `SELECT id FROM networks WHERE pk = ?`, *c.tokenNetwork).Scan(&id); err != nil {
			return 0, nil, err
		}
		out.NetworkID = &id
	}
	if c.user != nil {
		u, err := s.userByPK(ctx, s.db, c.user.pk)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, errUnauthorized
		}
		if err != nil {
			return 0, nil, err
		}
		out.User = u
	}
	return http.StatusOK, out, nil
}

// refreshUserGroups is POST /v1/users/{id}/refresh (M6, server-scoped
// tokens only, stream G): refresh the user's groups now → User; 409
// no_refresh_token, 502 idp_unavailable.
//
// Same path as the leader's sweep (s.refreshUser, unfenced: an admin asked
// for it on whatever instance). invalid_grant is still a 200 with the
// user, now inactive.
func (s *Server) refreshUserGroups(r *http.Request, c *caller) (int, any, error) {
	u, err := s.pathUser(r)
	if err != nil {
		return 0, nil, err
	}
	if !s.refreshOn() {
		return 0, nil, errNoRefreshToken
	}
	out, err := s.refreshUser(r.Context(), u.pk, 0)
	switch {
	case errors.Is(err, errRefreshBusy):
		return 0, nil, errDBBusy
	case errors.Is(err, errRefreshTemporary):
		return 0, nil, errf(http.StatusBadGateway, "idp_unavailable",
			"the identity provider failed (%s); nothing changed", strings.TrimPrefix(err.Error(), errRefreshTemporary.Error()+": "))
	case err != nil:
		return 0, nil, err
	}
	return http.StatusOK, out, nil
}
