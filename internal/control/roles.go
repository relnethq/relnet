package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Roles of local accounts. users.role and invites.role hold admin, user or
// the id of a row of roles (role_...): a custom role, a set of permissions.
//
//   - admin does everything. Roles, the role of an account, API tokens and
//     creating or deleting the network are admin only: no permission gives
//     them, or its holder could give themselves the rest. So is changing
//     webhooks: one sends every event out and outlives whoever made it.
//   - user has no permission: only /v1/me.
//   - A custom role has /v1/me plus its permissions. They are read on every
//     request, so a change applies at once to open sessions.
//
// An agent token (agent_token.go) has no role and no permission: it only
// gets the routes of agentRoutes.
//
// Routes are denied unless they say otherwise: s.admin is for admins and
// API tokens, s.can(permission) also lets in the roles that hold it.

// Permissions, in documentation order. <area>:write includes <area>:read.
const (
	permMachinesRead  = "machines:read"
	permMachinesWrite = "machines:write"
	permAccessRead    = "access:read"
	permAccessWrite   = "access:write"
	permPolicyRead    = "policy:read"
	permPolicyWrite   = "policy:write"
	permRoutesRead    = "routes:read"
	permRoutesWrite   = "routes:write"
	permDNSRead       = "dns:read"
	permDNSWrite      = "dns:write"
	permKeysRead      = "auth_keys:read"
	permKeysWrite     = "auth_keys:write"
	permUsersRead     = "users:read"
	permUsersWrite    = "users:write"
	permWebhooksRead  = "webhooks:read"
	permSettingsWrite = "settings:write"
	permActivityRead  = "activity:read"
	permServerRead    = "server:read"
)

// Permissions lists every permission, in documentation order.
var Permissions = []string{
	permMachinesRead, permMachinesWrite, permAccessRead, permAccessWrite, permPolicyRead, permPolicyWrite,
	permRoutesRead, permRoutesWrite, permDNSRead, permDNSWrite, permKeysRead, permKeysWrite,
	permUsersRead, permUsersWrite, permWebhooksRead, permSettingsWrite,
	permActivityRead, permServerRead,
}

const (
	maxRoles    = 50
	maxRoleDesc = 200
)

var (
	roleNameRE  = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,39}$`)
	errRoleName = errf(http.StatusConflict, "role_name_taken", "another role has that name")
	errRoleUsed = errf(http.StatusConflict, "role_in_use", "accounts or pending invitations still have this role")
)

// normalPermissions returns perms known, without duplicates, in
// documentation order and with the :read every :write includes.
func normalPermissions(perms []string) []string {
	out := []string{}
	for _, p := range Permissions {
		area, isRead := strings.CutSuffix(p, ":read")
		if slices.Contains(perms, p) || (isRead && slices.Contains(perms, area+":write")) {
			out = append(out, p)
		}
	}
	return out
}

// isAdmin reports whether c may do everything its network scope allows: an
// API token (not an agent's), an SSO admin's (relnet login) or an admin
// account.
func (c *caller) isAdmin() bool {
	if c.subject != "" {
		return false
	}
	return c.user == nil || c.user.role == "" || c.user.role == roleAdmin
}

func (c *caller) can(perm string) bool {
	return c.isAdmin() || slices.Contains(c.perms, perm)
}

// can is for the routes a custom role may use with perm.
func (s *Server) can(perm string, h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		c, err := s.tokenCaller(r)
		if err != nil {
			return nil, err
		}
		if !c.can(perm) {
			return nil, errForbidden
		}
		return c, nil
	})
}

// canSrv is can restricted to server-scoped credentials (see adminSrv).
func (s *Server) canSrv(perm string, h handlerFunc) http.Handler {
	return s.can(perm, func(r *http.Request, c *caller) (int, any, error) {
		if !c.serverScoped() {
			return 0, nil, errForbidden
		}
		return h(r, c)
	})
}

// anyPermission is for what every page of the panel needs (the network
// itself): admins and custom roles, not role user.
func (s *Server) anyPermission(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		c, err := s.tokenCaller(r)
		if err != nil {
			return nil, err
		}
		if !c.isAdmin() && len(c.perms) == 0 {
			return nil, errForbidden
		}
		return c, nil
	})
}

// ---- resource ----

// roleJSON is the Role schema. The built-in roles have id admin and user.
type roleJSON struct {
	pk          int64
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Permissions []string   `json:"permissions"`
	Builtin     bool       `json:"builtin"`
	Users       int        `json:"users"`
	CreatedAt   *time.Time `json:"created_at"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

func builtinRoles() []*roleJSON {
	return []*roleJSON{
		{ID: roleAdmin, Name: "Admin", Description: "Full control of the server", Permissions: slices.Clone(Permissions), Builtin: true},
		{ID: roleUser, Name: "User", Description: "Only their own machines and access", Permissions: []string{}, Builtin: true},
	}
}

const roleCols = `pk, id, name, description, permissions, created_at, updated_at,
	(SELECT count(*) FROM users u WHERE u.role = roles.id) FROM roles`

func decodePermissions(s string) []string {
	var perms []string
	_ = json.Unmarshal([]byte(s), &perms) // unreadable = none
	return normalPermissions(perms)
}

func scanRole(sc interface{ Scan(...any) error }) (*roleJSON, error) {
	ro := &roleJSON{}
	var perms string
	var created, updated int64
	if err := sc.Scan(&ro.pk, &ro.ID, &ro.Name, &ro.Description, &perms, &created, &updated, &ro.Users); err != nil {
		return nil, err
	}
	c, u := fromMS(created), fromMS(updated)
	ro.Permissions, ro.CreatedAt, ro.UpdatedAt = decodePermissions(perms), &c, &u
	return ro, nil
}

// roleByID returns a built-in or custom role; sql.ErrNoRows if none.
func roleByID(ctx context.Context, q querier, id string) (*roleJSON, error) {
	for _, b := range builtinRoles() {
		if b.ID == id {
			return b, q.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = ?`, id).Scan(&b.Users)
		}
	}
	return scanRole(q.QueryRowContext(ctx, `SELECT `+roleCols+` WHERE id = ?`, id))
}

// assignableRole checks, inside the transaction that writes it, that c may
// give the role id to somebody. Only an admin gives anything but user, and
// not with a token limited to a network: accounts are server-wide.
func assignableRole(ctx context.Context, q querier, c *caller, id string) (*roleJSON, error) {
	if id != roleUser && !(c.isAdmin() && c.serverScoped()) {
		return nil, errForbidden
	}
	ro, err := roleByID(ctx, q, id)
	if errors.Is(err, sql.ErrNoRows) {
		var v validation
		v.add("role", "no such role")
		return nil, v.err()
	}
	return ro, err
}

// listRoles is GET /v1/roles: the built-in ones first. Not paginated
// (maxRoles).
func (s *Server) listRoles(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var items []*roleJSON
	for _, b := range builtinRoles() {
		ro, err := roleByID(ctx, s.db, b.ID)
		if err != nil {
			return 0, nil, err
		}
		items = append(items, ro)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+roleCols+` ORDER BY pk`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		ro, err := scanRole(rows)
		if err != nil {
			return 0, nil, err
		}
		items = append(items, ro)
	}
	return http.StatusOK, list[*roleJSON]{Data: items}, rows.Err()
}

func checkRoleName(v *validation, name string) {
	if !roleNameRE.MatchString(name) {
		v.add("name", "1 to 40 letters, digits, spaces, dots, dashes or underscores")
	} else if l := strings.ToLower(name); l == roleAdmin || l == roleUser {
		v.add("name", "%q is a built-in role", name)
	}
}

func checkRoleDescription(v *validation, d string) {
	if len([]rune(d)) > maxRoleDesc {
		v.add("description", "at most %d characters", maxRoleDesc)
	}
}

func checkPermissions(v *validation, perms []string) {
	if len(perms) == 0 {
		v.add("permissions", "at least one")
	}
	for _, p := range perms {
		if !slices.Contains(Permissions, p) {
			v.add("permissions", "unknown permission %q", p)
		}
	}
}

// roleNameFree fails if another role has the name, whatever its case.
func roleNameFree(ctx context.Context, q querier, name string, except int64) error {
	rows, err := q.QueryContext(ctx, `SELECT name FROM roles WHERE pk <> ?`, except)
	if err != nil {
		return err
	}
	defer rows.Close()
	taken := false
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		taken = taken || strings.EqualFold(n, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if taken {
		return errRoleName
	}
	return nil
}

// createRole is POST /v1/roles.
func (s *Server) createRole(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	req.Name, req.Description = strings.TrimSpace(req.Name), strings.TrimSpace(req.Description)
	var v validation
	checkRoleName(&v, req.Name)
	checkRoleDescription(&v, req.Description)
	checkPermissions(&v, req.Permissions)
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	perms, err := json.Marshal(normalPermissions(req.Permissions))
	if err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var ro *roleJSON
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM roles`).Scan(&n); err != nil {
			return err
		}
		if n >= maxRoles {
			return errf(http.StatusConflict, "role_limit", "at most %d roles", maxRoles)
		}
		if err := roleNameFree(ctx, tx, req.Name, 0); err != nil {
			return err
		}
		id, now := newID("role"), ms(s.now())
		if _, err := tx.ExecContext(ctx, `INSERT INTO roles (id, name, description, permissions, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`, id, req.Name, req.Description, string(perms), now, now); err != nil {
			return err
		}
		var err error
		if ro, err = roleByID(ctx, tx, id); err != nil {
			return err
		}
		ch.emit(nil, EventRoleCreated, roleEvent{ro, c.aclAuthor()})
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, ro, nil
}

// roleEvent is the data of role.*: the role and who changed it.
type roleEvent struct {
	*roleJSON
	By string `json:"by"`
}

// pathRole is the custom role of the path; the built-in ones do not change.
func pathRole(r *http.Request, q querier) (*roleJSON, error) {
	ro, err := roleByID(r.Context(), q, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("role")
	}
	if err == nil && ro.Builtin {
		return nil, errf(http.StatusConflict, "role_builtin", "the built-in roles cannot be changed")
	}
	return ro, err
}

// updateRole is PATCH /v1/roles/{id}; omitted fields stay.
func (s *Server) updateRole(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Name        *string   `json:"name"`
		Description *string   `json:"description"`
		Permissions *[]string `json:"permissions"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if req.Name != nil {
		*req.Name = strings.TrimSpace(*req.Name)
		checkRoleName(&v, *req.Name)
	}
	if req.Description != nil {
		*req.Description = strings.TrimSpace(*req.Description)
		checkRoleDescription(&v, *req.Description)
	}
	if req.Permissions != nil {
		checkPermissions(&v, *req.Permissions)
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var ro *roleJSON
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var err error
		if ro, err = pathRole(r, tx); err != nil {
			return err
		}
		before := *ro
		if req.Name != nil {
			if err := roleNameFree(ctx, tx, *req.Name, ro.pk); err != nil {
				return err
			}
			ro.Name = *req.Name
		}
		if req.Description != nil {
			ro.Description = *req.Description
		}
		if req.Permissions != nil {
			ro.Permissions = normalPermissions(*req.Permissions)
		}
		if ro.Name == before.Name && ro.Description == before.Description && slices.Equal(ro.Permissions, before.Permissions) {
			return nil
		}
		perms, err := json.Marshal(ro.Permissions)
		if err != nil {
			return err
		}
		now := fromMS(ms(s.now()))
		ro.UpdatedAt = &now
		if _, err := tx.ExecContext(ctx, `UPDATE roles SET name = ?, description = ?, permissions = ?, updated_at = ? WHERE pk = ?`,
			ro.Name, ro.Description, string(perms), ms(now), ro.pk); err != nil {
			return err
		}
		ch.emit(nil, EventRoleUpdated, roleEvent{ro, c.aclAuthor()})
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, ro, nil
}

// deleteRole is DELETE /v1/roles/{id}; 409 role_in_use while an account or
// an invitation that can still be accepted has it.
func (s *Server) deleteRole(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		ro, err := pathRole(r, tx)
		if err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM invites WHERE role = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
			ro.ID, ms(s.now())).Scan(&pending); err != nil {
			return err
		}
		if ro.Users > 0 || pending > 0 {
			return errRoleUsed
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE pk = ?`, ro.pk); err != nil {
			return err
		}
		ch.emit(nil, EventRoleDeleted, roleEvent{ro, c.aclAuthor()})
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// userRoleEvent is the data of user.role_changed.
type userRoleEvent struct {
	*userJSON
	PreviousRole     string `json:"previous_role"`
	PreviousRoleName string `json:"previous_role_name"`
	By               string `json:"by"`
}

// keepAnAdmin fails if u is the only admin account left: without one
// nobody can sign in to run the panel.
func keepAnAdmin(ctx context.Context, q querier, u *userJSON) error {
	if u.Role == nil || *u.Role != roleAdmin {
		return nil
	}
	var admins int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = ?`, roleAdmin).Scan(&admins); err != nil {
		return err
	}
	if admins <= 1 {
		return errf(http.StatusConflict, "last_admin", "this is the only admin account of this server")
	}
	return nil
}

// updateUser is PATCH /v1/users/{id} {role}: the role of a local account.
func (s *Server) updateUser(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var out *userJSON
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` WHERE id = ?`, r.PathValue("id")))
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("user")
		}
		if err != nil {
			return err
		}
		if u.Role == nil {
			return errf(http.StatusConflict, "not_local_account", "the identity provider decides what this person may do")
		}
		out = u
		if _, err := assignableRole(ctx, tx, c, req.Role); err != nil {
			return err
		}
		if *u.Role == req.Role {
			return nil
		}
		if err := keepAnAdmin(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET role = ? WHERE pk = ?`, req.Role, u.pk); err != nil {
			return err
		}
		// An admin reaches every network without a membership; whoever
		// stops being one keeps adding their own machines.
		if *u.Role == roleAdmin {
			if _, err := tx.ExecContext(ctx, `INSERT INTO memberships (user_pk, network_pk, created_at)
				SELECT u.pk, n.pk, ? FROM users u CROSS JOIN networks n WHERE u.pk = ?
				ON CONFLICT DO NOTHING`, ms(s.now()), u.pk); err != nil {
				return err
			}
		}
		if out, err = s.userByPK(ctx, tx, u.pk); err != nil {
			return err
		}
		ch.emit(nil, EventUserRoleChanged, userRoleEvent{out, *u.Role, u.RoleName, c.aclAuthor()})
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, s.userView(out), nil
}
