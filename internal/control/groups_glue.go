package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"relnet/internal/acl"
)

// Groups of the identity provider (stream G; docs/PROTOCOL-M5.md
// "Groups"). Signatures frozen in server.go; bodies are G's.
//
// users.groups holds what the provider sent at the person's last sign-in
// (admin login, enrolment by URL or reauth); there is no refresh in M5
// (Q9). An ACL names them only as idp:<g> inside one of its groups (Q8);
// s.aclResolve turns those into user:<email> before anything evaluates
// the document. meta idp_groups_version changes whenever that resolution
// may change, and is part of the compiled-ACL cache key.

// metaIdPGroupsVersion is the meta key of the groups version.
const metaIdPGroupsVersion = "idp_groups_version"

// idpExpiryWarnAfter is the human_key_expiry past which a network whose ACL
// uses idp: members gets a warning (Q9): leaving a provider group only
// takes effect at the next sign-in.
const idpExpiryWarnAfter = 30 * 24 * time.Hour

// groupsState is stream G's runtime state (initGroups). Everything else
// lives in the database (several instances share it). M6: the pace of the
// requests this instance makes to the provider's token endpoint for group
// refreshes (groupsRefreshEvery requests at most 5/s, Q9).
type groupsState struct {
	mu   sync.Mutex
	next time.Time // real time of the next allowed refresh request
}

func (s *Server) initGroups() { s.groups = &groupsState{} }

// groupsOn reports whether provider groups are in use: SSO configured with
// a groups claim. Off, stored groups resolve to nobody (fail closed).
func (s *Server) groupsOn() bool {
	return s.oidcCfg != nil && s.oidcCfg.GroupsClaim != ""
}

// userUpdatedData is the data of user.updated.
type userUpdatedData struct {
	User          *userJSON `json:"user"`
	GroupsAdded   []string  `json:"groups_added"`
	GroupsRemoved []string  `json:"groups_removed"`
	// M6: login, refresh or admin (GroupsSource*).
	Source string `json:"source"`
}

// userGroupsSeen stores the groups the provider just sent for user userPK
// (every admin login, enrolment and reauth): on a change, users.groups and
// groups_updated_at, meta idp_groups_version + 1, a bump of every network
// with nodes of that person and user.updated {user, groups_added,
// groups_removed}; M5.1: the nodes of that person in a network whose ACL
// members they leave with this change are disabled (idp_group_removed).
// groups nil = the claim was missing or malformed (no
// groups: fail closed). groups_updated_at is also set the first time
// groups are seen (null = never). A sign-in of someone with groups bumps
// the version even without a change: ssoUser may just have changed their
// email, which the resolved documents name.
//
// M6: source is where the groups came from (GroupsSourceLogin or
// GroupsSourceRefresh), stored in users.groups_source and said in
// user.updated. A refresh that changes nothing does not bump the version
// (no email can have changed).
func (s *Server) userGroupsSeen(ctx context.Context, tx *sql.Tx, ch *txState, userPK int64, groups []string, source string) error {
	return s.userGroupsSeenWith(ctx, tx, ch, userPK, groups, source, DisabledIdPGroupRemoved)
}

// userGroupsSeenWith is userGroupsSeen with the reason of the nodes it
// disables (M6: idp_user_inactive when the provider refused a refresh).
func (s *Server) userGroupsSeenWith(ctx context.Context, tx *sql.Tx, ch *txState, userPK int64, groups []string, source, reason string) error {
	if groups == nil && s.groupsOn() {
		s.log.Printf("sso: user %d: the identity provider sent no usable %q claim (missing, not a list of strings, an Entra overage, or the userinfo call failed): signed in with no groups", userPK, s.oidcCfg.GroupsClaim)
	}
	u, err := s.userByPK(ctx, tx, userPK)
	if err != nil {
		return err
	}
	now := s.now()
	seen := normGroups(groups)
	added, removed := setDiff(seen, u.Groups), setDiff(u.Groups, seen)
	changed := len(added)+len(removed) > 0
	// M5.1 (disable_glue.go): where the person is a member now, to
	// disable their nodes in the networks they stop being one.
	var was map[int64]bool
	if len(removed) > 0 {
		if was, err = s.idpMemberships(ctx, tx, userPK, u.Email); err != nil {
			return err
		}
	}
	if changed || u.GroupsUpdatedAt == nil {
		b, err := json.Marshal(seen)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET groups = ?, groups_updated_at = ?, groups_source = ? WHERE pk = ?`,
			string(b), ms(now), source, userPK); err != nil {
			return err
		}
	} else if u.GroupsSource != source {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET groups_source = ? WHERE pk = ?`, source, userPK); err != nil {
			return err
		}
	}
	u.GroupsSource = source
	if !changed && (len(seen) == 0 || source == GroupsSourceRefresh) {
		return nil
	}
	if err := s.bumpIdPGroupsVersion(ctx, tx); err != nil {
		return err
	}
	if !changed {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT network_pk FROM nodes WHERE owner_user_pk = ?`, userPK)
	if err != nil {
		return err
	}
	var nets []int64
	for rows.Next() {
		var pk int64
		if err := rows.Scan(&pk); err != nil {
			rows.Close()
			return err
		}
		nets = append(nets, pk)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, pk := range nets {
		ch.bump(pk)
	}
	if err := s.idpMembershipLost(ctx, tx, ch, userPK, u.Email, was, reason); err != nil {
		return err
	}
	t := fromMS(ms(now))
	u.Groups, u.GroupsUpdatedAt = seen, &t
	s.userView(u)
	ch.emit(nil, EventUserUpdated, userUpdatedData{User: u, GroupsAdded: added, GroupsRemoved: removed, Source: source})
	return nil
}

// normGroups is groups without repeats (first kept), never nil.
func normGroups(groups []string) []string {
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}

// setDiff is what a has and b does not, in a's order (never nil).
func setDiff(a, b []string) []string {
	out := []string{}
	for _, g := range a {
		if !slices.Contains(b, g) {
			out = append(out, g)
		}
	}
	return out
}

// bumpIdPGroupsVersion adds one to meta idp_groups_version: every instance
// recompiles the ACLs that use idp: on their next read.
func (s *Server) bumpIdPGroupsVersion(ctx context.Context, tx *sql.Tx) error {
	v, err := s.idpGroupsVersion(ctx, tx)
	if err != nil {
		return err
	}
	next := strconv.FormatInt(v+1, 10)
	res, err := tx.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = ?`, next, metaIdPGroupsVersion)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)`, metaIdPGroupsVersion, next)
	}
	return err
}

// aclResolve is d with every idp:<g> member of its groups replaced by the
// user:<email> of the people in g (acl.Resolve over users.groups); d is not
// modified. It runs before Compile, RunTests, MayJoin and OwnsTag. Only
// people of the configured issuer count (groups stored under another
// provider are not this provider's), and nobody when groups are off. A
// document without idp: members is returned as is, without a query.
func (s *Server) aclResolve(ctx context.Context, q querier, d *acl.Doc) (*acl.Doc, error) {
	if !acl.UsesIdP(d) {
		return d, nil
	}
	members := map[string][]string{}
	if s.groupsOn() {
		rows, err := q.QueryContext(ctx, `SELECT email, groups FROM users WHERE issuer = ? AND groups <> '[]' ORDER BY pk`, s.oidcCfg.Issuer)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var email, raw string
			if err := rows.Scan(&email, &raw); err != nil {
				return nil, err
			}
			var gs []string
			if err := json.Unmarshal([]byte(raw), &gs); err != nil {
				return nil, fmt.Errorf("users.groups of %s: %w", email, err)
			}
			for _, g := range normGroups(gs) {
				members[g] = append(members[g], "user:"+email)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return acl.Resolve(d, func(g string) []string { return members[g] }), nil
}

// idpGroupsVersion is meta idp_groups_version (0 = none): part of the key
// of the compiled-ACL cache, so a change of anyone's groups recompiles.
func (s *Server) idpGroupsVersion(ctx context.Context, q querier) (int64, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaIdPGroupsVersion).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("meta %s: %q is not a number", metaIdPGroupsVersion, v)
	}
	return n, nil
}

// isOIDCAdmin reports whether the signed-in person gets a server-wide admin
// token: OIDCConfig.Admins lists "<iss>|<sub>", an email or, since M5
// (Q27), "idp:<group>" (one of groups, exactly as the provider sent it in
// this sign-in; case-sensitive).
func (s *Server) isOIDCAdmin(u *userJSON, groups []string) bool {
	for _, a := range s.oidcCfg.Admins {
		a = strings.TrimSpace(a)
		if g, ok := strings.CutPrefix(a, acl.IdPPrefix); ok {
			if g != "" && s.groupsOn() && slices.Contains(groups, g) {
				return true
			}
			continue
		}
		if strings.Contains(a, "|") {
			if a == u.Issuer+"|"+u.sub {
				return true
			}
		} else if strings.EqualFold(a, u.Email) {
			return true
		}
	}
	return false
}

// idpExpiryWarnings is the Q9 warning of an ACL that uses idp: members in
// a network whose people's machines keep their keys longer than 30 days
// (human_key_expiry, null = never): leaving a provider group only takes
// effect at the person's next sign-in. With the M6 periodic refresh on
// (refresh) it does not apply: groups follow the provider within
// -oidc-groups-refresh, so there is no warning. aclWarnings (acl_glue.go)
// adds it to the warnings of acl set and acl validate.
func idpExpiryWarnings(d *acl.Doc, humanKeyExpiry sql.NullInt64, refresh bool) []warning {
	if refresh || !acl.UsesIdP(d) || (humanKeyExpiry.Valid && time.Duration(humanKeyExpiry.Int64)*time.Millisecond <= idpExpiryWarnAfter) {
		return []warning{}
	}
	return []warning{{Code: "idp_groups_stale", Message: "the ACL uses identity provider groups (idp:) and human_key_expiry is " +
		"over 30 days (or off): someone who leaves a provider group keeps its access until their next sign-in " +
		"(relnet up -login / reauth) because the periodic group refresh is off; turn it on (relnet control " +
		"-oidc-groups-refresh 1h), lower human_key_expiry (e.g. 7d-30d) or delete the user to cut it at once"}}
}
