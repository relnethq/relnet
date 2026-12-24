package control

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"relnet/internal/acl"
)

// Disabled nodes (M5.1, docs/PROTOCOL-M51.md). A disabled node stays
// registered (it may poll, rotate and renew its key) but leaves the
// network: it is in no peer's map, its own map has no peers, routes or
// names of others, it is never a router's primary and access/check reports
// it as node_disabled. Three ways in:
//
//   - an ACL change (PUT acl, POST acl/rollback) that takes people out of
//     members while they own nodes in the network: 409 members_have_nodes
//     unless ?disable_nodes=true, then the same transaction disables their
//     nodes (member_removed);
//   - a sign-in that removes provider groups so the person is no longer a
//     member (idp: members; idp_group_removed), automatically;
//   - POST .../nodes/{id}/disable (admin).
//
// The way out is POST .../nodes/{id}/enable, refused (409 not_member)
// while the node's SSO owner is not a member of the network's ACL.

// Node.disabled.reason values.
const (
	DisabledMemberRemoved   = "member_removed"
	DisabledIdPGroupRemoved = "idp_group_removed"
	DisabledAdmin           = "admin"
	// M6 (Q10): the provider refused a group refresh (invalid_grant: the
	// person is disabled or deleted there), by "idp".
	DisabledIdPUserInactive = "idp_user_inactive"
)

// disabledByIdP is Node.disabled.by of idp_group_removed: the identity
// provider's groups, seen at a sign-in, did it.
const disabledByIdP = "idp"

// nodeRefJSON names a node in a MemberNodes list.
type nodeRefJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// memberNodesJSON is MemberNodes: a person and their enabled nodes in a
// network (the nodes an ACL change would disable).
type memberNodesJSON struct {
	User   string        `json:"user"` // user:<email>
	UserID string        `json:"user_id"`
	Nodes  []nodeRefJSON `json:"nodes"`
	email  string
	rows   []*nodeRow
}

// resolvedACL is the document in force of network netPK with idp: members
// resolved (nil without an ACL), read in q without the compiled-ACL cache:
// it may run in a transaction that just changed users.groups.
func (s *Server) resolvedACL(ctx context.Context, q querier, netPK int64) (*acl.Doc, error) {
	v, err := currentACLVersion(ctx, q, netPK)
	if err != nil || v == 0 {
		return nil, err
	}
	var doc string
	if err := q.QueryRowContext(ctx, `SELECT doc FROM acls WHERE network_pk = ? AND version = ?`, netPK, v).Scan(&doc); err != nil {
		return nil, err
	}
	d, ps := acl.Parse([]byte(doc))
	if len(ps) > 0 {
		return nil, errors.New("acl: stored version does not parse: " + ps[0].Path + ": " + ps[0].Message)
	}
	return s.aclResolve(ctx, q, d)
}

// isMember reports whether user:<email> is in the members of resolved
// document d (as enrolment checks it: s.sso.mayJoin).
func (s *Server) isMember(d *acl.Doc, email string) bool {
	return d != nil && s.sso.mayJoin(d, "user:"+email)
}

// ownedNodes lists the live, enabled nodes of network netPK that have an
// SSO owner, by owner (sorted by email; userPK > 0: only that person's).
func (s *Server) ownedNodes(ctx context.Context, q querier, netPK, userPK int64) ([]*memberNodesJSON, error) {
	query := `SELECT ` + nodeCols + ` WHERE n.network_pk = ? AND n.owner_user_pk IS NOT NULL AND n.disabled_at IS NULL AND ` + liveNodes
	args := append([]any{netPK}, s.liveArgs()...)
	if userPK > 0 {
		query += ` AND n.owner_user_pk = ?`
		args = append(args, userPK)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY n.pk`, args...)
	if err != nil {
		return nil, err
	}
	by := map[int64]*memberNodesJSON{}
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		m := by[n.ownerUserPK.Int64]
		if m == nil {
			email := strings.TrimPrefix(*n.Owner, "user:")
			m = &memberNodesJSON{User: "user:" + email, email: email, Nodes: []nodeRefJSON{}}
			by[n.ownerUserPK.Int64] = m
		}
		m.Nodes = append(m.Nodes, nodeRefJSON{ID: n.ID, Name: n.Name})
		m.rows = append(m.rows, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*memberNodesJSON, 0, len(by))
	for pk, m := range by {
		// After closing rows: one SQLite connection.
		if err := q.QueryRowContext(ctx, `SELECT id FROM users WHERE pk = ?`, pk).Scan(&m.UserID); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].email < out[j].email })
	return out, nil
}

// membersLosing are the people who are members under before and not under
// after (both resolved; nil = no ACL) and own enabled nodes in network
// netPK, with those nodes. Never nil.
func (s *Server) membersLosing(ctx context.Context, q querier, netPK int64, before, after *acl.Doc) ([]*memberNodesJSON, error) {
	out := []*memberNodesJSON{}
	if before == nil {
		return out, nil
	}
	owners, err := s.ownedNodes(ctx, q, netPK, 0)
	if err != nil {
		return nil, err
	}
	for _, o := range owners {
		if s.isMember(before, o.email) && !s.isMember(after, o.email) {
			out = append(out, o)
		}
	}
	return out, nil
}

// errMembersHaveNodes is the 409 of an ACL change that would disable the
// nodes of lose without ?disable_nodes=true.
func errMembersHaveNodes(lose []*memberNodesJSON) error {
	n, who := 0, make([]string, 0, len(lose))
	for _, m := range lose {
		n += len(m.Nodes)
		who = append(who, m.User)
	}
	e := errf(http.StatusConflict, "members_have_nodes",
		"%d node(s) of %s would be disabled: they would no longer be in the ACL's members; nothing changed "+
			"(repeat with ?disable_nodes=true to apply the ACL and disable them)", n, strings.Join(who, ", "))
	e.NodesToDisable = lose
	return e
}

// disableNodesParam reads ?disable_nodes= (absent = false).
func disableNodesParam(r *http.Request) (bool, error) {
	switch v := r.URL.Query().Get("disable_nodes"); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, errf(http.StatusBadRequest, "invalid_request", "disable_nodes must be true or false, not %q", v)
	}
}

// disableNodes disables every enabled node of ns (snapshots of one
// network) for reason, by by: bump, node.disabled each and a routes
// failover (syncRoutes: a disabled router is not eligible).
func (s *Server) disableNodes(ctx context.Context, tx *sql.Tx, ch *txState, ns []*nodeRow, reason, by string) error {
	now := ms(s.now())
	before, err := plainBefore(ctx, tx, ns...)
	if err != nil {
		return err
	}
	nets := map[int64]bool{}
	for _, n := range ns {
		res, err := tx.ExecContext(ctx, `UPDATE nodes SET disabled_at = ?, disabled_reason = ?, disabled_by = ?
			WHERE pk = ? AND disabled_at IS NULL`, now, reason, by, n.pk)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			continue
		}
		out, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk))
		if err != nil {
			return err
		}
		if err := s.fillNodeRoutes(ctx, tx, out); err != nil {
			return err
		}
		ch.bump(out.networkPK)
		ch.emit(&out.NetworkID, EventNodeDisabled, out.nodeJSON)
		nets[out.networkPK] = true
	}
	for pk := range nets {
		if err := s.syncRoutesUncached(ctx, tx, ch, pk, before[pk]); err != nil {
			return err
		}
	}
	return nil
}

// syncRoutesUncached is syncRoutes (failover) with the ACL read by
// resolvedACL, never through the cache: the transaction may have just
// changed the ACL (setACL) or someone's groups (userGroupsSeen). before is
// plainNow from before the change.
func (s *Server) syncRoutesUncached(ctx context.Context, tx *sql.Tx, ch *txState, netPK int64, before map[int64]bool) error {
	doc, err := s.resolvedACL(ctx, tx, netPK)
	if err != nil {
		return err
	}
	return s.syncRoutesFrom(ctx, tx, ch, netPK, doc, before, nil, 0)
}

// txNode is the live node {id} (an id or a name, see refNode) of the
// path's network, read in tx.
func (s *Server) txNode(r *http.Request, tx *sql.Tx, c *caller) (*nodeRow, error) {
	net, err := s.pathNetwork(r, tx, c)
	if err != nil {
		return nil, err
	}
	return s.refNode(r, tx, net.pk)
}

// disableNodeHandler is POST /v1/networks/{network}/nodes/{id}/disable
// (→ Node; reason admin). Idempotent: an already disabled node is answered
// as is (its reason is kept).
func (s *Server) disableNodeHandler(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var out *nodeRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, err := s.txNode(r, tx, c)
		if err != nil {
			return err
		}
		if n.Disabled == nil {
			if err := s.disableNodes(ctx, tx, ch, []*nodeRow{n}, DisabledAdmin, c.aclAuthor()); err != nil {
				return err
			}
			if n, err = s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk)); err != nil {
				return err
			}
		}
		out = n
		return s.fillNodeRoutes(ctx, tx, out)
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.nodeJSON, nil
}

// enableNodeHandler is POST /v1/networks/{network}/nodes/{id}/enable (→
// Node). 409 not_member while the node's SSO owner is not in the members
// of the network's ACL (nodes without an owner, and networks without an
// ACL, enable freely). Idempotent.
func (s *Server) enableNodeHandler(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var out *nodeRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, err := s.txNode(r, tx, c)
		if err != nil {
			return err
		}
		out = n
		if n.Disabled == nil {
			return s.fillNodeRoutes(ctx, tx, out)
		}
		if n.Owner != nil {
			d, err := s.resolvedACL(ctx, tx, n.networkPK)
			if err != nil {
				return err
			}
			if email := strings.TrimPrefix(*n.Owner, "user:"); d != nil && !s.isMember(d, email) {
				return errf(http.StatusConflict, "not_member",
					"%s, the owner of %s, is not in the ACL's members of this network: add them back first (or delete the node)", *n.Owner, n.Name)
			}
		}
		before, err := plainNow(ctx, tx, n.networkPK)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET disabled_at = NULL, disabled_reason = NULL, disabled_by = NULL
			WHERE pk = ?`, n.pk); err != nil {
			return err
		}
		if err := s.syncRoutesUncached(ctx, tx, ch, n.networkPK, before); err != nil {
			return err
		}
		if out, err = s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk)); err != nil {
			return err
		}
		if err := s.fillNodeRoutes(ctx, tx, out); err != nil {
			return err
		}
		ch.bump(out.networkPK)
		ch.emit(&out.NetworkID, EventNodeEnabled, out.nodeJSON)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.nodeJSON, nil
}

// ---- provider groups (groups_glue.go) ----

// idpMemberships are the networks where user userPK owns enabled nodes and
// whether they are a member there now (resolved in tx, before a change of
// their groups).
func (s *Server) idpMemberships(ctx context.Context, tx *sql.Tx, userPK int64, email string) (map[int64]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT network_pk FROM nodes WHERE owner_user_pk = ? AND disabled_at IS NULL
		ORDER BY network_pk`, userPK)
	if err != nil {
		return nil, err
	}
	var nets []int64
	for rows.Next() {
		var pk int64
		if err := rows.Scan(&pk); err != nil {
			rows.Close()
			return nil, err
		}
		nets = append(nets, pk)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[int64]bool{}
	for _, pk := range nets {
		d, err := s.resolvedACL(ctx, tx, pk)
		if err != nil {
			return nil, err
		}
		out[pk] = s.isMember(d, email)
	}
	return out, nil
}

// idpMembershipLost disables, with reason (idp_group_removed; M6 also
// idp_user_inactive), the nodes of user userPK in every network of was
// where they were a member and, with the groups just stored, are not any
// more.
func (s *Server) idpMembershipLost(ctx context.Context, tx *sql.Tx, ch *txState, userPK int64, email string, was map[int64]bool, reason string) error {
	pks := make([]int64, 0, len(was))
	for pk, member := range was {
		if member {
			pks = append(pks, pk)
		}
	}
	sort.Slice(pks, func(i, j int) bool { return pks[i] < pks[j] })
	for _, pk := range pks {
		d, err := s.resolvedACL(ctx, tx, pk)
		if err != nil {
			return err
		}
		if s.isMember(d, email) {
			continue
		}
		owned, err := s.ownedNodes(ctx, tx, pk, userPK)
		if err != nil {
			return err
		}
		for _, o := range owned {
			if err := s.disableNodes(ctx, tx, ch, o.rows, reason, disabledByIdP); err != nil {
				return fmt.Errorf("disable nodes of %s: %w", o.User, err)
			}
		}
	}
	return nil
}
