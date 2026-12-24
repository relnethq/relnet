package control

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

const maxNodeTags = 32

// updateNode is PATCH /v1/networks/{network}/nodes/{id} (NodeUpdate → Node),
// a merge patch of name and tags. {id} is the node id or name (refNode).
//
//   - Renaming never auto-suffixes: a name used by another node of the
//     network is 409 name_taken.
//   - Grants follow node names, so renaming a node that an active grant
//     references as node:<name> (subject or target) is 409 node_referenced.
//   - tags replaces the whole list ([] or null clears it); tag: grants
//     follow at once.
//   - A real change bumps the map version and emits node.updated; an
//     identical patch changes nothing.
func (s *Server) updateNode(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Name optional[string]   `json:"name"`
		Tags optional[[]string] `json:"tags"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if !req.Name.Set && !req.Tags.Set {
		v.add("body", "set at least one of name, tags")
	}
	if req.Name.Set && !dnsLabel.MatchString(req.Name.V) {
		v.add("name", "must be a lowercase DNS label")
	}
	tags := []string{}
	if req.Tags.Set {
		if len(req.Tags.V) > maxNodeTags {
			v.add("tags", "at most %d tags", maxNodeTags)
		}
		for _, t := range req.Tags.V {
			if !dnsLabel.MatchString(t) {
				v.add("tags", "%q is not a lowercase DNS label", t)
			} else if !slices.Contains(tags, t) {
				tags = append(tags, t)
			}
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}

	ctx := r.Context()
	var out *nodeRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		net, err := s.pathNetwork(r, tx, c)
		if err != nil {
			return err
		}
		cur, err := s.refNode(r, tx, net.pk) // {id}: id or name
		if err != nil {
			return err
		}
		name, newTags := cur.Name, cur.Tags
		if req.Name.Set {
			name = req.Name.V
		}
		if req.Tags.Set {
			newTags = tags
		}
		if name == cur.Name && slices.Equal(newTags, cur.Tags) {
			out = cur
			return nil
		}
		if name != cur.Name {
			if err := s.checkRename(r, tx, cur, name); err != nil {
				return err
			}
		}
		tagsJSON, _ := json.Marshal(newTags)
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET name = ?, tags = ? WHERE pk = ?`, name, string(tagsJSON), cur.pk); err != nil {
			return err
		}
		if out, err = s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, cur.pk)); err != nil {
			return err
		}
		ch.bump(out.networkPK)
		ch.emit(&out.NetworkID, EventNodeUpdated, out.nodeJSON)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.nodeJSON, nil
}

// checkRename refuses a rename to a name in use (name_taken) and the rename
// of a node that active grants reference by name (node_referenced).
func (s *Server) checkRename(r *http.Request, tx *sql.Tx, n *nodeRow, name string) error {
	ctx := r.Context()
	// Any row counts, live or not yet swept: names are unique per network.
	var taken int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND name = ? AND pk != ?`,
		n.networkPK, name, n.pk).Scan(&taken); err != nil {
		return err
	}
	if taken > 0 {
		return errf(http.StatusConflict, "name_taken", "a node named %q already exists in this network", name)
	}
	// M4: nor a DNS alias of the network (dns_glue.go, stream D).
	if alias, err := s.nameTaken(ctx, tx, n.networkPK, name); err != nil {
		return err
	} else if alias {
		return errf(http.StatusConflict, "name_taken", "%q is a DNS alias or an ACL host in this network", name)
	}
	// The new name must not be one an active grant still points at (its
	// node was deleted): the renamed node would capture that grant.
	if reserved, err := nameReferenced(ctx, tx, n.networkPK, name, ms(s.now())); err != nil {
		return err
	} else if reserved {
		return errf(http.StatusConflict, "node_referenced",
			"active grants still reference node:%s; revoke them or let them end before reusing the name", name)
	}
	ref := "node:" + n.Name
	rows, err := tx.QueryContext(ctx, `SELECT id FROM access WHERE network_pk = ? AND revoked_at IS NULL AND expires_at > ?
		AND (subject = ? OR target = ?) ORDER BY pk`, n.networkPK, ms(s.now()), ref, ref)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) > 0 {
		return errf(http.StatusConflict, "node_referenced",
			"active grants reference this node as %s (%s); revoke them or let them end before renaming", ref, strings.Join(ids, ", "))
	}
	return nil
}
