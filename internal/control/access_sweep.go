package control

import (
	"context"
	"database/sql"
	"strings"
)

// sweepAccess processes grants whose expiry passed and that have no ended_at
// yet: set ended_at, bump, emit access.expired and remove their join-key
// nodes (node.removed, reason access_expired). Runs before sweepNodes.
// ended_at makes it happen exactly once per grant.
func (s *Server) sweepAccess(ctx context.Context) error {
	now := ms(s.now())
	var ids []string
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+accessCols+`
			WHERE a.ended_at IS NULL AND a.revoked_at IS NULL AND a.expires_at <= ?`, now)
		if err != nil {
			return err
		}
		var ended []*accessRow
		for rows.Next() {
			a, err := s.scanAccess(rows)
			if err != nil {
				rows.Close()
				return err
			}
			ended = append(ended, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, a := range ended {
			if _, err := tx.ExecContext(ctx, `UPDATE access SET ended_at = ? WHERE pk = ?`, now, a.pk); err != nil {
				return err
			}
			ch.bump(a.networkPK)
			if err := s.fillTargetIPs(ctx, tx, a); err != nil {
				return err
			}
			ch.emit(&a.NetworkID, EventAccessExpired, a.accessJSON)

			nodes, err := tx.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.access_pk = ?`, a.pk)
			if err != nil {
				return err
			}
			var joined []*nodeRow
			for nodes.Next() {
				n, err := s.scanNode(nodes)
				if err != nil {
					nodes.Close()
					return err
				}
				joined = append(joined, n)
			}
			nodes.Close()
			if err := nodes.Err(); err != nil {
				return err
			}
			for _, n := range joined {
				if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE pk = ?`, n.pk); err != nil {
					return err
				}
				ch.emitNodeRemoved(n, ReasonAccessExpired)
			}
			ids = append(ids, a.ID)
		}
		return nil
	})
	if err == nil && len(ids) > 0 {
		s.log.Printf("expired access grants: %s", strings.Join(ids, ", "))
	}
	return err
}
