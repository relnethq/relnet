package control

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"time"
)

// Sweep processes everything that ends with time, in a fixed order:
//
//  1. s.sweepAccess (access_sweep.go): grants that expired → ended_at,
//     access.expired, their join-key nodes removed (reason access_expired).
//     Then s.sweepAccessRequests (access_requests.go): pending access
//     requests nobody decided in time (access_request.expired).
//  2. sweepNodes: nodes past their own TTL (reason expired) or ephemeral and
//     inactive (reason inactive).
//  3. s.sweepKeys (keyrot_glue.go, M4): rotation overlaps that ended
//     (prev_key_hash → retired_keys), keys that expired (node.key_expired),
//     API token grace periods that ended.
//  4. s.sweepLogins (sso_glue.go, M4): SSO login flows past their expiry.
//  5. s.sweepRoutes (routes_glue.go, M5): primary router of every prefix
//     (failover when the primary stops polling).
//  6. s.sweepDNS (dns_domain.go): previous network domains whose time ended.
//  7. s.pruneEvents (events.go): events older than the retention.
//  8. idempotency records older than 24 h.
//
// Validity is also checked on every read, so Sweep only affects how soon
// peers are told.
func (s *Server) Sweep(ctx context.Context) error {
	if err := s.sweepAccess(ctx); err != nil {
		return err
	}
	if err := s.sweepAccessRequests(ctx); err != nil {
		return err
	}
	if err := s.sweepNodes(ctx); err != nil {
		return err
	}
	if err := s.sweepKeys(ctx); err != nil {
		return err
	}
	if err := s.sweepLogins(ctx); err != nil {
		return err
	}
	if err := s.sweepRoutes(ctx); err != nil {
		return err
	}
	if err := s.sweepDNS(ctx); err != nil {
		return err
	}
	if err := s.pruneEvents(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM idempotency WHERE created_at < ?`, ms(s.now().Add(-idempotencyTTL)))
	return err
}

// sweepNodes removes nodes past their TTL and inactive ephemeral nodes.
// Nodes that joined with an access join key (access_pk set) are born with
// expires_at = the grant's expiry; their TTL expiry is left to sweepAccess so
// the reason is access_expired. Inactivity applies to every node.
func (s *Server) sweepNodes(ctx context.Context) error {
	now := s.now()
	const dead = `(n.access_pk IS NULL AND n.expires_at IS NOT NULL AND n.expires_at <= ?) OR (n.ephemeral = 1 AND n.last_seen_at <= ?)`
	args := []any{ms(now), ms(now.Add(-s.inactivity))}
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+nodeCols+` WHERE `+dead, args...)
		if err != nil {
			return err
		}
		var dying []*nodeRow
		for rows.Next() {
			n, err := s.scanNode(rows)
			if err != nil {
				rows.Close()
				return err
			}
			dying = append(dying, n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		before, err := plainBefore(ctx, tx, dying...)
		if err != nil {
			return err
		}
		var ids []string
		for _, n := range dying {
			reason := ReasonInactive
			if n.AccessID == nil && n.ExpiresAt != nil && !n.ExpiresAt.After(now) {
				reason = ReasonExpired
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE pk = ?`, n.pk); err != nil {
				return err
			}
			ch.bump(n.networkPK)
			ch.emitNodeRemoved(n, reason)
			ids = append(ids, n.ID)
		}
		if len(ids) > 0 {
			s.log.Printf("expired nodes: %s", strings.Join(ids, ", "))
		}
		return s.routesNodesRemoved(ctx, tx, ch, before)
	})
}

// RunSweeper calls Sweep every interval until ctx is done.
func (s *Server) RunSweeper(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
				s.log.Printf("sweep: %v", err)
			}
		}
	}
}

// groupsRefreshEvery is how often the leader looks for users whose
// provider groups are due for a refresh (M6, s.sweepGroups).
const groupsRefreshEvery = time.Minute

// runGroupsRefresh calls s.sweepGroups every groupsRefreshEvery until ctx
// is done (on the leader: Run wraps it in leaderOnly). Not part of Sweep:
// it talks to the identity provider. On the domain clock (the due times
// are on it too), so a fake clock drives the sweep in tests.
func (s *Server) runGroupsRefresh(ctx context.Context) {
	if !s.refreshOn() {
		return // fixed at start (-oidc-groups-refresh 0 or no OIDC): no timer
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(groupsRefreshEvery):
			if err := s.sweepGroups(ctx); err != nil && ctx.Err() == nil {
				s.log.Printf("groups refresh: %v", err)
			}
		}
	}
}

// Run runs the background work of the server until ctx is done: on every
// instance the cluster membership (heartbeat, leader lease, bus listener;
// cluster_glue.go), the STUN service and relay housekeeping; on the leader
// only (s.leaderOnly, PROTOCOL-M5 "Leader") the sweeper, webhook delivery
// and (M6) the refresh of provider groups and (M7) the release check
// (release_glue.go, I). With SQLite the one instance is
// always the leader.
func (s *Server) Run(ctx context.Context, sweepEvery time.Duration) {
	var wg sync.WaitGroup
	leader := func(f func(context.Context)) func(context.Context) {
		return func(ctx context.Context) { s.leaderOnly(ctx, f) }
	}
	sweeper := func(ctx context.Context) { s.RunSweeper(ctx, sweepEvery) }
	for _, f := range []func(context.Context){s.runCluster, s.runSTUN, s.runRelay, leader(s.runWebhooks), leader(sweeper),
		leader(s.runGroupsRefresh), leader(s.runReleaseCheck), leader(s.runUpdates)} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f(ctx)
		}()
	}
	wg.Wait()
}
