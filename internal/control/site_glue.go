package control

import (
	"context"
	"database/sql"

	"relnet/internal/policy"
)

// Site-to-site and source IP glue (M7, stream A; docs/PROTOCOL-M7.md "IP
// real de origen", "Site-to-site"). Signatures frozen by the assertions in
// server.go; bodies are A's. The F0 stubs keep M6's behaviour: every
// router masquerades, nothing keeps its source, no site-to-site.

// snatRoutesSeen stores whether router n masquerades its subnet routes
// (register or PATCH /v1/self snat_routes; nil = not reported, NULL). A
// change bumps the network (maps depend on it) and goes inside
// node.routes_changed (Q24). n is refreshed.
//
// The flag is the router owner's (Q7): the control only records it. A
// value equal to the stored one changes nothing.
func (s *Server) snatRoutesSeen(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, snat *bool) error {
	if boolPtrEqual(n.snatRoutes, snat) {
		return nil
	}
	// INTEGER 1/0 (schema v9): PostgreSQL does not take a bool for it.
	var v any
	if snat != nil {
		v = 0
		if *snat {
			v = 1
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET snat_routes = ? WHERE pk = ?`, v, n.pk); err != nil {
		return err
	}
	if snat == nil {
		n.snatRoutes = nil
	} else {
		b := *snat
		n.snatRoutes = &b
	}
	// The bump and node.routes_changed (reason advertised: it is what
	// the router says about its routes).
	if err := s.syncRoutes(ctx, tx, ch, n.networkPK, map[int64]string{n.pk: RoutesReasonAdvertised}, 0); err != nil {
		return err
	}
	return s.fillNodeRoutes(ctx, tx, n)
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// policySite sets, in a policyInput, nodeRow.policySNAT (nodes.
// snat_routes of routers) and nodeRow.policyLANSrc (the "lan_src"
// capability) of each node, so policyNode carries them to Compute.
//
// Only nodes that announced "lan_src" count as understanding the source IP
// (policy.Node.LANSrc); SNATRoutes is what the router reported (nil =
// not reported, which Compute reads as masquerading). Nothing here needs
// the database: both come with the node rows.
func (s *Server) policySite(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	for _, n := range in.byID {
		n.policyLANSrc = n.Subject == nil && n.hasCap(capLANSrc)
		n.policySNAT = nil
		if n.snatRoutes != nil {
			b := *n.snatRoutes
			n.policySNAT = &b
		}
	}
	return nil
}

// netmapSite is what the map needs about site-to-site and the source IP
// that Compute does not decide (Rule.keep_src, Peer.return_routes and
// Peer.site_routes come from Compute through rulesJSON and buildNetMap).
// stripForCaps removes them for a self without "lan_src".
func (s *Server) netmapSite(ctx context.Context, q querier, self *nodeRow, in *policyInput, views []policy.View, m *netMapJSON) error {
	return nil
}
