package control

import (
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"slices"

	"relnet/internal/acl"
	"relnet/internal/policy"
	"relnet/internal/via"
)

// 4via6 glue (M8, stream A; docs/PROTOCOL-M8.md "4via6"). Signatures frozen
// by the assertions in server.go; bodies are A's.

// viaRoutes renders site prefixes as prefixes of the via /64 (nil for none
// or without a via /64).
func viaRoutes(via64 netip.Prefix, ps []policy.SitePrefix) []string {
	if !via64.IsValid() {
		return nil
	}
	var out []string
	for _, p := range ps {
		out = append(out, via.Route(via64, p.Site, p.Prefix).String())
	}
	return out
}

// policyVia sets, in a policyInput, in.via64 (s.via64) and, per node,
// nodeRow.policySite (nodes.site_id), policyVia6 ("via6" and IPv6) and
// policySiteRoutes (the prefixes it is primary of inside its site; policyRoutes
// already read them). The site counts whatever the agent understands: two M7
// routers in different sites are two offices too.
func (s *Server) policyVia(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	var err error
	if in.via64, err = s.via64(ctx, q); err != nil {
		return err
	}
	for _, n := range in.byID {
		if n.Subject != nil {
			continue
		}
		if n.siteID != nil {
			n.policySite = uint32(*n.siteID)
		}
		n.policyVia6 = n.hasCap(capVia6) && n.hasCap(capIPv6) && n.hasCap(capRoutes) && n.policyIP6.IsValid()
	}
	return nil
}

// siteForRoutes stores the site of router n (PUT …/routes site_id; nil =
// none; already checked to be in range and to differ), elects again
// (syncRoutes: node.routes_changed, bump) and refreshes n. 409
// site_conflict when the network's ACL names @site:<old> and n is the last
// router of that site (change the ACL first; only its rules count, its
// tests run without routers).
func (s *Server) siteForRoutes(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, site *int64) error {
	if n.Subject != nil {
		return routeInvalid("a node that joined as an identity cannot route, so it has no site")
	}
	if n.siteID != nil {
		doc, _, err := s.currentACL(ctx, tx, n.networkPK)
		if err != nil {
			return err
		}
		if slices.Contains(acl.Sites(doc), uint32(*n.siteID)) {
			var others int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes n WHERE n.network_pk = ? AND n.site_id = ? AND n.pk <> ? AND `+liveNodes,
				append([]any{n.networkPK, *n.siteID, n.pk}, s.liveArgs()...)...).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return errf(http.StatusConflict, "site_conflict", "%s is the last router of site %d and the ACL names %s%d: change the ACL first",
					n.Name, *n.siteID, acl.SiteSuffix, *n.siteID)
			}
		}
	}
	before, err := plainNow(ctx, tx, n.networkPK)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET site_id = ? WHERE pk = ?`, optSite(site), n.pk); err != nil {
		return err
	}
	n.siteID = site
	if err := s.syncRoutesSince(ctx, tx, ch, n.networkPK, before, n.pk, RoutesReasonApproved); err != nil {
		return err
	}
	return s.fillNodeRoutes(ctx, tx, n)
}

// viaForMap sets NetMap.via when self is a router with a site, "via6" and
// IPv6, and dns.via when self has via routes (or the names of its own
// site). Peer.via_routes and the rules' dst come from Compute through
// buildNetMap and rulesJSON. stripForCaps removes all of it for an agent
// without "via6".
func (s *Server) viaForMap(ctx context.Context, q querier, self *nodeRow, in *policyInput, views []policy.View, m *netMapJSON) error {
	me := in.byID[self.ID] // with the policy fields
	if me == nil || !me.policyVia6 || !in.via64.IsValid() {
		return nil
	}
	if me.policySite != 0 {
		m.Via = &netmapViaJSON{Prefix: in.via64.String(), Site: int64(me.policySite), Route: via.SitePrefix(in.via64, me.policySite).String()}
	}
	if m.DNS != nil && (m.Via != nil || slices.ContainsFunc(views, func(v policy.View) bool { return len(v.ViaRoutes) > 0 })) {
		m.DNS.Via = &dnsViaJSON{Prefix: in.via64.String(), Suffix: m.DNS.Suffix}
	}
	return nil
}

func optSite(site *int64) sql.NullInt64 {
	if site == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *site, Valid: true}
}
