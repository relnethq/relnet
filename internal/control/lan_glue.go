package control

import (
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"slices"

	"relnet/internal/acl"
	"relnet/internal/policy"
)

// LAN ingress glue (M6, stream A; docs/PROTOCOL-M6.md "LAN → malla").
// Signatures frozen by the assertions in server.go; bodies are A's.
//
// A router offers LAN ingress per advertised prefix (node_routes.
// lan_ingress); the ACL names the LAN sources (src host:/CIDR, acl.Compile
// → "lan:<prefix>" grants) and policy.Compute gives the router
// Rule.SrcLAN towards each destination and the destination an In rule
// from the router. Here: storing the offer, feeding Compute the routers'
// usable LAN ingress (policyLANIngress) and the ACL check
// (aclLANProblems, routes_glue.go).

func lanIngressNotAdvertised(format string, a ...any) *apiError {
	return errf(http.StatusUnprocessableEntity, "lan_ingress_not_advertised", format, a...)
}

// lanIngressAdvertised replaces the LAN ingress prefixes of router n
// (register or PATCH /v1/self lan_ingress, after advertised_routes): each
// one of its advertised prefixes (exactly: the offer is a flag per
// advertised prefix, Route.lan_ingress) and never an exit route, else 422
// lan_ingress_not_advertised; only agents with the "lan_ingress"
// capability may offer it, and IPv6 ones (M8) only with "lan_src6". A
// change bumps the map and emits node.routes_changed (reason advertised).
// n.Routes is refreshed.
func (s *Server) lanIngressAdvertised(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, prefixes []string) error {
	if len(prefixes) > maxAdvertised {
		return lanIngressNotAdvertised("at most %d lan_ingress prefixes", maxAdvertised)
	}
	var want []netip.Prefix
	for _, raw := range prefixes {
		p, err := acl.ParseLANSource(raw)
		if err != nil {
			return lanIngressNotAdvertised("lan_ingress: %v", err)
		}
		if p.Addr().Is6() && !n.hasCap(capLANSrc6) {
			return lanIngressNotAdvertised("lan_ingress: %s: offering an IPv6 LAN needs an agent with the %q capability", p, capLANSrc6)
		}
		want = append(want, p)
	}
	if len(want) > 0 && (!n.hasCap(capLANIngress) || n.Subject != nil) {
		return lanIngressNotAdvertised("offering lan_ingress needs a router agent with the %q capability", capLANIngress)
	}
	rows, err := tx.QueryContext(ctx, `SELECT pk, prefix, lan_ingress FROM node_routes WHERE node_pk = ?`, n.pk)
	if err != nil {
		return err
	}
	type row struct {
		pk  int64
		lan bool
	}
	have := map[netip.Prefix]row{}
	for rows.Next() {
		var (
			r row
			p string
		)
		if err := rows.Scan(&r.pk, &p, &r.lan); err != nil {
			rows.Close()
			return err
		}
		if pr, err := netip.ParsePrefix(p); err == nil {
			have[pr] = r
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range want {
		if _, ok := have[p]; !ok || acl.IsExitRoute(p) {
			return lanIngressNotAdvertised("%s is not one of the routes this node advertises (advertised_routes)", p)
		}
	}
	changed := false
	for p, r := range have {
		if w := slices.Contains(want, p); w != r.lan {
			if _, err := tx.ExecContext(ctx, `UPDATE node_routes SET lan_ingress = ? WHERE pk = ?`, w, r.pk); err != nil {
				return err
			}
			changed = true
		}
	}
	if changed {
		if err := s.syncRoutes(ctx, tx, ch, n.networkPK, map[int64]string{n.pk: RoutesReasonAdvertised}, 0); err != nil {
			return err
		}
	}
	return s.fillNodeRoutes(ctx, tx, n)
}

// policyLANIngress sets, in a policyInput, nodeRow.policyLAN of each
// router: its LAN ingress prefixes that are approved and of which it is
// the plain primary (policyRoutes; M8: a LAN that several sites have could
// be any of them, so nobody lets it in), on live, enabled routers with the
// "routes" and "lan_ingress" capabilities (a router whose agent lost the capability offers nothing:
// its map could not carry src_lan).
func (s *Server) policyLANIngress(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	rows, err := q.QueryContext(ctx, `SELECT n.id, r.prefix FROM node_routes r JOIN nodes n ON n.pk = r.node_pk
		WHERE n.network_pk = ? AND r.lan_ingress = 1 AND r.approved_at IS NOT NULL AND r.primary_since IS NOT NULL`, netPK)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, p string
		if err := rows.Scan(&id, &p); err != nil {
			return err
		}
		n := in.byID[id]
		pr, err := netip.ParsePrefix(p)
		if n == nil || err != nil || n.Subject != nil || n.Disabled != nil || !n.hasCap(capRoutes) || !n.hasCap(capLANIngress) ||
			!slices.Contains(n.policyRoutes, pr) {
			continue
		}
		n.policyLAN = append(n.policyLAN, pr)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range in.byID {
		if len(n.policyLAN) > 1 {
			n.policyLAN = sortPrefixes(n.policyLAN)
		}
	}
	return nil
}

// netmapLANIngress is what the map needs about LAN ingress that Compute
// does not decide: nothing. Rule.src_lan comes from policy.Rule.SrcLAN
// through rulesJSON, and stripForCaps removes src_lan rules for a self
// without capLANIngress (a router without it is never offered LAN
// ingress, policyLANIngress, so no destination gets a rule from it).
func (s *Server) netmapLANIngress(ctx context.Context, q querier, self *nodeRow, in *policyInput, views []policy.View, m *netMapJSON) error {
	return nil
}
