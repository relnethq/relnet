package control

import "context"

// IPv6 between offices glue (M8, stream A; docs/PROTOCOL-M8.md "IPv6 entre
// oficinas"). Signature frozen by the assertions in server.go.

// policySite6 sets, in a policyInput, nodeRow.policyLANSrc6: the node
// announced "lan_src6" (and "lan_src") and has IPv6, so Compute may give it
// IPv6 LAN sources, return routes and site routes.
func (s *Server) policySite6(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	for _, n := range in.byID {
		n.policyLANSrc6 = n.Subject == nil && n.hasCap(capLANSrc6) && n.hasCap(capLANSrc) && n.hasCap(capIPv6) && n.policyIP6.IsValid()
	}
	return nil
}
