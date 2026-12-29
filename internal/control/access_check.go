package control

import (
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"relnet/internal/acl"
	"relnet/internal/policy"
	"relnet/internal/via"
)

// Reasons of AccessCheckResult.
const (
	checkOpenMesh           = "open_mesh"
	checkGrant              = "grant"
	checkACL                = "acl" // M4: allowed by the network's ACL (acl_rules)
	checkNoGrant            = "no_grant"
	checkIdentityRestricted = "identity_restricted"
	checkSameNode           = "same_node"
	checkNodeDisabled       = "node_disabled" // M5.1: from or to is a disabled node
)

type accessCheckJSON struct {
	Allowed   bool     `json:"allowed"`
	Reason    string   `json:"reason"`
	Policy    string   `json:"policy"`
	AccessIDs []string `json:"access_ids"`
	ACLRules  []string `json:"acl_rules"` // M4: "v<N>:<rule>" of the ACL rules that allow it
	// M5: the subnet router or exit node (name) the traffic goes through
	// when "to" is behind one; nil otherwise (stream R).
	Via *string `json:"via"`
	// M7 (PROTOCOL-M7 §5.2, [F0] Q29): every router on the way, in
	// order (names; [r1, r2] site-to-site, [via] with one, [] with none),
	// and the source address the destination sees (null when not allowed
	// or not knowable: a hypothetical node, the Internet).
	ViaRouters []string `json:"via_routers"`
	SeenAs     *string  `json:"seen_as"`
}

// resolveNodeRef finds a live node of the network by ID or name.
func (in *policyInput) resolveNodeRef(ref string) *nodeRow {
	if n, ok := in.byID[ref]; ok {
		return n
	}
	for _, n := range in.byID {
		if n.Name == ref {
			return n
		}
	}
	return nil
}

// checkAccess is POST /v1/networks/{network}/access/check
// (AccessCheck → AccessCheckResult), a read-only dry run of policy.Compute:
// may from open a connection to to on port right now? The verdict is what
// the target enforces: the In rules its network map has for from. For an
// identity subject it answers for a node that would join with any of that
// subject's active access grants (never ACL grants: identities are outside
// the ACL, Q29). For user:<email> (M4, Q3) it answers for a hypothetical
// untagged SSO machine of that person: its access grants and the ACL rules
// that name the person, a group of theirs, or "*". Reasons come from
// Rule.Source: mesh → open_mesh, access → grant, acl → acl; grant wins
// when both allow it (both lists filled).
func (s *Server) checkAccess(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
		Port int    `json:"port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	res, err := s.accessCheck(r.Context(), req.From, req.To, req.Port, func(q querier) (int64, error) {
		net, err := s.pathNetwork(r, q, c)
		if err != nil {
			return 0, err
		}
		return net.pk, nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, res, nil
}

// accessCheck is checkAccess for the network that network returns (called
// once from and to are well formed).
func (s *Server) accessCheck(ctx context.Context, from, dst string, port int, network func(querier) (int64, error)) (*accessCheckJSON, error) {
	var v validation
	fromRef, fromIsNode := strings.CutPrefix(from, "node:")
	fromUser := strings.HasPrefix(from, "user:")
	// M6: a bare name is a node (node:<name>), and a LAN machine behind a
	// router with lan_ingress is host:<name> or its address (an address
	// that is a node's mesh IP is that node; resolved below).
	if bareNodeRef(from) {
		fromRef, fromIsNode = from, true
	}
	fromAddr, fromAddrErr := netip.ParseAddr(from)
	fromLAN := !fromIsNode && (strings.HasPrefix(from, acl.HostPrefix) || (fromAddrErr == nil && fromAddr.Zone() == ""))
	const fromHelp = "must be node:<name or id>, user:<email>, an identity subject such as agent:deploy-bot, " +
		"or a LAN machine behind a router with lan_ingress (host:<name> or its IPv4 address)"
	switch m := subjectRe.FindStringSubmatch(from); {
	case fromLAN:
		if h, ok := strings.CutPrefix(from, acl.HostPrefix); ok && !dnsLabel.MatchString(h) {
			v.add("from", "host: must name a host of the ACL (host:<lowercase DNS label>)")
		}
	case fromIsNode && fromRef == "":
		v.add("from", fromHelp)
	case !fromIsNode && (m == nil || m[1] == "tag" || m[1] == "group"):
		v.add("from", fromHelp)
	case fromUser && !lowerEmail(m[2]):
		v.add("from", "user: must be a lowercase email, e.g. user:alice@example.com")
	}
	// M5: "to" may also be an IPv4 address (a node's mesh IP is that
	// node), host:<name> or autogroup:internet (routeCheckTarget). M6:
	// also an IPv6 address (a node's mesh IPv6 is that node) and a bare
	// node name.
	toRef, toIsNode := strings.CutPrefix(dst, "node:")
	if bareNodeRef(dst) {
		toRef, toIsNode = dst, true
	}
	toAddr, addrErr := netip.ParseAddr(dst)
	_, _, toSite, siteErr := acl.CutSite(dst) // M8: a network of one site
	switch {
	case toSite && siteErr != nil:
		v.add("to", "%v", siteErr)
	case toSite: // resolved below (routeCheckTarget)
	case toIsNode && toRef == "":
		v.add("to", toHelp)
	case toIsNode, dst == acl.Internet:
	case strings.HasPrefix(dst, acl.HostPrefix):
		if !dnsLabel.MatchString(strings.TrimPrefix(dst, acl.HostPrefix)) {
			v.add("to", "host: must name a host of the ACL (host:<lowercase DNS label>)")
		}
	case addrErr == nil && toAddr.Zone() == "":
	default:
		v.add("to", toHelp)
	}
	if port < 1 || port > 65535 {
		v.add("port", "must be between 1 and 65535")
	}
	if err := v.err(); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	netPK, err := network(tx)
	if err != nil {
		return nil, err
	}
	in, err := s.loadPolicyInput(ctx, tx, netPK)
	if err != nil {
		return nil, err
	}
	var (
		to     *nodeRow
		target *routeTarget
	)
	if toIsNode {
		if to = in.resolveNodeRef(toRef); to == nil {
			v.add("to", "no live node %q", toRef)
		}
	} else if to = in.nodeByIP(toAddr); to == nil {
		if target, err = s.routeCheckTarget(ctx, tx, netPK, dst, toAddr, in.via64); err != nil {
			return nil, err
		} else if target == nil {
			v.add("to", "no %s in the network's ACL hosts", dst)
		} else if target.problem != "" {
			v.add("to", "%s", target.problem)
		}
	}

	if fromLAN && fromAddrErr == nil {
		if n := in.nodeByIP(fromAddr); n != nil { // a mesh address is its node
			fromRef, fromIsNode, fromLAN = n.ID, true, false
		}
	}
	if fromLAN {
		if err := v.err(); err != nil {
			return nil, err
		}
		res, err := s.checkLAN(ctx, tx, netPK, in, from, fromAddr, to, target, port)
		if err != nil {
			return nil, err
		}
		return res, nil
	}

	// Candidate subject nodes: the real node, the person's hypothetical SSO
	// machine, or one hypothetical node per active access grant of the
	// identity (P27: a node gets the grant it joined with).
	var froms []policy.Node
	fromIdentity := !fromIsNode && !fromUser
	switch {
	case fromUser:
		owner := from
		froms = append(froms, policy.Node{ID: "check:" + from, Name: "~check", Owner: &owner})
	case fromIsNode:
		f := in.resolveNodeRef(fromRef)
		if f == nil {
			v.add("from", "no live node %q", fromRef)
		} else {
			froms = append(froms, policyNode(f))
			fromIdentity = f.Subject != nil
		}
	default:
		for _, g := range in.grants {
			if g.Subject == from && (g.Source == policy.SourceAccess || g.Source == "") {
				subj, id := from, g.ID
				froms = append(froms, policy.Node{ID: "check:" + g.ID, Name: "~check", Subject: &subj, AccessID: &id})
			}
		}
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	res := accessCheckJSON{Policy: in.policy, AccessIDs: []string{}, ACLRules: []string{}, ViaRouters: []string{}}
	// M5.1: a disabled node is in no map: unreachable, and reaches nothing.
	if (fromIsNode && in.byID[froms[0].ID].Disabled != nil) || (to != nil && to.Disabled != nil) {
		res.Reason = checkNodeDisabled
		return &res, nil
	}
	if target != nil {
		if err := s.checkRoute(ctx, tx, netPK, in, froms, target, port, &res); err != nil {
			return nil, err
		}
		if res.Allowed && !target.internet { // M7: who the LAN behind the router sees
			v6 := target.prefix.Addr().Is6()
			// M8: 4via6 always masquerades at the site's router (Q12).
			if r := in.resolveNodeRef(*res.Via); r != nil && (masquerades(r) || target.site != 0) {
				res.SeenAs = meshIP(r, v6)
			} else if fromIsNode {
				res.SeenAs = meshIP(in.byID[froms[0].ID], v6)
			}
		}
		return &res, nil
	}
	if fromIsNode && froms[0].ID == to.ID {
		res.Allowed, res.Reason = true, checkSameNode
		return &res, nil
	}

	now := s.now()
	mesh := false
	for _, f := range froms {
		nodes := in.nodes
		if _, real := in.byID[f.ID]; !real {
			nodes = append(slices.Clone(nodes), f)
		}
		views, _ := policy.Compute(in.policy, policyNode(to), nodes, in.grants, now)
		for _, view := range views {
			if view.PeerID != f.ID {
				continue
			}
			for _, rule := range view.In {
				if !rule.All && !slices.Contains(rule.Ports, port) {
					continue
				}
				if len(rule.Dst)+len(rule.DstSite)+len(rule.SrcLAN) > 0 || rule.Internet {
					continue // about what is behind one of the two, not between them
				}
				switch rule.Source {
				case policy.SourceMesh:
					mesh = true
				case policy.SourceACL:
					if rule.ACLRule != nil && !slices.Contains(res.ACLRules, *rule.ACLRule) {
						res.ACLRules = append(res.ACLRules, *rule.ACLRule)
					}
				default: // access ("" is read as access)
					if rule.AccessID != nil && !slices.Contains(res.AccessIDs, *rule.AccessID) {
						res.AccessIDs = append(res.AccessIDs, *rule.AccessID)
					}
				}
			}
		}
	}
	if fromIsNode && (mesh || len(res.AccessIDs)+len(res.ACLRules) > 0) {
		res.SeenAs = strPtr(in.byID[froms[0].ID].IP) // M7: node to node, its own mesh IP
	}
	switch {
	case mesh:
		res.Allowed, res.Reason, res.AccessIDs, res.ACLRules = true, checkOpenMesh, []string{}, []string{}
	case len(res.AccessIDs) > 0:
		slices.Sort(res.AccessIDs)
		slices.Sort(res.ACLRules)
		res.Allowed, res.Reason = true, checkGrant
	case len(res.ACLRules) > 0:
		slices.Sort(res.ACLRules)
		res.Allowed, res.Reason = true, checkACL
	case in.policy == policy.Open && (fromIdentity || to.Subject != nil):
		res.Reason = checkIdentityRestricted
	default:
		res.Reason = checkNoGrant
	}
	return &res, nil
}

const toHelp = "must be node:<name or id> (or the bare name), an IP address, host:<name>, " +
	"autogroup:internet, or a network of one site (host:<name>@site:N, 192.168.1.10@site:N)"

// bareNodeRef: s is a node's name or ID written without "node:" (M6): no
// selector kind, no prefix, not an address.
func bareNodeRef(s string) bool {
	if s == "" || strings.ContainsAny(s, ":/@*") {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}

// nodeByIP finds a live node of the network by mesh IP (M6: or by its
// mesh IPv6 while the network has IPv6 and the node the capability).
func (in *policyInput) nodeByIP(a netip.Addr) *nodeRow {
	if !a.IsValid() {
		return nil
	}
	for _, n := range in.byID {
		if n.IP == a.String() || (n.policyIP6.IsValid() && n.policyIP6 == a) {
			return n
		}
	}
	return nil
}

// checkLAN answers access/check from a LAN machine (M6, PROTOCOL-M6 "LAN
// → malla"): from is host:<name> (the ACL's hosts) or an IPv4 address,
// to must be a node (Q20). The candidates are the routers whose
// lan_ingress contains the machine (most specific first, then by name),
// and the verdict is what the first that lets it in does: its Out rules
// towards to (Compute's) with src_lan covering the machine on port. via
// names it.
// Only ACL rules let a LAN in, so the reason is acl or no_grant.
//
// M7 (PROTOCOL-M7 §5.2): to may also be an IPv4 prefix or address behind
// another router (site-to-site): the verdict is what the candidate's Out
// rules towards that router (R2) let through, src_lan covering the
// machine and dst covering to (policy.SiteCovers); via = R1,
// via_routers = [R1, R2]. seen_as is the machine itself when the
// router(s) keep the source (keep_src), else the masquerading router's
// mesh IP (R towards a node, R2 site-to-site).
func (s *Server) checkLAN(ctx context.Context, q querier, netPK int64, in *policyInput, from string, addr netip.Addr,
	to *nodeRow, target *routeTarget, port int) (*accessCheckJSON, error) {
	var v validation
	var src netip.Prefix
	if strings.HasPrefix(from, acl.HostPrefix) {
		doc, _, err := s.currentACL(ctx, q, netPK)
		if err != nil {
			return nil, err
		}
		if doc == nil || doc.Hosts[from] == "" {
			v.add("from", "no %s in the network's ACL hosts", from)
		} else if src, err = acl.ParseLANSource(doc.Hosts[from]); err != nil {
			v.add("from", "%v", err)
		}
	} else {
		var err error
		if src, err = acl.ParseLANSource(netip.PrefixFrom(addr, addr.BitLen()).String()); err != nil {
			v.add("from", "%v", err)
		}
	}
	// M8: IPv4 to IPv4 or IPv6 to IPv6, never to a site (4via6 is only
	// from nodes).
	if to == nil && (target == nil || target.internet || target.site != 0 ||
		(src.IsValid() && target.prefix.Addr().Is4() != src.Addr().Is4())) {
		v.add("to", "from a LAN machine, to must be a node or an address or prefix of the same IP version behind another router (site-to-site)")
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	res := &accessCheckJSON{Policy: in.policy, AccessIDs: []string{}, ACLRules: []string{}, Reason: checkNoGrant, ViaRouters: []string{}}
	if to == nil {
		return s.checkSite(in, src, target.prefix, port, res), nil
	}
	if to.Disabled != nil {
		res.Reason = checkNodeDisabled
		return res, nil
	}
	type cand struct {
		n    *nodeRow
		pn   policy.Node
		bits int
	}
	var cands []cand
	for _, pn := range in.nodes {
		best := -1
		for _, p := range pn.LANIngress {
			if p.Bits() <= src.Bits() && p.Contains(src.Addr()) && p.Bits() > best {
				best = p.Bits()
			}
		}
		if best >= 0 && pn.ID != to.ID {
			cands = append(cands, cand{in.byID[pn.ID], pn, best})
		}
	}
	slices.SortFunc(cands, func(a, b cand) int {
		if a.bits != b.bits {
			return b.bits - a.bits
		}
		if c := strings.Compare(a.n.Name, b.n.Name); c != 0 {
			return c
		}
		return strings.Compare(a.n.ID, b.n.ID)
	})
	now := s.now()
	for _, c := range cands {
		views, _ := policy.Compute(in.policy, c.pn, in.nodes, in.grants, now)
		for _, view := range views {
			if view.PeerID != to.ID {
				continue
			}
			var lan []netip.Prefix
			var ids []string
			keep := false
			for _, r := range view.Out {
				if len(r.SrcLAN) == 0 || len(r.Dst) > 0 || (!r.All && !slices.Contains(r.Ports, port)) {
					continue
				}
				lan = append(lan, r.SrcLAN...)
				keep = keep || r.KeepSrc
				if r.ACLRule != nil && !slices.Contains(ids, *r.ACLRule) {
					ids = append(ids, *r.ACLRule)
				}
			}
			if policy.Covers(lan, src) {
				slices.Sort(ids)
				name := c.n.Name
				res.Allowed, res.Reason, res.ACLRules, res.Via, res.ViaRouters = true, checkACL, ids, &name, []string{name}
				res.SeenAs = seenAs(keep, src, c.n)
				return res, nil
			}
		}
	}
	return res, nil
}

// checkSite is checkLAN towards prefix dst behind another router (M7
// site-to-site).
func (s *Server) checkSite(in *policyInput, src, dst netip.Prefix, port int, res *accessCheckJSON) *accessCheckJSON {
	type cand struct {
		n    *nodeRow
		pn   policy.Node
		bits int
	}
	var cands []cand
	for _, pn := range in.nodes {
		best := -1
		for _, p := range pn.LANIngress {
			if p.Bits() <= src.Bits() && p.Contains(src.Addr()) && p.Bits() > best {
				best = p.Bits()
			}
		}
		if best >= 0 {
			cands = append(cands, cand{in.byID[pn.ID], pn, best})
		}
	}
	slices.SortFunc(cands, func(a, b cand) int {
		if a.bits != b.bits {
			return b.bits - a.bits
		}
		if c := strings.Compare(a.n.Name, b.n.Name); c != 0 {
			return c
		}
		return strings.Compare(a.n.ID, b.n.ID)
	})
	now := s.now()
	for _, c := range cands {
		views, _ := policy.Compute(in.policy, c.pn, in.nodes, in.grants, now)
		for _, view := range views {
			r2 := in.byID[view.PeerID]
			if r2 == nil || !policy.SiteCovers(view.Out, port, src, dst) {
				continue
			}
			var ids []string
			keep := false
			for _, r := range view.Out {
				if len(r.SrcLAN) == 0 || len(r.Dst) == 0 || (!r.All && !slices.Contains(r.Ports, port)) ||
					!slices.ContainsFunc(r.Dst, dst.Overlaps) || !slices.ContainsFunc(r.SrcLAN, src.Overlaps) {
					continue
				}
				keep = keep || r.KeepSrc
				if r.ACLRule != nil && !slices.Contains(ids, *r.ACLRule) {
					ids = append(ids, *r.ACLRule)
				}
			}
			slices.Sort(ids)
			name := c.n.Name
			res.Allowed, res.Reason, res.ACLRules, res.Via, res.ViaRouters = true, checkACL, ids, &name, []string{name, r2.Name}
			res.SeenAs = seenAs(keep, src, r2)
			return res
		}
	}
	return res
}

// seenAs is the source a LAN machine (src) shows its destination through
// router r: itself when r keeps it (the address of a single host, else
// the prefix), r's mesh IP when r masquerades.
func seenAs(keep bool, src netip.Prefix, r *nodeRow) *string {
	if !keep {
		return meshIP(r, src.Addr().Is6())
	}
	if src.IsSingleIP() {
		return strPtr(src.Addr().String())
	}
	return strPtr(src.String())
}

// masquerades: router r masquerades its subnet routes (snat_routes not
// false; nil = not reported).
func masquerades(r *nodeRow) bool { return r.snatRoutes == nil || *r.snatRoutes }

// meshIP is n's mesh address, the IPv6 one for IPv6 traffic (v6).
func meshIP(n *nodeRow, v6 bool) *string {
	if v6 && n.policyIP6.IsValid() {
		return strPtr(n.policyIP6.String())
	}
	return strPtr(n.IP)
}

func strPtr(s string) *string { return &s }

// routeTarget is a destination behind subnet routers (prefix) or the
// Internet (internet), for access/check. site (M8): prefix is that site's
// (0 = the plain one). problem: why it is not one.
type routeTarget struct {
	prefix   netip.Prefix
	site     uint32
	internet bool
	problem  string
}

// routeCheckTarget resolves "to" of access/check when it is not a node:
// autogroup:internet, host:<name> (nil when the ACL has no such host) or
// an IP address outside the mesh (M6: IPv4 or IPv6). M8: also a network of
// one site, as the ACL writes it or by its via address (inside via64).
func (s *Server) routeCheckTarget(ctx context.Context, q querier, netPK int64, to string, addr netip.Addr, via64 netip.Prefix) (*routeTarget, error) {
	if _, _, ok, _ := acl.CutSite(to); ok {
		doc, _, err := s.currentACL(ctx, q, netPK)
		if err != nil {
			return nil, err
		}
		if doc == nil {
			doc = &acl.Doc{}
		}
		sp, _, err := doc.SiteTarget(to, true)
		if err != nil {
			return &routeTarget{problem: err.Error()}, nil
		}
		return &routeTarget{prefix: sp.Prefix, site: sp.Site}, nil
	}
	if via64.IsValid() && via64.Contains(addr) {
		site, v4, ok := via.Split(via64, addr)
		if !ok {
			return &routeTarget{problem: addr.String() + " is not the address of a site"}, nil
		}
		return &routeTarget{prefix: netip.PrefixFrom(v4, 32), site: site}, nil
	}
	switch {
	case to == acl.Internet:
		return &routeTarget{internet: true}, nil
	case strings.HasPrefix(to, acl.HostPrefix):
		doc, _, err := s.currentACL(ctx, q, netPK)
		if err != nil || doc == nil || doc.Hosts[to] == "" {
			return nil, err
		}
		p, err := acl.ParseRoutePrefix(doc.Hosts[to], false)
		if err != nil {
			return &routeTarget{problem: err.Error()}, nil
		}
		return &routeTarget{prefix: p}, nil
	}
	p, err := acl.ParseRoutePrefix(netip.PrefixFrom(addr, addr.BitLen()).String(), false)
	if err != nil {
		return &routeTarget{problem: err.Error()}, nil
	}
	return &routeTarget{prefix: p}, nil
}

// checkRoute answers access/check towards a prefix or the Internet. The
// router (or exit node) a candidate subject reaches it through is the one
// its own map routes it to (the most specific Peer.routes containing all
// of it; exit nodes in name order), and the verdict is what that router
// enforces: its In rules for the subject whose dst covers the target (or
// internet) on port. via names it. A hypothetical subject (an identity's
// next node, a person's next machine) is taken to run an M5 agent: it
// gets the route grants without the capability gate.
func (s *Server) checkRoute(ctx context.Context, q querier, netPK int64, in *policyInput, froms []policy.Node, t *routeTarget, port int,
	res *accessCheckJSON) error {
	var ungated []policy.Grant
	now := s.now()
	for _, f := range froms {
		nodes, grants := in.nodes, in.grants
		if _, real := in.byID[f.ID]; !real {
			f.Via6 = true // M8: taken to run an agent that can
			nodes = append(slices.Clone(nodes), f)
			if ungated == nil {
				raw, err := s.routeGrants(ctx, q, netPK)
				if err != nil {
					return err
				}
				ungated = []policy.Grant{}
				for _, g := range in.grants {
					if !isRouteGrant(&g) {
						ungated = append(ungated, g)
					}
				}
				ungated = append(ungated, raw...)
			}
			grants = ungated
		}
		views, _ := policy.Compute(in.policy, f, nodes, grants, now)
		var (
			via   []*nodeRow
			bits  = -1
			split *nodeRow // a router whose routes cover t only together
		)
		for _, v := range views {
			r := in.byID[v.PeerID]
			switch {
			case r == nil:
			case t.internet:
				if v.ExitNode {
					via = append(via, r)
				}
			default:
				routes := v.Routes
				if t.site != 0 {
					routes = sitePrefixes(v.ViaRoutes, t.site)
				}
				for _, p := range routes {
					if p.Bits() > bits && p.Bits() <= t.prefix.Bits() && p.Contains(t.prefix.Addr()) {
						via, bits = []*nodeRow{r}, p.Bits()
					}
				}
				if split == nil && policy.Covers(routes, t.prefix) {
					split = r
				}
			}
		}
		if len(via) == 0 && split != nil {
			via = []*nodeRow{split}
		}
		slices.SortFunc(via, func(a, b *nodeRow) int { return strings.Compare(a.Name, b.Name) })
		for _, r := range via {
			if s.routeAllows(in.policy, r, f, nodes, grants, now, t, port, res) {
				name := r.Name
				res.Via, res.Allowed, res.ViaRouters = &name, true, []string{name}
				break
			}
		}
		if res.Allowed {
			break
		}
	}
	slices.Sort(res.AccessIDs)
	slices.Sort(res.ACLRules)
	switch {
	case !res.Allowed:
		res.Reason, res.AccessIDs, res.ACLRules = checkNoGrant, []string{}, []string{}
	case len(res.AccessIDs) > 0:
		res.Reason = checkGrant
	default:
		res.Reason = checkACL
	}
	return nil
}

// sitePrefixes are the prefixes of ps that belong to site.
func sitePrefixes(ps []policy.SitePrefix, site uint32) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if p.Site == site {
			out = append(out, p.Prefix)
		}
	}
	return out
}

// routeAllows reports whether router r forwards t on port from f (its In
// rules for f), and records the grants and ACL rules that do.
func (s *Server) routeAllows(pol string, r *nodeRow, f policy.Node, nodes []policy.Node, grants []policy.Grant, now time.Time,
	t *routeTarget, port int, res *accessCheckJSON) bool {
	views, _ := policy.Compute(pol, policyNode(r), nodes, grants, now)
	for _, view := range views {
		if view.PeerID != f.ID {
			continue
		}
		var (
			dsts     []netip.Prefix
			internet bool
			ids      []*policy.Rule
		)
		for i, rule := range view.In {
			if !rule.All && !slices.Contains(rule.Ports, port) {
				continue
			}
			hit := t.internet && rule.Internet
			dst := rule.Dst
			if t.site != 0 {
				dst = sitePrefixes(rule.DstSite, t.site)
			}
			for _, d := range dst {
				if !t.internet && d.Overlaps(t.prefix) {
					dsts, hit = append(dsts, d), true
				}
			}
			if hit {
				internet = internet || rule.Internet
				ids = append(ids, &view.In[i])
			}
		}
		if !(t.internet && internet) && !(!t.internet && policy.Covers(dsts, t.prefix)) {
			return false
		}
		for _, rule := range ids {
			if rule.Source == policy.SourceACL {
				if rule.ACLRule != nil && !slices.Contains(res.ACLRules, *rule.ACLRule) {
					res.ACLRules = append(res.ACLRules, *rule.ACLRule)
				}
			} else if rule.AccessID != nil && !slices.Contains(res.AccessIDs, *rule.AccessID) {
				res.AccessIDs = append(res.AccessIDs, *rule.AccessID)
			}
		}
		return true
	}
	return false
}

// lowerEmail reports whether e is a lowercase email (user:<email>, Q17).
func lowerEmail(e string) bool {
	local, domain, ok := strings.Cut(e, "@")
	return ok && local != "" && domain != "" && !strings.Contains(domain, "@") && e == strings.ToLower(e)
}
