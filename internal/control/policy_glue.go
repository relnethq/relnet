package control

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"relnet/internal/policy"
)

// policyState is stream C's runtime state, created by initPolicy from New.
type policyState struct {
	proxies []netip.Prefix // trusted proxies, masked and unmapped
}

func (s *Server) initPolicy() {
	p := &policyState{}
	for _, pr := range s.trustedProxies {
		if pr.Addr().Is4In6() && pr.Bits() >= 96 {
			pr = netip.PrefixFrom(pr.Addr().Unmap(), pr.Bits()-96)
		}
		p.proxies = append(p.proxies, pr.Masked())
	}
	s.pol = p
}

// trusted reports whether a is a trusted proxy (its X-Forwarded-For is
// believed).
func (p *policyState) trusted(a netip.Addr) bool {
	for _, pr := range p.proxies {
		if pr.Contains(a) {
			return true
		}
	}
	return false
}

// updateNetwork is PATCH /v1/networks/{network} (NetworkUpdate → Network).
// A network-scoped token may change its own network (P25); other networks
// are 404. A real change bumps every map of the network and emits
// network.updated; an identical patch changes nothing. M4: key_rotation,
// key_expiry and human_key_expiry (durations ≥ 1h, null = off); a change of
// either expiry recomputes the nodes' key_expires_at (s.keyExpiryChanged).
func (s *Server) updateNetwork(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Policy         optional[string] `json:"policy"`
		KeyRotation    optional[string] `json:"key_rotation"`
		KeyExpiry      optional[string] `json:"key_expiry"`
		HumanKeyExpiry optional[string] `json:"human_key_expiry"`
		// M6 (Q12): IPv6 inside the mesh, server-scoped tokens only
		// (s.networkIPv6, ipv6_glue.go, V).
		IPv6 optional[bool] `json:"ipv6"`
		// M8 (Q6): off | notify | auto.
		AutoUpdate optional[string] `json:"auto_update"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	if req.IPv6.Set && !c.serverScoped() {
		return 0, nil, errForbidden
	}
	var v validation
	if req.IPv6.Set && req.IPv6.Null {
		v.add("ipv6", "must be true or false")
	}
	if req.Policy.Set && (req.Policy.Null || (req.Policy.V != policy.Open && req.Policy.V != policy.Grants)) {
		v.add("policy", "must be open or grants")
	}
	if au := req.AutoUpdate; au.Set && (au.Null || (au.V != autoUpdateOff && au.V != autoUpdateNotify && au.V != autoUpdateAuto)) {
		v.add("auto_update", "must be off, notify or auto")
	}
	durations := map[string]*sql.NullInt64{}
	for _, f := range []struct {
		field string
		o     optional[string]
	}{{"key_rotation", req.KeyRotation}, {"key_expiry", req.KeyExpiry}, {"human_key_expiry", req.HumanKeyExpiry}} {
		field, o := f.field, f.o
		if !o.Set {
			continue
		}
		if o.Null {
			durations[field] = &sql.NullInt64{}
			continue
		}
		d, err := parseTTL(o.V)
		switch {
		case err != nil:
			v.add(field, "%v (or null to turn it off)", err)
		case d < time.Hour:
			v.add(field, "at least 1h")
		default:
			durations[field] = &sql.NullInt64{Int64: d.Milliseconds(), Valid: true}
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var out *networkRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, err := s.pathNetwork(r, tx, c)
		if err != nil {
			return err
		}
		out = n
		changed, expiryChanged := false, false
		if req.Policy.Set && n.Policy != req.Policy.V {
			// open ignores the ACL and the grants: that is the policy's.
			if !c.can(permPolicyWrite) {
				return errForbidden
			}
			n.Policy, changed = req.Policy.V, true
		}
		for field, dst := range map[string]*sql.NullInt64{
			"key_rotation": &n.keyRotation, "key_expiry": &n.keyExpiry, "human_key_expiry": &n.humanKeyExpiry,
		} {
			if d, ok := durations[field]; ok && *d != *dst {
				*dst, changed = *d, true
				expiryChanged = expiryChanged || field != "key_rotation"
			}
		}
		if req.IPv6.Set && req.IPv6.V != n.ipv6 {
			// The hook updates networks.ipv6/ip6_subnet and the nodes'
			// addresses; this update and the bump below do the rest.
			if err := s.networkIPv6(ctx, tx, ch, n, req.IPv6.V); err != nil {
				return err
			}
			n.ipv6, changed = req.IPv6.V, true
		}
		if req.AutoUpdate.Set && req.AutoUpdate.V != n.autoUpdate {
			n.autoUpdate, changed = req.AutoUpdate.V, true
		}
		if !changed {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET policy = ?, key_rotation_ms = ?, key_expiry_ms = ?,
			human_key_expiry_ms = ?, auto_update = ? WHERE pk = ?`, n.Policy, n.keyRotation, n.keyExpiry, n.humanKeyExpiry,
			n.autoUpdate, n.pk); err != nil {
			return err
		}
		if expiryChanged {
			if err := s.keyExpiryChanged(ctx, tx, n); err != nil {
				return err
			}
		}
		ch.bump(n.pk)
		ch.emit(&n.ID, EventNetworkUpdated, s.networkJSON(n))
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, s.networkJSON(out), nil
}

// policyInput is what policy.Compute needs for one network, read in one
// transaction. nodes are the live enabled nodes; byID also has the
// disabled ones (M5.1), which no map shows.
type policyInput struct {
	policy string
	nodes  []policy.Node
	byID   map[string]*nodeRow
	grants []policy.Grant
	// M6 (dns_glue.go, D, s.policyDNS): the network's split DNS
	// upstreams and whether its exit nodes resolve for their clients.
	dnsUpstreams []policy.DNSUpstream
	dnsExit      bool
	// M8 (via_glue.go, A, s.policyVia): the installation's 4via6 /64, to
	// render site-qualified prefixes (zero = none: no via at all).
	via64 netip.Prefix
}

// policyInputCache keeps the last policyInput of each network, by map
// version. A bump wakes every long-poll of the network at once; without it
// each of them would read all nodes and grants again (O(nodes²) SQL per
// change, half a second of CPU in a 1000-node network).
type policyInputCache struct {
	mu sync.Mutex
	m  map[int64]cachedInput
}

type cachedInput struct {
	version int64
	at      time.Time
	in      *policyInput
}

// policyInputTTL bounds how long a cached input serves: what changes with
// time alone (TTL expiry, ephemeral inactivity, a grant ending) is at most
// this stale in the maps (the agents also expire rules on their own clock).
const policyInputTTL = time.Second

// sharedPolicyInput is loadPolicyInput through the cache, for read-only
// users (buildNetMap, visibleTo): the result is shared and must not be
// modified. q should be the caller's read transaction, so the version and
// the rows come from the same snapshot.
func (s *Server) sharedPolicyInput(ctx context.Context, q querier, netPK int64) (*policyInput, error) {
	var version int64
	if err := q.QueryRowContext(ctx, `SELECT version FROM networks WHERE pk = ?`, netPK).Scan(&version); err != nil {
		return nil, err
	}
	now := s.now()
	c := &s.inputs
	c.mu.Lock()
	e, ok := c.m[netPK]
	c.mu.Unlock()
	if ok && e.version == version && now.Sub(e.at) < policyInputTTL && !now.Before(e.at) {
		return e.in, nil
	}
	in, err := s.loadPolicyInput(ctx, q, netPK)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.m == nil {
		c.m = map[int64]cachedInput{}
	}
	if old, ok := c.m[netPK]; !ok || old.version <= version {
		c.m[netPK] = cachedInput{version: version, at: now, in: in}
	}
	c.mu.Unlock()
	return in, nil
}

// loadPolicyInput reads the live nodes and active grants of network netPK.
func (s *Server) loadPolicyInput(ctx context.Context, q querier, netPK int64) (*policyInput, error) {
	in := &policyInput{byID: map[string]*nodeRow{}}
	if err := q.QueryRowContext(ctx, `SELECT policy FROM networks WHERE pk = ?`, netPK).Scan(&in.policy); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.network_pk = ? AND `+liveNodes+` ORDER BY n.pk`,
		append([]any{netPK}, s.liveArgs()...)...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		in.byID[n.ID] = n
		// M5.1: a disabled node keeps its name (byID: lookups, name
		// checks) but is in no map: it is not a policy node.
		if n.Disabled == nil {
			in.nodes = append(in.nodes, policyNode(n))
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// M4: the network's ACL, compiled to permanent grants (Q2: they add to
	// the access grants).
	aclGrants, err := s.aclGrants(ctx, q, netPK)
	if err != nil {
		return nil, err
	}

	now := s.now()
	rows, err = q.QueryContext(ctx, `SELECT id, subject, target, ports, expires_at FROM access
		WHERE network_pk = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY pk`, netPK, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			g       policy.Grant
			ports   string
			expires int64
		)
		if err := rows.Scan(&g.ID, &g.Subject, &g.Target, &ports, &expires); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(ports), &g.Ports); err != nil {
			return nil, err
		}
		g.ExpiresAt, g.Active, g.Source = fromMS(expires), true, policy.SourceAccess
		in.grants = append(in.grants, g)
	}
	in.grants = append(in.grants, aclGrants...)
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// M5 (routes_glue.go): Node.Routes/ExitNode of the routers (through
	// nodeRow.policyRoutes/exitNode, so policyNode carries them) and
	// host:/cidr: access grants resolved to Grant.Dst. in.nodes is rebuilt
	// from in.byID afterwards.
	if err := s.policyRoutes(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	// M6: Node.IP6 (ipv6_glue.go, V), Node.LANIngress (lan_glue.go, A),
	// Node.ExitNodeV6/DNSForwarder and the DNS upstreams (dns_glue.go, D),
	// through the nodeRows like the routes.
	if err := s.policyIPv6(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	if err := s.policyLANIngress(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	if err := s.policyDNS(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	// M7 (site_glue.go, A): Node.SNATRoutes and Node.LANSrc of each node
	// (nodeRow.policySNAT/policyLANSrc; the stub leaves them empty, so
	// Compute stays M6's).
	if err := s.policySite(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	// M8 (site6_glue.go and via_glue.go, A): Node.LANSrc6, Node.Site and
	// Node.Via6 of each node, and in.via64 (the stubs leave them empty, so
	// Compute stays M7's).
	if err := s.policySite6(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	if err := s.policyVia(ctx, q, netPK, in); err != nil {
		return nil, err
	}
	for i := range in.nodes {
		in.nodes[i] = policyNode(in.byID[in.nodes[i].ID])
	}
	return in, nil
}

// visibleTo returns, for every live node of network netPK (by WireGuard
// public key), the set of nodes it may exchange packets with: the pairs that
// see each other in their network maps, in either direction (a grant is
// one-way, but WireGuard needs both ways). It is the relay's only source of
// authorization, computed exactly like the netmap (loadPolicyInput +
// compute), so the relay can never be more permissive than the maps.
// A missing network is an error. Frozen in M3 F0; nobody else edits it.
func (s *Server) visibleTo(ctx context.Context, q querier, netPK int64) (map[[32]byte]map[[32]byte]bool, error) {
	s.visibleToCalls.Add(1)
	in, err := s.sharedPolicyInput(ctx, q, netPK)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("visibleTo: network %d does not exist", netPK)
	}
	if err != nil {
		return nil, err
	}
	keys := make(map[string][32]byte, len(in.byID))
	out := make(map[[32]byte]map[[32]byte]bool, len(in.byID))
	for _, pn := range in.nodes {
		b, err := base64.StdEncoding.DecodeString(in.byID[pn.ID].PublicKey)
		if err != nil || len(b) != 32 {
			continue // not reachable through WireGuard anyway
		}
		keys[pn.ID] = [32]byte(b)
		out[[32]byte(b)] = map[[32]byte]bool{}
	}
	now := s.now()
	for _, pn := range in.nodes {
		self, ok := keys[pn.ID]
		if !ok {
			continue
		}
		views, _ := in.compute(in.byID[pn.ID], now)
		for _, v := range views {
			peer, ok := keys[v.PeerID]
			if !ok || len(v.In)+len(v.Out) == 0 {
				continue
			}
			out[self][peer] = true
			out[peer][self] = true
		}
	}
	return out, nil
}

// policyNode is n as policy.Compute sees it. A node whose key expired is
// out of every map until it is renewed (M4): its ExpiresAt is the earlier
// of its TTL and its key expiry.
func policyNode(n *nodeRow) policy.Node {
	ip, _ := netip.ParseAddr(n.IP)
	exp := n.ExpiresAt
	if k := n.KeyExpiresAt; k != nil && (exp == nil || k.Before(*exp)) {
		exp = k
	}
	return policy.Node{ID: n.ID, Name: n.Name, IP: ip, Tags: n.Tags, Subject: n.Subject, AccessID: n.AccessID,
		Owner: n.Owner, ExpiresAt: exp, Routes: n.policyRoutes, ExitNode: n.exitNode,
		IP6: n.policyIP6, LANIngress: n.policyLAN, ExitNodeV6: n.exitNodeV6, DNSForwarder: n.dnsForwarder,
		SNATRoutes: n.policySNAT, LANSrc: n.policyLANSrc,
		LANSrc6: n.policyLANSrc6, Site: n.policySite, Via6: n.policyVia6, SiteRoutes: n.policySiteRoutes}
}

// compute runs policy.Compute for self.
func (in *policyInput) compute(self *nodeRow, now time.Time) ([]policy.View, *time.Time) {
	return policy.Compute(in.policy, policyNode(self), in.nodes, in.grants, now)
}

// rulesJSON is the wire form of rs. M8: site-qualified destinations
// (Rule.DstSite) go in dst as their prefix of the via /64 (via64; a rule
// with them and no via64 is left out: never widened).
func rulesJSON(rs []policy.Rule, via64 netip.Prefix) []ruleJSON {
	out := make([]ruleJSON, 0, len(rs))
	for _, r := range rs {
		ports := r.Ports
		if ports == nil {
			ports = []int{}
		}
		dst := prefixStrings(r.Dst)
		if len(r.DstSite) > 0 {
			if !via64.IsValid() {
				continue
			}
			dst = append(dst, viaRoutes(via64, r.DstSite)...)
		}
		src := r.Source
		if src == "" {
			src = policy.SourceAccess
		}
		out = append(out, ruleJSON{AccessID: r.AccessID, All: r.All, Ports: ports, ExpiresAt: r.ExpiresAt,
			Source: src, ACLRule: r.ACLRule, Dst: dst, Internet: r.Internet, SrcLAN: prefixStrings(r.SrcLAN),
			KeepSrc: r.KeepSrc})
	}
	return out
}
