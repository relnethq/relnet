package control

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type nodeRow struct {
	pk        int64
	networkPK int64
	nodeJSON
	// M4 key rotation state: prevKeyUntil is set while the previous node
	// key still works (prev_key_hash); viaPrevKey when this request
	// authenticated with it (nodeFromBearer). rotateRequestedAt: an admin
	// asked for a rotation (NetMap.key.rotate).
	prevKeyUntil      *time.Time
	viaPrevKey        bool
	rotateRequestedAt *time.Time
	ownerUserPK       sql.NullInt64
	// M5: what policy.Node carries for a router (s.policyRoutes, only in
	// a policyInput): its primary prefixes and whether it is a usable exit
	// node.
	policyRoutes []netip.Prefix
	exitNode     bool
	// M6: the stored IPv6 mesh address ("" = none; nodes.ip6, kept while
	// the network has IPv6 off) and, in a policyInput, what policy.Node
	// carries: IP6 when the network has IPv6 and the node the capability
	// (s.policyIPv6, ipv6_glue.go), its primary LAN ingress prefixes
	// (s.policyLANIngress, lan_glue.go) and whether it is a usable IPv6
	// exit node.
	ip6          string
	policyIP6    netip.Addr
	policyLAN    []netip.Prefix
	exitNodeV6   bool
	dnsForwarder bool
	// M7: what the router said about masquerading its subnet routes
	// (nodes.snat_routes; nil = not reported: an agent before M7, read as
	// true) and the created_by of the auth key it registered with (nil =
	// none, or a key from before M7); managedBy reads it.
	snatRoutes   *bool
	keyCreatedBy *string
	// M7, in a policyInput: what policy.Node carries (s.policySite,
	// site_glue.go, A): SNATRoutes and LANSrc.
	policySNAT   *bool
	policyLANSrc bool
	// M8: the router's site (nodes.site_id; nil = none) and, in a
	// policyInput, what policy.Node carries (s.policySite6, site6_glue.go;
	// s.policyVia, via_glue.go; A): LANSrc6, Site (0 = none) and Via6.
	siteID           *int64
	netAutoUpdate    string // the network's auto_update
	policyLANSrc6    bool
	policySite       uint32
	policyVia6       bool
	policySiteRoutes []netip.Prefix // Node.SiteRoutes: primary inside its site
}

type peerJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	FQDN       string     `json:"fqdn"`
	IP         string     `json:"ip"`
	PublicKey  string     `json:"public_key"`
	Tags       []string   `json:"tags"`
	Subject    *string    `json:"subject"`
	Ephemeral  bool       `json:"ephemeral"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	// M4: "user:<email>" of the person who enrolled it through SSO.
	Owner *string `json:"owner"`
	// M6: the IPv6 mesh address in a network map (self and peers), only
	// when the network has IPv6 and both ends announce "ipv6"
	// (s.netmapIPv6); absent otherwise, so M5.1 agents get their map.
	// Node.ip6 (nodeJSON.IP6, always present) shadows it.
	IP6 *string `json:"ip6,omitempty"`
}

// nodeJSON is the Node schema; also the data of node.* events.
// endpoints appears here and in netmapPeerJSON, never in peerJSON.
type nodeJSON struct {
	peerJSON
	NetworkID  string    `json:"network_id"`
	AuthKeyID  *string   `json:"auth_key_id"`
	AccessID   *string   `json:"access_id"`
	CreatedAt  time.Time `json:"created_at"`
	ListenPort *int      `json:"listen_port"`
	Endpoints  []string  `json:"endpoints"`
	ObservedIP *string   `json:"observed_ip"`
	// M3: NAT traversal. ProbeKey is nil when the node does none.
	ProbeKey            *string  `json:"probe_key"`
	DiscoveredEndpoints []string `json:"discovered_endpoints"`
	// M4: key rotation and expiry.
	KeyRotatedAt *time.Time `json:"key_rotated_at"`
	KeyExpiresAt *time.Time `json:"key_expires_at"`
	KeyStatus    string     `json:"key_status"` // keyActive | keyExpired
	// M5: what the agent supports (capRoutes) and its subnet routes
	// (s.fillNodeRoutes, routes_glue.go).
	Capabilities []string       `json:"capabilities"`
	Routes       nodeRoutesJSON `json:"routes"`
	// M5.1: set while the node is disabled (out of every map), nil when
	// enabled (disable_glue.go).
	Disabled *nodeDisabledJSON `json:"disabled"`
	// M6: the IPv6 mesh address while the network has IPv6; null
	// otherwise (scanNode). It shadows peerJSON.IP6 in JSON.
	IP6 *string `json:"ip6"`
	// M7 (PROTOCOL-M7 "Inventario"): what the agent says it runs (null =
	// not reported; informative, never used for permissions, Q26),
	// whether a newer release exists (s.updateAvailable, inventory/
	// release_glue.go, I; false when unknown) and who manages the node
	// (managedBy: the SSO owner, else the creator of its auth key).
	AgentVersion    *string `json:"agent_version"`
	OS              *string `json:"os"`
	UpdateAvailable bool    `json:"update_available"`
	ManagedBy       *string `json:"managed_by"`
	// M8 (PROTOCOL-M8 "Actualización de agentes"): the update ordered or
	// the last one, and why one cannot be ordered (null = it can;
	// s.updateBlocked, update_glue.go, R).
	Update        nodeUpdateJSON `json:"update"`
	UpdateBlocked *string        `json:"update_blocked"`
}

// nodeUpdateJSON is Node.update (M8).
type nodeUpdateJSON struct {
	Target *string    `json:"target"`
	State  string     `json:"state"`
	Error  *string    `json:"error"`
	At     *time.Time `json:"at"`
}

// Node.update.state values (nodes.update_state; none = no row value).
const (
	updateNone        = "none"
	updatePending     = "pending"     // ordered; the agent has not started
	updateDownloading = "downloading" // the agent said so
	updateApplying    = "applying"    // verified, restarting into it
	updateFailed      = "failed"      // refused, rolled back or timed out
	updateDone        = "done"        // the agent reported the target version
)

// Node.update_blocked values.
const (
	blockedNoSupervisor = "no_supervisor" // an M8 agent not run by relnet service
	blockedNoCapability = "no_capability" // an agent before M8
	blockedNoAsset      = "no_asset"      // the release has no binary for its platform
)

// nodeDisabledJSON is Node.disabled and NetMap.disabled (M5.1): when, why
// (member_removed, idp_group_removed, M6 idp_user_inactive, admin) and by
// whom (user:<email>, token:<id>, idp).
type nodeDisabledJSON struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
}

// nodeRoutesJSON is Node.routes (M5): canonical IPv4 prefixes;
// "0.0.0.0/0" = exit node.
type nodeRoutesJSON struct {
	Advertised []string `json:"advertised"`
	Approved   []string `json:"approved"`
	Primary    []string `json:"primary"`
	// M6: advertised prefixes whose LAN machines may open connections
	// into the mesh through this router (filled by s.fillNodeRoutes).
	LANIngress []string `json:"lan_ingress"`
	// M7: whether the router masquerades what it forwards to and from its
	// subnet routes (nodes.snat_routes; null = not reported or not a
	// router). s.fillNodeRoutes (routes_glue.go, A) fills it from
	// nodeRow.snatRoutes.
	SNAT *bool `json:"snat"`
	// M8 (4via6): the router's site, set by an admin (null = none: plain
	// HA as in M5).
	SiteID *int64 `json:"site_id"`
}

// Node capabilities (Node.capabilities, register/PATCH /v1/self).
const (
	// capRoutes: the agent understands Peer.routes, Peer.exit_node and
	// Rule.dst/internet (M5). Without it the node gets the M4 map
	// (PROTOCOL-M5 "Compatibility", Q16).
	capRoutes = "routes"
	// M6 (PROTOCOL-M6 "Capacidades"): capIPv6 = the agent understands
	// ip6, IPv6 allowed IPs/rules/routes, Peer.exit_node_v6 and AAAA;
	// capLANIngress = Rule.src_lan and announcing lan_ingress;
	// capDNSForward = NetMapDns.forward/serve and Peer.dns_forwarder.
	// Without one, s.stripForCaps removes what is behind it.
	capIPv6       = "ipv6"
	capLANIngress = "lan_ingress"
	capDNSForward = "dns_forward"
	// M7 (PROTOCOL-M7 "Capacidad lan_src"): the agent understands
	// Rule.keep_src, Peer.return_routes, Peer.site_routes, Rule.src_lan
	// together with dst (site-to-site) and Rule.src_lan in allowed_in
	// (sources behind a router that keeps their real address).
	capLANSrc = "lan_src"
	// M8 (PROTOCOL-M8 "Capacidades"): capSelfUpdate = the agent runs under
	// a supervisor and can replace its own binary (NetMap.update);
	// capLANSrc6 = IPv6 in src_lan, return_routes and site_routes; capVia6
	// = Peer.via_routes, rule dst inside the via /64, NetMap.via and
	// dns.via (needs capIPv6 too).
	capSelfUpdate = "self_update"
	capLANSrc6    = "lan_src6"
	capVia6       = "via6"
)

// knownCapabilities are the capabilities stored; others are ignored (a
// newer agent may announce more).
var knownCapabilities = []string{capRoutes, capIPv6, capLANIngress, capDNSForward, capLANSrc,
	capSelfUpdate, capLANSrc6, capVia6}

// hasCap reports whether n announced capability c.
func (n *nodeRow) hasCap(c string) bool { return slices.Contains(n.Capabilities, c) }

// normCapabilities keeps the known capabilities of raw, sorted and unique,
// as stored in nodes.capabilities.
func normCapabilities(raw []string) []string {
	out := []string{}
	for _, c := range knownCapabilities {
		if slices.Contains(raw, c) {
			out = append(out, c)
		}
	}
	return out
}

// Node.key_status values.
const (
	keyActive  = "active"
	keyExpired = "expired"
)

// netmapPeerJSON is the NetMapPeer schema: a Peer plus how to reach it and
// what traffic is allowed with it.
type netmapPeerJSON struct {
	peerJSON
	Endpoints   []string   `json:"endpoints"`
	DirectFirst bool       `json:"direct_first"`
	ProbeKey    *string    `json:"probe_key"`
	AllowedIPs  []string   `json:"allowed_ips"`
	AllowedIn   []ruleJSON `json:"allowed_in"`
	AllowedOut  []ruleJSON `json:"allowed_out"`
	// M5: the prefixes self reaches through this peer (also in
	// allowed_ips) and whether self may use it as exit node. Absent when
	// empty/false, so a node without the "routes" capability gets the M4
	// map byte for byte.
	Routes   []string `json:"routes,omitempty"`
	ExitNode bool     `json:"exit_node,omitempty"`
	// M6: the exit node also carries IPv6 ("ipv6" capability) and
	// resolves names for self when used as exit ("dns_forward").
	ExitNodeV6   bool `json:"exit_node_v6,omitempty"`
	DNSForwarder bool `json:"dns_forwarder,omitempty"`
	// M7 ("lan_src" capability). ReturnRoutes: LAN prefixes this peer (a
	// router keeping the real source) forwards to self; the agent puts
	// them in the peer's allowed IPs and its route table, to answer, and
	// they open nothing. SiteRoutes: for self as the origin router of a
	// site-to-site rule, the destination prefixes behind this peer,
	// installed without -accept-routes (Q11). Never in allowed_ips: the
	// agent adds them.
	ReturnRoutes []string `json:"return_routes,omitempty"`
	SiteRoutes   []string `json:"site_routes,omitempty"`
	// M8 ("via6" capability): the IPv4 prefixes of other sites self reaches
	// through this peer, as prefixes of the via /64: the site's /96 + the
	// IPv4 prefix (192.168.1.0/24 of site 8 = …:0:8:c0a8:100/120). Never in
	// allowed_ips nor routes: the agent adds them.
	ViaRoutes []string `json:"via_routes,omitempty"`
}

// ruleJSON is the Rule schema. Source is always set (mesh, access, acl);
// source acl ⇒ access_id null and acl_rule set (M4). M5: dst (prefixes
// routed by the node, absent = to the node itself) and internet; both
// absent for nodes without the "routes" capability.
type ruleJSON struct {
	AccessID  *string    `json:"access_id"`
	All       bool       `json:"all"`
	Ports     []int      `json:"ports"`
	ExpiresAt *time.Time `json:"expires_at"`
	Source    string     `json:"source"`
	ACLRule   *string    `json:"acl_rule"`
	Dst       []string   `json:"dst,omitempty"`
	Internet  bool       `json:"internet,omitempty"`
	// M6 ("lan_ingress" capability, routers): LAN prefixes whose machines
	// open connections to the peer through self.
	SrcLAN []string `json:"src_lan,omitempty"`
	// M7 ("lan_src"): in a router's allowed_out with src_lan, this flow
	// keeps its real LAN source (no SNAT). With src_lan in allowed_in: the
	// peer forwards these LAN sources with their real address.
	KeepSrc bool `json:"keep_src,omitempty"`
}

const nodeCols = `n.pk, n.network_pk, net.id, n.id, n.name, n.ip, n.public_key, n.tags, n.subject, n.ephemeral,
	ak.id, acc.id, n.created_at, n.last_seen_at, n.expires_at, n.listen_port, n.endpoints, n.observed_ip,
	n.probe_key, n.discovered_endpoints,
	u.email, n.owner_user_pk, n.key_rotated_at, n.key_expires_at, n.prev_key_until, n.rotate_requested_at,
	n.capabilities, n.disabled_at, n.disabled_reason, n.disabled_by, n.ip6, net.ipv6,
	n.agent_version, n.os, n.snat_routes, ak.created_by,
	n.update_target, n.update_state, n.update_error, n.update_at, n.site_id, net.auto_update, net.dns_domain
	FROM nodes n JOIN networks net ON net.pk = n.network_pk
	LEFT JOIN auth_keys ak ON ak.pk = n.auth_key_pk
	LEFT JOIN access acc ON acc.pk = n.access_pk
	LEFT JOIN users u ON u.pk = n.owner_user_pk`

// liveNodes filters out nodes that are past their TTL or inactive, so reads
// are correct even before the sweeper removes them. Args: now, cutoff.
const liveNodes = `(n.expires_at IS NULL OR n.expires_at > ?) AND NOT (n.ephemeral = 1 AND n.last_seen_at <= ?)`

func (s *Server) liveArgs() []any {
	now := s.now()
	return []any{ms(now), ms(now.Add(-s.inactivity))}
}

func (s *Server) scanNode(sc interface{ Scan(...any) error }) (*nodeRow, error) {
	var (
		n                                             nodeRow
		tags, endpoints, discovered, caps             string
		subject, ak, acc, observedIP, probeKey, owner sql.NullString
		created, lastSeen                             int64
		expires, listenPort                           sql.NullInt64
		rotated, keyExpires, prevUntil, rotateReq     sql.NullInt64
		disabledAt                                    sql.NullInt64
		disabledReason, disabledBy                    sql.NullString
		ip6                                           sql.NullString
		netIPv6                                       bool
		agentVersion, osName, keyCreatedBy            sql.NullString
		snatRoutes                                    sql.NullBool
		updTarget, updState, updError                 sql.NullString
		updAt, siteID                                 sql.NullInt64
		dnsDomain                                     sql.NullString
	)
	err := sc.Scan(&n.pk, &n.networkPK, &n.NetworkID, &n.ID, &n.Name, &n.IP, &n.PublicKey, &tags, &subject,
		&n.Ephemeral, &ak, &acc, &created, &lastSeen, &expires, &listenPort, &endpoints, &observedIP,
		&probeKey, &discovered, &owner, &n.ownerUserPK, &rotated, &keyExpires, &prevUntil, &rotateReq, &caps,
		&disabledAt, &disabledReason, &disabledBy, &ip6, &netIPv6,
		&agentVersion, &osName, &snatRoutes, &keyCreatedBy,
		&updTarget, &updState, &updError, &updAt, &siteID, &n.netAutoUpdate, &dnsDomain)
	if err != nil {
		return nil, err
	}
	// M7: inventory (what the agent says) and who manages the node.
	n.AgentVersion, n.OS, n.keyCreatedBy = optString(agentVersion), optString(osName), optString(keyCreatedBy)
	if snatRoutes.Valid {
		b := snatRoutes.Bool
		n.snatRoutes = &b
	}
	// M8.
	n.Update = nodeUpdateJSON{Target: optString(updTarget), State: updateNone, Error: optString(updError), At: optTime(updAt)}
	if updState.Valid {
		n.Update.State = updState.String
	}
	if siteID.Valid {
		n.siteID = &siteID.Int64
	}
	// M6: Node.ip6 is shown while the network has IPv6 (the address is
	// kept when it is turned off, for a later on); nodeRow.ip6 is the
	// stored one. Maps get it only through s.netmapIPv6 (gating, Q13).
	n.ip6 = ip6.String
	if ip6.Valid && netIPv6 {
		n.nodeJSON.IP6 = &ip6.String
	}
	if disabledAt.Valid {
		n.Disabled = &nodeDisabledJSON{At: fromMS(disabledAt.Int64), Reason: disabledReason.String, By: disabledBy.String}
	}
	if owner.Valid {
		o := "user:" + owner.String
		n.Owner = &o
	}
	n.KeyRotatedAt, n.KeyExpiresAt = optTime(rotated), optTime(keyExpires)
	n.KeyStatus = keyActive
	if n.KeyExpiresAt != nil && !n.KeyExpiresAt.After(s.now()) {
		n.KeyStatus = keyExpired
	}
	n.prevKeyUntil, n.rotateRequestedAt = optTime(prevUntil), optTime(rotateReq)
	if err := json.Unmarshal([]byte(caps), &n.Capabilities); err != nil {
		return nil, err
	}
	if n.Capabilities == nil {
		n.Capabilities = []string{}
	}
	n.Routes = nodeRoutesJSON{Advertised: []string{}, Approved: []string{}, Primary: []string{}, LANIngress: []string{}, SiteID: n.siteID}
	if err := json.Unmarshal([]byte(discovered), &n.DiscoveredEndpoints); err != nil {
		return nil, err
	}
	if n.DiscoveredEndpoints == nil {
		n.DiscoveredEndpoints = []string{}
	}
	n.ProbeKey = optString(probeKey)
	if err := json.Unmarshal([]byte(tags), &n.Tags); err != nil {
		return nil, err
	}
	if n.Tags == nil {
		n.Tags = []string{}
	}
	if err := json.Unmarshal([]byte(endpoints), &n.Endpoints); err != nil {
		return nil, err
	}
	if n.Endpoints == nil {
		n.Endpoints = []string{}
	}
	if listenPort.Valid {
		p := int(listenPort.Int64)
		n.ListenPort = &p
	}
	n.ObservedIP = optString(observedIP)
	n.FQDN = n.Name + "." + s.domainOf(dnsDomain)
	n.Subject, n.AuthKeyID, n.AccessID = optString(subject), optString(ak), optString(acc)
	n.CreatedAt, n.LastSeenAt, n.ExpiresAt = fromMS(created), fromMS(lastSeen), optTime(expires)
	// M7 (inventory_glue.go, release_glue.go; I): neither touches the
	// database (scanNode runs inside transactions and row loops).
	n.UpdateAvailable = s.nodeUpdateAvailable(&n)
	n.ManagedBy = managedBy(&n)
	n.UpdateBlocked = s.updateBlocked(&n) // M8 (update_glue.go, R): no database either
	return &n, nil
}

func (s *Server) nodeByKey(ctx context.Context, hash []byte) (*nodeRow, error) {
	return s.scanNode(s.db.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.key_hash = ?`, hash))
}

// nodeByPrevKey finds the node whose previous node key (still in its
// rotation overlap at now) hashes to hash.
func (s *Server) nodeByPrevKey(ctx context.Context, hash []byte, now time.Time) (*nodeRow, error) {
	n, err := s.scanNode(s.db.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.prev_key_hash = ? AND n.prev_key_until > ?`,
		hash, ms(now)))
	if err == nil {
		n.viaPrevKey = true
	}
	return n, err
}

// nodeKeyRetired reports whether hash is a retired node key (kind node_key).
func (s *Server) nodeKeyRetired(ctx context.Context, hash []byte) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM retired_keys WHERE hash = ? AND kind = 'node_key'`, hash).Scan(&n)
	return n > 0, err
}

// ---- admin ----

func (s *Server) listNodes(r *http.Request, c *caller) (int, any, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	args := append([]any{net.pk, p.after}, s.liveArgs()...)
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT `+nodeCols+` WHERE n.network_pk = ? AND n.pk > ? AND `+liveNodes+` ORDER BY n.pk LIMIT ?`,
		append(args, p.limit+1)...)
	if err != nil {
		return 0, nil, err
	}
	var ns []*nodeRow
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			rows.Close()
			return 0, nil, err
		}
		ns = append(ns, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	// After closing rows: q must have no open rows (one SQLite connection).
	if err := s.fillNodeRoutes(r.Context(), s.db, ns...); err != nil {
		return 0, nil, err
	}
	var (
		items []nodeJSON
		pks   []int64
	)
	for _, n := range ns {
		items, pks = append(items, n.nodeJSON), append(pks, n.pk)
	}
	return http.StatusOK, makeList(items, pks, p), nil
}

func (s *Server) pathNode(r *http.Request, c *caller) (*nodeRow, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return nil, err
	}
	return s.refNode(r, s.db, net.pk)
}

// refNode is the live node {id} of network netPK, read in q. Every
// .../nodes/{id} route goes through it: {id} is a node id or, as in the
// CLI, a node name. Ids win: a ref starting with "node_" is looked up as
// an id only (names are DNS labels, without "_", so they never collide).
func (s *Server) refNode(r *http.Request, q querier, netPK int64) (*nodeRow, error) {
	ref, col := r.PathValue("id"), "n.name"
	if strings.HasPrefix(ref, "node_") {
		col = "n.id"
	}
	n, err := s.scanNode(q.QueryRowContext(r.Context(),
		`SELECT `+nodeCols+` WHERE n.network_pk = ? AND `+col+` = ? AND `+liveNodes,
		append([]any{netPK, ref}, s.liveArgs()...)...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("node")
	}
	return n, err
}

func (s *Server) getNode(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNode(r, c)
	if err != nil {
		return 0, nil, err
	}
	if err := s.fillNodeRoutes(r.Context(), s.db, n); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, n.nodeJSON, nil
}

func (s *Server) deleteNode(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNode(r, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, s.removeNode(r.Context(), n, ReasonDeleted)
}

// removeNode deletes n (a snapshot read before) and emits node.removed.
func (s *Server) removeNode(ctx context.Context, n *nodeRow, reason string) error {
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		before, err := plainBefore(ctx, tx, n)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE pk = ?`, n.pk)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k > 0 {
			ch.bump(n.networkPK)
			ch.emitNodeRemoved(n, reason)
			// M5: a router that leaves hands its prefixes over now.
			return s.routesNodesRemoved(ctx, tx, ch, before)
		}
		return nil
	})
}

// ---- registration ----

func (s *Server) register(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		PublicKey           string   `json:"public_key"`
		Name                string   `json:"name"`
		Ephemeral           bool     `json:"ephemeral"`
		TTL                 string   `json:"ttl"`
		ListenPort          *int     `json:"listen_port"`
		Endpoints           []string `json:"endpoints"`
		ProbeKey            *string  `json:"probe_key"`
		DiscoveredEndpoints []string `json:"discovered_endpoints"`
		// M5: what the agent supports and the subnet routes it advertises
		// (s.routesAdvertised validates them: 422 route_invalid).
		Capabilities     []string `json:"capabilities"`
		AdvertisedRoutes []string `json:"advertised_routes"`
		// M6: LAN prefixes (inside advertised_routes) whose machines may
		// open connections into the mesh (s.lanIngressAdvertised, A).
		LANIngress []string `json:"lan_ingress"`
		// M7: what the agent runs (s.inventorySeen, I) and, for a subnet
		// router, whether it masquerades its routes (s.snatRoutesSeen, A).
		AgentVersion *string `json:"agent_version"`
		OS           *string `json:"os"`
		SNATRoutes   *bool   `json:"snat_routes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if b, err := base64.StdEncoding.DecodeString(req.PublicKey); err != nil || len(b) != 32 {
		v.add("public_key", "must be a base64 WireGuard public key (32 bytes)")
	}
	if req.Name != "" && !dnsLabel.MatchString(req.Name) {
		v.add("name", "must be a lowercase DNS label")
	}
	if req.ListenPort != nil {
		validListenPort(&v, *req.ListenPort)
	}
	endpoints := normalizeEndpoints(&v, "endpoints", req.Endpoints)
	discovered := normalizeEndpoints(&v, "discovered_endpoints", req.DiscoveredEndpoints)
	var probe sql.NullString
	if req.ProbeKey != nil {
		probe = sql.NullString{String: normalizeProbeKey(&v, *req.ProbeKey, req.PublicKey), Valid: true}
	}
	var observed sql.NullString
	if ip := s.observedIP(r); ip != "" {
		observed = sql.NullString{String: ip, Valid: true}
	}
	var ttl time.Duration
	if req.TTL != "" {
		var err error
		if ttl, err = parseTTL(req.TTL); err != nil {
			v.add("ttl", "%v", err)
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}

	ctx := r.Context()
	var (
		out    *nodeRow
		secret string
	)
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// Re-read the key inside the transaction: single-use keys must not
		// be consumed twice by concurrent registrations.
		k, err := scanAuthKey(tx.QueryRowContext(ctx, `SELECT `+authKeyCols+` WHERE k.pk = ?`, c.authKey.pk))
		if err != nil {
			return err
		}
		now := fromMS(ms(s.now()))
		if st := k.status(now); st != "active" {
			return errf(http.StatusUnauthorized, "auth_key_invalid", "auth key is %s", st)
		}

		var expiry []time.Time
		if ttl > 0 {
			expiry = append(expiry, now.Add(ttl))
		}
		if k.nodeTTL.Valid {
			expiry = append(expiry, now.Add(time.Duration(k.nodeTTL.Int64)*time.Millisecond))
		}
		var subject sql.NullString
		name := req.Name
		if k.accessPK.Valid {
			var (
				subj    string
				expires int64
				revoked sql.NullInt64
			)
			err := tx.QueryRowContext(ctx, `SELECT subject, expires_at, revoked_at FROM access WHERE pk = ?`,
				k.accessPK.Int64).Scan(&subj, &expires, &revoked)
			if err != nil {
				return err
			}
			if revoked.Valid || expires <= ms(now) {
				return errf(http.StatusUnauthorized, "auth_key_invalid", "the access grant of this join key is no longer active")
			}
			subject = sql.NullString{String: subj, Valid: true}
			expiry = append(expiry, fromMS(expires))
			if name == "" {
				name = labelFrom(subj[strings.IndexByte(subj, ':')+1:])
			}
		}
		// Self-hosted login: a personal auth key (POST /v1/me/auth-keys)
		// enrolls a machine of its person.
		var owner sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT owner_user_pk FROM auth_keys WHERE pk = ?`, k.pk).Scan(&owner); err != nil {
			return err
		}
		var expiresAt *time.Time
		for _, t := range expiry {
			if expiresAt == nil || t.Before(*expiresAt) {
				expiresAt = &t
			}
		}

		out, secret, err = s.createNode(ctx, tx, ch, nodeParams{
			networkPK: k.networkPK, name: name, nameExplicit: req.Name != "", publicKey: req.PublicKey, tags: k.Tags, subject: subject,
			ephemeral: k.Ephemeral || req.Ephemeral, authKeyPK: sql.NullInt64{Int64: k.pk, Valid: true}, accessPK: k.accessPK,
			expiresAt: expiresAt, listenPort: req.ListenPort, endpoints: endpoints, discovered: discovered,
			observed: observed, probe: probe, capabilities: req.Capabilities, ownerUserPK: owner,
		})
		if err != nil {
			return err
		}
		if req.AdvertisedRoutes != nil {
			if err := s.routesAdvertised(ctx, tx, ch, out, req.AdvertisedRoutes); err != nil {
				return err
			}
		}
		if req.LANIngress != nil {
			if err := s.lanIngressAdvertised(ctx, tx, ch, out, req.LANIngress); err != nil {
				return err
			}
		}
		// M7: inventory (no bump, no event, Q24) and the router's SNAT
		// mode (a change bumps the network: maps depend on it).
		if err := s.inventorySeen(ctx, tx, out, inventoryReport{AgentVersion: req.AgentVersion, OS: req.OS}); err != nil {
			return err
		}
		if req.SNATRoutes != nil {
			if err := s.snatRoutesSeen(ctx, tx, ch, out, req.SNATRoutes); err != nil {
				return err
			}
		}
		// H2 (M5): consume a single-use key only if nobody did meanwhile
		// (belt and braces: SERIALIZABLE already makes the loser retry).
		res, err := tx.ExecContext(ctx, `UPDATE auth_keys SET uses = uses + 1, last_used_at = ? WHERE pk = ? AND (reusable = 1 OR uses = 0)`, ms(now), k.pk)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(http.StatusUnauthorized, "auth_key_invalid", "auth key is used")
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, struct {
		Node    nodeJSON `json:"node"`
		NodeKey string   `json:"node_key"`
	}{out.nodeJSON, secret}, nil
}

// inventoryReport is what an agent says it runs (M7, register and PATCH
// /v1/self): nil = not in this request (the stored value stays).
type inventoryReport struct {
	AgentVersion *string
	OS           *string
}

// nodeParams is a node to create: what register (auth key or join key) and
// the SSO enrolment (stream S) know about it.
type nodeParams struct {
	networkPK             int64
	name                  string // wanted name ("" = "node"); made unique
	nameExplicit          bool   // the caller asked for name: an alias with it is 409, not skipped
	publicKey             string // base64, validated
	tags                  []string
	subject               sql.NullString // join-key identity
	ephemeral             bool
	authKeyPK, accessPK   sql.NullInt64
	ownerUserPK           sql.NullInt64 // M4: the SSO user who enrolled it
	expiresAt             *time.Time    // node TTL (nil = none)
	listenPort            *int
	endpoints, discovered []string
	observed, probe       sql.NullString
	capabilities          []string // M5: raw; normCapabilities keeps the known ones
}

// createNode inserts a node in tx: refuses a public key retired in the
// network (409 key_reused) or already registered (409 conflict), picks a
// unique name and a free IP, stamps its key expiry (s.keyExpiresAt: people's
// SSO nodes get the network's human_key_expiry), bumps the map and emits
// node.registered. It returns the node and its new node key (rln_).
func (s *Server) createNode(ctx context.Context, tx *sql.Tx, ch *txState, p nodeParams) (*nodeRow, string, error) {
	now := fromMS(ms(s.now()))
	net, err := scanNetwork(tx.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE pk = ?`, p.networkPK))
	if err != nil {
		return nil, "", err
	}
	if retired, err := s.keyRetired(ctx, tx, p.networkPK, p.publicKey); err != nil {
		return nil, "", err
	} else if retired {
		return nil, "", errf(http.StatusConflict, "key_reused", "this public key was retired by a key rotation in this network")
	}
	var taken int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND public_key = ?`,
		p.networkPK, p.publicKey).Scan(&taken); err != nil {
		return nil, "", err
	}
	if taken > 0 {
		return nil, "", errf(http.StatusConflict, "conflict", "public_key is already registered in this network")
	}
	name := p.name
	if name == "" {
		name = "node"
	}
	// PROTOCOL-M4 1.1: an explicit name equal to a DNS alias is refused; a
	// name the server picks skips aliases (uniqueName).
	if p.nameExplicit {
		if alias, err := s.nameTaken(ctx, tx, p.networkPK, name); err != nil {
			return nil, "", err
		} else if alias {
			return nil, "", errf(http.StatusConflict, "name_taken", "%q is a DNS alias or an ACL host in this network", name)
		}
	}
	if name, err = s.uniqueName(ctx, tx, p.networkPK, name, ms(now)); err != nil {
		return nil, "", err
	}
	ip, err := allocateIP(ctx, tx, p.networkPK)
	if err != nil {
		return nil, "", err
	}
	// M6 (ipv6_glue.go, V): the node's IPv6 mesh address (its network's /64
	// plus ip; NULL while the network has IPv6 off).
	ip6, err := s.allocateIP6(ctx, tx, p.networkPK, ip)
	if err != nil {
		return nil, "", err
	}
	keyExpires := s.keyExpiresAt(net, now, p.ownerUserPK.Valid)

	secret, hash := newSecret("rln")
	tags, _ := json.Marshal(p.tags)
	if p.tags == nil {
		tags = []byte("[]")
	}
	eps, _ := json.Marshal(nonNil(p.endpoints))
	disc, _ := json.Marshal(nonNil(p.discovered))
	caps, _ := json.Marshal(normCapabilities(p.capabilities))
	var pk int64
	err = tx.QueryRowContext(ctx, `INSERT INTO nodes
		(id, network_pk, name, ip, public_key, key_hash, tags, subject, ephemeral, auth_key_pk, access_pk,
		 created_at, last_seen_at, expires_at, listen_port, endpoints, observed_ip, probe_key, discovered_endpoints,
		 owner_user_pk, key_expires_at, capabilities, ip6)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING pk`,
		newID("node"), p.networkPK, name, ip, p.publicKey, hash, string(tags), p.subject,
		p.ephemeral, p.authKeyPK, p.accessPK, ms(now), ms(now), nullMS(p.expiresAt),
		p.listenPort, string(eps), p.observed, p.probe, string(disc), p.ownerUserPK, nullMS(keyExpires),
		string(caps), ip6).Scan(&pk)
	if s.insertRace(err) {
		// M5: a concurrent registration took the name or the IP between
		// our checks and the insert (PostgreSQL): run it again; the checks
		// then see the winner.
		return nil, "", errRetryTx
	}
	if err != nil {
		return nil, "", err
	}
	out, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, pk))
	if err != nil {
		return nil, "", err
	}
	ch.bump(p.networkPK)
	ch.emit(&out.NetworkID, EventNodeRegistered, out.nodeJSON)
	return out, secret, nil
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// labelFrom turns an identity name ("Deploy_Bot@x") into a DNS label.
func labelFrom(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 55 {
		out = strings.TrimRight(out[:55], "-")
	}
	return out
}

// nameReferenced reports whether an active grant names node:<name> as its
// subject or target. Such a name is reserved even when no node holds it
// (its node was deleted): giving it to another node would hand that node
// the grant.
func nameReferenced(ctx context.Context, tx *sql.Tx, network int64, name string, now int64) (bool, error) {
	ref := "node:" + name
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM access WHERE network_pk = ? AND revoked_at IS NULL
		AND expires_at > ? AND (subject = ? OR target = ?)`, network, now, ref, ref).Scan(&n)
	return n > 0, err
}

// uniqueName returns name, or name-2, name-3... if it is taken by a node,
// reserved by an active grant (nameReferenced) or a DNS alias (M4,
// s.nameTaken).
func (s *Server) uniqueName(ctx context.Context, tx *sql.Tx, network int64, name string, now int64) (string, error) {
	for i := 1; i <= 1000; i++ {
		cand := name
		if i > 1 {
			suffix := "-" + strconv.Itoa(i)
			cand = name[:min(len(name), 63-len(suffix))] + suffix
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND name = ?`,
			network, cand).Scan(&n); err != nil {
			return "", err
		}
		if n > 0 {
			continue
		}
		if alias, err := s.nameTaken(ctx, tx, network, cand); err != nil {
			return "", err
		} else if alias {
			continue
		}
		ref, err := nameReferenced(ctx, tx, network, cand, now)
		if err != nil {
			return "", err
		}
		if !ref {
			return cand, nil
		}
	}
	return "", errf(http.StatusConflict, "conflict", "no free name based on %q", name)
}

var meshPrefix = netip.MustParsePrefix(meshCIDR)

// allocateIP picks a random free address in 100.64.0.0/10. Random rather
// than sequential so a freed address is unlikely to be reused soon, which
// keeps stale peer entries from pointing at a different node.
func allocateIP(ctx context.Context, tx *sql.Tx, network int64) (string, error) {
	base := binary.BigEndian.Uint32(meshPrefix.Addr().AsSlice())
	size := uint32(1) << (32 - meshPrefix.Bits())
	for range 64 {
		var b [4]byte
		_, _ = rand.Read(b[:])
		off := binary.BigEndian.Uint32(b[:]) % size
		if off == 0 || off == size-1 {
			continue
		}
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], base+off)
		ip := netip.AddrFrom4(a).String()
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND ip = ?`,
			network, ip).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			return ip, nil
		}
	}
	return "", fmt.Errorf("could not allocate an IP in %s", meshCIDR)
}

// ---- self ----

// touchEvery: last_seen_at is written at most this often per node. Every
// change wakes every node, and their writes would make the next change lose
// its conflicts until it gives up (503 db_busy).
const touchEvery = 2 * time.Second

// touch records that n is alive. Nothing else depends on this write, so on
// PostgreSQL it runs READ COMMITTED: it must not conflict with the
// SERIALIZABLE transactions that read the nodes. An error is ignored: the
// next heartbeat writes it.
func (s *Server) touch(ctx context.Context, n *nodeRow) {
	const q = `UPDATE nodes SET last_seen_at = ? WHERE pk = ? AND last_seen_at <= ?`
	now := s.now()
	args := []any{ms(now), n.pk, ms(now.Add(-touchEvery))}
	if s.dialect != dialectPostgres {
		_, _ = s.db.ExecContext(ctx, q, args...)
		return
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, q, args...); err == nil {
		_ = tx.Commit()
	}
}

func (s *Server) getSelf(r *http.Request, c *caller) (int, any, error) {
	s.touch(r.Context(), c.node)
	if err := s.observe(r, c.node); err != nil {
		return 0, nil, err
	}
	n, err := s.scanNode(s.db.QueryRowContext(r.Context(), `SELECT `+nodeCols+` WHERE n.pk = ?`, c.node.pk))
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, errUnauthorized
	}
	if err != nil {
		return 0, nil, err
	}
	if err := s.fillNodeRoutes(r.Context(), s.db, n); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, n.nodeJSON, nil
}

func (s *Server) leave(r *http.Request, c *caller) (int, any, error) {
	return http.StatusNoContent, nil, s.removeNode(r.Context(), c.node, ReasonLeft)
}

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

func (m *netMapJSON) setHeaders(h http.Header) { h.Set("ETag", etag(m.Version)) }

type notModified int64

func (n notModified) setHeaders(h http.Header) { h.Set("ETag", etag(int64(n))) }
func (notModified) empty()                     {}

type netMapJSON struct {
	Version      int64            `json:"version"`
	Network      networkJSON      `json:"network"`
	Policy       string           `json:"policy"`
	NextChangeAt *time.Time       `json:"next_change_at"`
	Self         peerJSON         `json:"self"`
	Peers        []netmapPeerJSON `json:"peers"`
	Relays       []relayJSON      `json:"relays"`
	// M4: the resolver zone (nil = the agent runs no DNS) and this node's
	// key state.
	DNS *netmapDNSJSON `json:"dns"`
	Key netmapKeyJSON  `json:"key"`
	// M5.1: set while this node is disabled (no peers, no routes, only
	// its own DNS names); absent otherwise, so older agents see the M5
	// map unchanged and a disabled node's map just has no peers.
	Disabled *nodeDisabledJSON `json:"disabled,omitempty"`
	// M8 ("self_update", "via6"); absent for the others.
	Update *netmapUpdateJSON `json:"update,omitempty"`
	Via    *netmapViaJSON    `json:"via,omitempty"`
	// via64 is the installation's via /64, for stripForCaps to tell a dst
	// of another site from a plain IPv6 one (buildNetMap).
	via64 netip.Prefix
}

// netmapDNSJSON is NetMap.dns: what the node's resolver answers, computed
// here from what the node may see (stream D, s.netmapDNS).
type netmapDNSJSON struct {
	Suffix  string          `json:"suffix"`
	Domains []string        `json:"domains"`
	Records []dnsRecordJSON `json:"records"`
	// Search (M5, Q10): the search domains the agent configures ([suffix]
	// when the network turned short names on); absent = none, so M4
	// agents get the M4 map.
	Search []string `json:"search,omitempty"`
	// M6 ("dns_forward" capability, stream D): split DNS domains this node
	// forwards to routers, and what it resolves as a router.
	Forward []dnsForwardJSON  `json:"forward,omitempty"`
	Serve   []dnsUpstreamJSON `json:"serve,omitempty"`
	// M8 ("via6"): the 4via6 names this node may resolve (sites: those of
	// its via_routes).
	Via *dnsViaJSON `json:"via,omitempty"`
}

// dnsViaJSON is NetMapDns.via (M8): the via /64 and the suffix of
// "<a>-<b>-<c>-<d>-via-<site>.<suffix>".
type dnsViaJSON struct {
	Prefix string `json:"prefix"`
	Suffix string `json:"suffix"`
}

// netmapViaJSON is NetMap.via (M8): self is a router with a site and
// translates Route (the site's /96 of Prefix, the via /64).
type netmapViaJSON struct {
	Prefix string `json:"prefix"`
	Site   int64  `json:"site"`
	Route  string `json:"route"`
}

// netmapUpdateJSON is NetMap.update (M8): the release this agent must move
// to. URL is relative to the control (GET /v1/self/update/binary);
// Manifest and Sig are manifest.json and manifest.json.sig, byte for byte
// (base64): the agent verifies them with its own keys and takes size and
// sha256 from them, never from here.
//
// Order identifies the order: another one is a new order, even of the same
// version. The agent's reports carry it (updateReport.Order).
type netmapUpdateJSON struct {
	Order    string `json:"order"`
	Version  string `json:"version"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	URL      string `json:"url"`
	Manifest []byte `json:"manifest"`
	Sig      []byte `json:"sig"`
	// Downgrade: an admin asked for this older version by name.
	Downgrade bool `json:"downgrade,omitempty"`
}

// dnsForwardJSON is an item of NetMapDns.forward (M6).
type dnsForwardJSON struct {
	Domain string   `json:"domain"`
	Via    []string `json:"via"`
}

// dnsUpstreamJSON is a DnsUpstream (M6): DnsConfig.upstreams and
// NetMapDns.serve.
type dnsUpstreamJSON struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

// dnsRecordJSON is a DnsRecord: Type A, CNAME or PTR (M6: AAAA, only for
// nodes with "ipv6").
type dnsRecordJSON struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// netmapKeyJSON is NetMap.key (stream K, s.netmapKey).
type netmapKeyJSON struct {
	Rotate    bool       `json:"rotate"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Server) netmap(r *http.Request, c *caller) (int, any, error) {
	q := r.URL.Query()
	var (
		since    int64
		hasSince bool
		wait     = 30 * time.Second
	)
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0, nil, errf(http.StatusBadRequest, "invalid_request", "since must be a non-negative integer")
		}
		since, hasSince = n, true
	}
	if v := q.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 60 {
			return 0, nil, errf(http.StatusBadRequest, "invalid_request", "wait must be between 0 and 60 seconds")
		}
		wait = time.Duration(n) * time.Second
	}

	ctx := r.Context()
	if err := s.observe(r, c.node); err != nil {
		return 0, nil, err
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		// Take the wake channel before reading the version so a change
		// committed in between is not missed.
		woken := s.notify.wait(c.node.networkPK)
		s.touch(ctx, c.node)
		m, err := s.buildNetMap(ctx, c.node.pk)
		if err != nil {
			return 0, nil, err
		}
		if m == nil { // the node was removed while we waited
			return 0, nil, errUnauthorized
		}
		if !hasSince || m.Version != since {
			return http.StatusOK, m, nil
		}
		select {
		case <-woken:
		case <-timer.C:
			return http.StatusNotModified, notModified(since), nil
		case <-ctx.Done():
			return http.StatusNotModified, notModified(since), nil
		}
	}
}

// buildNetMap returns the map for node pk, or nil if the node is gone.
func (s *Server) buildNetMap(ctx context.Context, pk int64) (*netMapJSON, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	live := s.liveArgs()
	self, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ? AND `+liveNodes,
		append([]any{pk}, live...)...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m := &netMapJSON{Self: self.peerJSON, Peers: []netmapPeerJSON{}, Relays: s.relaysJSON()}
	net, err := scanNetwork(tx.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE pk = ?`, self.networkPK))
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT version FROM networks WHERE pk = ?`, self.networkPK).Scan(&m.Version); err != nil {
		return nil, err
	}
	m.Network = s.networkJSON(net)
	m.Network.AutoUpdate = "" // M8: not for agents (an M7 one gets its map)
	m.Policy = net.Policy

	m.Key = s.netmapKey(self, net)
	if self.Disabled != nil {
		// M5.1: a disabled node is out of the network: no peers, no
		// routes, no names of others; its key machinery keeps running.
		m.Disabled = self.Disabled
		if m.DNS, err = s.netmapDNS(ctx, tx, net, self, nil); err != nil {
			return nil, err
		}
		// M8: a disabled node still gets its update.
		if err := s.updateForMap(ctx, tx, self, m); err != nil {
			return nil, err
		}
		s.stripForCaps(self, m)
		return m, nil
	}
	in, err := s.sharedPolicyInput(ctx, tx, self.networkPK)
	if err != nil {
		return nil, err
	}
	views, next := in.compute(self, s.now())
	m.NextChangeAt = next
	for _, v := range views {
		p := in.byID[v.PeerID]
		routes := prefixStrings(v.Routes)
		m.Peers = append(m.Peers, netmapPeerJSON{
			peerJSON:    p.peerJSON,
			Endpoints:   peerEndpoints(&p.nodeJSON),
			DirectFirst: directFirst(&p.nodeJSON),
			ProbeKey:    p.ProbeKey,
			AllowedIPs:  append([]string{p.IP + "/32"}, routes...),
			AllowedIn:   rulesJSON(v.In, in.via64),
			AllowedOut:  rulesJSON(v.Out, in.via64),
			Routes:      routes,
			ExitNode:    v.ExitNode,
			ExitNodeV6:  v.ExitNodeV6,
			// M7: never in allowed_ips (the agent adds them, PROTOCOL-M7).
			ReturnRoutes: prefixStrings(v.ReturnRoutes),
			SiteRoutes:   prefixStrings(v.SiteRoutes),
			ViaRoutes:    viaRoutes(in.via64, v.ViaRoutes), // M8
		})
	}
	// M5 (routes_glue.go): anything about routes Compute does not decide.
	if err := s.netmapRoutes(ctx, tx, self, views, m); err != nil {
		return nil, err
	}
	// M6: IPv6 addresses (ipv6_glue.go, V) and LAN ingress (lan_glue.go,
	// A), on the full map; stripForCaps takes away what self cannot read.
	if err := s.netmapIPv6(ctx, tx, net, self, in, views, m); err != nil {
		return nil, err
	}
	if err := s.netmapLANIngress(ctx, tx, self, in, views, m); err != nil {
		return nil, err
	}
	if m.DNS, err = s.netmapDNS(ctx, tx, net, self, m.Peers); err != nil {
		return nil, err
	}
	// M6 (dns_glue.go, D): split DNS forward/serve and exit DNS, from
	// policy.ComputeDNS.
	if err := s.netmapDNSForward(ctx, tx, net, self, in, views, m); err != nil {
		return nil, err
	}
	// M7 (site_glue.go, A): site-to-site and source IP, on the full map
	// (keep_src, return_routes and site_routes come from Compute).
	if err := s.netmapSite(ctx, tx, self, in, views, m); err != nil {
		return nil, err
	}
	// M8: NetMap.via and dns.via (via_glue.go, A), and NetMap.update
	// (update_glue.go, R).
	m.via64 = in.via64
	if err := s.viaForMap(ctx, tx, self, in, views, m); err != nil {
		return nil, err
	}
	if err := s.updateForMap(ctx, tx, self, m); err != nil {
		return nil, err
	}
	s.stripForCaps(self, m)
	return m, nil
}

// stripForCaps makes m what self's agent can read (PROTOCOL-M6
// "Capacidades", Q13): without "lan_ingress" no rule with src_lan; without
// "ipv6" no ip6, IPv6 allowed IP, route, rule dst, exit_node_v6,
// Network.ipv6 nor AAAA/ip6.arpa record; without "dns_forward" no
// dns.forward/serve nor dns_forwarder; without "routes" the M4 peers
// (m4Peers). A node with exactly the M5.1 capabilities gets the M5.1 map
// byte for byte (TestM6ContractM51Map). Frozen in M6 F0.
//
// M7 (PROTOCOL-M7 "Capacidad lan_src", frozen in M7 F0): without
// "lan_src" no keep_src, return_routes nor site_routes, no allowed_in rule
// with src_lan (a source behind the peer keeping its real address) and no
// rule with src_lan and dst together (site-to-site). A node with exactly
// the M6 capabilities gets the M6 map byte for byte (TestM7ContractM6Map).
//
// M8 (PROTOCOL-M8 "Capacidades", frozen in M8 F0): without "self_update" no
// NetMap.update; without "via6" (or "ipv6") no NetMap.via, dns.via,
// via_routes nor rule dst inside the via /64; without "lan_src6" no IPv6
// in src_lan, return_routes nor site_routes, and the same without "ipv6"
// (an M7 agent refuses a whole map with one, H20-H21). A rule left without
// its src_lan or dst goes away: it would mean something wider. A node with
// exactly the M7 capabilities gets the M7 map byte for byte
// (TestM8ContractM7Map).
func (s *Server) stripForCaps(self *nodeRow, m *netMapJSON) {
	if !self.hasCap(capSelfUpdate) {
		m.Update = nil
	}
	if !self.hasCap(capVia6) || !self.hasCap(capIPv6) {
		m.Via = nil
		if m.DNS != nil {
			m.DNS.Via = nil
		}
		notVia := func(ps []string) []string {
			return dropPrefixes(ps, func(p netip.Prefix) bool { return m.via64.IsValid() && m.via64.Overlaps(p) })
		}
		for i := range m.Peers {
			p := &m.Peers[i]
			p.ViaRoutes = nil
			for _, rs := range []*[]ruleJSON{&p.AllowedIn, &p.AllowedOut} {
				for i := range *rs {
					(*rs)[i].Dst = notVia((*rs)[i].Dst)
				}
				*rs = dropRules(*rs, emptiedRule)
			}
		}
	}
	if !self.hasCap(capLANSrc6) || !self.hasCap(capIPv6) {
		for i := range m.Peers {
			p := &m.Peers[i]
			p.ReturnRoutes, p.SiteRoutes = only4(p.ReturnRoutes), only4(p.SiteRoutes)
			for _, rs := range []*[]ruleJSON{&p.AllowedIn, &p.AllowedOut} {
				for i := range *rs {
					(*rs)[i].SrcLAN = only4((*rs)[i].SrcLAN)
				}
				*rs = dropRules(*rs, emptiedRule)
			}
		}
	}
	if !self.hasCap(capLANSrc) {
		for i := range m.Peers {
			p := &m.Peers[i]
			p.ReturnRoutes, p.SiteRoutes = nil, nil
			p.AllowedIn = dropRules(p.AllowedIn, func(r ruleJSON) bool { return len(r.SrcLAN) > 0 || r.KeepSrc })
			p.AllowedOut = dropRules(p.AllowedOut, func(r ruleJSON) bool { return len(r.SrcLAN) > 0 && len(r.Dst) > 0 })
			for _, rs := range [][]ruleJSON{p.AllowedIn, p.AllowedOut} {
				for i := range rs {
					rs[i].KeepSrc = false
				}
			}
		}
	}
	if !self.hasCap(capLANIngress) {
		for i := range m.Peers {
			p := &m.Peers[i]
			p.AllowedIn = dropRules(p.AllowedIn, func(r ruleJSON) bool { return len(r.SrcLAN) > 0 })
			p.AllowedOut = dropRules(p.AllowedOut, func(r ruleJSON) bool { return len(r.SrcLAN) > 0 })
		}
	}
	if !self.hasCap(capIPv6) {
		m.Network.IPv6 = nil
		m.Self.IP6 = nil
		for i := range m.Peers {
			p := &m.Peers[i]
			p.IP6, p.ExitNodeV6 = nil, false
			p.AllowedIPs = only4(p.AllowedIPs)
			p.Routes = only4(p.Routes)
			for _, rs := range []*[]ruleJSON{&p.AllowedIn, &p.AllowedOut} {
				for i := range *rs {
					if r := &(*rs)[i]; len(r.Dst) > 0 {
						r.Dst = only4(r.Dst)
					}
				}
				// A rule whose dst was only IPv6 prefixes says nothing
				// to this agent (and without dst it would mean "self").
				*rs = dropRules(*rs, func(r ruleJSON) bool { return r.Dst != nil && len(r.Dst) == 0 })
			}
		}
		if m.DNS != nil {
			m.DNS.Records = dropRecords(m.DNS.Records, func(r dnsRecordJSON) bool {
				return r.Type == "AAAA" || (r.Type == "PTR" && strings.HasSuffix(r.Name, ".ip6.arpa"))
			})
		}
	}
	if !self.hasCap(capDNSForward) {
		for i := range m.Peers {
			m.Peers[i].DNSForwarder = false
		}
		if m.DNS != nil {
			m.DNS.Forward, m.DNS.Serve = nil, nil
		}
	}
	if !self.hasCap(capRoutes) {
		m4Peers(m.Peers)
	}
}

// emptiedRule: a strip took every dst or src_lan of r (empty, not nil).
func emptiedRule(r ruleJSON) bool {
	return (r.Dst != nil && len(r.Dst) == 0) || (r.SrcLAN != nil && len(r.SrcLAN) == 0)
}

// dropRules returns rs without the rules drop matches: rs itself when none
// does (so an untouched map is byte for byte the same), [] rather than nil.
func dropRules(rs []ruleJSON, drop func(ruleJSON) bool) []ruleJSON {
	if !slices.ContainsFunc(rs, drop) {
		return rs
	}
	out := []ruleJSON{}
	for _, r := range rs {
		if !drop(r) {
			out = append(out, r)
		}
	}
	return out
}

// dropRecords is dropRules for DNS records.
func dropRecords(rs []dnsRecordJSON, drop func(dnsRecordJSON) bool) []dnsRecordJSON {
	if !slices.ContainsFunc(rs, drop) {
		return rs
	}
	out := []dnsRecordJSON{}
	for _, r := range rs {
		if !drop(r) {
			out = append(out, r)
		}
	}
	return out
}

// only4 keeps the IPv4 prefixes of ps: ps itself when they all are, an
// empty non-nil slice when none of several is, nil for nil.
func only4(ps []string) []string {
	return dropPrefixes(ps, func(p netip.Prefix) bool { return !p.Addr().Is4() })
}

// dropPrefixes is ps without the prefixes drop matches (and what is not a
// prefix): ps itself when there is none, an empty non-nil slice when none
// of several stays, nil for nil.
func dropPrefixes(ps []string, drop func(netip.Prefix) bool) []string {
	gone := func(s string) bool {
		p, err := netip.ParsePrefix(s)
		return err != nil || drop(p)
	}
	if !slices.ContainsFunc(ps, gone) {
		return ps
	}
	out := []string{}
	for _, s := range ps {
		if !gone(s) {
			out = append(out, s)
		}
	}
	return out
}

// m4Peers makes the peers of a node without the "routes" capability exactly
// what an M4 control would send (PROTOCOL-M5 "Compatibility", Q16, H17):
// allowed_ips only the peer's mesh /32, no routes or exit_node, and no rule
// with dst or internet (an M4 agent would read such a rule as "to me").
// The contract test is TestM5ContractNoRoutesCapability.
func m4Peers(peers []netmapPeerJSON) {
	for i := range peers {
		p := &peers[i]
		p.AllowedIPs = []string{p.IP + "/32"}
		p.Routes, p.ExitNode = nil, false
		p.AllowedIn = m4Rules(p.AllowedIn)
		p.AllowedOut = m4Rules(p.AllowedOut)
	}
}

func m4Rules(rs []ruleJSON) []ruleJSON {
	out := rs[:0:0]
	for _, r := range rs {
		if len(r.Dst) == 0 && !r.Internet {
			out = append(out, r)
		}
	}
	if out == nil {
		out = []ruleJSON{}
	}
	return out
}

// prefixStrings renders prefixes (nil for none).
func prefixStrings(ps []netip.Prefix) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}
