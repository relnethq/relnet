package controlclient

import (
	"encoding/json"
	"time"
)

// Types mirror the schemas of api/openapi.yaml (0.4.0) field by field, so the
// contract tests can decode server responses with DisallowUnknownFields and
// catch drift. Client.Do itself decodes tolerantly (json.Unmarshal ignores
// unknown fields): an older client keeps working against a newer server.
// The server is strict, so a newer client may get 400 from an older server
// on requests with new fields: upgrade the control server first.
// Frozen in M2 F0, extended in M3 F0, M4 F0, M5 F0 and M6 F0 (0.8.0; the M6
// types and methods are in m6.go).

type Network struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CIDR      string    `json:"cidr"`
	DNSSuffix string    `json:"dns_suffix"`
	Policy    string    `json:"policy"` // "open" | "grants"
	CreatedAt time.Time `json:"created_at"`
	// M4: key rotation cadence and key expiry (durations like "90d";
	// nil = off).
	KeyRotation    *string `json:"key_rotation"`
	KeyExpiry      *string `json:"key_expiry"`
	HumanKeyExpiry *string `json:"human_key_expiry"`
	// M6: IPv6 inside the mesh (nil from servers older than 0.8.0).
	IPv6 *NetworkIPv6 `json:"ipv6,omitempty"`
	// M8: "off" | "notify" | "auto" ("" from older servers; never in a
	// network map).
	AutoUpdate string `json:"auto_update,omitempty"`
}

type NetworkCreate struct {
	Name   string `json:"name"`
	Policy string `json:"policy,omitempty"`
}

// NetworkUpdate is a JSON merge patch of a network: empty Policy and unset
// Nullable fields are not sent; Null[string]() clears a duration.
type NetworkUpdate struct {
	Policy         string           `json:"policy,omitempty"`
	KeyRotation    Nullable[string] `json:"key_rotation,omitzero"`
	KeyExpiry      Nullable[string] `json:"key_expiry,omitzero"`
	HumanKeyExpiry Nullable[string] `json:"human_key_expiry,omitzero"`
	// M6 (server-scoped tokens): nil = unchanged.
	IPv6 *bool `json:"ipv6,omitempty"`
	// M8: "" = unchanged.
	AutoUpdate string `json:"auto_update,omitempty"`
}

// Nullable is a merge-patch field: the zero value is absent (not sent),
// Some(v) sends v and Null sends null.
type Nullable[T any] struct {
	Set, Null bool
	V         T
}

func Some[T any](v T) Nullable[T] { return Nullable[T]{Set: true, V: v} }
func Null[T any]() Nullable[T]    { return Nullable[T]{Set: true, Null: true} }

func (n Nullable[T]) IsZero() bool { return !n.Set }

func (n Nullable[T]) MarshalJSON() ([]byte, error) {
	if !n.Set || n.Null {
		return []byte("null"), nil
	}
	return json.Marshal(n.V)
}

type AuthKeyCreate struct {
	Description string   `json:"description,omitempty"`
	Reusable    bool     `json:"reusable,omitempty"`
	Ephemeral   bool     `json:"ephemeral,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	TTL         string   `json:"ttl,omitempty"`
	NodeTTL     string   `json:"node_ttl,omitempty"`
}

type AuthKey struct {
	ID          string     `json:"id"`
	NetworkID   string     `json:"network_id"`
	Description string     `json:"description"`
	Reusable    bool       `json:"reusable"`
	Ephemeral   bool       `json:"ephemeral"`
	Tags        []string   `json:"tags"`
	NodeTTL     *string    `json:"node_ttl"`
	Uses        int        `json:"uses"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	Key         string     `json:"key,omitempty"`
	// M7: user:<email> | token:<id> of whoever created (or rotated) it;
	// nil for keys from before M7.
	CreatedBy *string `json:"created_by"`
	// Last registration with it; nil = never (or an older control).
	LastUsedAt *time.Time `json:"last_used_at"`
}

// Peer is the Peer schema.
type Peer struct {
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
	// M4: "user:<email>" of the person who enrolled it by SSO.
	Owner *string `json:"owner"`
	// M6: the mesh IPv6 address (nil = none, or the network or a side
	// lacks IPv6).
	IP6 *string `json:"ip6,omitempty"`
}

type Node struct {
	Peer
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
	// M4: key rotation and expiry. KeyStatus is "active" or "expired".
	KeyRotatedAt *time.Time `json:"key_rotated_at"`
	KeyExpiresAt *time.Time `json:"key_expires_at"`
	KeyStatus    string     `json:"key_status"`
	// M5: what the agent supports ("routes") and its subnet routes.
	Capabilities []string   `json:"capabilities"`
	Routes       NodeRoutes `json:"routes"`
	// M5.1: set while the node is disabled (out of every map).
	Disabled *NodeDisabled `json:"disabled"`
	// M7: what the agent says it runs (nil = not reported), whether a
	// newer release exists and who manages the node (user:<email> |
	// token:<id>; nil = unknown). Always encoded, as the API sends them
	// (relnet nodes get -json: null = not reported, false = not marked).
	AgentVersion    *string `json:"agent_version"`
	OS              *string `json:"os"`
	UpdateAvailable bool    `json:"update_available"`
	ManagedBy       *string `json:"managed_by"`
	// M8: the agent update ordered (or the last one) and why this agent
	// cannot be updated from the control (nil = it can): no_supervisor |
	// no_capability | no_asset.
	Update        NodeUpdateStatus `json:"update"`
	UpdateBlocked *string          `json:"update_blocked"`
}

// NodeRoutes are a node's subnet routes (M5): canonical IPv4 prefixes,
// "0.0.0.0/0" = exit node. Primary are the approved ones it serves now.
type NodeRoutes struct {
	Advertised []string `json:"advertised"`
	Approved   []string `json:"approved"`
	Primary    []string `json:"primary"`
	// M6: advertised prefixes whose LAN hosts may open connections to the
	// mesh through this router (-lan-ingress).
	LANIngress []string `json:"lan_ingress,omitempty"`
	// M7: whether the router masquerades what it forwards to and from its
	// routes (nil = not reported or not a router).
	SNAT *bool `json:"snat,omitempty"`
	// M8: the router's site (4via6), set by an admin (nil = none).
	SiteID *uint32 `json:"site_id,omitempty"`
}

type RegisterRequest struct {
	PublicKey           string   `json:"public_key"`
	Name                string   `json:"name,omitempty"`
	Ephemeral           bool     `json:"ephemeral,omitempty"`
	TTL                 string   `json:"ttl,omitempty"`
	ListenPort          int      `json:"listen_port,omitempty"`
	Endpoints           []string `json:"endpoints,omitempty"`
	ProbeKey            string   `json:"probe_key,omitempty"`
	DiscoveredEndpoints []string `json:"discovered_endpoints,omitempty"`
	// M5.
	Capabilities     []string `json:"capabilities,omitempty"`
	AdvertisedRoutes []string `json:"advertised_routes,omitempty"`
	// M6: LAN ingress prefixes (inside AdvertisedRoutes).
	LANIngress []string `json:"lan_ingress,omitempty"`
	// M7: what the agent runs and, for a subnet router, whether it
	// masquerades its routes (nil = not sent; an M6 control refuses
	// unknown fields: the agent retries without them).
	AgentVersion string `json:"agent_version,omitempty"`
	OS           string `json:"os,omitempty"`
	SNATRoutes   *bool  `json:"snat_routes,omitempty"`
}

type RegisterResponse struct {
	Node    Node   `json:"node"`
	NodeKey string `json:"node_key"`
}

// SelfUpdate is a JSON merge patch of the calling node: nil fields are not
// sent (left unchanged); a non-nil empty Endpoints or DiscoveredEndpoints
// clears that list.
type SelfUpdate struct {
	ListenPort          *int     `json:"listen_port,omitzero"`
	Endpoints           []string `json:"endpoints,omitzero"`
	ProbeKey            *string  `json:"probe_key,omitzero"`
	DiscoveredEndpoints []string `json:"discovered_endpoints,omitzero"`
	// M5. AdvertisedRoutes: a non-nil empty slice withdraws every route.
	Capabilities     []string `json:"capabilities,omitzero"`
	AdvertisedRoutes []string `json:"advertised_routes,omitzero"`
	// M6: a non-nil empty slice withdraws LAN ingress.
	LANIngress []string `json:"lan_ingress,omitzero"`
	// M7: what the agent runs and whether this router masquerades its
	// routes (zero = not sent).
	AgentVersion string `json:"agent_version,omitzero"`
	OS           string `json:"os,omitzero"`
	SNATRoutes   *bool  `json:"snat_routes,omitzero"`
	// M8 ("self_update" agents): how the update of NetMap.Update goes.
	UpdateStatus *UpdateReport `json:"update_status,omitzero"`
}

// Rule is what a peer may send to (allowed_in) or receive from (allowed_out)
// self: every TCP/UDP port if All, else Ports.
//
// Source is "mesh", "access" or "acl" (M4): tell rules apart by Source,
// never by AccessID == nil. ACL rules have ACLRule ("v7:ci-db") and no
// AccessID.
type Rule struct {
	AccessID  *string    `json:"access_id"`
	All       bool       `json:"all"`
	Ports     []int      `json:"ports"`
	ExpiresAt *time.Time `json:"expires_at"`
	Source    string     `json:"source"`
	ACLRule   *string    `json:"acl_rule"`
	// M5 (only for nodes with the "routes" capability): Dst are prefixes
	// behind self the peer may reach through it (nil = self itself);
	// Internet: the peer may use self as exit node.
	Dst      []string `json:"dst,omitempty"`
	Internet bool     `json:"internet,omitempty"`
	// M6 (only for nodes with "lan_ingress"): in allowed_out of a router,
	// hosts of these LAN prefixes may open connections to the peer
	// (SNATed to the router's mesh IP).
	SrcLAN []string `json:"src_lan,omitempty"`
	// M7 (only for nodes with "lan_src"): in a router's allowed_out with
	// SrcLAN, the flow keeps its real LAN source (no SNAT); in
	// allowed_in with SrcLAN, the peer forwards these LAN sources with
	// their real address. SrcLAN together with Dst (allowed_out of a
	// router): site-to-site, LAN SrcLAN may open connections to Dst
	// behind the peer.
	KeepSrc bool `json:"keep_src,omitempty"`
}

type NetMapPeer struct {
	Peer
	Endpoints   []string `json:"endpoints"`
	DirectFirst bool     `json:"direct_first"` // peer advertised -endpoint: try Endpoints[0] directly first (P21)
	ProbeKey    *string  `json:"probe_key"`    // nil = legacy peer (direct only)
	AllowedIPs  []string `json:"allowed_ips"`
	AllowedIn   []Rule   `json:"allowed_in"`
	AllowedOut  []Rule   `json:"allowed_out"`
	// M5: prefixes reached through this peer (already in AllowedIPs) and
	// whether it may be used as exit node.
	Routes   []string `json:"routes,omitempty"`
	ExitNode bool     `json:"exit_node,omitempty"`
	// M6: an IPv6 exit node (::/0; "ipv6" capability) and an exit node
	// that resolves names for its clients ("dns_forward").
	ExitNodeV6   bool `json:"exit_node_v6,omitempty"`
	DNSForwarder bool `json:"dns_forwarder,omitempty"`
	// M7 ("lan_src"): LAN prefixes this peer forwards to self with their
	// real source (self answers through it; they open nothing) and, for
	// self as origin router of site-to-site rules, the destination
	// prefixes behind this peer (installed without -accept-routes). Never
	// in AllowedIPs: the agent adds them.
	ReturnRoutes []string `json:"return_routes,omitempty"`
	SiteRoutes   []string `json:"site_routes,omitempty"`
	// M8 ("via6"): IPv4 networks of sites behind this peer, as prefixes of
	// the via /64 (via.Route). Installed only with -accept-routes; never
	// in AllowedIPs.
	ViaRoutes []string `json:"via_routes,omitempty"`
}

// Relay is a relay and its STUN servers. URL may be relative: resolve it
// with ResolveURL against the control URL. STUN entries are host:port; an
// empty host means the control URL's host.
type Relay struct {
	ID   string   `json:"id"`
	URL  string   `json:"url"`
	STUN []string `json:"stun"`
}

type NetMap struct {
	Version      int64        `json:"version"`
	Network      Network      `json:"network"`
	Policy       string       `json:"policy"`
	NextChangeAt *time.Time   `json:"next_change_at"`
	Self         Peer         `json:"self"`
	Peers        []NetMapPeer `json:"peers"`
	Relays       []Relay      `json:"relays"`
	// M4: the zone the agent's resolver serves (nil = no DNS) and this
	// node's key state.
	DNS *NetMapDNS `json:"dns"`
	Key NetMapKey  `json:"key"`
	// M5.1: set while this node is disabled (then it has no peers).
	Disabled *NodeDisabled `json:"disabled,omitempty"`
	// M8: the update this agent must install ("self_update") and, on a
	// router with a site, what it translates ("via6").
	Update *NetMapUpdate `json:"update,omitempty"`
	Via    *NetMapVia    `json:"via,omitempty"`
}

// NetMapDNS is the resolver zone, computed by the control server from what
// this node may see (self, visible peers, aliases of visible nodes).
type NetMapDNS struct {
	Suffix  string      `json:"suffix"`  // "mesh"
	Domains []string    `json:"domains"` // routed to the agent: ["mesh", "lab.mesh"]
	Records []DNSRecord `json:"records"`
	// M5: search domains for short names ("db" → "db.mesh"); empty = none.
	Search []string `json:"search,omitempty"`
	// M6 ("dns_forward" capability): split DNS domains resolved through a
	// router (Forward) and, for a router, the domains it resolves for its
	// peers (Serve).
	Forward []DNSForward  `json:"forward,omitempty"`
	Serve   []DNSUpstream `json:"serve,omitempty"`
	// M8 ("via6"): the synthetic names of sites (dns.ViaZone).
	Via *NetMapDNSVia `json:"via,omitempty"`
}

// DNSRecord is one answer: Type "A" (Value = mesh IP), "CNAME" (Value =
// canonical name) or "PTR" (Name = x.x.x.x.in-addr.arpa, Value = name);
// M6 "AAAA" (Value = mesh IPv6) and ip6.arpa PTRs.
// Names are lowercase FQDNs without the trailing dot.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// NetMapKey tells the agent to rotate its key (Rotate) and when its key
// expires (nil = never).
type NetMapKey struct {
	Rotate    bool       `json:"rotate"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type AccessCreate struct {
	Subject     string `json:"subject"`
	Target      string `json:"target"`
	Ports       []int  `json:"ports"`
	TTL         string `json:"ttl,omitempty"`
	Description string `json:"description,omitempty"`
}

// Warning is a non-fatal remark about a resource (e.g. a grant that has no
// effect under the network's current policy).
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Access struct {
	ID            string     `json:"id"`
	NetworkID     string     `json:"network_id"`
	Subject       string     `json:"subject"`
	Target        string     `json:"target"`
	Ports         []int      `json:"ports"`
	Address       *string    `json:"address"`
	TargetIPs     []string   `json:"target_ips"`
	Description   string     `json:"description"`
	Status        string     `json:"status"`
	Effective     bool       `json:"effective"`
	Warnings      []Warning  `json:"warnings"`
	SubjectNodeID *string    `json:"subject_node_id"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at"`
	JoinKey       string     `json:"join_key,omitempty"`
}

type Event struct {
	ID        string          `json:"id"`
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	NetworkID *string         `json:"network_id"`
	CreatedAt time.Time       `json:"created_at"`
	Data      json.RawMessage `json:"data"`
}

// EventList is a page of events. NextCursor is never empty: pass it back to
// continue after the last event returned (or to keep waiting if Data is empty).
type EventList struct {
	Data       []Event `json:"data"`
	NextCursor string  `json:"next_cursor"`
}

// EventsQuery are the parameters of GET /v1/events. Zero values are omitted.
type EventsQuery struct {
	Network string
	Types   []string
	Cursor  string
	Wait    time.Duration // long-poll, up to 60s
	Limit   int
}

type WebhookCreate struct {
	URL         string   `json:"url"`
	Description string   `json:"description,omitempty"`
	EventTypes  []string `json:"event_types,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
}

// WebhookUpdate is a JSON merge patch: nil fields are left unchanged; a
// non-nil empty EventTypes means "all event types".
type WebhookUpdate struct {
	URL         *string  `json:"url,omitzero"`
	Description *string  `json:"description,omitzero"`
	EventTypes  []string `json:"event_types,omitzero"`
	Enabled     *bool    `json:"enabled,omitzero"`
}

type Webhook struct {
	ID             string     `json:"id"`
	NetworkID      string     `json:"network_id"`
	URL            string     `json:"url"`
	Description    string     `json:"description"`
	EventTypes     []string   `json:"event_types"`
	Enabled        bool       `json:"enabled"`
	Status         string     `json:"status"` // active | failing | disabled
	LastDeliveryAt *time.Time `json:"last_delivery_at"`
	LastError      *string    `json:"last_error"`
	CreatedAt      time.Time  `json:"created_at"`
	Secret         string     `json:"secret,omitempty"` // only in the create response
}

type WebhookDelivery struct {
	ID         string    `json:"id"`
	EventID    string    `json:"event_id"`
	Attempt    int       `json:"attempt"`
	StatusCode *int      `json:"status_code"`
	Error      *string   `json:"error"`
	DurationMS int64     `json:"duration_ms"`
	CreatedAt  time.Time `json:"created_at"`
}

type List[T any] struct {
	Data       []T     `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

// NodeUpdate is the merge patch of PATCH /v1/networks/{network}/nodes/{id}.
// Nil fields are left unchanged; a non-nil empty Tags clears the tags.
type NodeUpdate struct {
	Name *string   `json:"name,omitempty"`
	Tags *[]string `json:"tags,omitempty"`
}

type AccessCheck struct {
	From string `json:"from"`
	To   string `json:"to"`
	Port int    `json:"port"`
}

type AccessCheckResult struct {
	Allowed   bool     `json:"allowed"`
	Reason    string   `json:"reason"` // open_mesh | grant | acl | no_grant | identity_restricted | same_node
	Policy    string   `json:"policy"`
	AccessIDs []string `json:"access_ids"`
	ACLRules  []string `json:"acl_rules"` // M4: ACL rules that allow it ("v7:ci-db")
	Via       *string  `json:"via"`       // M5: subnet router / exit node it goes through
	// M7: every router on the way, in order ([r1, r2] site-to-site), and
	// the source address the destination sees (the origin's, or a
	// router's when it masquerades).
	ViaRouters []string `json:"via_routers,omitempty"`
	SeenAs     *string  `json:"seen_as,omitempty"`
}
