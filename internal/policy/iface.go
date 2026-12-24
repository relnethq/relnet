// Package policy computes, from a network's nodes and access grants, which
// peers each node sees and which traffic it accepts from them. Pure: no SQL,
// no clock (now is a parameter).
//
// Frozen in M2 F0: only types here. Implementation (stream C, C2): compute.go.
// Extended in M4 F0 (ACL, Q3): Grant.Permanent/Source/All, Rule.Source/ACLRule,
// Node.Owner; the semantics are stream A's (A2, compute.go).
// Extended in M5 F0 (subnet routes and exit nodes, docs/PROTOCOL-M5.md
// "Routes"): Node.Routes/ExitNode, Grant.Dst/Internet, Rule.Dst/Internet,
// View.Routes/ExitNode; the semantics are stream R's (R2, compute.go).
// With no routes and no Dst/Internet anywhere, Compute is exactly M4's.
// Extended in M6 F0 (docs/PROTOCOL-M6.md "LAN → malla", "DNS", "IPv6"):
// Node.IP6/LANIngress, Rule.SrcLAN, View.ExitNodeV6/DNSForwarder,
// DNSUpstream, DNSForward and ComputeDNS; the semantics are stream A's
// (A2, compute.go). With none of them set, Compute is exactly M5.1's.
// Extended in M7 F0 (docs/PROTOCOL-M7.md "IP real de origen",
// "Site-to-site"): Node.SNATRoutes/LANSrc, Rule.KeepSrc,
// View.ReturnRoutes/SiteRoutes; the semantics are stream A's (A2,
// compute.go). With LANSrc false everywhere, Compute is exactly M6's.
// Extended in M8 F0 (docs/PROTOCOL-M8.md "IPv6 entre oficinas", "4via6"):
// SitePrefix, Node.LANSrc6/Site/Via6, Grant.DstSite, Rule.DstSite,
// View.ViaRoutes; the semantics are stream A's (A2, compute.go). With none
// of them set, Compute is exactly M7's.
package policy

import (
	"net/netip"
	"time"
)

// Network policies (NetworkPolicy in api/openapi.yaml).
const (
	Open   = "open"   // full mesh among regular nodes; identity nodes see only their targets
	Grants = "grants" // only pairs connected by an active grant see each other
)

// Rule and grant sources (Rule.Source, Grant.Source; the Rule schema's
// "source").
const (
	SourceMesh   = "mesh"   // the open-mesh rule
	SourceAccess = "access" // an access grant (POST /v1/networks/{n}/access)
	SourceACL    = "acl"    // a rule of the network's ACL document
)

// SitePrefix (M8, 4via6) is an IPv4 prefix of one site: "192.168.1.0/24" of
// site 8 is another network than the same prefix of site 7. This package
// knows no IPv6 via address: the control renders them (via.Route).
type SitePrefix struct {
	Site   uint32 // 1..2^32-1
	Prefix netip.Prefix
}

// Node is a live node of the network.
type Node struct {
	ID, Name string
	IP       netip.Addr
	Tags     []string
	Subject  *string // identity of a join-key node (agent:x, service:y); nil otherwise
	AccessID *string // grant whose join key registered it
	// Owner is "user:<email>" for a node a person enrolled through SSO
	// (M4c); nil = no owner. A user:<email> subject (grant or ACL rule)
	// selects that person's untagged SSO nodes (Q3); it never names a
	// join-key identity.
	Owner *string
	// ExpiresAt is when the node stops counting: the earlier of its TTL
	// and its key expiry (key_expires_at).
	ExpiresAt *time.Time
	// Routes are the subnet prefixes this node is the primary router of
	// (approved and elected, PROTOCOL-M5 "Routes"; never 0.0.0.0/0).
	// ExitNode: an approved, live exit node.
	Routes   []netip.Prefix
	ExitNode bool
	// IP6 (M6): the node's mesh IPv6 address; invalid (zero) = none (the
	// network has no ipv6, or the node lacks the "ipv6" capability).
	// LANIngress: the prefixes of its LAN this router lets open
	// connections towards the mesh (approved, primary and offered with
	// -lan-ingress, PROTOCOL-M6 "LAN → malla").
	IP6        netip.Addr
	LANIngress []netip.Prefix
	// ExitNodeV6 (M6): an approved, live IPv6 exit node (::/0; the
	// "ipv6" capability). DNSForwarder: an exit node that resolves names
	// for its clients (the "dns_forward" capability and the network's
	// exit_dns). Compute copies them into View.ExitNodeV6/DNSForwarder of
	// the clients that may use it as exit.
	ExitNodeV6   bool
	DNSForwarder bool
	// SNATRoutes (M7): whether this router masquerades what it forwards
	// to and from its routes (-snat-subnet-routes); nil = not reported (an
	// agent before M7), read as true. LANSrc: the node's agent announces
	// the "lan_src" capability (it understands keep_src, return_routes,
	// site_routes and src_lan with dst). KeepSrc needs a router with
	// SNATRoutes false and LANSrc on both ends; otherwise SNAT as in M6.
	SNATRoutes *bool
	LANSrc     bool
	// LANSrc6 (M8): the agent announces "lan_src6" (IPv6 LAN sources,
	// return and site routes; without it only IPv4 ones, as in M7).
	// Site: the router's site (0 = none). Routers of one site are high
	// availability for each other; routers with the same prefix and
	// different sites are different offices. Via6: the agent announces
	// "via6" and has IPv6: it can reach (or, with Site, serve) a
	// SitePrefix.
	LANSrc6 bool
	Site    uint32
	Via6    bool
	// SiteRoutes are the IPv4 prefixes this node is the primary router of
	// inside its site (with Site != 0). They may not be in Routes: with
	// several sites for one prefix nobody serves it plain.
	SiteRoutes []netip.Prefix
}

// Grant is an access grant (subject → target:ports), or an ACL rule
// compiled into one (Source "acl", acl.Compile).
type Grant struct {
	ID, Subject, Target string
	Ports               []int
	All                 bool // every port (ACL all_ports); Ports is then empty
	ExpiresAt           time.Time
	Active              bool // not revoked and not expired at now
	// Permanent grants ignore ExpiresAt (only Source "acl").
	Permanent bool
	// Source is SourceAccess or SourceACL ("" is read as SourceAccess).
	Source string
	// Dst (M5): the grant targets these prefixes behind subnet routers
	// (host:/cidr: targets and ACL dst resolved; Target is then ""), not
	// nodes. Internet: autogroup:internet through exit nodes.
	Dst      []netip.Prefix
	Internet bool
	// DstSite (M8): the same for "<host|cidr>@site:N" selectors (only
	// Source "acl"; never mixed up with Dst: a grant with DstSite alone has
	// no other destination).
	DstSite []SitePrefix
}

// Rule mirrors the Rule schema: All, or only Ports (TCP and UDP).
// Source says where it comes from (SourceMesh, SourceAccess, SourceACL);
// consumers tell rules apart by Source, never by AccessID == nil.
// Source == SourceACL ⇒ AccessID == nil and ACLRule != nil ("v7:ci-db").
type Rule struct {
	AccessID  *string
	All       bool
	Ports     []int
	ExpiresAt *time.Time
	Source    string
	ACLRule   *string
	// Dst (M5): the rule allows traffic to these prefixes routed by self
	// (a subnet router's In), not to self; nil = to self. Internet: to the
	// Internet through self as exit node. Never set towards a node without
	// the "routes" capability (the control strips them, PROTOCOL-M5).
	Dst      []netip.Prefix
	Internet bool
	// SrcLAN (M6): in a router's Out towards a peer, the traffic from
	// these LAN prefixes that the router forwards to that peer (SNAT to
	// its mesh IP, Q6). Only towards a router with LANIngress; never sent
	// to a node without the "lan_ingress" capability.
	SrcLAN []netip.Prefix
	// KeepSrc (M7): in a router's Out with SrcLAN, the flow leaves with
	// its real LAN source (no SNAT); in the destination's In with SrcLAN,
	// the peer forwards these LAN sources with their real address. Only
	// when the router has SNATRoutes false and both ends LANSrc.
	// SrcLAN together with Dst (M7, site-to-site): in the origin router's
	// Out, LAN SrcLAN may open connections to the prefixes Dst behind the
	// peer (another router).
	KeepSrc bool
	// DstSite (M8): like Dst, to these prefixes of other sites, reached
	// through the via addresses; only towards nodes with Via6.
	DstSite []SitePrefix
}

// View is what self sees of one peer. In: traffic from the peer that self
// accepts. Out: traffic self may start towards the peer (informative; the
// peer enforces it as its In).
type View struct {
	PeerID  string
	In, Out []Rule
	// Routes (M5): the prefixes self reaches through this peer as their
	// primary router, already intersected with what the rules allow (most
	// specific wins). ExitNode: self may use this peer as exit node.
	Routes   []netip.Prefix
	ExitNode bool
	// ExitNodeV6 (M6): the peer is also an IPv6 exit (::/0) for self.
	// DNSForwarder: the peer is an exit that forwards self's DNS
	// (exit_dns and the "dns_forward" capability).
	ExitNodeV6   bool
	DNSForwarder bool
	// ReturnRoutes (M7): LAN prefixes this peer (a router) forwards to
	// self with their real source (KeepSrc): self answers them through the
	// peer; they open nothing. SiteRoutes: self is the origin router of
	// site-to-site rules towards prefixes behind this peer; self installs
	// them without -accept-routes (Q11). Both only with LANSrc.
	ReturnRoutes []netip.Prefix
	SiteRoutes   []netip.Prefix
	// ViaRoutes (M8): the site prefixes self reaches through this peer,
	// intersected with what the rules allow, like Routes. Only with Via6 on
	// both ends.
	ViaRoutes []SitePrefix
}

// DNSUpstream (M6, split DNS): queries for Domain (and its subdomains) go
// to Servers, addresses behind a subnet router.
type DNSUpstream struct {
	Domain  string
	Servers []netip.Addr
}

// DNSForward is NetMap.dns.forward: self sends queries for Domain to its
// resolver, which forwards them to Via (mesh IPs of the routers).
type DNSForward struct {
	Domain string
	Via    []netip.Addr
}

// ComputeDNSFunc is the frozen signature of ComputeDNS: from self's views
// (Compute) and the network's upstreams, the split DNS domains self may
// use (forward: for each server, the primary router of the most specific
// approved prefix containing it, if self's rules reach server:53) and,
// when self is such a router, what it serves (serve). routers are the
// nodes with Routes.
type ComputeDNSFunc func(self Node, views []View, up []DNSUpstream, routers []Node) (forward []DNSForward, serve []DNSUpstream)

// ComputeFunc is the frozen signature of Compute: the views of self (sorted
// by peer name) and the next instant at which the result changes because a
// peer or rule expires (nil = none).
type ComputeFunc func(policy string, self Node, nodes []Node, grants []Grant, now time.Time) (views []View, nextChange *time.Time)

var (
	_ ComputeFunc    = Compute
	_ ComputeDNSFunc = ComputeDNS
)
