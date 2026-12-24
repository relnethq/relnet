// Package dns is the agent's internal resolver (docs/PROTOCOL-M4.md "DNS"):
// it answers <name>.<suffix>, <name>.<network>.<suffix> and the reverse
// names of mesh IPs from the zone the control server puts in the network
// map (NetMap.dns: self, visible peers and visible aliases only, so it never
// reveals a node the policy hides). Authoritative only: no recursion, no
// forwarding; REFUSED outside its domains; only the local machine may ask.
//
// Frozen in M4 F0: only types here. ZoneFromNetMap (zone.go) and NewServer
// (server.go) belong to stream D. dns/dnstest is a client for tests.
//
// Extended in M6 F0 (stream D; docs/PROTOCOL-M6.md "DNS"): AAAA records,
// forwarding on the client side (Zone.Forward: split DNS through a
// router; Zone.Default: everything else through the exit node) and on the
// router/exit side (SetForwarding: queries of peers), NewServerWith
// (forward.go). The M4 rules stay: no recursion of its own, only the local
// machine asks for the zone; peers only reach the forwarder, and only
// when the filter lets them (the right to :53).
package dns

import (
	"context"
	"net"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
)

// TTL of every answer, in seconds (PROTOCOL-M4).
const TTL = 5

// Zone is what the resolver answers. Names are lowercase FQDNs without the
// trailing dot ("db.mesh", "db.lab.mesh", "9.0.64.100.in-addr.arpa").
type Zone struct {
	Suffix  string   // "mesh"
	Domains []string // the domains it is authoritative for: "mesh", "lab.mesh"
	A       map[string][]netip.Addr
	CNAME   map[string]string // alias name → canonical name
	PTR     map[string]string // reverse name → name
	TTL     uint32
	// M6. AAAA: IPv6 records (with ip6.arpa names in PTR). Forward: split
	// DNS, queries under Domain go to one of Via (a router's mesh IP:53)
	// through the mesh. Default: every other query (not the zone, not
	// Forward) goes to one of these (the exit node's resolver); empty =
	// REFUSED as in M4.
	AAAA    map[string][]netip.Addr
	Forward []ForwardZone
	Default []netip.AddrPort
	// M8 (stream T). Via: the 4via6 names (zero = none).
	Via ViaZone
}

// ViaZone (M8) answers "<a>-<b>-<c>-<d>-via-<site>.<Suffix>" and the
// ip6.arpa names of Prefix (the via /64), only for Sites (those this node
// has a via route to: Peer.via_routes). AAAA answers; A and the other types
// are NODATA, never NXDOMAIN and never silence; a site without a route is
// NXDOMAIN. The PTR of the whole /64 is claimed: it is never forwarded.
type ViaZone struct {
	Prefix netip.Prefix
	Suffix string // "mesh"
	Sites  map[uint32]bool
}

// ForwardZone (M6) is one split DNS domain and the resolvers it goes to.
type ForwardZone struct {
	Domain string
	Via    []netip.AddrPort
}

// Upstream (M6) is a split DNS domain a router resolves for peers, and the
// servers (on its LAN) it asks.
type Upstream struct {
	Domain  string
	Servers []netip.AddrPort
}

// ForwardPolicy (M6) is what the forwarder answers for peers: names under
// Serve's domains (router) through their servers, and with Exit any name
// (exit node with exit_dns) through ExitUpstreams (empty = the system's,
// read per link without relnet's own; SP6). Never to a mesh IP, never to
// itself, 200 queries/s per source.
type ForwardPolicy struct {
	Serve         []Upstream
	Exit          bool
	ExitUpstreams []netip.AddrPort
}

// DialFunc (M6) opens the forwarder's connection to an upstream (network
// "udp" or "tcp"). Upstreams through the mesh must not use Bypass.
type DialFunc func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)

// Forwarder (M6) is a Server that also forwards (NewServerWith's).
type Forwarder interface {
	Server
	// SetForwarding replaces the policy for queries of peers (zero =
	// none, as in M4).
	SetForwarding(p ForwardPolicy)
}

// Server serves a Zone on UDP and TCP.
type Server interface {
	// SetZone replaces the zone atomically (every network map).
	SetZone(Zone)
	// Serve answers on pc (UDP) and ln (TCP; nil = UDP only) until ctx is
	// done. It does not close them.
	Serve(ctx context.Context, pc net.PacketConn, ln net.Listener) error
}

// Frozen signatures of zone.go and server.go (stream D).
type (
	ZoneFromNetMapFunc func(m *cc.NetMap) Zone
	NewServerFunc      func(allow func(netip.Addr) bool, logf func(string, ...any)) Server
	// NewServerWithFunc (M6, forward.go): allowLocal is NewServer's allow
	// (who may ask for the zone and Forward/Default); allowPeer says which
	// peers may use the forwarder (the filter decides first); dial reaches
	// upstreams (nil = net.Dialer).
	NewServerWithFunc func(allowLocal func(netip.Addr) bool, allowPeer func(netip.Addr) bool, dial DialFunc, logf func(string, ...any)) Forwarder
)

var (
	_ ZoneFromNetMapFunc = ZoneFromNetMap
	_ NewServerFunc      = NewServer
	_ NewServerWithFunc  = NewServerWith
	// M8: the body is stream T's (via.go).
	_ func(ViaZone, string, dnsmessage.Type) (dnsmessage.RCode, netip.Addr, string, bool) = ViaZone.Answer
)
