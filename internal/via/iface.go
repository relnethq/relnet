// Package via is 4via6 (docs/PROTOCOL-M8.md "4via6"): the via addresses,
// a stateless IP/ICMP translator (SIIT, RFC 7915) over plain []byte, and
// the TUN "relnet-via" of a router with a site, so that two offices with
// the same IPv4 network can both be reached.
//
// Frozen in M8 F0: types, interfaces and signatures here; siit.go,
// names.go and tun_*.go are stream T's. Test double: via/fake.
//
// Addresses: the via /64 is ula48 + meta.via_subnet (ffff unless a network
// already had it); a site's /96 is the via /64 + the site (32 bits); an
// IPv4 host of the site is that /96 + its IPv4. A mesh client is the
// network's /64 + its mesh IPv4 (M6), so both directions map statelessly:
//
//	IPv6 → IPv4: src  mesh64 + 100.64.x.y    → 100.64.x.y
//	             dst  via64 + site + a.b.c.d → a.b.c.d   (only our site)
//	IPv4 → IPv6: the reverse (dst must be a mesh IPv4, src any unicast)
//
// Everything else is dropped: what it cannot translate never leaks.
package via

import (
	"context"
	"net/netip"

	"relnet/internal/execx"
)

// Ifname is the TUN of a router with a site; MTU its MTU and MSS the TCP
// clamp of the translator (1280 - 40 - 20).
const (
	Ifname = "relnet-via"
	MTU    = 1280
	MSS    = 1220
)

// Policy routing of the LAN's answers back into the TUN: connections that
// came out of it carry Mark (conntrack mark, restored on the packet) and
// table Table sends the mesh there with RouteMTU4 (1260 + 20 = 1280).
const (
	Mark      = 0x5a
	Table     = 90
	RouteMTU4 = 1260
)

// Reason is why Translate dropped a packet (0 = translated).
type Reason uint8

const (
	OK           Reason = iota
	Malformed           // truncated, bad lengths, bad IPv4 header checksum
	NotOurSite          // IPv6 dst outside our site's /96
	BadSource           // src outside the network's /64, or not a mesh IPv4
	BadDest             // IPv4 dst not a mesh IPv4
	BadLANSource        // IPv4 src not unicast (or a mesh IPv4)
	ExtHeader           // IPv6 extension header we do not translate
	SourceRoute         // IPv4 LSRR/SSRR option
	Proto               // not TCP, UDP or ICMP
	ICMPType            // ICMP type/code with no translation
	ICMPFragment        // fragmented ICMP (its checksum needs the whole message)
	ICMPInner           // ICMP error whose inner packet cannot be translated
	UDPZeroFrag         // IPv4 UDP without checksum, fragmented
	UDPZero6            // IPv6 UDP with checksum 0 (invalid)
	TTL                 // hop limit/TTL 0
	TooBig              // IPv4 DF and too big for MTU6: Translate returns frag-needed
	nReasons
)

var reasonNames = [nReasons]string{"ok", "malformed", "not_our_site", "bad_source", "bad_dest", "bad_lan_source",
	"ext_header", "source_route", "proto", "icmp_type", "icmp_fragment", "icmp_inner", "udp_zero_frag",
	"udp_zero6", "ttl", "too_big"}

func (r Reason) String() string {
	if int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return "unknown"
}

// Config of one router's translator.
type Config struct {
	Via64  netip.Prefix // ula48:ffff::/64
	Mesh64 netip.Prefix // the network's /64 (clients)
	Site   uint32       // 1..2^32-1
	MSS    uint16       // TCP MSS clamp on SYNs both ways (0 = none); 1220
	MTU6   int          // largest IPv6 packet emitted (0 = 1280)
}

// Translator translates one packet at a time; safe for concurrent use.
type Translator interface {
	// Translate takes IPv6 from the mesh or IPv4 from the LAN. fwd are the
	// translated packets (several when an IPv4 datagram becomes IPv6
	// fragments); back is an ICMP error for the sender in its own family,
	// if any; r is OK or why it was dropped. Nothing aliases pkt.
	Translate(pkt []byte) (fwd [][]byte, back []byte, r Reason)
	// Counts are the packets per Reason name (only the non-zero ones).
	Counts() map[string]uint64
}

// DeviceConfig is the TUN of a router with a site: Config, Mesh4 (the
// mesh's IPv4 network, routed back through it) and Ifname ("" = Ifname).
type DeviceConfig struct {
	Config
	Mesh4  netip.Prefix
	Ifname string
}

// Device is an open relnet-via with its translator running.
type Device interface {
	// Ifname is the real interface name (for fwd.ForwarderV4.SetVia).
	Ifname() string
	Counts() map[string]uint64
	// Close stops the translator and removes the interface, its routes and
	// the policy routing rule.
	Close(ctx context.Context) error
}

// OpenFunc is the frozen signature of Open (tun_*.go, T2): it creates the
// TUN (MTU), the route of the site's /96, the rule and table of Mark and
// rp_filter=0, and starts translating. Linux only; elsewhere it fails. It
// opens no firewall: that is filter.Self.Via and fwd.ForwarderV4.
type OpenFunc func(ctx context.Context, x execx.Runner, c DeviceConfig) (Device, error)

// Frozen signatures.
var (
	_ Translator                                                = (*SIIT)(nil)
	_ func(Config) (*SIIT, error)                               = New
	_ OpenFunc                                                  = Open
	_ func(netip.Prefix, uint32, netip.Addr) netip.Addr         = Addr
	_ func(netip.Prefix, uint32) netip.Prefix                   = SitePrefix
	_ func(netip.Prefix, uint32, netip.Prefix) netip.Prefix     = Route
	_ func(netip.Prefix, netip.Addr) (uint32, netip.Addr, bool) = Split
	_ func(netip.Prefix, netip.Prefix) (uint32, bool)           = RouteSite
	_ func(uint32, netip.Addr) string                           = Name
	_ func(string) (uint32, netip.Addr, bool)                   = ParseName
)
