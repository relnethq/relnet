// Package filter is the stateful in-process packet filter of the userspace
// dataplane: it wraps a tun.Device, drops inbound packets no Rule allows
// (default deny), lets outbound traffic out and remembers it in conntrack so
// replies come back. Rules expire on their own (fail closed even if the
// control server is unreachable).
//
// Frozen in M2 F0: only types here. Implementation (stream A): wrap.go (A2,
// userspace), nft.go (A3, kernel backend, nftables).
// Test double: filter/fake.
//
// Extended in M6 F0 (docs/PROTOCOL-M6.md "LAN → malla", "IPv6"; stream
// F): Rule.SrcPrefix/FromLAN, Self and DualStack (IPv6 self), LANIngress
// and NewLANIngress (lan.go). Engine and nft implement DualStack.
//
// Extended in M7 F0 (docs/PROTOCOL-M7.md "IP real de origen",
// "Site-to-site"; stream F): Rule.DstPrefix/KeepSrc, SrcPrefix without
// FromLAN in Filter.Set, Site and NewSite (site.go).
//
// Extended in M8 F0 (docs/PROTOCOL-M8.md "IPv6 entre oficinas",
// "4via6"; stream F): Self.Via and IPv6 LAN prefixes; no new constructor.
package filter

import (
	"context"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"relnet/internal/execx"
)

// Rule allows inbound traffic from Src (a peer's mesh IP) to self: every
// TCP/UDP port if All, else only Ports. ICMP echo is allowed from any Src
// that has at least one rule. Zero Expires = no expiry.
//
// M5 (stream F, docs/PROTOCOL-M5.md "Router"): a Rule with Dst valid allows
// traffic from Src to be forwarded to Dst (a prefix behind this subnet
// router) instead of to self; Internet allows forwarding from Src to the
// Internet (exit node: everything but 100.64.0.0/10, RFC 1918,
// 169.254.0.0/16, 127.0.0.0/8, multicast and the control's address). Zero
// Dst and !Internet = to self, as in M2-M4. Forwarded flows are tracked
// in conntrack by their full 5-tuple and cut on revocation like inbound
// ones.
//
// M6: Src may be IPv4 or IPv6 (the agent duplicates a rule per address
// family of the peer). FromLAN (LAN ingress, only in LANIngress.Set):
// traffic from SrcPrefix, on the router's LAN, may open connections to Src
// (here the mesh destination, a peer) on Ports; it is SNATed to the
// router's mesh address.
//
// M7. In Filter.Set, SrcPrefix valid without FromLAN: traffic that comes
// through peer Src (a router keeping the real LAN source, return_routes)
// with its source address inside SrcPrefix; never from Src's own mesh
// address unless another rule says so. In LANIngress.Set (FromLAN):
// DstPrefix valid = site-to-site, LAN SrcPrefix may open connections to
// DstPrefix (behind peer Src, another router) instead of to Src itself;
// KeepSrc = the flow is not masqueraded (it keeps its LAN source, the
// @lan_keep set). In Site.Set: Src is the origin router, SrcPrefix its
// LAN and Dst the prefix behind this router (mesh → LAN with the real
// source).
//
// M8: SrcPrefix, DstPrefix and Dst may be IPv6 in LANIngress.Set and
// Site.Set too (until M7 IPv4 only). Each rule has one family; the IPv6 ones
// live in their own sets (the IPv4 ones do not change).
type Rule struct {
	Src      netip.Addr
	All      bool
	Ports    []uint16
	Expires  time.Time
	Dst      netip.Prefix
	Internet bool
	// M6
	SrcPrefix netip.Prefix
	FromLAN   bool
	// M7
	DstPrefix netip.Prefix
	KeepSrc   bool
}

// Self (M6) is this node's mesh addresses; V6 invalid = no IPv6.
//
// M8: Via is the /96 of this router's own site (zero = no site): what the
// filter may forward to relnet-via (4via6), although it lies inside the
// mesh's /48, which is otherwise never forwarded (H25). A rule's Dst inside
// it is an ordinary forwarding rule; nothing else of the /48 opens.
type Self struct {
	V4, V6 netip.Addr
	Via    netip.Prefix
}

// DualStack (M6) is a Filter that also knows this node's IPv6 address:
// SetSelf is Set with both addresses; Set(self, rules) = SetSelf(Self{V4:
// self}, rules). The engine (Wrap) and nft (NewNFT) filters implement it.
type DualStack interface {
	Filter
	SetSelf(self Self, rules []Rule) error
}

// LANIngress (M6) is the LAN → mesh part of a subnet router (Linux, both
// backends: it lives in nftables, in fwd's table, before the masquerade).
// Set replaces the FromLAN rules atomically; flows from a LAN source that
// lost every rule are cut (conntrack). An error leaves the old rules.
type LANIngress interface {
	Set(rules []Rule) error
}

// NewLANIngressFunc is the frozen signature of NewLANIngress: the LAN
// ingress rules of ifname's router; the returned func removes them.
type NewLANIngressFunc func(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (LANIngress, func() error, error)

// Site (M7) is the mesh → LAN part of a router for flows that keep their
// real source (site-to-site and source IP; Linux, both backends, nftables
// in fwd's table): Set replaces the rules (Src, SrcPrefix, Dst, Ports)
// atomically and, with clampMSS, clamps the TCP MSS to the route's MTU on
// everything forwarded between ifname and the LAN (Q16). Flows that lost
// every rule are cut (conntrack). An error leaves the old rules.
type Site interface {
	Set(in []Rule, clampMSS bool) error
}

// NewSiteFunc is the frozen signature of NewSite: the site rules of
// ifname's router; the returned func removes them.
type NewSiteFunc func(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (Site, func() error, error)

// Filter is the control side of a wrapped device.
type Filter interface {
	// Set replaces the rule set atomically. Connections from a Src that no
	// longer has any rule are flushed from conntrack (revocation cuts open
	// connections). An error means the old rules are still in force.
	Set(self netip.Addr, rules []Rule) error
}

// WrapFunc is the frozen signature of Wrap: t filtered, plus its Filter.
// now is the clock used for rule expiry and conntrack timeouts.
type WrapFunc func(t tun.Device, now func() time.Time) (tun.Device, Filter)

// NewNFTFunc is the frozen signature of NewNFT: the Filter of the kernel
// backend (packets never reach relnet's process there). It owns an nftables
// table "relnet_<ifname>" (inet family) loaded atomically with `nft -f -`
// over stdin: default-deny input on ifname, ct state established,related
// accept, rules per Src (Expires enforced via nft element timeouts so it
// fails closed without the agent), and conntrack entries of a Src that lost
// every rule are deleted. The returned func removes the table.
type NewNFTFunc func(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (Filter, func() error, error)

var (
	_ WrapFunc          = Wrap
	_ NewNFTFunc        = NewNFT
	_ NewLANIngressFunc = NewLANIngress
	_ NewSiteFunc       = NewSite
)
