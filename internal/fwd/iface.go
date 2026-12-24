// Package fwd turns a Linux host into a subnet router or exit node for the
// mesh (M5, docs/PROTOCOL-M5.md "Router"): IPv4 forwarding (the previous
// value of net.ipv4.ip_forward is saved and restored, never assumed to be
// 0: SP5 found it inherited as 1) and SNAT (masquerade) of what leaves
// ifname towards other interfaces (Q13). It never filters: the default-deny
// forward chain is the filter's (filter.NewNFT / the userspace engine) and
// must exist BEFORE Up and go AFTER Down (the agent's routerStart/Stop).
//
// Frozen in M5 F0: only types here. Implementation (stream F, F3): fwd.go,
// through an execx.Runner. Test double: fwd/fake.
// Extended in M6 F0: Config and ForwarderV2 (UpWith: IPv6 forwarding and
// NAT66, an explicit uplink). fwd.go was split: fwd_linux.go (stream F)
// and fwd_darwin.go (stream X: pf NAT in the com.apple/relnet anchor,
// docs/PROTOCOL-M6.md "Router en macOS").
// Extended in M7 F0 (docs/PROTOCOL-M7.md "IP real de origen"):
// Config.SNATRoutes/Routes and ForwarderV3 (SetRoutes).
// Extended in M8 F0 (docs/PROTOCOL-M8.md "Router"): Config.Forward6, IPv6
// prefixes in Routes and ForwarderV4 (SetVia, 4via6).
package fwd

import (
	"context"
	"net/netip"

	"relnet/internal/execx"
)

// Forwarder enables forwarding for one mesh interface.
type Forwarder interface {
	// Up turns IPv4 forwarding on (remembering the previous value) and, if
	// snat, masquerades traffic from ifname to other interfaces.
	Up(ctx context.Context, ifname string, snat bool) error
	// Down undoes Up: the masquerade goes and ip_forward gets its previous
	// value back. Safe to call without Up.
	Down(ctx context.Context) error
}

// NewFunc is the frozen signature of New (Linux; elsewhere it returns a
// Forwarder whose Up fails: only Linux routes in M5, Q15).
type NewFunc func(x execx.Runner) Forwarder

// Config (M6) is how UpWith turns a router on. Ifname and SNAT are Up's;
// IPv6 also turns IPv6 forwarding on (accept_ra=2 on the uplink, restored
// on Down) and NAT66; Uplink is the interface towards the Internet ("" =
// the one of the default route; macOS re-reads it on every heartbeat).
//
// M7: with Routes set and SNATRoutes false, IPv4 traffic towards Routes
// (this router's subnet routes) is not masqueraded (malla → LAN keeps the
// mesh source); everything else towards other interfaces (the exit's
// Internet) still is when SNAT. Routes empty = M6 (SNAT decides alone).
// macOS refuses SNATRoutes false with Routes (Q14).
//
// M8 (Q11): Forward6 turns IPv6 forwarding on for IPv6 Routes and needs no
// global IPv6 anywhere; IPv6 stays what an IPv6 exit node needs (an uplink
// with global IPv6, accept_ra=2) and implies Forward6. Routes may hold IPv6
// prefixes: towards them IPv6 is masqueraded only with SNATRoutes; towards
// anything else (the exit's Internet) always, and only with IPv6.
type Config struct {
	Ifname     string
	SNAT       bool
	IPv6       bool
	Uplink     string
	SNATRoutes bool
	Routes     []netip.Prefix
	Forward6   bool // M8
}

// ForwarderV2 (M6) is a Forwarder with UpWith; Up(ctx, i, s) =
// UpWith(ctx, Config{Ifname: i, SNAT: s}). New's Forwarders implement it.
type ForwarderV2 interface {
	Forwarder
	UpWith(ctx context.Context, c Config) error
}

// ForwarderV3 (M7) is a ForwarderV2 whose Routes can change without
// turning it off (the router's approved routes change). New's Forwarders
// implement it.
type ForwarderV3 interface {
	ForwarderV2
	SetRoutes(ctx context.Context, routes []netip.Prefix) error
}

// ForwarderV4 (M8, Linux) is a ForwarderV3 of a router with a site.
type ForwarderV4 interface {
	ForwarderV3
	// SetVia tells it the translator's interface (via.Device.Ifname; "" =
	// none): what leaves it towards the LAN is always masqueraded, whatever
	// SNATRoutes says, NAT66 never applies to it and the mesh's IPv4 coming
	// from it may be forwarded. It also turns IPv6 forwarding on (with the
	// uplink's accept_ra, as Forward6) if UpWith did not, without NAT66 nor
	// an IPv6 exit, and "" or Down restores it unless Forward6 or IPv6
	// still need it; it opens nothing, the filter decides. It fails while
	// the forwarder is off.
	SetVia(ctx context.Context, ifname string) error
}

var _ NewFunc = New
