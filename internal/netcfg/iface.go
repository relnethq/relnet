// Package netcfg configures the OS side of the mesh interface: address, MTU,
// link state and the /32 route of each peer (never the whole 100.64.0.0/10,
// so relnet coexists with Tailscale/CGNAT).
//
// M5 F0: SetRoutes also takes subnet prefixes accepted from Peer.routes
// (never inside 100.64.0.0/10), and SetExit sends the default route
// through the mesh (exit nodes, docs/PROTOCOL-M5.md "Client"); stream C
// implements both (exit.go and the per-GOOS files).
//
// M6 F0 (stream V, docs/PROTOCOL-M6.md "IPv6"): SetAddr6 (the node's
// mesh IPv6 /128) and SetExitWith (ExitConfig: an IPv6 exit sends ::/0
// through the mesh instead of blocking it). F0 stubs live in v6.go.
//
// Frozen in M2 F0: only types here. Implementation (stream A): new.go and
// per-GOOS files using `ip` (Linux) and `ifconfig`/`route` (macOS) through an
// execx.Runner, with every value parsed by net/netip. Test double: netcfg/fake.
package netcfg

import (
	"context"
	"net/netip"

	"relnet/internal/execx"
)

// Configurator configures an existing interface.
type Configurator interface {
	// Up assigns addr (the node's /32) and mtu and brings ifname up.
	Up(ctx context.Context, ifname string, addr netip.Prefix, mtu int) error
	// SetRoutes makes the routes through ifname exactly r (adds missing,
	// removes stale).
	SetRoutes(ctx context.Context, ifname string, r []netip.Prefix) error
	// Down removes relnet's routes and addresses from ifname (and the exit
	// node setup, if on).
	Down(ctx context.Context, ifname string) error
	// SetExit (M5) turns the exit-node routing through ifname on or off.
	// Linux: policy routing in the wg-quick style (table and rules keyed by
	// fwmark mark: traffic marked mark, i.e. relnet's own sockets and
	// WireGuard, keeps the main table) and IPv6 Internet blocked (Q19);
	// macOS: 0.0.0.0/1 + 128.0.0.0/1 (and ::/1 + 8000::/1, blackholed)
	// through ifname, relnet's sockets bound to the physical interface
	// (sockopt.Bypass). Off restores exactly what was there before.
	SetExit(ctx context.Context, ifname string, on bool, mark uint32) error
	// SetAddr6 (M6) assigns addr (the node's mesh IPv6 /128) to ifname
	// with the /128 routes of IPv6 peers going through SetRoutes; the zero
	// prefix removes it.
	SetAddr6(ctx context.Context, ifname string, addr netip.Prefix) error
	// SetExitWith (M6) is SetExit with ExitConfig: with V6 the exit node
	// also carries IPv6 (::/0 through ifname instead of blocked).
	// SetExit(ctx, i, on, mark) = SetExitWith(ctx, i, ExitConfig{On: on,
	// Mark: mark}).
	SetExitWith(ctx context.Context, ifname string, c ExitConfig) error
}

// ExitConfig (M6) is how SetExitWith routes through an exit node.
type ExitConfig struct {
	On   bool
	Mark uint32
	V6   bool
}

// ExitMark is the fwmark of relnet's own traffic on Linux while an exit node
// is in use (wg-quick's 0xca6c); WireGuard sets it on its UDP socket and
// sockopt.Bypass on every other socket of relnet.
const ExitMark uint32 = 0xca6c

// NewFunc is the frozen signature of New (chooses the implementation by GOOS).
type NewFunc func(r execx.Runner) Configurator

var _ NewFunc = New
