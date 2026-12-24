// Package pathbind is relnet's conn.Bind for wireguard-go: each peer with a
// probe key lives at a stable virtual endpoint ([fd52:4c4e:6574::<idx>]:1)
// and the Bind decides underneath whether its packets go by direct UDP or
// by the relay (pathsel), so WireGuard sessions survive path changes. One
// UDP socket carries WireGuard, STUN and probes (demux in PROTOCOL-M3).
//
// Frozen in M3 F0: types and signature assertions here; New and the Bind
// belong to stream B (bind.go and the rest). pathbind/pathbindtest is a
// fake Bind.
//
// M6 F0 (stream X): Bind.Rebind (re-open the UDP socket and re-probe after
// a network change, netmon; rebind.go) and Config without Relay is valid
// (UDP only: the agent's exit node path with the kernel backend, Q22,
// SP12).
package pathbind

import (
	"context"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/clock"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/relay"
)

// VirtualPrefix holds the virtual endpoints: peer idx (1, 2, ...) is
// [fd52:4c4e:6574::<idx>]:1 (low 64 bits = idx), stable while the peer
// exists. A ULA with port 1 passes wg's endpoint validation and readback.
var VirtualPrefix = netip.MustParsePrefix("fd52:4c4e:6574::/48")

// ListenFunc opens the UDP socket for port (0 = any). nil = the real
// conn.StdNetBind (dual-stack, GSO/GRO); e2e passes netsim.Host.Listen.
type ListenFunc func(port uint16) (net.PacketConn, error)

// DialRelay opens a relay connection (relay.Dial with the node key, or
// relaytest.Hub.Dialer in tests).
type DialRelay func(ctx context.Context) (relay.Conn, error)

// PeerInfo is a peer as the Bind needs it: Probe is its probe public key
// (nil = legacy peer: direct only, real endpoints, M2 rotation);
// Candidates are its network map endpoints in order, the first Advertised
// of them advertised by the peer itself (pathsel.Peer.Advertised).
type PeerInfo struct {
	Key        [32]byte
	Probe      *[32]byte
	Candidates []netip.AddrPort
	Advertised int
}

// Config configures New.
type Config struct {
	Listen ListenFunc
	Relay  DialRelay // nil = no relay: UDP only (M6, Q22; valid)
	Probe  *probe.Key
	STUN   []netip.AddrPort
	NoLAN  bool // do not offer LAN candidates (relnet up -no-lan-endpoints)
	// LocalAddrs lists the local addresses for LAN candidates (nil =
	// net.Interfaces; e2e = the netsim.Host's LAN IP).
	LocalAddrs func() []netip.Addr
	// Path is passed to pathsel (DirectFirst, Force, timers). Zero = defaults.
	Path  pathsel.Config
	Clock clock.Clock // the agent always passes clock.Real()
	Logf  func(string, ...any)
}

// Bind is a conn.Bind plus relnet's path management. Open/Close (conn.Bind)
// are per-Open: sockets and ReceiveFuncs, reopened by wireguard-go on every
// BindUpdate; the relay connection, probe loop and STUN live until Shutdown.
type Bind interface {
	conn.Bind
	SetPeers([]PeerInfo)
	SetSTUN([]netip.AddrPort)
	// VirtualEndpoint is where wg must send to reach key (zero if unknown).
	VirtualEndpoint(key [32]byte) netip.AddrPort
	Paths() map[[32]byte]pathsel.Route
	// Candidates are this node's own endpoints to publish
	// (discovered_endpoints): LAN, STUN mapping, confirmed reflexive.
	Candidates() []netip.AddrPort
	// Changes gets a value (non-blocking, capacity 1) when Candidates or
	// Paths change.
	Changes() <-chan struct{}
	Shutdown() error
	// Rebind (M6) re-opens the UDP socket (new local address after a
	// network change), drops the paths learnt on the old one and probes
	// again; the relay connection is redialed. Safe at any time.
	Rebind() error
}

// NewFunc is the frozen signature of New.
type NewFunc func(c Config) (Bind, error)

var _ NewFunc = New
