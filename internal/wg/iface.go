// Package wg drives a WireGuard device from a declarative Config.
//
// Frozen in M2 F0: only types, interfaces and signature assertions live here.
// Implementations (stream A): userspace.go (wireguard-go, UAPI with diff),
// tun_linux.go / tun_darwin.go (OpenTUN), kernel.go (+ kernel_linux.go:
// KernelAvailable, NewKernel; block A3). Test double: wg/wgtest.
package wg

import (
	"context"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"relnet/internal/execx"
)

// Peer is one WireGuard peer. A zero Endpoint means "unknown" (the peer must
// contact us first).
type Peer struct {
	PublicKey  [32]byte
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
	Keepalive  time.Duration // 0 = off
}

// Config is the full desired state of a device.
type Config struct {
	PrivateKey [32]byte
	ListenPort int
	Peers      []Peer
}

// PeerStatus is the runtime state of a configured peer.
type PeerStatus struct {
	PublicKey     [32]byte
	Endpoint      netip.AddrPort // current endpoint (may differ from Config after roaming)
	LastHandshake time.Time      // zero = never
	RxBytes       uint64
	TxBytes       uint64
}

// Device is a configured WireGuard device.
type Device interface {
	// Apply converges the device to c by diffing against the last applied
	// Config: sessions of unchanged peers are not reset, removed peers are
	// removed, and a peer's endpoint is only set when it changed in c (so
	// wireguard-go roaming is not undone).
	Apply(c Config) error
	// Status reports the runtime state of every configured peer (the agent
	// uses LastHandshake to rotate endpoints; `relnet status` prints it).
	Status() ([]PeerStatus, error)
	Close() error
}

// OpenTUNFunc is the frozen signature of OpenTUN: create the OS TUN device
// (Linux "relnet0" by default, macOS "utun" = next free utunN) and return it
// with its real interface name.
type OpenTUNFunc func(name string, mtu int) (tun.Device, string, error)

// NewUserspaceFunc is the frozen signature of NewUserspace: a wireguard-go
// device on top of t (an OS TUN, a filtered TUN or a netstack TUN).
type NewUserspaceFunc func(t tun.Device, logf func(format string, args ...any)) (Device, error)

// NewUserspaceBindFunc is the frozen signature of NewUserspaceBind (M3 F0):
// NewUserspace over the given conn.Bind instead of the default UDP one.
type NewUserspaceBindFunc func(t tun.Device, b conn.Bind, logf func(format string, args ...any)) (Device, error)

// Backend selects the WireGuard implementation (`relnet up -backend`).
// Auto = kernel when KernelAvailable reports true (Linux with the wireguard
// module, `ip`, `wg` and `nft`), otherwise userspace (wireguard-go).
type Backend string

const (
	BackendAuto      Backend = "auto"
	BackendKernel    Backend = "kernel"
	BackendUserspace Backend = "userspace"
)

// KernelAvailableFunc is the frozen signature of KernelAvailable: whether the
// kernel backend (and its nftables filter) can be used on this host; the error
// explains why not. Always false off Linux.
type KernelAvailableFunc func(ctx context.Context, x execx.Runner) (bool, error)

// NewKernelFunc is the frozen signature of NewKernel: create (or adopt and
// reset a stale) kernel WireGuard interface named ifname via `ip link add
// type wireguard`, configured with `wg setconf` over stdin (never argv).
// Returns the device and the real interface name.
type NewKernelFunc func(ctx context.Context, x execx.Runner, ifname string, logf func(format string, args ...any)) (Device, string, error)

var (
	_ OpenTUNFunc          = OpenTUN
	_ NewUserspaceFunc     = NewUserspace
	_ NewUserspaceBindFunc = NewUserspaceBind
	_ KernelAvailableFunc  = KernelAvailable
	_ NewKernelFunc        = NewKernel
)
