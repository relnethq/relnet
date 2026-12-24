// Package wgnetstack builds WireGuard TUN devices backed by gVisor's userspace
// TCP/IP stack, so tests get a real WireGuard handshake and real TCP without
// root or a kernel interface.
//
// TEST-ONLY: import this package exclusively from _test.go files. It pulls in
// gVisor, which must never be linked into the relnet binary
// (check: go version -m bin/relnet | grep gvisor → nothing).
//
// Frozen in M2 F0: only types and signature assertions live here; the
// implementation is in netstack.go (stream A).
package wgnetstack

import (
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// NewFunc is the frozen signature of New: a netstack TUN with addr as its
// only local address (netstack needs the IP at creation time) and the
// *netstack.Net used to Dial/Listen inside the tunnel.
type NewFunc func(addr netip.Addr, mtu int) (tun.Device, *netstack.Net, error)

var _ NewFunc = New
