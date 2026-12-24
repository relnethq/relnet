package wgnetstack

import (
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// New creates a netstack-backed TUN whose only address is addr.
func New(addr netip.Addr, mtu int) (tun.Device, *netstack.Net, error) {
	return netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
}
