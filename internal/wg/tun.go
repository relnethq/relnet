package wg

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"
)

// DefaultLinuxIface is the interface name used on Linux (TUN or kernel
// WireGuard) when none is given.
const DefaultLinuxIface = "relnet0"

func createTUN(name string, mtu int) (tun.Device, string, error) {
	t, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, "", fmt.Errorf("wg: create tun %s: %w", name, err)
	}
	real, err := t.Name()
	if err != nil {
		t.Close()
		return nil, "", fmt.Errorf("wg: tun name: %w", err)
	}
	return t, real, nil
}
