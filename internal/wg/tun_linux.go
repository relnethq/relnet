package wg

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"

	"relnet/internal/execx"
)

// OpenTUN creates the TUN device name ("" = relnet0). It is not persistent:
// the kernel removes it when the process exits, even after kill -9.
func OpenTUN(name string, mtu int) (tun.Device, string, error) {
	if name == "" {
		name = DefaultLinuxIface
	}
	if err := execx.CheckIfname(name); err != nil {
		return nil, "", fmt.Errorf("wg: %w", err)
	}
	return createTUN(name, mtu)
}
