package wg

import (
	"fmt"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

// OpenTUN creates a utun device: name "" or "utun" takes the next free utunN,
// "utunN" asks for that one. utun devices die with the process.
func OpenTUN(name string, mtu int) (tun.Device, string, error) {
	if name == "" {
		name = "utun"
	}
	n, ok := strings.CutPrefix(name, "utun")
	if !ok || len(n) > 4 || strings.Trim(n, "0123456789") != "" {
		return nil, "", fmt.Errorf("wg: macOS interface name must be utun or utunN, got %q", name)
	}
	return createTUN(name, mtu)
}
