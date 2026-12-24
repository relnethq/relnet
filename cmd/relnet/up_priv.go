package main

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// U14: relnet up creates a network interface (kernel WireGuard, or a TUN
// device for wireguard-go: the userspace backend too) and sets its
// addresses and routes, so it needs root, or CAP_NET_ADMIN on Linux. It
// checks that before talking to the control server: otherwise the node
// registered, spending a single-use auth key, and then failed to create
// the interface.

// capNetAdmin is CAP_NET_ADMIN's bit in /proc/self/status's CapEff.
const capNetAdmin = 12

// checkUpPrivileges says why this process cannot bring up the interface
// (nil when it can, or on systems relnet up does not check). capEff reads
// the effective capabilities (Linux).
func checkUpPrivileges(goos string, euid int, capEff func() (uint64, error)) error {
	switch goos {
	case "linux":
		if euid == 0 {
			return nil
		}
		if c, err := capEff(); err == nil && c&(1<<capNetAdmin) != 0 {
			return nil
		}
		return errors.New("needs root (or CAP_NET_ADMIN) to create the network interface, with either backend; " +
			"nothing was registered: run it with sudo, or install it as a service with sudo relnet service install")
	case "darwin":
		if euid == 0 {
			return nil
		}
		return errors.New("needs root to create the utun interface, with either backend; " +
			"nothing was registered: run it with sudo, or install it as a service with sudo relnet service install")
	}
	return nil
}

// procCapEff reads CapEff from /proc/self/status.
func procCapEff() (uint64, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	return parseCapEff(string(b))
}

func parseCapEff(status string) (uint64, error) {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		}
	}
	return 0, errors.New("no CapEff in /proc/self/status")
}
