package wg

import (
	"context"

	"relnet/internal/execx"
)

// KernelAvailable reports whether the kernel backend can be used: `ip`, `wg`
// and `nft` are installed and the kernel can create a wireguard link (checked
// by creating and deleting a throwaway interface, so it needs root).
func KernelAvailable(ctx context.Context, x execx.Runner) (bool, error) {
	return kernelAvailable(ctx, x)
}

// NewKernel creates the kernel WireGuard interface ifname ("" = relnet0),
// replacing a stale one left by a previous run. Close deletes it.
func NewKernel(ctx context.Context, x execx.Runner, ifname string, logf func(format string, args ...any)) (Device, string, error) {
	return newKernel(ctx, x, ifname, logf)
}
