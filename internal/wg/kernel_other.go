//go:build !linux

package wg

import (
	"context"
	"errors"

	"relnet/internal/execx"
)

var errKernelLinuxOnly = errors.New("wg: the kernel backend is only available on Linux")

// KernelAvailable is always false off Linux.
func KernelAvailable(ctx context.Context, x execx.Runner) (bool, error) {
	return false, errKernelLinuxOnly
}

// NewKernel always fails off Linux.
func NewKernel(ctx context.Context, x execx.Runner, ifname string, logf func(format string, args ...any)) (Device, string, error) {
	return nil, "", errKernelLinuxOnly
}
