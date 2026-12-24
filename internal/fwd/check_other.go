//go:build !linux

package fwd

import (
	"context"
	"net/netip"
)

var _ CheckReturnFunc = CheckReturn

// CheckReturn needs a Linux router (Q14).
func CheckReturn(ctx context.Context, from, to netip.Addr) (bool, error) {
	return false, ErrCheckUnsupported
}
