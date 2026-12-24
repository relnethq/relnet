//go:build !linux

package via

import (
	"context"
	"errors"

	"relnet/internal/execx"
)

// Open fails: routers with a site are Linux only (Q13).
func Open(ctx context.Context, x execx.Runner, c DeviceConfig) (Device, error) {
	return nil, errors.New("via: 4via6 routers are Linux only")
}
