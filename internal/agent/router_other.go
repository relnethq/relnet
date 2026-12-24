//go:build !linux && !darwin

package agent

import (
	"fmt"
	"runtime"

	"relnet/internal/fwd"
)

// osForwarder: only Linux and macOS route.
func osForwarder() (fwd.Forwarder, error) {
	return nil, fmt.Errorf("only Linux and macOS can be a subnet router or exit node (this is %s)", runtime.GOOS)
}
