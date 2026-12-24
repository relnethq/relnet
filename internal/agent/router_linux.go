package agent

import (
	"relnet/internal/execx"
	"relnet/internal/fwd"
)

// osForwarder is the forwarder of a Linux subnet router or exit node
// (stream F).
func osForwarder() (fwd.Forwarder, error) { return fwd.New(execx.New()), nil }
