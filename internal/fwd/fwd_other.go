//go:build !linux && !darwin

package fwd

import (
	"context"
	"errors"
	"net/netip"

	"relnet/internal/execx"
)

// Elsewhere relnet never routes (Up fails).

var errOther = errors.New("fwd: routing needs Linux or macOS")

// New implements NewFunc (Up fails).
func New(x execx.Runner) Forwarder { return otherForwarder{} }

type otherForwarder struct{}

var _ ForwarderV3 = otherForwarder{}

func (otherForwarder) Up(ctx context.Context, ifname string, snat bool) error { return errOther }
func (otherForwarder) UpWith(ctx context.Context, c Config) error             { return errOther }
func (otherForwarder) Down(ctx context.Context) error                         { return nil }

// SetRoutes (M7): no forwarding outside Linux and macOS.
func (otherForwarder) SetRoutes(ctx context.Context, routes []netip.Prefix) error { return errOther }
