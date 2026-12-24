//go:build !linux && !darwin

package selfupdate

import (
	"context"
	"errors"

	"relnet/internal/execx"
)

// DefaultPaths are the paths of relnet's service on other systems (none).
func DefaultPaths() Paths {
	return Paths{}
}

// errNoService: relnet service knows systemd and launchd.
var errNoService = errors.New("relnet service: only Linux (systemd) and macOS (launchd)")

// noService is the service nobody has here.
type noService struct{}

// NewService returns the Service of this OS.
func NewService(x execx.Runner, p Paths) Service { return noService{} }

func (noService) Install(ctx context.Context, c ServiceConfig) error { return errNoService }
func (noService) Uninstall(ctx context.Context, purge bool) error    { return errNoService }
func (noService) Status(ctx context.Context) (*ServiceStatus, error) { return nil, errNoService }
func (noService) SetArgs(ctx context.Context, args []string, ready func(pid int) bool) error {
	return errNoService
}
