package selfupdate

import "relnet/internal/execx"

// DefaultPaths are the paths of relnet's service on Linux.
func DefaultPaths() Paths {
	return Paths{
		Binary: "/usr/local/libexec/relnet/relnet", Link: "/usr/local/bin/relnet", Launcher: "/usr/local/libexec/relnet/launch",
		Args: "/etc/relnet/up.args", AuthKey: "/etc/relnet/authkey",
		State: "/var/lib/relnet", Unit: "/etc/systemd/system/" + SystemdUnit,
	}
}

// NewService returns the Service of this OS.
func NewService(x execx.Runner, p Paths) Service {
	return &service{x: x, p: p, m: systemd{x: x, p: p}}
}
