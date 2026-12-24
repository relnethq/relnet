package selfupdate

import "relnet/internal/execx"

// DefaultPaths are the paths of relnet's service on macOS.
func DefaultPaths() Paths {
	return Paths{
		Binary: "/usr/local/libexec/relnet/relnet", Link: "/usr/local/bin/relnet", Launcher: "/usr/local/libexec/relnet/launch",
		Args: "/etc/relnet/up.args", AuthKey: "/etc/relnet/authkey",
		State: "/Library/Application Support/relnet", Unit: "/Library/LaunchDaemons/" + LaunchdLabel + ".plist",
		Log: "/var/log/relnet.log",
	}
}

// NewService returns the Service of this OS.
func NewService(x execx.Runner, p Paths) Service {
	return &service{x: x, p: p, m: launchd{x: x, p: p}}
}
