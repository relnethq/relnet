// Package sockopt keeps relnet's own sockets off the mesh while an exit
// node carries the default route (M5, docs/PROTOCOL-M5.md "Client"): the
// control API, the relay, the WireGuard/pathbind UDP socket and STUN. On
// Linux it sets SO_MARK to netcfg.ExitMark (policy routing sends marked
// traffic through the main table); on macOS IP_BOUND_IF to the physical
// interface of the default route (SP7).
//
// Frozen in M5 F0: only types here. Implementation (stream C, C3/C4):
// sockopt.go and per-GOOS files.
package sockopt

import "syscall"

// Bypass is a net.Dialer / net.ListenConfig Control function: it marks or
// binds the socket so it never goes through the mesh. nil = no bypass (no
// exit node in use). The agent passes the same Bypass to the four kinds of
// socket (agent.Deps.Bypass).
type Bypass func(network, address string, c syscall.RawConn) error

// NewFunc is the frozen signature of New: the Bypass of this OS (mark is
// the Linux fwmark; ignored on macOS), or nil where there is none.
type NewFunc func(mark uint32) Bypass

var _ NewFunc = New
