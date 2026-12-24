// Package execx runs external commands without a shell, behind an interface
// tests can replace (execx/fake). The agent runs as root and feeds these
// commands data that came from the control server, so arguments are always
// passed as argv, never through sh -c.
//
// Frozen in M2 F0: only types here; the implementation is in exec.go (stream A).
package execx

import "context"

// Runner executes name with args (no shell) and returns its combined output.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunInput is Run with stdin. Secrets (e.g. `wg setconf <if> /dev/stdin`
	// for the kernel backend) go through stdin, never argv.
	RunInput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// NewFunc is the frozen signature of New.
type NewFunc func() Runner

var _ NewFunc = New
