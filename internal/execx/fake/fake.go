// Package fake is a recording execx.Runner for golden-argv tests.
//
// Frozen in M2 F0.
package fake

import (
	"context"
	"slices"
	"strings"
	"sync"

	"relnet/internal/execx"
)

var _ execx.Runner = (*Runner)(nil)

// Call is one recorded command.
type Call struct {
	Name  string
	Args  []string
	Stdin []byte // nil for Run
}

// Argv returns name followed by args, space-joined (for golden comparisons).
func (c Call) Argv() string { return strings.Join(append([]string{c.Name}, c.Args...), " ") }

// Response is a programmed result.
type Response struct {
	Out []byte
	Err error
}

// Runner records every call. A call's result is, in order: Responses[argv]
// if present, else Func(call) if set, else empty output and nil error.
type Runner struct {
	mu        sync.Mutex
	calls     []Call
	Responses map[string]Response
	Func      func(Call) ([]byte, error)
}

func (r *Runner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.do(Call{Name: name, Args: slices.Clone(args)})
}

func (r *Runner) RunInput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return r.do(Call{Name: name, Args: slices.Clone(args), Stdin: slices.Clone(stdin)})
}

func (r *Runner) do(c Call) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, c)
	resp, ok := r.Responses[c.Argv()]
	f := r.Func
	r.mu.Unlock()
	if ok {
		return resp.Out, resp.Err
	}
	if f != nil {
		return f(c)
	}
	return nil, nil
}

// Calls returns a copy of the recorded calls.
func (r *Runner) Calls() []Call {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// Argvs returns the recorded calls as argv strings.
func (r *Runner) Argvs() []string {
	var out []string
	for _, c := range r.Calls() {
		out = append(out, c.Argv())
	}
	return out
}

// Reset forgets recorded calls.
func (r *Runner) Reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}
