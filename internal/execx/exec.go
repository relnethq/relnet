package execx

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// New returns the OS command runner: os/exec, no shell, LC_ALL=C so output
// parsing does not depend on the locale.
func New() Runner { return osRunner{} }

type osRunner struct{}

func (osRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return run(ctx, nil, name, args)
}

func (osRunner) RunInput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return run(ctx, stdin, name, args)
}

func run(ctx context.Context, stdin []byte, name string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		// argv never carries secrets (they go through stdin), so it is safe
		// to put it in the error together with the command's own message.
		msg := strings.TrimSpace(string(out))
		if len(msg) > 512 {
			msg = msg[:512] + "…"
		}
		if msg != "" {
			return out, fmt.Errorf("%s: %w: %s", strings.Join(append([]string{name}, args...), " "), err, msg)
		}
		return out, fmt.Errorf("%s: %w", strings.Join(append([]string{name}, args...), " "), err)
	}
	return out, nil
}
