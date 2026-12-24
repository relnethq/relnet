//go:build !darwin

package netmon

import "context"

// Watch outside macOS never calls changed: it waits for ctx (M6 keeps
// M5's behaviour on Linux).
func Watch(ctx context.Context, changed func()) error {
	<-ctx.Done()
	return ctx.Err()
}
