//go:build !linux && !darwin

package sockopt

// newBypass: no bypass on this OS yet.
func newBypass(mark uint32) Bypass { return nil }
