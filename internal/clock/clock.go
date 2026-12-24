// Package clock abstracts time so the control server, the agent and their
// tests can share a fake clock (clock/fake) whose Advance fires due timers.
//
// Frozen in M2 F0.
package clock

import "time"

// Clock is the time source used for domain time (expiries, backoffs, local
// timers). Network I/O timeouts stay on real time.
type Clock interface {
	Now() time.Time
	// After is like time.After.
	After(d time.Duration) <-chan time.Time
	// AfterFunc is like time.AfterFunc; stop reports whether it prevented f
	// from running.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// Real returns the system clock.
func Real() Clock { return realClock{} }

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (realClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}
