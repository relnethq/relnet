package netmon

import (
	"context"
	"errors"
	"time"
)

var errStopped = errors.New("netmon: routing socket closed")

// settle is how long the routing socket must stay quiet before the network
// is looked at: a Wi-Fi switch is a burst of messages (link down, address
// gone, default route deleted, DHCP, new address, new default route).
const settle = 300 * time.Millisecond

// coalesce turns raw notifications (events) into calls to changed: after
// each burst (settle without events) it reads fingerprint (the default
// route and its interface's addresses) and calls changed only if it
// differs from the last one reported. Offline ("" fingerprint) is never
// reported: with no default route a new socket could not be bound
// anywhere, and an unbound socket would loop through an exit node's
// routes; the next network brings a new fingerprint. Our own routes (the
// mesh, an exit node's 0/1 + 128/1) do not change the fingerprint, so
// they never trigger a rebind. Returns ctx's error, or errStopped when
// events is closed.
func coalesce(ctx context.Context, events <-chan struct{}, fingerprint func() string, wait time.Duration, changed func()) error {
	last := fingerprint()
	var timer <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-events:
			if !ok {
				return errStopped // the reader failed
			}
			timer = time.After(wait)
		case <-timer:
			timer = nil
			fp := fingerprint()
			if fp == "" || fp == last {
				continue
			}
			last = fp
			changed()
		}
	}
}
