// Package netmon tells the agent when the machine's network changed (new
// Wi-Fi, an interface up or down, a new default route), so it can rebind
// its socket (pathbind.Bind.Rebind) and re-read the uplink (macOS router)
// at once instead of waiting for timeouts.
//
// Frozen in M6 F0: only types here (docs/PROTOCOL-M6.md; stream X).
// macOS watches the routing socket (PF_ROUTE, netmon_darwin.go);
// elsewhere Watch only waits for ctx (Linux keeps M5's behaviour). Test
// double: netmon/fake.
package netmon

import "context"

// WatchFunc is the frozen signature of Watch: it calls changed (never
// concurrently with itself; bursts may be coalesced) after each change of
// the network configuration, until ctx is done; then it returns ctx's
// error. Another error means it could not watch (the caller goes on
// without).
type WatchFunc func(ctx context.Context, changed func()) error

var _ WatchFunc = Watch
