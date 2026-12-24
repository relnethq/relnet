package agent

import (
	"context"
	"slices"

	"relnet/internal/clock"
	cc "relnet/internal/controlclient"
	"relnet/internal/netmon"
	"relnet/internal/pathbind"
	"relnet/internal/pathsel"
)

// Network changes, the macOS router's uplink and the exit node without
// relay (M6, stream X; Q17, Q21, Q22, SP11, SP12). Signatures frozen in
// run.go.

// routerSleeps (macOS, router_darwin.go) says whether the machine may
// sleep on its own; nil elsewhere.
var routerSleeps func(ctx context.Context) (detail string, sleeps bool, err error)

// uplinkRefresher is a forwarder whose uplink follows the default route
// (the macOS one: fwd_darwin.go).
type uplinkRefresher interface {
	RefreshUplink(ctx context.Context) (string, error)
}

// rebindStart runs after routerStart. It watches the network (Deps.NetMon,
// netmon.Watch: macOS's routing socket) and, on each change of the default
// route (Q21: back in < 5 s), rebinds: netChanged. For a router it also
// warns once if the machine may sleep (macOS beta, Q17) and re-reads the
// uplink every routerHeartbeat. It returns at once; its goroutines end
// with ctx.
func (a *agent) rebindStart(ctx context.Context) {
	a.routerSleepWarn(ctx)
	watch := a.d.NetMon
	if watch == nil {
		watch = netmon.Watch
	}
	changes := make(chan struct{}, 1)
	go func() {
		err := watch(ctx, func() {
			select {
			case changes <- struct{}{}:
			default: // one pending is enough
			}
		})
		if err != nil && ctx.Err() == nil {
			a.logf("relnet: network change detection off: %v (after a network change, run relnet down and up)", err)
		}
	}()
	go a.rebindLoop(ctx, changes)
}

func (a *agent) rebindLoop(ctx context.Context, changes <-chan struct{}) {
	defer forgetBypassHTTP(a.client.HTTP)
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			a.netChanged(ctx)
		case <-a.clk.After(routerHeartbeat):
			a.routerUplink(ctx)
		}
	}
}

// netChanged follows a new default route (another Wi-Fi, a hotspot): the
// NAT traversal socket is reopened (Bypass, IP_BOUND_IF, applies to the
// new interface) and its paths probed again, the relay redialed, the
// control's connections dropped so they are redialed (bound again), and
// a router's NAT moves to the new uplink. The new candidates are
// published by runTraversal (the Bind signals Changes).
func (a *agent) netChanged(ctx context.Context) {
	a.logf("relnet: network changed: rebinding")
	if a.dp != nil && a.dp.Paths != nil {
		if err := a.dp.Paths.Rebind(); err != nil {
			a.logf("relnet: rebinding the WireGuard socket: %v (retried on the next network change)", err)
		}
	}
	closeBypassConns(a.client.HTTP)
	a.routerUplink(ctx)
}

// routerSleepWarn: Q17, a Mac router is "beta" and says so when it may
// sleep (pmset).
func (a *agent) routerSleepWarn(ctx context.Context) {
	a.router.mu.Lock()
	active := a.router.active
	a.router.mu.Unlock()
	if !active || routerSleeps == nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, routerOpTimeout)
	defer cancel()
	detail, sleeps, err := routerSleeps(cctx)
	switch {
	case err != nil:
		a.logf("relnet: subnet router on macOS (beta): cannot tell whether this Mac sleeps (%v); if it sleeps, its routes go down", err)
	case sleeps:
		a.logf("relnet: subnet router on macOS (beta): this Mac may sleep (%s) and its routes go down meanwhile; prevent it (System Settings, or `sudo pmset -a sleep 0`) or use a Linux router for an office", detail)
	default:
		a.logf("relnet: subnet router on macOS (beta)")
	}
}

// routerUplink re-reads the uplink of a forwarding router whose forwarder
// follows the default route (macOS: the pf NAT moves to the new
// interface). Errors are logged; the next heartbeat retries.
func (a *agent) routerUplink(ctx context.Context) {
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.up {
		return
	}
	u, ok := r.fwd.(uplinkRefresher)
	if !ok {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, routerOpTimeout)
	defer cancel()
	switch n, err := u.RefreshUplink(cctx); {
	case err != nil:
		a.logf("relnet: subnet router: following the default route: %v", err)
	case n != "":
		a.logf("relnet: subnet router: the uplink is now %s (NAT moved)", n)
	}
}

// exitTraversal is traversalConfig when the map has no relays (Q22, SP12):
// with an exit node in use (Options.ExitNode; traversalConfig already left
// out the kernel backend), a pathbind.Config without Relay: UDP only,
// through Config.Listen so Bypass keeps WireGuard's socket off the exit
// (wireguard-go's own socket cannot be marked or bound, H23). Probes and
// the probe key work as with a relay, so probe-capable peers find their
// direct path; legacy peers keep their real endpoints. Without an exit
// node: nil, as in M5.1 (wireguard-go's own socket). A relay that appears
// later is not used until the next start (as in M3).
func (a *agent) exitTraversal(ctx context.Context, m *cc.NetMap) *pathbind.Config {
	if a.o.ExitNode == "" {
		return nil
	}
	key, pub, err := newProbeKey()
	if err != nil {
		a.logf("relnet: exit node without relay: probe key: %v", err)
		return nil
	}
	a.trav = &traversal{pub: pub, seen: slices.Clone(m.Relays), relays: make(chan []cc.Relay, 1)}
	var listen pathbind.ListenFunc
	if a.d.Bypass != nil {
		listen = bypassListen(a.d.Bypass)
	}
	return &pathbind.Config{
		Listen: listen,
		Probe:  key,
		NoLAN:  a.o.NoLANEndpoints,
		Path:   pathsel.Config{DirectFirst: true, Force: pathsel.Kind(a.o.ForcePath)},
		Clock:  clock.Real(),
		Logf:   a.logf,
	}
}
