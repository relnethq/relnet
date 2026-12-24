package agent

// NAT traversal wiring (M3): the agent picks a relay from the network map,
// hands NewDataplane a pathbind.Config, and, when the dataplane runs on a
// pathbind.Bind (Dataplane.Paths), publishes its ephemeral probe key and
// its discovered endpoints, puts probe-capable peers at their virtual
// endpoints and reports each peer's path in status.json. Without a Bind
// (kernel WireGuard) it only warns about peers it cannot reach. Every
// traversal timer runs on real time (the injected clock is for
// expiries); the kernel warning follows the M2 rotation's clock.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"relnet/internal/clock"
	cc "relnet/internal/controlclient"
	"relnet/internal/pathbind"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/relay"
	"relnet/internal/wg"
)

// newProbeKey makes the ephemeral probe key of this run: kept in memory
// only (never in state.json, status.json or logs). Tests replace it.
var newProbeKey = func() (*probe.Key, [32]byte, error) {
	k, err := probe.NewKey()
	if err != nil {
		return nil, [32]byte{}, err
	}
	return k, k.Public(), nil
}

// errNoRelay: the network map lists no usable relay (any more).
var errNoRelay = errors.New("no usable relay in the network map")

// traversal is the NAT traversal state of a running agent.
type traversal struct {
	pub   [32]byte               // probe public key, published as probe_key
	relay atomic.Pointer[string] // resolved relay URL; nil = none usable

	seen   []cc.Relay      // relays of the last map (main loop only)
	relays chan []cc.Relay // to runTraversal, capacity 1 (latest wins)
}

// relayInfo is a usable relay: its URL resolved and checked, its STUN
// servers as listed.
type relayInfo struct {
	url  string
	stun []string
}

// pickRelay returns the first usable relay of rs (checkRelayURL).
func (a *agent) pickRelay(rs []cc.Relay) (relayInfo, bool) {
	for _, r := range rs {
		u, err := relayURL(a.o.ControlURL, r.URL, a.o.Insecure)
		if err != nil {
			a.logf("relnet: ignoring relay %q: %v", r.ID, err)
			continue
		}
		return relayInfo{url: u, stun: r.STUN}, true
	}
	return relayInfo{}, false
}

// relayURL resolves ref against the control URL and checks it (P7, P18):
// http(s) only, no credentials, the same host and port as the control
// server (the node key never goes to another origin), and plain http only
// to loopback or with insecure.
func relayURL(control, ref string, insecure bool) (string, error) {
	abs, err := cc.ResolveURL(control, ref)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(abs)
	if err != nil {
		return "", err
	}
	c, err := url.Parse(control)
	if err != nil {
		return "", err
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", fmt.Errorf("relay URL %s: scheme must be http or https", abs)
	case u.User != nil:
		return "", fmt.Errorf("relay URL %s: credentials are not allowed", abs)
	case !strings.EqualFold(u.Hostname(), c.Hostname()) || port(u) != port(c):
		return "", fmt.Errorf("relay URL %s is not on the control server's host %s (the node key is only sent there)", abs, c.Host)
	case u.Scheme == "http" && !insecure && !isLoopback(u.Hostname()):
		return "", fmt.Errorf("refusing plain http:// relay %s on a non-loopback host (node keys would travel in clear); use https:// or -insecure", abs)
	}
	return abs, nil
}

// port is u's port, or the scheme's default.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// resolveSTUN turns a relay's STUN list ("host:port"; an empty host is the
// control server's host) into addresses. Unresolvable entries are skipped.
func (a *agent) resolveSTUN(ctx context.Context, list []string) []netip.AddrPort {
	var out []netip.AddrPort
	c, _ := url.Parse(a.o.ControlURL)
	for _, s := range list {
		host, p, err := net.SplitHostPort(s)
		n, perr := strconv.ParseUint(p, 10, 16)
		if err != nil || perr != nil || n == 0 {
			a.logf("relnet: ignoring STUN server %q: not host:port", s)
			continue
		}
		if host == "" && c != nil {
			host = c.Hostname()
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip}
		} else {
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			addrs, err = net.DefaultResolver.LookupNetIP(rctx, "ip", host)
			cancel()
			if err != nil {
				a.logf("relnet: STUN server %s: %v", s, err)
				continue
			}
		}
		for _, ip := range addrs {
			ap := netip.AddrPortFrom(ip.Unmap().WithZone(""), uint16(n))
			if !slices.Contains(out, ap) {
				out = append(out, ap)
			}
		}
	}
	return out
}

// traversalConfig is DataplaneConfig.Traversal for a first map m: nil for
// the kernel backend, without a usable relay, or if no probe key can be
// made (then peers are reached directly, as in M2).
func (a *agent) traversalConfig(ctx context.Context, m *cc.NetMap) *pathbind.Config {
	if a.o.Backend == wg.BackendKernel || m == nil {
		return nil
	}
	if len(m.Relays) == 0 {
		return a.exitTraversal(ctx, m) // M6, Q22 (rebind_glue.go, X)
	}
	ri, ok := a.pickRelay(m.Relays)
	if !ok {
		return nil
	}
	key, pub, err := newProbeKey()
	if err != nil {
		a.logf("relnet: NAT traversal off: probe key: %v", err)
		return nil
	}
	t := &traversal{pub: pub, seen: slices.Clone(m.Relays), relays: make(chan []cc.Relay, 1)}
	t.relay.Store(&ri.url)
	a.trav = t
	hc := a.client.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	var listen pathbind.ListenFunc
	if a.d.Bypass != nil {
		listen = bypassListen(a.d.Bypass) // M5: off the exit node
	}
	return &pathbind.Config{
		Listen: listen,
		// Every dial authenticates with the node key in force at that
		// moment (M4, H15: a key rotation swaps it while the relay runs).
		Relay: func(ctx context.Context) (relay.Conn, error) {
			u := t.relay.Load()
			if u == nil {
				return nil, errNoRelay
			}
			return relay.Dial(ctx, hc, *u, a.client.CurrentToken())
		},
		Probe: key,
		STUN:  a.resolveSTUN(ctx, ri.stun),
		NoLAN: a.o.NoLANEndpoints,
		Path:  pathsel.Config{DirectFirst: true, Force: pathsel.Kind(a.o.ForcePath)},
		Clock: clock.Real(),
		Logf:  a.logf,
	}
}

// publishProbeKey publishes the probe key (and the current candidates,
// which also clears those of a previous run) until it succeeds, ctx ends
// or the server refuses it for good. Real-time backoff. It returns the
// candidates it published (nil if none were).
func (a *agent) publishProbeKey(ctx context.Context) []string {
	pub := base64.StdEncoding.EncodeToString(a.trav.pub[:])
	var b backoff
	for {
		cands := a.candidates()
		_, err := a.client.PatchSelf(ctx, cc.SelfUpdate{ProbeKey: &pub, DiscoveredEndpoints: cands})
		if err == nil {
			return cands
		}
		if ctx.Err() != nil {
			return nil
		}
		if !retryable(err) {
			a.logf("relnet: publishing the probe key: %v (peers cannot probe this node)", err)
			return nil
		}
		wait := b.next()
		a.logf("relnet: publishing the probe key: %v (retrying in %s)", redactErr(err), wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// Discovered endpoints are published once they have been stable for
// discoveredStable, at most once every discoveredGap (P17), on real time.
var (
	discoveredStable = time.Second
	discoveredGap    = 10 * time.Second
)

// runTraversal is the agent's NAT traversal work next to the main loop,
// until ctx ends: publish the probe key, then follow the Bind (Changes:
// republish status, publish its candidates as discovered_endpoints) and
// the map's relays (relay URL, STUN servers).
func (a *agent) runTraversal(ctx context.Context) {
	published := a.publishProbeKey(ctx)
	if ctx.Err() != nil {
		return
	}
	var (
		lastPatch time.Time // the probe key PATCH does not count
		b         backoff
	)
	timer := time.NewTimer(0)
	defer timer.Stop()
	if !slices.Equal(a.candidates(), published) {
		timer.Reset(discoveredStable)
	} else {
		timer.Stop()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case rs := <-a.trav.relays:
			a.applyRelays(ctx, rs)
		case <-a.dp.Paths.Changes():
			a.poke() // paths changed: status.json
			if !slices.Equal(a.candidates(), published) {
				timer.Reset(discoveredStable) // debounce: wait until stable
			}
		case <-timer.C:
			cur := a.candidates()
			if slices.Equal(cur, published) {
				continue
			}
			if !lastPatch.IsZero() {
				if wait := discoveredGap - time.Since(lastPatch); wait > 0 {
					timer.Reset(wait)
					continue
				}
			}
			lastPatch = time.Now()
			_, err := a.client.PatchSelf(ctx, cc.SelfUpdate{DiscoveredEndpoints: cur})
			switch {
			case err == nil:
				published, b = cur, backoff{}
			case ctx.Err() != nil:
				return
			case retryable(err):
				wait := b.next()
				a.logf("relnet: publishing discovered endpoints: %v (retrying in %s)", redactErr(err), wait.Round(time.Millisecond))
				timer.Reset(wait)
			default:
				a.logf("relnet: publishing discovered endpoints: %v", err)
				published = cur // do not insist on a list the server refuses
			}
		}
	}
}

// applyRelays follows a change of the map's relays: the relay the Bind
// dials and the STUN servers it asks.
func (a *agent) applyRelays(ctx context.Context, rs []cc.Relay) {
	ri, ok := a.pickRelay(rs)
	if !ok {
		a.trav.relay.Store(nil)
		a.dp.Paths.SetSTUN(nil)
		a.logf("relnet: the network map has no usable relay any more: peers are reached directly only")
		return
	}
	a.trav.relay.Store(&ri.url)
	a.dp.Paths.SetSTUN(a.resolveSTUN(ctx, ri.stun))
}

// relaysChanged hands a new relay list to runTraversal (latest wins).
func (a *agent) relaysChanged(rs []cc.Relay) {
	if a.trav == nil || reflect.DeepEqual(rs, a.trav.seen) {
		return
	}
	a.trav.seen = slices.Clone(rs)
	select {
	case <-a.trav.relays:
	default:
	}
	a.trav.relays <- a.trav.seen
}

// peerPath is the status of a peer's path (StatusPeer.path and rtt_ms):
// legacy without NAT traversal or without probe key, else the Bind's route.
func (a *agent) peerPath(paths map[[32]byte]pathsel.Route, managed bool, key [32]byte) (string, *float64) {
	if a.trav == nil || !managed {
		return string(pathsel.Legacy), nil
	}
	r, ok := paths[key]
	if !ok || r.Kind == "" {
		return string(pathsel.None), nil
	}
	if r.RTT <= 0 {
		return string(r.Kind), nil
	}
	ms := float64(r.RTT.Microseconds()) / 1000
	return string(r.Kind), &ms
}

// reaffirm puts managed peers back at their virtual endpoint if wireguard-go
// moved them (roaming must never replace it: PROTOCOL-M3 §2.4). Apply only
// sends an endpoint that differs from the last applied one, so the peer is
// applied once without endpoint and once with it; the session is kept.
func (a *agent) reaffirm() {
	if a.trav == nil || a.cfg == nil {
		return
	}
	st, err := a.dp.Dev.Status()
	if err != nil {
		return
	}
	live := map[[32]byte]netip.AddrPort{}
	for _, p := range st {
		live[p.PublicKey] = p.Endpoint
	}
	want := *a.cfg
	cleared := want
	cleared.Peers = slices.Clone(want.Peers)
	moved := false
	for i, p := range want.Peers {
		ep, ok := live[p.PublicKey]
		if !ok || !p.Endpoint.IsValid() || !ep.IsValid() || ep == p.Endpoint || !pathbind.VirtualPrefix.Contains(p.Endpoint.Addr()) {
			continue
		}
		a.logf("relnet: peer %s: WireGuard moved it to %s; restoring its virtual endpoint",
			base64.StdEncoding.EncodeToString(p.PublicKey[:]), ep)
		cleared.Peers[i].Endpoint = netip.AddrPort{}
		moved = true
	}
	if !moved {
		return
	}
	if err := a.dp.Dev.Apply(cleared); err != nil {
		a.logf("relnet: wireguard: %v", err)
		a.cfg = nil // reconcile applies want again
		return
	}
	if err := a.dp.Dev.Apply(want); err != nil {
		a.logf("relnet: wireguard: %v", err)
		a.cfg = nil
	}
}

// unreachable tracks, without NAT traversal, how long a peer has had no
// session (warnUnreachable).
type unreachable struct {
	since  time.Time
	warned bool
}

// warnUnreachable logs once per peer when, without NAT traversal (kernel
// WireGuard), a peer still has no session after every endpoint was tried
// for EndpointRotation and the network has a relay this dataplane cannot
// use (P3).
func (a *agent) warnUnreachable() {
	if a.dp.Paths != nil || a.m == nil || len(a.m.Relays) == 0 || a.cfg == nil {
		return
	}
	st, err := a.dp.Dev.Status()
	if err != nil {
		return
	}
	hs := map[[32]byte]time.Time{}
	for _, p := range st {
		hs[p.PublicKey] = p.LastHandshake
	}
	names := map[[32]byte]string{}
	for _, p := range a.m.Peers {
		if k, err := parseKey(p.PublicKey); err == nil {
			names[k] = p.Name
		}
	}
	if a.unreach == nil {
		a.unreach = map[[32]byte]*unreachable{}
	}
	now := a.clk.Now()
	seen := map[[32]byte]bool{}
	for _, p := range a.cfg.Peers {
		k := p.PublicKey
		seen[k] = true
		u := a.unreach[k]
		if u == nil {
			u = &unreachable{since: now}
			a.unreach[k] = u
		}
		if h := hs[k]; !h.IsZero() && now.Sub(h) < handshakeFresh {
			u.since, u.warned = now, false
			continue
		}
		tries := 1
		if s := a.eps[k]; s != nil && len(s.cands) > 1 {
			tries = len(s.cands)
		}
		if !u.warned && now.Sub(u.since) >= time.Duration(tries)*EndpointRotation {
			u.warned = true
			a.logf("relnet: peer %s is not reachable directly; the network has a relay but kernel WireGuard cannot use it (run relnet up -backend userspace for NAT traversal)", names[k])
		}
	}
	for k := range a.unreach {
		if !seen[k] {
			delete(a.unreach, k)
		}
	}
}

// candidates are the Bind's own endpoints to publish (at most 8, as the
// API allows), never nil.
func (a *agent) candidates() []string {
	out := []string{}
	for _, c := range a.dp.Paths.Candidates() {
		if len(out) == maxDiscovered {
			break
		}
		if s := c.String(); !strings.Contains(s, "%") {
			out = append(out, s)
		}
	}
	return out
}

// maxDiscovered is the most discovered_endpoints the API accepts.
const maxDiscovered = 8

// retryable: network errors, 5xx and 429 are retried; 401 is left to the
// netmap poll (it ends the agent); other API errors are final.
func retryable(err error) bool {
	var ce *cc.Error
	if errors.As(err, &ce) {
		return ce.Status >= 500 || ce.Status == http.StatusTooManyRequests
	}
	var re *cc.RequestError
	return !errors.As(err, &re)
}
