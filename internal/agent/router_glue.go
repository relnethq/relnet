package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
)

// Subnet router and exit node (M5 stream F; docs/PROTOCOL-M5.md
// "Router"). Signatures frozen in run.go.
//
// Order, always (never forward unfiltered):
//
//  1. routerStart: the filter becomes a router (filter.SetForward): its
//     forward chain, default deny, is there from the dataplane's start and
//     now honours Rule.Dst/Internet.
//  2. the loop's reconcile loads the map's rules into the filter;
//  3. routerOnMap, after that Set succeeded: Forwarder.Up (ip_forward=1,
//     masquerade).
//
// routerStop goes backwards: Forwarder.Down (ip_forward restored), then the
// filter stops forwarding; the dataplane teardown removes the table last.

const (
	// routerHeartbeat keeps the router's last_seen_at fresh: the control
	// server takes a router for dead after 25 s without news (primary
	// failover, PROTOCOL-M5 §3.2) and the netmap long-poll only reports
	// every 30 s (pollWait, frozen in run.go). Plays the role of the plan's
	// "wait=10".
	routerHeartbeat = 10 * time.Second
	routerOpTimeout = 10 * time.Second
	resolveTimeout  = 5 * time.Second
)

// routerState is F's state (a.router).
type routerState struct {
	mu     sync.Mutex
	active bool          // routerStart succeeded
	fwd    fwd.Forwarder // nil until routerStart
	up     bool          // fwd.Up succeeded
	upV6   bool          // M6: and as an IPv6 exit (UpWith)
	upErr  string        // last fwd.Up error logged (not repeated)
	stopHB context.CancelFunc
	hbDone chan struct{}
	routes *cc.NodeRoutes // last seen by the heartbeat; nil = none yet
	cfg    filter.ForwardConfig

	// M6 LAN ingress (-lan-ingress): nil lan = off.
	lan       filter.LANIngress
	lanRemove func() error
	lanRules  []filter.Rule // last loaded (nil = none yet)
	lanErr    string        // last Set error logged (not repeated)
	lanDone   bool          // the control knows our lan_ingress, or never will (gave up)
	lanWarned bool          // a transient failure was logged

	// M7 site rules and MSS clamp (filter.Site): nil site = none (macOS,
	// or a test double forwarder without Deps.Site).
	site       filter.Site
	siteRemove func() error
	siteRules  []filter.Rule // last loaded (nil = none yet)
	siteErr    string        // last Set error logged (not repeated)
	siteSelf6  netip.Prefix  // M8: our mesh IPv6 when they were loaded
	checkDone  bool          // the start-up return-route check ran (return_glue.go)
}

// hostAddrs are this host's own addresses outside the mesh, never a
// forwarding destination (filter.ForwardConfig.Local): IPv4, and (M6)
// IPv6 other than loopback and link-local. A variable for tests.
var hostAddrs = func() []netip.Prefix {
	var out []netip.Prefix
	for _, ip := range interfaceIPs() {
		switch {
		case ip.Is4() && !meshCGNAT.Contains(ip):
			out = append(out, netip.PrefixFrom(ip, 32))
		case ip.Is6() && !ip.IsLinkLocalUnicast():
			out = append(out, netip.PrefixFrom(ip, 128))
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

var meshCGNAT = netip.MustParsePrefix("100.64.0.0/10")

// interfaceIPs are this host's addresses (unmapped, no loopback).
func interfaceIPs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if ip = ip.Unmap(); ok && !ip.IsLoopback() && !ip.IsUnspecified() {
			out = append(out, ip)
		}
	}
	return out
}

// routerStart runs after the interface is up when the node advertises
// routes or an exit node: the filter's forward chain becomes the router's
// (the rules come with the first map). nil and nothing done when it
// advertises nothing. An error stops the agent.
func (a *agent) routerStart(ctx context.Context) error {
	if len(a.o.AdvertiseRoutes) == 0 && !a.o.AdvertiseExit {
		return nil
	}
	f := a.d.Forwarder
	if f == nil {
		var err error
		if f, err = osForwarder(); err != nil { // M6: router_linux.go (F), router_darwin.go (X)
			return err
		}
	}
	// Audit 1.5: the filter rechecks what the control asks this node to
	// forward against what its owner offers: Internet only as an exit,
	// Dst only inside the advertised routes, and the control server
	// through no router (not only through the exit).
	cfg := filter.ForwardConfig{
		On: true, AllowLAN: a.o.ExitNodeAllowLAN, Local: hostAddrs(),
		Exit: a.o.AdvertiseExit, Routes: slices.Concat(a.routes4(), a.routes6()),
		Exclude: a.controlPrefixes(ctx),
	}
	if err := filter.SetForward(a.dp.Filter, cfg); err != nil {
		// Only a test double is not a Router; with the OS forwarder that
		// would forward unfiltered.
		if !errors.Is(err, filter.ErrNoRouter) || a.d.Forwarder == nil {
			return fmt.Errorf("forward filter: %w", err)
		}
		a.logf("relnet: subnet router: %v (test filter)", err)
	}
	// M6: LAN ingress, empty until the first map (fail closed).
	var lan filter.LANIngress
	var lanRemove func() error
	if len(a.o.LANIngress) > 0 {
		var err error
		if lan, lanRemove, err = a.lanIngressStart(ctx); err != nil {
			return err
		}
	}
	// M7: site rules and the MSS clamp (best effort: without them nothing
	// with a LAN source gets through, and TCP still works with PMTUD).
	site, siteRemove := a.siteStart(ctx)
	hctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r := &a.router
	r.mu.Lock()
	r.active, r.fwd, r.stopHB, r.hbDone, r.cfg = true, f, cancel, done, cfg
	r.lan, r.lanRemove, r.lanRules, r.lanErr, r.lanDone, r.lanWarned = lan, lanRemove, nil, "", lan == nil, false
	r.site, r.siteRemove, r.siteRules, r.siteErr, r.checkDone = site, siteRemove, nil, "", false
	r.mu.Unlock()
	if lan != nil {
		a.lanIngressAnnounce(ctx)
		go a.lanIngressRetry(hctx)
	}
	go a.routerHeartbeatLoop(hctx, done)
	a.logf("relnet: offering %s; forwarding goes on with the first rules", strings.Join(a.advertisedRoutes(), ", "))
	return nil
}

// routerOnMap runs after reconcile applied the map: once the filter holds
// the map's rules (Rule.dst/internet in allowed_in, translated by
// translate.go), forwarding goes on. A failure is logged and retried with
// the next map; meanwhile nothing is forwarded.
func (a *agent) routerOnMap(m *cc.NetMap) {
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active {
		return
	}
	// M8 (Q11): forwarding IPv6 between its routes (Forward6) is not being
	// an IPv6 exit (IPv6: an uplink, NAT66).
	f2, ok := r.fwd.(fwd.ForwarderV2) // a forwarder without UpWith (test double): IPv4 only
	v6 := ok && a.exit6(m)
	var routes6 []netip.Prefix
	if ok {
		routes6 = a.routes6()
	}
	if (r.up && r.upV6 == v6) || a.rules == nil {
		return // not a router, already forwarding, or no rules in force yet
	}
	ctx, cancel := context.WithTimeout(context.Background(), routerOpTimeout)
	defer cancel()
	if r.up {
		// M6: the exit gained or lost its IPv6 (the network's ipv6 was
		// switched): forwarding comes back with the other family set.
		if err := r.fwd.Down(ctx); err != nil {
			a.logf("relnet: subnet router: restarting forwarding for IPv6: %v", err)
			return
		}
		r.up = false
	}
	// M7 (PROTOCOL-M7 §4.1-§4.2): the effective mode is SNAT ||
	// SNATSubnetRoutes. Keeping the real source needs a ForwarderV3 (the
	// masquerade split by the routes: the exit always masquerades); a
	// forwarder without it (test double) keeps M6's single switch.
	snatOn := a.snatRoutes()
	f3, split := r.fwd.(fwd.ForwarderV3)
	split = split && !snatOn
	cfg := fwd.Config{Ifname: a.dp.Ifname, SNAT: snatOn}
	if split {
		cfg.SNAT, cfg.Routes = true, a.routes4()
	}
	var err error
	fwd6, exit6 := false, false
	if v6 || len(routes6) > 0 {
		c6 := cfg
		c6.Forward6, c6.SNATRoutes = len(routes6) > 0, snatOn
		c6.Routes = slices.Concat(cfg.Routes, routes6)
		if v6 {
			c6.IPv6 = true
			if err = f2.UpWith(ctx, c6); err == nil {
				fwd6, exit6 = true, true
			} else if len(routes6) > 0 {
				// No IPv6 default route, say: its IPv6 routes do not need one.
				a.logf("relnet: subnet router: the IPv6 exit stays off: %v", err)
				c6.IPv6 = false
			}
		}
		if !fwd6 && len(routes6) > 0 {
			err = f2.UpWith(ctx, c6)
			fwd6 = err == nil
		}
		if fwd6 {
			cfg = c6
		} else {
			// IPv6 failing must not take IPv4 down with it: logged, and
			// IPv4 alone (until the next change).
			a.logf("relnet: subnet router: IPv6 forwarding stays off: %v", err)
		}
	}
	if !fwd6 {
		if split {
			err = f3.UpWith(ctx, cfg)
		} else {
			err = r.fwd.Up(ctx, a.dp.Ifname, snatOn)
		}
	}
	if err != nil {
		if msg := err.Error(); msg != r.upErr {
			a.logf("relnet: subnet router: forwarding stays off: %v", err)
			r.upErr = msg
		}
		return
	}
	r.up, r.upV6, r.upErr = true, v6, ""
	snat := "with SNAT"
	switch {
	case split && len(cfg.Routes) == 0:
		// an exit node alone: it always masquerades (H6)
	case split:
		snat = "keeping the real source address to and from its routes (the LAN must route 100.64.0.0/10, and the mesh's IPv6 prefix if it has IPv6, back to this node; the exit, if any, still masquerades)"
	case !snatOn:
		snat = "without SNAT (the LAN must route 100.64.0.0/10 back to this node)"
	}
	switch {
	case exit6:
		snat += "; IPv6 too (NAT66)"
	case fwd6:
		snat += "; IPv6 too, for its routes"
	}
	a.logf("relnet: subnet router: forwarding on %s, %s", a.dp.Ifname, snat)
	if w, ok := r.fwd.(interface{ Warning() string }); ok && w.Warning() != "" {
		a.logf("relnet: subnet router: %s", w.Warning())
	}
}

// snatRoutes is the effective -snat-subnet-routes (M7): Options.SNAT is
// its M5 alias and up.go sets both alike.
func (a *agent) snatRoutes() bool { return a.o.SNAT || a.o.SNATSubnetRoutes }

// routes4 are the IPv4 subnet routes this router advertises (canonical):
// fwd leaves them out of the masquerade with -snat-subnet-routes=false.
// Advertised rather than approved: the filter never forwards to a route
// that is not approved, so the wider set changes nothing on the wire.
func (a *agent) routes4() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range a.o.AdvertiseRoutes {
		if p = p.Masked(); p.Addr().Is4() && p.Bits() > 0 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// routes6 are the IPv6 ones (M8), without ::/0.
func (a *agent) routes6() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range a.o.AdvertiseRoutes {
		if p = p.Masked(); p.Addr().Is6() && p.Bits() > 0 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// exit6 reports whether this router is an IPv6 exit node (M6): it has a
// mesh IPv6 address in the map and offers ::/0. The filter decides what
// goes through, as for IPv4.
func (a *agent) exit6(m *cc.NetMap) bool {
	return m != nil && m.Self.IP6 != nil && slices.Contains(a.advertisedRoutes(), exitPrefix6.String())
}

// routerStop undoes routerStart (forwarding off, then the filter's router
// mode); safe without it.
func (a *agent) routerStop() {
	r := &a.router
	r.mu.Lock()
	active, stopHB, hbDone := r.active, r.stopHB, r.hbDone
	r.mu.Unlock()
	if !active {
		return
	}
	stopHB() // outside r.mu: the heartbeat takes it
	<-hbDone
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), routerOpTimeout)
	defer cancel()
	// M6: the LAN loses the mesh before anything else stops.
	if r.lan != nil {
		if err := r.lanRemove(); err != nil {
			a.logf("relnet: subnet router: removing LAN ingress: %v", err)
		}
		r.lan, r.lanRemove, r.lanRules = nil, nil, nil
	}
	if r.site != nil { // M7
		if err := r.siteRemove(); err != nil {
			a.logf("relnet: subnet router: removing site rules: %v", err)
		}
		r.site, r.siteRemove, r.siteRules = nil, nil, nil
	}
	if r.up {
		if err := r.fwd.Down(ctx); err != nil {
			a.logf("relnet: subnet router: restoring forwarding: %v", err)
		}
		r.up, r.upV6 = false, false
	}
	if err := filter.SetForward(a.dp.Filter, filter.ForwardConfig{}); err != nil && !errors.Is(err, filter.ErrNoRouter) {
		a.logf("relnet: subnet router: %v", err)
	}
	r.active = false
}

// advertisedRoutes is what register and PATCH /v1/self announce: the
// canonical AdvertiseRoutes plus "0.0.0.0/0" with AdvertiseExit; [] (never
// nil) withdraws whatever a previous run advertised.
func (a *agent) advertisedRoutes() []string {
	out := []string{}
	for _, p := range a.o.AdvertiseRoutes {
		if s := p.Masked().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if a.o.AdvertiseExit {
		if s := netip.PrefixFrom(netip.IPv4Unspecified(), 0).String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
		// M6 (Q27, PROTOCOL-M6 §7): ::/0 too when this host has a global
		// IPv6 address (decided once per run, so the list stays stable),
		// except on macOS (HostIPv6: no NAT66 there) and after an older control
		// refused it (dropAutoExit6). The control only makes it an IPv6
		// exit in a network with IPv6 and for a node with the capability.
		if a.autoExit6() {
			if s := netip.PrefixFrom(netip.IPv6Unspecified(), 0).String(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// HostIPv6 says whether this host has a global IPv6 address (an exit
// node then also offers ::/0); never on macOS, whose router has no NAT66
// (fwd_darwin refuses IPv6). Deps.HostIPv6 overrides it per agent; e2e
// harnesses fix it.
var HostIPv6 = func() bool {
	return runtime.GOOS != "darwin" && slices.ContainsFunc(interfaceIPs(), globalIPv6)
}

// globalIPv6: a global unicast IPv6 outside ULA (fc00::/7).
func globalIPv6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// autoExit6 is whether advertisedRoutes adds ::/0 to the exit node.
func (a *agent) autoExit6() bool {
	switch a.exit6Auto.Load() {
	case 1:
		return true
	case 2:
		return false
	}
	on := false
	if a.d.HostIPv6 != nil {
		on = a.d.HostIPv6()
	} else {
		on = HostIPv6()
	}
	v := int32(2)
	if on {
		v = 1
	}
	a.exit6Auto.CompareAndSwap(0, v)
	return a.exit6Auto.Load() == 1
}

// dropAutoExit6 stops announcing the automatic ::/0 (a control that does
// not know IPv6 routes refused it: M6 agent, M5.1 control, Q32); true if
// it was being announced, so the caller retries without it.
func (a *agent) dropAutoExit6() bool {
	if !a.o.AdvertiseExit || !a.autoExit6() || slices.ContainsFunc(a.o.AdvertiseRoutes, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		return false
	}
	a.exit6Auto.Store(2)
	a.logf("relnet: the control server does not accept IPv6 routes: this exit node offers IPv4 only")
	return true
}

// routerRoutes is this router's last known routes (advertised, approved,
// primary) as the control server reports them; false before the first
// heartbeat answer or when it is not a router. For routesStatus (C).
func (a *agent) routerRoutes() (cc.NodeRoutes, bool) {
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.routes == nil {
		return cc.NodeRoutes{}, false
	}
	return *r.routes, true
}

// routerHeartbeatLoop asks the control server for this node every
// routerHeartbeat: that refreshes last_seen_at (liveness for the primary
// election) and reports approvals and primaries, logged when they change.
// Errors are ignored: the netmap poll handles 401 and friends.
func (a *agent) routerHeartbeatLoop(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		rctx, cancel := context.WithTimeout(ctx, routerOpTimeout)
		n, err := a.client.Self(rctx)
		cancel()
		if err == nil {
			a.routerSeen(n.Routes)
		}
		a.routerLocalAddrs()
		select {
		case <-ctx.Done():
			return
		case <-a.clk.After(routerHeartbeat):
		}
	}
}

// routerLocalAddrs follows changes of this host's own addresses (DHCP, a
// new interface): the filter must keep refusing to forward to them.
func (a *agent) routerLocalAddrs() {
	local := hostAddrs()
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || slices.Equal(local, r.cfg.Local) {
		return
	}
	cfg := r.cfg
	cfg.Local = local
	if err := filter.SetForward(a.dp.Filter, cfg); err != nil {
		if !errors.Is(err, filter.ErrNoRouter) {
			a.logf("relnet: subnet router: updating this host's addresses: %v", err)
		}
		return
	}
	r.cfg = cfg
}

func (a *agent) routerSeen(nr cc.NodeRoutes) {
	r := &a.router
	r.mu.Lock()
	old := r.routes
	r.routes = &nr
	retry := r.lan != nil && !r.lanDone
	r.mu.Unlock()
	if retry { // M6: an announcement that failed for a transient reason
		a.lanIngressAnnounce(context.Background())
	}
	if old != nil && slices.Equal(old.Approved, nr.Approved) && slices.Equal(old.Primary, nr.Primary) {
		return
	}
	pending := []string{}
	for _, p := range nr.Advertised {
		if !slices.Contains(nr.Approved, p) {
			pending = append(pending, p)
		}
	}
	a.logf("relnet: subnet router: approved [%s], primary [%s], waiting for approval [%s]",
		strings.Join(nr.Approved, ", "), strings.Join(nr.Primary, ", "), strings.Join(pending, ", "))
}

// controlPrefixes are the control server's addresses, which a router
// (audit 1.5; before, only an exit node) never forwards to (a client reaches the control directly). A name
// that does not resolve is logged and skipped: the exclusion is defence in
// depth, the control authenticates every request anyway.
func (a *agent) controlPrefixes(ctx context.Context) []netip.Prefix {
	u, err := url.Parse(a.o.ControlURL)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.WithZone("").Unmap()
		return []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
	}
	rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	// M6: IPv6 too (an IPv6 exit never forwards to the control either).
	ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	if err != nil {
		a.logf("relnet: subnet router: resolving %s: %v (the router will not exclude it)", host, err)
		return nil
	}
	var out []netip.Prefix
	for _, ip := range ips {
		ip = ip.WithZone("").Unmap()
		if p := netip.PrefixFrom(ip, ip.BitLen()); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// LAN ingress (M6, stream F2; docs/PROTOCOL-M6.md "LAN → malla"): a
// Linux router started with -lan-ingress (Options.LANIngress, inside its
// advertised routes) lets hosts of those prefixes open connections to
// mesh nodes when the ACL allows it too (double opt-in, Q5): the map's
// allowed_out of a peer D carries Rule.src_lan, and the router loads them
// into filter.LANIngress (nft, both backends). The flows are SNATed to the
// router's mesh IP (Q6); destinations are only nodes (Q20); macOS refuses
// it (Q19: up.go, and lanIngressStart without a test double).

// lanIngressStart opens the (empty) LAN ingress filter.
func (a *agent) lanIngressStart(ctx context.Context) (filter.LANIngress, func() error, error) {
	newLAN := a.d.LANIngress
	if newLAN == nil {
		if runtime.GOOS != "linux" {
			return nil, nil, fmt.Errorf("-lan-ingress: only Linux routers let their LAN into the mesh (this is %s)", runtime.GOOS)
		}
		newLAN = filter.NewLANIngress
	}
	l, remove, err := newLAN(ctx, execx.New(), a.dp.Ifname, a.clk.Now)
	if err != nil {
		return nil, nil, fmt.Errorf("LAN ingress: %w", err)
	}
	return l, remove, nil
}

// prefixList is ps as "a, b".
func prefixList(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

// lanIngressStrings are the advertised routes that contain a prefix of
// Options.LANIngress, as announced: the control marks LAN ingress per
// advertised route (node_routes.lan_ingress), while this router opens only
// its own -lan-ingress prefixes (lanRulesOf drops any src_lan outside
// them). So -lan-ingress 10.20.0.7/32 with route 10.20.0.0/24 announces
// the /24 and still lets only 10.20.0.7 in.
func (a *agent) lanIngressStrings() []string {
	out := []string{}
	for _, p := range a.o.LANIngress {
		for _, r := range a.o.AdvertiseRoutes {
			if r.Bits() > 0 && r.Addr().Is4() == p.Addr().Is4() && r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
				if s := r.Masked().String(); !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// lanIngressAnnounce tells the control server which prefixes this router
// opens (PATCH /v1/self lan_ingress; run.go already announced the routes
// they must be inside). A transient error (network, 429, 5xx but 501) is
// retried by the heartbeat; a refusal (older control, 4xx, 501) is logged
// once and LAN ingress stays closed: the control sends no src_lan rule
// for prefixes it does not know.
func (a *agent) lanIngressAnnounce(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, routerOpTimeout)
	defer cancel()
	want := a.lanIngressStrings()
	_, err := a.client.PatchSelf(rctx, cc.SelfUpdate{LANIngress: want})
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lanDone {
		return
	}
	var ce *cc.Error
	switch {
	case err == nil:
		r.lanDone = true
		a.logf("relnet: subnet router: LAN ingress offered for %s inside %s (the ACL decides who gets in)", prefixList(a.o.LANIngress), strings.Join(want, ", "))
	case olderControl(err):
		r.lanDone = true
		a.logf("relnet: subnet router: the control server does not know LAN ingress; -lan-ingress has no effect")
	case errors.As(err, &ce) && ce.Status >= 400 && ce.Status != http.StatusTooManyRequests && (ce.Status < 500 || ce.Status == http.StatusNotImplemented):
		r.lanDone = true
		a.logf("relnet: subnet router: the control server refused LAN ingress: %v", err)
	case !r.lanWarned:
		r.lanWarned = true
		a.logf("relnet: subnet router: could not offer LAN ingress yet, trying again: %v", err)
	}
}

// lanIngressRetry repeats an announcement that failed at start after 1, 2
// and 4 s; from then on the heartbeat does.
func (a *agent) lanIngressRetry(ctx context.Context) {
	for _, d := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		a.router.mu.Lock()
		done := a.router.lanDone
		a.router.mu.Unlock()
		if done {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
		a.lanIngressAnnounce(ctx)
	}
}

// siteStart opens the router's site rules and MSS clamp (M7,
// PROTOCOL-M7 §5.3): Deps.Site, else filter.NewSite on Linux with the OS
// forwarder. A failure is logged: the router works without them (site
// flows that keep their source fail closed; no clamp).
func (a *agent) siteStart(ctx context.Context) (filter.Site, func() error) {
	newSite := a.d.Site
	if newSite == nil {
		if runtime.GOOS != "linux" || a.d.Forwarder != nil {
			return nil, nil // macOS (Q14), or a test double forwarder
		}
		newSite = filter.NewSite
	}
	s, remove, err := newSite(ctx, execx.New(), a.dp.Ifname, a.clk.Now)
	if err != nil {
		a.logf("relnet: subnet router: site rules and MSS clamp unavailable: %v", err)
		return nil, nil
	}
	return s, remove
}

// siteOnMap (M7, PROTOCOL-M7 "Site-to-site") runs after lanIngressOnMap:
// the mesh → LAN rules of flows that keep their real source (allowed_in
// with src_lan and dst, desired.SiteRules) go into the Site filter
// (Deps.Site) with the MSS clamp, which is on whenever the router
// forwards (Q16); site_routes are installed by translate and reconcile.
// Only destinations inside this router's own routes are loaded (the
// others are counted and logged). A failure is logged once and the old
// rules stay; the next map retries.
func (a *agent) siteOnMap(m *cc.NetMap) {
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || r.site == nil || a.rules == nil || m == nil {
		return
	}
	d, err := translate(m, a.id, a.clk.Now(), func([32]byte, []netip.AddrPort) netip.AddrPort { return netip.AddrPort{} })
	if err != nil {
		return // a.m was validated with the same map
	}
	own := slices.Concat(a.routes4(), a.routes6())
	rules := []filter.Rule{}
	skipped := 0
	for _, fr := range d.SiteRules {
		if !slices.ContainsFunc(own, func(o netip.Prefix) bool { return o.Bits() <= fr.Dst.Bits() && o.Contains(fr.Dst.Addr()) }) {
			skipped++
			continue
		}
		rules = append(rules, fr)
	}
	// M8: the userspace backend's table tells the mesh's IPv6 from the
	// LANs': loaded again when ours changes (ipv6OnMap told the filter).
	if r.siteRules != nil && d.Self6 == r.siteSelf6 && reflect.DeepEqual(rules, r.siteRules) {
		return
	}
	if err := r.site.Set(rules, true); err != nil {
		if msg := err.Error(); msg != r.siteErr {
			a.logf("relnet: subnet router: site rules not applied: %v", err)
			r.siteErr = msg
		}
		return
	}
	if r.siteRules == nil || len(rules) != len(r.siteRules) {
		a.logf("relnet: subnet router: %d site-to-site rules keeping the source; MSS clamp on", len(rules))
	}
	if skipped > 0 {
		a.logf("relnet: subnet router: ignored %d site-to-site grants outside this router's routes", skipped)
	}
	r.siteRules, r.siteSelf6, r.siteErr = rules, d.Self6, ""
}

// lanIngressOnMap runs after reconcile (and routerOnMap): the map's
// src_lan rules, only for prefixes inside -lan-ingress, go into the LAN
// ingress filter. A failure is logged (once) and the old rules stay; the
// next map retries.
func (a *agent) lanIngressOnMap(m *cc.NetMap) {
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || r.lan == nil || a.rules == nil {
		return
	}
	rules, skipped := lanRulesOf(m, a.o.LANIngress, a.id.IP, a.clk.Now(), !a.snatRoutes())
	if rules == nil {
		rules = []filter.Rule{}
	}
	if r.lanRules != nil && reflect.DeepEqual(rules, r.lanRules) {
		return
	}
	if err := r.lan.Set(rules); err != nil {
		if msg := err.Error(); msg != r.lanErr {
			a.logf("relnet: subnet router: LAN ingress rules not applied: %v", err)
			r.lanErr = msg
		}
		return
	}
	if r.lanRules == nil || len(rules) != len(r.lanRules) {
		a.logf("relnet: subnet router: %d LAN ingress rules", len(rules))
	}
	if skipped > 0 {
		a.logf("relnet: subnet router: ignored %d LAN ingress grants outside -lan-ingress", skipped)
	}
	r.lanRules, r.lanErr = rules, ""
}

// lanRulesOf translates the map's src_lan rules (allowed_out of each peer
// D: hosts of a LAN prefix may open connections to D) into
// filter.FromLAN rules, one per LAN prefix and per address of D of the
// same family. Prefixes outside offered (the router's own opt-in) and
// malformed rules are skipped and counted; expired rules are left out.
//
// M7 (PROTOCOL-M7 §4.3, §5.2): a rule with dst is site-to-site (D is
// another router): one rule per LAN prefix and dst prefix of its family
// (DstPrefix; M8: IPv6 too), never to D itself. keep_src is honoured only
// when this router keeps sources itself (keep: -snat-subnet-routes=false);
// otherwise the flow is masqueraded as in M6. A 4via6 dst (M8) is not for
// LANs: skipped.
func lanRulesOf(m *cc.NetMap, offered []netip.Prefix, self netip.Addr, now time.Time, keep bool) (rules []filter.Rule, skipped int) {
	sp := space{v4: meshCGNAT}
	if net6, err := network6(m.Network.IPv6); err == nil && net6.IsValid() {
		sp.v6, sp.v48 = net6, netip.PrefixFrom(net6.Addr(), 48).Masked()
	}
	for _, p := range m.Peers {
		var dsts []netip.Addr
		var peer4, peer6 netip.Addr
		if ip, err := netip.ParseAddr(p.IP); err == nil && ip.Is4() && ip != self {
			dsts, peer4 = append(dsts, ip), ip
		}
		if p.IP6 != nil {
			if ip, err := netip.ParseAddr(*p.IP6); err == nil && ip.Is6() && !ip.Is4In6() && ip.Zone() == "" {
				dsts, peer6 = append(dsts, ip), ip
			}
		}
		for _, cr := range p.AllowedOut {
			if len(cr.SrcLAN) == 0 || (cr.ExpiresAt != nil && !cr.ExpiresAt.After(now)) {
				continue
			}
			base := filter.Rule{FromLAN: true, All: cr.All}
			ok := cr.All || len(cr.Ports) > 0
			for _, port := range cr.Ports {
				if port < 1 || port > 65535 {
					ok = false
				}
				base.Ports = append(base.Ports, uint16(port))
			}
			if cr.ExpiresAt != nil {
				base.Expires = *cr.ExpiresAt
			}
			// M7: site-to-site destinations behind D (outside the mesh);
			// one that does not parse spoils the rule.
			var sites []netip.Prefix
			for _, ds := range cr.Dst {
				if d, err := netip.ParsePrefix(ds); err == nil && sp.v48.IsValid() && sp.v48.Contains(d.Addr()) {
					skipped++
					continue
				}
				d, err := checkSubnet(ds, sp)
				if err != nil {
					ok = false
					continue
				}
				sites = append(sites, d)
			}
			for _, s := range cr.SrcLAN {
				pfx, err := netip.ParsePrefix(s)
				inside := err == nil && pfx == pfx.Masked() && slices.ContainsFunc(offered, func(o netip.Prefix) bool {
					return o.Addr().Is4() == pfx.Addr().Is4() && o.Bits() <= pfx.Bits() && o.Contains(pfx.Addr())
				})
				if !ok || !inside || slices.ContainsFunc(sites, pfx.Overlaps) {
					skipped++
					continue
				}
				if len(cr.Dst) > 0 {
					via := peer4
					if pfx.Addr().Is6() {
						via = peer6
					}
					n := len(rules)
					for _, d := range sites {
						if !via.IsValid() || d.Addr().Is4() != via.Is4() {
							continue
						}
						fr := base
						fr.Ports = slices.Clone(base.Ports)
						fr.SrcPrefix, fr.Src, fr.DstPrefix, fr.KeepSrc = pfx, via, d, keep && cr.KeepSrc
						rules = append(rules, fr)
					}
					if len(rules) == n && len(sites) > 0 {
						skipped++ // nothing of its family
					}
					continue
				}
				for _, d := range dsts {
					if d.Is4() != pfx.Addr().Is4() {
						continue
					}
					fr := base
					fr.Ports = slices.Clone(base.Ports)
					fr.SrcPrefix, fr.Src, fr.KeepSrc = pfx, d, keep && cr.KeepSrc
					rules = append(rules, fr)
				}
			}
		}
	}
	return rules, skipped
}
