package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/netcfg"
)

// Using the subnet routes and exit nodes of others (M5 stream C; docs/PROTOCOL-M5.md §3.5). Signatures frozen in run.go.
//
// translate does the per-map work (which prefixes go to which peer); this
// file decides what translate is told (identity.Connected and ExitNode)
// and turns the exit-node routing of the OS on and off around it, always
// in the order that never sends traffic to a peer that cannot take it:
//
//	on:  WireGuard gets 0.0.0.0/0 on the exit peer, then netcfg.SetExit(on)
//	off: netcfg.SetExit(off), then the exit peer loses 0.0.0.0/0
//
// With -exit-node-strict the routing stays on while the exit node is gone,
// so Internet traffic goes into the interface and WireGuard drops it (no
// peer has 0.0.0.0/0): no Internet instead of the normal connection (Q32).
// Interface teardown (netcfg Down) also undoes SetExit.

// routesState is C's state (a.rts). Only the loop goroutine touches it
// (routesOnMap and routesStatus run there).
type routesState struct {
	exitOn   bool   // netcfg.SetExit(on) in force
	exitName string // name of the exit node in use ("" = none)
	everUsed bool   // the exit node was in use at some point
	accepted []netip.Prefix
	skipped  []netip.Prefix
	warning  string
	primed   bool // routesPrime ran
	// M7 (return_glue.go): return routes installed and skipped, site
	// routes installed, as the last map left them.
	ret, retSkipped, site []netip.Prefix
	retLogged             string         // last return-routes log line (not repeated)
	refused               []netip.Prefix // audit 1.4: desired.Refused
}

// ConnectedNetworks lists the IPv4 networks of this machine's interfaces
// other than skip (the mesh interface): an accepted route never overlaps
// one (Q6). Tests and e2e whose dataplane is not the host's replace it.
var ConnectedNetworks = func(skip string) []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifi := range ifs {
		if ifi.Name == skip || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			ones, _ := ipn.Mask.Size()
			if !ok || !ip.Unmap().Is4() || ip.IsLoopback() {
				continue
			}
			p := netip.PrefixFrom(ip.Unmap(), ones).Masked()
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, comparePrefix)
	return out
}

// routesOnMap accepts Peer.routes (-accept-routes, never over a connected
// network) and picks, keeps or drops the exit node (Options.ExitNode,
// ExitStrict). It runs after onMap's reconcile and reconciles again when
// what it tells translate changes.
func (a *agent) routesOnMap(m *cc.NetMap) {
	if a.dp == nil || m == nil {
		return
	}
	// M7: return and site routes never go over a connected network or
	// relnet's own path either, with or without -accept-routes: every node
	// keeps both current (a map may bring them at any time, and onMap's
	// reconcile runs before this hook).
	id := a.id
	id.Connected, id.Underlay = ConnectedNetworks(a.dp.Ifname), a.controlAddrs()
	id.ExitNode = [32]byte{}
	exitName := ""
	if a.o.ExitNode != "" {
		if k, name, ok := findExit(m, a.o.ExitNode); ok {
			id.ExitNode, exitName = k, name
		}
	}
	d, err := translate(m, id, a.clk.Now(), func([32]byte, []netip.AddrPort) netip.AddrPort { return netip.AddrPort{} })
	if err != nil { // a.m was validated with the same map
		a.logf("relnet: routes: %v", err)
		return
	}
	if !d.Exit { // listed but not usable now (expired, no rules)
		id.ExitNode, exitName = [32]byte{}, ""
	}
	wantOn := exitName != "" || (a.o.ExitNode != "" && a.o.ExitStrict)
	a.rts.accepted, a.rts.skipped = d.Accepted, d.Skipped
	a.rts.ret, a.rts.retSkipped, a.rts.site = d.Return, d.ReturnSkipped, d.Site
	a.rts.refused = d.Refused

	var failed error
	switch {
	case wantOn && !a.rts.exitOn:
		a.setID(id)
		if err := a.dp.Net.SetExit(context.Background(), a.dp.Ifname, true, netcfg.ExitMark); err != nil {
			// Never half on: undo, drop 0.0.0.0/0, retry on the next map.
			_ = a.dp.Net.SetExit(context.Background(), a.dp.Ifname, false, netcfg.ExitMark)
			id.ExitNode, exitName, failed = [32]byte{}, "", err
			a.setID(id)
			break
		}
		a.rts.exitOn = true
	case !wantOn && a.rts.exitOn:
		if err := a.dp.Net.SetExit(context.Background(), a.dp.Ifname, false, netcfg.ExitMark); err != nil {
			a.logf("relnet: exit node off: %v", err)
		}
		a.rts.exitOn = false
		a.setID(id)
	default:
		a.setID(id)
	}
	if exitName != "" && exitName != a.rts.exitName {
		a.logf("relnet: Internet traffic goes through exit node %s (relnet status says where DNS queries go)", exitName)
		a.rts.everUsed = true
	}
	a.rts.exitName = exitName

	var warn []string
	if a.rts.exitOn {
		if w := netcfg.InboundWarning(a.dp.Net, a.dp.Ifname); w != "" {
			warn = append(warn, w)
		}
	}
	switch {
	case failed != nil:
		warn = append(warn, "exit node "+a.o.ExitNode+" unavailable: "+failed.Error()+": using the normal connection")
	case a.o.ExitNode != "" && exitName == "":
		what := "is not offered to this node (not an exit node, offline or not allowed by the ACL)"
		if a.rts.everUsed {
			what = "is gone"
		}
		if a.o.ExitStrict {
			warn = append(warn, "exit node "+a.o.ExitNode+" "+what+": no Internet (-exit-node-strict)")
		} else {
			warn = append(warn, "exit node "+a.o.ExitNode+" "+what+": using the normal connection")
		}
	}
	a.setWarning(d, strings.Join(warn, "; "))
}

// routesPrime reads the connected networks once before the first map is
// applied: onMap reconciles before routesOnMap runs, and that first
// reconcile must already leave out routes over a connected network. Run
// publishes status (and so calls routesStatus) right before its loop.
func (a *agent) routesPrime() {
	if a.rts.primed || a.dp == nil {
		return
	}
	a.rts.primed = true
	// M7: on every node (return and site routes, whatever AcceptRoutes).
	a.id.Connected, a.id.Underlay = ConnectedNetworks(a.dp.Ifname), a.controlAddrs()
	a.id.Connected6 = ConnectedNetworks6(a.dp.Ifname) // M8: return and site routes may be IPv6
}

// controlAddrs are the control server's addresses known now (resolved at
// most once per call when none is known yet).
func (a *agent) controlAddrs() []netip.Addr {
	if a.ctrl == nil {
		return nil
	}
	if ips := a.ctrl.addrs(); len(ips) > 0 || !a.ctrl.mayRetry(time.Now()) {
		return ips
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, _ := a.ctrl.lookup(ctx)
	return ips
}

// setID makes id the agent's identity and reconciles if it changed.
func (a *agent) setID(id identity) {
	if slices.Equal(id.Connected, a.id.Connected) && slices.Equal(id.Underlay, a.id.Underlay) && id.ExitNode == a.id.ExitNode {
		return
	}
	a.id.Connected, a.id.Underlay, a.id.ExitNode = id.Connected, id.Underlay, id.ExitNode
	a.reconcile()
}

// setWarning sets Status.Routes.Warning to w plus the routes skipped in d,
// logging it when it changes.
func (a *agent) setWarning(d *desired, w string) {
	var parts []string
	if w != "" {
		parts = append(parts, w)
	}
	for _, p := range d.Skipped {
		parts = append(parts, "route "+p.String()+" overlaps a connected network or relnet's own path (control server, a peer's endpoint): not installed")
	}
	if len(d.Refused) > 0 {
		parts = append(parts, "site/return routes "+prefixList(d.Refused)+" from the control server refused: not private (RFC 1918, 100.64.0.0/10, fc00::/7), or site routes on a node that is not a subnet router, without -accept-routes: not installed")
	}
	w = strings.Join(parts, "; ")
	if w != "" && w != a.rts.warning {
		a.logf("relnet: %s", w)
	}
	a.rts.warning = w
	a.publish()
}

// findExit finds the exit node called want (name, mesh IP or node id)
// among the peers that may be used as one.
func findExit(m *cc.NetMap, want string) ([32]byte, string, bool) {
	for _, p := range m.Peers {
		if !p.ExitNode || (p.Name != want && p.IP != want && p.ID != want) {
			continue
		}
		k, err := parseKey(p.PublicKey)
		if err != nil {
			continue
		}
		name := p.Name
		if name == "" {
			name = p.IP
		}
		return k, name, true
	}
	return [32]byte{}, "", false
}

// routesStatus is Status.Routes (nil = nothing advertised, accepted or
// in use). Approved and Primary are the control's: `relnet status` fills
// them from GET /v1/self.
func (a *agent) routesStatus() *StatusRoutes {
	a.routesPrime()
	adv := a.advertisedRoutes()
	lanRoutes := len(a.rts.ret) > 0 || len(a.rts.retSkipped) > 0 || len(a.rts.site) > 0 || len(a.rts.refused) > 0
	if len(adv) == 0 && !a.o.AcceptRoutes && a.o.ExitNode == "" && !lanRoutes {
		return nil
	}
	s := &StatusRoutes{
		Advertised:    adv,
		Approved:      []string{},
		Primary:       []string{},
		ExitNode:      a.o.ExitNode,
		ExitNodeInUse: a.rts.exitName,
		Warning:       a.rts.warning,
	}
	// A router knows its approvals and primaries from its heartbeat
	// (router_glue.go); relnet status also asks GET /v1/self.
	if nr, ok := a.routerRoutes(); ok {
		s.Approved = append(s.Approved, nr.Approved...)
		s.Primary = append(s.Primary, nr.Primary...)
	}
	for _, p := range a.rts.accepted {
		s.Accepted = append(s.Accepted, p.String())
	}
	// M6: what this router opens to its LAN, and whether the exit in use
	// carries IPv6 too (ipv6_glue.go).
	for _, p := range a.o.LANIngress {
		s.LANIngress = append(s.LANIngress, p.String())
	}
	s.ExitNodeV6 = a.rts.exitName != "" && a.ip6.exit6
	// M7: a subnet router's masquerade mode (-snat-subnet-routes), and the
	// return and site routes (return_glue.go).
	if len(a.o.AdvertiseRoutes) > 0 {
		snat := a.snatRoutes()
		s.SNAT = &snat
	}
	s.Return, s.ReturnWarnings, s.Site = returnStatus(a.rts.ret, a.rts.retSkipped, a.rts.site)
	return s
}
