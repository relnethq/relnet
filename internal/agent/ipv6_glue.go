package agent

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"slices"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/netcfg"
)

// IPv6 (M6, stream V; docs/PROTOCOL-M6.md "IPv6"). Signature frozen in
// run.go.
//
// translate does the per-map work (Self6, the peers' /128s in WireGuard
// and in the routes, rules duplicated per family, IPv6 subnet routes and
// ::/0 on an IPv6 exit peer); this file applies what is not WireGuard,
// filter rules or routes, always in the order that never opens more than
// the map allows:
//
//	address on:  filter learns the IPv6 self, then netcfg.SetAddr6
//	address off: netcfg.SetAddr6(zero), then the filter forgets it
//	exit v6:     the exit peer already has ::/0 (reconcile), then
//	             netcfg.SetExitWith{V6}; off the other way round
//
// A filter that is not filter.DualStack never gets an IPv6 address on the
// interface (fail closed: IPv4 only).

// v6State is V's state per agent (agent.ip6). Only the loop goroutine
// touches it (reconcile, ipv6OnMap, publish).
type v6State struct {
	self6    netip.Prefix  // netcfg.SetAddr6 in force (zero = none)
	filter6  netip.Addr    // IPv6 self the filter has (SetSelf)
	rules    []filter.Rule // rules given with it
	exit6    bool          // netcfg.SetExitWith V6 in force
	warned   string        // last overlap/filter warning logged
	noFilter bool          // logged that the filter has no IPv6
}

func (a *agent) v6() *v6State { return &a.ip6 }

// firstSelf6 is the first map's self.ip6 as DataplaneConfig.Self6 (zero
// if none or invalid: translate rejects such a map anyway).
func firstSelf6(m *cc.NetMap, ip4 netip.Addr) netip.Prefix {
	if m == nil || m.Self.IP6 == nil {
		return netip.Prefix{}
	}
	net6, err := network6(m.Network.IPv6)
	if err != nil {
		return netip.Prefix{}
	}
	a, err := meshIP6(*m.Self.IP6, net6, ip4)
	if err != nil {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(a, 128)
}

// ConnectedNetworks6 lists the IPv6 networks of this machine's interfaces
// other than skip (link-local and loopback aside): an IPv6 subnet route
// never overlaps one, and a mesh /64 that does is warned about. Tests and
// e2e replace it.
var ConnectedNetworks6 = func(skip string) []netip.Prefix {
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
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			ones, _ := ipn.Mask.Size()
			if !ok || ip.Is4() || ip.Is4In6() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			p := netip.PrefixFrom(ip, ones).Masked()
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, comparePrefix)
	return out
}

// ipv6OnMap applies the map's IPv6 after reconcile (and after
// routesOnMap): Self.ip6 assigned with netcfg.SetAddr6 (and removed when
// it goes), the filter's IPv6 self (filter.DualStack), the connected IPv6
// networks translate avoids; a client using an exit node with
// Peer.exit_node_v6 routes ::/0 through it (netcfg.SetExitWith V6).
func (a *agent) ipv6OnMap(m *cc.NetMap) {
	if a.dp == nil || m == nil {
		return
	}
	st := a.v6()
	ctx := context.Background()

	// Connected IPv6 networks: no IPv6 route over them (Q6 for IPv6).
	c6 := ConnectedNetworks6(a.dp.Ifname)
	if !slices.Equal(c6, a.id.Connected6) {
		a.id.Connected6 = c6
		a.reconcile()
	}
	d, err := translate(m, a.id, a.clk.Now(), func([32]byte, []netip.AddrPort) netip.AddrPort { return netip.AddrPort{} })
	if err != nil { // a.m was validated with the same map
		a.logf("relnet: ipv6: %v", err)
		return
	}
	var warn string
	if d.Net6.IsValid() && overlapsAny(d.Net6, c6) {
		warn = "the mesh's IPv6 prefix " + d.Net6.String() + " overlaps a network of this machine: its addresses there are unreachable through the mesh"
	}

	want := d.Self6
	fs, dual := a.dp.Filter.(filter.DualStack)
	if want.IsValid() && !dual {
		if !st.noFilter {
			a.logf("relnet: ipv6: this dataplane's filter has no IPv6 support: the mesh stays IPv4-only here")
			st.noFilter = true
		}
		want = netip.Prefix{}
	}
	// Off: the address goes first, then the filter forgets it.
	if st.self6.IsValid() && st.self6 != want {
		if err := a.dp.Net.SetAddr6(ctx, a.dp.Ifname, netip.Prefix{}); err != nil {
			a.logf("relnet: ipv6: removing %s: %v", st.self6, err)
		} else {
			st.self6 = netip.Prefix{}
		}
	}
	// Without IPv6 now or before, the filter is reconcile's alone (an
	// IPv4-only map touches nothing more than in M5.1).
	if dual && a.rules != nil && (want.IsValid() || st.filter6.IsValid()) {
		self := filter.Self{V4: a.id.IP, V6: want.Addr(), Via: a.via6}
		if self.V6 != st.filter6 || !reflect.DeepEqual(a.rules, st.rules) {
			if err := fs.SetSelf(self, a.rules); err != nil {
				a.logf("relnet: ipv6: filter: %v", err)
				want = netip.Prefix{} // never an address the filter does not know
			} else {
				st.filter6, st.rules = self.V6, a.rules
			}
		}
	}
	if want.IsValid() && want != st.self6 && want.Addr() == st.filter6 {
		if err := a.dp.Net.SetAddr6(ctx, a.dp.Ifname, want); err != nil {
			a.logf("relnet: ipv6: %s: %v", want, err)
		} else {
			st.self6 = want
			a.logf("relnet: ipv6: mesh address %s", want.Addr())
		}
	}

	// Exit node with IPv6 (Q27).
	if !a.rts.exitOn {
		st.exit6 = false // SetExit(off) undid it
	} else if want6 := d.Exit6 && st.self6.IsValid(); want6 != st.exit6 {
		err := a.dp.Net.SetExitWith(ctx, a.dp.Ifname, netcfg.ExitConfig{On: true, Mark: netcfg.ExitMark, V6: want6})
		switch {
		case err != nil:
			a.logf("relnet: ipv6: exit node: %v (IPv6 Internet stays blocked)", err)
			st.exit6 = false
		default:
			st.exit6 = want6
			if want6 {
				a.logf("relnet: IPv6 Internet traffic goes through the exit node too")
			}
		}
	}

	if warn != st.warned {
		if warn != "" {
			a.logf("relnet: ipv6: %s", warn)
		}
		st.warned = warn
	}
}

// ipv6Status is Status.IP6: the mesh IPv6 address in force ("" = none).
// publish (run.go, frozen) does not call it yet.
func (a *agent) ipv6Status() string {
	if st := a.v6(); st.self6.IsValid() {
		return st.self6.Addr().String()
	}
	return ""
}
