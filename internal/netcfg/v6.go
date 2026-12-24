package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"relnet/internal/execx"
)

// IPv6 (M6, stream V; docs/PROTOCOL-M6.md "IPv6").
//
// The node's mesh address is a /128 inside its network's ULA /64; the
// /128 of each IPv6 peer is a route through SetRoutes, like the IPv4 /32s
// (never the whole /64, as with 100.64.0.0/10):
//
//	Linux: ip -6 address replace <a>/128 dev <if> nodad
//	       ip -6 route replace <peer>/128 dev <if>
//	macOS: ifconfig <utun> inet6 <a> prefixlen 128 alias
//	       route -n add -inet6 <peer>/128 -interface <utun>
//
// An IPv6 exit node (Q27, SetExitWith V6) needs no OS routing beyond M5's:
// ::/0 already goes into the interface (Linux: table 51820; macOS: ::/1 +
// 8000::/1); what changes is that the exit peer now has ::/0 in WireGuard,
// so IPv6 Internet leaves through it instead of being dropped. On macOS,
// when the utun took no IPv6 route and M5 fell back to a reject route, V6
// is refused: IPv6 stays blocked (fail closed).

// pathbindPrefix is pathbind's ULA for WireGuard's virtual endpoints: no
// mesh address or route may fall inside it (H16).
var pathbindPrefix = netip.MustParsePrefix("fd52:4c4e:6574::/48")

// notRoutable6 are the IPv6 ranges never routed into the mesh:
// unspecified, loopback, IPv4-mapped, link-local, multicast, pathbind's.
var notRoutable6 = []netip.Prefix{
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	pathbindPrefix,
}

// checkRoute6 validates an IPv6 route: masked, never ::/0 (the exit node
// is SetExitWith's), nothing from notRoutable6, no zone.
func checkRoute6(p netip.Prefix) error {
	if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return fmt.Errorf("netcfg: refusing route %s (want a masked IPv6 prefix, never ::/0)", p)
	}
	for _, q := range notRoutable6 {
		if p.Overlaps(q) {
			return fmt.Errorf("netcfg: refusing route %s (overlaps %s)", p, q)
		}
	}
	return nil
}

// checkAddr6 validates the node's mesh IPv6: a /128 inside fc00::/7
// (ULA) and outside pathbind's prefix.
func checkAddr6(a netip.Prefix) error {
	if !a.IsValid() || !a.Addr().Is6() || a.Addr().Is4In6() || a.Bits() != 128 || a.Addr().Zone() != "" ||
		!a.Addr().IsPrivate() || pathbindPrefix.Contains(a.Addr()) {
		return fmt.Errorf("netcfg: interface IPv6 address must be a ULA /128 outside %s, got %s", pathbindPrefix, a)
	}
	return nil
}

// SetAddr6 assigns the mesh IPv6 address (replacing the previous one);
// the zero prefix removes it.
func (c *configurator) SetAddr6(ctx context.Context, ifname string, addr netip.Prefix) error {
	if err := execx.CheckIfname(ifname); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	if addr != (netip.Prefix{}) {
		if err := checkAddr6(addr); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state(ifname)
	if st.addr6 == addr {
		return nil
	}
	if st.addr6.IsValid() {
		if err := c.addr6Del(ctx, ifname, st.addr6); err != nil {
			return err
		}
		st.addr6 = netip.Prefix{}
	}
	if !addr.IsValid() {
		return nil
	}
	var argv []string
	if c.darwin {
		argv = []string{"ifconfig", ifname, "inet6", addr.Addr().String(), "prefixlen", "128", "alias"}
	} else {
		argv = []string{"ip", "-6", "address", "replace", addr.String(), "dev", ifname, "nodad"}
	}
	if _, err := c.r.Run(ctx, argv[0], argv[1:]...); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	st.addr6 = addr
	return nil
}

// addr6Del removes a; already gone is fine.
func (c *configurator) addr6Del(ctx context.Context, ifname string, a netip.Prefix) error {
	var argv []string
	if c.darwin {
		argv = []string{"ifconfig", ifname, "inet6", a.Addr().String(), "prefixlen", "128", "-alias"}
	} else {
		argv = []string{"ip", "-6", "address", "del", a.String(), "dev", ifname}
	}
	out, err := c.r.Run(ctx, argv[0], argv[1:]...)
	if err != nil && !gone(out) && !strings.Contains(string(out), "assign requested address") {
		return fmt.Errorf("netcfg: %w", err)
	}
	return nil
}

// SetExitWith is SetExit with ExitConfig: V6 lets the exit node carry
// IPv6 (Q27). Switching only V6 on an exit already on runs no command.
func (c *configurator) SetExitWith(ctx context.Context, ifname string, x ExitConfig) error {
	if err := execx.CheckIfname(ifname); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	if x.On && x.Mark == 0 {
		return errors.New("netcfg: exit node routing needs a non-zero mark")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.setExit(ctx, ifname, x)
}

// errV6Blocked: the OS blackholes IPv6 Internet (macOS reject route), so
// the exit node cannot carry it.
var errV6Blocked = errors.New("netcfg: this interface takes no IPv6 route: IPv6 Internet stays blocked")

// setV6 records whether the exit carries IPv6 (refused where IPv6 is
// blackholed by a reject route instead of going into the interface).
func (e *exitState) setV6(v6 bool) error {
	if v6 && slices.ContainsFunc(e.done, func(s step) bool { return slices.Contains(s.do, "-reject") }) {
		e.v6 = false
		return errV6Blocked
	}
	e.v6 = v6
	return nil
}

// SetExitWith keeps the fwmark handling of KernelWG.SetExit; switching
// only V6 leaves the fwmark alone.
func (k *KernelWG) SetExitWith(ctx context.Context, ifname string, x ExitConfig) error {
	if !x.On {
		return k.SetExit(ctx, ifname, false, x.Mark)
	}
	k.mu.Lock()
	m := k.marks[ifname]
	k.mu.Unlock()
	if m == 0 || m != x.Mark {
		if err := k.SetExit(ctx, ifname, true, x.Mark); err != nil {
			return err
		}
	}
	return k.Configurator.SetExitWith(ctx, ifname, x)
}

// SetExitWith refuses an exit node like withoutExit.SetExit.
func (w *withoutExit) SetExitWith(ctx context.Context, ifname string, x ExitConfig) error {
	if x.On {
		return w.why
	}
	return w.Configurator.SetExitWith(ctx, ifname, x)
}
