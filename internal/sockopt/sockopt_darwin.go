package sockopt

import (
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/net/route"
)

// newBypass (macOS, SP7): IP_BOUND_IF (IPV6_BOUND_IF on IPv6 sockets,
// dual-stack included: XNU keeps one bound interface per socket for both
// families) to the physical interface of the default route, looked up
// again for every socket. With the exit node on, the utun is configd's
// primary service (netcfg, M6 close-out) and the physical interface keeps
// a scoped default route, which bound sockets follow. The mark
// is ignored. Loopback destinations are left alone (a bound socket could
// not reach them); with no default route (offline) nothing is bound.
func newBypass(uint32) Bypass {
	return func(network, address string, c syscall.RawConn) error {
		if loopbackAddr(address) {
			return nil
		}
		idx, err := defaultRouteIndex()
		if err != nil {
			return &opError{op: "default route", err: err}
		}
		if idx == 0 {
			return nil
		}
		level, opt, name := syscall.IPPROTO_IP, syscall.IP_BOUND_IF, "IP_BOUND_IF"
		if strings.HasSuffix(network, "6") {
			level, opt, name = syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, "IPV6_BOUND_IF"
		}
		var serr error
		if err := c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), level, opt, idx) }); err != nil {
			return err
		}
		if serr != nil {
			return &opError{op: name, err: serr}
		}
		return nil
	}
}

// loopbackAddr: address ("host:port", "[::1]:port") is a loopback IP.
func loopbackAddr(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && a.IsLoopback()
}

// defaultRouteIndex is the interface index of the IPv4 default route of
// the routing table (0 = none).
func defaultRouteIndex() (int, error) {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return 0, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return 0, err
	}
	return pickDefault(msgs, tunnelIndex), nil
}

// tunnelIndex: interface index i is a utun (relnet's own or another VPN's):
// never the way out for a bypassed socket.
func tunnelIndex(i int) bool {
	ifi, err := net.InterfaceByIndex(i)
	return err == nil && strings.HasPrefix(ifi.Name, "utun")
}

// DefaultInterface (macOS, M6) is the name of the interface of the
// unscoped IPv4 default route ("" when offline): the uplink of a macOS
// subnet router or exit node (fwd: NAT in pf) and what the bypass binds
// new sockets to.
func DefaultInterface() (string, error) {
	idx, err := defaultRouteIndex()
	if err != nil || idx == 0 {
		return "", err
	}
	ifi, err := net.InterfaceByIndex(idx)
	if err != nil {
		return "", err
	}
	return ifi.Name, nil
}

// pickDefault finds the IPv4 default route (destination 0.0.0.0, mask /0,
// up) of a physical interface among msgs: the unscoped one, unless it is a
// tunnel's (tunnel(index); an exit node made the utun primary), then the
// first scoped one (RTF_IFSCOPE) of a non-tunnel interface with a gateway.
// More specific routes such as the exit node's 0.0.0.0/1 are skipped.
func pickDefault(msgs []route.Message, tunnel func(int) bool) int {
	scoped := 0
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&syscall.RTF_UP == 0 || rm.Index == 0 || tunnel(rm.Index) {
			continue
		}
		if len(rm.Addrs) <= syscall.RTAX_DST || !zero4(rm.Addrs[syscall.RTAX_DST], false) {
			continue
		}
		if len(rm.Addrs) > syscall.RTAX_NETMASK && !zero4(rm.Addrs[syscall.RTAX_NETMASK], true) {
			continue
		}
		if rm.Flags&syscall.RTF_IFSCOPE == 0 {
			return rm.Index
		}
		if scoped == 0 && rm.Flags&syscall.RTF_GATEWAY != 0 {
			scoped = rm.Index
		}
	}
	return scoped
}

// zero4: a is the IPv4 address 0.0.0.0 (or absent, when nilOK).
func zero4(a route.Addr, nilOK bool) bool {
	if a == nil {
		return nilOK
	}
	v, ok := a.(*route.Inet4Addr)
	return ok && v.IP == [4]byte{}
}
