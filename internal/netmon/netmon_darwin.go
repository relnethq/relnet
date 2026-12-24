package netmon

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/net/route"
)

// Watch (macOS, M6 stream X; Q21, SP11) reads the routing socket
// (PF_ROUTE): route, address and link messages wake it, and after each
// burst it compares the default route (interface, gateway) and that
// interface's addresses with what it last reported (coalesce). No root
// needed: any process may read the routing socket.
func Watch(ctx context.Context, changed func()) error {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("netmon: routing socket: %w", err)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("netmon: routing socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "PF_ROUTE") // non-blocking: Close unblocks Read
	events := make(chan struct{}, 1)
	go func() {
		defer close(events)
		buf := make([]byte, 2048)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if !interesting(buf[:n]) {
				continue
			}
			select {
			case events <- struct{}{}:
			default:
			}
		}
	}()
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	err = coalesce(ctx, events, fingerprint, settle, changed)
	f.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// interesting: a routing message about routes, addresses or links (the
// rt_msghdr/ifa_msghdr/if_msghdr all start with length u16, version u8,
// type u8).
func interesting(msg []byte) bool {
	if len(msg) < 4 {
		return false
	}
	switch int(msg[3]) {
	case syscall.RTM_ADD, syscall.RTM_DELETE, syscall.RTM_CHANGE, syscall.RTM_IFINFO,
		syscall.RTM_NEWADDR, syscall.RTM_DELADDR:
		return true
	}
	return false
}

// fingerprint is "<ifname> via <gateway> [addrs]" of the unscoped IPv4
// default route, "" when there is none (offline) or it cannot be read.
func fingerprint() string {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return ""
	}
	idx, gw := defaultRoute(msgs, tunnelIndex)
	if idx == 0 {
		return ""
	}
	ifi, err := net.InterfaceByIndex(idx)
	if err != nil {
		return ""
	}
	var addrs []string
	if as, err := ifi.Addrs(); err == nil {
		for _, a := range as {
			// IPv4 only: the sockets are bound by the IPv4 default route,
			// and IPv6 temporary addresses rotate on their own.
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				addrs = append(addrs, a.String())
			}
		}
	}
	slices.Sort(addrs)
	return fmt.Sprintf("%s via %s [%s]", ifi.Name, gw, strings.Join(addrs, " "))
}

// tunnelIndex: interface index i is a utun.
func tunnelIndex(i int) bool {
	ifi, err := net.InterfaceByIndex(i)
	return err == nil && strings.HasPrefix(ifi.Name, "utun")
}

// defaultRoute finds the IPv4 default route (0.0.0.0/0, up) of the
// physical interface, as sockopt's pickDefault: the unscoped one unless it
// is a tunnel's (an exit node made the utun configd's primary service),
// then the first scoped one of a non-tunnel interface with a gateway. Its
// interface index and gateway. An exit node's 0.0.0.0/1 is skipped.
func defaultRoute(msgs []route.Message, tunnel func(int) bool) (int, string) {
	scopedIdx, scopedGW := 0, ""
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
		gw := ""
		if len(rm.Addrs) > syscall.RTAX_GATEWAY {
			switch a := rm.Addrs[syscall.RTAX_GATEWAY].(type) {
			case *route.Inet4Addr:
				gw = net.IP(a.IP[:]).String()
			case *route.LinkAddr:
				gw = fmt.Sprintf("link#%d", a.Index)
			}
		}
		if rm.Flags&syscall.RTF_IFSCOPE == 0 {
			return rm.Index, gw
		}
		if scopedIdx == 0 && rm.Flags&syscall.RTF_GATEWAY != 0 {
			scopedIdx, scopedGW = rm.Index, gw
		}
	}
	return scopedIdx, scopedGW
}

func zero4(a route.Addr, nilOK bool) bool {
	if a == nil {
		return nilOK
	}
	v, ok := a.(*route.Inet4Addr)
	return ok && v.IP == [4]byte{}
}
