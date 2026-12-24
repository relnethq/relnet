package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"relnet/internal/execx"
)

// New returns the Configurator for the running OS (Linux: ip; macOS:
// ifconfig + route). Every value put in argv comes from net/netip or is
// validated first; commands never go through a shell.
func New(r execx.Runner) Configurator { return newFor(runtime.GOOS, r) }

func newFor(goos string, r execx.Runner) *configurator {
	return &configurator{darwin: goos == "darwin", r: r, ifs: map[string]*ifState{}}
}

type configurator struct {
	darwin bool
	r      execx.Runner
	mu     sync.Mutex
	ifs    map[string]*ifState
}

// ifState is what relnet put on an interface, so SetRoutes can diff and Down
// can undo exactly that.
type ifState struct {
	addr   netip.Prefix
	routes []netip.Prefix
	exit   *exitState   // M5: SetExit(on) in force (exit.go)
	addr6  netip.Prefix // M6: SetAddr6 in force (v6.go); zero = none
}

func (c *configurator) state(ifname string) *ifState {
	s := c.ifs[ifname]
	if s == nil {
		s = &ifState{}
		c.ifs[ifname] = s
	}
	return s
}

func (c *configurator) Up(ctx context.Context, ifname string, addr netip.Prefix, mtu int) error {
	if err := execx.CheckIfname(ifname); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	if !addr.IsValid() || !addr.Addr().Is4() || addr.Bits() != 32 {
		return fmt.Errorf("netcfg: interface address must be an IPv4 /32, got %s", addr)
	}
	if addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || addr.Addr().IsLoopback() {
		return fmt.Errorf("netcfg: invalid interface address %s", addr)
	}
	if mtu < 576 || mtu > 65535 {
		return fmt.Errorf("netcfg: mtu %d out of range", mtu)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a, m := addr.Addr().String(), strconv.Itoa(mtu)
	var cmds [][]string
	if c.darwin {
		cmds = [][]string{{"ifconfig", ifname, "inet", a, a, "netmask", "255.255.255.255", "mtu", m, "up"}}
	} else {
		cmds = [][]string{
			{"ip", "address", "replace", addr.String(), "dev", ifname},
			{"ip", "link", "set", "dev", ifname, "mtu", m, "up"},
		}
	}
	for _, argv := range cmds {
		if _, err := c.r.Run(ctx, argv[0], argv[1:]...); err != nil {
			return fmt.Errorf("netcfg: %w", err)
		}
	}
	c.state(ifname).addr = addr
	return nil
}

func checkRoute(p netip.Prefix) error {
	if p.IsValid() && p.Addr().Is6() {
		return checkRoute6(p) // M6 (v6.go)
	}
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 {
		return fmt.Errorf("netcfg: refusing route %s (want a masked IPv4 prefix, never /0)", p)
	}
	return nil
}

func (c *configurator) SetRoutes(ctx context.Context, ifname string, r []netip.Prefix) error {
	if err := execx.CheckIfname(ifname); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	for _, p := range r {
		if err := checkRoute(p); err != nil {
			return err
		}
	}
	want := slices.Clone(r)
	slices.SortFunc(want, comparePrefix)
	want = slices.Compact(want)

	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state(ifname)
	var errs []error
	// Remove stale routes first, then add the missing ones.
	var kept []netip.Prefix
	for _, p := range st.routes {
		if slices.Contains(want, p) {
			kept = append(kept, p)
			continue
		}
		if err := c.routeDel(ctx, ifname, p); err != nil {
			errs = append(errs, err)
			kept = append(kept, p) // still there as far as we know
		}
	}
	for _, p := range want {
		if slices.Contains(st.routes, p) {
			continue
		}
		if err := c.routeAdd(ctx, ifname, p); err != nil {
			errs = append(errs, err)
			continue
		}
		kept = append(kept, p)
	}
	slices.SortFunc(kept, comparePrefix)
	st.routes = kept
	return errors.Join(errs...)
}

func (c *configurator) routeAdd(ctx context.Context, ifname string, p netip.Prefix) error {
	var err error
	var out []byte
	if c.darwin {
		out, err = c.r.Run(ctx, "route", "-n", "add", inetFlag(p), p.String(), "-interface", ifname)
		if err != nil && strings.Contains(string(out), "File exists") {
			err = nil
		}
	} else if p.Addr().Is6() {
		_, err = c.r.Run(ctx, "ip", "-6", "route", "replace", p.String(), "dev", ifname)
	} else {
		_, err = c.r.Run(ctx, "ip", "route", "replace", p.String(), "dev", ifname)
	}
	if err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	return nil
}

func (c *configurator) routeDel(ctx context.Context, ifname string, p netip.Prefix) error {
	var err error
	var out []byte
	if c.darwin {
		out, err = c.r.Run(ctx, "route", "-n", "delete", inetFlag(p), p.String(), "-interface", ifname)
		if err != nil && strings.Contains(string(out), "not in table") {
			err = nil
		}
	} else {
		argv := []string{"route", "del", p.String(), "dev", ifname}
		if p.Addr().Is6() {
			argv = append([]string{"-6"}, argv...)
		}
		out, err = c.r.Run(ctx, "ip", argv...)
		if err != nil && strings.Contains(string(out), "No such process") {
			err = nil
		}
	}
	if err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	return nil
}

// Down is best effort: it tries every step and returns all errors. With the
// userspace backend the interface may already be gone with its TUN.
func (c *configurator) Down(ctx context.Context, ifname string) error {
	if err := execx.CheckIfname(ifname); err != nil {
		return fmt.Errorf("netcfg: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.ifs[ifname]
	if st == nil {
		return nil
	}
	var errs []error
	if st.exit != nil { // M5: the exit-node routing first (exit.go)
		if err := c.undo(ctx, st.exit.done); err != nil {
			errs = append(errs, err)
		}
	}
	for _, p := range st.routes {
		if err := c.routeDel(ctx, ifname, p); err != nil {
			errs = append(errs, err)
		}
	}
	if st.addr6.IsValid() { // M6: the mesh IPv6 address (v6.go)
		if err := c.addr6Del(ctx, ifname, st.addr6); err != nil {
			errs = append(errs, err)
		}
	}
	var cmds [][]string
	if c.darwin {
		if st.addr.IsValid() {
			cmds = append(cmds, []string{"ifconfig", ifname, "inet", st.addr.Addr().String(), "-alias"})
		}
		cmds = append(cmds, []string{"ifconfig", ifname, "down"})
	} else {
		if st.addr.IsValid() {
			cmds = append(cmds, []string{"ip", "address", "del", st.addr.String(), "dev", ifname})
		}
		cmds = append(cmds, []string{"ip", "link", "set", "dev", ifname, "down"})
	}
	for _, argv := range cmds {
		if _, err := c.r.Run(ctx, argv[0], argv[1:]...); err != nil {
			errs = append(errs, fmt.Errorf("netcfg: %w", err))
		}
	}
	delete(c.ifs, ifname)
	return errors.Join(errs...)
}

// inetFlag is route(8)'s address family flag for p (macOS).
func inetFlag(p netip.Prefix) string {
	if p.Addr().Is6() {
		return "-inet6"
	}
	return "-inet"
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}
