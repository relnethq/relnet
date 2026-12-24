// Package fake is an in-memory netcfg.Configurator.
//
// Frozen in M2 F0; SetExit added in M5 F0; SetAddr6 and SetExitWith in
// M6 F0.
package fake

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"relnet/internal/netcfg"
)

var _ netcfg.Configurator = (*Configurator)(nil)

// Iface is the state of one fake interface.
type Iface struct {
	Up     bool
	Addr   netip.Prefix
	MTU    int
	Routes []netip.Prefix
	// M5: exit-node routing on (SetExit) and its mark.
	Exit     bool
	ExitMark uint32
	// M6: the mesh IPv6 address (SetAddr6; zero = none) and whether the
	// exit node carries IPv6 (SetExitWith V6).
	Addr6  netip.Prefix
	ExitV6 bool
}

// Configurator tracks interfaces in memory and logs every call ("up",
// "routes", "down", M5 "exit on" / "exit off").
type Configurator struct {
	mu     sync.Mutex
	ifaces map[string]*Iface
	log    []string
	// Err, if set, is returned by every method (nothing changes).
	Err error
}

func (c *Configurator) iface(name string) *Iface {
	if c.ifaces == nil {
		c.ifaces = map[string]*Iface{}
	}
	if c.ifaces[name] == nil {
		c.ifaces[name] = &Iface{}
	}
	return c.ifaces[name]
}

func (c *Configurator) Up(ctx context.Context, ifname string, addr netip.Prefix, mtu int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, "up "+ifname)
	if c.Err != nil {
		return c.Err
	}
	i := c.iface(ifname)
	i.Up, i.Addr, i.MTU = true, addr, mtu
	return nil
}

func (c *Configurator) SetRoutes(ctx context.Context, ifname string, r []netip.Prefix) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, "routes "+ifname)
	if c.Err != nil {
		return c.Err
	}
	c.iface(ifname).Routes = slices.Clone(r)
	return nil
}

func (c *Configurator) Down(ctx context.Context, ifname string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, "down "+ifname)
	if c.Err != nil {
		return c.Err
	}
	delete(c.ifaces, ifname)
	return nil
}

// SetExit records the exit-node state of ifname (M5).
func (c *Configurator) SetExit(ctx context.Context, ifname string, on bool, mark uint32) error {
	return c.SetExitWith(ctx, ifname, netcfg.ExitConfig{On: on, Mark: mark})
}

// SetExitWith records the exit-node state of ifname (M6): logs "exit on",
// "exit on v6" or "exit off".
func (c *Configurator) SetExitWith(ctx context.Context, ifname string, x netcfg.ExitConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case x.On && x.V6:
		c.log = append(c.log, "exit on v6 "+ifname)
	case x.On:
		c.log = append(c.log, "exit on "+ifname)
	default:
		c.log = append(c.log, "exit off "+ifname)
	}
	if c.Err != nil {
		return c.Err
	}
	i := c.iface(ifname)
	i.Exit, i.ExitMark, i.ExitV6 = x.On, x.Mark, x.On && x.V6
	if !x.On {
		i.ExitMark = 0
	}
	return nil
}

// SetAddr6 records the mesh IPv6 address of ifname (M6): logs "addr6
// <if>".
func (c *Configurator) SetAddr6(ctx context.Context, ifname string, addr netip.Prefix) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, "addr6 "+ifname)
	if c.Err != nil {
		return c.Err
	}
	c.iface(ifname).Addr6 = addr
	return nil
}

// Get returns a copy of the interface state and whether it exists.
func (c *Configurator) Get(ifname string) (Iface, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i, ok := c.ifaces[ifname]
	if !ok {
		return Iface{}, false
	}
	out := *i
	out.Routes = slices.Clone(i.Routes)
	return out, true
}

// Log returns the calls made so far, e.g. ["up utun7", "routes utun7"].
func (c *Configurator) Log() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.log)
}
