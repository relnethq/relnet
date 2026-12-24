// Package fake is a recording fwd.Forwarder. OnUp lets a test record when
// Up runs against other fakes, to check the order "forward chain
// installed, then ip_forward" (PROTOCOL-M5 "Router").
// M7 F0: fwd.ForwarderV3 (SetRoutes) and Config.SNATRoutes/Routes.
// M8 F0: fwd.ForwarderV4 (SetVia) and Config.Forward6.
package fake

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"relnet/internal/fwd"
)

var _ fwd.ForwarderV4 = (*Forwarder)(nil)

// Forwarder records Up and Down. Forwarding reports whether forwarding is
// on now; SNAT whether masquerade is.
type Forwarder struct {
	mu         sync.Mutex
	log        []string
	forwarding bool
	snat       bool
	ifname     string
	cfg        fwd.Config // M6: the last successful Up/UpWith
	via        string     // M8: the last SetVia
	// Err, if set, is returned by Up and Down (nothing changes).
	Err error
	// OnUp, if set, runs at the start of Up (tests record the order
	// against other fakes).
	OnUp func()
}

func (f *Forwarder) Up(ctx context.Context, ifname string, snat bool) error {
	return f.up(fwd.Config{Ifname: ifname, SNAT: snat}, fmt.Sprintf("up %s snat=%v", ifname, snat))
}

// UpWith (M6) logs "upwith <if> snat=<b> ipv6=<b> uplink=<u>"; M7: with
// Routes, also " snat_routes=<b> routes=<p,p>"; M8: with Forward6, also
// " forward6=true".
func (f *Forwarder) UpWith(ctx context.Context, c fwd.Config) error {
	c.Routes = slices.Clone(c.Routes)
	e := fmt.Sprintf("upwith %s snat=%v ipv6=%v uplink=%s", c.Ifname, c.SNAT, c.IPv6, c.Uplink)
	if len(c.Routes) > 0 {
		e += fmt.Sprintf(" snat_routes=%v routes=%s", c.SNATRoutes, prefixes(c.Routes))
	}
	if c.Forward6 {
		e += " forward6=true"
	}
	return f.up(c, e)
}

// SetRoutes (M7) logs "setroutes <p,p>" and replaces Config().Routes; it
// fails while the forwarder is down.
func (f *Forwarder) SetRoutes(ctx context.Context, routes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "setroutes "+prefixes(routes))
	if f.Err != nil {
		return f.Err
	}
	if !f.forwarding {
		return errors.New("fake fwd: SetRoutes while down")
	}
	f.cfg.Routes = slices.Clone(routes)
	return nil
}

// SetVia (M8) logs "setvia <if>"; it fails while the forwarder is down.
func (f *Forwarder) SetVia(ctx context.Context, ifname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "setvia "+ifname)
	if f.Err != nil {
		return f.Err
	}
	if !f.forwarding {
		return errors.New("fake fwd: SetVia while down")
	}
	f.via = ifname
	return nil
}

// Via is the translator's interface of the last SetVia ("" after Down).
func (f *Forwarder) Via() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.via
}

func prefixes(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, ",")
}

func (f *Forwarder) up(c fwd.Config, entry string) error {
	if f.OnUp != nil {
		f.OnUp()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, entry)
	if f.Err != nil {
		return f.Err
	}
	f.forwarding, f.snat, f.ifname, f.cfg = true, c.SNAT, c.Ifname, c
	return nil
}

// Config is the configuration of the last successful Up/UpWith (M6;
// zero after Down).
func (f *Forwarder) Config() fwd.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg
}

func (f *Forwarder) Down(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "down")
	if f.Err != nil {
		return f.Err
	}
	f.forwarding, f.snat, f.ifname, f.cfg, f.via = false, false, "", fwd.Config{}, ""
	return nil
}

// State is whether forwarding and masquerade are on, and for which
// interface.
func (f *Forwarder) State() (forwarding, snat bool, ifname string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forwarding, f.snat, f.ifname
}

// Log returns the calls so far, e.g. ["up relnet0 snat=true", "down"].
func (f *Forwarder) Log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}
