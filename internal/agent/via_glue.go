package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"

	cc "relnet/internal/controlclient"
	"relnet/internal/execx"
	"relnet/internal/fwd"
	"relnet/internal/via"
)

// 4via6 glue (M8, stream T; docs/PROTOCOL-M8.md "4via6"). Signatures frozen
// in run.go.
//
// A client does nothing here: translate validates Peer.via_routes and
// installs them with -accept-routes, dns.ZoneFromNetMap builds the names. A
// router with a site translates, in this order (and back to front when it
// ends): the filter lets the site's /96 through (reconcile, filter.Self.Via),
// the translator opens, the forwarder masquerades what leaves it.

// viaState is T's state (a.via). Only the agent's loop uses it.
type viaState struct {
	dev    via.Device // nil = closed
	cfg    via.DeviceConfig
	err    string // why it is closed although there is a site
	logged string // last err logged (not repeated)
}

// viaCapabilities: "via6", on every system (a client only needs IPv6
// routes; only a Linux router with a site opens a translator).
func viaCapabilities(o *Options, d *Deps) []string { return []string{"via6"} }

// viaOnMap opens, changes or closes this router's translator (Deps.Via, then
// fwd.ForwarderV4.SetVia) after m was applied. own is the site's /96 the
// filter already lets through (filter.Self.Via; zero = no site, or the
// filter refused it): never open without it. A failure is logged once and
// the next map retries; meanwhile the site is not served.
func (a *agent) viaOnMap(m *cc.NetMap, own netip.Prefix) {
	v := &a.via
	before := a.viaStatus()
	err := a.viaApply(m, own)
	v.err = ""
	if err != nil {
		a.viaClose()
		v.err = err.Error()
		if v.err != v.logged {
			a.logf("relnet: 4via6: site %d is not served: %v", m.Via.Site, err)
		}
	}
	v.logged = v.err
	after := a.viaStatus()
	if before != nil {
		before.Dropped = nil
	}
	if after != nil {
		after.Dropped = nil
	}
	if fmt.Sprint(before) != fmt.Sprint(after) {
		a.publish() // status.json now, not at the next tick
	}
}

// viaApply leaves the translator as m wants it; an error means it must not
// run.
func (a *agent) viaApply(m *cc.NetMap, own netip.Prefix) error {
	v := &a.via
	if m == nil || m.Via == nil {
		a.viaClose()
		return nil
	}
	if !own.IsValid() || own.String() != m.Via.Route {
		return errors.New("the filter does not let its prefix through")
	}
	via64, err := netip.ParsePrefix(m.Via.Prefix)
	if err != nil {
		return err
	}
	if m.Network.IPv6 == nil || m.Network.IPv6.Prefix == nil {
		return errors.New("the network has no IPv6")
	}
	mesh64, err := netip.ParsePrefix(*m.Network.IPv6.Prefix)
	if err != nil {
		return err
	}
	f, err := a.viaForwarder()
	if err != nil {
		return err
	}
	c := via.DeviceConfig{
		Config: via.Config{Via64: via64, Mesh64: mesh64, Site: m.Via.Site, MSS: via.MSS},
		Mesh4:  meshCGNAT,
	}
	ctx, cancel := context.WithTimeout(context.Background(), routerOpTimeout)
	defer cancel()
	if v.dev != nil {
		if d, ok := v.dev.(interface{ Err() error }); ok && d.Err() != nil {
			a.logf("relnet: 4via6: the translator stopped: %v; opening it again", d.Err())
			a.viaClose()
		} else if v.cfg != c {
			a.viaClose()
		}
	}
	opened := v.dev == nil
	if opened {
		open := a.d.Via
		if open == nil {
			open = via.Open
		}
		if v.dev, err = open(ctx, execx.New(), c); err != nil {
			v.dev = nil
			return err
		}
		v.cfg = c
	}
	// Every time: a forwarder that was restarted (the exit's IPv6 changed)
	// has forgotten it.
	if err := f.SetVia(ctx, v.dev.Ifname()); err != nil {
		return err
	}
	if opened {
		a.logf("relnet: 4via6: serving site %d (%s) on %s", c.Site, own, v.dev.Ifname())
	}
	return nil
}

// viaForwarder is this router's forwarder, forwarding.
func (a *agent) viaForwarder() (fwd.ForwarderV4, error) {
	if a.d.Via == nil && runtime.GOOS != "linux" {
		return nil, fmt.Errorf("only Linux routers can (this is %s)", runtime.GOOS)
	}
	r := &a.router
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.fwd.(fwd.ForwarderV4)
	switch {
	case !r.active:
		return nil, errors.New("this node advertises no routes")
	case !r.up:
		return nil, errors.New("forwarding is off")
	case !ok:
		return nil, errors.New("this forwarder has no 4via6")
	}
	return f, nil
}

// viaClose ends the translator: the forwarder first, then the interface.
func (a *agent) viaClose() {
	v := &a.via
	if v.dev == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), routerOpTimeout)
	defer cancel()
	// With forwarding off its rules are already gone.
	if f, err := a.viaForwarder(); err == nil {
		if err := f.SetVia(ctx, ""); err != nil {
			a.logf("relnet: 4via6: %v", err)
		}
	}
	if err := v.dev.Close(ctx); err != nil {
		a.logf("relnet: 4via6: closing %s: %v", v.dev.Ifname(), err)
	}
	v.dev, v.cfg = nil, via.DeviceConfig{}
}

// viaStop closes it (teardown, before the forwarder goes down).
func (a *agent) viaStop() { a.viaClose() }

// viaStatus is for status.json (nil = no site).
func (a *agent) viaStatus() *StatusVia {
	if a.m == nil || a.m.Via == nil {
		return nil
	}
	v := &a.via
	s := &StatusVia{Site: a.m.Via.Site, Route: a.m.Via.Route, Error: v.err}
	if v.dev != nil {
		s.Ifname = v.dev.Ifname()
		s.Dropped = v.dev.Counts()
		delete(s.Dropped, via.OK.String())
		if d, ok := v.dev.(interface{ Err() error }); ok && d.Err() != nil {
			s.Error = "the translator stopped: " + d.Err().Error()
		}
	}
	return s
}
