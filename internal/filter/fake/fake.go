// Package fake is a recording filter.Filter.
//
// Frozen in M2 F0. M6 F0: SetSelf (filter.DualStack; a Set records
// Self{V4: self}) and LANIngress.
// M7 F0: Site (mesh → LAN rules with the real source, MSS clamp).
package fake

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"relnet/internal/execx"
	"relnet/internal/filter"
)

var (
	_ filter.Filter     = (*Filter)(nil)
	_ filter.DualStack  = (*Filter)(nil)
	_ filter.LANIngress = (*LANIngress)(nil)
	_ filter.Site       = (*Site)(nil)
)

// SetCall is one recorded Set or SetSelf. Self is Self6.V4; Self6.V6 is
// the IPv6 address (M6; invalid for Set).
type SetCall struct {
	Self  netip.Addr
	Self6 filter.Self
	Rules []filter.Rule
}

func cloneRules(rules []filter.Rule) []filter.Rule {
	rs := slices.Clone(rules)
	for i := range rs {
		rs[i].Ports = slices.Clone(rs[i].Ports)
	}
	return rs
}

// Filter records every Set. If Err is set, Set records the call and returns Err.
type Filter struct {
	mu    sync.Mutex
	calls []SetCall
	Err   error
}

func (f *Filter) Set(self netip.Addr, rules []filter.Rule) error {
	return f.SetSelf(filter.Self{V4: self}, rules)
}

// SetSelf records the call (M6).
func (f *Filter) SetSelf(self filter.Self, rules []filter.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, SetCall{Self: self.V4, Self6: self, Rules: cloneRules(rules)})
	return f.Err
}

// Calls returns every recorded Set, oldest first.
func (f *Filter) Calls() []SetCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Last returns the last successful-or-not Set and whether there was one.
func (f *Filter) Last() (SetCall, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return SetCall{}, false
	}
	return f.calls[len(f.calls)-1], true
}

// LANIngress records every Set of LAN ingress rules (M6). If Err is set,
// Set records the call and returns Err. Removed reports whether the
// remove func of New was called.
type LANIngress struct {
	mu      sync.Mutex
	sets    [][]filter.Rule
	Err     error
	removed bool
}

func (l *LANIngress) Set(rules []filter.Rule) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sets = append(l.sets, cloneRules(rules))
	return l.Err
}

// New is a filter.NewLANIngressFunc that hands out l.
func (l *LANIngress) New() filter.NewLANIngressFunc {
	return func(context.Context, execx.Runner, string, func() time.Time) (filter.LANIngress, func() error, error) {
		return l, func() error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.removed = true
			return nil
		}, nil
	}
}

// Sets returns every recorded Set, oldest first.
func (l *LANIngress) Sets() [][]filter.Rule {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.sets)
}

// Removed reports whether the remove func was called.
func (l *LANIngress) Removed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.removed
}

// SiteSet is one recorded Site.Set (M7).
type SiteSet struct {
	Rules    []filter.Rule
	ClampMSS bool
}

// Site records every Set of site rules (M7). If Err is set, Set records
// the call and returns Err. Removed reports whether the remove func of
// New was called.
type Site struct {
	mu      sync.Mutex
	sets    []SiteSet
	Err     error
	removed bool
}

func (s *Site) Set(rules []filter.Rule, clampMSS bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sets = append(s.sets, SiteSet{Rules: cloneRules(rules), ClampMSS: clampMSS})
	return s.Err
}

// New is a filter.NewSiteFunc that hands out s.
func (s *Site) New() filter.NewSiteFunc {
	return func(context.Context, execx.Runner, string, func() time.Time) (filter.Site, func() error, error) {
		return s, func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.removed = true
			return nil
		}, nil
	}
}

// Sets returns every recorded Set, oldest first.
func (s *Site) Sets() []SiteSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sets)
}

// Removed reports whether the remove func was called.
func (s *Site) Removed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removed
}
