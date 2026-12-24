// Package fake is an in-memory dnscfg.Configurator that records every call.
//
// Frozen in M4 F0 (only the integrator changes it). M6 F0: Settings.Default
// is recorded like the rest (DefaultOn reports it).
package fake

import (
	"context"
	"slices"
	"sync"

	"relnet/internal/dnscfg"
)

var _ dnscfg.Configurator = (*Configurator)(nil)

// Configurator records Set and Clear. The zero value is ready, in mode
// dnscfg.ModeResolved.
type Configurator struct {
	// ModeName is what Mode returns ("" = dnscfg.ModeResolved).
	ModeName string
	// Err, if set, is returned by Set and Clear (nothing changes).
	Err error

	mu      sync.Mutex
	current *dnscfg.Settings
	log     []string
	sets    []dnscfg.Settings
}

func (c *Configurator) Mode() string {
	if c.ModeName == "" {
		return dnscfg.ModeResolved
	}
	return c.ModeName
}

func (c *Configurator) Set(ctx context.Context, s dnscfg.Settings) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, "set "+s.Iface)
	if c.Err != nil {
		return c.Err
	}
	s.Domains, s.Search = slices.Clone(s.Domains), slices.Clone(s.Search)
	c.current = &s
	c.sets = append(c.sets, s)
	return nil
}

func (c *Configurator) Clear(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, "clear")
	if c.Err != nil {
		return c.Err
	}
	c.current = nil
	return nil
}

// Current is the settings in force (nil after Clear or before any Set).
func (c *Configurator) Current() *dnscfg.Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return nil
	}
	s := *c.current
	s.Domains, s.Search = slices.Clone(s.Domains), slices.Clone(s.Search)
	return &s
}

// Sets returns every successful Set, oldest first.
func (c *Configurator) Sets() []dnscfg.Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sets)
}

// Log returns the calls so far: "set <iface>", "clear".
func (c *Configurator) Log() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.log)
}

// DefaultOn reports whether the settings in force send every query to
// relnet (M6, Settings.Default).
func (c *Configurator) DefaultOn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current != nil && c.current.Default
}
