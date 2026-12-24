// Package wgtest provides a recording wg.Device for agent tests.
//
// Frozen in M2 F0.
package wgtest

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"relnet/internal/wg"
)

var _ wg.Device = (*Fake)(nil)

// Fake records every Config passed to Apply. Status reports one entry per
// peer of the last applied Config, with handshakes set by SetHandshake.
type Fake struct {
	mu         sync.Mutex
	configs    []wg.Config
	handshakes map[[32]byte]time.Time
	endpoints  map[[32]byte]netip.AddrPort
	closed     bool
	// ApplyErr, if set, is returned by Apply (the Config is still recorded).
	ApplyErr error
}

func (f *Fake) Apply(c wg.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("wgtest: device closed")
	}
	f.configs = append(f.configs, clone(c))
	return f.ApplyErr
}

func (f *Fake) Status() ([]wg.PeerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.configs) == 0 {
		return nil, nil
	}
	var out []wg.PeerStatus
	for _, p := range f.configs[len(f.configs)-1].Peers {
		st := wg.PeerStatus{PublicKey: p.PublicKey, Endpoint: p.Endpoint, LastHandshake: f.handshakes[p.PublicKey]}
		if ep, ok := f.endpoints[p.PublicKey]; ok {
			st.Endpoint = ep
		}
		out = append(out, st)
	}
	return out, nil
}

func (f *Fake) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

// SetHandshake sets the LastHandshake reported for peer.
func (f *Fake) SetHandshake(peer [32]byte, t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handshakes == nil {
		f.handshakes = map[[32]byte]time.Time{}
	}
	f.handshakes[peer] = t
}

// SetRoamedEndpoint simulates wireguard-go roaming: Status reports ep for peer.
func (f *Fake) SetRoamedEndpoint(peer [32]byte, ep netip.AddrPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.endpoints == nil {
		f.endpoints = map[[32]byte]netip.AddrPort{}
	}
	f.endpoints[peer] = ep
}

// Configs returns every applied Config, oldest first.
func (f *Fake) Configs() []wg.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.configs)
}

// Last returns the last applied Config and whether there is one.
func (f *Fake) Last() (wg.Config, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.configs) == 0 {
		return wg.Config{}, false
	}
	return f.configs[len(f.configs)-1], true
}

// Closed reports whether Close was called.
func (f *Fake) Closed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func clone(c wg.Config) wg.Config {
	c.Peers = slices.Clone(c.Peers)
	for i := range c.Peers {
		c.Peers[i].AllowedIPs = slices.Clone(c.Peers[i].AllowedIPs)
	}
	return c
}
