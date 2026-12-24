// Package fake has test doubles of via (frozen in M8 F0): a Translator
// with a scripted answer and an Open that records.
package fake

import (
	"context"
	"maps"
	"slices"
	"sync"

	"relnet/internal/execx"
	"relnet/internal/via"
)

var (
	_ via.Translator = (*Translator)(nil)
	_ via.Device     = (*Device)(nil)
)

// Translator calls Func (nil = every packet is dropped as Malformed) and
// counts the reasons.
type Translator struct {
	Func   func(pkt []byte) (fwd [][]byte, back []byte, r via.Reason)
	mu     sync.Mutex
	counts map[string]uint64
}

func (t *Translator) Translate(pkt []byte) (fwd [][]byte, back []byte, r via.Reason) {
	r = via.Malformed
	if t.Func != nil {
		fwd, back, r = t.Func(pkt)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.counts == nil {
		t.counts = map[string]uint64{}
	}
	t.counts[r.String()]++
	return fwd, back, r
}

func (t *Translator) Counts() map[string]uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.counts)
}

// Opener records every Open and Close of the devices it hands out. Err,
// if set, is returned by Open.
type Opener struct {
	Err error

	mu   sync.Mutex
	devs []*Device
}

// Device is one opened device.
type Device struct {
	Config via.DeviceConfig

	mu     sync.Mutex
	closed bool
}

// Open is a via.OpenFunc.
func (o *Opener) Open(_ context.Context, _ execx.Runner, c via.DeviceConfig) (via.Device, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.Err != nil {
		return nil, o.Err
	}
	d := &Device{Config: c}
	o.devs = append(o.devs, d)
	return d, nil
}

// Devices are the devices opened so far, oldest first.
func (o *Opener) Devices() []*Device {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.devs)
}

func (d *Device) Ifname() string {
	if d.Config.Ifname != "" {
		return d.Config.Ifname
	}
	return via.Ifname
}

func (d *Device) Counts() map[string]uint64 { return map[string]uint64{} }

func (d *Device) Close(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return nil
}

// Closed reports whether Close was called.
func (d *Device) Closed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}
