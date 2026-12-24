package filter

import (
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Wrap returns t filtered by the stateful engine (see engine) and its Filter.
// Until the first successful Set every inbound packet is dropped. now = nil
// uses time.Now.
//
// Direction: packets wireguard-go writes to the TUN come from peers
// (inbound); packets it reads from the TUN are sent by this host (outbound).
//
// M7: the engine is registered under the TUN's name until Close, so a
// router's LANIngress and Site (nft) reach it (engine_m7.go).
func Wrap(t tun.Device, now func() time.Time) (tun.Device, Filter) {
	e := newEngine(now)
	d := &device{Device: t, e: e}
	if name, err := t.Name(); err == nil && name != "" {
		d.name = name
		registerEngine(name, e)
	}
	return d, e
}

type device struct {
	tun.Device
	e    *engine
	name string // registered under it ("" = not registered)
}

// Read drops filtered packets by zeroing their size, which wireguard-go skips.
func (d *device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		if sizes[i] > 0 && !d.e.outbound(bufs[i][offset:offset+sizes[i]]) {
			sizes[i] = 0
		}
	}
	return n, err
}

// Write hands only allowed packets to the TUN. Dropped packets count as
// written: wireguard-go must not treat a drop as a device error.
func (d *device) Write(bufs [][]byte, offset int) (int, error) {
	var kept [][]byte
	for i, b := range bufs {
		ok := d.e.inbound(b[offset:])
		if ok && kept != nil {
			kept = append(kept, b)
		} else if !ok && kept == nil {
			kept = make([][]byte, i, len(bufs))
			copy(kept, bufs[:i])
		}
	}
	if kept == nil {
		kept = bufs // everything allowed: no allocation
	}
	if len(kept) == 0 {
		return len(bufs), nil
	}
	if n, err := d.Device.Write(kept, offset); err != nil {
		return n, err
	}
	return len(bufs), nil
}
