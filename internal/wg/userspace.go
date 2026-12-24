package wg

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// keepaliveDelay is how long the end of a new pair with the higher public
// key waits before enabling persistent keepalive (see deferKeepalives):
// longer than a handshake round trip, so the other end's handshake wins, and
// short, because when the other end initiated before it knew us (its
// initiation was dropped) this delay is how long the pair stays without a
// session (instead of WireGuard's 5 s retransmit).
var keepaliveDelay = time.Second

// NewUserspace returns a wireguard-go Device on top of t, already up and with
// no key or peers until the first Apply. Closing the Device closes t.
func NewUserspace(t tun.Device, logf func(format string, args ...any)) (Device, error) {
	return NewUserspaceBind(t, conn.NewDefaultBind(), logf)
}

// NewUserspaceBind is NewUserspace with the UDP transport b (M3: a
// pathbind.Bind, whose peers live at virtual endpoints). Closing the Device
// closes t and b (conn.Bind.Close); ending b's own lifecycle (e.g.
// pathbind.Bind.Shutdown) is the caller's job.
func NewUserspaceBind(t tun.Device, b conn.Bind, logf func(format string, args ...any)) (Device, error) {
	if t == nil {
		return nil, errors.New("wg: nil tun device")
	}
	if b == nil {
		return nil, errors.New("wg: nil bind")
	}
	discard := func(string, ...any) {}
	logger := &device.Logger{Verbosef: discard, Errorf: discard}
	if logf != nil {
		logger.Errorf = func(format string, args ...any) { logf("wireguard: "+format, args...) }
	}
	dev := device.NewDevice(t, b, logger)
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wg: device up: %w", err)
	}
	return &userspace{dev: dev}, nil
}

type userspace struct {
	mu     sync.Mutex
	dev    *device.Device
	last   *Config // state the device is known to be in; nil = empty device
	closed bool
}

func (u *userspace) Apply(c Config) error {
	if err := validate(c); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return errors.New("wg: device closed")
	}
	d := computeDelta(u.last, c)
	if d.empty() {
		u.last = cloneConfig(c)
		return nil
	}
	deferred := deferKeepalives(u.last, c, &d)
	if err := u.dev.IpcSet(uapiSet(c, d)); err != nil {
		// IpcSet applies line by line: resync from what the device holds.
		if peers, gerr := u.peers(); gerr == nil {
			u.last = readbackConfig(peers)
		} else {
			u.last = nil
		}
		return fmt.Errorf("wg: apply: %w", err)
	}
	u.last = cloneConfig(c)
	for _, k := range deferred {
		time.AfterFunc(keepaliveDelay, func() { u.enableKeepalive(k) })
	}
	return nil
}

// enableKeepalive turns on the persistent keepalive deferKeepalives held
// back, if the peer is still configured.
func (u *userspace) enableKeepalive(key [32]byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.last == nil {
		return
	}
	for _, p := range u.last.Peers {
		if p.PublicKey == key {
			if ka := keepaliveSecs(p.Keepalive); ka != 0 {
				_ = u.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npersistent_keepalive_interval=%d\n", hex.EncodeToString(key[:]), ka))
			}
			return
		}
	}
}

func (u *userspace) peers() ([]runtimePeer, error) {
	s, err := u.dev.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("wg: status: %w", err)
	}
	return parseUAPIGet(s)
}

func (u *userspace) Status() ([]PeerStatus, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, errors.New("wg: device closed")
	}
	peers, err := u.peers()
	if err != nil {
		return nil, err
	}
	out := make([]PeerStatus, len(peers))
	for i, p := range peers {
		out[i] = p.PeerStatus
	}
	return out, nil
}

func (u *userspace) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.closed {
		u.closed = true
		u.dev.Close()
	}
	return nil
}
