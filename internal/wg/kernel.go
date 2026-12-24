package wg

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"relnet/internal/execx"
)

// Kernel backend (Linux): the interface is created with `ip link add type
// wireguard` and configured with the wg(8) tool, all through an
// execx.Runner. The private key only ever travels through stdin.
//
// Apply keeps the same diff semantics as the userspace device: the first
// Apply (and any change of private key) loads the full config with
// `wg setconf <if> /dev/stdin` on a fresh interface; later Applies send only
// the delta with `wg set` (peer ... remove, endpoint only when changed,
// allowed-ips only for changed peers), so sessions are not reset and roaming
// is not undone. argv then holds only public keys, endpoints and prefixes.

const (
	kernelCmdTimeout = 10 * time.Second
	probeIfname      = "relnet-probe"
)

// kernelAvailable checks the tools and that the kernel can create a
// wireguard link (module loaded or loadable), using a throwaway interface.
func kernelAvailable(ctx context.Context, x execx.Runner) (bool, error) {
	for _, argv := range [][]string{{"ip", "-V"}, {"wg", "--version"}, {"nft", "--version"}} {
		if _, err := x.Run(ctx, argv[0], argv[1:]...); err != nil {
			return false, fmt.Errorf("wg: kernel backend needs %s: %w", argv[0], err)
		}
	}
	_, _ = x.Run(ctx, "ip", "link", "del", "dev", probeIfname) // leftover of a crashed probe
	if _, err := x.Run(ctx, "ip", "link", "add", "dev", probeIfname, "type", "wireguard"); err != nil {
		return false, fmt.Errorf("wg: kernel wireguard unavailable: %w", err)
	}
	if _, err := x.Run(ctx, "ip", "link", "del", "dev", probeIfname); err != nil {
		return false, fmt.Errorf("wg: removing probe interface: %w", err)
	}
	return true, nil
}

func newKernel(ctx context.Context, x execx.Runner, ifname string, logf func(format string, args ...any)) (Device, string, error) {
	if ifname == "" {
		ifname = DefaultLinuxIface
	}
	if err := execx.CheckIfname(ifname); err != nil {
		return nil, "", fmt.Errorf("wg: %w", err)
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// A kernel interface outlives the process: one left by a crashed agent
	// is removed and created again, so no stale peer survives.
	if _, err := x.Run(ctx, "ip", "link", "show", "dev", ifname); err == nil {
		logf("wg: removing stale interface %s", ifname)
		if _, err := x.Run(ctx, "ip", "link", "del", "dev", ifname); err != nil {
			return nil, "", fmt.Errorf("wg: removing stale %s: %w", ifname, err)
		}
	}
	if _, err := x.Run(ctx, "ip", "link", "add", "dev", ifname, "type", "wireguard"); err != nil {
		return nil, "", fmt.Errorf("wg: creating %s: %w", ifname, err)
	}
	return &kernel{x: x, ifname: ifname}, ifname, nil
}

type kernel struct {
	mu     sync.Mutex
	x      execx.Runner
	ifname string
	last   *Config // nil = nothing applied (or unknown after an error)
	closed bool
}

func (k *kernel) Apply(c Config) error {
	if err := validate(c); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return errors.New("wg: device closed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), kernelCmdTimeout)
	defer cancel()
	var (
		err      error
		deferred [][32]byte
	)
	if k.last == nil || k.last.PrivateKey != c.PrivateKey {
		_, err = k.x.RunInput(ctx, []byte(setconfFile(c)), "wg", "setconf", k.ifname, "/dev/stdin")
	} else if d := computeDelta(k.last, c); !d.empty() {
		deferred = deferKeepalives(k.last, c, &d)
		_, err = k.x.Run(ctx, "wg", wgSetArgs(k.ifname, c, d)...)
	}
	if err != nil {
		k.last = nil // resync with a full setconf next time
		return fmt.Errorf("wg: apply: %w", err)
	}
	k.last = cloneConfig(c)
	for _, key := range deferred {
		time.AfterFunc(keepaliveDelay, func() { k.enableKeepalive(key) })
	}
	return nil
}

// enableKeepalive turns on the persistent keepalive deferKeepalives held
// back, if the peer is still configured (`wg set peer` would create it).
func (k *kernel) enableKeepalive(key [32]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || k.last == nil {
		return
	}
	for _, p := range k.last.Peers {
		if p.PublicKey == key {
			if ka := keepaliveSecs(p.Keepalive); ka != 0 {
				ctx, cancel := context.WithTimeout(context.Background(), kernelCmdTimeout)
				defer cancel()
				_, _ = k.x.Run(ctx, "wg", "set", k.ifname, "peer", b64(key), "persistent-keepalive", strconv.Itoa(ka))
			}
			return
		}
	}
}

func b64(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

// setconfFile renders c in wg(8) config format (it holds the private key:
// stdin only).
func setconfFile(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", b64(c.PrivateKey))
	if c.ListenPort != 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.ListenPort)
	}
	d := computeDelta(nil, c) // sorted peers, normalized allowed IPs
	for _, op := range d.Peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\n", b64(op.Key))
		if op.Endpoint.IsValid() {
			fmt.Fprintf(&b, "Endpoint = %s\n", op.Endpoint)
		}
		if op.Keepalive != nil && *op.Keepalive != 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", *op.Keepalive)
		}
		if len(op.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", joinPrefixes(op.AllowedIPs, ", "))
		}
	}
	return b.String()
}

func joinPrefixes(p []netip.Prefix, sep string) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = x.String()
	}
	return strings.Join(s, sep)
}

// wgSetArgs renders a delta (same private key) as `wg set` arguments.
func wgSetArgs(ifname string, c Config, d delta) []string {
	args := []string{"set", ifname}
	if d.ListenPort {
		args = append(args, "listen-port", strconv.Itoa(c.ListenPort))
	}
	for _, op := range d.Peers {
		args = append(args, "peer", b64(op.Key))
		if op.Remove {
			args = append(args, "remove")
			continue
		}
		if op.Endpoint.IsValid() {
			args = append(args, "endpoint", op.Endpoint.String())
		}
		if op.Keepalive != nil {
			ka := "off"
			if *op.Keepalive != 0 {
				ka = strconv.Itoa(*op.Keepalive)
			}
			args = append(args, "persistent-keepalive", ka)
		}
		if op.ReplaceAllowed {
			args = append(args, "allowed-ips", joinPrefixes(op.AllowedIPs, ","))
		}
	}
	return args
}

func (k *kernel) Status() ([]PeerStatus, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil, errors.New("wg: device closed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), kernelCmdTimeout)
	defer cancel()
	out, err := k.x.Run(ctx, "wg", "show", k.ifname, "dump")
	if err != nil {
		return nil, fmt.Errorf("wg: status: %w", err)
	}
	return parseDump(string(out))
}

// parseDump reads `wg show <if> dump`. The first line (interface, with the
// private key) is skipped and never stored.
func parseDump(s string) ([]PeerStatus, error) {
	var out []PeerStatus
	sc := bufio.NewScanner(strings.NewReader(s))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 8 {
			return nil, fmt.Errorf("wg: bad dump line (%d fields)", len(f))
		}
		var ps PeerStatus
		key, err := base64.StdEncoding.DecodeString(f[0])
		if err != nil || len(key) != 32 {
			return nil, errors.New("wg: bad public key in dump")
		}
		copy(ps.PublicKey[:], key)
		if f[2] != "(none)" {
			if ps.Endpoint, err = netip.ParseAddrPort(f[2]); err != nil {
				return nil, fmt.Errorf("wg: bad endpoint in dump: %w", err)
			}
		}
		hs, err1 := strconv.ParseInt(f[4], 10, 64)
		rx, err2 := strconv.ParseUint(f[5], 10, 64)
		tx, err3 := strconv.ParseUint(f[6], 10, 64)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("wg: bad counters in dump: %w", err)
		}
		if hs != 0 {
			ps.LastHandshake = time.Unix(hs, 0)
		}
		ps.RxBytes, ps.TxBytes = rx, tx
		out = append(out, ps)
	}
	return out, sc.Err()
}

func (k *kernel) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil
	}
	k.closed = true
	ctx, cancel := context.WithTimeout(context.Background(), kernelCmdTimeout)
	defer cancel()
	if _, err := k.x.Run(ctx, "ip", "link", "del", "dev", k.ifname); err != nil {
		return fmt.Errorf("wg: deleting %s: %w", k.ifname, err)
	}
	return nil
}
