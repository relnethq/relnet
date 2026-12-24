package wg

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// validate rejects configs no backend should be asked to apply.
func validate(c Config) error {
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		return fmt.Errorf("wg: listen port %d out of range", c.ListenPort)
	}
	seen := make(map[[32]byte]bool, len(c.Peers))
	for _, p := range c.Peers {
		if p.PublicKey == ([32]byte{}) {
			return fmt.Errorf("wg: peer with zero public key")
		}
		if seen[p.PublicKey] {
			return fmt.Errorf("wg: duplicate peer %x", p.PublicKey[:4])
		}
		seen[p.PublicKey] = true
		if p.Endpoint.IsValid() && (p.Endpoint.Port() == 0 || p.Endpoint.Addr().IsUnspecified()) {
			return fmt.Errorf("wg: invalid endpoint %s", p.Endpoint)
		}
		if p.Keepalive < 0 || p.Keepalive > 65535*time.Second {
			return fmt.Errorf("wg: keepalive %s out of range", p.Keepalive)
		}
		for _, a := range p.AllowedIPs {
			if !a.IsValid() || a != a.Masked() {
				return fmt.Errorf("wg: invalid allowed ip %s", a)
			}
		}
	}
	return nil
}

// peerOp is the change of one peer between two configs.
type peerOp struct {
	Key       [32]byte
	Remove    bool
	Endpoint  netip.AddrPort // set only if valid
	Keepalive *int           // seconds; nil = unchanged
	// ReplaceAllowed replaces the peer's allowed IPs with AllowedIPs.
	ReplaceAllowed bool
	AllowedIPs     []netip.Prefix
}

// delta is what has to be sent to a device to go from prev to next.
type delta struct {
	PrivateKey bool
	ListenPort bool
	Peers      []peerOp // removals first, then additions/changes; each group sorted by key
}

func (d delta) empty() bool { return !d.PrivateKey && !d.ListenPort && len(d.Peers) == 0 }

// computeDelta diffs next against prev (nil = the device is empty). The
// endpoint of a peer is only sent when it differs from the one in prev, so a
// roamed endpoint is never overwritten by an unchanged config.
func computeDelta(prev *Config, next Config) delta {
	var d delta
	old := map[[32]byte]Peer{}
	if prev == nil {
		d.PrivateKey, d.ListenPort = true, true
	} else {
		d.PrivateKey = prev.PrivateKey != next.PrivateKey
		d.ListenPort = prev.ListenPort != next.ListenPort
		for _, p := range prev.Peers {
			old[p.PublicKey] = p
		}
	}
	want := map[[32]byte]bool{}
	var changes []peerOp
	for _, p := range next.Peers {
		want[p.PublicKey] = true
		was, existed := old[p.PublicKey]
		op := peerOp{Key: p.PublicKey}
		changed := false
		if p.Endpoint.IsValid() && (!existed || p.Endpoint != was.Endpoint) {
			op.Endpoint, changed = p.Endpoint, true
		}
		if ka := keepaliveSecs(p.Keepalive); !existed || ka != keepaliveSecs(was.Keepalive) {
			if existed || ka != 0 {
				op.Keepalive, changed = &ka, true
			}
		}
		if !existed || !samePrefixes(p.AllowedIPs, was.AllowedIPs) {
			op.ReplaceAllowed, op.AllowedIPs, changed = true, sortedPrefixes(p.AllowedIPs), true
		}
		if changed {
			changes = append(changes, op)
		}
	}
	var removes []peerOp
	for k := range old {
		if !want[k] {
			removes = append(removes, peerOp{Key: k, Remove: true})
		}
	}
	byKey := func(a, b peerOp) int { return bytes.Compare(a.Key[:], b.Key[:]) }
	slices.SortFunc(removes, byKey)
	slices.SortFunc(changes, byKey)
	d.Peers = append(removes, changes...)
	return d
}

func keepaliveSecs(d time.Duration) int { return int(d / time.Second) }

// deferKeepalives keeps two nodes from starting their handshake at the same
// instant. Turning persistent keepalive on makes WireGuard send a keepalive
// at once, which starts a handshake; when a new grant reaches both ends of a
// pair together (the control server wakes both long-polls at once) both
// initiate simultaneously, each one's handshake state is overwritten by the
// other's initiation, both responses are discarded, and no session exists
// until the retransmit 5 s later — which collides again as often as not.
//
// So for peers new in next, only the end with the lower public key enables
// keepalive right away; the other end gets the peer without it (removed from
// d) and must enable it later with enableKeepalive. deferKeepalives returns
// those peers' keys. The deferred end still answers handshakes and sends
// its own traffic; only the unsolicited initiation is postponed.
func deferKeepalives(prev *Config, next Config, d *delta) [][32]byte {
	priv, err := ecdh.X25519().NewPrivateKey(next.PrivateKey[:])
	if err != nil {
		return nil
	}
	self := priv.PublicKey().Bytes()
	existed := map[[32]byte]bool{}
	if prev != nil {
		for _, p := range prev.Peers {
			existed[p.PublicKey] = true
		}
	}
	var keys [][32]byte
	for i := range d.Peers {
		op := &d.Peers[i]
		if op.Remove || existed[op.Key] || op.Keepalive == nil || *op.Keepalive == 0 {
			continue
		}
		if bytes.Compare(self, op.Key[:]) > 0 {
			op.Keepalive = nil
			keys = append(keys, op.Key)
		}
	}
	return keys
}

func sortedPrefixes(p []netip.Prefix) []netip.Prefix {
	out := slices.Clone(p)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	return slices.Compact(out)
}

func samePrefixes(a, b []netip.Prefix) bool {
	return slices.Equal(sortedPrefixes(a), sortedPrefixes(b))
}

// uapiSet renders d as a wireguard-go UAPI "set" body (without the
// terminating blank line). It never uses replace_peers.
func uapiSet(next Config, d delta) string {
	var b strings.Builder
	if d.PrivateKey {
		fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(next.PrivateKey[:]))
	}
	if d.ListenPort {
		fmt.Fprintf(&b, "listen_port=%d\n", next.ListenPort)
	}
	for _, op := range d.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(op.Key[:]))
		if op.Remove {
			b.WriteString("remove=true\n")
			continue
		}
		if op.Endpoint.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", op.Endpoint)
		}
		if op.Keepalive != nil {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", *op.Keepalive)
		}
		if op.ReplaceAllowed {
			b.WriteString("replace_allowed_ips=true\n")
			for _, a := range op.AllowedIPs {
				fmt.Fprintf(&b, "allowed_ip=%s\n", a)
			}
		}
	}
	return b.String()
}

// runtimePeer is a peer as read back from a device.
type runtimePeer struct {
	PeerStatus
	AllowedIPs []netip.Prefix
	Keepalive  time.Duration
}

// parseUAPIGet extracts the peers' runtime state from a UAPI "get" response.
// Device-level lines (including private_key) are skipped, never stored.
func parseUAPIGet(s string) ([]runtimePeer, error) {
	var out []runtimePeer
	var cur *runtimePeer
	var hsSec, hsNsec int64
	flush := func() {
		if cur != nil {
			if hsSec != 0 || hsNsec != 0 {
				cur.LastHandshake = time.Unix(hsSec, hsNsec)
			}
			out = append(out, *cur)
		}
		cur, hsSec, hsNsec = nil, 0, 0
	}
	for line := range strings.SplitSeq(s, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			flush()
			key, err := hex.DecodeString(v)
			if err != nil || len(key) != 32 {
				return nil, fmt.Errorf("wg: bad public_key in uapi get")
			}
			cur = &runtimePeer{}
			copy(cur.PublicKey[:], key)
			continue
		}
		if cur == nil {
			continue
		}
		var err error
		switch k {
		case "endpoint":
			cur.Endpoint, err = netip.ParseAddrPort(v)
		case "last_handshake_time_sec":
			hsSec, err = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			hsNsec, err = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			cur.RxBytes, err = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			cur.TxBytes, err = strconv.ParseUint(v, 10, 64)
		case "persistent_keepalive_interval":
			var n uint64
			n, err = strconv.ParseUint(v, 10, 16)
			cur.Keepalive = time.Duration(n) * time.Second
		case "allowed_ip":
			var p netip.Prefix
			p, err = netip.ParsePrefix(v)
			cur.AllowedIPs = append(cur.AllowedIPs, p)
		}
		if err != nil {
			return nil, fmt.Errorf("wg: bad %s in uapi get: %w", k, err)
		}
	}
	flush()
	slices.SortFunc(out, func(a, b runtimePeer) int { return bytes.Compare(a.PublicKey[:], b.PublicKey[:]) })
	return out, nil
}

func cloneConfig(c Config) *Config {
	c.Peers = slices.Clone(c.Peers)
	for i := range c.Peers {
		c.Peers[i].AllowedIPs = slices.Clone(c.Peers[i].AllowedIPs)
	}
	return &c
}

// readbackConfig rebuilds the last-applied state from what a device reports,
// after an Apply failed half way. The private key and listen port are marked
// unknown so the next Apply sends them again.
func readbackConfig(peers []runtimePeer) *Config {
	c := &Config{ListenPort: -1}
	for _, p := range peers {
		c.Peers = append(c.Peers, Peer{PublicKey: p.PublicKey, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs, Keepalive: p.Keepalive})
	}
	return c
}
