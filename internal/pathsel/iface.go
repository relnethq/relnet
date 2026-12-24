// Package pathsel decides, per peer, which path the agent uses: direct UDP
// to one of the peer's candidates, the relay, or nothing yet. It is a pure
// state machine: no I/O, no goroutines, no clock; time comes in as a
// parameter and pathbind does the sending.
//
// Frozen in M3 F0: types and signature assertions here; New and the
// Selector belong to stream P (selector.go, block P3).
package pathsel

import (
	"net/netip"
	"time"
)

// Kind of path. The values are also relnet status' "path" field.
type Kind string

const (
	None   Kind = "none"   // no path yet (no relay, no confirmed direct path)
	Direct Kind = "direct" // UDP to Candidate.Addr, confirmed by an authenticated pong
	Relay  Kind = "relay"  // through the relay
	Legacy Kind = "legacy" // peer without probe key: WireGuard roaming + M2 rotation decide
)

// Candidate is a path: Addr is empty for Relay, None and Legacy.
type Candidate struct {
	Kind Kind
	Addr netip.AddrPort
}

// Route is the path in use for a peer, its last measured round trip (0 =
// unknown) and since when it is in use.
type Route struct {
	Candidate
	RTT   time.Duration
	Since time.Time
}

// Peer is what the selector knows about a peer: Probe is false for legacy
// peers; Direct are its candidates (network map endpoints, then those from
// call-me and peer-reflexive ones it learns itself); Advertised is how many
// leading Direct entries the peer advertised itself (relnet up -endpoint;
// they make it direct-first under Config.DirectFirst); Relay whether a
// relay is configured.
type Peer struct {
	Key        [32]byte
	Probe      bool
	Direct     []netip.AddrPort
	Advertised int
	Relay      bool
}

// Ping is a probe the caller must send now: to To, with TxID.
type Ping struct {
	Peer [32]byte
	To   netip.AddrPort
	TxID [12]byte
}

// Selector is the per-agent path state. Not safe for concurrent use: the
// caller (pathbind's probe loop) serializes calls.
type Selector interface {
	SetPeers(ps []Peer, now time.Time)
	// Sent records the TxID of a ping the caller sent (it is now pending).
	Sent(p Ping, now time.Time)
	// Pong reports an authenticated pong; it counts only if id is pending
	// for that peer and address (promotion to direct needs it).
	Pong(peer [32]byte, via netip.AddrPort, id [12]byte, now time.Time)
	// CallMe: the peer asked to be probed at cands now.
	CallMe(peer [32]byte, cands []netip.AddrPort, now time.Time)
	// PingFrom: an authenticated ping arrived from addr, unknown so far →
	// it becomes a peer-reflexive candidate and is pinged back at once.
	PingFrom(peer [32]byte, addr netip.AddrPort, now time.Time)
	// Traffic: WireGuard traffic with the peer (pings every 2 s instead of
	// 25 s).
	Traffic(peer [32]byte, now time.Time)
	// Due returns the pings to send now.
	Due(now time.Time) []Ping
	// Best is the path to use for peer (Kind None if unknown).
	Best(peer [32]byte) Route
	// NextWake is when Due may next return something (zero = nothing
	// scheduled).
	NextWake() time.Time
	Snapshot() map[[32]byte]Route
}

// Config tunes the selector. Zero values get the defaults
// (in brackets).
type Config struct {
	// DirectFirst (P21): peers with Advertised > 0 start on direct (their
	// first endpoint) and fall back to the relay when no pong comes within
	// DirectFirstTimeout; the rest start on the relay.
	DirectFirst        bool
	DirectFirstTimeout time.Duration // [3s]
	// Schedule of pings after a peer appears or its candidates change [0,
	// 200ms, 500ms, 1s, 2s, 4s], then every IdleInterval [25s], or every
	// ActiveInterval [2s] while there is Traffic.
	Schedule       []time.Duration
	IdleInterval   time.Duration
	ActiveInterval time.Duration
	// Path failure: no pong within PongTimeout [1s] → accelerated pings
	// every FastInterval [1s]; MaxLost [3] lost in a row → back to relay.
	PongTimeout  time.Duration
	FastInterval time.Duration
	MaxLost      int
	// Switching between direct paths: the new one must be Hysteresis [0.2]
	// faster, and the current one held at least MinDwell (default: P's
	// choice, documented in selector.go).
	Hysteresis float64
	MinDwell   time.Duration
	// Force (hidden `relnet up -path`, P16): "" = automatic; Direct or
	// Relay pins every probe-capable peer to that kind of path.
	Force Kind
}

// NewFunc is the frozen signature of New.
type NewFunc func(c Config) Selector

var _ NewFunc = New
