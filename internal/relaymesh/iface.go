// Package relaymesh joins the relays of several control instances (M6,
// docs/PROTOCOL-M6.md "Relay en malla"): one link per pair of live
// instances (GET /v1/cluster/relay, HMAC cluster auth), the presence of
// each instance's nodes (snapshot + deltas, its own queue that never
// drops: SP2), and FWD/GONE frames so a node connected to instance A
// reaches one connected to B. A Mesh is the relay.Remote of its
// instance's relay.Server.
//
// Frozen in M6 F0: only types here. New and the links (mesh.go, link.go,
// presence.go) belong to stream M. relaymesh/meshtest joins Meshes in
// memory for tests of the control and the relay.
package relaymesh

import (
	"net/http"
	"time"

	"relnet/internal/clock"
	"relnet/internal/relay"
)

// Peer is another live instance (from the instances heartbeat): its ID
// and its -cluster-url.
type Peer struct{ ID, URL string }

// LinkStats is the state of the link with one peer (GET /v1/server/relay).
type LinkStats struct {
	Peer  string    // instance ID
	Up    bool      // HELLO exchanged
	Since time.Time // last change of Up
	// Frames sent and received, and frames dropped because the link's
	// queue was full (FWD only: presence is never dropped).
	Sent, Received, Dropped uint64
	// RTT of the last PING/PONG (0 = unknown).
	RTT time.Duration
	// Nodes is how many of the peer's connections its presence lists.
	Nodes int
}

// Mesh is one instance's side of the relay mesh.
type Mesh interface {
	relay.Remote
	// SetPeers replaces the set of other live instances (every
	// heartbeat): links to new ones are dialed (the lower ID dials), links
	// to gone ones closed and their presence forgotten.
	SetPeers(ps []Peer)
	// Accept takes over an incoming link (GET /v1/cluster/relay after the
	// cluster auth) from instance from.
	Accept(w http.ResponseWriter, r *http.Request, from string)
	Stats() []LinkStats
	Close() error
}

// NewFunc is the frozen signature of New: self is this instance's ID, key
// the cluster key K (HMAC of the secret key, PROTOCOL-M6), srv the
// instance's relay.Server (Deliver for FWD frames), hc the client used to
// dial peers.
type NewFunc func(self string, key []byte, srv relay.Server, hc *http.Client, clk clock.Clock, logf func(string, ...any)) Mesh

var _ NewFunc = New
