// Package relay forwards WireGuard and probe packets between nodes that
// cannot reach each other directly, over a WebSocket (subprotocol
// relnet-relay.v1) served by the control server at GET /v1/relay. It only
// forwards between nodes that see each other in the network map (the
// Authorizer), and stamps the source of every packet itself.
// Wire format: docs/PROTOCOL-M3.md.
//
// Frozen in M3 F0: types, protocol constants and signature assertions
// here; NewServer, Dial and the framing belong to stream A (server.go,
// dial.go, frame.go). relay/relaytest is an in-memory fake.
package relay

import (
	"context"
	"errors"
	"net/http"
	"time"

	"relnet/internal/clock"
)

// Subprotocol is the Sec-WebSocket-Protocol of a relay connection.
const Subprotocol = "relnet-relay.v1"

// Frame types (PROTOCOL-M3 "Relay frames"; byte values frozen).
const (
	FrameSend     = 1 // c→s: dst wgkey(32) | packet
	FrameRecv     = 2 // s→c: src wgkey(32) | packet (src set by the server)
	FramePing     = 3 // either way: 8 opaque bytes
	FramePong     = 4 // answer to ping: the same 8 bytes
	FramePeerGone = 5 // s→c: key(32) | reason(1)
	FrameClose    = 6 // s→c: reason(1)
)

// MaxPayload is the largest frame payload (len is a u16).
const MaxPayload = 65535

// Reasons of FramePeerGone.
const (
	GoneNotHere = 1 // the destination has no relay connection
	GoneDenied  = 2 // the destination does not see the sender (no grant)
)

// Reasons of FrameClose.
const (
	CloseReplaced = 1 // a newer connection of the same node took over
	CloseRemoved  = 2 // the node was removed (or its network deleted)
	CloseIdle     = 3 // no traffic for Limits.Idle
	CloseShutdown = 4 // the server is shutting down
	CloseDenied   = 5 // authorization could not be checked (fail closed)
)

// Identity is an authenticated relay client: a node of network NetPK whose
// WireGuard public key is WGKey.
type Identity struct {
	NodeID string
	NetPK  int64
	WGKey  [32]byte
}

// Authorizer is the relay's view of the control plane.
type Authorizer interface {
	// Authenticate checks the request's node key (Authorization: Bearer
	// rln_...). It runs before the upgrade: on error, no 101.
	Authenticate(r *http.Request) (Identity, error)
	// Peers returns the WireGuard keys id may exchange packets with (same
	// network, visible in either direction). It reads a cache shared per
	// network (one visibleTo per network and map change). An error makes
	// the relay close the connection (fail closed).
	Peers(ctx context.Context, id Identity) (map[[32]byte]bool, error)
	// Changed is closed at the next map change of network netPK.
	Changed(netPK int64) <-chan struct{}
}

// Limits bound the relay. Rates are bytes per second.
type Limits struct {
	RatePerNode, Burst, MaxRate, MaxConns, QueueLen int
	Idle                                            time.Duration
}

// Stats are the relay's counters.
type Stats struct {
	Conns                                            int
	Packets, Bytes, DropNotPeer, DropRate, DropQueue uint64
}

// Server is the relay endpoint: an http.Handler for GET /v1/relay.
type Server interface {
	http.Handler
	// Kick closes the connections of these nodes (removed).
	Kick(keys ...[32]byte)
	Stats() Stats
	// Close closes every connection (including hijacked ones).
	Close() error
	// Deliver (M6, relay mesh) hands pkt from src, a node connected to
	// another instance, to dst connected here: it checks dst is local, in
	// src's network and sees src (this instance's own authorization
	// cache), then queues it. 0 = delivered (or dropped by a full queue);
	// otherwise GoneNotHere or GoneDenied. A delivered packet is never
	// forwarded to another instance (TTL 1).
	Deliver(src Identity, dst [32]byte, pkt []byte) (reason byte)
}

// Remote (M6, relay mesh, PROTOCOL-M6 "Relay en malla") is how a relay
// Server reaches the nodes connected to other instances. nil = M5: a
// destination not connected here gets peer_gone{not_here}.
type Remote interface {
	// Forward: dst is not connected here; true if pkt (from src, already
	// authorized and rate-limited at this instance) was sent to the
	// instance that has dst.
	Forward(src Identity, dst [32]byte, pkt []byte) bool
	// Connected and Disconnected report the local presence (for the
	// snapshots and deltas sent to the other instances). The server calls
	// them with its lock held, so they arrive in order: they must not
	// block and must not call back into the Server.
	//
	// The real Server (server.go) also has Gone(src, dst, reason),
	// Replace(key, since) bool and CloseAll(reason); the mesh and the
	// control use them by type assertion, and a Server without them (a
	// fake) only loses the GONE back to the sender, CloseReplaced across
	// instances and the close when the cluster drops to leader mode.
	Connected(id Identity, since time.Time)
	Disconnected(id Identity)
}

// Options are the M6 additions to NewServer.
type Options struct {
	Remote Remote
}

// Conn is a client's relay connection.
type Conn interface {
	Send(dst [32]byte, pkt []byte) error
	// Recv blocks for the next packet; it fails once the connection is
	// closed (by either side).
	Recv() (src [32]byte, pkt []byte, err error)
	Close() error
}

// ErrUnauthorized is returned (wrapped) by Dial when the server answers 401:
// the node key is invalid or the node was removed. Retrying cannot fix it.
var ErrUnauthorized = errors.New("relay: unauthorized")

// Frozen signatures.
type (
	// NewServerFunc: the control server passes clock.Real() (relay timers
	// run on real time); unit tests may pass a fake.
	NewServerFunc func(a Authorizer, l Limits, clk clock.Clock, logf func(string, ...any)) Server
	// DialFunc opens a relay connection to url with the node key, over
	// HTTP/1.1 (ALPN http/1.1). A 401 is a permanent error.
	DialFunc func(ctx context.Context, hc *http.Client, url, nodeKey string) (Conn, error)
	// NewServerWithFunc (M6): NewServer with Options; NewServer(a, l, clk,
	// logf) = NewServerWith(a, l, clk, logf, Options{}).
	NewServerWithFunc func(a Authorizer, l Limits, clk clock.Clock, logf func(string, ...any), o Options) Server
)

var (
	_ NewServerFunc     = NewServer
	_ NewServerWithFunc = NewServerWith
	_ DialFunc          = Dial
)
