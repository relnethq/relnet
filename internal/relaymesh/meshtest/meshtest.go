// Package meshtest joins relaymesh.Mesh doubles in memory: what a node
// connects to one instance's relay becomes presence the others see, and
// Forward hands the packet to the instance that has the destination
// (relay.Server.Deliver there), exactly once (TTL 1). No HTTP, no auth:
// tests of the control's relay modes and of relay.Server's Remote use it;
// stream M tests the real links.
//
// Frozen in M6 F0.
package meshtest

import (
	"net/http"
	"slices"
	"sync"
	"time"

	"relnet/internal/relay"
	"relnet/internal/relaymesh"
)

// Cluster is a set of joined Meshes.
type Cluster struct {
	mu     sync.Mutex
	meshes map[string]*Mesh
}

// NewCluster returns an empty cluster.
func NewCluster() *Cluster { return &Cluster{meshes: map[string]*Mesh{}} }

// Mesh is one instance's double. Attach its relay.Server once built (the
// Server needs the Mesh as its Remote first).
type Mesh struct {
	id string
	c  *Cluster

	mu        sync.Mutex
	srv       relay.Server
	presence  map[[32]byte]relay.Identity // this instance's connections
	peers     []relaymesh.Peer
	down      bool // Partition: no link to anyone
	forwarded uint64
	gone      uint64
	closed    bool
}

var _ relaymesh.Mesh = (*Mesh)(nil)

// Join adds an instance with this ID to the cluster.
func (c *Cluster) Join(id string) *Mesh {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := &Mesh{id: id, c: c, presence: map[[32]byte]relay.Identity{}}
	c.meshes[id] = m
	return m
}

// Attach sets the relay.Server packets from other instances are delivered to.
func (m *Mesh) Attach(srv relay.Server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.srv = srv
}

// Partition cuts (true) or restores (false) every link of m: while cut,
// Forward from or to m fails and its presence is invisible.
func (m *Mesh) Partition(cut bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.down = cut
}

// owner is the instance (other than from) where dst is connected.
func (c *Cluster) owner(from *Mesh, dst [32]byte) *Mesh {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range c.meshes {
		if o == from {
			continue
		}
		o.mu.Lock()
		_, here := o.presence[dst]
		up := !o.down && !o.closed && o.srv != nil
		o.mu.Unlock()
		if here && up {
			return o
		}
	}
	return nil
}

// Forward implements relay.Remote: dst is not connected at m; deliver it
// where it is.
func (m *Mesh) Forward(src relay.Identity, dst [32]byte, pkt []byte) bool {
	m.mu.Lock()
	down := m.down || m.closed
	m.mu.Unlock()
	if down {
		return false
	}
	o := m.c.owner(m, dst)
	if o == nil {
		return false
	}
	o.mu.Lock()
	srv := o.srv
	o.mu.Unlock()
	reason := srv.Deliver(src, dst, slices.Clone(pkt))
	m.mu.Lock()
	defer m.mu.Unlock()
	if reason == 0 {
		m.forwarded++
	} else {
		m.gone++
	}
	return true
}

// Connected implements relay.Remote (presence).
func (m *Mesh) Connected(id relay.Identity, since time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.presence[id.WGKey] = id
}

// Disconnected implements relay.Remote (presence).
func (m *Mesh) Disconnected(id relay.Identity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.presence, id.WGKey)
}

// SetPeers records the peers (links are implicit in a Cluster).
func (m *Mesh) SetPeers(ps []relaymesh.Peer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers = slices.Clone(ps)
}

// Peers is the last SetPeers.
func (m *Mesh) Peers() []relaymesh.Peer {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.peers)
}

// Accept is not used in memory: 501.
func (m *Mesh) Accept(w http.ResponseWriter, r *http.Request, from string) {
	http.Error(w, "meshtest: no HTTP links", http.StatusNotImplemented)
}

// Stats has one entry per other instance of the cluster.
func (m *Mesh) Stats() []relaymesh.LinkStats {
	m.c.mu.Lock()
	others := make([]*Mesh, 0, len(m.c.meshes))
	for _, o := range m.c.meshes {
		if o != m {
			others = append(others, o)
		}
	}
	m.c.mu.Unlock()
	slices.SortFunc(others, func(a, b *Mesh) int {
		if a.id < b.id {
			return -1
		}
		return 1
	})
	m.mu.Lock()
	down := m.down || m.closed
	m.mu.Unlock()
	var out []relaymesh.LinkStats
	for _, o := range others {
		o.mu.Lock()
		out = append(out, relaymesh.LinkStats{Peer: o.id, Up: !down && !o.down && !o.closed, Nodes: len(o.presence)})
		o.mu.Unlock()
	}
	return out
}

// Close leaves the cluster (its presence disappears).
func (m *Mesh) Close() error {
	m.c.mu.Lock()
	delete(m.c.meshes, m.id)
	m.c.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// Counts is how many packets m forwarded that were delivered, and how many
// the other side refused (GONE).
func (m *Mesh) Counts() (delivered, gone uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.forwarded, m.gone
}
