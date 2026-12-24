package relay

import "context"

// M8, stream K (docs/PROTOCOL-M8.md "Relay sin cortes"): Rekey moves a
// node's relay connection from its old WireGuard key to its new one after
// a key rotation, without closing it. Before, the rotation's commit woke
// the connection's authorization refresh, which no longer found the old
// key in its network (CloseDenied), and the kick of the old key closed it
// (CloseRemoved): the agent redialled with backoff and every relayed peer
// lost packets for 1.5-2.5 s.

// Rekeyer is the optional M8 method of a relay Server (the control uses
// it by type assertion, as Replace and CloseAll).
type Rekeyer interface {
	// Rekey makes the connection registered as old the connection of new
	// (the node's new WireGuard key, committed by the control). Packets
	// it sends afterwards are stamped with new and packets for new reach
	// it. false = no connection of old here (another instance, or gone).
	// If new already has its own connection here (the node redialled
	// with its new key first), the old one is closed as replaced.
	//
	// It must run before the network's map change wakes the connections
	// (their refresh asks for the peers of new); it does not refresh
	// anything itself: the visibility cache still has the old map then.
	Rekey(old, new [32]byte) bool
}

var _ Rekeyer = (*server)(nil)

// NodeAuthorizer is the optional M8 method of an Authorizer that finds a
// node by its ID instead of by its key. It closes the window around a
// rotation's commit that Rekey alone leaves: a refresh that reads the
// database after the commit and before Rekey, a connection that
// authenticated before the commit and registers after Rekey, or a rekey
// topic the bus lost. The connection then moves itself to the current key.
type NodeAuthorizer interface {
	// PeersOf is Peers(node id.NodeID), whatever its key is now: cur is
	// its current WireGuard key and peers are cur's. An error closes the
	// connection, as with Peers (removed, disabled or expired node).
	PeersOf(ctx context.Context, id Identity) (cur [32]byte, peers map[[32]byte]bool, err error)
}

// peersOf asks for the peers of id, by node if the Authorizer can.
func (s *server) peersOf(ctx context.Context, id Identity) ([32]byte, map[[32]byte]bool, error) {
	if na, ok := s.auth.(NodeAuthorizer); ok {
		return na.PeersOf(ctx, id)
	}
	p, err := s.auth.Peers(ctx, id)
	return id.WGKey, p, err
}

// ident is who c is now (Rekey changes WGKey).
func (c *sconn) ident() Identity { return *c.idp.Load() }

func (s *server) Rekey(old, new [32]byte) bool {
	if old == new {
		return false
	}
	s.mu.Lock()
	c := s.byKey[old]
	if c == nil {
		s.mu.Unlock()
		return false
	}
	replaced := s.moveLocked(c, new)
	s.mu.Unlock()
	if replaced {
		c.closeWith(CloseReplaced)
	}
	return true
}

// rekeyConn moves c from was to the key new its Authorizer says the node
// has now. false: c changed meanwhile (Rekey won), ask again.
func (s *server) rekeyConn(c *sconn, was Identity, new [32]byte) bool {
	s.mu.Lock()
	if c.ident() != was {
		s.mu.Unlock()
		return false
	}
	replaced := false
	if s.byKey[was.WGKey] == c {
		replaced = s.moveLocked(c, new)
	} else { // being set up (register comes next) or already replaced
		now := was
		now.WGKey = new
		c.idp.Store(&now)
	}
	s.mu.Unlock()
	if replaced {
		c.closeWith(CloseReplaced)
	}
	return true
}

// moveLocked makes c, registered, the connection of new; true if new has
// its own connection already and c must be closed as replaced. s.mu held.
func (s *server) moveLocked(c *sconn, new [32]byte) (replaced bool) {
	if s.byKey[new] != nil {
		return true
	}
	was := c.ident()
	now := was
	now.WGKey = new
	c.idp.Store(&now)
	delete(s.byKey, was.WGKey)
	s.byKey[new] = c
	if s.remote != nil {
		// Presence under s.mu, in order, like register and forget.
		s.remote.Disconnected(was)
		s.remote.Connected(now, c.since)
	}
	return false
}
