// Package relaytest provides in-memory fakes for the relay: Auth, a
// programmable relay.Authorizer (for unit tests of relay.NewServer), and
// Hub, an in-memory relay whose connections implement relay.Conn (for
// pathbind and agent tests that need a relay without HTTP).
//
// Frozen in M3 F0 (only the integrator changes it). Test-only: never import
// it from non-test code.
package relaytest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"

	"relnet/internal/relay"
)

// Auth is a programmable relay.Authorizer. Nodes are registered by bearer
// token; visibility is a symmetric set of key pairs. Every change closes
// the Changed channels of the networks involved.
type Auth struct {
	mu      sync.Mutex
	ids     map[string]relay.Identity // bearer token → identity
	vis     map[[32]byte]map[[32]byte]bool
	err     error
	changed map[int64]chan struct{}
	calls   int
}

func NewAuth() *Auth {
	return &Auth{ids: map[string]relay.Identity{}, vis: map[[32]byte]map[[32]byte]bool{}, changed: map[int64]chan struct{}{}}
}

// AddNode lets token authenticate as id.
func (a *Auth) AddNode(token string, id relay.Identity) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ids[token] = id
}

// RemoveNode makes token fail Authenticate and drops the node's visibility.
func (a *Auth) RemoveNode(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.ids[token]
	if !ok {
		return
	}
	delete(a.ids, token)
	for k := range a.vis[id.WGKey] {
		delete(a.vis[k], id.WGKey)
	}
	delete(a.vis, id.WGKey)
	a.wakeLocked(id.NetPK)
}

// Allow makes x and y see each other (both directions) and wakes netPK.
func (a *Auth) Allow(netPK int64, x, y [32]byte) { a.set(netPK, x, y, true) }

// Revoke undoes Allow and wakes netPK.
func (a *Auth) Revoke(netPK int64, x, y [32]byte) { a.set(netPK, x, y, false) }

func (a *Auth) set(netPK int64, x, y [32]byte, on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range [][2][32]byte{{x, y}, {y, x}} {
		if a.vis[p[0]] == nil {
			a.vis[p[0]] = map[[32]byte]bool{}
		}
		if on {
			a.vis[p[0]][p[1]] = true
		} else {
			delete(a.vis[p[0]], p[1])
		}
	}
	a.wakeLocked(netPK)
}

// FailPeers makes Peers return err (nil restores it) and wakes netPK.
func (a *Auth) FailPeers(netPK int64, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.err = err
	a.wakeLocked(netPK)
}

// PeersCalls counts Peers calls.
func (a *Auth) PeersCalls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

func (a *Auth) wakeLocked(netPK int64) {
	if c, ok := a.changed[netPK]; ok {
		close(c)
		delete(a.changed, netPK)
	}
}

// Authenticate implements relay.Authorizer with "Authorization: Bearer <token>".
func (a *Auth) Authenticate(r *http.Request) (relay.Identity, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a.mu.Lock()
	defer a.mu.Unlock()
	id, found := a.ids[strings.TrimSpace(tok)]
	if !ok || !found {
		return relay.Identity{}, relay.ErrUnauthorized
	}
	return id, nil
}

// Peers implements relay.Authorizer.
func (a *Auth) Peers(ctx context.Context, id relay.Identity) (map[[32]byte]bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.err != nil {
		return nil, a.err
	}
	out := map[[32]byte]bool{}
	for k := range a.vis[id.WGKey] {
		out[k] = true
	}
	return out, nil
}

// Changed implements relay.Authorizer.
func (a *Auth) Changed(netPK int64) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.changed[netPK]
	if !ok {
		c = make(chan struct{})
		a.changed[netPK] = c
	}
	return c
}

var _ relay.Authorizer = (*Auth)(nil)

// QueueLen is the per-connection receive queue of a Hub (drop-tail).
const QueueLen = 256

// Hub is an in-memory relay. Each key has at most one connection (a new
// one replaces and closes the old); Send delivers to dst only if Auth says
// they see each other and dst is connected, else the packet is dropped and
// counted. Delivery never blocks the sender.
type Hub struct {
	Auth *Auth

	mu    sync.Mutex
	conns map[[32]byte]*hubConn
	stats relay.Stats
}

func NewHub() *Hub { return &Hub{Auth: NewAuth(), conns: map[[32]byte]*hubConn{}} }

// Connect opens the connection of the node whose WireGuard key is key.
func (h *Hub) Connect(key [32]byte) relay.Conn {
	c := &hubConn{h: h, key: key, in: make(chan hubPkt, QueueLen), done: make(chan struct{})}
	h.mu.Lock()
	old := h.conns[key]
	h.conns[key] = c
	h.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return c
}

// Dialer returns a pathbind.DialRelay-compatible function connecting key.
func (h *Hub) Dialer(key [32]byte) func(context.Context) (relay.Conn, error) {
	return func(ctx context.Context) (relay.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return h.Connect(key), nil
	}
}

// Kick closes the connections of keys.
func (h *Hub) Kick(keys ...[32]byte) {
	for _, k := range keys {
		h.mu.Lock()
		c := h.conns[k]
		h.mu.Unlock()
		if c != nil {
			c.Close()
		}
	}
}

// Stats returns the counters (Conns = open connections).
func (h *Hub) Stats() relay.Stats {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.stats
	s.Conns = len(h.conns)
	return s
}

// Close closes every connection.
func (h *Hub) Close() {
	h.mu.Lock()
	var all []*hubConn
	for _, c := range h.conns {
		all = append(all, c)
	}
	h.mu.Unlock()
	for _, c := range all {
		c.Close()
	}
}

type hubPkt struct {
	src [32]byte
	pkt []byte
}

type hubConn struct {
	h    *Hub
	key  [32]byte
	in   chan hubPkt
	once sync.Once
	done chan struct{}
}

func (c *hubConn) Send(dst [32]byte, pkt []byte) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	if len(pkt) > relay.MaxPayload-32 {
		return errors.New("relaytest: packet too large")
	}
	peers, err := c.h.Auth.Peers(context.Background(), relay.Identity{WGKey: c.key})
	if err != nil {
		c.Close()
		return net.ErrClosed
	}
	h := c.h
	h.mu.Lock()
	defer h.mu.Unlock()
	to := h.conns[dst]
	switch {
	case !peers[dst]:
		h.stats.DropNotPeer++
	case to == nil:
		// not here: dropped silently
	default:
		select {
		case to.in <- hubPkt{c.key, append([]byte(nil), pkt...)}:
			h.stats.Packets++
			h.stats.Bytes += uint64(len(pkt))
		default:
			h.stats.DropQueue++
		}
	}
	return nil
}

func (c *hubConn) Recv() ([32]byte, []byte, error) {
	select {
	case p := <-c.in:
		return p.src, p.pkt, nil
	case <-c.done:
		return [32]byte{}, nil, net.ErrClosed
	}
}

func (c *hubConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.h.mu.Lock()
		if c.h.conns[c.key] == c {
			delete(c.h.conns, c.key)
		}
		c.h.mu.Unlock()
	})
	return nil
}
