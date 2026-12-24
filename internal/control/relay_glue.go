package control

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/clock"
	"relnet/internal/relay"
	"relnet/internal/stun"
)

// Relay and STUN glue (M3, stream A). The signatures are frozen by the
// assertions in server.go.

// relayStatsEvery is how often the relay counters go to the log (P12).
const relayStatsEvery = 5 * time.Minute

// relayState is the relay's runtime state: the relay server, its view of
// the control plane (per-network peer cache) and the STUN socket's address.
// nil when the relay is off.
type relayState struct {
	srv relay.Server

	mu   sync.Mutex
	nets map[int64]*relayNet

	stunAddr atomic.Pointer[netip.AddrPort] // bound STUN address, once listening
}

// relayNet caches visibleTo for one network: computed once per map change
// (s.notify) and shared by every relay connection of the network.
type relayNet struct {
	mu    sync.Mutex // one computation at a time
	valid <-chan struct{}
	vis   map[[32]byte]map[[32]byte]bool
	gen   uint64 // how many times vis was computed
}

// initRelay builds s.relay from s.relayCfg (relay.NewServer with
// clock.Real(), never s.clock).
func (s *Server) initRelay() {
	if !s.relayCfg.Enabled {
		return
	}
	rc := s.relayCfg
	s.relay = &relayState{nets: map[int64]*relayNet{}}
	// M6: s.relayRemote (relaymesh_glue.go) sends what is not connected
	// here to the instance that has it (nil = M5).
	s.relay.srv = relay.NewServerWith(relayAuth{s}, relay.Limits{
		RatePerNode: rc.RatePerNode,
		Burst:       rc.Burst,
		MaxRate:     rc.MaxRate,
		MaxConns:    rc.MaxConns,
		Idle:        rc.Idle,
	}, clock.Real(), s.log.Printf, relay.Options{Remote: s.relayRemote()})
}

// runRelay logs the relay counters every 5 minutes and closes every relay
// connection when ctx is done.
func (s *Server) runRelay(ctx context.Context) {
	if s.relay == nil {
		return
	}
	t := time.NewTicker(relayStatsEvery)
	defer t.Stop()
	var last relay.Stats
	for {
		select {
		case <-ctx.Done():
			_ = s.relay.srv.Close()
			return
		case <-t.C:
			st := s.relay.srv.Stats()
			if st != last {
				s.log.Printf("relay: conns=%d packets=%d bytes=%d drop_not_peer=%d drop_rate=%d drop_queue=%d",
					st.Conns, st.Packets, st.Bytes, st.DropNotPeer, st.DropRate, st.DropQueue)
				last = st
			}
		}
	}
}

// runSTUN serves STUN on s.stunConn, or on s.stunListen, until ctx is done.
// It does not depend on the relay: -stun-listen "" turns it off. Nodes only
// learn about it next to a relay (relays[].stun), but a control with
// -relay=false can still serve as a second STUN server (the NAT lab uses
// one to tell symmetric NATs apart). stun.Serve's default limiter bounds it
// (per-source LRU + global pps).
func (s *Server) runSTUN(ctx context.Context) {
	pc := s.stunConn
	if pc == nil {
		if s.stunListen == "" {
			return
		}
		var err error
		pc, err = (&net.ListenConfig{}).ListenPacket(ctx, "udp", s.stunListen)
		if err != nil {
			s.log.Printf("stun: %v (STUN disabled)", err)
			return
		}
		defer pc.Close()
		stop := context.AfterFunc(ctx, func() { pc.Close() })
		defer stop()
	}
	if ap, err := netip.ParseAddrPort(pc.LocalAddr().String()); err == nil && s.relay != nil {
		s.relay.stunAddr.Store(&ap)
	}
	s.log.Printf("stun: serving on udp %s", pc.LocalAddr())
	if err := stun.Serve(ctx, pc, nil); err != nil && ctx.Err() == nil {
		s.log.Printf("stun: %v", err)
	}
}

// relayHandler is GET /v1/relay: 503 relay_disabled when the relay is off,
// 401 before any upgrade for a bad node key, 426 without a WebSocket
// upgrade, else 101 and relay.Server.
func (s *Server) relayHandler(w http.ResponseWriter, r *http.Request) {
	// M5 HA (Q1): only the leader serves the relay; another instance
	// proxies the upgrade to it (cluster_glue.go).
	if s.relayRoute(w, r) {
		return
	}
	if s.relay == nil {
		writeProblem(w, errf(http.StatusServiceUnavailable, "relay_disabled", "the relay is not enabled on this server"))
		return
	}
	s.relay.srv.ServeHTTP(w, r)
}

// onNodesRemoved is called after a transaction that deleted these nodes
// (by WireGuard key) commits: their relay connections are closed.
func (s *Server) onNodesRemoved(keys [][32]byte) {
	if s.relay != nil {
		s.relay.srv.Kick(keys...)
	}
}

// relaysJSON is NetMap.relays: [] when the relay is off.
func (s *Server) relaysJSON() []relayJSON {
	if s.relay == nil {
		return []relayJSON{}
	}
	url := s.relayCfg.URL
	if url == "" {
		url = "/v1/relay"
	}
	return []relayJSON{{ID: "default", URL: url, STUN: s.stunJSON()}}
}

// stunJSON is Relay.stun: the STUN address as nodes should reach it. An
// unspecified or empty host becomes ":port" (the control URL's host).
func (s *Server) stunJSON() []string {
	// M5 HA: every instance advertises the same address (-stun-advertise).
	if s.stunAdvertise != "" {
		return []string{s.stunAdvertise}
	}
	var host, port string
	switch {
	case s.relay.stunAddr.Load() != nil:
		ap := s.relay.stunAddr.Load()
		host, port = ap.Addr().Unmap().String(), fmt.Sprint(ap.Port())
		if ap.Addr().IsUnspecified() {
			host = ""
		}
	case s.stunConn != nil:
		h, p, err := net.SplitHostPort(s.stunConn.LocalAddr().String())
		if err != nil {
			return []string{}
		}
		host, port = h, p
	case s.stunListen != "":
		h, p, err := net.SplitHostPort(s.stunListen)
		if err != nil {
			return []string{}
		}
		host, port = h, p
	default:
		return []string{}
	}
	if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() {
		host = ""
	}
	if port == "" || port == "0" {
		return []string{} // not bound yet
	}
	return []string{net.JoinHostPort(host, port)}
}

// relayAuth is the relay's Authorizer: authentication is nodeFromBearer
// (the same check as every /v1/self call), authorization is visibleTo (the
// same computation as the network maps), cached per network and map change.
type relayAuth struct{ s *Server }

func (a relayAuth) Authenticate(r *http.Request) (relay.Identity, error) {
	n, err := a.s.nodeFromBearer(r)
	// M4: key_reused (401) and key_expired (403) refuse the relay too.
	var ae *apiError
	if errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden) {
		return relay.Identity{}, relay.ErrUnauthorized
	}
	if err != nil {
		return relay.Identity{}, err
	}
	k, err := base64.StdEncoding.DecodeString(n.PublicKey)
	if err != nil || len(k) != 32 {
		return relay.Identity{}, fmt.Errorf("node %s has an invalid public key", n.ID)
	}
	return relay.Identity{NodeID: n.ID, NetPK: n.networkPK, WGKey: [32]byte(k)}, nil
}

// Peers returns id's set from the network's cache, computing it (one
// visibleTo) if the network's map changed since. A node missing from its
// network (removed, expired) is an error: the relay closes it.
func (a relayAuth) Peers(ctx context.Context, id relay.Identity) (map[[32]byte]bool, error) {
	_, p, err := a.PeersOf(ctx, id)
	return p, err
}

var _ relay.NodeAuthorizer = relayAuth{}

// PeersOf (M8) is Peers by node ID: id.WGKey not being in the network may
// only mean that the node rotated it (or that the cache is from before the
// rotation), so the database is asked for the node's key now. The key never
// comes from the cache: it could move a connection backwards.
func (a relayAuth) PeersOf(ctx context.Context, id relay.Identity) ([32]byte, map[[32]byte]bool, error) {
	missing := fmt.Errorf("node %s is not in network %d", id.NodeID, id.NetPK)
	key := id.WGKey
	var after uint64 // only a computation newer than this one will do
	// Once from the cache, once fresh; again only if it rotates meanwhile.
	for range 4 {
		vis, gen, err := a.s.relay.visible(ctx, a.s, id.NetPK, after)
		if err != nil {
			return key, nil, err
		}
		if p, ok := vis[key]; ok {
			return key, p, nil
		}
		cur, err := a.s.relayNodeKey(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return key, nil, missing
		}
		if err != nil {
			return key, nil, err
		}
		if p, ok := vis[cur]; ok {
			return cur, p, nil
		}
		if cur == key && after > 0 {
			break // read after the key: the node is disabled or expired
		}
		key, after = cur, gen
	}
	return key, nil, missing
}

// relayNodeKey is the WireGuard key node id has in the database.
func (s *Server) relayNodeKey(ctx context.Context, id relay.Identity) (k [32]byte, err error) {
	var pub string
	if err := s.db.QueryRowContext(ctx, `SELECT public_key FROM nodes WHERE id = ? AND network_pk = ?`,
		id.NodeID, id.NetPK).Scan(&pub); err != nil {
		return k, err
	}
	b, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("node %s has an invalid public key", id.NodeID)
	}
	return [32]byte(b), nil
}

func (a relayAuth) Changed(netPK int64) <-chan struct{} { return a.s.notify.wait(netPK) }

// visible returns visibleTo of netPK, from the cache while the network's
// map has not changed and it is newer than generation after (0 = any). The
// returned maps are shared: read only.
func (rs *relayState) visible(ctx context.Context, s *Server, netPK int64, after uint64) (map[[32]byte]map[[32]byte]bool, uint64, error) {
	rs.mu.Lock()
	n := rs.nets[netPK]
	if n == nil {
		n = &relayNet{}
		rs.nets[netPK] = n
	}
	rs.mu.Unlock()

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.valid != nil && n.gen > after {
		select {
		case <-n.valid:
		default:
			return n.vis, n.gen, nil
		}
	}
	valid := s.notify.wait(netPK) // before reading: a change in between invalidates
	vis, err := s.visibleTo(ctx, s.db, netPK)
	if err != nil {
		n.valid, n.vis = nil, nil
		rs.mu.Lock()
		if rs.nets[netPK] == n {
			delete(rs.nets, netPK)
		}
		rs.mu.Unlock()
		return nil, 0, err
	}
	n.valid, n.vis = valid, vis
	n.gen++
	return vis, n.gen, nil
}
