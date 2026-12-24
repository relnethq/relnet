package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/relay"
	"relnet/internal/relaymesh"
)

// Relay mesh glue (M6, stream M; docs/PROTOCOL-M6.md "Relay en malla").
// Signatures frozen by the assertions in server.go.
//
//   - relayRemote hands relay.NewServerWith an adapter (meshRemote) that
//     forwards to the Mesh once initRelayMesh built it; with -relay-mesh
//     off it is nil (M5 exactly).
//   - Every heartbeat (relayMeshHeartbeat) decides the mode: mesh when all
//     live instances announce relay_mesh (this one included), leader
//     otherwise; in mesh the Mesh links to the other live instances, in
//     leader it has no links. Falling back to leader, a non-leader closes
//     its relay connections (CloseShutdown) so its agents are proxied to
//     the leader again (Q2).
//   - GET /v1/cluster/relay checks the cluster credential (401) and that
//     the caller is a live instance (401) before anything else, then the
//     mode (409 relay_mode_leader), then Mesh.Accept.
//   - Link changes become server.relay_link_changed (emitted by the side
//     that dials, the lower ID, so each change is one event), and the
//     links go to the log every relayStatsEvery.

// meshSettle: an instance only goes to mesh mode after this long in the
// cluster (cluster clock), so it has seen every instance's heartbeat
// (leaseRenew) before trusting "they all announce relay_mesh". Instances
// started together otherwise go to mesh before an M5.1 one shows up.
// Leaving mesh is immediate.
var meshSettle = 2 * leaseRenew

// relayMeshState is stream M's runtime state (nil = relay off).
type relayMeshState struct {
	remote   meshRemote
	verifier *relaymesh.Verifier // nil without a secret key
	mesh     relaymesh.Mesh      // nil: -relay-mesh off, SQLite or no secret key
	meshMode atomic.Bool         // relayModeMesh (PostgreSQL)
	stopOnce sync.Once
	first    time.Time // first heartbeat (cluster clock)

	mu      sync.Mutex
	linkUp  map[string]bool // last up state of the links this instance dials
	lastLog time.Time
}

// meshRemote is the relay.Remote of the relay server: the Mesh once it
// exists (before, and without a mesh, a destination elsewhere is
// not_here, as in M5).
type meshRemote struct {
	m atomic.Pointer[relaymesh.Mesh]
}

func (r *meshRemote) get() relaymesh.Mesh {
	if p := r.m.Load(); p != nil {
		return *p
	}
	return nil
}

func (r *meshRemote) Forward(src relay.Identity, dst [32]byte, pkt []byte) bool {
	if m := r.get(); m != nil {
		return m.Forward(src, dst, pkt)
	}
	return false
}

func (r *meshRemote) Connected(id relay.Identity, since time.Time) {
	if m := r.get(); m != nil {
		m.Connected(id, since)
	}
}

func (r *meshRemote) Disconnected(id relay.Identity) {
	if m := r.get(); m != nil {
		m.Disconnected(id)
	}
}

// relayCloser is relay.Server's CloseAll (internal/relay/server.go, M).
type relayCloser interface{ CloseAll(reason byte) }

func (s *Server) relayMeshEnsure() *relayMeshState {
	if s.relayMesh == nil {
		s.relayMesh = &relayMeshState{linkUp: map[string]bool{}}
	}
	return s.relayMesh
}

// initRelayMesh runs from New after initRelay and initCluster: it builds
// the mesh (relaymesh.New) on s.relay.srv when the relay is on and
// Config.RelayMesh is set.
func (s *Server) initRelayMesh() {
	if s.relay == nil {
		return
	}
	st := s.relayMeshEnsure()
	if len(s.secretKey) == 0 {
		// Embedders and tests without a master key: no cluster key, no
		// links. The mode stays leader (M5) on PostgreSQL.
		if s.relayMeshOn && s.cluster.pg {
			s.log.Printf("relay: -relay-mesh needs the master key (-secret-key-file); staying in leader mode")
		}
		return
	}
	key := relaymesh.Key(s.secretKey)
	st.verifier = relaymesh.NewVerifier(key, s.cluster.id, s.cluster.clk)
	if !s.relayMeshOn || !s.cluster.pg {
		return
	}
	st.mesh = relaymesh.New(s.cluster.id, key, s.relay.srv, &http.Client{}, s.cluster.clk, s.log.Printf)
	st.remote.m.Store(&st.mesh)
}

// relayRemote is the relay.Remote initRelay hands to relay.NewServerWith
// (nil = M5: a destination not connected here is not_here). It runs
// before initRelayMesh, so it returns an adapter that forwards to the mesh
// once it exists.
func (s *Server) relayRemote() relay.Remote {
	if !s.relayMeshOn {
		return nil
	}
	return &s.relayMeshEnsure().remote
}

// relayMode is relayModeMesh when every live instance announces
// capRelayMesh (decided at each heartbeat by relayMeshHeartbeat), else
// relayModeLeader (M5: only the leader relays, relayRoute proxies to it).
// SQLite: mesh (one instance, no links).
func (s *Server) relayMode() string {
	if !s.cluster.pg {
		return relayModeMesh
	}
	if st := s.relayMesh; st != nil && st.meshMode.Load() {
		return relayModeMesh
	}
	return relayModeLeader
}

// relayMeshHeartbeat runs after each heartbeat with the live instances
// (this one included): it sets the mesh's peers (Mesh.SetPeers), decides
// the mode and, when it falls back to leader on a non-leader, closes the
// local relay connections (CloseShutdown; agents reconnect and get
// proxied).
func (s *Server) relayMeshHeartbeat(ctx context.Context, live []liveInstance) {
	st := s.relayMesh
	if st == nil || !s.cluster.pg {
		return
	}
	if st.mesh != nil {
		// ctx is Run's: the links end with the server.
		st.stopOnce.Do(func() { context.AfterFunc(ctx, func() { _ = st.mesh.Close() }) })
	}
	mesh := st.mesh != nil && ctx.Err() == nil
	self := false
	for _, in := range live {
		if in.ID == s.cluster.id {
			self = true
		}
		if !slices.Contains(in.Capabilities, capRelayMesh) {
			mesh = false
		}
	}
	now := s.cluster.clk.Now()
	if st.first.IsZero() {
		st.first = now
	}
	// Once in mesh, stay while everyone qualifies; enter only settled.
	mesh = mesh && self && (st.meshMode.Load() || now.Sub(st.first) >= meshSettle)
	was := st.meshMode.Swap(mesh)
	if st.mesh != nil {
		var peers []relaymesh.Peer
		if mesh {
			for _, in := range live {
				if in.ID != s.cluster.id {
					peers = append(peers, relaymesh.Peer{ID: in.ID, URL: in.URL})
				}
			}
		}
		st.mesh.SetPeers(peers)
	}
	if was != mesh {
		from, to := relayModeLeader, relayModeMesh
		if was {
			from, to = to, from
		}
		s.log.Printf("relay: mode %s → %s", from, to)
		if was && !s.isLeader() {
			if c, ok := s.relay.srv.(relayCloser); ok {
				c.CloseAll(relay.CloseShutdown)
			}
		}
	}
	s.relayLinkEvents(ctx)
}

// relayLinkEvents emits server.relay_link_changed for the links this
// instance dials (lower ID) whose state changed since the last beat, and
// logs the links every relayStatsEvery.
func (s *Server) relayLinkEvents(ctx context.Context) {
	st := s.relayMesh
	stats := s.relayLinkStats()
	type change struct {
		peer string
		up   bool
	}
	var changes []change
	st.mu.Lock()
	seen := map[string]bool{}
	for _, l := range stats {
		if s.cluster.id >= l.Peer {
			continue
		}
		seen[l.Peer] = true
		if was, ok := st.linkUp[l.Peer]; (ok && was != l.Up) || (!ok && l.Up) {
			changes = append(changes, change{l.Peer, l.Up})
		}
		st.linkUp[l.Peer] = l.Up
	}
	for p, was := range st.linkUp {
		if !seen[p] {
			if was {
				changes = append(changes, change{p, false})
			}
			delete(st.linkUp, p)
		}
	}
	logNow := len(stats) > 0 && time.Since(st.lastLog) >= relayStatsEvery
	if logNow {
		st.lastLog = time.Now()
	}
	st.mu.Unlock()
	if logNow {
		var b strings.Builder
		for _, l := range stats {
			fmt.Fprintf(&b, " %s(up=%v nodes=%d tx=%d rx=%d drops=%d rtt=%v)", l.Peer, l.Up, l.Nodes, l.Sent, l.Received, l.Dropped,
				l.RTT.Round(time.Microsecond))
		}
		s.log.Printf("relay mesh: mode=%s links:%s", s.relayMode(), b.String())
	}
	if len(changes) == 0 || ctx.Err() != nil {
		return
	}
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		for _, c := range changes {
			ch.emit(nil, EventServerRelayLinkChanged, map[string]any{"a": s.cluster.id, "b": c.peer, "up": c.up})
		}
		return nil
	})
	if err != nil && ctx.Err() == nil {
		s.log.Printf("relay mesh: link events: %v", err)
	}
}

// relayLinksUp is how many links to other instances are up (Instance.relay.links).
func (s *Server) relayLinksUp() int {
	n := 0
	for _, l := range s.relayLinkStats() {
		if l.Up {
			n++
		}
	}
	return n
}

// relayLinkStats is Mesh.Stats (nil while the mesh is off): the links of
// GET /v1/server/relay and the M6 red tests.
func (s *Server) relayLinkStats() []relaymesh.LinkStats {
	if st := s.relayMesh; st != nil && st.mesh != nil {
		return st.mesh.Stats()
	}
	return nil
}

// clusterRelayHandler is GET /v1/cluster/relay (internal): the cluster
// credential is checked before any upgrade (401 cluster_unauthorized), 409
// relay_mode_leader in mixed mode, then Mesh.Accept.
func (s *Server) clusterRelayHandler(w http.ResponseWriter, r *http.Request) {
	unauthorized := errf(http.StatusUnauthorized, "cluster_unauthorized", "missing, invalid, expired or replayed cluster credential")
	st := s.relayMesh
	if st == nil || st.verifier == nil || !s.cluster.pg {
		writeProblem(w, unauthorized)
		return
	}
	from, err := st.verifier.Verify(r.Header.Get("Authorization"))
	if err != nil {
		writeProblem(w, unauthorized)
		return
	}
	live, err := s.liveInstances(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if !slices.ContainsFunc(live, func(in liveInstance) bool { return in.ID == from }) {
		writeProblem(w, unauthorized)
		return
	}
	if s.relayMode() != relayModeMesh || st.mesh == nil {
		writeProblem(w, errf(http.StatusConflict, "relay_mode_leader",
			"the cluster relays through the leader (not every live instance announces relay_mesh)"))
		return
	}
	st.mesh.Accept(w, r, from)
}

// relayStatusJSON is the RelayStatus schema.
type relayStatusJSON struct {
	Mode      string                    `json:"mode"`
	Instances []relayStatusInstanceJSON `json:"instances"`
}

type relayStatusInstanceJSON struct {
	ID    string          `json:"id"`
	Conns int             `json:"conns"`
	Links []relayLinkJSON `json:"links"`
}

type relayLinkJSON struct {
	Peer  string     `json:"peer"`
	Up    bool       `json:"up"`
	Since *time.Time `json:"since"`
	RTTMs *float64   `json:"rtt_ms"`
	Tx    uint64     `json:"tx"`
	Rx    uint64     `json:"rx"`
	Drops uint64     `json:"drops"`
}

// instanceRelayStored is what the heartbeat writes in instances.relay:
// Instance.relay plus the links' detail (M6 integration), so that any
// instance can answer GET /v1/server/relay for all of them.
type instanceRelayStored struct {
	instanceRelayJSON
	Detail []relayLinkJSON `json:"detail"`
}

// relayLinksJSON are this instance's links now.
func (s *Server) relayLinksJSON() []relayLinkJSON {
	out := []relayLinkJSON{}
	for _, l := range s.relayLinkStats() {
		lj := relayLinkJSON{Peer: l.Peer, Up: l.Up, Tx: l.Sent, Rx: l.Received, Drops: l.Dropped}
		if !l.Since.IsZero() {
			t := l.Since.UTC()
			lj.Since = &t
		}
		if l.RTT > 0 {
			ms := float64(l.RTT) / float64(time.Millisecond)
			lj.RTTMs = &ms
		}
		out = append(out, lj)
	}
	return out
}

// relayStatus is GET /v1/server/relay (admin-srv): RelayStatus. This
// instance shows its links now; the others, the connections and links of
// their last heartbeat (instances.relay, up to 3 s old).
func (s *Server) relayStatus(r *http.Request, c *caller) (int, any, error) {
	self := relayStatusInstanceJSON{ID: s.cluster.id, Links: s.relayLinksJSON()}
	if s.relay != nil {
		self.Conns = s.relay.srv.Stats().Conns
	}
	out := relayStatusJSON{Mode: s.relayMode(), Instances: []relayStatusInstanceJSON{self}}
	if s.cluster.pg {
		rows, err := s.db.QueryContext(r.Context(), `SELECT id, relay FROM instances WHERE seen_at >= ? AND id <> ? ORDER BY id`,
			ms(s.cluster.clk.Now().Add(-instanceLive)), s.cluster.id)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				in  relayStatusInstanceJSON
				rel string
				ir  instanceRelayStored
			)
			if err := rows.Scan(&in.ID, &rel); err != nil {
				return 0, nil, err
			}
			_ = json.Unmarshal([]byte(rel), &ir)
			in.Conns, in.Links = ir.Conns, ir.Detail
			if in.Links == nil {
				in.Links = []relayLinkJSON{}
			}
			out.Instances = append(out.Instances, in)
		}
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
		slices.SortFunc(out.Instances, func(a, b relayStatusInstanceJSON) int { return strings.Compare(a.ID, b.ID) })
	}
	return http.StatusOK, out, nil
}
