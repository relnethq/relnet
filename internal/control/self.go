package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxEndpoints       = 8  // advertised, and discovered, each
	maxNetmapEndpoints = 16 // NetMapPeer.endpoints after the merge
)

// optional is a JSON merge-patch field: Set when the key is present, Null
// when its value is null.
type optional[T any] struct {
	Set, Null bool
	V         T
}

// optValue is o as a pointer: nil when absent or null (M7).
func optValue[T any](o optional[T]) *T {
	if !o.Set || o.Null {
		return nil
	}
	v := o.V
	return &v
}

func (o *optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		o.Null = true
		return nil
	}
	return json.Unmarshal(b, &o.V)
}

// selfUpdate is the SelfUpdate merge patch.
type selfUpdate struct {
	ListenPort          optional[int]      `json:"listen_port"`
	Endpoints           optional[[]string] `json:"endpoints"`
	ProbeKey            optional[string]   `json:"probe_key"`
	DiscoveredEndpoints optional[[]string] `json:"discovered_endpoints"`
	// M5: what the agent supports (replaces the stored list) and the
	// subnet routes it advertises (replaces them; [] = none; validated by
	// s.routesAdvertised, 422 route_invalid).
	Capabilities     optional[[]string] `json:"capabilities"`
	AdvertisedRoutes optional[[]string] `json:"advertised_routes"`
	// M6: LAN prefixes whose machines may open connections into the mesh
	// through this router (replaces them; [] = none; s.lanIngressAdvertised).
	LANIngress optional[[]string] `json:"lan_ingress"`
	// M7: what the agent runs (s.inventorySeen, I; no bump, no event) and
	// whether this router masquerades its subnet routes (s.snatRoutesSeen,
	// A; a change bumps the network). null = not reported.
	AgentVersion optional[string] `json:"agent_version"`
	OS           optional[string] `json:"os"`
	SNATRoutes   optional[bool]   `json:"snat_routes"`
	// M8: how the update in NetMap.update is going (s.updateSeen, R).
	UpdateStatus optional[updateReport] `json:"update_status"`
}

// updateReport is SelfUpdate.update_status (M8): state is downloading,
// applying or failed (done is the control's: it sees the new
// agent_version); error only with failed.
// Order is NetMap.update.order: the report of another order is ignored.
type updateReport struct {
	Order  string `json:"order"`
	Target string `json:"target"`
	State  string `json:"state"`
	Error  string `json:"error"`
}

// validListenPort checks a listen_port value.
func validListenPort(v *validation, p int) {
	if p < 1 || p > 65535 {
		v.add("listen_port", "must be between 1 and 65535")
	}
}

// normalizeEndpoints validates the endpoints (ip:port, IPv4 or IPv6) of
// field and returns them in canonical form, deduplicated, in the given
// order. The same rules apply to advertised and discovered endpoints.
func normalizeEndpoints(v *validation, field string, eps []string) []string {
	if len(eps) > maxEndpoints {
		v.add(field, "at most %d endpoints", maxEndpoints)
		return nil
	}
	out := []string{}
	for _, s := range eps {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			v.add(field, "%q is not an ip:port", s)
			continue
		}
		a := ap.Addr().Unmap()
		switch {
		case a.Zone() != "":
			v.add(field, "%q: zoned addresses are not allowed", s)
		case a.IsUnspecified():
			v.add(field, "%q: unspecified address", s)
		case a.IsMulticast():
			v.add(field, "%q: multicast address", s)
		case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
			v.add(field, "%q: broadcast address", s)
		case ap.Port() == 0:
			v.add(field, "%q: port 0", s)
		default:
			c := netip.AddrPortFrom(a, ap.Port()).String()
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// normalizeProbeKey validates a probe key (base64, 32 bytes, not the
// node's WireGuard key wgKey) and returns it in canonical base64.
func normalizeProbeKey(v *validation, key, wgKey string) string {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 32 {
		v.add("probe_key", "must be a base64 X25519 public key (32 bytes)")
		return ""
	}
	if w, err := base64.StdEncoding.DecodeString(wgKey); err == nil && bytes.Equal(b, w) {
		v.add("probe_key", "must differ from the WireGuard public key")
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

// cgnat is RFC 6598 shared address space (carrier-grade NAT; also the mesh).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateAddr reports whether a is only reachable on a LAN: RFC 1918, ULA,
// CGNAT, link-local or loopback.
func privateAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || cgnat.Contains(a) || a.IsLinkLocalUnicast() || a.IsLoopback()
}

// peerEndpoints is the NetMapPeer.endpoints of n, most likely first,
// deduplicated, at most maxNetmapEndpoints: what it advertised, then
// observed_ip:listen_port (best-effort guess), then its discovered public
// endpoints (STUN), then its discovered private ones (LAN). Legacy peers
// rotate through them in this order.
func peerEndpoints(n *nodeJSON) []string {
	out := []string{}
	add := func(s string) {
		if len(out) < maxNetmapEndpoints && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, e := range n.Endpoints {
		add(e)
	}
	if n.ObservedIP != nil && n.ListenPort != nil {
		if a, err := netip.ParseAddr(*n.ObservedIP); err == nil {
			add(netip.AddrPortFrom(a, uint16(*n.ListenPort)).String())
		}
	}
	for _, private := range []bool{false, true} {
		for _, e := range n.DiscoveredEndpoints {
			if ap, err := netip.ParseAddrPort(e); err == nil && privateAddr(ap.Addr()) == private {
				add(e)
			}
		}
	}
	return out
}

// directFirst is NetMapPeer.direct_first of n: it advertised endpoints
// itself (relnet up -endpoint), so peers try it directly first (P21, P23).
func directFirst(n *nodeJSON) bool { return len(n.Endpoints) > 0 }

// peerVisible reports whether a and b look the same to peers (equal
// NetMapPeer reachability: endpoints, probe_key, direct_first).
func peerVisible(a, b *nodeJSON) bool {
	return slices.Equal(peerEndpoints(a), peerEndpoints(b)) && eqStrPtr(a.ProbeKey, b.ProbeKey) &&
		directFirst(a) == directFirst(b)
}

// observedIP is the source IP of r: RemoteAddr, or, when RemoteAddr is a
// trusted proxy, the rightmost X-Forwarded-For entry that is not a trusted
// proxy itself. "" if it cannot be parsed.
func (s *Server) observedIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	remote = remote.Unmap().WithZone("")
	if !s.pol.trusted(remote) {
		return remote.String()
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	client := remote
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break // malformed: stop at the last address we could trust
		}
		client = a.Unmap().WithZone("")
		if !s.pol.trusted(client) {
			break
		}
	}
	return client.String()
}

// nodeState is what PATCH /v1/self (and observation) can change.
type nodeState struct {
	listenPort *int
	endpoints  []string
	observedIP *string
	probeKey   *string
	discovered []string
}

func stateOf(n *nodeJSON) nodeState {
	return nodeState{n.ListenPort, n.Endpoints, n.ObservedIP, n.ProbeKey, n.DiscoveredEndpoints}
}

// with returns n with st applied.
func (st nodeState) with(n nodeJSON) nodeJSON {
	n.ListenPort, n.Endpoints, n.ObservedIP = st.listenPort, st.endpoints, st.observedIP
	n.ProbeKey, n.DiscoveredEndpoints = st.probeKey, st.discovered
	return n
}

// applyNodeState writes st for n inside a transaction: bump when what peers
// see changed (n's NetMapPeer entry: endpoints, probe_key, direct_first),
// node.updated when the Node changed. It returns the node after the change.
// Identical state is a no-op.
func (s *Server) applyNodeState(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, st nodeState) (*nodeRow, error) {
	cur, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk))
	if err != nil {
		return nil, err
	}
	next := st.with(cur.nodeJSON)
	if eqIntPtr(cur.ListenPort, next.ListenPort) && slices.Equal(cur.Endpoints, next.Endpoints) &&
		eqStrPtr(cur.ObservedIP, next.ObservedIP) && eqStrPtr(cur.ProbeKey, next.ProbeKey) &&
		slices.Equal(cur.DiscoveredEndpoints, next.DiscoveredEndpoints) {
		return cur, nil
	}
	eps, _ := json.Marshal(next.Endpoints)
	disc := []byte("[]")
	if len(next.DiscoveredEndpoints) > 0 {
		disc, _ = json.Marshal(next.DiscoveredEndpoints)
	}
	var lp sql.NullInt64
	if next.ListenPort != nil {
		lp = sql.NullInt64{Int64: int64(*next.ListenPort), Valid: true}
	}
	var obs, probe sql.NullString
	if next.ObservedIP != nil {
		obs = sql.NullString{String: *next.ObservedIP, Valid: true}
	}
	if next.ProbeKey != nil {
		probe = sql.NullString{String: *next.ProbeKey, Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET listen_port = ?, endpoints = ?, observed_ip = ?,
		probe_key = ?, discovered_endpoints = ? WHERE pk = ?`,
		lp, string(eps), obs, probe, string(disc), n.pk); err != nil {
		return nil, err
	}
	out, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk))
	if err != nil {
		return nil, err
	}
	if !peerVisible(&cur.nodeJSON, &out.nodeJSON) {
		ch.bump(out.networkPK)
	}
	ch.emit(&out.NetworkID, EventNodeUpdated, out.nodeJSON)
	return out, nil
}

func eqIntPtr(a, b *int) bool    { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
func eqStrPtr(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// observe records the source IP of a node's request when it changed.
func (s *Server) observe(r *http.Request, n *nodeRow) error {
	ip := s.observedIP(r)
	if ip == "" || (n.ObservedIP != nil && *n.ObservedIP == ip) {
		return nil
	}
	ctx := r.Context()
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		cur, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk))
		if err != nil {
			return err
		}
		st := stateOf(&cur.nodeJSON)
		st.observedIP = &ip
		_, err = s.applyNodeState(ctx, tx, ch, cur, st)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return errUnauthorized
	}
	return err
}

// patchSelf is PATCH /v1/self: a merge patch of listen_port, endpoints,
// probe_key and discovered_endpoints. It also records observed_ip. The map
// version goes up only when what peers see changed; node.updated is emitted
// on any change. Visible changes are rate limited per node (selfLimit).
func (s *Server) patchSelf(r *http.Request, c *caller) (int, any, error) {
	var req selfUpdate
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if req.ListenPort.Set && !req.ListenPort.Null {
		validListenPort(&v, req.ListenPort.V)
	}
	var eps, disc []string
	if req.Endpoints.Set {
		eps = normalizeEndpoints(&v, "endpoints", req.Endpoints.V)
	}
	if req.DiscoveredEndpoints.Set {
		disc = normalizeEndpoints(&v, "discovered_endpoints", req.DiscoveredEndpoints.V)
	}
	var probe string
	if req.ProbeKey.Set && !req.ProbeKey.Null {
		probe = normalizeProbeKey(&v, req.ProbeKey.V, c.node.PublicKey)
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	s.touch(ctx, c.node)
	ip := s.observedIP(r)
	var (
		out   *nodeRow
		retry time.Duration
	)
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		cur, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, c.node.pk))
		if err != nil {
			return err
		}
		st := stateOf(&cur.nodeJSON)
		if req.ListenPort.Set {
			st.listenPort = nil
			if !req.ListenPort.Null {
				p := req.ListenPort.V
				st.listenPort = &p
			}
		}
		if req.Endpoints.Set {
			st.endpoints = eps
		}
		if req.ProbeKey.Set {
			st.probeKey = nil
			if !req.ProbeKey.Null {
				st.probeKey = &probe
			}
		}
		if req.DiscoveredEndpoints.Set {
			st.discovered = disc
		}
		if ip != "" {
			st.observedIP = &ip
		}
		if next := st.with(cur.nodeJSON); !peerVisible(&cur.nodeJSON, &next) {
			if retry = s.selfLimit.take(cur.pk, time.Now()); retry > 0 {
				return errRateLimited
			}
		}
		out, err = s.applyNodeState(ctx, tx, ch, cur, st)
		if err != nil {
			return err
		}
		if req.Capabilities.Set {
			caps := normCapabilities(req.Capabilities.V)
			if !slices.Equal(caps, out.Capabilities) {
				b, _ := json.Marshal(caps)
				if _, err := tx.ExecContext(ctx, `UPDATE nodes SET capabilities = ? WHERE pk = ?`, string(b), out.pk); err != nil {
					return err
				}
				// Its own map changes shape (PROTOCOL-M5 "Compatibility").
				ch.bump(out.networkPK)
				out.Capabilities = caps
			}
		}
		if req.AdvertisedRoutes.Set {
			if err := s.routesAdvertised(ctx, tx, ch, out, nonNil(req.AdvertisedRoutes.V)); err != nil {
				return err
			}
		}
		// M6: after the routes, which lan_ingress must be inside
		// (lan_glue.go, A: 422 lan_ingress_not_advertised).
		if req.LANIngress.Set {
			if err := s.lanIngressAdvertised(ctx, tx, ch, out, nonNil(req.LANIngress.V)); err != nil {
				return err
			}
		}
		// M7: inventory and the router's SNAT mode (PROTOCOL-M7).
		if req.AgentVersion.Set || req.OS.Set {
			if err := s.inventorySeen(ctx, tx, out, inventoryReport{AgentVersion: optValue(req.AgentVersion),
				OS: optValue(req.OS)}); err != nil {
				return err
			}
		}
		// M8: the agent's progress, or the new agent_version that ends it.
		if req.UpdateStatus.Set || req.AgentVersion.Set {
			if err := s.updateSeen(ctx, tx, ch, out, optValue(req.UpdateStatus)); err != nil {
				return err
			}
		}
		if req.SNATRoutes.Set {
			if err := s.snatRoutesSeen(ctx, tx, ch, out, optValue(req.SNATRoutes)); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, errUnauthorized
	}
	if errors.Is(err, errRateLimited) {
		return 0, nil, rateLimited(retry)
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.nodeJSON, nil
}

// ---- rate limit of visible PATCH /v1/self changes ----

// A node may make selfBurst visible changes at once, then one every
// selfEvery (a token bucket on real time, like every NAT traversal timer).
// Agents stay far below (discovered endpoints: at most one PATCH every
// 10 s); the burst covers an agent start (login, probe key, first
// discovered endpoints).
const (
	selfEvery = 5 * time.Second
	selfBurst = 5
)

var errRateLimited = errors.New("rate limited")

// rateLimited is the 429 problem (code rate_limited) with Retry-After.
func rateLimited(d time.Duration) *apiError {
	e := errf(http.StatusTooManyRequests, "rate_limited",
		"at most one visible change every %s per node", selfEvery)
	e.headers = http.Header{"Retry-After": {strconv.Itoa(max(1, int(math.Ceil(d.Seconds()))))}}
	return e
}

type tokenBucket struct {
	tokens float64
	at     time.Time
}

// patchLimiter holds one token bucket per node pk (Server.selfLimit).
type patchLimiter struct {
	mu    sync.Mutex
	nodes map[int64]*tokenBucket
}

// take spends a token of node pk at now: 0 if allowed, else how long until
// the next token.
func (l *patchLimiter) take(pk int64, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.nodes == nil {
		l.nodes = map[int64]*tokenBucket{}
	}
	b := l.nodes[pk]
	if b == nil {
		if len(l.nodes) >= 4096 { // forget nodes whose bucket is full again
			for k, o := range l.nodes {
				if now.Sub(o.at) >= selfBurst*selfEvery {
					delete(l.nodes, k)
				}
			}
		}
		b = &tokenBucket{tokens: selfBurst, at: now}
		l.nodes[pk] = b
	}
	b.tokens = min(selfBurst, b.tokens+float64(now.Sub(b.at))/float64(selfEvery))
	b.at = now
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) * float64(selfEvery))
	}
	b.tokens--
	return 0
}
