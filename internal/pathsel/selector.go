package pathsel

import (
	"crypto/rand"
	"net/netip"
	"slices"
	"time"
)

// Defaults (PROTOCOL-M3 §2.6).
var defaultSchedule = []time.Duration{0, 200 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}

const (
	defaultDirectFirstTimeout = 3 * time.Second
	defaultIdleInterval       = 25 * time.Second
	defaultActiveInterval     = 2 * time.Second
	defaultPongTimeout        = time.Second
	defaultFastInterval       = time.Second
	defaultMaxLost            = 3
	defaultHysteresis         = 0.2
	// defaultMinDwell is P's choice for Config.MinDwell: a direct path is
	// kept at least 5 s before a faster one replaces it (a dead one is left
	// at once).
	defaultMinDwell = 5 * time.Second
	// maxLearned bounds the candidates a peer gets from CallMe and PingFrom
	// on top of its network map endpoints (oldest dropped first).
	maxLearned = 8
	// maxCallMe bounds the candidates taken from one CallMe
	// (probe.MaxCandidates).
	maxCallMe = 8
)

// New returns a Selector. How it behaves (all times from Config):
//
//   - A peer without probe key is Legacy: no pings, WireGuard decides.
//   - A new peer starts on the relay (None without relay), or with
//     DirectFirst and Advertised > 0 on direct to its first endpoint until
//     DirectFirstTimeout passes without any pong (then relay, or None).
//   - Every candidate is pinged on Schedule when it appears, when the
//     network map changes the peer's candidates, on CallMe and (if new) on
//     PingFrom. After that: the direct path in use every ActiveInterval
//     while there is Traffic (activity lasts 2 × ActiveInterval) or else
//     every IdleInterval, every FastInterval once a ping to it went
//     unanswered for PongTimeout; the other candidates every IdleInterval
//     while a direct path works, otherwise at the same active/idle pace.
//   - Only a Pong for a pending TxID sent to that very address confirms a
//     candidate (and measures its RTT, the last sample). Direct whenever a
//     confirmed candidate exists, even if the relay is faster (P10); MaxLost
//     unanswered pings in a row → the candidate is dead → next best direct,
//     else relay, else None.
//   - Between direct paths: lowest RTT, but the current one is replaced
//     only by one at least Hysteresis faster and after MinDwell on it.
//   - Force Relay: relay (None without relay), no pings. Force Direct: best
//     confirmed candidate, else the first network map endpoint, never relay.
func New(c Config) Selector {
	if c.DirectFirstTimeout <= 0 {
		c.DirectFirstTimeout = defaultDirectFirstTimeout
	}
	if len(c.Schedule) == 0 {
		c.Schedule = defaultSchedule
	}
	if c.IdleInterval <= 0 {
		c.IdleInterval = defaultIdleInterval
	}
	if c.ActiveInterval <= 0 {
		c.ActiveInterval = defaultActiveInterval
	}
	if c.PongTimeout <= 0 {
		c.PongTimeout = defaultPongTimeout
	}
	if c.FastInterval <= 0 {
		c.FastInterval = defaultFastInterval
	}
	if c.MaxLost <= 0 {
		c.MaxLost = defaultMaxLost
	}
	if c.Hysteresis <= 0 {
		c.Hysteresis = defaultHysteresis
	}
	if c.MinDwell <= 0 {
		c.MinDwell = defaultMinDwell
	}
	return &selector{cfg: c, peers: map[[32]byte]*peer{}, pending: map[[12]byte]pending{}}
}

type selector struct {
	cfg     Config
	peers   map[[32]byte]*peer
	pending map[[12]byte]pending
}

type pending struct {
	peer [32]byte
	to   netip.AddrPort
	sent time.Time
}

type peer struct {
	key       [32]byte
	probe     bool
	relay     bool
	netmap    []netip.AddrPort // Direct from SetPeers, cleaned
	cands     []*cand          // netmap ones first, then learned
	route     Route
	trafficAt time.Time
	// directFirst is set while the DirectFirst grace period runs.
	directFirst time.Time
}

type cand struct {
	addr    netip.AddrPort
	learned bool // from CallMe/PingFrom, not the network map
	added   time.Time

	burstStart time.Time
	burstIdx   int // next Schedule entry; len(Schedule) = burst over
	lastPing   time.Time

	confirmed bool
	lost      int // pings unanswered in a row
	rtt       time.Duration
}

func clean(ap netip.AddrPort) (netip.AddrPort, bool) {
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	return ap, ap.IsValid() && ap.Port() != 0 && !ap.Addr().IsUnspecified() && ap.Addr().Zone() == ""
}

func (s *selector) SetPeers(ps []Peer, now time.Time) {
	seen := make(map[[32]byte]bool, len(ps))
	for _, in := range ps {
		if seen[in.Key] {
			continue
		}
		seen[in.Key] = true
		p, ok := s.peers[in.Key]
		if !ok || p.probe != in.Probe {
			s.dropPending(in.Key)
			p = &peer{key: in.Key, probe: in.Probe, route: Route{Since: now}}
			s.peers[in.Key] = p
			if in.Probe && s.cfg.DirectFirst && in.Advertised > 0 && s.cfg.Force == "" {
				p.directFirst = now.Add(s.cfg.DirectFirstTimeout)
			}
		}
		p.relay = in.Relay
		if p.probe {
			s.setCandidates(p, in.Direct, now)
		}
		s.decide(p, now)
	}
	for k := range s.peers {
		if !seen[k] {
			delete(s.peers, k)
			s.dropPending(k)
		}
	}
}

// setCandidates replaces p's network map candidates (keeping the state of
// those that stay and the learned ones) and, if they changed, restarts the
// ping schedule of every candidate.
func (s *selector) setCandidates(p *peer, direct []netip.AddrPort, now time.Time) {
	var nm []netip.AddrPort
	for _, d := range direct {
		if d, ok := clean(d); ok && !slices.Contains(nm, d) {
			nm = append(nm, d)
		}
	}
	isNew := p.cands == nil && len(nm) > 0
	if slices.Equal(nm, p.netmap) && !isNew {
		return
	}
	old := p.cands
	p.netmap = nm
	p.cands = make([]*cand, 0, len(nm)+maxLearned)
	for _, a := range nm {
		c := p.find(old, a)
		if c == nil {
			c = &cand{addr: a, added: now}
		}
		c.learned = false
		p.cands = append(p.cands, c)
	}
	for _, c := range old {
		if c.learned && !slices.Contains(nm, c.addr) {
			p.cands = append(p.cands, c)
		}
	}
	for _, c := range p.cands {
		s.startBurst(c, now)
	}
	s.dropStalePending(p)
}

func (p *peer) find(cs []*cand, a netip.AddrPort) *cand {
	for _, c := range cs {
		if c.addr == a {
			return c
		}
	}
	return nil
}

func (s *selector) startBurst(c *cand, now time.Time) {
	c.burstStart, c.burstIdx = now, 0
}

// learn adds a learned candidate (dropping the oldest learned one not in
// use past maxLearned) and returns it, or the existing one.
func (s *selector) learn(p *peer, a netip.AddrPort, now time.Time) (c *cand, isNew bool) {
	if c := p.find(p.cands, a); c != nil {
		return c, false
	}
	n := 0
	var victim *cand // oldest learned one not in use
	for _, c := range p.cands {
		if !c.learned {
			continue
		}
		n++
		if c.addr != p.route.Addr && (victim == nil || c.added.Before(victim.added)) {
			victim = c
		}
	}
	if n >= maxLearned && victim != nil {
		p.cands = slices.DeleteFunc(p.cands, func(c *cand) bool { return c == victim })
		s.dropStalePending(p)
	}
	c = &cand{addr: a, learned: true, added: now}
	p.cands = append(p.cands, c)
	return c, true
}

func (s *selector) dropPending(key [32]byte) {
	for id, pe := range s.pending {
		if pe.peer == key {
			delete(s.pending, id)
		}
	}
}

// dropStalePending forgets pings to addresses that are no longer p's
// candidates.
func (s *selector) dropStalePending(p *peer) {
	for id, pe := range s.pending {
		if pe.peer == p.key && p.find(p.cands, pe.to) == nil {
			delete(s.pending, id)
		}
	}
}

func (s *selector) Sent(pg Ping, now time.Time) {
	p, ok := s.peers[pg.Peer]
	to, valid := clean(pg.To)
	if !ok || !valid || p.find(p.cands, to) == nil {
		return
	}
	s.pending[pg.TxID] = pending{peer: pg.Peer, to: to, sent: now}
}

func (s *selector) Pong(key [32]byte, via netip.AddrPort, id [12]byte, now time.Time) {
	pe, ok := s.pending[id]
	via, _ = clean(via)
	if !ok || pe.peer != key || pe.to != via {
		return
	}
	delete(s.pending, id)
	p, ok := s.peers[key]
	if !ok {
		return
	}
	c := p.find(p.cands, via)
	if c == nil {
		return
	}
	// Older pings to the same address are superseded: they must not count
	// as lost after this answer.
	for oid, o := range s.pending {
		if o.peer == key && o.to == via && !o.sent.After(pe.sent) {
			delete(s.pending, oid)
		}
	}
	c.confirmed, c.lost, c.rtt = true, 0, max(now.Sub(pe.sent), 0)
	s.decide(p, now)
}

func (s *selector) CallMe(key [32]byte, cands []netip.AddrPort, now time.Time) {
	p, ok := s.peers[key]
	if !ok || !p.probe {
		return
	}
	known := make(map[netip.Addr]bool, len(p.netmap))
	for _, a := range p.netmap {
		known[a.Addr()] = true
	}
	for _, a := range cands[:min(len(cands), maxCallMe)] {
		a, ok := clean(a)
		if !ok || !known[a.Addr()] {
			continue // anti-reflection: only IPs the control lists for the peer
		}
		c, _ := s.learn(p, a, now)
		s.startBurst(c, now)
	}
}

func (s *selector) PingFrom(key [32]byte, addr netip.AddrPort, now time.Time) {
	p, ok := s.peers[key]
	addr, valid := clean(addr)
	if !ok || !p.probe || !valid {
		return
	}
	if c, isNew := s.learn(p, addr, now); isNew {
		s.startBurst(c, now)
	}
}

func (s *selector) Traffic(key [32]byte, now time.Time) {
	if p, ok := s.peers[key]; ok {
		p.trafficAt = now
	}
}

// active reports whether p has had traffic within 2 × ActiveInterval of t.
func (s *selector) active(p *peer, t time.Time) bool {
	return !p.trafficAt.IsZero() && t.Sub(p.trafficAt) < 2*s.cfg.ActiveInterval
}

func (s *selector) pinging(p *peer) bool {
	return p.probe && s.cfg.Force != Relay
}

// dueAt is when c should next be pinged.
func (s *selector) dueAt(p *peer, c *cand) time.Time {
	if c.burstIdx < len(s.cfg.Schedule) {
		return c.burstStart.Add(s.cfg.Schedule[c.burstIdx])
	}
	pace := func() time.Duration {
		if s.active(p, c.lastPing.Add(s.cfg.ActiveInterval)) {
			return s.cfg.ActiveInterval
		}
		return s.cfg.IdleInterval
	}
	var iv time.Duration
	switch {
	case p.route.Kind == Direct && p.route.Addr == c.addr:
		if c.lost > 0 {
			iv = s.cfg.FastInterval
		} else {
			iv = pace()
		}
	case s.directAlive(p):
		iv = s.cfg.IdleInterval
	default:
		iv = pace()
	}
	return c.lastPing.Add(iv)
}

func (s *selector) alive(c *cand) bool { return c.confirmed && c.lost < s.cfg.MaxLost }

// directAlive: p is on a confirmed, working direct path.
func (s *selector) directAlive(p *peer) bool {
	if p.route.Kind != Direct {
		return false
	}
	c := p.find(p.cands, p.route.Addr)
	return c != nil && s.alive(c)
}

func (s *selector) Due(now time.Time) []Ping {
	// Unanswered pings become losses.
	for id, pe := range s.pending {
		if now.Sub(pe.sent) < s.cfg.PongTimeout {
			continue
		}
		delete(s.pending, id)
		if p, ok := s.peers[pe.peer]; ok {
			if c := p.find(p.cands, pe.to); c != nil {
				c.lost++
			}
		}
	}
	var out []Ping
	for _, p := range s.sortedPeers() {
		if !p.directFirst.IsZero() && !now.Before(p.directFirst) {
			p.directFirst = time.Time{}
		}
		s.decide(p, now)
		if !s.pinging(p) {
			continue
		}
		for _, c := range p.cands {
			if s.dueAt(p, c).After(now) {
				continue
			}
			var id [12]byte
			_, _ = rand.Read(id[:])
			out = append(out, Ping{Peer: p.key, To: c.addr, TxID: id})
			c.lastPing = now
			// Skip schedule slots already in the past (no catch-up bursts).
			for c.burstIdx < len(s.cfg.Schedule) && !c.burstStart.Add(s.cfg.Schedule[c.burstIdx]).After(now) {
				c.burstIdx++
			}
		}
	}
	return out
}

func (s *selector) sortedPeers() []*peer {
	ps := make([]*peer, 0, len(s.peers))
	for _, p := range s.peers {
		ps = append(ps, p)
	}
	slices.SortFunc(ps, func(a, b *peer) int {
		for i := range a.key {
			if a.key[i] != b.key[i] {
				return int(a.key[i]) - int(b.key[i])
			}
		}
		return 0
	})
	return ps
}

// decide recomputes p.route.
func (s *selector) decide(p *peer, now time.Time) {
	next, rtt := s.choose(p, now)
	if next != p.route.Candidate {
		p.route = Route{Candidate: next, Since: now}
	}
	p.route.RTT = rtt
}

func (s *selector) choose(p *peer, now time.Time) (Candidate, time.Duration) {
	if !p.probe {
		return Candidate{Kind: Legacy}, 0
	}
	relayOrNone := Candidate{Kind: None}
	if p.relay {
		relayOrNone.Kind = Relay
	}
	if s.cfg.Force == Relay {
		return relayOrNone, 0
	}
	best := s.bestAlive(p)
	if p.route.Kind == Direct {
		if cur := p.find(p.cands, p.route.Addr); cur != nil && s.alive(cur) {
			if best != cur && s.faster(best, cur) && now.Sub(p.route.Since) >= s.cfg.MinDwell {
				return Candidate{Kind: Direct, Addr: best.addr}, best.rtt
			}
			return p.route.Candidate, cur.rtt
		}
	}
	if best != nil {
		p.directFirst = time.Time{}
		return Candidate{Kind: Direct, Addr: best.addr}, best.rtt
	}
	if len(p.netmap) > 0 && (s.cfg.Force == Direct || (!p.directFirst.IsZero() && now.Before(p.directFirst))) {
		return Candidate{Kind: Direct, Addr: p.netmap[0]}, 0
	}
	if s.cfg.Force == Direct {
		return Candidate{Kind: None}, 0
	}
	return relayOrNone, 0
}

// bestAlive is p's alive candidate with the lowest RTT (first on ties).
func (s *selector) bestAlive(p *peer) *cand {
	var best *cand
	for _, c := range p.cands {
		if s.alive(c) && (best == nil || c.rtt < best.rtt) {
			best = c
		}
	}
	return best
}

func (s *selector) Best(key [32]byte) Route {
	if p, ok := s.peers[key]; ok {
		return p.route
	}
	return Route{Candidate: Candidate{Kind: None}}
}

func (s *selector) NextWake() time.Time {
	var w time.Time
	at := func(t time.Time) {
		if w.IsZero() || t.Before(w) {
			w = t
		}
	}
	for _, pe := range s.pending {
		at(pe.sent.Add(s.cfg.PongTimeout))
	}
	for _, p := range s.peers {
		if !p.directFirst.IsZero() {
			at(p.directFirst)
		}
		if !s.pinging(p) {
			continue
		}
		for _, c := range p.cands {
			at(s.dueAt(p, c))
		}
		if s.directAlive(p) {
			cur := p.find(p.cands, p.route.Addr)
			if best := s.bestAlive(p); best != cur && s.faster(best, cur) {
				at(p.route.Since.Add(s.cfg.MinDwell)) // switch once dwelled
			}
		}
	}
	return w
}

// faster: b beats the current path cur by the hysteresis margin.
func (s *selector) faster(b, cur *cand) bool {
	return float64(b.rtt) < float64(cur.rtt)*(1-s.cfg.Hysteresis)
}

func (s *selector) Snapshot() map[[32]byte]Route {
	out := make(map[[32]byte]Route, len(s.peers))
	for k, p := range s.peers {
		out[k] = p.route
	}
	return out
}
