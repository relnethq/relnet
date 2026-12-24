package pathbind

import (
	"maps"
	"net/netip"
	"time"

	"relnet/internal/pathsel"
	"relnet/internal/stun"
)

const (
	eventsLen = 256
	// trafficEvery bounds how often WireGuard traffic with a peer is
	// reported to the selector.
	trafficEvery = time.Second
)

type evKind uint8

const (
	evPeers       evKind = iota + 1 // SetPeers ran
	evTraffic                       // WireGuard traffic with peer
	evProbeUDP                      // probe from addr
	evProbeRelay                    // probe from peer through the relay
	evSTUN                          // STUN message from addr
	evSTUNServers                   // SetSTUN ran
)

type event struct {
	kind evKind
	data []byte
	addr netip.AddrPort
	peer *peer
}

// loop is the state owned by the loop goroutine (runLoop): the selector
// is not safe for concurrent use, so every call to it happens there.
type loop struct {
	sel  pathsel.Selector
	stun stunState
	pr   *probeState // nil = no probes (relayOnly)
}

func (b *bind) initLoop() {
	b.lp.sel = relayOnly{relay: b.cfg.Relay != nil, peers: map[[32]byte]pathsel.Route{}}
	b.lp.stun = stunState{pending: map[stun.TxID]stunTx{}, mapped: map[netip.AddrPort]netip.AddrPort{}}
	b.initProbes()
}

// runLoop serializes the selector: peers, traffic, timers.
func (b *bind) runLoop() {
	defer b.wg.Done()
	for {
		now := b.clk.Now()
		b.step(now)
		w := b.lp.stun.nextPoll
		if n := b.lp.sel.NextWake(); !n.IsZero() && n.Before(w) {
			w = n
		}
		if b.lp.stun.armed {
			w = earliest(w, b.lp.stun.next)
		}
		timer := b.clk.After(max(w.Sub(now), time.Millisecond))
		select {
		case <-b.ctx.Done():
			return
		case e := <-b.events:
			b.handle(e, b.clk.Now())
		case <-b.wake:
		case <-timer:
		}
	}
}

func (b *bind) handle(e event, now time.Time) {
	switch e.kind {
	case evPeers:
		b.setSelectorPeers(now)
		b.probePeers()
	case evProbeUDP:
		b.probeUDP(e.data, e.addr, now)
	case evProbeRelay:
		b.probeRelay(e.data, e.peer, now)
	case evTraffic:
		if !e.peer.gone.Load() {
			b.lp.sel.Traffic(e.peer.key, now)
		}
	case evSTUN:
		b.stunResponse(e.data, e.addr)
	case evSTUNServers:
		b.lp.stun.next = now
	}
}

func (b *bind) setSelectorPeers(now time.Time) {
	b.mu.RLock()
	ps := make([]pathsel.Peer, 0, len(b.peers))
	for _, p := range b.peers {
		pi := p.info.Load()
		ps = append(ps, pathsel.Peer{
			Key: p.key, Probe: p.vep != nil, Direct: pi.Candidates,
			Advertised: pi.Advertised, Relay: b.cfg.Relay != nil,
		})
	}
	b.mu.RUnlock()
	b.lp.sel.SetPeers(ps, now)
}

// step runs whatever is due and publishes routes and attribution.
func (b *bind) step(now time.Time) {
	b.rebindStep(now)
	b.stunStep(now)
	b.probeStep(now)
	b.publishCandidates()
	b.publish()
}

// earliest is the earliest of w and the non-zero ts.
func earliest(w time.Time, ts ...time.Time) time.Time {
	for _, t := range ts {
		if !t.IsZero() && t.Before(w) {
			w = t
		}
	}
	return w
}

// publish copies the selector's routes to the peers (for Send), rebuilds
// the attribution table and signals Changes when a path changed.
func (b *bind) publish() {
	snap := b.lp.sel.Snapshot()
	t := &attrTable{
		confirmed: map[netip.AddrPort]*peer{},
		reflexive: map[netip.AddrPort]*peer{},
		legacy:    map[netip.AddrPort]*peer{},
		probeCand: map[netip.AddrPort]bool{},
	}
	b.mu.RLock()
	for k, p := range b.peers {
		if r, ok := snap[k]; ok {
			if cur := p.route.Load(); cur == nil || *cur != r {
				p.route.Store(&r)
			}
		}
		if p.vep == nil {
			for _, a := range p.info.Load().Candidates {
				addAttr(t.legacy, a, p)
			}
			t.legacyPeers = true
			continue
		}
		for _, a := range p.info.Load().Candidates {
			t.probeCand[a] = true
		}
		if r := p.route.Load(); r.Kind == pathsel.Direct {
			addAttr(t.confirmed, r.Addr, p)
		}
	}
	b.mu.RUnlock()
	b.attrProbes(t)
	b.mu.RLock()
	paths := make(map[[32]byte]pathsel.Route, len(b.peers))
	for k, p := range b.peers {
		paths[k] = *p.route.Load()
	}
	b.mu.RUnlock()
	b.attr.Store(t)

	b.smu.Lock()
	changed := !maps.EqualFunc(paths, b.paths, func(x, y pathsel.Route) bool { return x.Candidate == y.Candidate })
	b.paths = paths
	b.smu.Unlock()
	if changed {
		b.signal()
	}
}

// addAttr maps a to p; an address claimed by two peers becomes ambiguous
// (nil).
func addAttr(m map[netip.AddrPort]*peer, a netip.AddrPort, p *peer) {
	if q, ok := m[a]; ok && q != p {
		m[a] = nil
		return
	}
	m[a] = p
}

// relayOnly is the selector without probes (Config.Probe nil): every
// probe-capable peer goes by the relay (None without one), legacy peers
// are legacy.
type relayOnly struct {
	relay bool
	peers map[[32]byte]pathsel.Route
}

func (s relayOnly) SetPeers(ps []pathsel.Peer, now time.Time) {
	old := maps.Clone(s.peers)
	clear(s.peers)
	for _, p := range ps {
		r := pathsel.Route{Candidate: pathsel.Candidate{Kind: pathsel.Legacy}, Since: now}
		if p.Probe {
			r.Kind = pathsel.None
			if p.Relay {
				r.Kind = pathsel.Relay
			}
		}
		if o, ok := old[p.Key]; ok && o.Candidate == r.Candidate {
			r = o
		}
		s.peers[p.Key] = r
	}
}

func (relayOnly) Sent(pathsel.Ping, time.Time)                       {}
func (relayOnly) Pong([32]byte, netip.AddrPort, [12]byte, time.Time) {}
func (relayOnly) CallMe([32]byte, []netip.AddrPort, time.Time)       {}
func (relayOnly) PingFrom([32]byte, netip.AddrPort, time.Time)       {}
func (relayOnly) Traffic([32]byte, time.Time)                        {}
func (relayOnly) Due(time.Time) []pathsel.Ping                       { return nil }
func (relayOnly) NextWake() time.Time                                { return time.Time{} }
func (s relayOnly) Snapshot() map[[32]byte]pathsel.Route             { return maps.Clone(s.peers) }

var _ pathsel.Selector = relayOnly{}

func (s relayOnly) Best(k [32]byte) pathsel.Route {
	if r, ok := s.peers[k]; ok {
		return r
	}
	return pathsel.Route{Candidate: pathsel.Candidate{Kind: pathsel.None}}
}
