package pathbind

import (
	"crypto/rand"
	"maps"
	"net/netip"
	"slices"
	"time"

	"relnet/internal/pathsel"
	"relnet/internal/probe"
)

const (
	sentTTL      = 10 * time.Second // our pings awaiting a pong
	confirmTTL   = time.Minute      // a pong confirms a path for attribution this long
	reflexiveTTL = time.Minute      // an authenticated ping makes its source attributable this long
	observedTTL  = 2 * time.Minute  // a publishable observed address (pong) lives this long
)

// probeState is the loop's probe state (only when probes are enabled).
type probeState struct {
	box       probe.Box
	byProbe   map[[32]byte]*peer
	sent      map[[12]byte]sentPing
	confirmed map[[32]byte]map[netip.AddrPort]time.Time // peer → pong-confirmed addresses
	reflexive map[[32]byte]map[netip.AddrPort]time.Time // peer → sources of its authenticated pings
	observed  map[netip.AddrPort]time.Time              // our addresses as peers saw them (IP = STUN mapping)
	known     map[[32]byte]bool                         // peers already sent a call-me
}

type sentPing struct {
	peer [32]byte
	to   netip.AddrPort
	at   time.Time
}

// initProbes enables probes when the Bind has a probe key (Config.Probe);
// otherwise every probe-capable peer stays on the relay (relayOnly).
func (b *bind) initProbes() {
	if b.cfg.Probe == nil {
		return
	}
	box := probe.NewBox(b.cfg.Probe)
	if box == nil {
		return
	}
	sel := pathsel.New(b.cfg.Path)
	if sel == nil {
		b.logf("pathbind: no path selector; relay only")
		return
	}
	b.lp.sel = sel
	b.lp.pr = &probeState{
		box: box, byProbe: map[[32]byte]*peer{}, sent: map[[12]byte]sentPing{},
		confirmed: map[[32]byte]map[netip.AddrPort]time.Time{},
		reflexive: map[[32]byte]map[netip.AddrPort]time.Time{},
		observed:  map[netip.AddrPort]time.Time{}, known: map[[32]byte]bool{},
	}
}

// probePeers follows SetPeers: probe keys for Open, per-peer state of
// removed peers dropped, a call-me to new peers.
func (b *bind) probePeers() {
	pr := b.lp.pr
	if pr == nil {
		return
	}
	b.mu.RLock()
	clear(pr.byProbe)
	keys := make([][32]byte, 0, len(b.peers))
	var fresh []*peer
	present := map[[32]byte]bool{}
	for k, p := range b.peers {
		pi := p.info.Load()
		if pi.Probe == nil {
			continue
		}
		present[k] = true
		pr.byProbe[*pi.Probe] = p
		keys = append(keys, *pi.Probe)
		if !pr.known[k] {
			fresh = append(fresh, p)
		}
	}
	b.mu.RUnlock()
	pr.box.SetPeers(keys)
	for _, m := range []map[[32]byte]map[netip.AddrPort]time.Time{pr.confirmed, pr.reflexive} {
		maps.DeleteFunc(m, func(k [32]byte, _ map[netip.AddrPort]time.Time) bool { return !present[k] })
	}
	maps.DeleteFunc(pr.known, func(k [32]byte, _ bool) bool { return !present[k] })
	maps.DeleteFunc(pr.sent, func(_ [12]byte, s sentPing) bool { return !present[s.peer] })
	b.smu.Lock()
	cands := b.cands
	b.smu.Unlock()
	for _, p := range fresh {
		pr.known[p.key] = true
		b.callMe(p, cands)
	}
}

// probeStep sends the pings that are due and expires old state.
func (b *bind) probeStep(now time.Time) {
	pr := b.lp.pr
	if pr == nil {
		return
	}
	for _, ping := range b.lp.sel.Due(now) {
		p := b.peerByKey(ping.Peer)
		if p == nil {
			continue
		}
		pi := p.info.Load()
		if pi.Probe == nil {
			continue
		}
		pkt, err := pr.box.Seal(*pi.Probe, probe.Msg{Kind: probe.Ping, TxID: ping.TxID})
		if err != nil {
			continue
		}
		to := unmap(ping.To)
		_ = b.sendUDP(pkt, to) // lost like any datagram if the socket is closed
		b.lp.sel.Sent(ping, now)
		pr.sent[ping.TxID] = sentPing{peer: ping.Peer, to: to, at: now}
		b.stats.pings.Add(1)
	}
	maps.DeleteFunc(pr.sent, func(_ [12]byte, s sentPing) bool { return now.Sub(s.at) >= sentTTL })
	expire(pr.confirmed, now, confirmTTL)
	expire(pr.reflexive, now, reflexiveTTL)
	maps.DeleteFunc(pr.observed, func(_ netip.AddrPort, t time.Time) bool { return now.Sub(t) >= observedTTL })
}

func expire(m map[[32]byte]map[netip.AddrPort]time.Time, now time.Time, ttl time.Duration) {
	for _, addrs := range m {
		maps.DeleteFunc(addrs, func(_ netip.AddrPort, t time.Time) bool { return now.Sub(t) >= ttl })
	}
}

func (b *bind) peerByKey(k [32]byte) *peer {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.peers[k]
}

// probeUDP handles a probe that arrived by UDP from addr.
func (b *bind) probeUDP(data []byte, addr netip.AddrPort, now time.Time) {
	pr := b.lp.pr
	if pr == nil {
		return
	}
	from, m, err := pr.box.Open(data)
	if err != nil {
		return
	}
	p := pr.byProbe[from]
	if p == nil || p.gone.Load() {
		return
	}
	switch m.Kind {
	case probe.Ping:
		// Answer on the path it came by; its source is now attributable.
		if pkt, err := pr.box.Seal(from, probe.Msg{Kind: probe.Pong, TxID: m.TxID, Observed: addr}); err == nil {
			_ = b.sendUDP(pkt, addr)
		}
		known := slices.Contains(p.info.Load().Candidates, addr)
		if r := pr.reflexive[p.key]; r != nil {
			_, seen := r[addr]
			known = known || seen
		} else {
			pr.reflexive[p.key] = map[netip.AddrPort]time.Time{}
		}
		pr.reflexive[p.key][addr] = now
		if !known {
			b.lp.sel.PingFrom(p.key, addr, now)
		}
	case probe.Pong:
		if s, ok := pr.sent[m.TxID]; ok && s.peer == p.key && s.to == addr {
			delete(pr.sent, m.TxID)
			if pr.confirmed[p.key] == nil {
				pr.confirmed[p.key] = map[netip.AddrPort]time.Time{}
			}
			pr.confirmed[p.key][addr] = now
			// What the peer saw is only a local hint: publishable only
			// when its IP is that of our STUN mapping (PROTOCOL-M3 §2.3).
			if o := unmap(m.Observed); o.IsValid() && b.stunMapped(o.Addr()) {
				pr.observed[o] = now
			}
		}
		b.lp.sel.Pong(p.key, addr, m.TxID, now)
	}
}

// probeRelay handles a probe that the relay delivered from peer p.
func (b *bind) probeRelay(data []byte, p *peer, now time.Time) {
	pr := b.lp.pr
	if pr == nil || p.gone.Load() {
		return
	}
	from, m, err := pr.box.Open(data)
	pi := p.info.Load()
	if err != nil || pi.Probe == nil || from != *pi.Probe || m.Kind != probe.CallMe {
		return
	}
	// Only IPs the control already lists for this peer (anti-reflection).
	var cands []netip.AddrPort
	for _, c := range m.Candidates {
		c = unmap(c)
		if c.IsValid() && c.Port() != 0 && slices.ContainsFunc(pi.Candidates, func(k netip.AddrPort) bool { return k.Addr() == c.Addr() }) {
			cands = append(cands, c)
		}
	}
	if len(cands) > 0 {
		b.lp.sel.CallMe(p.key, cands, now)
	}
}

// callMe asks p, through the relay, to probe us now at cands.
func (b *bind) callMe(p *peer, cands []netip.AddrPort) {
	pi := p.info.Load()
	if b.cfg.Relay == nil || pi.Probe == nil || len(cands) == 0 {
		return
	}
	if len(cands) > probe.MaxCandidates {
		cands = cands[:probe.MaxCandidates]
	}
	var id [12]byte
	rand.Read(id[:])
	pkt, err := b.lp.pr.box.Seal(*pi.Probe, probe.Msg{Kind: probe.CallMe, TxID: id, Candidates: cands})
	if err == nil {
		b.sendRelayProbe(p.key, pkt)
	}
}

// candidatesChanged sends a call-me with the new candidates to every
// probe-capable peer, so they probe us while we probe them.
func (b *bind) candidatesChanged(c []netip.AddrPort) {
	if b.lp.pr == nil {
		return
	}
	b.mu.RLock()
	ps := slices.Collect(maps.Values(b.peers))
	b.mu.RUnlock()
	for _, p := range ps {
		if p.vep != nil {
			b.callMe(p, c)
		}
	}
}

// reflexiveCandidates are the publishable addresses peers saw us at.
func (b *bind) reflexiveCandidates() []netip.AddrPort {
	if b.lp.pr == nil {
		return nil
	}
	out := slices.Collect(maps.Keys(b.lp.pr.observed))
	slices.SortFunc(out, func(x, y netip.AddrPort) int { return x.Compare(y) })
	return out
}

// attrProbes adds the pong-confirmed and peer-reflexive addresses to t.
func (b *bind) attrProbes(t *attrTable) {
	pr := b.lp.pr
	if pr == nil {
		return
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for k, addrs := range pr.confirmed {
		if p := b.peers[k]; p != nil {
			for a := range addrs {
				addAttr(t.confirmed, a, p)
			}
		}
	}
	for k, addrs := range pr.reflexive {
		if p := b.peers[k]; p != nil {
			for a := range addrs {
				addAttr(t.reflexive, a, p)
			}
		}
	}
}
