package pathbind

import (
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"time"

	"relnet/internal/stun"
)

const (
	stunInterval = 25 * time.Second // STUN refresh (PROTOCOL-M3 §4)
	stunRetry    = 3 * time.Second  // while some server has not answered yet
	stunTxTTL    = 5 * time.Second  // how long a request waits for its answer
	localEvery   = 5 * time.Second  // local address poll (network change)
	// maxCandidates bounds Candidates (discovered_endpoints ≤ 8).
	maxCandidates = 8
)

// cgnat holds relnet's mesh addresses (and carrier-grade NAT): never a
// candidate.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// stunState is the loop's STUN and candidate state.
type stunState struct {
	next     time.Time                         // next round of requests
	pending  map[stun.TxID]stunTx              // requests awaiting an answer
	mapped   map[netip.AddrPort]netip.AddrPort // server → our mapping
	port     uint16                            // bound port of the last round
	local    []netip.Addr                      // usable local addresses
	nextPoll time.Time
	armed    bool // socket open and servers known: next is a deadline
	polled   bool
}

type stunTx struct {
	server netip.AddrPort
	at     time.Time
}

// lanCandidate reports whether a local address may be offered to peers:
// not loopback, link-local, multicast, unspecified, mesh/CGNAT or virtual.
func lanCandidate(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() &&
		!a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && !a.IsInterfaceLocalMulticast() &&
		!cgnat.Contains(a) && !VirtualPrefix.Contains(a)
}

// interfaceAddrs is the default LocalAddrs: addresses of the interfaces
// that are up and not loopback.
func interfaceAddrs() []netip.Addr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	return out
}

func (b *bind) localAddrs() []netip.Addr {
	if b.cfg.NoLAN {
		return nil
	}
	f := b.cfg.LocalAddrs
	if f == nil {
		f = interfaceAddrs
	}
	var out []netip.Addr
	for _, a := range f() {
		if a = a.Unmap(); lanCandidate(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

// stunStep polls the local addresses and sends STUN requests when due: every
// stunInterval, at once after a network change, a new port or new servers.
func (b *bind) stunStep(now time.Time) {
	s := &b.lp.stun
	if !now.Before(s.nextPoll) {
		s.nextPoll = now.Add(b.localEvery)
		if local := b.localAddrs(); !slices.Equal(local, s.local) {
			if s.polled {
				b.logf("network change: local addresses %v", local)
				clear(s.mapped) // mappings belong to the old network
				s.next = now
			}
			s.local = local
		}
		s.polled = true
	}
	b.omu.Lock()
	port, open := b.port, b.tr != nil
	b.omu.Unlock()
	if port != s.port {
		s.port = port
		clear(s.mapped)
		s.next = now
	}
	for id, tx := range s.pending {
		if now.Sub(tx.at) >= stunTxTTL {
			delete(s.pending, id)
		}
	}
	b.smu.Lock()
	servers := b.stun
	b.smu.Unlock()
	for srv := range s.mapped {
		if !slices.Contains(servers, srv) {
			delete(s.mapped, srv)
		}
	}
	s.armed = open && len(servers) > 0
	if !s.armed || now.Before(s.next) {
		return
	}
	s.next = now.Add(stunInterval)
	for _, srv := range servers {
		var id stun.TxID
		rand.Read(id[:])
		if err := b.sendUDP(stun.Request(id), srv); err != nil {
			continue
		}
		s.pending[id] = stunTx{server: srv, at: now}
		if _, ok := s.mapped[srv]; !ok {
			s.next = now.Add(stunRetry)
		}
	}
}

// stunResponse handles a STUN message from addr: an answer to one of our
// pending requests, from the server it was sent to.
func (b *bind) stunResponse(data []byte, from netip.AddrPort) {
	s := &b.lp.stun
	id, mapped, err := stun.ParseResponse(data)
	if err != nil {
		return
	}
	tx, ok := s.pending[id]
	if !ok || tx.server != from {
		return
	}
	delete(s.pending, id)
	s.mapped[tx.server] = unmap(mapped)
}

// stunMapped reports whether a is the address of one of our STUN mappings.
func (b *bind) stunMapped(a netip.Addr) bool {
	for _, m := range b.lp.stun.mapped {
		if m.Addr() == a {
			return true
		}
	}
	return false
}

// candidates are this node's endpoints to publish: STUN mappings, then
// confirmed reflexive addresses, then local addresses at the bound port.
func (b *bind) candidates() []netip.AddrPort {
	s := &b.lp.stun
	var out []netip.AddrPort
	add := func(ap netip.AddrPort) {
		if len(out) < maxCandidates && ap.IsValid() && ap.Port() != 0 && !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	srvs := make([]netip.AddrPort, 0, len(s.mapped))
	for srv := range s.mapped {
		srvs = append(srvs, srv)
	}
	slices.SortFunc(srvs, func(x, y netip.AddrPort) int { return x.Compare(y) })
	for _, srv := range srvs {
		add(s.mapped[srv])
	}
	for _, ap := range b.reflexiveCandidates() {
		add(ap)
	}
	if s.port != 0 {
		for _, a := range s.local {
			add(netip.AddrPortFrom(a, s.port))
		}
	}
	return out
}

// publishCandidates updates Candidates and signals Changes if they moved.
func (b *bind) publishCandidates() {
	c := b.candidates()
	b.smu.Lock()
	changed := !slices.Equal(c, b.cands)
	if changed {
		b.cands = c
	}
	b.smu.Unlock()
	if changed {
		b.signal()
		b.candidatesChanged(c)
	}
}
