package pathbind

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/clock"
	"relnet/internal/pathsel"
)

// New returns the Bind. Its relay connection and probe loop start now and
// live until Shutdown; Open/Close only handle the UDP socket.
func New(c Config) (Bind, error) { return newBind(c, deps{}) }

// deps are test overrides; zero = the real behaviour.
type deps struct {
	self       *[32]byte     // own probe public key [Config.Probe.Public()]
	localEvery time.Duration // local address poll [localEvery]
}

var (
	errShutdown    = errors.New("pathbind: shut down")
	errUnknownPeer = errors.New("pathbind: no peer at this endpoint")
)

// peer is a peer of the last SetPeers.
type peer struct {
	key [32]byte
	vep *vEndpoint // nil for legacy peers (immutable: a peer that
	// gains or loses its probe key is replaced)
	info  atomic.Pointer[PeerInfo]
	route atomic.Pointer[pathsel.Route]
	dep   atomic.Pointer[directEP]
	// lastTraffic is the unix nanos of the last WireGuard packet with the
	// peer that was reported to the selector (see markTraffic).
	lastTraffic atomic.Int64
	initOut     atomic.Int64 // unix nanos of our last handshake initiation to it
	initIn      atomic.Int64 // unix nanos of its last initiation we accepted
	gone        atomic.Bool
}

type directEP struct {
	addr netip.AddrPort
	ep   conn.Endpoint
}

// attrTable attributes WireGuard packets received by UDP (PROTOCOL-M3 §2.4).
// A nil value marks an ambiguous address. Built by the loop, read lock-free.
type attrTable struct {
	confirmed map[netip.AddrPort]*peer
	reflexive map[netip.AddrPort]*peer
	legacy    map[netip.AddrPort]*peer
	// probeCand holds every candidate of a probe-capable peer: a packet
	// from one of them that is not confirmed may be that peer's, so it is
	// never handed to WireGuard with its real source.
	probeCand map[netip.AddrPort]bool
	// legacyPeers: some peer is legacy (otherwise every packet can only be
	// a probe peer's and unattributable ones are always dropped).
	legacyPeers bool
}

type bind struct {
	cfg    Config
	clk    clock.Clock
	logf   func(string, ...any)
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	std    *stdTransport // nil when cfg.Listen is set

	localEvery time.Duration // local address poll period

	self     [32]byte // own probe public key, for dropCrossed
	tieBreak bool

	mu      sync.RWMutex
	peers   map[[32]byte]*peer
	byIdx   map[uint64]*peer
	nextIdx uint64
	attr    atomic.Pointer[attrTable]

	omu      sync.Mutex // per-Open state
	tr       transport  // nil while closed
	openDone chan struct{}
	port     uint16
	shut     bool
	shutOnce sync.Once
	shutErr  error

	// relay (relay.go)
	relayIn chan relayPkt
	rmu     sync.Mutex // guards rconn and the startup queues
	rconn   relayConn
	queues  map[*peer][]queued

	// probe loop (loop.go)
	events  chan event
	wake    chan struct{}
	changes chan struct{}
	lp      loop

	// sessions maps the WireGuard indices we chose in handshakes with
	// probe-capable peers (sessions.go).
	sessions sessionTable

	smu   sync.Mutex // snapshot for Paths and Candidates
	paths map[[32]byte]pathsel.Route
	cands []netip.AddrPort
	stun  []netip.AddrPort // STUN servers (SetSTUN)

	stats counters

	// M6: Rebind asked the loop to forget the old network (rebind.go).
	rebindReq atomic.Bool
	rebinds   atomic.Uint64 // rebinds done by the loop (tests)
}

// counters (test and debug visibility).
type counters struct {
	dropUnattributed atomic.Uint64 // WG by UDP from a source no peer owns
	passUnknown      atomic.Uint64 // WG by UDP from an unknown source handed over with its real endpoint (legacy roaming)
	dropUnknown      atomic.Uint64 // not WG, STUN nor probe
	dropRelaySrc     atomic.Uint64 // relay packet from a key that is no probe peer
	dropQueue        atomic.Uint64 // relay receive or startup queue full, events full
	dropNoPath       atomic.Uint64 // no relay configured and no direct path
	dropCrossed      atomic.Uint64 // handshake initiations that crossed ours
	pings            atomic.Uint64 // probe pings sent
}

func newBind(c Config, d deps) (*bind, error) {
	if c.Clock == nil {
		c.Clock = clock.Real()
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &bind{
		cfg: c, clk: c.Clock, logf: c.Logf, ctx: ctx, cancel: cancel,
		peers: map[[32]byte]*peer{}, byIdx: map[uint64]*peer{},
		relayIn: make(chan relayPkt, relayInLen),
		queues:  map[*peer][]queued{},
		events:  make(chan event, eventsLen),
		wake:    make(chan struct{}, 1),
		changes: make(chan struct{}, 1),
		paths:   map[[32]byte]pathsel.Route{},
		stun:    normalize(c.STUN),
	}
	if c.Listen == nil {
		b.std = newStdTransport()
	}
	b.attr.Store(&attrTable{})
	switch {
	case d.self != nil:
		b.self = *d.self
	case c.Probe != nil:
		b.self = c.Probe.Public()
	}
	b.tieBreak = b.self != [32]byte{}
	b.localEvery = localEvery
	if d.localEvery > 0 {
		b.localEvery = d.localEvery
	}
	b.initLoop()
	if c.Relay != nil {
		b.wg.Add(1)
		go b.relayLoop()
	}
	b.wg.Add(1)
	go b.runLoop()
	return b, nil
}

// ---- virtual endpoints ----

// vEndpoint is a peer's virtual endpoint [fd52:4c4e:6574::<idx>]:1.
type vEndpoint struct {
	ap  netip.AddrPort
	idx uint64
}

func virtualAddr(idx uint64) netip.AddrPort {
	a := VirtualPrefix.Addr().As16()
	binary.BigEndian.PutUint64(a[8:], idx)
	return netip.AddrPortFrom(netip.AddrFrom16(a), 1)
}

// virtualIdx returns the idx of a virtual endpoint address.
func virtualIdx(ap netip.AddrPort) (uint64, bool) {
	a := ap.Addr()
	if !a.Is6() || a.Is4In6() || !VirtualPrefix.Contains(a) || ap.Port() != 1 {
		return 0, false
	}
	a16 := a.As16()
	if binary.BigEndian.Uint16(a16[6:8]) != 0 {
		return 0, false
	}
	idx := binary.BigEndian.Uint64(a16[8:])
	return idx, idx != 0
}

func (e *vEndpoint) ClearSrc()           {}
func (e *vEndpoint) SrcToString() string { return "" }
func (e *vEndpoint) DstToString() string { return e.ap.String() }
func (e *vEndpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e *vEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *vEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// ---- conn.Bind ----

func (b *bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.omu.Lock()
	defer b.omu.Unlock()
	if b.shut {
		return nil, 0, errShutdown
	}
	if b.tr != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	var tr transport = &pcTransport{listen: b.cfg.Listen}
	if b.std != nil {
		tr = b.std
	}
	fns, actual, err := tr.open(port)
	if err != nil {
		return nil, 0, err
	}
	done := make(chan struct{})
	b.tr, b.openDone, b.port = tr, done, actual
	out := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		out = append(out, b.wrapUDP(fn))
	}
	if b.cfg.Relay != nil {
		out = append(out, b.relayReceive(done))
	}
	b.poke()
	return out, actual, nil
}

func (b *bind) Close() error {
	b.omu.Lock()
	defer b.omu.Unlock()
	return b.closeLocked()
}

func (b *bind) closeLocked() error {
	if b.tr == nil {
		return nil
	}
	err := b.tr.close()
	close(b.openDone)
	b.tr, b.openDone = nil, nil
	return err
}

func (b *bind) SetMark(mark uint32) error {
	if b.std != nil {
		return b.std.setMark(mark)
	}
	return nil
}

func (b *bind) BatchSize() int {
	if b.std != nil {
		return b.std.batchSize()
	}
	return 1
}

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	if idx, ok := virtualIdx(ap); ok {
		return &vEndpoint{ap: ap, idx: idx}, nil
	}
	if VirtualPrefix.Contains(ap.Addr()) {
		return nil, fmt.Errorf("pathbind: bad virtual endpoint %s", s)
	}
	if b.std != nil {
		return b.std.parse(s)
	}
	return &realEndpoint{unmap(ap)}, nil
}

// transport returns the open socket (nil while closed).
func (b *bind) transport() transport {
	b.omu.Lock()
	defer b.omu.Unlock()
	return b.tr
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	v, ok := ep.(*vEndpoint)
	if !ok {
		// Legacy peer: its real endpoint, as with the default bind.
		tr := b.transport()
		if tr == nil {
			return net.ErrClosed
		}
		return tr.send(bufs, ep)
	}
	b.mu.RLock()
	p := b.byIdx[v.idx]
	b.mu.RUnlock()
	if p == nil {
		return errUnknownPeer
	}
	b.markTraffic(p)
	if bufs = b.outgoing(p, bufs); len(bufs) == 0 {
		return nil
	}
	b.sessions.note(bufs)
	r := p.route.Load()
	if r != nil && r.Kind == pathsel.Direct {
		return b.sendDirect(p, r.Addr, bufs)
	}
	return b.sendRelay(p, bufs)
}

func (b *bind) sendDirect(p *peer, addr netip.AddrPort, bufs [][]byte) error {
	tr := b.transport()
	if tr == nil {
		return net.ErrClosed
	}
	d := p.dep.Load()
	if d == nil || d.addr != addr {
		d = &directEP{addr: addr, ep: tr.endpoint(addr)}
		p.dep.Store(d)
	}
	return tr.send(bufs, d.ep)
}

// sendUDP sends one datagram (STUN, probe) to addr on the open socket.
func (b *bind) sendUDP(pkt []byte, addr netip.AddrPort) error {
	tr := b.transport()
	if tr == nil {
		return net.ErrClosed
	}
	return tr.send([][]byte{pkt}, tr.endpoint(addr))
}

// wrapUDP demultiplexes a socket's ReceiveFunc: WireGuard packets go up to
// wireguard-go with their attributed endpoint, STUN and probes go to the
// loop, the rest is dropped. Dropped slots get size 0 (ignored by callers).
func (b *bind) wrapUDP(fn conn.ReceiveFunc) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, err := fn(bufs, sizes, eps)
			if err != nil {
				return 0, err
			}
			kept := 0
			for i := range n {
				if sizes[i] == 0 {
					continue
				}
				pkt := bufs[i][:sizes[i]]
				switch classify(pkt) {
				case classWG:
					if ep := b.attribute(eps[i], pkt); ep != nil {
						eps[i] = ep
						kept++
						continue
					}
					b.stats.dropUnattributed.Add(1)
				case classProbe:
					b.post(event{kind: evProbeUDP, data: slices.Clone(pkt), addr: addrOf(eps[i])})
				case classSTUN:
					b.post(event{kind: evSTUN, data: slices.Clone(pkt), addr: addrOf(eps[i])})
				default:
					b.stats.dropUnknown.Add(1)
				}
				sizes[i] = 0
			}
			if kept > 0 {
				return n, nil
			}
		}
	}
}

// attribute returns the endpoint to report for a WireGuard packet received
// by UDP from ep (PROTOCOL-M3 §2.4), or nil to drop it. A probe peer's
// packets only ever get its virtual endpoint: by (1) confirmed direct path
// or (3) peer-reflexive address ((2), the relay, is relayReceive). A
// packet that cannot be a probe peer's (its source is no probe peer's
// candidate and, for messages that carry one, its receiver index is no
// session of ours with a probe peer) keeps its real source, as with the
// default bind: WireGuard matches it to a legacy peer cryptographically
// and roams that peer's endpoint as in M2 (a legacy peer behind a NAT
// that changed its port keeps working).
func (b *bind) attribute(ep conn.Endpoint, pkt []byte) conn.Endpoint {
	src := addrOf(ep)
	t := b.attr.Load()
	p, ok := t.confirmed[src]
	if !ok {
		p = t.reflexive[src]
	}
	if p != nil {
		if b.dropCrossed(p, pkt) {
			return nil
		}
		b.markTraffic(p)
		return p.vep
	}
	if ok {
		return nil // ambiguous confirmed path
	}
	if _, ok := t.legacy[src]; ok && !t.probeCand[src] {
		return ep // a legacy peer's candidate (ambiguous ones too: WireGuard decides)
	}
	if !t.legacyPeers || t.probeCand[src] || b.sessions.probePeer(pkt) {
		return nil
	}
	b.stats.passUnknown.Add(1)
	return ep
}

// ---- pathbind.Bind ----

// SetPeers replaces the peers. New probe-capable peers get the next virtual
// endpoint; a peer keeps its endpoint while it stays.
func (b *bind) SetPeers(ps []PeerInfo) {
	b.mu.Lock()
	keep := make(map[[32]byte]bool, len(ps))
	for _, pi := range ps {
		pi.Candidates = normalize(pi.Candidates)
		if pi.Probe != nil {
			k := *pi.Probe
			pi.Probe = &k
		}
		keep[pi.Key] = true
		p := b.peers[pi.Key]
		if p != nil && (p.vep == nil) != (pi.Probe == nil) {
			// Became legacy or probe-capable: a new peer for us.
			b.removePeerLocked(p)
			p = nil
		}
		if p == nil {
			p = &peer{key: pi.Key}
			r := pathsel.Route{Candidate: pathsel.Candidate{Kind: pathsel.Legacy}, Since: b.clk.Now()}
			if pi.Probe != nil {
				b.nextIdx++
				p.vep = &vEndpoint{ap: virtualAddr(b.nextIdx), idx: b.nextIdx}
				b.byIdx[b.nextIdx] = p
				r.Kind = pathsel.None
				if b.cfg.Relay != nil {
					r.Kind = pathsel.Relay
				}
			}
			p.route.Store(&r)
			b.peers[pi.Key] = p
		}
		p.info.Store(&pi)
	}
	for k, p := range b.peers {
		if !keep[k] {
			b.removePeerLocked(p)
		}
	}
	b.mu.Unlock()
	b.post(event{kind: evPeers})
}

func (b *bind) removePeerLocked(p *peer) {
	p.gone.Store(true)
	delete(b.peers, p.key)
	if p.vep != nil {
		delete(b.byIdx, p.vep.idx)
	}
	b.rmu.Lock()
	delete(b.queues, p)
	b.rmu.Unlock()
}

// normalize unmaps v4-in-v6 and drops invalid and duplicate addresses.
func normalize(in []netip.AddrPort) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(in))
	for _, ap := range in {
		ap = unmap(ap)
		if !ap.IsValid() || ap.Port() == 0 || slices.Contains(out, ap) {
			continue
		}
		out = append(out, ap)
	}
	return out
}

func (b *bind) VirtualEndpoint(key [32]byte) netip.AddrPort {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if p := b.peers[key]; p != nil && p.vep != nil {
		return p.vep.ap
	}
	return netip.AddrPort{}
}

func (b *bind) Paths() map[[32]byte]pathsel.Route {
	b.smu.Lock()
	defer b.smu.Unlock()
	out := make(map[[32]byte]pathsel.Route, len(b.paths))
	for k, v := range b.paths {
		out[k] = v
	}
	return out
}

func (b *bind) Candidates() []netip.AddrPort {
	b.smu.Lock()
	defer b.smu.Unlock()
	return slices.Clone(b.cands)
}

// SetSTUN replaces the STUN servers.
func (b *bind) SetSTUN(s []netip.AddrPort) {
	b.smu.Lock()
	b.stun = normalize(s)
	b.smu.Unlock()
	b.post(event{kind: evSTUNServers})
}

func (b *bind) Changes() <-chan struct{} { return b.changes }

func (b *bind) signal() {
	select {
	case b.changes <- struct{}{}:
	default:
	}
}

// Shutdown closes the socket, the relay connection and the probe loop.
// It is idempotent: the agent's teardown and tests may both call it.
func (b *bind) Shutdown() error {
	b.shutOnce.Do(func() { b.shutErr = b.shutdown() })
	return b.shutErr
}

func (b *bind) shutdown() error {
	b.omu.Lock()
	b.shut = true
	err := b.closeLocked()
	b.omu.Unlock()
	b.cancel()
	b.rmu.Lock()
	if b.rconn != nil {
		b.rconn.Close()
	}
	b.rmu.Unlock()
	b.wg.Wait()
	return err
}

// post hands an event to the loop without blocking (drop if full).
func (b *bind) post(e event) {
	select {
	case b.events <- e:
	default:
		b.stats.dropQueue.Add(1)
	}
}

// poke wakes the loop.
func (b *bind) poke() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// markTraffic notes WireGuard traffic with p; the selector learns about it
// at most once per trafficEvery (it paces pings faster while there is
// traffic).
func (b *bind) markTraffic(p *peer) {
	now := time.Now().UnixNano()
	last := p.lastTraffic.Load()
	if now-last < int64(trafficEvery) || !p.lastTraffic.CompareAndSwap(last, now) {
		return
	}
	b.post(event{kind: evTraffic, peer: p})
}

var _ Bind = (*bind)(nil)
