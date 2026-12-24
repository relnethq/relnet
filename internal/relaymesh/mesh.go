package relaymesh

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"relnet/internal/clock"
	"relnet/internal/relay"
)

// Link timing (real time, like every network timeout).
var (
	// PingEvery is how often a link sends PING (RTT, liveness).
	PingEvery = 5 * time.Second
	// DeadAfter without any frame from the peer closes the link.
	DeadAfter = 15 * time.Second
	// dialTimeout bounds the HTTP handshake of a link.
	dialTimeout = 5 * time.Second
	// redial bounds the backoff between dials to one peer.
	redialMin, redialMax = 100 * time.Millisecond, 5 * time.Second
)

// QueueLen is the FWD queue of a link (PROTOCOL-M6 §2.4): full = the
// packet is dropped and counted.
const QueueLen = 4096

// maxPending bounds the presence waiting on one link (coalesced per key,
// so it only grows with the number of distinct nodes): past it the link is
// closed and reopened with a snapshot, never a delta dropped [SP2].
var maxPending = 1 << 20

// extras is what the mesh uses of the real relay server beyond the frozen
// relay.Server (internal/relay/server.go, stream M): GONE back to the
// sender's connection and closing the loser of a key present on two
// instances. A Server without them (a fake) just skips both.
type extras interface {
	Gone(src, dst [32]byte, reason byte)
	Replace(key [32]byte, since time.Time) bool
}

// New returns this instance's Mesh: self is its instance ID, key the
// cluster key K (Key of the master key), srv its relay server (Deliver),
// hc the client links are dialed with (nil = default transport).
func New(self string, key []byte, srv relay.Server, hc *http.Client, clk clock.Clock, logf func(string, ...any)) Mesh {
	if clk == nil {
		clk = clock.Real()
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &mesh{
		self: self, key: key, srv: srv, hc: hc, clk: clk, logf: logf,
		deadAfter: DeadAfter,
		ctx:       ctx, cancel: cancel,
		local: map[[32]byte]localEntry{},
		where: map[[32]byte]remoteEntry{},
		peers: map[string]*peer{},
	}
	m.ex, _ = srv.(extras)
	return m
}

type mesh struct {
	self string
	key  []byte
	srv  relay.Server
	ex   extras
	hc   *http.Client
	clk  clock.Clock
	logf func(string, ...any)
	// deadAfter is DeadAfter when the mesh was made: its links never read
	// the package variable (a test may change it for the meshes it makes).
	deadAfter time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// mu guards everything below. Lock order: the relay server's lock →
	// mu → a link's pmu. Nothing calls into the relay server holding mu.
	mu     sync.RWMutex
	closed bool
	local  map[[32]byte]localEntry  // this instance's connections
	where  map[[32]byte]remoteEntry // the other instances' connections
	peers  map[string]*peer
}

type localEntry struct {
	id    relay.Identity
	since time.Time
}

type remoteEntry struct {
	l     *link
	net   int64
	since time.Time
}

// peer is another instance: its current link and the counters of its
// links (kept across reconnections).
type peer struct {
	id, url string
	wanted  bool               // in the last SetPeers
	stop    context.CancelFunc // the dialer (nil = not dialing)
	link    *link              // current link (nil = none)
	up      bool               // link != nil and HELLO received
	since   time.Time          // last change of up
	failing bool               // the last dial failed (logged once)

	sent, recv, dropped uint64 // under the mesh's mu or atomically via link
	rtt                 time.Duration
}

// newer: a claim (sa, ida) beats (sb, idb) — later since, then larger ID.
func newer(sa time.Time, ida string, sb time.Time, idb string) bool {
	return sa.After(sb) || (sa.Equal(sb) && ida > idb)
}

// ---- relay.Remote ----

// Forward sends pkt to the instance where dst is connected (FWD). false =
// nobody has it (the relay answers peer_gone{not_here}); a full queue
// drops the packet but still answers true (it was the right instance).
func (m *mesh) Forward(src relay.Identity, dst [32]byte, pkt []byte) bool {
	if len(pkt) > maxPayload-72 {
		return false
	}
	m.mu.RLock()
	e, ok := m.where[dst]
	m.mu.RUnlock()
	if !ok || e.net != src.NetPK {
		return false
	}
	f := make([]byte, frameHeader+72+len(pkt))
	f[0] = fFwd
	binary.BigEndian.PutUint16(f[1:], uint16(72+len(pkt)))
	binary.BigEndian.PutUint64(f[3:], uint64(src.NetPK))
	copy(f[11:], src.WGKey[:])
	copy(f[43:], dst[:])
	copy(f[75:], pkt)
	e.l.sendData(f)
	return true
}

// Connected is a node connecting to this instance's relay (called under
// the relay server's lock: it must not call the server back).
func (m *mesh) Connected(id relay.Identity, since time.Time) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.local[id.WGKey] = localEntry{id, since}
	e, remote := m.where[id.WGKey]
	lose := remote && newer(e.since, e.l.p.id, since, m.self)
	f := presFrame(fAdd, id.WGKey, id.NetPK, since)
	for _, p := range m.peers {
		if p.link != nil {
			p.link.presence(id.WGKey, f)
		}
	}
	m.mu.Unlock()
	if lose && m.ex != nil {
		// Another instance holds a newer connection of the node (clock
		// skew): ours goes. Not here: the server's lock is held.
		go m.ex.Replace(id.WGKey, since)
	}
}

// Disconnected is a node leaving this instance's relay.
func (m *mesh) Disconnected(id relay.Identity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	delete(m.local, id.WGKey)
	f := make([]byte, 0, frameHeader+32)
	f = append(f, fDel, 0, 32)
	f = append(f, id.WGKey[:]...)
	for _, p := range m.peers {
		if p.link != nil {
			p.link.presence(id.WGKey, f)
		}
	}
}

func presFrame(typ byte, k [32]byte, net int64, since time.Time) []byte {
	f := make([]byte, 0, frameHeader+48)
	f = append(f, typ, 0, 48)
	f = append(f, k[:]...)
	f = binary.BigEndian.AppendUint64(f, uint64(net))
	return binary.BigEndian.AppendUint64(f, uint64(since.UnixNano()))
}

// addRemote records that l's instance has key (SNAPSHOT, ADD). The same
// key on two instances: the newer claim wins; if a remote claim beats our
// own connection, ours is closed with CloseReplaced.
func (m *mesh) addRemote(l *link, key [32]byte, net int64, since time.Time) {
	m.mu.Lock()
	if l.dead {
		m.mu.Unlock()
		return
	}
	cur, ok := m.where[key]
	if ok && cur.l != l && !newer(since, l.p.id, cur.since, cur.l.p.id) {
		m.mu.Unlock()
		return
	}
	if ok {
		cur.l.nodes--
	}
	m.where[key] = remoteEntry{l, net, since}
	l.nodes++
	loc, here := m.local[key]
	lose := here && newer(since, l.p.id, loc.since, m.self)
	m.mu.Unlock()
	if lose && m.ex != nil {
		m.ex.Replace(key, loc.since)
	}
}

// delRemote forgets key on l's instance (DEL).
func (m *mesh) delRemote(l *link, key [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.where[key]; ok && cur.l == l {
		delete(m.where, key)
		l.nodes--
	}
}

// remoteOn reports whether l's instance announced src in network net.
func (m *mesh) remoteOn(l *link, src [32]byte, net int64) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.where[src]
	return ok && e.l == l && e.net == net
}

// ---- peers and links ----

// SetPeers replaces the other live instances: the lower ID dials, links to
// instances no longer listed are closed (their presence forgotten).
func (m *mesh) SetPeers(ps []Peer) {
	var drop []*link
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	want := map[string]string{}
	for _, p := range ps {
		if p.ID != "" && p.ID != m.self {
			want[p.ID] = p.URL
		}
	}
	for id, p := range m.peers {
		if _, ok := want[id]; ok {
			continue
		}
		p.wanted = false
		if p.stop != nil {
			p.stop()
			p.stop = nil
		}
		if p.link != nil {
			drop = append(drop, p.link)
		}
		delete(m.peers, id)
	}
	for id, url := range want {
		p := m.peers[id]
		if p == nil {
			p = &peer{id: id}
			m.peers[id] = p
		}
		p.wanted, p.url = true, url
		if m.self < id && p.stop == nil {
			ctx, stop := context.WithCancel(m.ctx)
			p.stop = stop
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				m.dialLoop(ctx, p)
			}()
		}
	}
	m.mu.Unlock()
	for _, l := range drop {
		l.close()
	}
}

// dialLoop keeps a link to p while ctx lasts (this instance has the lower
// ID): redial with backoff whenever there is none.
func (m *mesh) dialLoop(ctx context.Context, p *peer) {
	backoff := redialMin
	for ctx.Err() == nil {
		m.mu.RLock()
		l, url := p.link, p.url
		m.mu.RUnlock()
		if l != nil {
			select {
			case <-l.done:
			case <-ctx.Done():
				return
			}
			continue
		}
		rwc, br, err := m.dial(ctx, p.id, url)
		if err == nil {
			if m.start(p, rwc, br, true) != nil {
				backoff = redialMin
				continue
			}
			rwc.Close()
			return // closed or peer dropped
		}
		m.mu.Lock()
		if !p.failing && ctx.Err() == nil {
			m.logf("relay mesh: link %s → %s: %v (retrying)", m.self, p.id, err)
		}
		p.failing = true
		m.mu.Unlock()
		d := backoff/2 + time.Duration(randInt64(int64(backoff/2)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
		backoff = min(2*backoff, redialMax)
	}
}

// start runs a link with p over rwc (dialer: this side masks): it
// replaces p's previous link and queues HELLO and the snapshot of the
// local presence. nil if the mesh is closed or p is no longer a peer.
func (m *mesh) start(p *peer, rwc io.ReadWriteCloser, br *bufio.Reader, dialer bool) *link {
	l := newLink(m, p, rwc, br, dialer)
	m.mu.Lock()
	if m.closed || m.peers[p.id] != p {
		m.mu.Unlock()
		return nil
	}
	old := p.link
	p.link = l
	p.failing = false
	l.snap = m.snapshotLocked(l.gen)
	m.mu.Unlock()
	if old != nil {
		old.close()
	}
	l.run()
	return l
}

// snapshotLocked is the local presence as SNAPSHOT frames (m.mu held).
func (m *mesh) snapshotLocked(gen uint64) [][]byte {
	const per = (maxPayload - 10) / 48
	var out [][]byte
	var cur []byte
	part := 0
	flush := func() {
		binary.BigEndian.PutUint16(cur[1:], uint16(len(cur)-frameHeader))
		out = append(out, cur)
		cur = nil
		part++
	}
	n := 0
	for _, e := range m.local {
		if cur == nil {
			cur = []byte{fSnapshot, 0, 0}
			cur = binary.BigEndian.AppendUint64(cur, gen)
			cur = binary.BigEndian.AppendUint16(cur, uint16(part))
			n = 0
		}
		cur = append(cur, e.id.WGKey[:]...)
		cur = binary.BigEndian.AppendUint64(cur, uint64(e.id.NetPK))
		cur = binary.BigEndian.AppendUint64(cur, uint64(e.since.UnixNano()))
		if n++; n == per {
			flush()
		}
	}
	if cur != nil {
		flush()
	}
	return out
}

// peerFor is the peer of an accepted link (created if SetPeers has not
// listed it yet: the control already checked it is a live instance).
func (m *mesh) peerFor(id string) *peer {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.peers[id]
	if p == nil {
		p = &peer{id: id}
		m.peers[id] = p
	}
	return p
}

// Accept takes over GET /v1/cluster/relay from instance from (already
// authenticated by the control): 426 without a proper upgrade, else 101
// and the link replaces any other with from.
func (m *mesh) Accept(w http.ResponseWriter, r *http.Request, from string) {
	key, ok := UpgradeKey(r)
	if !ok {
		w.Header().Set("Upgrade", "websocket")
		writeProblem(w, http.StatusUpgradeRequired, "invalid_request", "upgrade required",
			"GET /v1/cluster/relay must be an HTTP/1.1 WebSocket upgrade (version 13) with subprotocol "+Subprotocol)
		return
	}
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed || from == "" || from == m.self {
		writeProblem(w, http.StatusServiceUnavailable, "relay_unavailable", "the relay mesh is shutting down", "")
		return
	}
	nc, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		m.logf("relay mesh: hijack: %v", err)
		writeProblem(w, http.StatusInternalServerError, "internal", "internal server error", "")
		return
	}
	_ = nc.SetDeadline(time.Time{})
	fmt.Fprintf(rw.Writer, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\n\r\n", acceptKey(key), Subprotocol)
	_ = nc.SetWriteDeadline(time.Now().Add(dialTimeout))
	if err := rw.Writer.Flush(); err != nil {
		nc.Close()
		return
	}
	_ = nc.SetWriteDeadline(time.Time{})
	if m.start(m.peerFor(from), nc, rw.Reader, false) == nil {
		nc.Close()
	}
}

// Stats has one entry per other instance (sorted by ID).
func (m *mesh) Stats() []LinkStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]LinkStats, 0, len(m.peers))
	for _, p := range m.peers {
		s := LinkStats{Peer: p.id, Up: p.up, Since: p.since, RTT: p.rtt,
			Sent: p.sent, Received: p.recv, Dropped: p.dropped}
		if l := p.link; l != nil {
			s.Sent += l.sent.Load()
			s.Received += l.recv.Load()
			s.Dropped += l.dropped.Load()
			if r := l.rtt.Load(); r > 0 {
				s.RTT = time.Duration(r)
			}
			s.Nodes = l.nodes
		}
		out = append(out, s)
	}
	sortStats(out)
	return out
}

// Close closes every link and stops dialing; the presence is forgotten.
func (m *mesh) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	var ls []*link
	for _, p := range m.peers {
		if p.link != nil {
			ls = append(ls, p.link)
		}
	}
	m.mu.Unlock()
	for _, l := range ls {
		l.close()
	}
	m.wg.Wait()
	return nil
}
