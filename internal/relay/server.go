package relay

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/clock"
)

// Server defaults for zero Limits fields. Zero rates mean no limit.
const (
	DefaultQueueLen = 256
	DefaultIdle     = 2 * time.Minute
	// PingEvery is how often the server pings a connection (or Idle/4 if
	// that is shorter).
	PingEvery = 30 * time.Second
	// NoticeEvery bounds peer_gone notices: one per destination and
	// connection in this period.
	NoticeEvery = 5 * time.Second
)

// Network I/O timeouts (real time, like every network timeout).
const (
	writeTimeout = 10 * time.Second
	// closeGrace is how long a closing connection may take to write its
	// close frames before the socket is closed anyway.
	closeGrace = 500 * time.Millisecond
)

// maxNotices bounds the per-connection peer_gone bookkeeping.
const maxNotices = 1024

// NewServer returns the relay server. Every timer (rates, idle, pings,
// notices) uses clk: the control server passes clock.Real().
func NewServer(a Authorizer, l Limits, clk clock.Clock, logf func(string, ...any)) Server {
	return NewServerWith(a, l, clk, logf, Options{})
}

// NewServerWith is NewServer with the M6 options (o.Remote nil = M5).
func NewServerWith(a Authorizer, l Limits, clk clock.Clock, logf func(string, ...any), o Options) Server {
	if l.QueueLen <= 0 {
		l.QueueLen = DefaultQueueLen
	}
	if l.Idle <= 0 {
		l.Idle = DefaultIdle
	}
	if clk == nil {
		clk = clock.Real()
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &server{
		auth:   a,
		lim:    l,
		clk:    clk,
		logf:   logf,
		byKey:  map[[32]byte]*sconn{},
		all:    map[*sconn]struct{}{},
		remote: o.Remote,
	}
	s.ping = min(PingEvery, l.Idle/4)
	if l.MaxRate > 0 {
		s.global = newBucket(clk, l.MaxRate, l.MaxRate)
	}
	return s
}

type server struct {
	auth   Authorizer
	lim    Limits
	clk    clock.Clock
	logf   func(string, ...any)
	ping   time.Duration
	global *bucket // nil = unlimited
	remote Remote  // nil = M5 (no mesh)

	mu     sync.RWMutex
	closed bool
	byKey  map[[32]byte]*sconn // the registered connection of each node
	all    map[*sconn]struct{} // every connection being set up or served
	wg     sync.WaitGroup      // hijacked connections still being served

	packets, bytes, dropNotPeer, dropRate, dropQueue atomic.Uint64
}

func (s *server) Stats() Stats {
	s.mu.RLock()
	n := len(s.byKey)
	s.mu.RUnlock()
	return Stats{
		Conns:       n,
		Packets:     s.packets.Load(),
		Bytes:       s.bytes.Load(),
		DropNotPeer: s.dropNotPeer.Load(),
		DropRate:    s.dropRate.Load(),
		DropQueue:   s.dropQueue.Load(),
	}
}

func (s *server) Kick(keys ...[32]byte) {
	s.mu.RLock()
	var cs []*sconn
	for _, k := range keys {
		if c := s.byKey[k]; c != nil {
			cs = append(cs, c)
		}
	}
	s.mu.RUnlock()
	for _, c := range cs {
		c.closeWith(CloseRemoved)
	}
}

// Close refuses new connections, closes every connection (hijacked ones
// included: http.Server.Shutdown does not) and waits for them to end.
func (s *server) Close() error {
	s.mu.Lock()
	s.closed = true
	cs := make([]*sconn, 0, len(s.all))
	for c := range s.all {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.closeWith(CloseShutdown)
	}
	s.wg.Wait()
	return nil
}

// ServeHTTP is GET /v1/relay: authenticate (401, never 101, on a bad
// credential), check the WebSocket upgrade (426), then switch protocols
// and serve the connection until it ends.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := s.auth.Authenticate(r)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			writeProblem(w, http.StatusUnauthorized, "unauthorized", "missing or invalid credential", "")
		} else {
			s.logf("relay: authenticate: %v", err)
			writeProblem(w, http.StatusInternalServerError, "internal", "internal server error", "")
		}
		return
	}
	key, ok := upgradeKey(r)
	if !ok {
		w.Header().Set("Upgrade", "websocket")
		writeProblem(w, http.StatusUpgradeRequired, "invalid_request", "upgrade required",
			"GET /v1/relay must be an HTTP/1.1 WebSocket upgrade (version 13) with subprotocol "+Subprotocol)
		return
	}

	c := &sconn{
		s:    s,
		out:  make(chan []byte, s.lim.QueueLen),
		ctl:  make(chan []byte, 8),
		tick: make(chan struct{}, 1),
		done: make(chan struct{}),
		gone: map[[32]byte]time.Time{},
	}
	c.idp.Store(&id)
	if s.lim.RatePerNode > 0 {
		c.bucket = newBucket(s.clk, s.lim.RatePerNode, max(s.lim.Burst, s.lim.RatePerNode))
	}
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		writeProblem(w, http.StatusServiceUnavailable, "relay_disabled", "the relay is shutting down", "")
		return
	case s.lim.MaxConns > 0 && len(s.all) >= s.lim.MaxConns && s.byKey[id.WGKey] == nil:
		s.mu.Unlock()
		writeProblem(w, http.StatusServiceUnavailable, "relay_full", "the relay is at its connection limit", "")
		return
	}
	s.all[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer s.forget(c)

	nc, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.logf("relay: hijack: %v", err)
		writeProblem(w, http.StatusInternalServerError, "internal", "internal server error", "")
		return
	}
	c.setConn(nc)
	defer nc.Close()
	_ = nc.SetDeadline(time.Time{})
	c.br = rw.Reader
	c.bw = bufio.NewWriterSize(nc, 32<<10)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.ctx = ctx
	// Peers before registering: never forward to or from c without its
	// authorization set (Changed first, so no change is missed). Register
	// before the 101: once Dial returns, the node is reachable.
	c.changed = s.auth.Changed(id.NetPK)
	if !c.refreshPeers() {
		c.closeWith(CloseDenied)
	} else {
		s.register(c)
	}
	fmt.Fprintf(c.bw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\n\r\n", acceptKey(key), Subprotocol)
	_ = nc.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := c.bw.Flush(); err != nil {
		c.closeWith(0)
		return
	}
	c.last.Store(s.clk.Now().UnixNano())

	wdone := make(chan struct{})
	go func() {
		defer close(wdone)
		c.writeLoop()
	}()
	c.readLoop()
	c.closeWith(0)
	<-wdone
}

// register makes c the connection of its node, replacing an older one.
// The presence (Remote.Connected) is reported under s.mu, so the Remote
// sees Connected and Disconnected of one key in the order they happened.
func (s *server) register(c *sconn) {
	s.mu.Lock()
	old := s.byKey[c.ident().WGKey]
	s.byKey[c.ident().WGKey] = c
	c.since = s.clk.Now()
	if s.remote != nil {
		s.remote.Connected(c.ident(), c.since)
	}
	s.mu.Unlock()
	if old != nil {
		old.closeWith(CloseReplaced)
	}
}

// forget drops c from the registry.
func (s *server) forget(c *sconn) {
	s.mu.Lock()
	delete(s.all, c)
	if s.byKey[c.ident().WGKey] == c {
		delete(s.byKey, c.ident().WGKey)
		if s.remote != nil {
			s.remote.Disconnected(c.ident())
		}
	}
	s.mu.Unlock()
}

func (s *server) lookup(k [32]byte) *sconn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byKey[k]
}

// upgradeKey checks the WebSocket upgrade request and returns its key.
func upgradeKey(r *http.Request) (string, bool) {
	if r.ProtoMajor != 1 || r.Method != http.MethodGet ||
		!headerHas(r.Header, "Connection", "upgrade") || !headerHas(r.Header, "Upgrade", "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" || !headerHas(r.Header, "Sec-WebSocket-Protocol", Subprotocol) {
		return "", false
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if b, err := base64.StdEncoding.DecodeString(key); err != nil || len(b) != 16 {
		return "", false
	}
	return key, true
}

// headerHas reports whether the comma-separated header name lists token
// (case-insensitive).
func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// writeProblem writes an RFC 9457 problem like the control API does.
func writeProblem(w http.ResponseWriter, status int, code, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
		Code   string `json:"code"`
		Title  string `json:"title"`
		Detail string `json:"detail,omitempty"`
	}{"urn:relnet:error:" + code, status, code, title, detail})
}

// sconn is one node's relay connection on the server. The ServeHTTP
// goroutine reads (readLoop) and forwards; writeLoop owns the socket's
// write side, the authorization refresh and the ping/idle timer.
type sconn struct {
	s   *server
	idp atomic.Pointer[Identity] // who it is; Rekey (M8 SP5) changes WGKey

	mu sync.Mutex
	nc net.Conn // nil until hijacked

	br  *bufio.Reader
	bw  *bufio.Writer
	ctx context.Context // canceled when the connection ends

	out  chan []byte   // relnet frames to send (drop-tail)
	ctl  chan []byte   // WebSocket control frames (pong), small
	tick chan struct{} // ping/idle timer fired

	changed <-chan struct{}                   // writeLoop only
	peers   atomic.Pointer[map[[32]byte]bool] // nil = deny everything
	bucket  *bucket                           // nil = unlimited
	last    atomic.Int64                      // clk UnixNano of the last frame read

	since time.Time // when it was registered (presence, Replace); set under s.mu

	goneMu sync.Mutex
	gone   map[[32]byte]time.Time // last peer_gone per destination (readLoop, Gone)

	once   sync.Once
	done   chan struct{}
	reason byte // close reason (0 = none: the peer went away); set before done closes
}

func (c *sconn) setConn(nc net.Conn) {
	c.mu.Lock()
	c.nc = nc
	c.mu.Unlock()
	select {
	case <-c.done: // closed while hijacking
		c.closeSocketSoon()
	default:
	}
}

// closeWith ends the connection: writeLoop sends close{reason} (if reason
// is not 0) and a WebSocket close, then closes the socket; the socket is
// closed after closeGrace in any case.
func (c *sconn) closeWith(reason byte) {
	c.once.Do(func() {
		c.reason = reason
		close(c.done)
		c.closeSocketSoon()
	})
}

func (c *sconn) closeSocketSoon() {
	time.AfterFunc(closeGrace, func() {
		c.mu.Lock()
		nc := c.nc
		c.mu.Unlock()
		if nc != nil {
			nc.Close()
		}
	})
}

// refreshPeers reloads the authorization set; false if it cannot be had.
func (c *sconn) refreshPeers() bool {
	for {
		id := c.ident()
		cur, p, err := c.s.peersOf(c.ctx, id)
		if err != nil && c.ident() != id {
			continue // M8 SP5: rekeyed meanwhile (a refresh across the rotation's commit): ask for the new key
		}
		if err != nil {
			c.peers.Store(nil)
			c.s.logf("relay: peers of node %s: %v (closing)", id.NodeID, err)
			return false
		}
		if cur != id.WGKey && !c.s.rekeyConn(c, id, cur) {
			continue // Rekey came first: ask for the key it set
		}
		c.peers.Store(&p)
		return true
	}
}

func (c *sconn) sees(k [32]byte) bool {
	p := c.peers.Load()
	return p != nil && (*p)[k]
}

func (c *sconn) readLoop() {
	buf := make([]byte, maxMessage)
	for {
		op, m, err := readWS(c.br, true, buf)
		if err != nil {
			if errors.Is(err, errProtocol) {
				c.s.logf("relay: node %s: %v", c.ident().NodeID, err)
			}
			return
		}
		select {
		case <-c.done:
			return
		default:
		}
		c.last.Store(c.s.clk.Now().UnixNano())
		switch op {
		case opPing:
			select {
			case c.ctl <- appendWS(nil, opPong, m, false):
			default:
			}
			continue
		case opPong:
			continue
		case opClose:
			return
		}
		typ, p, err := parseFrame(m)
		if err == nil {
			err = c.handle(typ, p)
		}
		if err != nil {
			c.s.logf("relay: node %s: %v", c.ident().NodeID, err)
			return
		}
	}
}

func (c *sconn) handle(typ byte, p []byte) error {
	switch typ {
	case FrameSend:
		if len(p) < 32 {
			return protoErr("send of %d bytes", len(p))
		}
		c.forward([32]byte(p[:32]), p[32:])
	case FramePing:
		if len(p) != 8 {
			return protoErr("ping of %d bytes", len(p))
		}
		c.queue(appendFrame(nil, FramePong, p))
	case FramePong:
		if len(p) != 8 {
			return protoErr("pong of %d bytes", len(p))
		}
	default:
		return protoErr("frame type %d from a client", typ)
	}
	return nil
}

// forward relays pkt from c to dst if both see each other (same network),
// dst is connected and the rate limits allow it; otherwise it is dropped.
func (c *sconn) forward(dst [32]byte, pkt []byte) {
	s := c.s
	me := c.ident() // once: Rekey may change it meanwhile
	if !c.sees(dst) {
		s.dropNotPeer.Add(1)
		c.notice(dst, GoneDenied)
		return
	}
	d := s.lookup(dst)
	if d == nil {
		// M6: another instance may have dst (relay mesh). Limits apply
		// here, at the instance of entry.
		if s.remote != nil {
			n := len(pkt)
			if !c.bucket.allow(n) || !s.global.allow(n) {
				s.dropRate.Add(1)
				return
			}
			if s.remote.Forward(me, dst, pkt) {
				s.packets.Add(1)
				s.bytes.Add(uint64(n))
				return
			}
		}
		c.notice(dst, GoneNotHere)
		return
	}
	if d.ident().NetPK != me.NetPK || !d.sees(me.WGKey) {
		s.dropNotPeer.Add(1)
		c.notice(dst, GoneDenied)
		return
	}
	n := len(pkt)
	if !c.bucket.allow(n) || !s.global.allow(n) {
		s.dropRate.Add(1)
		return
	}
	f := appendFrame(make([]byte, 0, frameHeader+32+n), FrameRecv, me.WGKey[:], pkt)
	select {
	case d.out <- f:
		s.packets.Add(1)
		s.bytes.Add(uint64(n))
	default:
		s.dropQueue.Add(1)
	}
}

// Deliver is a packet from another instance (relay mesh): dst must be
// connected here, in src's network, and see src with this instance's own
// authorization cache (the second authorization: the instance of entry
// checked src's side). It is never forwarded again: only local
// connections are looked at. Rates were charged at the instance of entry
// (limits are per instance, Q28); here only dst's queue bounds it.
func (s *server) Deliver(src Identity, dst [32]byte, pkt []byte) byte {
	if len(pkt) > MaxPayload-32 {
		return GoneNotHere
	}
	d := s.lookup(dst)
	if d == nil {
		return GoneNotHere
	}
	if d.ident().NetPK != src.NetPK || !d.sees(src.WGKey) || src.WGKey == dst {
		s.dropNotPeer.Add(1)
		return GoneDenied
	}
	n := len(pkt)
	f := appendFrame(make([]byte, 0, frameHeader+32+n), FrameRecv, src.WGKey[:], pkt)
	select {
	case d.out <- f:
		s.packets.Add(1)
		s.bytes.Add(uint64(n))
	default:
		s.dropQueue.Add(1)
	}
	return 0
}

// Gone (M6, relay mesh) is a GONE from the instance that should have
// delivered a packet of src to dst: src's connection here gets
// peer_gone{dst, reason}, limited like every notice. Unknown reasons and
// a src not connected here are ignored.
func (s *server) Gone(src, dst [32]byte, reason byte) {
	if reason != GoneNotHere && reason != GoneDenied {
		return
	}
	if c := s.lookup(src); c != nil {
		c.notice(dst, reason)
	}
}

// Replace (M6, relay mesh) closes the connection of key with
// CloseReplaced if it is still the one registered at since (a newer
// connection of the node on another instance won: one connection per node
// in the cluster). false = no such connection (already gone or replaced).
func (s *server) Replace(key [32]byte, since time.Time) bool {
	s.mu.RLock()
	c := s.byKey[key]
	s.mu.RUnlock()
	if c == nil || !c.since.Equal(since) {
		return false
	}
	c.closeWith(CloseReplaced)
	return true
}

// CloseAll (M6, relay mesh) closes every connection with reason but keeps
// serving new ones (unlike Close): an instance that falls back to the
// leader mode sends its agents to the leader this way (CloseShutdown).
func (s *server) CloseAll(reason byte) {
	s.mu.RLock()
	cs := make([]*sconn, 0, len(s.all))
	for c := range s.all {
		cs = append(cs, c)
	}
	s.mu.RUnlock()
	for _, c := range cs {
		c.closeWith(reason)
	}
}

// notice sends peer_gone{dst, reason}, at most once per destination every
// NoticeEvery.
func (c *sconn) notice(dst [32]byte, reason byte) {
	c.goneMu.Lock()
	defer c.goneMu.Unlock()
	now := c.s.clk.Now()
	if t, ok := c.gone[dst]; ok && now.Sub(t) < NoticeEvery {
		return
	}
	if len(c.gone) >= maxNotices {
		for k, t := range c.gone {
			if now.Sub(t) >= NoticeEvery {
				delete(c.gone, k)
			}
		}
		if len(c.gone) >= maxNotices {
			return
		}
	}
	c.gone[dst] = now
	c.queue(appendFrame(nil, FramePeerGone, dst[:], []byte{reason}))
}

// queue adds a frame for c's client, dropping it if the queue is full.
func (c *sconn) queue(f []byte) {
	select {
	case c.out <- f:
	default:
		c.s.dropQueue.Add(1)
	}
}

func (c *sconn) writeLoop() {
	defer c.finish()
	s := c.s
	nextPing := s.clk.Now().Add(s.ping)
	stop := c.arm(nextPing)
	defer func() { stop() }()
	for {
		select {
		case <-c.done:
			return
		case <-c.changed:
			c.changed = s.auth.Changed(c.ident().NetPK)
			if !c.refreshPeers() {
				c.closeWith(CloseDenied)
				return
			}
			continue
		case <-c.tick:
			now := s.clk.Now()
			last := time.Unix(0, c.last.Load())
			if now.Sub(last) >= s.lim.Idle {
				c.closeWith(CloseIdle)
				return
			}
			if !now.Before(nextPing) {
				var b [8]byte
				_, _ = rand.Read(b[:])
				c.queue(appendFrame(nil, FramePing, b[:]))
				nextPing = now.Add(s.ping)
			}
			stop()
			wake := last.Add(s.lim.Idle)
			if nextPing.Before(wake) {
				wake = nextPing
			}
			stop = c.arm(wake)
			continue
		case m := <-c.ctl:
			c.bw.Write(m)
		case f := <-c.out:
			c.bw.Write(appendWS(nil, opBinary, f, false))
		}
		// Batch what is already queued, then flush.
	drain:
		for range 64 {
			select {
			case m := <-c.ctl:
				c.bw.Write(m)
			case f := <-c.out:
				c.bw.Write(appendWS(nil, opBinary, f, false))
			default:
				break drain
			}
		}
		_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
		if err := c.bw.Flush(); err != nil {
			c.closeWith(0)
			return
		}
	}
}

// arm fires c.tick at t.
func (c *sconn) arm(t time.Time) (stop func() bool) {
	return c.s.clk.AfterFunc(t.Sub(c.s.clk.Now()), func() {
		select {
		case c.tick <- struct{}{}:
		default:
		}
	})
}

// finish writes the close frames (best effort) and closes the socket.
func (c *sconn) finish() {
	_ = c.nc.SetWriteDeadline(time.Now().Add(closeGrace))
	if c.reason != 0 {
		c.bw.Write(appendWS(nil, opBinary, appendFrame(nil, FrameClose, []byte{c.reason}), false))
	}
	c.bw.Write(appendWS(nil, opClose, closePayload(false), false))
	_ = c.bw.Flush()
	c.nc.Close()
}

// bucket is a token bucket of bytes.
type bucket struct {
	clk         clock.Clock
	mu          sync.Mutex
	rate, burst float64
	tokens      float64
	last        time.Time
}

func newBucket(clk clock.Clock, rate, burst int) *bucket {
	return &bucket{clk: clk, rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: clk.Now()}
}

// allow takes n tokens if there are enough; a nil bucket allows anything.
func (b *bucket) allow(n int) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clk.Now()
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(b.burst, b.tokens+d.Seconds()*b.rate)
		b.last = now
	}
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}
