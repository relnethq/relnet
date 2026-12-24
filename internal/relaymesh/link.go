package relaymesh

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"relnet/internal/relay"
)

// Mesh frame types (PROTOCOL-M6 §2.3; type u8 + len u16 + payload, one per
// binary WebSocket message).
const (
	fHello    = 1 // gen(8) id
	fSnapshot = 2 // gen(8) part(2) [key(32) net(8) since(8)]...
	fAdd      = 3 // key(32) net(8) since(8)
	fDel      = 4 // key(32)
	fFwd      = 5 // net(8) src(32) dst(32) pkt
	fGone     = 6 // src(32) dst(32) reason(1)
	fPing     = 7 // 8 opaque bytes
	fPong     = 8 // the ping's 8 bytes
)

// goneEvery bounds GONE frames: one per (src, dst) and link in this
// period, like the relay's notices.
const goneEvery = relay.NoticeEvery

// maxGone bounds the GONE bookkeeping of a link.
const maxGone = 1024

// link is one WebSocket link with a peer instance. The reader applies
// presence and delivers FWD; the writer owns the socket's write side:
// HELLO and the snapshot first, then each round the pending presence
// (its own queue, never dropped) before control frames and FWD.
type link struct {
	m      *mesh
	p      *peer
	rwc    io.ReadWriteCloser
	br     *bufio.Reader
	dialer bool
	gen    uint64
	t0     time.Time // real time: PING payloads are offsets from it
	snap   [][]byte  // set by start before run

	out   chan []byte // FWD (drop-tail)
	ctl   chan []byte // PING, PONG, GONE (small, drop-tail)
	pmu   sync.Mutex
	pend  map[[32]byte][]byte // latest ADD/DEL per key
	order [][32]byte
	pwake chan struct{}

	done chan struct{}
	once sync.Once

	sent, recv, dropped atomic.Uint64
	rtt                 atomic.Int64
	last                atomic.Int64 // time.Since(t0) of the last frame read

	hello atomic.Bool // HELLO received (set under the mesh's mu)

	// Under the mesh's mu.
	dead  bool
	nodes int

	gone map[[64]byte]time.Time // reader only
}

func newLink(m *mesh, p *peer, rwc io.ReadWriteCloser, br *bufio.Reader, dialer bool) *link {
	return &link{m: m, p: p, rwc: rwc, br: br, dialer: dialer, gen: rand.Uint64(), t0: time.Now(),
		out: make(chan []byte, QueueLen), ctl: make(chan []byte, 64),
		pend: map[[32]byte][]byte{}, pwake: make(chan struct{}, 1),
		done: make(chan struct{}), gone: map[[64]byte]time.Time{}}
}

func (l *link) run() {
	go l.writeLoop()
	go l.readLoop()
	go l.keepalive()
}

// presence queues an ADD/DEL for key (m.mu held by the caller): coalesced
// per key, never dropped; past maxPending the link is closed (it reopens
// with a snapshot).
func (l *link) presence(key [32]byte, f []byte) {
	l.pmu.Lock()
	if _, ok := l.pend[key]; !ok {
		if len(l.order) >= maxPending {
			l.pmu.Unlock()
			go l.close()
			return
		}
		l.order = append(l.order, key)
	}
	l.pend[key] = f
	l.pmu.Unlock()
	select {
	case l.pwake <- struct{}{}:
	default:
	}
}

func (l *link) takePresence() [][]byte {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	if len(l.order) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(l.order))
	for _, k := range l.order {
		out = append(out, l.pend[k])
	}
	clear(l.pend)
	l.order = l.order[:0]
	return out
}

// sendData queues a FWD; a full queue (or a closed link) drops and counts.
func (l *link) sendData(f []byte) {
	select {
	case <-l.done:
		l.dropped.Add(1)
		return
	default:
	}
	select {
	case l.out <- f:
	default:
		l.dropped.Add(1)
	}
}

func (l *link) sendCtl(f []byte) {
	select {
	case l.ctl <- f:
	default:
	}
}

// close ends the link: the socket closes, and the peer's presence seen
// through it is forgotten.
func (l *link) close() {
	l.once.Do(func() {
		close(l.done)
		l.rwc.Close()
		m, p := l.m, l.p
		m.mu.Lock()
		l.dead = true
		for k, e := range m.where {
			if e.l == l {
				delete(m.where, k)
			}
		}
		l.nodes = 0
		p.sent += l.sent.Load()
		p.recv += l.recv.Load()
		p.dropped += l.dropped.Load()
		l.sent.Store(0)
		l.recv.Store(0)
		l.dropped.Store(0)
		wasUp := false
		if p.link == l {
			p.link = nil
			wasUp = p.up
			if p.up {
				p.up, p.since = false, m.clk.Now()
			}
		}
		closed := m.closed
		m.mu.Unlock()
		if wasUp && !closed {
			m.logf("relay mesh: link %s – %s down", m.self, p.id)
		}
	})
}

func (l *link) writeLoop() {
	defer l.close()
	nc, _ := l.rwc.(net.Conn)
	bw := bufio.NewWriterSize(l.rwc, 64<<10)
	ws := &wsWriter{bw: bw, mask: l.dialer}
	write := func(f []byte) {
		ws.write(opBinary, f)
		l.sent.Add(1)
	}
	flush := func() bool {
		if nc != nil {
			_ = nc.SetWriteDeadline(time.Now().Add(l.m.deadAfter))
		}
		return bw.Flush() == nil
	}
	h := []byte{fHello, 0, 0}
	h = binary.BigEndian.AppendUint64(h, l.gen)
	h = append(h, l.m.self...)
	binary.BigEndian.PutUint16(h[1:], uint16(len(h)-frameHeader))
	write(h)
	for _, f := range l.snap {
		write(f)
	}
	l.snap = nil
	if !flush() {
		return
	}
	for {
		var held []byte
		select {
		case <-l.done:
			return
		case <-l.pwake:
		case held = <-l.ctl:
		case held = <-l.out:
		}
		// Presence first: an ADD queued before a FWD from that node is
		// always written before it (the receiver checks FWD's source).
		for _, f := range l.takePresence() {
			write(f)
		}
		if held != nil {
			write(held)
		}
	drain:
		for range 256 {
			select {
			case f := <-l.ctl:
				write(f)
			case f := <-l.out:
				write(f)
			default:
				break drain
			}
		}
		if !flush() {
			return
		}
	}
}

// keepalive pings every PingEvery and closes a link silent for DeadAfter
// (the mesh's, taken when it was made).
func (l *link) keepalive() {
	t := time.NewTicker(PingEvery)
	defer t.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-t.C:
		}
		if time.Since(l.t0)-time.Duration(l.last.Load()) > l.m.deadAfter {
			l.m.logf("relay mesh: link %s – %s silent for %v; closing", l.m.self, l.p.id, l.m.deadAfter)
			l.close()
			return
		}
		f := []byte{fPing, 0, 8}
		f = binary.BigEndian.AppendUint64(f, uint64(time.Since(l.t0)))
		l.sendCtl(f)
	}
}

func (l *link) readLoop() {
	defer l.close()
	l.last.Store(int64(time.Since(l.t0)))
	buf := make([]byte, maxMessage)
	for {
		op, msg, err := readWS(l.br, !l.dialer, buf)
		if err != nil {
			if errors.Is(err, errProtocol) {
				l.m.logf("relay mesh: link %s – %s: %v", l.m.self, l.p.id, err)
			}
			return
		}
		l.last.Store(int64(time.Since(l.t0)))
		switch op {
		case opClose:
			return
		case opPing, opPong:
			continue
		}
		if err := l.handle(msg); err != nil {
			l.m.logf("relay mesh: link %s – %s: %v", l.m.self, l.p.id, err)
			return
		}
	}
}

func (l *link) handle(msg []byte) error {
	if len(msg) < frameHeader {
		return protoErr("short frame")
	}
	typ, p := msg[0], msg[frameHeader:]
	if n := int(binary.BigEndian.Uint16(msg[1:])); n != len(p) {
		return protoErr("frame len %d in a %d-byte message", n, len(msg))
	}
	l.recv.Add(1)
	m := l.m
	hello := l.hello.Load()
	if !hello && typ != fHello {
		return protoErr("frame type %d before HELLO", typ)
	}
	switch typ {
	case fHello:
		if hello || len(p) < 9 {
			return protoErr("bad HELLO")
		}
		if id := string(p[8:]); id != l.p.id {
			return protoErr("HELLO from %q on the link with %q", id, l.p.id)
		}
		m.mu.Lock()
		l.hello.Store(true)
		up := l.p.link == l && !l.dead
		if up {
			l.p.up, l.p.since = true, m.clk.Now()
		}
		m.mu.Unlock()
		if up {
			m.logf("relay mesh: link %s – %s up", m.self, l.p.id)
		}
	case fSnapshot:
		if len(p) < 10 || (len(p)-10)%48 != 0 {
			return protoErr("SNAPSHOT of %d bytes", len(p))
		}
		for e := p[10:]; len(e) > 0; e = e[48:] {
			l.add(e[:48])
		}
	case fAdd:
		if len(p) != 48 {
			return protoErr("ADD of %d bytes", len(p))
		}
		l.add(p)
	case fDel:
		if len(p) != 32 {
			return protoErr("DEL of %d bytes", len(p))
		}
		m.delRemote(l, [32]byte(p))
	case fFwd:
		if len(p) < 72 {
			return protoErr("FWD of %d bytes", len(p))
		}
		net := int64(binary.BigEndian.Uint64(p))
		src, dst := [32]byte(p[8:40]), [32]byte(p[40:72])
		// The source must be a node the peer announced in that network:
		// the peer's own presence vouches for it.
		if !m.remoteOn(l, src, net) {
			l.dropped.Add(1)
			return nil
		}
		// Deliver looks only at local connections: never forwarded again.
		if reason := m.srv.Deliver(relay.Identity{NetPK: net, WGKey: src}, dst, p[72:]); reason != 0 {
			l.dropped.Add(1)
			l.sendGone(src, dst, reason)
		}
	case fGone:
		if len(p) != 65 {
			return protoErr("GONE of %d bytes", len(p))
		}
		if m.ex != nil {
			m.ex.Gone([32]byte(p[:32]), [32]byte(p[32:64]), p[64])
		}
	case fPing:
		if len(p) != 8 {
			return protoErr("PING of %d bytes", len(p))
		}
		f := append([]byte{fPong, 0, 8}, p...)
		l.sendCtl(f)
	case fPong:
		if len(p) != 8 {
			return protoErr("PONG of %d bytes", len(p))
		}
		if rtt := time.Since(l.t0) - time.Duration(binary.BigEndian.Uint64(p)); rtt >= 0 {
			l.rtt.Store(int64(rtt))
		}
	default:
		return protoErr("frame type %d", typ)
	}
	return nil
}

func (l *link) add(e []byte) {
	l.m.addRemote(l, [32]byte(e[:32]), int64(binary.BigEndian.Uint64(e[32:40])),
		time.Unix(0, int64(binary.BigEndian.Uint64(e[40:48]))))
}

// sendGone answers a FWD that could not be delivered, at most once per
// (src, dst) every goneEvery.
func (l *link) sendGone(src, dst [32]byte, reason byte) {
	var k [64]byte
	copy(k[:], src[:])
	copy(k[32:], dst[:])
	now := time.Now()
	if t, ok := l.gone[k]; ok && now.Sub(t) < goneEvery {
		return
	}
	if len(l.gone) >= maxGone {
		for x, t := range l.gone {
			if now.Sub(t) >= goneEvery {
				delete(l.gone, x)
			}
		}
		if len(l.gone) >= maxGone {
			return
		}
	}
	l.gone[k] = now
	f := make([]byte, 0, frameHeader+65)
	f = append(f, fGone, 0, 65)
	f = append(f, src[:]...)
	f = append(f, dst[:]...)
	l.sendCtl(append(f, reason))
}

// ---- dialing ----

// errNotPrivate: an http:// cluster URL that does not lead to a private
// or loopback address (Q3: plain HTTP only inside the private network).
var errNotPrivate = errors.New("http:// cluster url to a non-private address (use https://)")

// privateAddr reports whether plain HTTP may go to a.
func privateAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate()
}

// dial opens a link to peer id at its cluster URL.
func (m *mesh) dial(ctx context.Context, id, base string) (io.ReadWriteCloser, *bufio.Reader, error) {
	if base == "" {
		return nil, nil, errors.New("the instance has no -cluster-url")
	}
	u, err := url.Parse(strings.TrimRight(base, "/") + "/v1/cluster/relay")
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, fmt.Errorf("cluster url %q is not an http(s) URL", base)
	}
	c := *m.hc
	c.Timeout = 0
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var t1 *http.Transport
	if tr, ok := c.Transport.(*http.Transport); ok {
		t1 = tr.Clone()
	} else if c.Transport == nil {
		t1 = http.DefaultTransport.(*http.Transport).Clone()
	}
	if t1 == nil {
		return nil, nil, errors.New("relay mesh: the HTTP client's transport cannot dial links")
	}
	t1.ForceAttemptHTTP2 = false
	t1.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if t1.TLSClientConfig != nil {
		t1.TLSClientConfig = t1.TLSClientConfig.Clone()
	} else {
		t1.TLSClientConfig = &tls.Config{}
	}
	t1.TLSClientConfig.NextProtos = []string{"http/1.1"}
	var protos http.Protocols
	protos.SetHTTP1(true)
	t1.Protocols = &protos
	t1.Proxy = nil // instance to instance, never through a client proxy
	if u.Scheme == "http" {
		d := &net.Dialer{Timeout: dialTimeout, Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !privateAddr(ap.Addr()) {
				return errNotPrivate
			}
			return nil
		}}
		t1.DialContext = d.DialContext
	}
	c.Transport = t1
	defer t1.CloseIdleConnections()

	var kb [16]byte
	binary.BigEndian.PutUint64(kb[:], rand.Uint64())
	binary.BigEndian.PutUint64(kb[8:], rand.Uint64())
	wsKey := base64.StdEncoding.EncodeToString(kb[:])
	hctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	// The link outlives the handshake's context.
	rctx, rcancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(hctx, rcancel)
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
	if err != nil {
		stop()
		rcancel()
		return nil, nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", wsKey)
	req.Header.Set("Sec-WebSocket-Protocol", Subprotocol)
	req.Header.Set("Authorization", Authorization(m.key, m.self, id, m.clk.Now()))
	resp, err := c.Do(req)
	if !stop() {
		if err == nil {
			resp.Body.Close()
		}
		rcancel()
		if err == nil {
			err = context.DeadlineExceeded
		}
		return nil, nil, err
	}
	if err != nil {
		rcancel()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		defer rcancel()
		var pr struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&pr)
		return nil, nil, fmt.Errorf("%s: %s %s", resp.Status, pr.Code, pr.Detail)
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(wsKey) ||
		!headerHas(resp.Header, "Sec-WebSocket-Protocol", Subprotocol) {
		resp.Body.Close()
		rcancel()
		return nil, nil, errors.New("bad upgrade response")
	}
	return &cancelRWC{rwc, rcancel}, bufio.NewReaderSize(rwc, 64<<10), nil
}

// cancelRWC releases the request's context with the connection.
type cancelRWC struct {
	io.ReadWriteCloser
	cancel context.CancelFunc
}

func (c *cancelRWC) Close() error {
	err := c.ReadWriteCloser.Close()
	c.cancel()
	return err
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

func randInt64(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return rand.Int64N(n)
}

func sortStats(s []LinkStats) {
	slices.SortFunc(s, func(a, b LinkStats) int { return strings.Compare(a.Peer, b.Peer) })
}
