// Package netsim is an in-process UDP internet with NAT routers that follow
// the RFC 4787 behaviours, so NAT traversal can be tested without root:
// Internet hosts (Public), routers (NAT) with LAN hosts behind them, and
// sockets (Host.Listen) that are plain net.PacketConns, usable by
// stun.Serve, pathbind (ListenFunc) or any UDP code.
//
//   - Mapping (how a router picks the external port of an outgoing flow):
//     EIM (endpoint-independent: one external port per internal ip:port),
//     ADM (address-dependent: one per destination IP), APDM (address and
//     port dependent: one per destination ip:port).
//   - Filtering (which inbound packets reach a mapping): EIF (anyone), ADF
//     (only IPs the mapping sent to), APDF (only ip:ports it sent to).
//   - Presets: FullCone (EIM+EIF), PortRestricted (EIM+APDF ≈ Linux
//     MASQUERADE), Symmetric (APDM+APDF ≈ MASQUERADE --random-fully),
//     BlockUDP (all UDP through the router dropped: only the relay, which is
//     TCP, gets through).
//
// EIM/ADM keep the internal port when it is free (port preservation, like
// Linux); APDM always picks a fresh port. Ports come from a seeded PRNG
// (Config.Seed): a failing test can print Internet.Seed and Router.Trace.
// Mappings expire Config.MappingTimeout after their last packet, on the
// injected clock (lazily, when the router is used). Delivery is in order,
// synchronous and lossless, except for a bounded queue per socket
// (drop-tail). Hairpinning (a LAN host sending to its own router's public
// address) is not modelled: dropped. LAN hosts of the same router reach
// each other directly by LAN IP, without NAT.
//
// Router.SetConflictOnUnsolicited models the Linux conntrack collision seen
// in spike SP2 when a router accepts inbound UDP: an unsolicited packet from
// R to the router's port P reserves the tuple (R, P) for 30 s, and a later
// outgoing flow to R that would use P gets another port instead.
//
// Test-only: never import it from non-test code (it must not be linked into
// the relnet binary). Complete in M3 F0; afterwards stream D owns it and
// changes are additive only.
package netsim

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"relnet/internal/clock"
)

// Mapping is a NAT mapping behaviour (RFC 4787 §4.1).
type Mapping int

const (
	EIM  Mapping = iota + 1 // endpoint-independent
	ADM                     // address-dependent
	APDM                    // address and port-dependent
)

func (m Mapping) String() string {
	return map[Mapping]string{EIM: "EIM", ADM: "ADM", APDM: "APDM"}[m]
}

// Filtering is a NAT filtering behaviour (RFC 4787 §5).
type Filtering int

const (
	EIF  Filtering = iota + 1 // endpoint-independent
	ADF                       // address-dependent
	APDF                      // address and port-dependent
)

func (f Filtering) String() string {
	return map[Filtering]string{EIF: "EIF", ADF: "ADF", APDF: "APDF"}[f]
}

// Preset is a router behaviour.
type Preset struct {
	Mapping   Mapping
	Filtering Filtering
	Block     bool // drop all UDP through the router
}

var (
	FullCone       = Preset{Mapping: EIM, Filtering: EIF}
	PortRestricted = Preset{Mapping: EIM, Filtering: APDF}
	Symmetric      = Preset{Mapping: APDM, Filtering: APDF}
	BlockUDP       = Preset{Mapping: EIM, Filtering: APDF, Block: true}
)

// UnsolicitedTimeout is how long an unsolicited inbound packet reserves its
// tuple under SetConflictOnUnsolicited (Linux: unreplied UDP, 30 s).
const UnsolicitedTimeout = 30 * time.Second

// Config configures New. Zero values get the defaults in brackets.
type Config struct {
	Clock          clock.Clock   // mapping expiry [clock.Real()]
	Seed           uint64        // port choice [1]
	QueueLen       int           // per socket, drop-tail [1024]
	MappingTimeout time.Duration // idle NAT mapping lifetime [2 min, RFC 4787 REQ-5]
}

// Stats are the Internet's counters.
type Stats struct {
	Delivered, DropQueue, DropUnroutable, DropPartition, DropBlocked, DropFiltered, DropNoMapping uint64
}

// Internet routes datagrams between public hosts and NAT routers.
type Internet struct {
	cfg Config

	mu         sync.Mutex
	rng        *rand.Rand
	hosts      map[netip.Addr]*Host   // public hosts
	routers    map[netip.Addr]*Router // by public IP
	partitions map[[2]*Host]bool
	stats      Stats
}

// New returns an empty Internet.
func New(c Config) *Internet {
	if c.Clock == nil {
		c.Clock = clock.Real()
	}
	if c.Seed == 0 {
		c.Seed = 1
	}
	if c.QueueLen == 0 {
		c.QueueLen = 1024
	}
	if c.MappingTimeout == 0 {
		c.MappingTimeout = 2 * time.Minute
	}
	return &Internet{
		cfg:        c,
		rng:        rand.New(rand.NewPCG(c.Seed, c.Seed^0x9e3779b97f4a7c15)),
		hosts:      map[netip.Addr]*Host{},
		routers:    map[netip.Addr]*Router{},
		partitions: map[[2]*Host]bool{},
	}
}

// Seed is the seed of the port PRNG (print it when a test fails).
func (in *Internet) Seed() uint64 { return in.cfg.Seed }

// Stats returns a snapshot of the counters.
func (in *Internet) Stats() Stats {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.stats
}

func (in *Internet) taken(ip netip.Addr) bool {
	return in.hosts[ip] != nil || in.routers[ip] != nil
}

// Public adds a host with public address ip. It panics if ip is in use.
func (in *Internet) Public(ip netip.Addr) *Host {
	in.mu.Lock()
	defer in.mu.Unlock()
	ip = ip.Unmap()
	if in.taken(ip) {
		panic(fmt.Sprintf("netsim: %s already in use", ip))
	}
	h := &Host{in: in, ip: ip, socks: map[uint16]*Conn{}}
	in.hosts[ip] = h
	return h
}

// NAT adds a router with public address pub. It panics if pub is in use.
func (in *Internet) NAT(pub netip.Addr, m Mapping, f Filtering) *Router {
	return in.NATPreset(pub, Preset{Mapping: m, Filtering: f})
}

// NATPreset adds a router with behaviour p.
func (in *Internet) NATPreset(pub netip.Addr, p Preset) *Router {
	in.mu.Lock()
	defer in.mu.Unlock()
	pub = pub.Unmap()
	if in.taken(pub) {
		panic(fmt.Sprintf("netsim: %s already in use", pub))
	}
	r := &Router{
		in: in, pub: pub, mapping: p.Mapping, filtering: p.Filtering, blocked: p.Block,
		lan: map[netip.Addr]*Host{}, byKey: map[mapKey]*natMap{}, byExt: map[uint16]*natMap{},
		flows: map[flowKey]*natMap{}, reserved: map[flowKey]time.Time{},
	}
	in.routers[pub] = r
	return r
}

// Partition drops (on) or restores (off) all traffic between hosts a and b,
// in both directions, wherever they are.
func (in *Internet) Partition(a, b *Host, on bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.partitions[[2]*Host{a, b}] = on
	in.partitions[[2]*Host{b, a}] = on
}

// ---- routers ----

type mapKey struct {
	internal netip.AddrPort
	dstIP    netip.Addr     // ADM
	dst      netip.AddrPort // APDM
}

// flowKey is (internal or remote ip:port, port or destination).
type flowKey struct {
	a netip.AddrPort
	b netip.AddrPort
}

type natMap struct {
	key       mapKey
	flow      *flowKey // set for per-flow conflict mappings
	internal  netip.AddrPort
	ext       uint16
	lastUsed  time.Time
	sentTo    map[netip.AddrPort]bool
	sentToIP  map[netip.Addr]bool
	createdBy netip.AddrPort
}

// Router is a NAT gateway: a public address, a LAN behind it, a behaviour.
type Router struct {
	in        *Internet
	pub       netip.Addr
	mapping   Mapping
	filtering Filtering
	blocked   bool
	conflict  bool

	lan      map[netip.Addr]*Host
	byKey    map[mapKey]*natMap
	byExt    map[uint16]*natMap
	flows    map[flowKey]*natMap   // per-flow mappings created by a conflict
	reserved map[flowKey]time.Time // (remote, router port) → when
	trace    []string
}

// PublicIP is the router's public address.
func (r *Router) PublicIP() netip.Addr { return r.pub }

// Host adds a host with address lan behind r. It panics if lan is in use
// on this LAN.
func (r *Router) Host(lan netip.Addr) *Host {
	in := r.in
	in.mu.Lock()
	defer in.mu.Unlock()
	lan = lan.Unmap()
	if r.lan[lan] != nil {
		panic(fmt.Sprintf("netsim: %s already in use behind %s", lan, r.pub))
	}
	h := &Host{in: in, router: r, ip: lan, socks: map[uint16]*Conn{}}
	r.lan[lan] = h
	return h
}

// SetMapping changes the mapping behaviour and flushes every mapping (like
// conntrack -F after changing the NAT rule).
func (r *Router) SetMapping(m Mapping) {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	r.mapping = m
	r.byKey, r.byExt, r.flows, r.reserved = map[mapKey]*natMap{}, map[uint16]*natMap{}, map[flowKey]*natMap{}, map[flowKey]time.Time{}
	r.logf("flush: mapping %s", m)
}

// SetFiltering changes the filtering behaviour (mappings are kept).
func (r *Router) SetFiltering(f Filtering) {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	r.filtering = f
	r.logf("filtering %s", f)
}

// Block drops (on) or lets through (off) all UDP crossing the router.
func (r *Router) Block(on bool) {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	r.blocked = on
	r.logf("block %v", on)
}

// SetConflictOnUnsolicited turns on the Linux conntrack collision model
// (see the package comment).
func (r *Router) SetConflictOnUnsolicited(on bool) {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	r.conflict = on
}

// Trace returns the router's mapping log (newest last, at most 256 lines).
func (r *Router) Trace() []string {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	return append([]string(nil), r.trace...)
}

// Mappings is the number of live mappings.
func (r *Router) Mappings() int {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	r.expire(r.in.cfg.Clock.Now())
	return len(r.byExt)
}

func (r *Router) logf(format string, a ...any) {
	if len(r.trace) == 256 {
		r.trace = r.trace[1:]
	}
	r.trace = append(r.trace, fmt.Sprintf("%s: ", r.pub)+fmt.Sprintf(format, a...))
}

func (r *Router) expire(now time.Time) {
	for ext, m := range r.byExt {
		if now.Sub(m.lastUsed) >= r.in.cfg.MappingTimeout {
			delete(r.byExt, ext)
			if m.flow != nil {
				delete(r.flows, *m.flow)
			} else {
				delete(r.byKey, m.key)
			}
			r.logf("expire %s -> :%d", m.internal, ext)
		}
	}
	for k, t := range r.reserved {
		if now.Sub(t) >= UnsolicitedTimeout {
			delete(r.reserved, k)
		}
	}
}

func (r *Router) key(src, dst netip.AddrPort) mapKey {
	k := mapKey{internal: src}
	switch r.mapping {
	case ADM:
		k.dstIP = dst.Addr()
	case APDM:
		k.dst = dst
	}
	return k
}

// freePort picks the external port: the preferred one when allowed and
// free, else a random free one.
func (r *Router) freePort(preferred uint16, dst netip.AddrPort, preserve bool) uint16 {
	if preserve && preferred != 0 && r.byExt[preferred] == nil {
		if _, res := r.reserved[flowKey{dst, netip.AddrPortFrom(r.pub, preferred)}]; !res || !r.conflict {
			return preferred
		}
	}
	for {
		p := uint16(1024 + r.in.rng.IntN(65535-1024))
		if r.byExt[p] == nil {
			if _, res := r.reserved[flowKey{dst, netip.AddrPortFrom(r.pub, p)}]; !res {
				return p
			}
		}
	}
}

func (r *Router) newMap(src, dst netip.AddrPort, ext uint16, now time.Time) *natMap {
	m := &natMap{internal: src, ext: ext, lastUsed: now, sentTo: map[netip.AddrPort]bool{},
		sentToIP: map[netip.Addr]bool{}, createdBy: dst}
	r.byExt[ext] = m
	return m
}

// outbound maps a packet src (LAN) → dst and returns the external port.
func (r *Router) outbound(src, dst netip.AddrPort, now time.Time) uint16 {
	r.expire(now)
	fk := flowKey{src, dst}
	m := r.flows[fk]
	if m == nil {
		k := r.key(src, dst)
		m = r.byKey[k]
		switch {
		case m == nil:
			ext := r.freePort(src.Port(), dst, r.mapping != APDM)
			m = r.newMap(src, dst, ext, now)
			m.key = k
			r.byKey[k] = m
			r.logf("map %s -> :%d (first to %s)", src, ext, dst)
		case r.conflict && !m.sentTo[dst]:
			if _, res := r.reserved[flowKey{dst, netip.AddrPortFrom(r.pub, m.ext)}]; res {
				// conntrack: the reply tuple (dst → pub:ext) is taken by an
				// unsolicited entry, so this flow gets its own port.
				ext := r.freePort(0, dst, false)
				m = r.newMap(src, dst, ext, now)
				m.flow = &fk
				r.flows[fk] = m
				r.logf("conflict: %s -> %s gets :%d", src, dst, ext)
			}
		}
	}
	m.lastUsed = now
	m.sentTo[dst] = true
	m.sentToIP[dst.Addr()] = true
	return m.ext
}

// inbound filters a packet remote → pub:port and returns the LAN
// destination.
func (r *Router) inbound(remote netip.AddrPort, port uint16, now time.Time) (netip.AddrPort, bool) {
	r.expire(now)
	m := r.byExt[port]
	if m == nil {
		r.in.stats.DropNoMapping++
		r.reserve(remote, port, now)
		return netip.AddrPort{}, false
	}
	ok := false
	switch r.filtering {
	case EIF:
		ok = true
	case ADF:
		ok = m.sentToIP[remote.Addr()]
	default:
		ok = m.sentTo[remote]
	}
	if !ok {
		r.in.stats.DropFiltered++
		r.reserve(remote, port, now)
		return netip.AddrPort{}, false
	}
	m.lastUsed = now
	return m.internal, true
}

func (r *Router) reserve(remote netip.AddrPort, port uint16, now time.Time) {
	if r.conflict {
		r.reserved[flowKey{remote, netip.AddrPortFrom(r.pub, port)}] = now
	}
}

// ---- hosts and sockets ----

// Host is a machine with one address, public or behind a Router.
type Host struct {
	in     *Internet
	router *Router // nil = public
	ip     netip.Addr
	socks  map[uint16]*Conn
}

// Addr is the host's own address (its LAN address if behind a router).
func (h *Host) Addr() netip.Addr { return h.ip }

// Router is the router h is behind (nil for public hosts).
func (h *Host) Router() *Router { return h.router }

// Listen opens a UDP socket on port (0 = a free ephemeral port).
func (h *Host) Listen(port uint16) (net.PacketConn, error) {
	in := h.in
	in.mu.Lock()
	defer in.mu.Unlock()
	if port == 0 {
		for {
			p := uint16(32768 + in.rng.IntN(60999-32768))
			if h.socks[p] == nil {
				port = p
				break
			}
		}
	} else if h.socks[port] != nil {
		return nil, &net.OpError{Op: "listen", Net: "udp", Addr: udpAddr(netip.AddrPortFrom(h.ip, port)),
			Err: fmt.Errorf("address already in use")}
	}
	c := &Conn{h: h, port: port, q: make(chan packet, in.cfg.QueueLen), done: make(chan struct{}), dch: make(chan struct{})}
	h.socks[port] = c
	return c, nil
}

func (in *Internet) send(from *Host, src, dst netip.AddrPort, b []byte) {
	in.mu.Lock()
	defer in.mu.Unlock()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	now := in.cfg.Clock.Now()
	if r := from.router; r != nil {
		if to := r.lan[dst.Addr()]; to != nil {
			in.deliver(from, to, src, dst, b)
			return
		}
		if dst.Addr() == r.pub {
			in.stats.DropUnroutable++ // no hairpinning
			return
		}
		if r.blocked {
			in.stats.DropBlocked++
			return
		}
		src = netip.AddrPortFrom(r.pub, r.outbound(src, dst, now))
	}
	if to := in.hosts[dst.Addr()]; to != nil {
		in.deliver(from, to, src, dst, b)
		return
	}
	r := in.routers[dst.Addr()]
	if r == nil {
		in.stats.DropUnroutable++
		return
	}
	if r.blocked {
		in.stats.DropBlocked++
		return
	}
	internal, ok := r.inbound(src, dst.Port(), now)
	if !ok {
		return
	}
	in.deliver(from, r.lan[internal.Addr()], src, internal, b)
}

func (in *Internet) deliver(from, to *Host, src, dst netip.AddrPort, b []byte) {
	if to == nil {
		in.stats.DropUnroutable++
		return
	}
	if in.partitions[[2]*Host{from, to}] {
		in.stats.DropPartition++
		return
	}
	c := to.socks[dst.Port()]
	if c == nil {
		in.stats.DropUnroutable++
		return
	}
	select {
	case c.q <- packet{src, append([]byte(nil), b...)}:
		in.stats.Delivered++
	default:
		in.stats.DropQueue++
	}
}

type packet struct {
	src  netip.AddrPort
	data []byte
}

// Conn is a netsim UDP socket.
type Conn struct {
	h    *Host
	port uint16
	q    chan packet
	once sync.Once
	done chan struct{}

	dmu      sync.Mutex
	deadline time.Time
	dch      chan struct{} // closed when the deadline changes
}

var _ net.PacketConn = (*Conn)(nil)

func udpAddr(ap netip.AddrPort) *net.UDPAddr { return net.UDPAddrFromAddrPort(ap) }

// ReadFromUDPAddrPort reads one datagram (real-time deadlines apply).
func (c *Conn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		c.dmu.Lock()
		dl, changed := c.deadline, c.dch
		c.dmu.Unlock()
		var timeout <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timeout = t.C
		}
		select {
		case <-c.done:
			return 0, netip.AddrPort{}, net.ErrClosed
		default:
		}
		select {
		case p := <-c.q:
			return copy(b, p.data), p.src, nil
		case <-c.done:
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-timeout:
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-changed:
		}
	}
}

func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromUDPAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, udpAddr(ap), nil
}

// WriteToUDPAddrPort sends b to dst. Like UDP, it succeeds even if the
// datagram is dropped on the way.
func (c *Conn) WriteToUDPAddrPort(b []byte, dst netip.AddrPort) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	c.h.in.send(c.h, netip.AddrPortFrom(c.h.ip, c.port), dst, b)
	return len(b), nil
}

func (c *Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("netsim: want *net.UDPAddr, got %T", addr)
	}
	return c.WriteToUDPAddrPort(b, ua.AddrPort())
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		in := c.h.in
		in.mu.Lock()
		if c.h.socks[c.port] == c {
			delete(c.h.socks, c.port)
		}
		in.mu.Unlock()
		close(c.done)
	})
	return nil
}

func (c *Conn) LocalAddr() net.Addr { return udpAddr(netip.AddrPortFrom(c.h.ip, c.port)) }

func (c *Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.deadline = t
	close(c.dch)
	c.dch = make(chan struct{})
	return nil
}

// SetWriteDeadline is a no-op: writes never block.
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }
