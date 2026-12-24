package stun

import (
	"container/list"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Serve answers Binding requests on pc until ctx is done (it then returns
// nil) or reading from pc fails. Anything that is not a well-formed Binding
// request, a request shorter than its answer (ratio-1 rule: a bare 20-byte
// request gets nothing) or a source lim refuses is dropped silently. A nil
// lim means NewLimiter(LimiterConfig{}).
func Serve(ctx context.Context, pc net.PacketConn, lim Limiter) error {
	if lim == nil {
		lim = NewLimiter(LimiterConfig{})
	}
	stop := context.AfterFunc(ctx, func() { _ = pc.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		src, ok := addrPort(addr)
		if !ok {
			continue
		}
		resp := answer(buf[:n], src)
		if resp == nil || !lim.Allow(src.Addr().Unmap()) {
			continue
		}
		_, _ = pc.WriteTo(resp, addr) // UDP: a failed send is a lost answer
	}
}

// answer returns the Binding response to req from src, or nil if req must
// be dropped.
func answer(req []byte, src netip.AddrPort) []byte {
	if !Is(req) || binary.BigEndian.Uint16(req) != typeBindingRequest {
		return nil
	}
	if n := int(binary.BigEndian.Uint16(req[2:])); n%4 != 0 || headerLen+n != len(req) {
		return nil
	}
	var id TxID
	copy(id[:], req[8:headerLen])
	resp := Response(id, src)
	if len(req) < len(resp) {
		return nil // ratio-1: never answer with more bytes than we got
	}
	return resp
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return ap, ap.IsValid()
	}
	if a == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap, err == nil
}

// LimiterConfig tunes NewLimiter. Zero fields get the defaults in brackets.
type LimiterConfig struct {
	PerIP  float64 // sustained requests per second per source IP [5]
	Burst  int     // per source IP [20]
	Size   int     // source IPs remembered (LRU; memory bound) [4096]
	Global int     // requests per second for all sources together [1000]
}

// NewLimiter returns Serve's limiter: a token bucket per source IP kept in
// a fixed-size LRU (source IPs are spoofable, so memory stays bounded; an
// evicted IP starts over with a full bucket) and a global token bucket
// capping the answers per second whatever the sources. Real time, as every
// traversal timer (PROTOCOL-M3). Safe for concurrent use.
//
// The defaults leave room for many agents behind one NAT (each asks every
// 25 s) while capping what a spoofed flood can make the server send.
func NewLimiter(c LimiterConfig) Limiter {
	if c.PerIP <= 0 {
		c.PerIP = 5
	}
	if c.Burst <= 0 {
		c.Burst = 20
	}
	if c.Size <= 0 {
		c.Size = 4096
	}
	if c.Global <= 0 {
		c.Global = 1000
	}
	return &limiter{
		cfg:    c,
		now:    time.Now,
		lru:    list.New(),
		byIP:   make(map[netip.Addr]*list.Element, c.Size),
		global: bucket{tokens: float64(c.Global)},
	}
}

type bucket struct {
	tokens float64
	last   time.Time
}

// take refills b at rate up to burst since its last use and spends one
// token if there is one.
func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if !b.last.IsZero() {
		b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type ipBucket struct {
	ip netip.Addr
	bucket
}

type limiter struct {
	cfg LimiterConfig
	now func() time.Time

	mu     sync.Mutex
	lru    *list.List // of *ipBucket, most recent first
	byIP   map[netip.Addr]*list.Element
	global bucket
}

func (l *limiter) Allow(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var b *ipBucket
	if e, ok := l.byIP[src]; ok {
		l.lru.MoveToFront(e)
		b = e.Value.(*ipBucket)
	} else {
		if l.lru.Len() >= l.cfg.Size {
			old := l.lru.Back()
			l.lru.Remove(old)
			delete(l.byIP, old.Value.(*ipBucket).ip)
		}
		b = &ipBucket{ip: src, bucket: bucket{tokens: float64(l.cfg.Burst)}}
		l.byIP[src] = l.lru.PushFront(b)
	}
	if !b.take(now, l.cfg.PerIP, float64(l.cfg.Burst)) {
		return false
	}
	return l.global.take(now, float64(l.cfg.Global), float64(l.cfg.Global))
}
