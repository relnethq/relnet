package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Forwarding (M6, stream D; docs/PROTOCOL-M6.md §5). Two sides share the
// resolver's socket:
//
//   - client (the local machine, allow): a name outside the zone goes to
//     the routers of its split DNS domain (Zone.Forward, longest match)
//     or, using an exit node that resolves, to the exit (Zone.Default);
//     otherwise REFUSED as in M4.
//   - forwarder (peers, allowPeer, only with a ForwardPolicy): names under
//     a Serve domain go to its LAN servers (router), any other name to the
//     exit's upstreams with Exit; otherwise REFUSED. The filter already
//     decided the peer may reach :53 (Compute's Rule{Ports: [53], Source:
//     "dns"}); peers never get the zone. 200 queries/s per source.
//
// Upstream exchanges: random ID and a fresh socket (random source port)
// per try, EDNS0 passed as it came, TC from the upstream → TCP, an answer
// bigger than what the client takes over UDP (512, or its EDNS0 size up
// to 1232) → TC to the client. Anti-loop [SP6]: one exchange per question
// (name, type, class) in flight; the same question arriving meanwhile
// (another client, or the query coming back through a stub that forwards
// to relnet) waits for that exchange instead of asking again, so a loop
// costs one bounce and ends in SERVFAIL when the upstream times out: never
// amplification. The forwarder never asks a mesh IP, itself or
// systemd-resolved's stub.

const (
	maxEDNS      = 1232                    // PROTOCOL-M6 5.1: UDP answers over this carry TC
	maxForwards  = 256                     // queries forwarded at once (UDP; more are dropped)
	fwdTry       = 2 * time.Second         // one upstream, when another one is left to try
	fwdTotal     = 4500 * time.Millisecond // all upstreams of one query (the last one gets what is left)
	peerRate     = 200                     // queries per second per peer source
	maxUpstreams = 4                       // tried per query
)

var _ Forwarder = (*server)(nil)

// pathbindULA is pathbind's virtual endpoint range: never an upstream.
var pathbindULA = netip.MustParsePrefix("fd52:4c4e:6574::/48")

// NewServerWith is NewServer plus forwarding: allowLocal is NewServer's
// allow; allowPeer says which peers may use the forwarder once a policy is
// set (nil = none); dial reaches upstreams (nil = net.Dialer, no Bypass:
// upstreams on the mesh must go through it).
func NewServerWith(allowLocal func(netip.Addr) bool, allowPeer func(netip.Addr) bool, dial DialFunc, logf func(string, ...any)) Forwarder {
	s := NewServer(allowLocal, logf).(*server)
	s.allowPeer, s.dial = allowPeer, dial
	return s
}

// SetForwarding replaces the policy for queries of peers (zero = none:
// peers get no answer, as in M4).
func (s *server) SetForwarding(p ForwardPolicy) {
	var out ForwardPolicy
	for _, u := range p.Serve {
		d := canon(u.Domain)
		if d == "" || d == "." {
			continue
		}
		var srv []netip.AddrPort
		for _, a := range u.Servers {
			if usableUpstream(a) && !slices.Contains(srv, a) {
				srv = append(srv, a)
			}
		}
		if len(srv) > 0 {
			out.Serve = append(out.Serve, Upstream{Domain: d, Servers: srv})
		}
	}
	slices.SortStableFunc(out.Serve, func(a, b Upstream) int { return len(b.Domain) - len(a.Domain) })
	out.Exit = p.Exit
	for _, a := range p.ExitUpstreams {
		if usableUpstream(a) && !slices.Contains(out.ExitUpstreams, a) {
			out.ExitUpstreams = append(out.ExitUpstreams, a)
		}
	}
	if len(out.Serve) == 0 && !out.Exit {
		s.fwd.Store(nil)
		return
	}
	s.fwd.Store(&out)
}

// usableUpstream: a forwarder's upstream is never in the mesh (no
// forwarding back into it), never the resolved stub (it may send the query
// back to relnet: SP6), never pathbind's range, and a real unicast address.
func usableUpstream(a netip.AddrPort) bool {
	ip := a.Addr().Unmap()
	switch {
	case !a.IsValid(), a.Port() == 0, ip.IsUnspecified(), ip.IsMulticast(), ip.Zone() != "",
		meshV4.Contains(ip), pathbindULA.Contains(ip),
		ip == netip.AddrFrom4([4]byte{127, 0, 0, 53}), ip == netip.AddrFrom4([4]byte{127, 0, 0, 54}):
		return false
	}
	return true
}

// setForwarding indexes the client side of z.
func (ix *index) setForwarding(z Zone) {
	for _, f := range z.Forward {
		d := canon(f.Domain)
		if d == "" {
			continue
		}
		var via []netip.AddrPort
		for _, a := range f.Via {
			if a.IsValid() && a.Port() != 0 && !slices.Contains(via, a) {
				via = append(via, a)
			}
		}
		if len(via) > 0 {
			ix.forward = append(ix.forward, ForwardZone{Domain: d, Via: via})
		}
	}
	slices.SortStableFunc(ix.forward, func(a, b ForwardZone) int { return len(b.Domain) - len(a.Domain) })
	for _, a := range z.Default {
		if a.IsValid() && a.Port() != 0 && !slices.Contains(ix.def, a) {
			ix.def = append(ix.def, a)
		}
	}
	ix.defFail = len(z.Default) > 0 && len(ix.def) == 0
}

// authoritative: the zone answers name itself (its domains, the mesh
// reverse names).
func (ix *index) authoritative(name string) bool {
	return ix.inDomains(name) || reverse(name) || ix.reverse6(name) || ix.via.claims(name)
}

// route is where a local query outside the zone goes: the longest split
// DNS domain, else Default; never to this node itself (self says which
// addresses are the local machine). fail: Default was given empty on
// purpose (SERVFAIL, -exit-node-strict).
func (ix *index) route(name string, self func(netip.Addr) bool) (ups []netip.AddrPort, fail bool) {
	pick := func(as []netip.AddrPort) []netip.AddrPort {
		var out []netip.AddrPort
		for _, a := range as {
			if ip := a.Addr().Unmap(); self(ip) && !ip.IsLoopback() {
				continue // our own mesh IP: a loop
			}
			out = append(out, a)
		}
		return out
	}
	for _, f := range ix.forward {
		if under(name, f.Domain) {
			return pick(f.Via), false
		}
	}
	if ix.defFail {
		return nil, true
	}
	return pick(ix.def), false
}

// peerRoute is where a peer's query goes: the longest Serve domain, else
// the exit's upstreams with Exit. The mesh's IPv6 /64s (from the zone) are
// never upstreams either.
func peerRoute(p *ForwardPolicy, name string, ix *index) []netip.AddrPort {
	keep := func(as []netip.AddrPort) []netip.AddrPort {
		var out []netip.AddrPort
		for _, a := range as {
			if !slices.ContainsFunc(ix.mesh6, func(pr netip.Prefix) bool { return pr.Contains(a.Addr()) }) {
				out = append(out, a)
			}
		}
		return out
	}
	for _, u := range p.Serve {
		if under(name, u.Domain) {
			return keep(u.Servers)
		}
	}
	if p.Exit {
		return keep(p.ExitUpstreams)
	}
	return nil
}

func under(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// reverse6 reports whether name is the ip6.arpa name of an address in one
// of the mesh's /64s (the zone's AAAA records).
func (ix *index) reverse6(name string) bool {
	if len(ix.mesh6) == 0 {
		return false
	}
	a, ok := parseReverse6(name)
	return ok && slices.ContainsFunc(ix.mesh6, func(p netip.Prefix) bool { return p.Contains(a) })
}

// parseReverse6 parses "<32 nibbles>.ip6.arpa".
func parseReverse6(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(name, ".ip6.arpa")
	if !ok || len(rest) != 63 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := range 32 {
		c := rest[2*i]
		if i < 31 && rest[2*i+1] != '.' {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(string(c), 16, 8)
		if err != nil || (c >= 'A' && c <= 'F') {
			return netip.Addr{}, false
		}
		// nibble i is the (31-i)-th nibble of the address
		n := 31 - i
		if n%2 == 0 {
			b[n/2] |= byte(v) << 4
		} else {
			b[n/2] |= byte(v)
		}
	}
	return netip.AddrFrom16(b), true
}

// ReverseName6 is the ip6.arpa name of a ("…ip6.arpa", no trailing dot).
func ReverseName6(a netip.Addr) string {
	b := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		sb.WriteByte("0123456789abcdef"[b[i]&0xf])
		sb.WriteByte('.')
		sb.WriteByte("0123456789abcdef"[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

// ednsLimit is the largest UDP answer the client takes: 512, or its EDNS0
// size up to 1232 (p is past the questions).
func ednsLimit(p *dnsmessage.Parser) int {
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return maxUDP
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return maxUDP
		}
		if h.Type == dnsmessage.TypeOPT {
			return min(maxEDNS, max(maxUDP, int(h.Class)))
		}
		if p.SkipAdditional() != nil {
			return maxUDP
		}
	}
}

// bucket is a token bucket (peerRate per second, as many in a burst).
type bucket struct {
	tokens float64
	last   time.Time
}

// take spends one query of src's allowance; false = over the limit.
func (s *server) take(src netip.Addr) bool {
	now := s.now()
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.limits == nil {
		s.limits = map[netip.Addr]*bucket{}
	}
	if len(s.limits) > 4096 {
		for a, b := range s.limits {
			if now.Sub(b.last) > 10*time.Second {
				delete(s.limits, a)
			}
		}
	}
	b := s.limits[src]
	if b == nil {
		b = &bucket{tokens: peerRate, last: now}
		s.limits[src] = b
	}
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(peerRate, b.tokens+d.Seconds()*peerRate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// flight is one upstream exchange for a question (singleflight).
type flight struct {
	done chan struct{}
	resp []byte // nil = failed
}

// forward answers req (question q) through ups for the client: the
// upstream's answer with the client's ID, TC over UDP above limit,
// SERVFAIL when no upstream answers.
func (s *server) forward(req []byte, q dnsmessage.Question, ups []netip.AddrPort, udp bool, limit int) []byte {
	id := binary.BigEndian.Uint16(req)
	key := strings.ToLower(q.Name.String()) + "/" + strconv.Itoa(int(q.Type)) + "/" + strconv.Itoa(int(q.Class))
	s.flightsMu.Lock()
	if s.flights == nil {
		s.flights = map[string]*flight{}
	}
	f, joined := s.flights[key]
	if !joined {
		f = &flight{done: make(chan struct{})}
		s.flights[key] = f
	}
	s.flightsMu.Unlock()
	if joined {
		t := time.NewTimer(fwdTotal + time.Second)
		select {
		case <-f.done:
		case <-t.C:
		}
		t.Stop()
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), fwdTotal)
		f.resp = s.exchangeAll(ctx, req, q, ups)
		cancel()
		s.flightsMu.Lock()
		delete(s.flights, key)
		s.flightsMu.Unlock()
		close(f.done)
	}
	var r []byte
	select {
	case <-f.done:
		r = f.resp
	default: // a joiner that gave up waiting
	}
	if r == nil {
		return servfail(req, q, udp)
	}
	r = slices.Clone(r)
	binary.BigEndian.PutUint16(r, id)
	if udp && len(r) > limit {
		return truncate(r, udp)
	}
	return r
}

// exchangeAll tries ups in order (at most maxUpstreams). Each try is cut at
// fwdTry so that the next upstream gets its turn; the last one gets what is
// left of ctx (fwdTotal). An upstream that is itself a forwarder, such as
// an exit node's resolver (client → exit → its upstream), can only answer
// after its own exchange: with fwdTry on both hops a slow but working
// chain would always end in SERVFAIL.
func (s *server) exchangeAll(ctx context.Context, req []byte, q dnsmessage.Question, ups []netip.AddrPort) []byte {
	n := min(len(ups), maxUpstreams)
	for i, up := range ups[:n] {
		if ctx.Err() != nil {
			break
		}
		try, cancel := ctx, context.CancelFunc(func() {})
		if i < n-1 {
			try, cancel = context.WithTimeout(ctx, fwdTry)
		}
		r, err := s.exchange(try, req, q, up)
		cancel()
		if err == nil {
			return r
		}
		s.logf("relnet: dns: forwarding %s to %s: %v", q.Name, up, err)
	}
	return nil
}

// exchange asks up over UDP (TCP when the answer is truncated) with a new
// random ID on a fresh socket, until ctx ends.
func (s *server) exchange(ctx context.Context, req []byte, q dnsmessage.Question, up netip.AddrPort) ([]byte, error) {
	out := slices.Clone(req)
	id := uint16(rand.Uint32())
	binary.BigEndian.PutUint16(out, id)
	r, err := s.exchangeUDP(ctx, out, id, q, up)
	if err != nil {
		return nil, err
	}
	if len(r) > 2 && r[2]&0x02 != 0 { // TC
		return s.exchangeTCP(ctx, out, id, q, up)
	}
	return r, nil
}

func (s *server) dialUp(ctx context.Context, network string, up netip.AddrPort) (net.Conn, error) {
	if s.dial != nil {
		return s.dial(ctx, network, up)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, up.String())
}

func (s *server) exchangeUDP(ctx context.Context, q []byte, id uint16, question dnsmessage.Question, up netip.AddrPort) ([]byte, error) {
	c, err := s.dialUp(ctx, "udp", up)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if matches(buf[:n], id, question) {
			return slices.Clone(buf[:n]), nil
		}
	}
}

func (s *server) exchangeTCP(ctx context.Context, q []byte, id uint16, question dnsmessage.Question, up netip.AddrPort) ([]byte, error) {
	c, err := s.dialUp(ctx, "tcp", up)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	r := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, r); err != nil {
		return nil, err
	}
	if !matches(r, id, question) {
		return nil, errors.New("answer does not match the query")
	}
	return r, nil
}

// matches: r is a response with our ID and the same question.
func matches(r []byte, id uint16, q dnsmessage.Question) bool {
	var p dnsmessage.Parser
	h, err := p.Start(r)
	if err != nil || !h.Response || h.ID != id {
		return false
	}
	rq, err := p.Question()
	return err == nil && rq.Type == q.Type && rq.Class == q.Class && strings.EqualFold(rq.Name.String(), q.Name.String())
}

// truncate keeps the header, question and OPT of r, with TC.
func truncate(r []byte, udp bool) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(r); err != nil {
		return nil
	}
	m.Answers, m.Authorities = nil, nil
	m.Additionals = slices.DeleteFunc(m.Additionals, func(x dnsmessage.Resource) bool { return x.Header.Type != dnsmessage.TypeOPT })
	m.Truncated = true
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}

// servfail answers req with SERVFAIL.
func servfail(req []byte, q dnsmessage.Question, udp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil {
		return nil
	}
	return pack(dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired,
		RCode: dnsmessage.RCodeServerFailure}, Questions: []dnsmessage.Question{q}}, udp)
}
