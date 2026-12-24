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
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxUDP      = 512              // PROTOCOL-M4 1.2: UDP answers fit in 512 bytes or carry TC
	tcpIdle     = 10 * time.Second // a TCP client that sends nothing for this long is dropped
	maxTCPConns = 32               // concurrent TCP clients (only the local machine may ask)
)

// meshV4 is the mesh range: the only reverse zone the resolver answers.
var meshV4 = netip.MustParsePrefix("100.64.0.0/10")

// NewServer returns a resolver that only answers sources for which allow
// is true (the node's own mesh IP and loopback); others get no answer.
// A nil allow means loopback only. logf may be nil.
func NewServer(allow func(netip.Addr) bool, logf func(string, ...any)) Server {
	if allow == nil {
		allow = func(a netip.Addr) bool { return a.IsLoopback() }
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &server{allow: allow, logf: logf, now: time.Now, sem: make(chan struct{}, maxForwards)}
	s.SetZone(Zone{TTL: TTL})
	return s
}

type server struct {
	allow func(netip.Addr) bool
	logf  func(string, ...any)
	zone  atomic.Pointer[index]

	// M6 forwarding (forward.go): who may use the forwarder besides the
	// local machine (nil = nobody, as in M4), how upstreams are reached,
	// the policy for peers, queries in flight (singleflight by question)
	// and the per-source limit.
	allowPeer func(netip.Addr) bool
	dial      DialFunc
	fwd       atomic.Pointer[ForwardPolicy]
	now       func() time.Time
	sem       chan struct{} // bounds concurrent forwards
	flightsMu sync.Mutex
	flights   map[string]*flight
	limitMu   sync.Mutex
	limits    map[netip.Addr]*bucket
}

// index is a Zone ready to answer from.
type index struct {
	ttl     uint32
	domains []string
	a       map[string][]netip.Addr
	aaaa    map[string][]netip.Addr // M6
	cname   map[string]string
	ptr     map[string]string
	// M6: split DNS domains (longest first) and the default resolvers
	// (exit node); defFail: Default was given but holds no usable address
	// (exit gone with -exit-node-strict) = SERVFAIL. mesh6 are the /64s of
	// the AAAA records: the IPv6 reverse names the zone answers.
	forward []ForwardZone
	def     []netip.AddrPort
	defFail bool
	mesh6   []netip.Prefix
	via     ViaZone // M8: the 4via6 names
	// exists holds every name that has records plus its ancestors up to
	// the domain (the apex and empty non-terminals such as "lab.mesh"):
	// those answer NODATA, never NXDOMAIN, which resolvers would apply to
	// everything below (RFC 8020).
	exists map[string]bool
}

func (s *server) SetZone(z Zone) {
	ix := &index{ttl: z.TTL, a: map[string][]netip.Addr{}, aaaa: map[string][]netip.Addr{}, cname: map[string]string{},
		ptr: map[string]string{}, exists: map[string]bool{}}
	if ix.ttl == 0 {
		ix.ttl = TTL
	}
	ix.via = z.Via // M8
	ix.via.Suffix = canon(ix.via.Suffix)
	for _, d := range z.Domains {
		if d = canon(d); d != "" {
			ix.domains = append(ix.domains, d)
			ix.exists[d] = true
		}
	}
	for n, addrs := range z.A {
		n = canon(n)
		for _, a := range addrs {
			if a.Is4() {
				ix.a[n] = append(ix.a[n], a)
			}
		}
		ix.mark(n)
	}
	for n, addrs := range z.AAAA {
		n = canon(n)
		for _, a := range addrs {
			if a.Is6() && !a.Is4In6() && a.Zone() == "" {
				ix.aaaa[n] = append(ix.aaaa[n], a)
				if p := netip.PrefixFrom(a, 64).Masked(); !slices.Contains(ix.mesh6, p) {
					ix.mesh6 = append(ix.mesh6, p)
				}
			}
		}
		ix.mark(n)
	}
	for n, c := range z.CNAME {
		n = canon(n)
		ix.cname[n] = canon(c)
		ix.mark(n)
	}
	for n, p := range z.PTR {
		ix.ptr[canon(n)] = canon(p)
	}
	ix.setForwarding(z)
	s.zone.Store(ix)
}

// mark records name and its ancestors inside the zone's domains.
func (ix *index) mark(name string) {
	if !ix.inDomains(name) {
		return
	}
	for n := name; n != ""; {
		ix.exists[n] = true
		if slices.Contains(ix.domains, n) {
			return
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return
		}
		n = n[i+1:]
	}
}

func (ix *index) inDomains(name string) bool {
	for _, d := range ix.domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// reverse reports whether name is the reverse name of an address in the
// mesh range ("9.0.64.100.in-addr.arpa").
func reverse(name string) bool {
	rest, ok := strings.CutSuffix(name, ".in-addr.arpa")
	if !ok {
		return false
	}
	labels := strings.Split(rest, ".")
	if len(labels) != 4 {
		return false
	}
	var b [4]byte
	for i, l := range labels {
		if l == "" || len(l) > 3 || (len(l) > 1 && l[0] == '0') {
			return false
		}
		v, err := strconv.Atoi(l)
		if err != nil || v > 255 {
			return false
		}
		b[3-i] = byte(v)
	}
	return meshV4.Contains(netip.AddrFrom4(b))
}

// lower lowercases ASCII only (DNS names are compared case-insensitively
// in ASCII, RFC 4343); other bytes are kept as they are.
func lower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// handle answers one request of the local machine, forwarding inline
// when the zone says so. nil = send nothing (not a query we can even reply
// to). udp caps the answer at 512 bytes (TC when it does not fit).
func (s *server) handle(req []byte, udp bool) []byte {
	resp, job := s.prepare(req, udp, netip.Addr{}, true)
	if job != nil {
		return job()
	}
	return resp
}

// prepare answers req from src at once (resp) or returns the forwarding
// job that will (job; it may block on upstreams). local: src is the local
// machine (allow), which gets the zone, Forward and Default; otherwise src
// is a peer (allowPeer), which only gets the forwarding policy. nil, nil =
// send nothing.
func (s *server) prepare(req []byte, udp bool, src netip.Addr, local bool) (resp []byte, job func() []byte) {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil || h.Response {
		return nil, nil
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{
		ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
	}}
	qs, err := p.AllQuestions()
	switch {
	case err != nil || len(qs) != 1:
		m.RCode = dnsmessage.RCodeFormatError
		return pack(m, udp), nil
	case h.OpCode != 0:
		m.Questions = qs
		m.RCode = dnsmessage.RCodeNotImplemented
		return pack(m, udp), nil
	}
	q := qs[0]
	m.Questions = qs
	name := canon(lower(q.Name.String()))
	ix := s.zone.Load()
	var ups []netip.AddrPort
	if local {
		if ix.authoritative(name) || (q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY) {
			s.answer(&m, q)
			return pack(m, udp), nil
		}
		var fail bool
		if ups, fail = ix.route(name, s.allow); fail {
			m.RCode = dnsmessage.RCodeServerFailure
			return pack(m, udp), nil
		}
	} else {
		pol := s.fwd.Load()
		if pol == nil || !s.take(src) {
			return nil, nil // M4: peers get nothing; over the limit: dropped
		}
		ups = peerRoute(pol, name, ix)
	}
	if len(ups) == 0 {
		m.RCode = dnsmessage.RCodeRefused
		return pack(m, udp), nil
	}
	limit := ednsLimit(&p)
	return nil, func() []byte { return s.forward(req, q, ups, udp, limit) }
}

func (s *server) answer(resp *dnsmessage.Message, q dnsmessage.Question) {
	ix := s.zone.Load()
	name := canon(lower(q.Name.String()))
	if rc, aaaa, ptr, ok := ix.via.Answer(name, q.Type); ok && q.Class == dnsmessage.ClassINET { // M8, stream T
		resp.Authoritative, resp.RCode = true, rc
		h := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ix.ttl}
		if aaaa.IsValid() {
			h.Type = dnsmessage.TypeAAAA
			resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: aaaa.As16()}})
		}
		if t, err := dnsmessage.NewName(ptr + "."); ptr != "" && err == nil {
			h.Type = dnsmessage.TypePTR
			resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.PTRResource{PTR: t}})
		}
		return
	}
	rev := reverse(name) || ix.reverse6(name)
	if (!rev && !ix.inDomains(name)) || (q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY) {
		resp.RCode = dnsmessage.RCodeRefused
		return
	}
	resp.Authoritative = true
	hdr := func(n dnsmessage.Name, t dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n, Type: t, Class: dnsmessage.ClassINET, TTL: ix.ttl}
	}
	addA := func(owner dnsmessage.Name, n string) {
		addrs := ix.a[n]
		if len(addrs) > 1 {
			// Several addresses (a tag name, M5 Q11): a new order in each
			// answer, so clients that only try the first spread out.
			addrs = slices.Clone(addrs)
			rand.Shuffle(len(addrs), func(i, j int) { addrs[i], addrs[j] = addrs[j], addrs[i] })
		}
		for _, a := range addrs {
			resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr(owner, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: a.As4()}})
		}
	}
	addAAAA := func(owner dnsmessage.Name, n string) {
		addrs := ix.aaaa[n]
		if len(addrs) > 1 {
			addrs = slices.Clone(addrs)
			rand.Shuffle(len(addrs), func(i, j int) { addrs[i], addrs[j] = addrs[j], addrs[i] })
		}
		for _, a := range addrs {
			resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr(owner, dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	wantA := q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL
	wantAAAA := q.Type == dnsmessage.TypeAAAA || q.Type == dnsmessage.TypeALL

	if rev {
		target, ok := ix.ptr[name]
		if !ok {
			resp.RCode = dnsmessage.RCodeNameError
			return
		}
		if q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL {
			if t, err := dnsmessage.NewName(target + "."); err == nil {
				resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr(q.Name, dnsmessage.TypePTR), Body: &dnsmessage.PTRResource{PTR: t}})
			}
		}
		return
	}
	if c, ok := ix.cname[name]; ok {
		t, err := dnsmessage.NewName(c + ".")
		if err != nil {
			resp.RCode = dnsmessage.RCodeServerFailure
			return
		}
		resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr(q.Name, dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: t}})
		if wantA {
			addA(t, c) // aliases point at nodes: one level, no chains
		}
		if wantAAAA {
			addAAAA(t, c)
		}
		return
	}
	_, hasA := ix.a[name]
	_, hasAAAA := ix.aaaa[name]
	if hasA || hasAAAA {
		if wantA {
			addA(q.Name, name)
		}
		if wantAAAA {
			addAAAA(q.Name, name)
		}
		return // other types (or the family a node lacks): NODATA
	}
	if !ix.exists[name] {
		resp.RCode = dnsmessage.RCodeNameError
	}
}

// pack serializes m; over UDP an answer above 512 bytes loses its
// records and carries TC (the client retries over TCP).
func pack(m dnsmessage.Message, udp bool) []byte {
	b, err := m.Pack()
	if err != nil {
		m.Answers, m.RCode = nil, dnsmessage.RCodeServerFailure
		if b, err = m.Pack(); err != nil {
			return nil
		}
	}
	if udp && len(b) > maxUDP {
		m.Answers, m.Authorities, m.Additionals = nil, nil, nil
		m.Truncated = true
		if b, err = m.Pack(); err != nil || len(b) > maxUDP {
			return nil
		}
	}
	return b
}

// addrOf is the IP of a socket address (IPv4-mapped unwrapped).
func addrOf(a net.Addr) (netip.Addr, bool) {
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip.Unmap(), ok
	case *net.TCPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip.Unmap(), ok
	}
	if a == nil {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap(), err == nil
}

// accepts says whether src may ask at all and whether it is the local
// machine: allow (zone and client-side forwarding) or, with a forwarding
// policy, allowPeer (the forwarder only).
func (s *server) accepts(a net.Addr) (ip netip.Addr, local, ok bool) {
	ip, ok = addrOf(a)
	if !ok {
		return ip, false, false
	}
	if s.allow(ip) {
		return ip, true, true
	}
	return ip, false, s.allowPeer != nil && s.fwd.Load() != nil && s.allowPeer(ip)
}

// Serve answers on pc (UDP) and ln (TCP; nil = UDP only) until ctx is
// done, then returns nil. It does not close them: a socket error (the
// caller closed it) ends Serve with that error.
func (s *server) Serve(ctx context.Context, pc net.PacketConn, ln net.Listener) error {
	if pc == nil {
		return errors.New("dns: no UDP socket")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() { errc <- s.serveUDP(ctx, pc) })
	if ln != nil {
		go func() { errc <- s.serveTCP(ctx, ln) }() // not awaited: see serveTCP
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
		cancel()
	}
	// Unblock the UDP reader; TCP too when the listener has deadlines.
	_ = pc.SetReadDeadline(time.Now())
	if d, ok := ln.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(time.Now())
	}
	wg.Wait()
	_ = pc.SetReadDeadline(time.Time{})
	if ctx.Err() != nil && err == nil {
		return nil
	}
	return err
}

func (s *server) serveUDP(ctx context.Context, pc net.PacketConn) error {
	buf := make([]byte, 65535)
	for {
		n, src, err := pc.ReadFrom(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		ip, local, ok := s.accepts(src)
		if !ok {
			continue // Q11: other machines get no answer at all
		}
		resp, job := s.prepare(slices.Clone(buf[:n]), true, ip, local) // the job outlives buf
		if job != nil {
			select {
			case s.sem <- struct{}{}:
			default:
				continue // too many queries in flight: dropped, the client retries
			}
			go func() {
				defer func() { <-s.sem }()
				if resp := job(); resp != nil {
					if _, err := pc.WriteTo(resp, src); err != nil && ctx.Err() == nil {
						s.logf("relnet: dns: answering %v: %v", src, err)
					}
				}
			}()
			continue
		}
		if resp != nil {
			if _, err := pc.WriteTo(resp, src); err != nil && ctx.Err() == nil {
				s.logf("relnet: dns: answering %v: %v", src, err)
			}
		}
	}
}

// serveTCP accepts until the listener fails or ctx is done. A listener
// without deadlines (gonet) cannot be interrupted: its goroutine ends when
// the caller closes it, and connections it accepts after ctx are closed.
func (s *server) serveTCP(ctx context.Context, ln net.Listener) error {
	var (
		mu    sync.Mutex
		conns = map[net.Conn]bool{}
	)
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		for c := range conns {
			c.Close()
		}
	})
	defer stop()
	for {
		c, err := ln.Accept()
		if ctx.Err() != nil {
			if c != nil {
				c.Close()
			}
			return nil
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		ip, local, ok := s.accepts(c.RemoteAddr())
		mu.Lock()
		if !ok || len(conns) >= maxTCPConns || ctx.Err() != nil {
			mu.Unlock()
			c.Close()
			continue
		}
		conns[c] = true
		mu.Unlock()
		go func() {
			s.serveConn(c, ip, local)
			mu.Lock()
			delete(conns, c)
			mu.Unlock()
			c.Close()
		}()
	}
}

// serveConn answers length-prefixed messages (RFC 1035 4.2.2) until the
// client goes quiet or sends garbage.
func (s *server) serveConn(c net.Conn, src netip.Addr, local bool) {
	var l [2]byte
	for {
		_ = c.SetDeadline(time.Now().Add(tcpIdle))
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		resp, job := s.prepare(req, false, src, local)
		if job != nil {
			resp = job()
		}
		if resp == nil {
			return
		}
		out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(resp)), uint16(len(resp)))
		if _, err := c.Write(append(out, resp...)); err != nil {
			return
		}
	}
}
