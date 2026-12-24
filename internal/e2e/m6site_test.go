package e2e

// M6 router sites (E1): like M5's (m5harness_test.go, SP8) but the hosts
// of a segment hang from a hub, so there can be several (billing-db,
// corp-dns, the printer, a stranger) and they open connections themselves
// (LAN → mesh, §0.3); a host can be a DNS server (split DNS on the LAN,
// the exit node's upstream on the WAN); the WAN also has IPv6 (NAT66 of an
// exit node, §0.6).
//
// LAN → mesh is decided, in Linux, by nft in the router's forward chain
// before the masquerade (SP4, H8). Here that place is the hub: lanGate is
// the filter.LANIngress the agent gets as Deps.LANIngress, and the hub
// asks it about every packet a LAN host sends to a mesh address, before
// the router's stack (where the masquerade to its mesh IP happens, Q6).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
)

// Addresses of the M6 sites.
var (
	corpDNS     = netip.MustParseAddr("10.20.0.53")
	printerIP   = netip.MustParseAddr("10.20.0.7")
	strangerIP  = netip.MustParseAddr("10.20.0.8") // on the LAN, not in -lan-ingress
	gitCorp     = netip.MustParseAddr("10.20.0.80")
	inetDNS     = netip.MustParseAddr("203.0.113.53")
	internet6   = netip.MustParsePrefix("2001:2:113::/64") // not 2001:db8::/32: documentation is never "Internet" (PROTOCOL-M6 §7)
	internetIP6 = netip.MustParseAddr("2001:2:113::10")
	meshV4      = netip.MustParsePrefix("100.64.0.0/10")
	ulaAll      = netip.MustParsePrefix("fc00::/7")
)

// ---- packets ----

// pkt is what the hub and the LAN gate look at in an IP packet.
type pkt struct {
	v4         bool
	proto      uint8 // 6 TCP, 17 UDP, 1/58 ICMP
	src, dst   netip.Addr
	sport, dpt uint16
	syn, ack   bool
}

// parsePkt parses an IPv4 or IPv6 packet (no extension headers: gVisor
// does not send them here).
func parsePkt(b []byte) (pkt, bool) {
	var p pkt
	if len(b) < 1 {
		return p, false
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p, false
		}
		ihl := int(b[0]&0xf) * 4
		if len(b) < ihl {
			return p, false
		}
		p.v4, p.proto = true, b[9]
		p.src, _ = netip.AddrFromSlice(b[12:16])
		p.dst, _ = netip.AddrFromSlice(b[16:20])
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return p, false
		}
		p.proto = b[6]
		p.src, _ = netip.AddrFromSlice(b[8:24])
		p.dst, _ = netip.AddrFromSlice(b[24:40])
		l4 = b[40:]
	default:
		return p, false
	}
	if (p.proto == 6 || p.proto == 17) && len(l4) >= 4 {
		p.sport, p.dpt = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	}
	if p.proto == 6 && len(l4) >= 14 {
		p.syn, p.ack = l4[13]&0x02 != 0, l4[13]&0x10 != 0
	}
	return p, true
}

func (p pkt) key() string {
	return fmt.Sprintf("%d|%s|%d|%s|%d", p.proto, p.src, p.sport, p.dst, p.dpt)
}
func (p pkt) rkey() string {
	return fmt.Sprintf("%d|%s|%d|%s|%d", p.proto, p.dst, p.dpt, p.src, p.sport)
}

func isMesh(a netip.Addr) bool { return meshV4.Contains(a) || ulaAll.Contains(a) }

func netProto(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

// inboundPkt is b as a packet to inject into a stack that may forward it.
// Its bytes live in a chunk too big for gVisor's buffer pool. gVisor's IPv4
// forwarding (ipv4.go, forwardPacketWithRoute) keeps a slice of the header,
// and DeepCopyForForwarding then moves the packet to a new chunk and frees
// the one under that slice before the TTL is read from it: with a pooled
// chunk any stack of the process may have taken it by then (a data race,
// and a wrong TTL; TestE8_ForwardedTTL). Copies of a chunk keep its size, so
// none of them is pooled and the garbage collector keeps the slice valid.
// relnet itself does not use gVisor: this is only the simulator.
func inboundPkt(b []byte) *stack.PacketBuffer {
	v := buffer.NewView(buffer.MaxChunkSize + 1)
	_, _ = v.Write(b) // never short: an IP packet is at most MaxChunkSize-1 bytes
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(v)})
}

func inject(ep *channel.Endpoint, b []byte) {
	proto := header.IPv4ProtocolNumber
	if len(b) > 0 && b[0]>>4 == 6 {
		proto = header.IPv6ProtocolNumber
	}
	nb := inboundPkt(b)
	ep.InjectInbound(proto, nb)
	nb.DecRef()
}

func readPkt(ctx context.Context, ep *channel.Endpoint) []byte {
	pb := ep.ReadContext(ctx)
	if pb == nil {
		return nil
	}
	v := pb.ToView()
	b := append([]byte(nil), v.AsSlice()...)
	v.Release()
	pb.DecRef()
	return b
}

// ---- stacks ----

// m6Stack is a dual-stack gVisor stack.
func m6Stack(t *testing.T) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	t.Cleanup(s.Close)
	return s
}

// m6NIC adds NIC id with addrs and on-link routes (prefixes of either
// family).
func m6NIC(t *testing.T, s *stack.Stack, id tcpip.NICID, name string, ep stack.LinkEndpoint, addrs []netip.Addr, routes ...netip.Prefix) {
	t.Helper()
	if err := s.CreateNICWithOptions(id, ep, stack.NICOptions{Name: name}); err != nil {
		t.Fatalf("CreateNIC %s: %v", name, err)
	}
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		pa := tcpip.ProtocolAddress{Protocol: netProto(a), AddressWithPrefix: sp8Addr(a).WithPrefix()}
		if err := s.AddProtocolAddress(id, pa, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress %s %s: %v", name, a, err)
		}
	}
	for _, r := range routes {
		sub := tcpip.AddressWithPrefix{Address: sp8Addr(r.Addr()), PrefixLen: r.Bits()}.Subnet()
		s.AddRoute(tcpip.Route{Destination: sub, NIC: id})
	}
}

// chanTun6 is chanTun (m5routes_spike_test.go) for both families.
type chanTun6 struct {
	ep     *channel.Endpoint
	events chan tun.Event
	in     chan []byte
	cancel context.CancelFunc
	once   sync.Once
	// mu, if set, serializes what goes into the stack (m6site.injMu).
	mu *sync.Mutex
}

func newChanTun6(ep *channel.Endpoint) *chanTun6 {
	ctx, cancel := context.WithCancel(context.Background())
	ct := &chanTun6{ep: ep, events: make(chan tun.Event, 1), in: make(chan []byte, 256), cancel: cancel}
	ct.events <- tun.EventUp
	go func() {
		defer close(ct.in)
		for {
			b := readPkt(ctx, ep)
			if b == nil {
				return
			}
			select {
			case ct.in <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ct
}

func (c *chanTun6) File() *os.File           { return nil }
func (c *chanTun6) MTU() (int, error)        { return sp8MTU, nil }
func (c *chanTun6) Name() (string, error)    { return "m6", nil }
func (c *chanTun6) Events() <-chan tun.Event { return c.events }
func (c *chanTun6) BatchSize() int           { return 1 }
func (c *chanTun6) Close() error {
	c.once.Do(func() { c.cancel(); close(c.events) })
	return nil
}

func (c *chanTun6) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	b, ok := <-c.in
	if !ok {
		return 0, errClosedTun
	}
	sizes[0] = copy(bufs[0][offset:], b)
	return 1, nil
}

func (c *chanTun6) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if len(p) == 0 || (p[0]>>4 != 4 && p[0]>>4 != 6) {
			continue
		}
		if c.mu != nil {
			c.mu.Lock()
		}
		inject(c.ep, append([]byte(nil), p...))
		if c.mu != nil {
			c.mu.Unlock()
		}
	}
	return len(bufs), nil
}

var errClosedTun = errors.New("e2e: tun closed")

// ---- hosts ----

// m6host is a machine on a segment: its own stack, TCP and UDP echo
// servers that record who they saw, optionally a DNS server, and it can
// open connections itself.
type m6host struct {
	name  string
	addrs []netip.Addr // v4 and maybe v6
	tcp   []uint16
	udp   []uint16
	zone  map[string]netip.Addr // a DNS server on :53 (nil = none)
	s     *stack.Stack
	ep    *channel.Endpoint

	mu      sync.Mutex
	seen    []netip.Addr // sources of echo connections/datagrams
	queries []dnsQuery
}

type dnsQuery struct {
	name string
	from netip.Addr
}

func (h *m6host) record(a net.Addr) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return
	}
	h.mu.Lock()
	h.seen = append(h.seen, ap.Addr().Unmap())
	h.mu.Unlock()
}

// sources the host's echo servers saw so far.
func (h *m6host) sources() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.seen)
}

// waitSource waits until the host's echo servers saw src.
func (h *m6host) waitSource(t *testing.T, src netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(echoTimeout * 4)
	for !slices.Contains(h.sources(), src) {
		if time.Now().After(deadline) {
			t.Fatalf("%s saw sources %v, want %s", h.name, h.sources(), src)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// dnsQueries the host's DNS server got so far.
func (h *m6host) dnsQueries() []dnsQuery {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.queries)
}

func (h *m6host) build(t *testing.T) {
	h.s = m6Stack(t)
	h.ep = channel.New(512, sp8MTU, "")
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if slices.ContainsFunc(h.addrs, netip.Addr.Is6) {
		routes = append(routes, netip.MustParsePrefix("::/0"))
	}
	m6NIC(t, h.s, 1, "eth0", h.ep, h.addrs, routes...)
	for _, a := range h.addrs {
		for _, port := range h.tcp {
			ln, err := gonet.ListenTCP(h.s, tcpip.FullAddress{NIC: 1, Addr: sp8Addr(a), Port: port}, netProto(a))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					h.record(c.RemoteAddr())
					go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
				}
			}()
		}
		for _, port := range h.udp {
			h.serveUDP(t, a, port, func(b []byte, from net.Addr) []byte { h.record(from); return b })
		}
		if h.zone != nil {
			h.serveUDP(t, a, 53, h.answer)
		}
	}
}

func (h *m6host) serveUDP(t *testing.T, a netip.Addr, port uint16, handle func([]byte, net.Addr) []byte) {
	c, err := gonet.DialUDP(h.s, &tcpip.FullAddress{NIC: 1, Addr: sp8Addr(a), Port: port}, nil, netProto(a))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := handle(append([]byte(nil), buf[:n]...), from); out != nil {
				_, _ = c.WriteTo(out, from)
			}
		}
	}()
}

// answer is the host's DNS server: A records of zone, NXDOMAIN otherwise.
func (h *m6host) answer(b []byte, from net.Addr) []byte {
	var q dnsmessage.Message
	if q.Unpack(b) != nil || len(q.Questions) != 1 {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(q.Questions[0].Name.String()), ".")
	if ap, err := netip.ParseAddrPort(from.String()); err == nil {
		h.mu.Lock()
		h.queries = append(h.queries, dnsQuery{name, ap.Addr().Unmap()})
		h.mu.Unlock()
	}
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true,
		RecursionDesired: q.RecursionDesired, RecursionAvailable: true}, Questions: q.Questions}
	a, ok := h.zone[name]
	switch {
	case !ok:
		r.RCode = dnsmessage.RCodeNameError
	case q.Questions[0].Type == dnsmessage.TypeA && a.Is4():
		r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name,
			Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: a.As4()}}}
	}
	out, err := r.Pack()
	if err != nil {
		return nil
	}
	return out
}

// dialTCP opens a TCP connection from the host (a LAN machine starting
// a conversation with the mesh).
func (h *m6host) dialTCP(to netip.Addr, port uint16, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return gonet.DialContextTCP(ctx, h.s, tcpip.FullAddress{NIC: 1, Addr: sp8Addr(to), Port: port}, netProto(to))
}

// reach retries until a TCP connection from the host to to:port carries
// an echo (within convergeTimeout) and returns it open.
func (h *m6host) reach(t *testing.T, to netip.Addr, port uint16) net.Conn {
	t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	var last error
	for time.Now().Before(deadline) {
		c, err := h.dialTCP(to, port, 2*time.Second*raceSlowdown)
		if err == nil {
			if err = echo(c); err == nil {
				return c
			}
			c.Close()
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s → %s:%d never echoed in %s: %v", h.name, to, port, convergeTimeout, last)
	return nil
}

// udpReach retries udpEcho until it works (within convergeTimeout).
func (h *m6host) udpReach(t *testing.T, to netip.Addr, port uint16) {
	t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	var err error
	for time.Now().Before(deadline) {
		if err = h.udpEcho(to, port, echoTimeout); err == nil {
			return
		}
	}
	t.Fatalf("%s → %s:%d/udp never echoed in %s: %v", h.name, to, port, convergeTimeout, err)
}

// udpEcho sends one datagram to to:port and waits for it back.
func (h *m6host) udpEcho(to netip.Addr, port uint16, timeout time.Duration) error {
	c, err := gonet.DialUDP(h.s, nil, &tcpip.FullAddress{NIC: 1, Addr: sp8Addr(to), Port: port}, netProto(to))
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	msg := []byte("relnet-m6 " + h.name)
	if _, err := c.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != string(msg) {
		return fmt.Errorf("udp echo: got %q", buf[:n])
	}
	return nil
}

// ---- segments and the hub ----

// m6seg is one network of a router site besides the mesh.
type m6seg struct {
	name     string
	prefixes []netip.Prefix // on-link (v4, maybe v6)
	router   []netip.Addr   // the router's addresses on it
	hosts    []*m6host
	dflt     bool // the router's default routes (v4 and, with a v6 prefix, v6) go here
}

func (g *m6seg) host(name string) *m6host {
	for _, h := range g.hosts {
		if h.name == name {
			return h
		}
	}
	return nil
}

// hub links the router's NIC on the segment (rep) with its hosts: a
// packet from the router goes to the host whose address is its
// destination; a packet from a host goes to the router, asking gate first
// if it is LAN → mesh.
func (g *m6seg) hub(t *testing.T, rep *channel.Endpoint, gate *lanGate, mu *sync.Mutex) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			b := readPkt(ctx, rep)
			if b == nil {
				return
			}
			p, ok := parsePkt(b)
			if !ok {
				continue
			}
			for _, h := range g.hosts {
				if slices.Contains(h.addrs, p.dst) {
					gate.saw(p)
					inject(h.ep, b)
					break
				}
			}
		}
	}()
	for _, h := range g.hosts {
		go func() {
			for {
				b := readPkt(ctx, h.ep)
				if b == nil {
					return
				}
				p, ok := parsePkt(b)
				if !ok {
					continue
				}
				if isMesh(p.dst) && !gate.allow(p) {
					continue
				}
				// One packet at a time into the router's stack (the race
				// tsan flagged here is the one of inboundPkt).
				mu.Lock()
				inject(rep, b)
				mu.Unlock()
			}
		}()
	}
}

// ---- LAN ingress (filter.LANIngress of the router agent) ----

// lanGate stands for F's nft chain: FromLAN rules {SrcPrefix, Src = the
// mesh destination, Ports/All}; a new TCP flow (SYN) or a UDP datagram
// from the LAN to a mesh address passes only with a rule, established
// flows pass, replies to what the mesh started pass. Set drops the flows
// no rule allows any more (conntrack -D, SP4).
type lanGate struct {
	mu      sync.Mutex
	rules   []filter.Rule
	sets    [][]filter.Rule
	flows   map[string]pkt  // LAN-started TCP flows (key of the LAN → mesh direction)
	related map[string]bool // replies to mesh-started flows
	removed bool
	denied  int
}

func newLANGate() *lanGate { return &lanGate{flows: map[string]pkt{}, related: map[string]bool{}} }

var _ filter.LANIngress = (*lanGate)(nil)

func (g *lanGate) Set(rules []filter.Rule) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range rules {
		if !r.FromLAN || !r.SrcPrefix.IsValid() || !r.Src.IsValid() {
			return fmt.Errorf("e2e: LAN ingress rule without FromLAN/SrcPrefix/Src: %+v", r)
		}
	}
	g.rules = slices.Clone(rules)
	g.sets = append(g.sets, slices.Clone(rules))
	for k, p := range g.flows {
		if !g.ruleLocked(p) {
			delete(g.flows, k)
		}
	}
	return nil
}

// new is the filter.NewLANIngressFunc of the router agent.
func (g *lanGate) new() filter.NewLANIngressFunc {
	return func(context.Context, execx.Runner, string, func() time.Time) (filter.LANIngress, func() error, error) {
		return g, func() error {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.removed, g.rules = true, nil
			clear(g.flows)
			return nil
		}, nil
	}
}

// current are the rules in force; setCount how many Set calls so far.
func (g *lanGate) current() []filter.Rule {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.rules)
}
func (g *lanGate) setCount() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.sets) }

func (g *lanGate) ruleLocked(p pkt) bool {
	for _, r := range g.rules {
		if r.FromLAN && r.SrcPrefix.Contains(p.src) && r.Src == p.dst && (r.All || slices.Contains(r.Ports, p.dpt)) {
			return true
		}
	}
	return false
}

// saw records a packet the router sends to the LAN (its reply is related).
func (g *lanGate) saw(p pkt) {
	if !isMesh(p.src) { // masqueraded: replies go to the router, not the mesh
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, lan := g.flows[p.rkey()]; lan {
		return // a reply to a LAN-started flow: that one lives in flows
	}
	if p.proto == 6 && !(p.syn && !p.ack) && !g.related[p.rkey()] {
		return // not the start of a mesh-started flow (e.g. a cut LAN flow's reply)
	}
	g.related[p.rkey()] = true
}

func (g *lanGate) allow(p pkt) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.related[p.key()] {
		return true
	}
	ok := false
	switch p.proto {
	case 6:
		if p.syn && !p.ack {
			ok = g.ruleLocked(p)
			if ok {
				g.flows[p.key()] = p
			}
		} else {
			_, ok = g.flows[p.key()]
		}
	case 17:
		ok = g.ruleLocked(p)
	}
	if !ok {
		g.denied++
	}
	return ok
}

// ---- forwarding (fwd.ForwarderV2 of the router agent) ----

// stackFwd6 is stackFwd for M6: UpWith turns on forwarding (IPv6 too with
// Config.IPv6) and masquerades towards every non-mesh NIC with SNAT (NAT66
// with IPv6), plus what leaves the mesh NIC from another source (LAN →
// mesh, SNAT to the router's mesh IP, Q6).
type stackFwd6 struct {
	mu   sync.Mutex
	s    *stack.Stack
	self netip.Addr
	nics []string
	log  []string
	on   bool
	cfg  fwd.Config
}

var _ fwd.ForwarderV2 = (*stackFwd6)(nil)

func (f *stackFwd6) Up(ctx context.Context, ifname string, snat bool) error {
	return f.UpWith(ctx, fwd.Config{Ifname: ifname, SNAT: snat})
}

func (f *stackFwd6) UpWith(ctx context.Context, c fwd.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, fmt.Sprintf("up %s snat=%v ipv6=%v", c.Ifname, c.SNAT, c.IPv6))
	if f.s == nil {
		return errors.New("e2e: Forwarder.Up before the dataplane")
	}
	if err := f.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		return fmt.Errorf("e2e: forwarding: %v", err)
	}
	f.s.IPTables().ReplaceTable(stack.NATID, natTable6(f.nics, c.SNAT, f.self, false), false)
	if c.IPv6 {
		if err := f.s.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true); err != nil {
			return fmt.Errorf("e2e: forwarding v6: %v", err)
		}
		f.s.IPTables().ReplaceTable(stack.NATID, natTable6(f.nics, c.SNAT, netip.Addr{}, true), true)
	}
	f.on, f.cfg = true, c
	return nil
}

func (f *stackFwd6) Down(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "down")
	if f.s == nil {
		return nil
	}
	_ = f.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, false)
	_ = f.s.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, false)
	f.s.IPTables().ReplaceTable(stack.NATID, natTable6(nil, false, netip.Addr{}, false), false)
	f.s.IPTables().ReplaceTable(stack.NATID, natTable6(nil, false, netip.Addr{}, true), true)
	f.on, f.cfg = false, fwd.Config{}
	return nil
}

// state is (forwarding on, its Config, calls so far).
func (f *stackFwd6) state() (bool, fwd.Config, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on, f.cfg, slices.Clone(f.log)
}

// natTable6 masquerades what leaves through nics (with snat) and, if self
// is valid, what leaves the mesh NIC from another source.
func natTable6(nics []string, snat bool, self netip.Addr, v6 bool) stack.Table {
	np := header.IPv4ProtocolNumber
	empty := stack.EmptyFilter4
	if v6 {
		np, empty = header.IPv6ProtocolNumber, stack.EmptyFilter6
	}
	accept := func() stack.Rule {
		return stack.Rule{Filter: empty(), Target: &stack.AcceptTarget{NetworkProtocol: np}}
	}
	masq := func(nic string) stack.Rule {
		f := empty()
		f.OutputInterface = nic
		f.OutputInterfaceMask = strings.Repeat("\xff", len(nic))
		return stack.Rule{Filter: f, Target: &stack.MasqueradeTarget{NetworkProtocol: np}}
	}
	var post []stack.Rule
	if snat {
		for _, n := range nics {
			post = append(post, masq(n))
		}
	}
	if self.IsValid() && self.Is4() == !v6 {
		r := masq("mesh")
		r.Filter.Src = sp8Addr(self)
		r.Filter.SrcMask = tcpip.AddrFromSlice(net.CIDRMask(self.BitLen(), self.BitLen()))
		r.Filter.SrcInvert = true
		post = append(post, r)
	}
	rules := []stack.Rule{accept(), accept(), accept()}
	postAt := len(rules)
	rules = append(rules, post...)
	under := len(rules)
	rules = append(rules, accept(), stack.Rule{Filter: empty(), Target: &stack.ErrorTarget{NetworkProtocol: np}})
	return stack.Table{
		Rules:         rules,
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: postAt},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: under},
	}
}

// ---- sites ----

// m6site is what a router agent forwards to.
type m6site struct {
	segs []*m6seg
	fwd  *stackFwd6
	gate *lanGate

	mu sync.Mutex
	rs *stack.Stack // the router's stack, once built

	// injMu serializes every packet that goes into the router's stack
	// (the hubs and WireGuard through chanTun6).
	injMu sync.Mutex
}

// office6 is a site with the office LAN 10.20.0.0/24 (router at
// 10.20.0.<k>; billing-db .5 with 5432 and 22; corp-dns .53 answering
// git.corp.example.com = 10.20.0.80; the printer .7 and a stranger .8,
// which only start conversations) and, with wan, the Internet
// 203.0.113.0/24 + 2001:2:113::/64 (router .k / ::k, a web host .10 /
// ::10 on :80 and a resolver .53 that knows example.org), the default.
func (m *m6env) office6(wan bool) *m6site {
	m3Slot(m.tt)
	k := byte(m.labs.Add(1))
	s := &m6site{fwd: &stackFwd6{}, gate: newLANGate()}
	s.segs = append(s.segs, &m6seg{name: "lan", prefixes: []netip.Prefix{officeLAN},
		router: []netip.Addr{netip.AddrFrom4([4]byte{10, 20, 0, k})},
		hosts: []*m6host{
			{name: "billing-db", addrs: []netip.Addr{billingDB}, tcp: []uint16{5432, 22}},
			{name: "corp-dns", addrs: []netip.Addr{corpDNS}, zone: map[string]netip.Addr{"git.corp.example.com": gitCorp}},
			{name: "printer", addrs: []netip.Addr{printerIP}},
			{name: "stranger", addrs: []netip.Addr{strangerIP}},
		}})
	if wan {
		r6 := internet6.Addr().As16()
		r6[15] = k
		s.segs = append(s.segs, &m6seg{name: "wan", prefixes: []netip.Prefix{internetNet, internet6}, dflt: true,
			router: []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 113, k}), netip.AddrFrom16(r6)},
			hosts: []*m6host{
				{name: "web", addrs: []netip.Addr{internetIP, internetIP6}, tcp: []uint16{80}},
				{name: "resolver", addrs: []netip.Addr{inetDNS}, zone: map[string]netip.Addr{"example.org": internetIP}},
			}})
	}
	for _, g := range s.segs {
		s.fwd.nics = append(s.fwd.nics, g.name)
	}
	return s
}

func (s *m6site) seg(name string) *m6seg {
	for _, g := range s.segs {
		if g.name == name {
			return g
		}
	}
	return nil
}

// host is the site's host called name (on any segment).
func (s *m6site) host(name string) *m6host {
	for _, g := range s.segs {
		if h := g.host(name); h != nil {
			return h
		}
	}
	return nil
}

// stack is the router's stack (nil before its dataplane).
func (s *m6site) stack() *stack.Stack { s.mu.Lock(); defer s.mu.Unlock(); return s.rs }

// build makes the router's stack for mesh addresses self (and self6):
// NIC 1 "mesh" on meshEP (100.64.0.0/10, fc00::/7) and one NIC per
// segment, hub-linked to its hosts.
func (s *m6site) build(t *testing.T, self, self6 netip.Addr, meshEP *channel.Endpoint) *stack.Stack {
	r := m6Stack(t)
	m6NIC(t, r, 1, "mesh", meshEP, []netip.Addr{self, self6}, meshV4, ulaAll)
	for i, g := range s.segs {
		ep := channel.New(512, sp8MTU, "")
		routes := slices.Clone(g.prefixes)
		if g.dflt {
			routes = append(routes, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
		}
		m6NIC(t, r, tcpip.NICID(i+2), g.name, ep, g.router, routes...)
		for _, h := range g.hosts {
			h.build(t)
		}
		g.hub(t, ep, s.gate, &s.injMu)
	}
	s.fwd.mu.Lock()
	s.fwd.s, s.fwd.self = r, self
	s.fwd.mu.Unlock()
	s.mu.Lock()
	s.rs = r
	s.mu.Unlock()
	return r
}

// stackDial is a dialer on a gVisor stack (the router's resolver reaching
// its LAN's DNS server, or a peer through the mesh).
func stackDial(s *stack.Stack) func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	return func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
		fa := tcpip.FullAddress{Addr: sp8Addr(addr.Addr().Unmap()), Port: addr.Port()}
		if strings.HasPrefix(network, "udp") {
			return gonet.DialUDP(s, nil, &fa, netProto(addr.Addr().Unmap()))
		}
		return gonet.DialContextTCP(ctx, s, fa, netProto(addr.Addr().Unmap()))
	}
}

// stackListen opens UDP and TCP on addr in s (Deps.DNSListen of a router).
func stackListen(s *stack.Stack, addr netip.AddrPort) (net.PacketConn, net.Listener, error) {
	fa := tcpip.FullAddress{Addr: sp8Addr(addr.Addr()), Port: addr.Port()}
	pc, err := gonet.DialUDP(s, &fa, nil, netProto(addr.Addr()))
	if err != nil {
		return nil, nil, fmt.Errorf("udp %s: %v", addr, err)
	}
	ln, err := gonet.ListenTCP(s, fa, netProto(addr.Addr()))
	if err != nil {
		pc.Close()
		return nil, nil, fmt.Errorf("tcp %s: %v", addr, err)
	}
	return pc, ln, nil
}
