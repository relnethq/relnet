package e2e

// M7 offices (E1): LAN A 10.1.0.0/24 behind r1 and LAN B 10.2.0.0/24
// behind r2, hosts without relnet on a 1500-byte LAN
// while the tunnel is 1280 (sp8MTU), and what a Linux router's nft does,
// done by the hub between the router's stack and its hosts (as in M6,
// m6site_test.go, where the hub stands for the LAN → mesh chain):
//
//   - siteLAN (filter.LANIngress of the router agent): LAN → mesh rules of
//     M6 (Src = the mesh destination) and site-to-site ones (DstPrefix = a
//     LAN behind another router, PROTOCOL-M7 §5.3); KeepSrc rules go to
//     @lan_keep: the router's NAT does not masquerade those pairs;
//   - siteGate (filter.Site of the router agent): mesh → LAN with a real
//     LAN source (Rule{Src, SrcPrefix, Dst, Ports}); a packet from another
//     office's LAN that no rule allows is dropped, also when the router's
//     stack would forward it; clampMSS turns the MSS clamp on;
//   - siteFwd (fwd.ForwarderV3): forwarding on and the masquerade of
//     PROTOCOL-M7 §4.2: towards a LAN NIC with SNAT, except the router's
//     routes when SNATRoutes is false; towards the WAN (exit) always with
//     SNAT; LAN → mesh from another source, except @lan_keep;
//   - the LAN filters ICMP "fragmentation needed" (SP3): without the MSS
//     clamp a bulk TCP transfer across the two LANs stalls;
//   - the routes the agent installs through netcfg (site_routes,
//     return_routes, accepted routes) go to the router's stack
//     (routeSync), so a missing site route really means no way there.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"relnet/internal/execx"
	execfake "relnet/internal/execx/fake"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/netcfg"
	netcfgfake "relnet/internal/netcfg/fake"
)

// Addresses of the M7 offices.
var (
	officeA    = netip.MustParsePrefix("10.1.0.0/24")
	officeB    = netip.MustParsePrefix("10.2.0.0/24")
	a1IP       = netip.MustParseAddr("10.1.0.7")
	printerAIP = netip.MustParseAddr("10.1.0.8")
	b1IP       = netip.MustParseAddr("10.2.0.5")
)

// lanMTU is the offices' MTU; the tunnel's is sp8MTU (1280).
const lanMTU = 1500

// Ports of the offices' hosts: b1 serves https and ssh (§0.3), a1 ssh;
// every host has a discard port that counts bytes (the scp of §0.7).
const (
	portHTTPS   = 443
	portSSH     = 22
	portSyslog  = 514
	portDiscard = 9
)

// ---- hosts ----

// m7host is a host of an office: M6's (echo servers that record sources)
// on a 1500-byte LAN, plus a TCP discard server that counts what it got.
type m7host struct {
	*m6host
	discarded atomic.Int64
}

func (h *m7host) build(t *testing.T) {
	h.s = m6Stack(t)
	h.ep = channel.New(512, lanMTU, "")
	m6NIC(t, h.s, 1, "eth0", h.ep, h.addrs, netip.MustParsePrefix("0.0.0.0/0"))
	for _, a := range h.addrs {
		for _, port := range h.tcp {
			h.serveTCP(t, a, port, func(c net.Conn) { _, _ = io.Copy(c, c) })
		}
		h.serveTCP(t, a, portDiscard, func(c net.Conn) {
			buf := make([]byte, 32<<10)
			for {
				n, err := c.Read(buf)
				h.discarded.Add(int64(n))
				if err != nil {
					return
				}
			}
		})
		for _, port := range h.udp {
			h.serveUDP(t, a, port, func(b []byte, from net.Addr) []byte { h.record(from); return b })
		}
	}
}

func (h *m7host) serveTCP(t *testing.T, a netip.Addr, port uint16, handle func(net.Conn)) {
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
			go func() { defer c.Close(); handle(c) }()
		}
	}()
}

// lastSource is the last source the host's servers saw (invalid = none).
func (h *m7host) lastSource() netip.Addr {
	s := h.sources()
	if len(s) == 0 {
		return netip.Addr{}
	}
	return s[len(s)-1]
}

// bulkTo writes n bytes from the host to to:portDiscard (the scp of
// §0.7) and reports whether to's discard server got them all within
// within: false = the transfer stalled (or failed: err).
func (h *m7host) bulkTo(to *m7host, n int, within time.Duration) (bool, error) {
	c, err := h.dialTCP(to.addrs[0], portDiscard, convergeTimeout)
	if err != nil {
		return false, err
	}
	defer c.Close()
	base := to.discarded.Load()
	go func() {
		buf := make([]byte, 16<<10)
		for sent := 0; sent < n; {
			_ = c.SetWriteDeadline(time.Now().Add(within))
			k, err := c.Write(buf[:min(len(buf), n-sent)])
			sent += k
			if err != nil {
				return
			}
		}
	}()
	deadline := time.Now().Add(within)
	for to.discarded.Load()-base < int64(n) {
		if time.Now().After(deadline) {
			return false, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true, nil
}

// ---- the LAN → mesh gate (filter.LANIngress, with site-to-site) ----

// siteLAN is lanGate (m6site_test.go) with M7's rules: DstPrefix (a LAN
// behind another router) and KeepSrc (@lan_keep). Set also refreshes the
// router's NAT (keep pairs are not masqueraded).
type siteLAN struct {
	site *m7site

	mu      sync.Mutex
	real    filter.LANIngress // F's userspace LAN ingress: gives the TUN's engine the keep rules
	rules   []filter.Rule
	sets    int
	flows   map[string]pkt  // LAN-started TCP flows
	related map[string]bool // replies to flows started from outside
	denied  int
}

var _ filter.LANIngress = (*siteLAN)(nil)

func (g *siteLAN) Set(rules []filter.Rule) error {
	for _, r := range rules {
		if !r.FromLAN || !r.SrcPrefix.IsValid() || !r.Src.IsValid() {
			return fmt.Errorf("e2e: LAN ingress rule without FromLAN/SrcPrefix/Src: %+v", r)
		}
	}
	g.mu.Lock()
	if g.real != nil {
		if err := g.real.Set(rules); err != nil {
			g.mu.Unlock()
			return err
		}
	}
	g.rules = slices.Clone(rules)
	g.sets++
	for k, p := range g.flows {
		if !g.ruleLocked(p) {
			delete(g.flows, k) // conntrack -D of the flows no rule allows
		}
	}
	g.mu.Unlock()
	g.site.refreshNAT()
	return nil
}

// new also opens F's userspace LAN ingress on the router's TUN (nft
// through a fake runner): the hub stands for the kernel's nft table, but
// the engine of the TUN sees the unmasqueraded (KeepSrc) flows first and
// must get their rules, as with relnet up -backend userspace.
func (g *siteLAN) new() filter.NewLANIngressFunc {
	return func(ctx context.Context, _ execx.Runner, ifname string, now func() time.Time) (filter.LANIngress, func() error, error) {
		real, remove, err := filter.NewLANIngress(ctx, &execfake.Runner{}, ifname, now)
		if err != nil {
			return nil, nil, err
		}
		g.mu.Lock()
		g.real = real
		g.mu.Unlock()
		return g, func() error {
			g.mu.Lock()
			g.real = nil
			g.rules = nil
			clear(g.flows)
			g.mu.Unlock()
			g.site.refreshNAT()
			return remove()
		}, nil
	}
}

func (g *siteLAN) current() []filter.Rule {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.rules)
}

func (g *siteLAN) match(r filter.Rule, p pkt) bool {
	if !r.FromLAN || !r.SrcPrefix.Contains(p.src) || !(r.All || slices.Contains(r.Ports, p.dpt)) {
		return false
	}
	if r.DstPrefix.IsValid() {
		return r.DstPrefix.Contains(p.dst)
	}
	return r.Src == p.dst
}

func (g *siteLAN) ruleLocked(p pkt) bool {
	return slices.ContainsFunc(g.rules, func(r filter.Rule) bool { return g.match(r, p) })
}

// keep are the (LAN source prefix, destination) pairs of @lan_keep.
func (g *siteLAN) keep() [][2]netip.Prefix {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out [][2]netip.Prefix
	for _, r := range g.rules {
		if !r.KeepSrc {
			continue
		}
		dst := r.DstPrefix
		if !dst.IsValid() {
			dst = netip.PrefixFrom(r.Src, r.Src.BitLen())
		}
		out = append(out, [2]netip.Prefix{r.SrcPrefix, dst})
	}
	return out
}

// saw records a packet the router sends to its LAN: the reply to it is
// related (a flow the mesh or the other office started).
func (g *siteLAN) saw(p pkt) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, lan := g.flows[p.rkey()]; lan {
		return
	}
	if p.proto == 6 && !(p.syn && !p.ack) && !g.related[p.rkey()] {
		return
	}
	g.related[p.rkey()] = true
}

// isReply: p (towards the LAN) answers a flow the LAN started.
func (g *siteLAN) isReply(p pkt) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.flows[p.rkey()]
	return ok || (p.proto == 17 && g.ruleLocked(pkt{v4: p.v4, proto: 17, src: p.dst, dst: p.src, sport: p.dpt, dpt: p.sport}))
}

// allow decides a packet from the LAN that leaves it (to the mesh or to
// another office).
func (g *siteLAN) allow(p pkt) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.related[p.key()] {
		return true
	}
	ok := false
	switch p.proto {
	case 6:
		if p.syn && !p.ack {
			if ok = g.ruleLocked(p); ok {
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

// ---- the mesh → LAN gate of site rules (filter.Site) ----

// siteGate is F's filter.Site on a router: mesh → LAN flows whose source
// is another office's LAN (real source) pass only with a rule.
type siteGate struct {
	mu      sync.Mutex
	real    filter.Site // F's userspace site rules: gives the TUN's engine the site rules
	rules   []filter.Rule
	clamp   bool
	sets    int
	removed bool
	flows   map[string]bool // allowed flows (key of the mesh → LAN direction)
	denied  int
}

var _ filter.Site = (*siteGate)(nil)

func (g *siteGate) Set(in []filter.Rule, clampMSS bool) error {
	for _, r := range in {
		if !r.Src.IsValid() || !r.SrcPrefix.IsValid() || !r.Dst.IsValid() {
			return fmt.Errorf("e2e: site rule without Src/SrcPrefix/Dst: %+v", r)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.real != nil {
		if err := g.real.Set(in, clampMSS); err != nil {
			return err
		}
	}
	g.rules, g.clamp = slices.Clone(in), clampMSS
	g.sets++
	for k := range g.flows {
		delete(g.flows, k) // revoked rules cut (conntrack -D); allowed ones re-open on their next packet
	}
	return nil
}

// new also opens F's userspace site rules on the router's TUN (see
// siteLAN.new): the engine forwards mesh → LAN flows with a LAN source
// only with a site rule.
func (g *siteGate) new() filter.NewSiteFunc {
	return func(ctx context.Context, _ execx.Runner, ifname string, now func() time.Time) (filter.Site, func() error, error) {
		real, remove, err := filter.NewSite(ctx, &execfake.Runner{}, ifname, now)
		if err != nil {
			return nil, nil, err
		}
		g.mu.Lock()
		g.real = real
		g.mu.Unlock()
		return g, func() error {
			g.mu.Lock()
			g.real = nil
			g.rules, g.clamp, g.removed = nil, false, true
			clear(g.flows)
			g.mu.Unlock()
			return remove()
		}, nil
	}
}

func (g *siteGate) state() (rules []filter.Rule, clamp bool, sets int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.rules), g.clamp, g.sets
}

func (g *siteGate) clamping() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.clamp }

// allow decides a packet the router forwards to its LAN with a source
// from another LAN (not the mesh, not this LAN). Established flows pass
// both ways (the reply direction never comes here: it leaves the LAN).
func (g *siteGate) allow(p pkt) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.flows[p.key()] {
		return true
	}
	ok := slices.ContainsFunc(g.rules, func(r filter.Rule) bool {
		return r.SrcPrefix.Contains(p.src) && r.Dst.Contains(p.dst) && (r.All || slices.Contains(r.Ports, p.dpt))
	})
	if ok {
		if p.proto == 6 && !(p.syn && !p.ack) {
			ok = false // a TCP flow must start with a SYN
		} else {
			g.flows[p.key()] = true
		}
	}
	if !ok {
		g.denied++
	}
	return ok
}

// ---- forwarding and NAT (fwd.ForwarderV3) ----

// siteFwd is stackFwd6 with M7's split masquerade (PROTOCOL-M7 §4.2) and
// @lan_keep: the NAT table is rebuilt from its Config and the LAN gate's
// keep pairs.
type siteFwd struct {
	site *m7site

	mu  sync.Mutex
	on  bool
	cfg fwd.Config
	log []string
}

var _ fwd.ForwarderV3 = (*siteFwd)(nil)

func (f *siteFwd) Up(ctx context.Context, ifname string, snat bool) error {
	return f.UpWith(ctx, fwd.Config{Ifname: ifname, SNAT: snat})
}

func (f *siteFwd) UpWith(_ context.Context, c fwd.Config) error {
	s := f.site.stack()
	if s == nil {
		return fmt.Errorf("e2e: Forwarder.Up before the dataplane")
	}
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		return fmt.Errorf("e2e: forwarding: %v", err)
	}
	f.mu.Lock()
	f.on, f.cfg = true, c
	f.log = append(f.log, fmt.Sprintf("up %s snat=%v snat_routes=%v routes=%v", c.Ifname, c.SNAT, c.SNATRoutes, c.Routes))
	f.mu.Unlock()
	f.site.refreshNAT()
	return nil
}

func (f *siteFwd) SetRoutes(_ context.Context, routes []netip.Prefix) error {
	f.mu.Lock()
	f.cfg.Routes = slices.Clone(routes)
	f.log = append(f.log, fmt.Sprintf("routes %v", routes))
	f.mu.Unlock()
	f.site.refreshNAT()
	return nil
}

func (f *siteFwd) Down(context.Context) error {
	f.mu.Lock()
	f.on, f.cfg = false, fwd.Config{}
	f.log = append(f.log, "down")
	f.mu.Unlock()
	if s := f.site.stack(); s != nil {
		_ = s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, false)
	}
	f.site.refreshNAT()
	return nil
}

func (f *siteFwd) state() (bool, fwd.Config, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on, f.cfg, slices.Clone(f.log)
}

// natTable7 is the IPv4 NAT of a router (PROTOCOL-M7 §4.2-§4.3). gVisor
// does not match the output interface in POSTROUTING (only in OUTPUT and
// FORWARD), so where a packet goes is told by its destination: the mesh
// (100.64.0.0/10 and the routes the agent installed: other offices), a
// LAN segment, or else the Internet (the exit's WAN). In order:
//
//   - @lan_keep pairs (LAN source, destination): accept (no masquerade);
//   - towards the mesh from another source (LAN → mesh, site-to-site):
//     masquerade to the router's mesh IP; from itself, accept;
//   - towards a LAN segment: with SNAT, masquerade, except towards Routes
//     when SNATRoutes is false (Routes empty = M6: SNAT decides alone);
//   - anything else (the exit's Internet), with a WAN and SNAT:
//     masquerade, always (H6: the exit always masquerades).
func natTable7(on bool, c fwd.Config, lans []netip.Prefix, wan bool, mesh []netip.Prefix, self netip.Addr, keep [][2]netip.Prefix) stack.Table {
	np := header.IPv4ProtocolNumber
	mask := func(p netip.Prefix) tcpip.Address { return tcpip.AddrFromSlice(net.CIDRMask(p.Bits(), 32)) }
	rule := func(src, dst netip.Prefix, srcInvert bool, masq bool) stack.Rule {
		f := stack.EmptyFilter4()
		if src.IsValid() {
			f.Src, f.SrcMask, f.SrcInvert = sp8Addr(src.Masked().Addr()), mask(src), srcInvert
		}
		if dst.IsValid() {
			f.Dst, f.DstMask = sp8Addr(dst.Masked().Addr()), mask(dst)
		}
		if masq {
			return stack.Rule{Filter: f, Target: &stack.MasqueradeTarget{NetworkProtocol: np}}
		}
		return stack.Rule{Filter: f, Target: &stack.AcceptTarget{NetworkProtocol: np}}
	}
	accept := func() stack.Rule { return rule(netip.Prefix{}, netip.Prefix{}, false, false) }
	var post []stack.Rule
	if self.IsValid() && self.Is4() {
		me := netip.PrefixFrom(self, 32)
		for _, k := range keep {
			post = append(post, rule(k[0], k[1], false, false))
		}
		for _, d := range mesh {
			post = append(post, rule(me, d, true, true), rule(netip.Prefix{}, d, false, false))
		}
	}
	if on && c.SNAT {
		for _, l := range lans {
			if !c.SNATRoutes && len(c.Routes) > 0 {
				for _, r := range c.Routes {
					if r.Addr().Is4() {
						post = append(post, rule(netip.Prefix{}, r, false, false))
					}
				}
			}
			post = append(post, rule(netip.Prefix{}, l, false, true))
		}
		if wan {
			post = append(post, rule(netip.Prefix{}, netip.Prefix{}, false, true))
		}
	}
	rules := []stack.Rule{accept(), accept(), accept()}
	postAt := len(rules)
	rules = append(rules, post...)
	under := len(rules)
	rules = append(rules, accept(), stack.Rule{Filter: stack.EmptyFilter4(), Target: &stack.ErrorTarget{NetworkProtocol: np}})
	return stack.Table{
		Rules:         rules,
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: postAt},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: under},
	}
}

// ---- routes from netcfg into the router's stack ----

// routeSync is the netcfg of a router agent: the fake (what the agent
// asked, for assertions) and, on every SetRoutes, the router stack's
// route table (mesh routes on the mesh NIC, the agent's routes too, the
// segments on theirs).
type routeSync struct {
	*netcfgfake.Configurator
	site *m7site

	mu     sync.Mutex
	routes []netip.Prefix
}

var _ netcfg.Configurator = (*routeSync)(nil)

func (r *routeSync) SetRoutes(ctx context.Context, ifname string, routes []netip.Prefix) error {
	if err := r.Configurator.SetRoutes(ctx, ifname, routes); err != nil {
		return err
	}
	r.mu.Lock()
	r.routes = slices.Clone(routes)
	r.mu.Unlock()
	r.site.refreshRoutes()
	r.site.refreshNAT()
	return nil
}

// installed are the routes the agent has on its interface now.
func (r *routeSync) installed() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.routes)
}

// ---- segments ----

// m7seg is one network of an office router besides the mesh.
type m7seg struct {
	name   string
	prefix netip.Prefix
	router netip.Addr // the router's address on it
	hosts  []*m7host
	wan    bool // the Internet (exit node): default route, always masqueraded
}

func (g *m7seg) host(name string) *m7host {
	for _, h := range g.hosts {
		if h.name == name {
			return h
		}
	}
	return nil
}

// isFragNeeded: ICMPv4 destination unreachable, fragmentation needed (the
// office LANs filter it, SP3).
func isFragNeeded(b []byte) bool {
	if len(b) < 22 || b[0]>>4 != 4 || b[9] != 1 {
		return false
	}
	ihl := int(b[0]&0xf) * 4
	return len(b) >= ihl+2 && b[ihl] == 3 && b[ihl+1] == 4
}

// clampMSS lowers the MSS option of an IPv4 TCP SYN to at most mss (nft's
// "tcp option maxseg size set rt mtu" on a 1280 route: 1240) and fixes the
// checksum; it reports whether it changed b.
func clampMSS(b []byte, mss uint16) bool {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != 6 {
		return false
	}
	ihl := int(b[0]&0xf) * 4
	if len(b) < ihl+20 || b[ihl+13]&0x02 == 0 {
		return false
	}
	tcpb := b[ihl:]
	doff := int(tcpb[12]>>4) * 4
	if doff < 20 || len(tcpb) < doff {
		return false
	}
	changed := false
	for o := 20; o < doff; {
		switch kind := tcpb[o]; {
		case kind == 0:
			o = doff
		case kind == 1:
			o++
		case o+1 >= doff || tcpb[o+1] < 2:
			o = doff
		default:
			l := int(tcpb[o+1])
			if kind == 2 && l == 4 && o+4 <= doff && binary.BigEndian.Uint16(tcpb[o+2:]) > mss {
				binary.BigEndian.PutUint16(tcpb[o+2:], mss)
				changed = true
			}
			o += l
		}
	}
	if changed {
		total := int(binary.BigEndian.Uint16(b[2:]))
		seg := b[ihl:min(total, len(b))]
		seg[16], seg[17] = 0, 0
		src, dst := tcpip.AddrFrom4Slice(b[12:16]), tcpip.AddrFrom4Slice(b[16:20])
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(seg)))
		xsum = checksumAdd(xsum, seg)
		binary.BigEndian.PutUint16(seg[16:], ^xsum)
	}
	return changed
}

// checksumAdd adds b to the ones' complement sum x (RFC 1071).
func checksumAdd(x uint16, b []byte) uint16 {
	sum := uint32(x)
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// meshMSS is the MSS the clamp sets: the tunnel's MTU minus the IPv4 and
// TCP headers.
const meshMSS = sp8MTU - 40

// hub links the router's NIC on segment g with its hosts, doing the
// router's nft (see the top of this file). Packets into the router's
// stack go one at a time (site.injMu).
func (s *m7site) hub(t *testing.T, g *m7seg, rep *channel.Endpoint) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	local := func(a netip.Addr) bool { return g.prefix.Contains(a) || isMesh(a) || g.wan }
	go func() { // router → hosts
		for {
			b := s.readPkt(ctx, rep)
			if b == nil {
				return
			}
			p, ok := parsePkt(b)
			if !ok || isFragNeeded(b) {
				continue
			}
			if !g.wan && p.v4 && !local(p.src) && p.src != g.router && !s.lan.isReply(p) && !s.site.allow(p) {
				continue // another office's LAN without a site rule (mesh → LAN chain)
			}
			if s.site.clamping() {
				clampMSS(b, meshMSS)
			}
			for _, h := range g.hosts {
				if slices.Contains(h.addrs, p.dst) {
					s.lan.saw(p)
					s.injMu.Lock()
					inject(h.ep, b)
					s.injMu.Unlock()
					break
				}
			}
		}
	}()
	for _, h := range g.hosts {
		go func() { // host → router
			for {
				b := s.readPkt(ctx, h.ep)
				if b == nil {
					return
				}
				p, ok := parsePkt(b)
				if !ok || isFragNeeded(b) {
					continue
				}
				if !g.wan && !g.prefix.Contains(p.dst) && p.dst != g.router && !s.lan.allow(p) {
					continue // LAN → mesh / other office without a rule
				}
				if s.site.clamping() {
					clampMSS(b, meshMSS)
				}
				s.injMu.Lock()
				inject(rep, b)
				s.injMu.Unlock()
			}
		}()
	}
}

// readPkt is readPkt with the packet released under injMu. It was meant to
// hide the race that inboundPkt explains and avoids.
func (s *m7site) readPkt(ctx context.Context, ep *channel.Endpoint) []byte {
	pb := ep.ReadContext(ctx)
	if pb == nil {
		return nil
	}
	s.injMu.Lock()
	defer s.injMu.Unlock()
	v := pb.ToView()
	b := append([]byte(nil), v.AsSlice()...)
	v.Release()
	pb.DecRef()
	return b
}

// chanTun7 is chanTun6 (the router's tun on its stack's mesh NIC) with
// the reads of m7site.readPkt, named as the agent's Dataplane.Ifname:
// filter.Wrap registers the engine under it, and the router's userspace
// LANIngress and Site find it by that name.
type chanTun7 struct {
	*chanTun6
	name string
}

func (c *chanTun7) Name() (string, error) { return c.name, nil }

// officeIfnames numbers the office routers' interfaces: the engine
// registry of filter.Wrap is per process, and tests run in parallel.
var officeIfnames atomic.Int64

// officeIfname is a unique interface name (≤ 15 bytes) for router label.
func officeIfname(label string) string {
	n := fmt.Sprintf("rt%d-%s", officeIfnames.Add(1), label)
	return n[:min(len(n), 15)]
}

func newChanTun7(s *m7site, ep *channel.Endpoint, name string) *chanTun7 {
	ctx, cancel := context.WithCancel(context.Background())
	ct := &chanTun6{ep: ep, events: make(chan tun.Event, 1), in: make(chan []byte, 256), cancel: cancel, mu: s.injMu}
	ct.events <- tun.EventUp
	go func() {
		defer close(ct.in)
		for {
			b := s.readPkt(ctx, ep)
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
	return &chanTun7{ct, name}
}

// ---- offices ----

// m7site is an office router's surroundings.
type m7site struct {
	segs []*m7seg
	lan  *siteLAN
	site *siteGate
	fwd  *siteFwd
	net  *routeSync

	mu   sync.Mutex
	rs   *stack.Stack
	self netip.Addr

	injMu *sync.Mutex // m7InjMu
}

// m7InjMu serializes every packet into (and every packet released from)
// the stacks of every office router of the test binary. It did not cover the
// stacks of the other harnesses, which share gVisor's buffer pool: what
// avoids the race is inboundPkt.
var m7InjMu sync.Mutex

func newM7site(segs ...*m7seg) *m7site {
	s := &m7site{segs: segs, site: &siteGate{flows: map[string]bool{}}, injMu: &m7InjMu}
	s.lan = &siteLAN{site: s, flows: map[string]pkt{}, related: map[string]bool{}}
	s.fwd = &siteFwd{site: s}
	s.net = &routeSync{Configurator: &netcfgfake.Configurator{}, site: s}
	return s
}

// officeSite is office A (10.1.0.0/24: a1 .7 with :22 and :443, the
// printer .8) or B (10.2.0.0/24: b1 .5 with :443 and :22), router at .1;
// with wan, the Internet segment of M5/M6 (an exit node's).
func officeSite(which byte, wan bool) *m7site {
	var lan *m7seg
	switch which {
	case 'A':
		lan = &m7seg{name: "lan", prefix: officeA, router: netip.MustParseAddr("10.1.0.1"), hosts: []*m7host{
			{m6host: &m6host{name: "a1", addrs: []netip.Addr{a1IP}, tcp: []uint16{portSSH, portHTTPS}, udp: []uint16{portSyslog}}},
			{m6host: &m6host{name: "printer", addrs: []netip.Addr{printerAIP}}},
		}}
	case 'B':
		lan = &m7seg{name: "lan", prefix: officeB, router: netip.MustParseAddr("10.2.0.1"), hosts: []*m7host{
			{m6host: &m6host{name: "b1", addrs: []netip.Addr{b1IP}, tcp: []uint16{portHTTPS, portSSH}, udp: []uint16{portSyslog}}},
		}}
	default:
		panic("officeSite: A or B")
	}
	segs := []*m7seg{lan}
	if wan {
		segs = append(segs, &m7seg{name: "wan", prefix: internetNet, router: netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", 100+which-'A')), wan: true,
			hosts: []*m7host{{m6host: &m6host{name: "web", addrs: []netip.Addr{internetIP}, tcp: []uint16{80}}}}})
	}
	return newM7site(segs...)
}

func (s *m7site) host(name string) *m7host {
	for _, g := range s.segs {
		if h := g.host(name); h != nil {
			return h
		}
	}
	return nil
}

// lanIP is the router's address on its office LAN.
func (s *m7site) lanIP() netip.Addr { return s.segs[0].router }

// wanIP is the router's Internet address (invalid without a WAN).
func (s *m7site) wanIP() netip.Addr {
	for _, g := range s.segs {
		if g.wan {
			return g.router
		}
	}
	return netip.Addr{}
}

func (s *m7site) stack() *stack.Stack { s.mu.Lock(); defer s.mu.Unlock(); return s.rs }

// build makes the router's stack for mesh address self: NIC 1 "mesh" on
// meshEP (MTU sp8MTU) and one NIC per segment (MTU lanMTU), hub-linked to
// its hosts.
func (s *m7site) build(t *testing.T, self netip.Addr, meshEP *channel.Endpoint) *stack.Stack {
	r := m6Stack(t)
	m6NIC(t, r, 1, "mesh", meshEP, []netip.Addr{self}, meshV4)
	s.mu.Lock()
	s.rs, s.self = r, self
	s.mu.Unlock()
	for i, g := range s.segs {
		ep := channel.New(512, lanMTU, "")
		m6NIC(t, r, tcpip.NICID(i+2), g.name, ep, []netip.Addr{g.router})
		for _, h := range g.hosts {
			h.build(t)
		}
		s.hub(t, g, ep)
	}
	s.refreshRoutes()
	s.refreshNAT()
	return r
}

// refreshRoutes rebuilds the router stack's route table: longest prefix
// first (gVisor takes the first match).
func (s *m7site) refreshRoutes() {
	rs := s.stack()
	if rs == nil {
		return
	}
	type rt struct {
		p   netip.Prefix
		nic tcpip.NICID
	}
	var all []rt
	for i, g := range s.segs {
		all = append(all, rt{g.prefix, tcpip.NICID(i + 2)})
		if g.wan {
			all = append(all, rt{netip.MustParsePrefix("0.0.0.0/0"), tcpip.NICID(i + 2)})
		}
	}
	all = append(all, rt{meshV4, 1})
	for _, p := range s.net.installed() {
		if p.Addr().Is4() {
			all = append(all, rt{p.Masked(), 1})
		}
	}
	slices.SortStableFunc(all, func(a, b rt) int { return b.p.Bits() - a.p.Bits() })
	table := make([]tcpip.Route, 0, len(all))
	for _, r := range all {
		sub := tcpip.AddressWithPrefix{Address: sp8Addr(r.p.Addr()), PrefixLen: r.p.Bits()}.Subnet()
		table = append(table, tcpip.Route{Destination: sub, NIC: r.nic})
	}
	rs.SetRouteTable(table)
}

// refreshNAT rebuilds the router stack's IPv4 NAT from the forwarder's
// Config, the LAN gate's @lan_keep and the routes the agent installed.
func (s *m7site) refreshNAT() {
	rs := s.stack()
	if rs == nil {
		return
	}
	s.mu.Lock()
	self := s.self
	s.mu.Unlock()
	on, c, _ := s.fwd.state()
	var lans []netip.Prefix
	wan := false
	for _, g := range s.segs {
		if g.wan {
			wan = true
		} else {
			lans = append(lans, g.prefix)
		}
	}
	mesh := []netip.Prefix{meshV4}
	for _, p := range s.net.installed() {
		if p.Addr().Is4() && !slices.ContainsFunc(lans, func(l netip.Prefix) bool { return l.Overlaps(p) }) {
			mesh = append(mesh, p.Masked())
		}
	}
	rs.IPTables().ReplaceTable(stack.NATID, natTable7(on, c, lans, wan, mesh, self, s.lan.keep()), false)
}
