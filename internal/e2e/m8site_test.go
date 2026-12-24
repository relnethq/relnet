package e2e

// M8 offices (E1). The hosts, the LAN gate (siteLAN) and the site gate
// (siteGate) are M7's (m7site_test.go), which look at addresses and not at
// families; what M8 adds is here:
//
//   - both families on the office LAN: routes, masquerade (siteFwd8: NAT66
//     split by Routes like the IPv4 one, IPv6 forwarding only with Forward6
//     or a translator), MSS clamp (1220 for IPv6) and a LAN that filters
//     ICMPv6 "packet too big" too;
//   - viaDev, the relnet-via of a router with a site: the production
//     translator (via.New) behind a NIC of the router's stack. gVisor has
//     no policy routing, so the LAN's answers are taken on their way to the
//     mesh interface when their connection came out of the translator: what
//     the ct mark 0x5a and table 90 do on Linux (PROTOCOL-M8 §8.6).
//
// Two pairs of offices: dual-stack A 10.1.0.0/24 +
// fd10:a::/64 and B 10.2.0.0/24 + fd10:b::/64, and two branches with the
// same 192.168.1.0/24 and the same host .10.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"relnet/internal/acl"
	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/via"
)

// Addresses of the M8 offices.
var (
	officeA6   = netip.MustParsePrefix("fd10:a::/64")
	officeB6   = netip.MustParsePrefix("fd10:b::/64")
	a1IP6      = netip.MustParseAddr("fd10:a::7")
	printerIP6 = netip.MustParseAddr("fd10:a::8")
	b1IP6      = netip.MustParseAddr("fd10:b::5")

	branchLAN = netip.MustParsePrefix("192.168.1.0/24") // of both branches
	branchNAS = netip.MustParseAddr("192.168.1.10")     // a host in each
)

// meshMSS6 is the clamp for IPv6 (1280 - 40 - 20).
const meshMSS6 = sp8MTU - 60

// nicVia is the translator's NIC in a router's stack (1 = mesh, 2 = LAN).
const nicVia tcpip.NICID = 3

// ---- packets ----

// isTooBig: what tells the sender its packet does not fit, ICMPv4
// "fragmentation needed" or ICMPv6 "packet too big".
func isTooBig(b []byte) bool {
	return isFragNeeded(b) || (len(b) >= 41 && b[0]>>4 == 6 && b[6] == 58 && b[40] == 2)
}

// clampMSS8 is nft's "tcp option maxseg size set rt mtu" for both families.
func clampMSS8(b []byte) {
	if len(b) == 0 || b[0]>>4 != 6 {
		clampMSS(b, meshMSS)
		return
	}
	if len(b) < 60 || b[6] != 6 || b[53]&0x02 == 0 {
		return
	}
	seg := b[40:]
	opts := header.TCP(seg).Options()
	for o := 0; o+1 < len(opts); {
		switch kind, l := opts[o], int(opts[o+1]); {
		case kind == 0:
			return
		case kind == 1:
			o++
		case l < 2 || o+l > len(opts):
			return
		case kind == 2 && l == 4:
			if binary.BigEndian.Uint16(opts[o+2:]) > meshMSS6 {
				binary.BigEndian.PutUint16(opts[o+2:], meshMSS6)
				seg[16], seg[17] = 0, 0
				x := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpip.AddrFrom16Slice(b[8:24]), tcpip.AddrFrom16Slice(b[24:40]), uint16(len(seg)))
				binary.BigEndian.PutUint16(seg[16:], ^checksumAdd(x, seg))
			}
			return
		default:
			o += l
		}
	}
}

// ---- forwarding and NAT (fwd.ForwarderV4) ----

// siteFwd8 is a router's forwarder. Its NAT is natTable8's.
type siteFwd8 struct {
	site *m8site

	mu  sync.Mutex
	on  bool
	cfg fwd.Config
	via string // SetVia
}

var _ fwd.ForwarderV4 = (*siteFwd8)(nil)

func (f *siteFwd8) Up(ctx context.Context, ifname string, snat bool) error {
	return f.UpWith(ctx, fwd.Config{Ifname: ifname, SNAT: snat})
}

func (f *siteFwd8) UpWith(_ context.Context, c fwd.Config) error {
	f.mu.Lock()
	f.on, f.cfg = true, c
	f.mu.Unlock()
	return f.apply()
}

func (f *siteFwd8) SetRoutes(_ context.Context, routes []netip.Prefix) error {
	f.mu.Lock()
	f.cfg.Routes = slices.Clone(routes)
	f.mu.Unlock()
	return f.apply()
}

func (f *siteFwd8) SetVia(_ context.Context, ifname string) error {
	f.mu.Lock()
	if !f.on {
		f.mu.Unlock()
		return errors.New("e2e: SetVia with the forwarder off")
	}
	f.via = ifname
	f.mu.Unlock()
	return f.apply()
}

func (f *siteFwd8) Down(context.Context) error {
	f.mu.Lock()
	f.on, f.cfg, f.via = false, fwd.Config{}, ""
	f.mu.Unlock()
	return f.apply()
}

func (f *siteFwd8) state() (on bool, c fwd.Config, viaIf string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c = f.cfg
	c.Routes = slices.Clone(c.Routes)
	return f.on, c, f.via
}

// apply turns forwarding on or off per family (the sysctls) and rebuilds
// the NAT.
func (f *siteFwd8) apply() error {
	s := f.site.stack()
	if s == nil {
		return errors.New("e2e: forwarder before the dataplane")
	}
	on, c, v := f.state()
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, on); err != nil {
		return fmt.Errorf("e2e: forwarding: %v", err)
	}
	if err := s.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, on && (c.Forward6 || c.IPv6 || v != "")); err != nil {
		return fmt.Errorf("e2e: forwarding IPv6: %v", err)
	}
	f.site.refreshNAT()
	return nil
}

// natSpec is what natTable8 needs to know of a router, for one family.
type natSpec struct {
	self netip.Addr     // its mesh address
	mesh []netip.Prefix // the mesh and the other offices: what leaves through the mesh interface
	own  netip.Prefix   // its site's /96 (IPv6; zero = none): never masqueraded
	lan  netip.Prefix
	keep [][2]netip.Prefix // @lan_keep / @lan6_keep
	via  stack.Matcher     // what the translator emitted (IPv4; nil = none)
}

// natTable8 is the postrouting of a router, one family. In order: what goes
// to the translator is never masqueraded; @lan_keep neither; what goes to
// the mesh with a source that is not the router's, always; towards the LAN,
// always if it came out of the translator (Q12), and otherwise with SNAT
// unless SNATRoutes is false and it goes to Routes.
func natTable8(v6, on bool, c fwd.Config, n natSpec) stack.Table {
	np, empty, bits := header.IPv4ProtocolNumber, stack.EmptyFilter4, 32
	if v6 {
		np, empty, bits = header.IPv6ProtocolNumber, stack.EmptyFilter6, 128
	}
	mask := func(p netip.Prefix) tcpip.Address { return tcpip.AddrFromSlice(net.CIDRMask(p.Bits(), bits)) }
	var post []stack.Rule
	add := func(masq bool, src netip.Prefix, notSrc bool, dst netip.Prefix, ms ...stack.Matcher) {
		r := stack.Rule{Filter: empty(), Matchers: ms, Target: &stack.AcceptTarget{NetworkProtocol: np}}
		if masq {
			r.Target = &stack.MasqueradeTarget{NetworkProtocol: np}
		}
		if src.IsValid() {
			r.Filter.Src, r.Filter.SrcMask, r.Filter.SrcInvert = sp8Addr(src.Masked().Addr()), mask(src), notSrc
		}
		if dst.IsValid() {
			r.Filter.Dst, r.Filter.DstMask = sp8Addr(dst.Masked().Addr()), mask(dst)
		}
		post = append(post, r)
	}
	none := netip.Prefix{}
	if n.self.IsValid() && n.lan.IsValid() {
		if n.own.IsValid() {
			add(false, none, false, n.own)
		}
		for _, k := range n.keep {
			if k[0].Addr().Is6() == v6 {
				add(false, k[0], false, k[1])
			}
		}
		me := netip.PrefixFrom(n.self, bits)
		for _, d := range n.mesh {
			add(true, me, true, d)
			add(false, none, false, d)
		}
		if n.via != nil {
			add(true, none, false, n.lan, n.via)
		}
		if on && c.SNAT {
			if !c.SNATRoutes {
				for _, r := range c.Routes {
					if r.Addr().Is6() == v6 {
						add(false, none, false, r)
					}
				}
			}
			add(true, none, false, n.lan)
		}
	}
	accept := func() stack.Rule {
		return stack.Rule{Filter: empty(), Target: &stack.AcceptTarget{NetworkProtocol: np}}
	}
	rules := append([]stack.Rule{accept(), accept(), accept()}, post...)
	under := len(rules)
	rules = append(rules, accept(), stack.Rule{Filter: empty(), Target: &stack.ErrorTarget{NetworkProtocol: np}})
	return stack.Table{
		Rules:         rules,
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: 3},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: under},
	}
}

// ---- the translator (Deps.Via) ----

// viaDev is the relnet-via of a router.
type viaDev struct {
	site *m8site

	mu     sync.Mutex
	tr     via.Translator // nil = closed
	cfg    via.DeviceConfig
	ep     *channel.Endpoint
	cancel context.CancelFunc
	flows  map[string]bool // connections it opened towards the LAN (ct mark)
	opens  int
	noFwd  int // packets towards the LAN before SetVia (no accept, no masquerade)
}

var (
	_ via.Device    = (*viaDev)(nil)
	_ stack.Matcher = (*viaDev)(nil)
)

// open is the via.OpenFunc of the router's agent.
func (d *viaDev) open(_ context.Context, _ execx.Runner, c via.DeviceConfig) (via.Device, error) {
	rs := d.site.stack()
	if rs == nil {
		return nil, errors.New("e2e: via.Open before the dataplane")
	}
	tr, err := via.New(c.Config)
	if err != nil {
		return nil, err
	}
	ep := channel.New(512, via.MTU, "")
	if err := rs.CreateNICWithOptions(nicVia, ep, stack.NICOptions{Name: via.Ifname}); err != nil {
		return nil, fmt.Errorf("e2e: %s: %v", via.Ifname, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.mu.Lock()
	d.tr, d.cfg, d.ep, d.cancel, d.flows = tr, c, ep, cancel, map[string]bool{}
	d.opens++
	d.mu.Unlock()
	d.site.t.Cleanup(cancel)
	go func() {
		for {
			b := readPkt(ctx, ep)
			if b == nil {
				return
			}
			d.translate(b)
		}
	}()
	d.site.refreshRoutes()
	d.site.refreshNAT()
	return d, nil
}

// translate passes one packet through the translator and puts what comes
// out into the router, as if it had arrived on relnet-via.
func (d *viaDev) translate(b []byte) {
	d.mu.Lock()
	tr, ep := d.tr, d.ep
	d.mu.Unlock()
	if tr == nil {
		return
	}
	out, back, _ := tr.Translate(b)
	_, _, viaIf := d.site.fwd.state()
	for _, p := range out {
		if q, ok := parsePkt(p); ok && q.v4 { // towards the LAN
			d.mu.Lock()
			if viaIf != via.Ifname {
				d.noFwd++
				d.mu.Unlock()
				continue
			}
			d.flows[q.key()] = true
			d.mu.Unlock()
		}
		inject(ep, p)
	}
	if back != nil {
		inject(ep, back)
	}
}

// takes says whether b, about to leave through the mesh interface, answers a
// connection of the translator; if so it translates it.
func (d *viaDev) takes(b []byte) bool {
	p, ok := parsePkt(b)
	if !ok || !p.v4 {
		return false
	}
	d.mu.Lock()
	ours := d.tr != nil && d.flows[p.rkey()]
	d.mu.Unlock()
	if ours {
		d.translate(b)
	}
	return ours
}

// Match is the masquerade's "iifname relnet-via": packets whose connection
// the translator opened.
func (d *viaDev) Match(_ stack.Hook, pb *stack.PacketBuffer, _, _ string) (bool, bool) {
	v := pb.ToView()
	defer v.Release()
	p, ok := parsePkt(v.AsSlice())
	if !ok {
		return false, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.flows[p.key()], false
}

func (d *viaDev) Ifname() string { return via.Ifname }

func (d *viaDev) Counts() map[string]uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tr == nil {
		return nil
	}
	return d.tr.Counts()
}

func (d *viaDev) Close(context.Context) error {
	d.mu.Lock()
	if d.tr == nil {
		d.mu.Unlock()
		return nil
	}
	d.cancel()
	d.tr = nil
	d.mu.Unlock()
	if rs := d.site.stack(); rs != nil {
		rs.RemoveNIC(nicVia)
	}
	d.site.refreshRoutes()
	d.site.refreshNAT()
	return nil
}

// state is the site it serves (0 = closed) and how many times it opened.
func (d *viaDev) state() (site uint32, opens int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tr != nil {
		site = d.cfg.Site
	}
	return site, d.opens
}

// dropped is how many packets had no way to the LAN for want of SetVia.
func (d *viaDev) dropped() int { d.mu.Lock(); defer d.mu.Unlock(); return d.noFwd }

// ---- offices ----

// m8site is an office router's surroundings: one LAN, maybe dual-stack.
type m8site struct {
	t        *testing.T
	prefixes []netip.Prefix
	router   []netip.Addr // its LAN address in each
	hosts    []*m7host

	lan  *siteLAN8
	site *siteGate
	fwd  *siteFwd8
	net  *routeSync8
	via  *viaDev

	mu          sync.Mutex
	rs          *stack.Stack
	self, self6 netip.Addr
}

// siteLAN8 and routeSync8 are M7's, which refresh an m7site; that one is
// empty (it has no stack) and the refresh goes to the m8site.
type siteLAN8 struct {
	*siteLAN
	site *m8site
}

func (g *siteLAN8) Set(rules []filter.Rule) error {
	if err := g.siteLAN.Set(rules); err != nil {
		return err
	}
	g.site.refreshNAT()
	return nil
}

func (g *siteLAN8) new() filter.NewLANIngressFunc {
	open := g.siteLAN.new()
	return func(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (filter.LANIngress, func() error, error) {
		_, remove, err := open(ctx, x, ifname, now)
		if err != nil {
			return nil, nil, err
		}
		return g, func() error { defer g.site.refreshNAT(); return remove() }, nil
	}
}

type routeSync8 struct {
	*routeSync
	site *m8site
}

func (r *routeSync8) SetRoutes(ctx context.Context, ifname string, routes []netip.Prefix) error {
	if err := r.routeSync.SetRoutes(ctx, ifname, routes); err != nil {
		return err
	}
	r.site.refreshRoutes()
	r.site.refreshNAT()
	return nil
}

func newM8site(t *testing.T, prefixes []netip.Prefix, router []netip.Addr, hosts ...*m7host) *m8site {
	old := newM7site()
	s := &m8site{t: t, prefixes: prefixes, router: router, hosts: hosts, site: old.site}
	s.lan = &siteLAN8{old.lan, s}
	s.net = &routeSync8{old.net, s}
	s.fwd = &siteFwd8{site: s}
	s.via = &viaDev{site: s}
	return s
}

func lanHost(name string, tcp []uint16, addrs ...netip.Addr) *m7host {
	return &m7host{m6host: &m6host{name: name, addrs: addrs, tcp: tcp, udp: []uint16{portSyslog}}}
}

// dualOffice is office A (a1 and the printer) or B (b1), with both
// families: M7's addresses and fd10:a::/64, fd10:b::/64.
func dualOffice(t *testing.T, which byte) *m8site {
	addr := netip.MustParseAddr
	if which == 'A' {
		return newM8site(t, []netip.Prefix{officeA, officeA6}, []netip.Addr{addr("10.1.0.1"), addr("fd10:a::1")},
			lanHost("a1", []uint16{portSSH, portHTTPS}, a1IP, a1IP6), lanHost("printer", nil, printerAIP, printerIP6))
	}
	return newM8site(t, []netip.Prefix{officeB, officeB6}, []netip.Addr{addr("10.2.0.1"), addr("fd10:b::1")},
		lanHost("b1", []uint16{portHTTPS, portSSH}, b1IP, b1IP6))
}

// branchOffice is one of the two offices with 192.168.1.0/24: the same
// addresses, another NAS.
func branchOffice(t *testing.T) *m8site {
	return newM8site(t, []netip.Prefix{branchLAN}, []netip.Addr{netip.MustParseAddr("192.168.1.1")},
		lanHost("nas", []uint16{portHTTPS, portSSH}, branchNAS))
}

func (s *m8site) host(name string) *m7host {
	for _, h := range s.hosts {
		if h.name == name {
			return h
		}
	}
	return nil
}

func (s *m8site) stack() *stack.Stack { s.mu.Lock(); defer s.mu.Unlock(); return s.rs }

// build makes the router's stack: NIC 1 "mesh" on meshEP and NIC 2 "lan".
func (s *m8site) build(t *testing.T, self, self6 netip.Addr, meshEP *channel.Endpoint) {
	r := m6Stack(t)
	m6NIC(t, r, 1, "mesh", meshEP, []netip.Addr{self, self6})
	lanEP := channel.New(512, lanMTU, "")
	m6NIC(t, r, 2, "lan", lanEP, s.router)
	s.mu.Lock()
	s.rs, s.self, s.self6 = r, self, self6
	s.mu.Unlock()
	for _, h := range s.hosts {
		h.build(t)
		h.s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	s.hub(t, lanEP)
	s.refreshRoutes()
	s.refreshNAT()
}

// hub is the LAN, with the router's nft on its way in and out (the same
// rules as m7site.hub, for both families).
func (s *m8site) hub(t *testing.T, rep *channel.Endpoint) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	onLAN := func(a netip.Addr) bool {
		return slices.ContainsFunc(s.prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	go func() { // router → hosts
		for {
			b := readPkt(ctx, rep)
			if b == nil {
				return
			}
			p, ok := parsePkt(b)
			if !ok || isTooBig(b) {
				continue
			}
			if !onLAN(p.src) && !s.inMesh(p.src) && !s.lan.isReply(p) && !s.site.allow(p) {
				continue
			}
			if s.site.clamping() {
				clampMSS8(b)
			}
			for _, h := range s.hosts {
				if slices.Contains(h.addrs, p.dst) {
					s.lan.saw(p)
					inject(h.ep, b)
				}
			}
		}
	}()
	for _, h := range s.hosts {
		go func() { // host → router
			for {
				b := readPkt(ctx, h.ep)
				if b == nil {
					return
				}
				p, ok := parsePkt(b)
				if !ok || isTooBig(b) || (!onLAN(p.dst) && !s.lan.allow(p)) {
					continue
				}
				if s.site.clamping() {
					clampMSS8(b)
				}
				inject(rep, b)
			}
		}()
	}
}

// mesh6 is the network's /64 (zero without IPv6).
func (s *m8site) mesh6() netip.Prefix {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.self6.IsValid() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(s.self6, 64).Masked()
}

func (s *m8site) inMesh(a netip.Addr) bool { return meshV4.Contains(a) || s.mesh6().Contains(a) }

// towardsMesh are the prefixes of v6 or IPv4 behind the mesh interface: the
// mesh and what the agent installed (the other offices).
func (s *m8site) towardsMesh(v6 bool) []netip.Prefix {
	var out []netip.Prefix
	if m := s.mesh6(); !v6 {
		out = append(out, meshV4)
	} else if m.IsValid() {
		out = append(out, m)
	}
	for _, p := range s.net.installed() {
		if p.Addr().Is6() == v6 && !slices.ContainsFunc(s.prefixes, p.Overlaps) {
			out = append(out, p.Masked())
		}
	}
	return out
}

// ownVia is the /96 the open translator serves (zero = closed).
func (s *m8site) ownVia() netip.Prefix {
	s.via.mu.Lock()
	defer s.via.mu.Unlock()
	if s.via.tr == nil {
		return netip.Prefix{}
	}
	return via.SitePrefix(s.via.cfg.Via64, s.via.cfg.Site)
}

// refreshRoutes rebuilds the route table, longest prefix first.
func (s *m8site) refreshRoutes() {
	rs := s.stack()
	if rs == nil {
		return
	}
	type rt struct {
		p   netip.Prefix
		nic tcpip.NICID
	}
	var all []rt
	for _, p := range s.prefixes {
		all = append(all, rt{p, 2})
	}
	if p := s.ownVia(); p.IsValid() {
		all = append(all, rt{p, nicVia})
	}
	for _, p := range append(s.towardsMesh(false), s.towardsMesh(true)...) {
		all = append(all, rt{p, 1})
	}
	slices.SortStableFunc(all, func(a, b rt) int { return b.p.Bits() - a.p.Bits() })
	var table []tcpip.Route
	for _, r := range all {
		sub := tcpip.AddressWithPrefix{Address: sp8Addr(r.p.Addr()), PrefixLen: r.p.Bits()}.Subnet()
		table = append(table, tcpip.Route{Destination: sub, NIC: r.nic})
	}
	rs.SetRouteTable(table)
}

func (s *m8site) refreshNAT() {
	rs := s.stack()
	if rs == nil {
		return
	}
	on, c, viaIf := s.fwd.state()
	s.mu.Lock()
	self, self6 := s.self, s.self6
	s.mu.Unlock()
	lanOf := func(v6 bool) netip.Prefix {
		for _, p := range s.prefixes {
			if p.Addr().Is6() == v6 {
				return p
			}
		}
		return netip.Prefix{}
	}
	n4 := natSpec{self: self, mesh: s.towardsMesh(false), lan: lanOf(false), keep: s.lan.keep()}
	if viaIf != "" {
		n4.via = s.via
	}
	n6 := natSpec{self: self6, mesh: s.towardsMesh(true), own: s.ownVia(), lan: lanOf(true), keep: s.lan.keep()}
	rs.IPTables().ReplaceTable(stack.NATID, natTable8(false, on, c, n4), false)
	rs.IPTables().ReplaceTable(stack.NATID, natTable8(true, on, c, n6), true)
}

// newChanTun8 is the router's TUN on its stack's mesh NIC: what leaves
// towards the mesh, except the answers the translator takes.
func newChanTun8(s *m8site, ep *channel.Endpoint, name string) *chanTun7 {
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
			if s.via.takes(b) {
				continue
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

// ---- scenarios' helpers ----

// upRouter8 starts the router of s (tag:router, its LAN's prefixes
// advertised and approved by the ACL) and waits until it runs.
func (m *m8env) upRouter8(name string, s *m8site, o m8Opts) *m8node {
	m.t.Helper()
	o.office = s
	o.advertise = s.prefixes
	r := m.up8(name, m.authKey("lab", "router"), o)
	r.waitRunning()
	m.waitApproved(name, s.prefixes...)
	return r
}

// waitApproved waits until name's routes are approved (not primary: a
// prefix of two sites has none).
func (m *m8env) waitApproved(name string, prefixes ...netip.Prefix) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		got := m.apiNode("lab", name).Routes.Approved
		if !slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return !slices.Contains(got, p.String()) }) {
			return
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("%s: approved routes %v, want %v", name, got, prefixes)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitLANRule8 waits until r's LAN gate lets src open dst:port, with KeepSrc
// = keep.
func (m *m8env) waitLANRule8(r *m8node, src, dst netip.Addr, port uint16, keep bool) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		p := pkt{proto: 6, src: src, dst: dst, dpt: port, syn: true}
		if slices.ContainsFunc(r.office.lan.current(), func(x filter.Rule) bool { return r.office.lan.match(x, p) && x.KeepSrc == keep }) {
			return
		}
		if time.Now().After(deadline) {
			m.need8("F4", false, "%s's LAN gate never let %s → %s:%d (keep %v): %+v", r.name, src, dst, port, keep, r.office.lan.current())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitVia waits until r translates for site (0 = for none).
func (m *m8env) waitVia(r *m8node, site uint32) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		got, _ := r.office.via.state()
		_, _, ifname := r.office.fwd.state()
		if got == site && (ifname != "") == (site != 0) {
			return
		}
		if time.Now().After(deadline) {
			st := r.status6()
			m.need8("T2", false, "%s translates for site %d (SetVia %q), want %d; status via %+v", r.name, got, ifname, site, st.Via)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// hostReach is m6host.reach that closes the connection.
func hostReach(t *testing.T, h *m7host, to netip.Addr, port uint16) {
	t.Helper()
	h.reach(t, to, port).Close()
}

// bulk6 is m7host.bulkTo towards any address that leads to host to.
func bulk6(h, to *m7host, addr netip.Addr, n int, within time.Duration) (bool, error) {
	c, err := h.dialTCP(addr, portDiscard, convergeTimeout)
	if err != nil {
		return false, err
	}
	defer c.Close()
	base := to.discarded.Load()
	go func() {
		buf := make([]byte, 16<<10)
		_ = c.SetWriteDeadline(time.Now().Add(within))
		for sent := 0; sent < n; {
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

// officeACL8 is the ACL of the M8 labs.
func officeACL8(rules ...aclRule) m6ACL {
	if len(rules) == 0 {
		rules = []aclRule{{ID: "none", Src: []string{"tag:ci"}, Dst: []string{"tag:nothing"}, Ports: []int{1}}}
	}
	return m6ACL{
		TagOwners: m7Tags(),
		Hosts: map[string]string{
			"host:oficina-a6": officeA6.String(), "host:oficina-b6": officeB6.String(),
			"host:oficina-a": officeA.String(), "host:oficina-b": officeB.String(),
			"host:printer6": printerIP6.String() + "/128",
			"host:sucursal": branchLAN.String(), "host:nas": branchNAS.String() + "/32",
		},
		AutoApprovers: &acl.AutoApprovers{Routes: map[string][]string{
			"10.0.0.0/8": {"tag:router"}, "fd10::/16": {"tag:router"}, "192.168.0.0/16": {"tag:router"}}},
		Rules: rules,
	}
}
