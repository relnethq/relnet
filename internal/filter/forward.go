package filter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Subnet router and exit node (M5, docs/PROTOCOL-M5.md "Router"): what a
// peer may send through this node to somewhere else than itself.
//
// Forwarding is off until SetForward(On): a Rule with Dst or Internet is
// accepted by Set but never honoured, so a node that is not a router never
// forwards whatever the map says (fail closed). Both backends implement it:
// the userspace engine (Wrap) and nftables (NewNFT).
//
// M6: IPv6 too (subnet routes and exit node, NAT66 is fwd's), once the
// node has an IPv6 address (SetSelf).

// ForwardConfig is the router side of a Filter.
type ForwardConfig struct {
	// On honours the rules with Dst (subnet router) or Internet (exit
	// node). Off = they are ignored, as on any other node.
	On bool
	// AllowLAN: Internet also covers the private ranges of RFC 1918 (the
	// exit's own LAN, relnet up -exit-node-allow-lan, Q7) and, for IPv6,
	// unique local addresses (fc00::/7) other than the mesh's.
	AllowLAN bool
	// Exclude are further prefixes that are never Internet: the control
	// server's addresses (a client must not reach it through the exit).
	// Audit 1.5: nor through a subnet router (a Dst rule): nothing is
	// forwarded to them.
	Exclude []netip.Prefix
	// Local are this host's own addresses (its LAN or public IPs). A
	// packet to one of them is never forwarded, whatever Dst or Internet
	// say: the kernel would deliver it to the router's own services
	// (nftables already drops it in the input chain: daddr != self).
	Local []netip.Prefix
	// Audit 1.5: what the owner offers, rechecked here because the control
	// is only partly trusted (fail closed: zero values forward nothing).
	// Exit honours Internet rules (relnet up -advertise-exit-node);
	// without it they are ignored. Routes are the advertised subnet routes
	// (-advertise-routes, both families): a Dst rule forwards only to the
	// part of its Dst inside one of them, or (M8) inside their 4via6 image
	// in this router's own site (Self.Via + the IPv4 route).
	Exit   bool
	Routes []netip.Prefix
}

// Router is implemented by the Filters of this package. The agent turns
// forwarding on (routerStart) before IPv4 forwarding goes on in the kernel,
// and off after it is restored.
type Router interface {
	SetForward(c ForwardConfig) error
}

var _ Router = (*engine)(nil)

// ErrNoRouter is returned by SetForward for a Filter that cannot forward.
var ErrNoRouter = errors.New("filter: this filter cannot forward traffic")

// SetForward calls f's SetForward, or fails with ErrNoRouter if f is not a
// Router (a test double).
func SetForward(f Filter, c ForwardConfig) error {
	r, ok := f.(Router)
	if !ok {
		return ErrNoRouter
	}
	return r.SetForward(c)
}

var (
	meshPrefix = netip.MustParsePrefix("100.64.0.0/10")
	// Never forwarded anywhere: the mesh itself (a router is not a transit
	// between peers), loopback, "this network", multicast and reserved.
	neverDst = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		meshPrefix,
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("224.0.0.0/3"), // multicast 224/4 + reserved 240/4 (and broadcast)
	}
	// Not Internet unless AllowLAN.
	privateDst = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	linkLocal = netip.MustParsePrefix("169.254.0.0/16")

	// M6, IPv6. Never forwarded: unspecified, loopback, IPv4-mapped,
	// link-local, multicast and pathbind's virtual endpoints (the mesh's
	// own /48 is added per ruleset).
	neverDst6 = []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("fd52:4c4e:6574::/48"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
	// Not Internet (beyond neverDst6): documentation, and unique local
	// unless AllowLAN.
	docDst6     = netip.MustParsePrefix("2001:db8::/32")
	privateDst6 = netip.MustParsePrefix("fc00::/7")
	// Audit A5: IPv6 ranges that carry an IPv4 address inside. The
	// well-known NAT64 prefix is Internet only where the IPv4 it embeds is
	// (notInternet mapped into it: a NAT64 gateway next to the exit, AWS's
	// say, would otherwise reach its RFC 1918 LAN, or the control); the
	// local-use NAT64 prefix (RFC 8215, any translation) and 6to4 (RFC
	// 7526, deprecated) never are.
	nat64WK   = netip.MustParsePrefix("64:ff9b::/96")
	notInet6E = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2002::/16"),
	}
)

// in64 is IPv4 prefix p inside the well-known NAT64 prefix (RFC 6052).
func in64(p netip.Prefix) netip.Prefix {
	a, b := nat64WK.Addr().As16(), p.Addr().As4()
	copy(a[12:], b[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 96+p.Bits())
}

// neverOf are the prefixes nothing is forwarded to (or taken as a LAN) in
// ip's family: neverDst, or neverDst6 and (M8) the /48 of the mesh address
// ip. An IPv6 ip that is not valid leaves the mesh out.
func neverOf(v6 bool, ip netip.Addr) []netip.Prefix {
	if !v6 {
		return neverDst
	}
	if m := mesh48(ip); m.IsValid() {
		return append(slices.Clone(neverDst6), m)
	}
	return neverDst6
}

// mesh48 is the installation's /48, from one of its IPv6 addresses (zero =
// ip is not IPv6).
func mesh48(ip netip.Addr) netip.Prefix {
	if !ip.Is6() || ip.Is4In6() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(ip.WithZone(""), 48).Masked()
}

// notInternet is the sorted list of IPv4 prefixes Internet never covers
// for c.
func notInternet(c ForwardConfig) []netip.Prefix {
	out := append(slices.Clone(neverDst), linkLocal)
	if !c.AllowLAN {
		out = append(out, privateDst...)
	}
	for _, p := range c.Exclude {
		if p.Addr().Is4() {
			out = append(out, p.Masked())
		}
	}
	return mergePrefixes(out)
}

// notInternet6 is notInternet for IPv6; mesh6 is the mesh's /48 (invalid
// = none).
func notInternet6(c ForwardConfig, mesh6 netip.Prefix) []netip.Prefix {
	out := append(slices.Clone(neverDst6), docDst6)
	if !c.AllowLAN {
		out = append(out, privateDst6)
	}
	out = append(out, notInet6E...)
	for _, p := range notInternet(c) {
		out = append(out, in64(p)) // audit A5
	}
	if mesh6.IsValid() {
		out = append(out, mesh6)
	}
	for _, p := range c.Exclude {
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			out = append(out, p.Masked())
		}
	}
	return mergePrefixes(out)
}

// mergePrefixes sorts prefixes and drops those inside an earlier one (nft
// rejects overlapping intervals; the engine does not care).
func mergePrefixes(out []netip.Prefix) []netip.Prefix {
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var merged []netip.Prefix
	for _, p := range out {
		if n := len(merged); n > 0 && merged[n-1].Bits() <= p.Bits() && merged[n-1].Contains(p.Addr()) {
			continue
		}
		merged = append(merged, p)
	}
	return merged
}

// checkDst validates the forwarding part of r (self: the mesh's IPv6 /48
// is never a destination, except the router's own site, M8: H25).
func checkDst(r Rule, self Self) error {
	if r.Internet && r.Dst.IsValid() {
		return fmt.Errorf("filter: rule for %v has both Dst and Internet", r.Src)
	}
	if !r.Dst.IsValid() {
		return nil
	}
	d := r.Dst.Masked()
	if d.Addr().Is6() && (d.Addr().Is4In6() || d.Addr().Zone() != "") {
		return fmt.Errorf("filter: rule for %v: invalid Dst %v", r.Src, r.Dst)
	}
	if self.V6.IsValid() && inside(self.Via, d) {
		return nil
	}
	for _, n := range neverOf(d.Addr().Is6(), self.V6) {
		if d.Overlaps(n) {
			return fmt.Errorf("filter: rule for %v: Dst %v overlaps %v", r.Src, r.Dst, n)
		}
	}
	return nil
}

// inside reports whether p lies in outer (zero = nothing does).
func inside(outer, p netip.Prefix) bool {
	return outer.IsValid() && p.IsValid() && outer.Bits() <= p.Bits() && outer.Contains(p.Addr())
}

// fwdDsts are the destinations a Dst rule may reach through a router
// configured with c (audit 1.5): its routes and, with a site of its own
// (via, M8), their IPv4 ones' 4via6 image in it.
func fwdDsts(c *ForwardConfig, via netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range c.Routes {
		r = r.Masked()
		out = append(out, r)
		if via.IsValid() && via.Bits() == 96 && r.Addr().Is4() {
			a, b := via.Addr().As16(), r.Addr().As4()
			copy(a[12:], b[:])
			out = append(out, netip.PrefixFrom(netip.AddrFrom16(a), 96+r.Bits()))
		}
	}
	return out
}

// clipForward cuts the forwarding rules of rules to what c offers (audit
// 1.5; the nft backend renders the result, the engine checks the same per
// packet in forwardable): Internet rules only with c.Exit; a Dst rule
// becomes the parts of its Dst inside fwdDsts (itself when it lies in
// one, each route it contains otherwise, nothing when they are disjoint).
// Rules to self and from LAN prefixes are kept as they are.
func clipForward(rules []Rule, c *ForwardConfig, via netip.Prefix) []Rule {
	dsts := fwdDsts(c, via)
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		switch {
		case r.SrcPrefix.IsValid() || (!r.Internet && !r.Dst.IsValid()):
			out = append(out, r)
		case r.Internet:
			if c.Exit {
				out = append(out, r)
			}
		default:
			d := r.Dst.Masked()
			if inside2(dsts, d) {
				out = append(out, r)
				continue
			}
			for _, o := range dsts {
				if o.Addr().Is4() == d.Addr().Is4() && inside(d, o) {
					f := r
					f.Ports = slices.Clone(r.Ports)
					f.Dst = o
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// inside2 reports whether p lies in one of outer.
func inside2(outer []netip.Prefix, p netip.Prefix) bool {
	return slices.ContainsFunc(outer, func(o netip.Prefix) bool { return o.Addr().Is4() == p.Addr().Is4() && inside(o, p) })
}

// checkForward validates the prefixes of c.
func checkForward(c ForwardConfig) error {
	for _, p := range c.Exclude {
		if !p.IsValid() {
			return fmt.Errorf("filter: invalid excluded prefix %v", p)
		}
	}
	for _, p := range c.Routes {
		if !p.IsValid() {
			return fmt.Errorf("filter: invalid route %v", p)
		}
	}
	return nil
}

// forwardSet is the engine's view of a ForwardConfig with On.
type forwardSet struct {
	notInternet  []netip.Prefix
	notInternet6 []netip.Prefix
	local        []netip.Prefix
	mesh6        netip.Prefix
	// Audit 1.5.
	exit    bool
	dsts    []netip.Prefix // fwdDsts
	exclude []netip.Prefix
}

func newForwardSet(c *ForwardConfig, rs *ruleset) *forwardSet {
	if c == nil || !c.On {
		return nil
	}
	return &forwardSet{
		notInternet: notInternet(*c), notInternet6: notInternet6(*c, rs.mesh6), local: slices.Clone(c.Local), mesh6: rs.mesh6,
		exit: c.Exit, dsts: fwdDsts(c, rs.via), exclude: slices.Clone(c.Exclude),
	}
}

// excluded reports whether ip is one of Exclude (never forwarded to).
func (f *forwardSet) excluded(ip netip.Addr) bool {
	return slices.ContainsFunc(f.exclude, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (f *forwardSet) internet(ip netip.Addr) bool {
	not := f.notInternet
	if ip.Is6() {
		not = f.notInternet6
	}
	for _, p := range not {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// forwardable reports whether a rule lets a peer reach dst through this
// node: dst inside its Dst, or dst on the Internet for an Internet rule.
func (f *forwardSet) forwardable(r *Rule, ip netip.Addr) bool {
	for _, p := range f.local {
		if p.Contains(ip) {
			return false // the router itself, not something behind it
		}
	}
	if r.Dst.IsValid() {
		// Audit 1.5: only inside what this router offers.
		return r.Dst.Contains(ip) && slices.ContainsFunc(f.dsts, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	return r.Internet && f.exit && f.internet(ip)
}

// allowsFwd reports whether the rules let p (sent by a peer, not to self)
// be forwarded.
func (rs *ruleset) allowsFwd(p *packet, now time.Time) bool {
	if rs.fwd == nil {
		return false
	}
	ip := ipOf(p.dst)
	if p.v6 {
		if rs.fwd.mesh6.Contains(ip) && !rs.via.Contains(ip) {
			return false
		}
	} else if meshPrefix.Contains(ip) {
		return false
	}
	if rs.fwd.excluded(ip) {
		return false // audit 1.5: the control, through no router
	}
	return rs.match(p, now, func(r *Rule) bool { return rs.fwd.forwardable(r, ip) }) || (rs.site != nil && rs.allowsSite(p, now))
}

func (e *engine) SetForward(c ForwardConfig) error {
	if err := checkForward(c); err != nil {
		return err
	}
	for _, p := range c.Local {
		if !p.IsValid() {
			return fmt.Errorf("filter: invalid local prefix %v", p)
		}
	}
	c.Exclude, c.Local, c.Routes = slices.Clone(c.Exclude), slices.Clone(c.Local), slices.Clone(c.Routes)
	e.fwdMu.Lock()
	defer e.fwdMu.Unlock()
	if c.On {
		e.fwdCfg = &c
	} else {
		e.fwdCfg = nil
	}
	old := e.rules.Load()
	rs := *old
	rs.fwd = newForwardSet(e.fwdCfg, &rs)
	e.mu.Lock()
	defer e.mu.Unlock()
	if rs.fwd == nil {
		for k, f := range e.flows4 {
			if f.origin == originFwd {
				delete(e.flows4, k)
			}
		}
		for k, f := range e.flows6 {
			if f.origin == originFwd {
				delete(e.flows6, k)
			}
		}
	}
	e.rules.Store(&rs)
	return nil
}

// forwardIn decides on a packet a peer sends to someone else than self
// (p.dst != self); true = hand it to the kernel, which routes it. Every
// packet of the flow is re-checked against the rules, so revoking or
// expiring a rule cuts open forwarded connections. Replies come back
// through forwardOut, which needs the flow.
func (e *engine) forwardIn(rs *ruleset, p *packet) bool {
	if !tracked(p) {
		return false
	}
	now := e.now()
	k := flowKey{v6: p.v6, proto: p.proto, local: p.dst, remote: p.src, lport: p.dport, rport: p.sport}
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.lookupLocked(k, now)
	if f != nil && f.origin == originKeep { // M7: the reply to a LAN host that kept its source
		return e.keepReplyLocked(rs, k, f, p, now)
	}
	if f != nil && f.origin != originFwd {
		return false
	}
	if p.proto == protoICMP && p.icmpType != icmpEchoRequest {
		return false // a peer only pings through the router
	}
	if !rs.allowsFwd(p, now) {
		if f != nil {
			e.deleteLocked(k)
		}
		return false
	}
	if f != nil {
		e.touchLocked(f, p, now)
	} else {
		e.addLocked(k, originFwd, p, now)
	}
	return true
}

// forwardOut decides on a packet leaving towards the mesh whose source is
// not self: only the reply of a forwarded flow whose rule is still in
// force, or an ICMP error about one (path MTU discovery), gets out. The
// LAN behind a router never opens connections into the mesh (M6: LAN
// ingress is decided in nftables, before the SNAT to self: lan.go).
func (e *engine) forwardOut(rs *ruleset, b []byte) bool {
	var p packet
	ok := parse(b, &p)
	if !ok {
		return false
	}
	if icmpError(&p) {
		return e.forwardRelated(rs, b, &p)
	}
	if !tracked(&p) {
		return false
	}
	// The flow as the peer opened it: p reversed.
	orig := packet{v6: p.v6, proto: p.proto, src: p.dst, dst: p.src, sport: p.dport, dport: p.sport, icmpType: icmpEchoRequest}
	if p.proto == protoICMP && p.icmpType != icmpEchoReply {
		return false
	}
	if e.forwardFlowAllowed(rs, &orig, &p) {
		return true
	}
	// M7: a LAN host opening a flow into the mesh keeping its source.
	return rs.keep != nil && e.keepOut(rs, &p)
}

// forwardFlowAllowed reports whether orig (the peer's direction) is a live
// forwarded flow its rules still allow, refreshing it with pkt.
func (e *engine) forwardFlowAllowed(rs *ruleset, orig, pkt *packet) bool {
	now := e.now()
	k := flowKey{v6: orig.v6, proto: orig.proto, local: orig.dst, remote: orig.src, lport: orig.dport, rport: orig.sport}
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.lookupLocked(k, now)
	if f == nil || f.origin != originFwd {
		return false
	}
	if !rs.allowsFwd(orig, now) {
		e.deleteLocked(k)
		return false
	}
	if pkt != nil {
		e.touchLocked(f, pkt, now)
	}
	return true
}

// forwardRelated lets out an ICMP error (destination unreachable, packet
// too big, time exceeded) about a packet of a forwarded flow: the quoted
// header is the peer's packet.
func (e *engine) forwardRelated(rs *ruleset, b []byte, p *packet) bool {
	q, ok := parseQuoted(b[p.l4+8:p.end], p.v6)
	if !ok || q.src != p.dst {
		return false // about a packet of the peer this error goes to
	}
	return e.forwardFlowAllowed(rs, &q, nil)
}
