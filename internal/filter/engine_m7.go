package filter

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// M7 in the userspace engine (docs/PROTOCOL-M7.md §4.3-§5.3, stream F2-F3):
// sources that keep their real LAN address.
//
//   - To self (any node, Filter.Set): a Rule with SrcPrefix (and no Dst)
//     lets in TCP/UDP from that LAN prefix through the router Src
//     (WireGuard's AllowedIPs already bind the prefix to that peer: only
//     Src carries it as a return route). Never ICMP, never Src's own
//     mesh address (LAN ingress lets only TCP and UDP in, M6).
//   - A router's LAN → mesh flows that keep their source (LANIngress with
//     KeepSrc): the kernel does not masquerade them, so they reach the
//     engine with a LAN source; they leave only if a keep rule matches,
//     and their replies come back as originKeep flows.
//   - A router's mesh → LAN flows with a LAN source (Site): forwarded
//     only if a site rule matches (the kernel's nft table checks them
//     too), like a Dst rule but by source prefix.
//
// M8: the same for IPv6 sources (docs/PROTOCOL-M8.md §7). Every rule has
// one family and prefixes only match addresses of theirs, so the checks
// are the same code. F2 (nft) takes the userspace site table's blanket
// IPv6 accept away at the same time.
//
// The engine of a TUN is found by its interface name (Wrap registers
// it), so NewLANIngress and NewSite reach it like they reach the
// kernel's nft table (lookupNFT).

const originKeep origin = originFwd + 1 // a LAN host opened it through this router keeping its source

var engines = struct {
	sync.Mutex
	m map[string]*engine
}{m: map[string]*engine{}}

func registerEngine(name string, e *engine) {
	engines.Lock()
	defer engines.Unlock()
	engines.m[name] = e
}

func unregisterEngine(name string, e *engine) {
	engines.Lock()
	defer engines.Unlock()
	if engines.m[name] == e {
		delete(engines.m, name)
	}
}

func lookupEngine(name string) *engine {
	engines.Lock()
	defer engines.Unlock()
	return engines.m[name]
}

// Close unregisters the engine before closing the TUN.
func (d *device) Close() error {
	if d.name != "" {
		unregisterEngine(d.name, d.e)
	}
	return d.Device.Close()
}

// checkSrcPrefix validates a Filter.Set rule with SrcPrefix (M7): a LAN
// prefix outside the mesh and the never-forwarded ranges, behind a peer
// address of its family (M8: IPv6 too), to self only.
func checkSrcPrefix(r Rule) error {
	p := r.SrcPrefix
	if !lanPrefix(p) || p.Addr().Is4() != r.Src.Is4() {
		return fmt.Errorf("filter: rule for %v: source prefix %v must be a LAN prefix of its family", r.Src, p)
	}
	for _, n := range neverOf(p.Addr().Is6(), r.Src) {
		if p.Masked().Overlaps(n) {
			return fmt.Errorf("filter: rule for %v: source prefix %v overlaps %v", r.Src, p, n)
		}
	}
	if r.Dst.IsValid() || r.Internet || r.DstPrefix.IsValid() || r.KeepSrc {
		return fmt.Errorf("filter: rule for %v from %v: a LAN source only reaches this node (site rules go to Site)", r.Src, p)
	}
	return nil
}

// lanPrefix reports whether p may be a LAN's: a plain IPv4 or IPv6 prefix,
// never a whole family.
func lanPrefix(p netip.Prefix) bool {
	return p.IsValid() && !p.Addr().Is4In6() && p.Bits() > 0
}

// lanRule reports whether r (active, TCP/UDP p from a LAN source) lets p
// through: the source inside SrcPrefix and the port.
func lanRule(r *Rule, p *packet, now time.Time) bool {
	return active(r, now) && r.SrcPrefix.Contains(ipOf(p.src)) && (r.All || slices.Contains(r.Ports, p.dport))
}

// allowsLAN reports whether a SrcPrefix rule lets p in to self.
func (rs *ruleset) allowsLAN(p *packet, now time.Time) bool {
	if p.proto != protoTCP && p.proto != protoUDP {
		return false
	}
	for i := range rs.lanIn {
		if lanRule(&rs.lanIn[i], p, now) {
			return true
		}
	}
	return false
}

// keeps reports whether a keep rule lets p (LAN → mesh, unmasqueraded)
// out: LAN source in SrcPrefix, destination the node Src or inside
// DstPrefix.
func (rs *ruleset) keeps(p *packet, now time.Time) bool {
	if p.proto != protoTCP && p.proto != protoUDP {
		return false
	}
	dst := ipOf(p.dst)
	for i := range rs.keep {
		r := &rs.keep[i]
		if lanRule(r, p, now) && lanDst(*r).Contains(dst) {
			return true
		}
	}
	return false
}

// allowsSite reports whether a site rule lets p (mesh → LAN with a LAN
// source) be forwarded: source in SrcPrefix, destination in Dst, never to
// this host's own addresses.
func (rs *ruleset) allowsSite(p *packet, now time.Time) bool {
	if rs.fwd == nil || (p.proto != protoTCP && p.proto != protoUDP) {
		return false
	}
	dst := ipOf(p.dst)
	for _, l := range rs.fwd.local {
		if l.Contains(dst) {
			return false
		}
	}
	for i := range rs.site {
		r := &rs.site[i]
		if lanRule(r, p, now) && r.Dst.Contains(dst) {
			return true
		}
	}
	return false
}

// setLAN replaces the keep rules (LANIngress, KeepSrc) or the site rules
// (Site) the engine honours; nil leaves that kind alone. Flows that lost
// their rule are cut by the per-packet checks.
func (e *engine) setLAN(keep, site *[]Rule) {
	e.fwdMu.Lock()
	defer e.fwdMu.Unlock()
	if keep != nil {
		e.keepRules = cloneLANRules(*keep)
	}
	if site != nil {
		e.siteRules = cloneLANRules(*site)
	}
	rs := *e.rules.Load()
	rs.keep, rs.site = e.keepRules, e.siteRules
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules.Store(&rs)
}

// keepOut decides on an outbound packet with a LAN source that is not
// the reply of a forwarded flow: out (and tracked as originKeep) only if a
// keep rule matches it.
func (e *engine) keepOut(rs *ruleset, p *packet) bool {
	now := e.now()
	if !rs.keeps(p, now) {
		return false
	}
	k := flowKey{v6: p.v6, proto: p.proto, local: p.src, remote: p.dst, lport: p.sport, rport: p.dport}
	e.mu.Lock()
	defer e.mu.Unlock()
	if f := e.lookupLocked(k, now); f != nil {
		if f.origin != originKeep {
			return false
		}
		e.touchLocked(f, p, now)
		return true
	}
	e.addLocked(k, originKeep, p, now)
	return true
}

// mesh48 is the mesh's /48 the engine knows (zero = no IPv6 yet), for the
// nft tables next to it (site.go).
func (e *engine) mesh48() netip.Prefix { return e.rules.Load().mesh6 }

// keepReply decides on the inbound reply of an originKeep flow f (k is p's
// key): in while its keep rule is in force.
func (e *engine) keepReplyLocked(rs *ruleset, k flowKey, f *flow, p *packet, now time.Time) bool {
	orig := packet{v6: p.v6, proto: p.proto, src: p.dst, dst: p.src, sport: p.dport, dport: p.sport}
	if !rs.keeps(&orig, now) {
		e.deleteLocked(k)
		return false
	}
	e.touchLocked(f, p, now)
	return true
}
