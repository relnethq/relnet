package filter

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Conntrack timeouts and size (M2 plan, block A2).
const (
	tcpTimeout        = time.Hour
	tcpClosingTimeout = 30 * time.Second // after FIN or RST
	udpTimeout        = 60 * time.Second
	icmpTimeout       = 10 * time.Second
	defaultMaxFlows   = 65536
	gcEvery           = time.Second // at most, when the table or a quota is full
)

type origin uint8

const (
	originOut origin = iota + 1 // self initiated: inbound packets of the flow are replies
	originIn                    // the peer initiated: inbound packets are re-checked against the rules
	originFwd                   // a peer initiated it through this router: both directions re-checked (forward.go)
)

// flowKey identifies a flow from self's point of view. For a forwarded
// flow (originFwd) local is the forwarded destination (a host behind the
// router or on the Internet) and remote the peer that opened it: the full
// 5-tuple. IPv4 addresses are mapped (addr); the table itself keys IPv4
// flows by flowKey4 (M6: no IPv4 regression from the wider key).
type flowKey struct {
	v6            bool
	proto         uint8
	local, remote addr
	lport, rport  uint16
}

// flowKey4 is the IPv4 table's key.
type flowKey4 struct {
	proto         uint8
	local, remote [4]byte
	lport, rport  uint16
}

func (k *flowKey) four() flowKey4 {
	return flowKey4{k.proto, [4]byte(k.local[12:]), [4]byte(k.remote[12:]), k.lport, k.rport}
}

// v4of is the IPv4 address of a mapped addr.
func v4of(a *addr) [4]byte { return [4]byte(a[12:]) }

type flow struct {
	origin  origin
	closing bool
	expires time.Time
}

type ruleset struct {
	self  addr // IPv4, mapped
	valid bool
	// M6: IPv6 self (filter.Self.V6); valid6 false = every IPv6 packet is
	// dropped, as in M2-M5.
	self6  addr
	valid6 bool
	mesh6  netip.Prefix // the mesh's /48 (self6's): never forwarded to
	via    netip.Prefix // M8: but our own site's /96 (Self.Via; zero = none)
	bySrc4 map[[4]byte][]Rule
	bySrc6 map[addr][]Rule
	// M5: forwarding (forward.go). nil = not a router: rules with Dst or
	// Internet are kept but never honoured.
	fwd *forwardSet
	// M7 (engine_m7.go): rules to self from a LAN prefix (Rule.SrcPrefix),
	// a router's LAN → mesh rules that keep the source (LANIngress) and
	// its mesh → LAN rules with a LAN source (Site).
	lanIn, keep, site []Rule
}

// selfOf is p's family's self address and whether there is one.
func (rs *ruleset) selfOf(v6 bool) (addr, bool) {
	if v6 {
		return rs.self6, rs.valid6
	}
	return rs.self, rs.valid
}

// engine is the filter's decision logic, independent of any tun.Device.
//
// Inbound (peer → self): allowed if it is a reply in a flow self initiated
// (conntrack, origin out), or an ICMP error (unreachable, packet too big,
// time exceeded) about one, else if an unexpired Rule of its source allows
// it (TCP/UDP to an allowed port; ICMP echo request when the source has
// any rule). Everything else is dropped, including non-first fragments and
// packets not addressed to self, except those a forwarding rule (Dst,
// Internet) lets through once SetForward turned this node into a router
// (forward.go). Flows a peer initiated are re-checked against the rules on
// every inbound packet, so a removed or expired rule cuts connections that
// are already open (P5); their conntrack entries are kept only so self's
// replies cannot turn them into self-initiated flows.
//
// Outbound (self → peer): packets from self are always allowed; new flows
// (TCP SYN, UDP, ICMP echo request) are recorded in conntrack. Once the
// rules are set, a packet from another source (forwarded) only gets out
// as the reply of a forwarded flow (forward.go).
//
// M6: IPv6 is handled like IPv4 (ICMPv6 echo as ICMP echo, extension
// headers walked, non-first fragments dropped) once SetSelf gave this node
// an IPv6 address; without one every IPv6 packet is dropped both ways.
type engine struct {
	now      func() time.Time
	rules    atomic.Pointer[ruleset]
	maxFlows int
	fwdMu    sync.Mutex     // serialises Set and SetForward (rebuild of rules)
	fwdCfg   *ForwardConfig // last SetForward with On (nil = off)
	// M7: the last keep and site rules (setLAN), under fwdMu.
	keepRules, siteRules []Rule

	mu     sync.Mutex
	flows4 map[flowKey4]*flow
	flows6 map[flowKey]*flow
	// Flows others opened (every origin but originOut), all and by who
	// opened them: nobody may fill the table alone, nor all of them
	// together the part kept for self (addLocked).
	nOthers int
	byPeer  map[addr]int
	nextGC  time.Time
}

// nflows is the number of tracked flows (both families).
func (e *engine) nflows() int { return len(e.flows4) + len(e.flows6) }

func newEngine(now func() time.Time) *engine {
	if now == nil {
		now = time.Now
	}
	e := &engine{now: now, maxFlows: defaultMaxFlows, flows4: map[flowKey4]*flow{}, flows6: map[flowKey]*flow{}, byPeer: map[addr]int{}}
	e.rules.Store(&ruleset{})
	return e
}

// checkSelf validates a SetSelf's addresses.
func checkSelf(self Self) error {
	if !self.V4.Is4() || self.V4.IsUnspecified() || self.V4.IsMulticast() {
		return fmt.Errorf("filter: self must be a unicast IPv4 address, got %v", self.V4)
	}
	if v6 := self.V6; v6.IsValid() && (!v6.Is6() || v6.Is4In6() || v6.Zone() != "" || !v6.IsGlobalUnicast()) {
		return fmt.Errorf("filter: self IPv6 must be a unicast IPv6 address, got %v", v6)
	}
	// M8: a site is a /96 of the mesh's /48, outside the network's own /64
	// (without an IPv6 address no IPv6 passes at all, and Via says nothing).
	if v := self.Via; v.IsValid() && self.V6.IsValid() &&
		(v.Bits() != 96 || v != v.Masked() || !inside(mesh48(self.V6), v) || netip.PrefixFrom(self.V6, 64).Contains(v.Addr())) {
		return fmt.Errorf("filter: %v is not the /96 of a site of the mesh of %v", v, self.V6)
	}
	return nil
}

// checkRules validates a Set call; both backends use it. A rule's Src is
// a peer's IPv4 or IPv6 address (M6).
func checkRules(self Self, rules []Rule) error {
	if err := checkSelf(self); err != nil {
		return err
	}
	for _, r := range rules {
		src := r.Src
		if !src.IsValid() || src.Zone() != "" || src.Is4In6() || src.IsUnspecified() || src.IsMulticast() || src == self.V4 || src == self.V6 {
			return fmt.Errorf("filter: invalid rule source %v", r.Src)
		}
		if r.FromLAN {
			return fmt.Errorf("filter: rule for %v is FromLAN (LANIngress.Set only)", r.Src)
		}
		if r.SrcPrefix.IsValid() {
			if err := checkSrcPrefix(r); err != nil {
				return err
			}
		} else if r.DstPrefix.IsValid() || r.KeepSrc {
			return fmt.Errorf("filter: rule for %v: DstPrefix and KeepSrc are LAN ingress only", r.Src)
		}
		if err := checkDst(r, self); err != nil {
			return err
		}
		if !r.All {
			if len(r.Ports) == 0 {
				return fmt.Errorf("filter: rule for %v has neither All nor ports", r.Src)
			}
			if slices.Contains(r.Ports, 0) {
				return fmt.Errorf("filter: rule for %v has port 0", r.Src)
			}
		}
	}
	return nil
}

func (e *engine) Set(self netip.Addr, rules []Rule) error {
	return e.SetSelf(Self{V4: self}, rules)
}

// SetSelf is Set with this node's IPv6 address too (M6). Conntrack is
// flushed when the IPv4 address changes (a new identity); a new IPv6
// address only flushes the IPv6 flows.
func (e *engine) SetSelf(self Self, rules []Rule) error {
	if err := checkRules(self, rules); err != nil {
		return err
	}
	rs := &ruleset{self: addrOf(self.V4), valid: true, bySrc4: map[[4]byte][]Rule{}, bySrc6: map[addr][]Rule{}}
	if self.V6.IsValid() {
		rs.self6, rs.valid6 = addrOf(self.V6), true
		rs.mesh6, rs.via = mesh48(self.V6), self.Via
	}
	for _, r := range rules {
		r.Ports = slices.Clone(r.Ports)
		r.Dst = r.Dst.Masked()
		if r.SrcPrefix.IsValid() { // M7: from a LAN prefix behind Src
			r.SrcPrefix = r.SrcPrefix.Masked()
			rs.lanIn = append(rs.lanIn, r)
			continue
		}
		if r.Src.Is4() {
			k := r.Src.As4()
			rs.bySrc4[k] = append(rs.bySrc4[k], r)
		} else {
			k := addrOf(r.Src)
			rs.bySrc6[k] = append(rs.bySrc6[k], r)
		}
	}
	e.fwdMu.Lock()
	defer e.fwdMu.Unlock()
	rs.fwd = newForwardSet(e.fwdCfg, rs)
	rs.keep, rs.site = e.keepRules, e.siteRules
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.rules.Load()
	switch {
	case !old.valid || old.self != rs.self:
		clear(e.flows4) // a new identity starts with no state
		clear(e.flows6)
		clear(e.byPeer)
		e.nOthers = 0
	case old.valid6 && (!rs.valid6 || old.self6 != rs.self6):
		for k, f := range e.flows6 {
			e.drop6Locked(k, f)
		}
	}
	e.rules.Store(rs)
	e.gcLocked(e.now())
	return nil
}

func active(r *Rule, now time.Time) bool { return r.Expires.IsZero() || now.Before(r.Expires) }

// toSelf reports whether r is an M2-M4 rule (traffic to self), as opposed
// to a forwarding one (Dst or Internet).
func toSelf(r *Rule) bool { return !r.Dst.IsValid() && !r.Internet }

// allows reports whether the rules let p (peer-initiated) in. Only rules to
// self count: a forwarding rule never opens a port of the router itself.
func (rs *ruleset) allows(p *packet, now time.Time) bool {
	return rs.match(p, now, func(r *Rule) bool { return toSelf(r) }) || (rs.lanIn != nil && rs.allowsLAN(p, now))
}

// match reports whether an active rule of p's source accepted by which
// allows p: TCP/UDP to an allowed port, or an ICMP echo request.
func (rs *ruleset) match(p *packet, now time.Time, which func(*Rule) bool) bool {
	var rules []Rule
	if p.v6 {
		rules = rs.bySrc6[p.src]
	} else {
		rules = rs.bySrc4[v4of(&p.src)]
	}
	switch p.proto {
	case protoTCP, protoUDP:
		for i := range rules {
			if which(&rules[i]) && active(&rules[i], now) && (rules[i].All || slices.Contains(rules[i].Ports, p.dport)) {
				return true
			}
		}
	case protoICMP:
		if p.icmpType == icmpEchoRequest {
			for i := range rules {
				if which(&rules[i]) && active(&rules[i], now) {
					return true
				}
			}
		}
	}
	return false
}

func timeout(p *packet, f *flow) time.Duration {
	switch p.proto {
	case protoTCP:
		if f.closing {
			return tcpClosingTimeout
		}
		return tcpTimeout
	case protoUDP:
		return udpTimeout
	}
	return icmpTimeout
}

// lookupLocked returns the live flow for k, dropping it if expired.
func (e *engine) lookupLocked(k flowKey, now time.Time) *flow {
	if !k.v6 {
		k4 := k.four()
		f := e.flows4[k4]
		if f != nil && !now.Before(f.expires) {
			e.drop4Locked(k4, f)
			return nil
		}
		return f
	}
	f := e.flows6[k]
	if f != nil && !now.Before(f.expires) {
		e.drop6Locked(k, f)
		return nil
	}
	return f
}

// lookup4Locked is lookupLocked for an IPv4 key (hot path).
func (e *engine) lookup4Locked(k4 flowKey4, now time.Time) *flow {
	f := e.flows4[k4]
	if f != nil && !now.Before(f.expires) {
		e.drop4Locked(k4, f)
		return nil
	}
	return f
}

// deleteLocked forgets the flow k.
func (e *engine) deleteLocked(k flowKey) {
	if !k.v6 {
		if k4 := k.four(); e.flows4[k4] != nil {
			e.drop4Locked(k4, e.flows4[k4])
		}
		return
	}
	if f := e.flows6[k]; f != nil {
		e.drop6Locked(k, f)
	}
}

// drop4Locked and drop6Locked remove the flow f of k and give its place back.
func (e *engine) drop4Locked(k flowKey4, f *flow) {
	delete(e.flows4, k)
	if f.origin != originOut {
		e.countLocked(opener(f.origin, mapped4(k.local), mapped4(k.remote)), -1)
	}
}

func (e *engine) drop6Locked(k flowKey, f *flow) {
	delete(e.flows6, k)
	if f.origin != originOut {
		e.countLocked(opener(f.origin, k.local, k.remote), -1)
	}
}

func (e *engine) countLocked(who addr, n int) {
	e.nOthers += n
	if e.byPeer[who] += n; e.byPeer[who] <= 0 {
		delete(e.byPeer, who)
	}
}

// opener is who opened a flow that self did not: the peer, or the LAN host
// that kept its source (originKeep).
func opener(o origin, local, remote addr) addr {
	if o == originKeep {
		return local
	}
	return remote
}

// mapped4 is the addr of an IPv4 address.
func mapped4(b [4]byte) addr {
	a := addr{10: 0xff, 11: 0xff}
	copy(a[12:], b[:])
	return a
}

func (e *engine) touchLocked(f *flow, p *packet, now time.Time) {
	if p.proto == protoTCP && p.tcpFlags&(tcpFIN|tcpRST) != 0 {
		f.closing = true
	}
	f.expires = now.Add(timeout(p, f))
}

// roomLocked reports whether a flow of origin o opened by who fits. Self may
// use the whole table. The others share three quarters of it and each gets
// at most an eighth, so a peer allowed to a single port can neither leave
// self without connections nor the other peers.
func (e *engine) roomLocked(o origin, who addr) bool {
	if e.nflows() >= e.maxFlows {
		return false
	}
	return o == originOut || (e.nOthers < e.maxFlows-e.maxFlows/4 && e.byPeer[who] < max(1, e.maxFlows/8))
}

// addLocked records a new flow and reports whether there was room for it,
// after a GC if needed (one per gcEvery: it walks the whole table, and
// whoever is over quota would ask for it with every packet). A packet of
// somebody else without room must be dropped: untracked, self's UDP reply
// would be recorded as self's own flow, which no rule can cut afterwards.
func (e *engine) addLocked(k flowKey, o origin, p *packet, now time.Time) bool {
	who := opener(o, k.local, k.remote)
	if !e.roomLocked(o, who) {
		if now.Before(e.nextGC) {
			return false
		}
		e.nextGC = now.Add(gcEvery)
		e.gcLocked(now)
		if !e.roomLocked(o, who) {
			return false
		}
	}
	f := &flow{origin: o}
	e.touchLocked(f, p, now)
	if !k.v6 {
		e.flows4[k.four()] = f
	} else {
		e.flows6[k] = f
	}
	if o != originOut {
		e.countLocked(who, 1)
	}
	return true
}

func (e *engine) gcLocked(now time.Time) {
	for k, f := range e.flows4 {
		if !now.Before(f.expires) {
			e.drop4Locked(k, f)
		}
	}
	for k, f := range e.flows6 {
		if !now.Before(f.expires) {
			e.drop6Locked(k, f)
		}
	}
}

func tracked(p *packet) bool {
	return p.proto == protoTCP || p.proto == protoUDP || (p.proto == protoICMP && (p.icmpType == icmpEchoRequest || p.icmpType == icmpEchoReply))
}

// icmpError reports whether p is an ICMP(v6) error a flow's peer may send
// back: unreachable (and packet too big), time exceeded.
func icmpError(p *packet) bool {
	return p.proto == protoICMP && (p.icmpType == icmpUnreachable || p.icmpType == icmpTimeExceeded)
}

// outbound decides on a packet self sends; true = let it out. Once the
// rules are set, a packet whose source is not self is forwarded traffic
// (a router's LAN or the Internet answering a peer): forwardOut decides.
// IPv6 only leaves once this node has an IPv6 address (SetSelf).
func (e *engine) outbound(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	rs := e.rules.Load()
	switch b[0] >> 4 {
	case 4:
		if rs.valid && len(b) >= 20 && [4]byte(b[12:16]) != [4]byte(rs.self[12:]) {
			return e.forwardOut(rs, b)
		}
	case 6:
		if !rs.valid6 {
			return false
		}
		if len(b) >= 40 && [16]byte(b[8:24]) != rs.self6 {
			return e.forwardOut(rs, b)
		}
	default:
		return false // garbage never leaves through the mesh
	}
	var p packet
	var ok bool
	if b[0]>>4 == 4 { // IPv4 hot path: parseIPv4 directly (M7 F5, SP7)
		ok = parseIPv4(b, &p)
	} else {
		ok = parse(b, &p)
	}
	if !ok || !tracked(&p) {
		return b[0]>>4 == 4 || ok // malformed IPv6 never leaves
	}
	now := e.now()
	k := flowKey{v6: p.v6, proto: p.proto, local: p.src, remote: p.dst, lport: p.sport, rport: p.dport}
	e.mu.Lock()
	defer e.mu.Unlock()
	var f *flow
	if !p.v6 {
		f = e.lookup4Locked(flowKey4{p.proto, v4of(&p.src), v4of(&p.dst), p.sport, p.dport}, now)
	} else {
		f = e.lookupLocked(k, now)
	}
	if f != nil {
		e.touchLocked(f, &p, now)
		return true
	}
	newFlow := p.proto == protoUDP ||
		(p.proto == protoTCP && p.tcpFlags&tcpSYN != 0 && p.tcpFlags&tcpACK == 0) ||
		(p.proto == protoICMP && p.icmpType == icmpEchoRequest)
	if newFlow {
		e.addLocked(k, originOut, &p, now) // no room: its replies will be dropped
	}
	return true
}

// inbound decides on a packet a peer sends to self; true = deliver it.
func (e *engine) inbound(b []byte) bool {
	rs := e.rules.Load()
	if !rs.valid {
		return false
	}
	var p packet
	var ok bool
	if len(b) > 0 && b[0]>>4 == 4 { // IPv4 hot path: parseIPv4 directly (M7 F5, SP7)
		ok = parseIPv4(b, &p)
	} else {
		ok = parse(b, &p)
	}
	if !ok {
		return false
	}
	self, ok := rs.selfOf(p.v6)
	if !ok {
		return false // IPv6 without an IPv6 self
	}
	if p.dst != self {
		return e.forwardIn(rs, &p)
	}
	if icmpError(&p) {
		return e.inboundRelated(b, &p)
	}
	now := e.now()
	k := flowKey{v6: p.v6, proto: p.proto, local: p.dst, remote: p.src, lport: p.dport, rport: p.sport}
	if !tracked(&p) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var f *flow
	if !p.v6 {
		f = e.lookup4Locked(flowKey4{p.proto, v4of(&p.dst), v4of(&p.src), p.dport, p.sport}, now)
	} else {
		f = e.lookupLocked(k, now)
	}
	if f != nil && f.origin == originOut {
		e.touchLocked(f, &p, now)
		return true
	}
	if !rs.allows(&p, now) {
		return false
	}
	if f != nil {
		e.touchLocked(f, &p, now)
	} else if p.proto != protoICMP {
		return e.addLocked(k, originIn, &p, now)
	}
	return true
}

// inboundRelated lets in an ICMP error (destination unreachable, packet
// too big, time exceeded) about a packet of a flow self opened: path MTU
// discovery and fast failures (M6; PROTOCOL-M6 §7 "related").
func (e *engine) inboundRelated(b []byte, p *packet) bool {
	q, ok := parseQuoted(b[p.l4+8:p.end], p.v6)
	if !ok || q.src != p.dst {
		return false // about a packet self did not send
	}
	k := flowKey{v6: q.v6, proto: q.proto, local: q.src, remote: q.dst, lport: q.sport, rport: q.dport}
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.lookupLocked(k, e.now())
	return f != nil && f.origin == originOut
}
