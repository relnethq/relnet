package filter

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"relnet/internal/execx"
)

// LAN ingress (M6, stream F1; docs/PROTOCOL-M6.md "LAN → malla", SP4): the
// hosts of a Linux subnet router's LAN open connections to mesh nodes
// when the router offers it (relnet up -lan-ingress) and the ACL allows it
// (Rule.FromLAN, from the map's Rule.src_lan).
//
// The decision is taken in nftables' forward hook, before the masquerade
// to the router's mesh address (postrouting): once SNATed, the userspace
// engine on the TUN sees the router's own address and could not tell LAN
// traffic from the router's (H8). So both backends filter in nft:
//
//   - kernel: the rules live in the filter's own table (NewNFT, same
//     ifname): its forward chain drops whatever the LAN sends into the
//     mesh, so the LAN accept rules must sit in that very chain, before the
//     drop (nftables evaluates every base chain of a hook: an accept in
//     another table would not undo that drop). The table gains a nat
//     postrouting chain with the masquerade.
//   - userspace (no nft filter on ifname): a table "relnet_lan_<ifname>"
//     of its own (inet) with the same sets, a forward chain that lets into
//     the mesh only replies, related ICMP and the LAN rules, and the
//     masquerade.
//
// Every packet of a LAN flow is checked against the sets (not only the
// first one, as with the mesh rules), so a removed or expired rule cuts
// open flows even without the agent. On top of that, a (LAN prefix, node)
// pair that lost every rule has its conntrack entries deleted (SP4,
// `conntrack -D`, best effort: conntrack-tools may be missing).
//
// Only TCP and UDP: a LAN host gets no ICMP echo into the mesh.

// nftFilters are the live kernel-backend filters by interface, so
// NewLANIngress can put its rules in the right table.
var nftFilters = struct {
	sync.Mutex
	m map[string]*nftFilter
}{m: map[string]*nftFilter{}}

func registerNFT(n *nftFilter) {
	nftFilters.Lock()
	defer nftFilters.Unlock()
	nftFilters.m[n.ifname] = n
}

func unregisterNFT(n *nftFilter) {
	nftFilters.Lock()
	defer nftFilters.Unlock()
	if nftFilters.m[n.ifname] == n {
		delete(nftFilters.m, n.ifname)
	}
}

func lookupNFT(ifname string) *nftFilter {
	nftFilters.Lock()
	defer nftFilters.Unlock()
	return nftFilters.m[ifname]
}

// lanTableName is the table of a userspace router's LAN ingress.
func lanTableName(ifname string) string {
	return "relnet_lan_" + strings.TrimPrefix(nftTableName(ifname), "relnet_")
}

// NewLANIngress returns ifname's LAN ingress rules, empty (no LAN host
// reaches the mesh until Set). The returned func removes them (and their
// table, userspace).
func NewLANIngress(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (LANIngress, func() error, error) {
	if err := execx.CheckIfname(ifname); err != nil {
		return nil, nil, fmt.Errorf("filter: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	l := &lanIngress{x: x, ifname: ifname, now: now, host: lookupNFT(ifname)}
	if l.host != nil {
		if err := l.host.setLAN(ctx, true, nil); err != nil {
			return nil, nil, err
		}
		remove := func() error {
			ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
			defer cancel()
			l.mu.Lock()
			defer l.mu.Unlock()
			if err := l.host.setLAN(ctx, false, nil); err != nil {
				return err
			}
			l.flush(ctx, l.rules, nil)
			l.rules = nil
			return nil
		}
		return l, remove, nil
	}
	l.table = lanTableName(ifname)
	l.eng = lookupEngine(ifname) // M7: unmasqueraded flows pass the engine too
	if err := l.load(ctx, nil); err != nil {
		return nil, nil, err
	}
	remove := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
		defer cancel()
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.eng != nil {
			l.eng.setLAN(&[]Rule{}, nil)
		}
		if _, err := x.Run(ctx, "nft", "delete", "table", "inet", l.table); err != nil {
			return fmt.Errorf("filter: %w", err)
		}
		l.flush(ctx, l.rules, nil)
		l.rules = nil
		return nil
	}
	return l, remove, nil
}

type lanIngress struct {
	mu     sync.Mutex
	x      execx.Runner
	ifname string
	now    func() time.Time
	host   *nftFilter // kernel backend; nil = own table
	table  string     // own table (userspace)
	eng    *engine    // M7, userspace: the TUN's engine (nil = none found)
	rules  []Rule     // last loaded
}

func (l *lanIngress) Set(rules []Rule) error {
	if err := checkLANRules(rules); err != nil {
		return err
	}
	rules = cloneLANRules(rules)
	l.mu.Lock()
	defer l.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	var err error
	if l.host != nil {
		err = l.host.setLAN(ctx, true, rules)
	} else {
		err = l.load(ctx, rules)
	}
	if err != nil {
		return err
	}
	if l.eng != nil {
		keep := slices.DeleteFunc(slices.Clone(rules), func(r Rule) bool { return !r.KeepSrc })
		l.eng.setLAN(&keep, nil)
	}
	old := l.rules
	l.rules = rules
	l.flush(ctx, old, rules)
	return nil
}

func (l *lanIngress) load(ctx context.Context, rules []Rule) error {
	script := lanTableScript(l.table, l.ifname, rules, l.now())
	if _, err := l.x.RunInput(ctx, []byte(script), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("filter: nft: %w", err)
	}
	return nil
}

// lanPair is a (LAN prefix, mesh node or site prefix) pair of the rules.
type lanPair struct {
	src, dst netip.Prefix
}

// flush deletes the conntrack entries of the pairs of old that no rule of
// cur keeps (best effort: errors, such as conntrack-tools missing or no
// entry to delete, are ignored; the per-packet check cuts them anyway).
func (l *lanIngress) flush(ctx context.Context, old, cur []Rule) {
	keep := map[lanPair]bool{}
	for _, r := range cur {
		keep[lanPair{r.SrcPrefix, lanDst(r)}] = true
	}
	done := map[lanPair]bool{}
	for _, r := range old {
		p := lanPair{r.SrcPrefix, lanDst(r)}
		if keep[p] || done[p] {
			continue
		}
		done[p] = true
		_, _ = l.x.Run(ctx, "conntrack", conntrackArgs(p)...)
	}
}

// conntrackArgs deletes the flows from a LAN prefix to a mesh node (M7:
// or to a site prefix).
func conntrackArgs(p lanPair) []string {
	args := []string{"-D"}
	if p.src.Addr().Is6() {
		args = append(args, "-f", "ipv6")
	}
	args = append(args, "-s", p.src.Addr().String())
	if p.src.Bits() != p.src.Addr().BitLen() {
		args = append(args, "--mask-src", net4or6Mask(p.src))
	}
	args = append(args, "-d", p.dst.Addr().String())
	if !p.dst.IsSingleIP() {
		args = append(args, "--mask-dst", net4or6Mask(p.dst))
	}
	return args
}

// net4or6Mask renders p's mask as an address (conntrack --mask-src).
func net4or6Mask(p netip.Prefix) string {
	n := p.Addr().BitLen() / 8
	b := make([]byte, n)
	for i := range p.Bits() {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a.String()
}

// checkLANRules validates LANIngress.Set: every rule FromLAN, a LAN
// prefix outside the mesh, a mesh node of the same family as destination
// (Src) and ports.
func checkLANRules(rules []Rule) error {
	for _, r := range rules {
		if !r.FromLAN {
			return fmt.Errorf("filter: LAN ingress rule for %v is not FromLAN", r.Src)
		}
		if r.Dst.IsValid() || r.Internet {
			return fmt.Errorf("filter: LAN ingress rule for %v forwards elsewhere", r.Src)
		}
		p := r.SrcPrefix
		if !p.IsValid() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return fmt.Errorf("filter: LAN ingress rule for %v: invalid LAN prefix %v", r.Src, p)
		}
		if !r.Src.IsValid() || r.Src.Zone() != "" || r.Src.Is4In6() || r.Src.Is4() != p.Addr().Is4() {
			return fmt.Errorf("filter: LAN ingress rule from %v: invalid mesh node %v", p, r.Src)
		}
		if r.Src.Is4() && !meshPrefix.Contains(r.Src) {
			return fmt.Errorf("filter: LAN ingress rule from %v: %v is not a mesh address", p, r.Src)
		}
		if p.Bits() == 0 || p.Masked().Overlaps(meshPrefix) || r.Src.IsUnspecified() || r.Src.IsMulticast() {
			return fmt.Errorf("filter: LAN ingress rule from %v to %v: the LAN prefix overlaps the mesh", p, r.Src)
		}
		// M8: nor the mesh's IPv6 (the whole /48), as source.
		if m := mesh48(r.Src); m.IsValid() && p.Overlaps(m) {
			return fmt.Errorf("filter: LAN ingress rule from %v to %v: the LAN prefix overlaps the mesh", p, r.Src)
		}
		// M7, site-to-site: a prefix behind the router Src, of its family,
		// outside the mesh, the never-forwarded ranges and the LAN prefix
		// itself.
		if d := r.DstPrefix; d.IsValid() {
			if !lanPrefix(d) || d.Addr().Is4() != r.Src.Is4() || d.Masked().Overlaps(p.Masked()) {
				return fmt.Errorf("filter: LAN ingress rule from %v: invalid site destination %v behind %v", p, d, r.Src)
			}
			for _, n := range neverOf(d.Addr().Is6(), r.Src) {
				if d.Masked().Overlaps(n) {
					return fmt.Errorf("filter: LAN ingress rule from %v: site destination %v overlaps %v", p, d, n)
				}
			}
		}
		if !r.All {
			if len(r.Ports) == 0 {
				return fmt.Errorf("filter: LAN ingress rule from %v to %v has neither All nor ports", p, r.Src)
			}
			if slices.Contains(r.Ports, 0) {
				return fmt.Errorf("filter: LAN ingress rule from %v to %v has port 0", p, r.Src)
			}
		}
	}
	return nil
}

func cloneLANRules(rules []Rule) []Rule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].Ports = slices.Clone(out[i].Ports)
		out[i].SrcPrefix = out[i].SrcPrefix.Masked()
		if out[i].DstPrefix.IsValid() {
			out[i].DstPrefix = out[i].DstPrefix.Masked()
		}
	}
	return out
}

// lanSets are the rendered elements of the LAN ingress sets of one family.
// M7: keep are the (LAN prefix, destination) pairs not masqueraded
// (@lan_keep; M8: @lan6_keep).
type lanSets struct {
	port, all, src, keep []nftElem
}

// lanDst is where a LAN rule lets its prefix in: the mesh node Src, or
// (M7, site-to-site) DstPrefix behind it.
func lanDst(r Rule) netip.Prefix {
	if r.DstPrefix.IsValid() {
		return r.DstPrefix.Masked()
	}
	return netip.PrefixFrom(r.Src, r.Src.BitLen())
}

// lanElems renders the LAN rules of one family (v6 = IPv6) as set
// elements "<lan prefix> . <node or prefix>[ . <port>]" and the
// masquerade's sources. Overlapping elements of one port merge
// (disjointRects: a nested one goes, the outer keeps its own lifetime;
// fails closed until the next Set). M7: KeepSrc rules also give
// their (LAN prefix, destination) to keep, which the masquerade skips.
func lanElems(rules []Rule, v6 bool, now time.Time) lanSets {
	port, all := map[uint16][]rect{}, []rect{}
	var srcs []nftRange
	var keep []rect
	for _, r := range rules {
		if r.Src.Is6() != v6 {
			continue
		}
		var ttl int64
		if !r.Expires.IsZero() {
			left := r.Expires.Sub(now)
			if left <= 0 {
				continue
			}
			ttl = max(1, int64(math.Ceil(left.Seconds())))
		}
		rg := rect{r.SrcPrefix.Masked(), lanDst(r), ttl}
		srcs = append(srcs, nftRange{rg.src, 0})
		if r.KeepSrc {
			keep = append(keep, rect{rg.src, rg.dst, 0})
		}
		if r.All {
			all = append(all, rg)
			continue
		}
		for _, p := range r.Ports {
			port[p] = append(port[p], rg)
		}
	}
	var s lanSets
	for p, rs := range port {
		s.port = rectElems(disjointRects(rs), p, s.port)
	}
	s.all = rectElems(disjointRects(all), 0, nil)
	s.keep = rectElems(disjointRects(keep), 0, nil)
	sortElems(s.port)
	sortElems(s.all)
	sortElems(s.keep)
	for _, r := range mergeNested(srcs) {
		s.src = append(s.src, nftElem{key: r.dst.String()})
	}
	sortElems(s.src)
	return s
}

// mergeNested sorts prefixes and drops those inside an earlier one (nft
// rejects overlapping intervals); equal prefixes keep the longest
// lifetime.
func mergeNested(rs []nftRange) []nftRange {
	rs = slices.Clone(rs)
	slices.SortFunc(rs, func(a, b nftRange) int {
		if c := a.dst.Addr().Compare(b.dst.Addr()); c != 0 {
			return c
		}
		return a.dst.Bits() - b.dst.Bits()
	})
	var kept []nftRange
	for _, r := range rs {
		n := len(kept)
		switch {
		case n > 0 && kept[n-1].dst == r.dst:
			kept[n-1].timeout = longest(kept[n-1].timeout, r.timeout)
		case n > 0 && kept[n-1].dst.Contains(r.dst.Addr()):
		default:
			kept = append(kept, r)
		}
	}
	return kept
}

// writeLANSets renders the LAN ingress sets of one family (both tables
// use them).
func writeLANSets(set func(name, typ, flags string, el []nftElem), rules []Rule, v6 bool, now time.Time) {
	s := lanElems(rules, v6, now)
	f := fam4
	if v6 {
		f = fam6
	}
	set("lan"+f.sfx+"_port", f.addrT+" . "+f.addrT+" . inet_service", "interval,timeout", s.port)
	set("lan"+f.sfx+"_all", f.addrT+" . "+f.addrT, "interval,timeout", s.all)
	set("lan"+f.sfx+"_src", f.addrT, "interval", s.src)
	if lanKeeps(rules, v6) {
		set("lan"+f.sfx+"_keep", f.addrT+" . "+f.addrT, "interval", s.keep)
	}
}

// lanKeeps reports whether a rule of one family keeps its LAN source (M7):
// only then do the table's @lan_keep (M8: @lan6_keep) set and its rule
// exist (an M6 table is unchanged).
func lanKeeps(rules []Rule, v6 bool) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.KeepSrc && r.Src.Is6() == v6 })
}

// lanAccept are the forward rules that let a LAN flow into the mesh
// (prefix = what restricts them to the LAN -> mesh direction).
func lanAccept(w func(string, ...any), prefix string, v6 bool) {
	f := fam4
	if v6 {
		f = fam6
	}
	w("\t\t%smeta l4proto { tcp, udp } %s saddr . %s daddr . th dport @lan%s_port accept", prefix, f.ip, f.ip, f.sfx)
	w("\t\t%smeta l4proto { tcp, udp } %s saddr . %s daddr @lan%s_all accept", prefix, f.ip, f.ip, f.sfx)
}

// lanPostrouting is the masquerade of accepted LAN flows to the router's
// mesh address (v6: also IPv6 LAN flows to its mesh IPv6), but for those
// that keep their source.
func lanPostrouting(w func(string, ...any), ifname string, rules []Rule, v6 bool) {
	w("\tchain postrouting {")
	w("\t\ttype nat hook postrouting priority srcnat; policy accept;")
	if lanKeeps(rules, false) {
		w("\t\toifname %q ip saddr . ip daddr @lan_keep accept", ifname)
	}
	w("\t\toifname %q ip saddr @lan_src masquerade", ifname)
	if v6 {
		if lanKeeps(rules, true) {
			w("\t\toifname %q ip6 saddr . ip6 daddr @lan6_keep accept", ifname)
		}
		w("\t\toifname %q ip6 saddr @lan6_src masquerade", ifname)
	}
	w("\t}")
}

// lanTableScript renders a userspace router's own LAN ingress table; the
// IPv6 part only when a rule is IPv6.
func lanTableScript(table, ifname string, rules []Rule, now time.Time) string {
	v6 := slices.ContainsFunc(rules, func(r Rule) bool { return r.Src.Is6() })
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("table inet %s", table)
	w("delete table inet %s", table)
	w("table inet %s {", table)
	writeLANSets(setWriter(w), rules, false, now)
	if v6 {
		writeLANSets(setWriter(w), rules, true, now)
	}
	w("\tchain forward {")
	w("\t\ttype filter hook forward priority filter; policy accept;")
	w("\t\toifname != %q accept", ifname)
	w("\t\tiifname %q accept", ifname)
	w("\t\tct direction reply accept")
	w("\t\tct state related accept")
	lanAccept(w, "", false)
	if v6 {
		lanAccept(w, "", true)
	}
	w("\t\tdrop")
	w("\t}")
	lanPostrouting(w, ifname, rules, v6)
	w("}")
	return b.String()
}

// setWriter renders nft sets through w.
func setWriter(w func(string, ...any)) func(name, typ, flags string, el []nftElem) {
	return func(name, typ, flags string, el []nftElem) {
		w("\tset %s {", name)
		w("\t\ttype %s", typ)
		w("\t\tflags %s", flags)
		if len(el) > 0 {
			var out []string
			for _, e := range el {
				if e.timeout > 0 {
					out = append(out, fmt.Sprintf("%s timeout %ds", e.key, e.timeout))
				} else {
					out = append(out, e.key)
				}
			}
			w("\t\telements = { %s }", strings.Join(out, ", "))
		}
		w("\t}")
	}
}
