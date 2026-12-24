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
	"relnet/internal/via"
)

// Site (M7, stream F3; docs/PROTOCOL-M7.md §5.3, SP1/SP3): the mesh → LAN
// part of a Linux router for flows that keep their real LAN source
// (site-to-site with KeepSrc: Rule{Src: R1, SrcPrefix: P1, Dst: P2,
// Ports}), and the TCP MSS clamp on everything it forwards between the
// mesh and its LAN (Q16).
//
//   - kernel: the sets and accepts go into the filter's own table (NewNFT,
//     same ifname), in its router forward chain next to the M5 Dst sets
//     (after "oifname <if> drop" and the mesh drop: only mesh → elsewhere
//     reaches them); the clamp is a chain of that table at priority
//     mangle.
//   - userspace: a table "relnet_site_<ifname>" of its own with the same
//     sets, a forward chain that drops what comes from the mesh with a
//     LAN source unless it is a reply or a site rule allows it (mesh
//     sources are left to the engine, M5), and the clamp; the engine of
//     the TUN gets the rules too (it sees the packets first).
//
// Every packet is checked against the sets, so a removed or expired rule
// cuts open flows; a (LAN prefix, site prefix) pair that lost every rule
// has its conntrack entries deleted too (best effort, as LAN ingress).
// Only TCP and UDP.
//
// M8 (docs/PROTOCOL-M8.md §7): IPv6 rules too, in sets of their own
// (@site6_port, @site6_all). The userspace table used to accept all IPv6
// from the mesh (H23); once the engine knows the mesh's /48, or there is an
// IPv6 rule, it only accepts mesh sources (the engine's) and the site rules.

// siteTableName is the table of a userspace router's site rules.
func siteTableName(ifname string) string {
	return "relnet_site_" + strings.TrimPrefix(nftTableName(ifname), "relnet_")
}

// NewSite returns ifname's site rules, empty and without the clamp until
// Set. The returned func removes them.
func NewSite(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (Site, func() error, error) {
	if err := execx.CheckIfname(ifname); err != nil {
		return nil, nil, fmt.Errorf("filter: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	s := &site{x: x, ifname: ifname, now: now, host: lookupNFT(ifname)}
	if s.host != nil {
		if err := s.host.setSite(ctx, true, nil, false); err != nil {
			return nil, nil, err
		}
	} else {
		s.table, s.eng = siteTableName(ifname), lookupEngine(ifname)
		if err := s.load(ctx, nil, false); err != nil {
			return nil, nil, err
		}
	}
	remove := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
		defer cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.host != nil {
			if err := s.host.setSite(ctx, false, nil, false); err != nil {
				return err
			}
		} else {
			if s.eng != nil {
				s.eng.setLAN(nil, &[]Rule{})
			}
			if _, err := x.Run(ctx, "nft", "delete", "table", "inet", s.table); err != nil {
				return fmt.Errorf("filter: %w", err)
			}
		}
		s.flush(ctx, s.rules, nil)
		s.rules = nil
		return nil
	}
	return s, remove, nil
}

type site struct {
	mu     sync.Mutex
	x      execx.Runner
	ifname string
	now    func() time.Time
	host   *nftFilter // kernel backend; nil = own table
	table  string     // own table (userspace)
	eng    *engine    // userspace: the TUN's engine (nil = none found)
	rules  []Rule     // last loaded
}

func (s *site) Set(rules []Rule, clampMSS bool) error {
	if err := checkSiteRules(rules); err != nil {
		return err
	}
	rules = cloneSiteRules(rules)
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	var err error
	if s.host != nil {
		err = s.host.setSite(ctx, true, rules, clampMSS)
	} else {
		err = s.load(ctx, rules, clampMSS)
	}
	if err != nil {
		return err
	}
	if s.eng != nil {
		s.eng.setLAN(nil, &rules)
	}
	old := s.rules
	s.rules = rules
	s.flush(ctx, old, rules)
	return nil
}

func (s *site) load(ctx context.Context, rules []Rule, clamp bool) error {
	var mesh6 netip.Prefix
	if s.eng != nil {
		mesh6 = s.eng.mesh48()
	}
	script := siteTableScript(s.table, s.ifname, rules, clamp, mesh6, s.now())
	if _, err := s.x.RunInput(ctx, []byte(script), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("filter: nft: %w", err)
	}
	return nil
}

// flush deletes the conntrack entries of the (LAN prefix, site prefix)
// pairs of old that no rule of cur keeps (best effort).
func (s *site) flush(ctx context.Context, old, cur []Rule) {
	keep := map[lanPair]bool{}
	for _, r := range cur {
		keep[lanPair{r.SrcPrefix, r.Dst}] = true
	}
	done := map[lanPair]bool{}
	for _, r := range old {
		p := lanPair{r.SrcPrefix, r.Dst}
		if keep[p] || done[p] {
			continue
		}
		done[p] = true
		_, _ = s.x.Run(ctx, "conntrack", conntrackArgs(p)...)
	}
}

// checkSiteRules validates Site.Set: Src a mesh peer (the origin router),
// SrcPrefix its LAN and Dst the prefix behind this router, both of one
// family (M8: IPv6 too), outside the mesh and the never-forwarded ranges,
// not overlapping; ports. Src only names the router: the rule's family is
// its prefixes', but an IPv6 Src has no IPv4 prefixes.
func checkSiteRules(rules []Rule) error {
	for _, r := range rules {
		if r.FromLAN || r.Internet || r.KeepSrc || r.DstPrefix.IsValid() {
			return fmt.Errorf("filter: site rule from %v is not a mesh → LAN rule", r.Src)
		}
		if !meshPrefix.Contains(r.Src) && (!r.Src.Is6() || r.Src.Is4In6() || r.Src.Zone() != "" || !r.Src.IsGlobalUnicast()) {
			return fmt.Errorf("filter: site rule: %v is not a mesh address", r.Src)
		}
		v6 := r.Dst.Addr().Is6()
		for _, q := range []netip.Prefix{r.SrcPrefix, r.Dst} {
			if !lanPrefix(q) || q.Addr().Is6() != v6 || (r.Src.Is6() && !v6) {
				return fmt.Errorf("filter: site rule from %v: invalid prefix %v", r.Src, q)
			}
			for _, n := range neverOf(v6, r.Src) {
				if q.Masked().Overlaps(n) {
					return fmt.Errorf("filter: site rule from %v: %v overlaps %v", r.Src, q, n)
				}
			}
		}
		if r.SrcPrefix.Masked().Overlaps(r.Dst.Masked()) {
			return fmt.Errorf("filter: site rule from %v: %v and %v overlap", r.Src, r.SrcPrefix, r.Dst)
		}
		if !r.All {
			if len(r.Ports) == 0 {
				return fmt.Errorf("filter: site rule from %v has neither All nor ports", r.SrcPrefix)
			}
			if slices.Contains(r.Ports, 0) {
				return fmt.Errorf("filter: site rule from %v has port 0", r.SrcPrefix)
			}
		}
	}
	return nil
}

func cloneSiteRules(rules []Rule) []Rule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].Ports = slices.Clone(out[i].Ports)
		out[i].SrcPrefix, out[i].Dst = out[i].SrcPrefix.Masked(), out[i].Dst.Masked()
	}
	return out
}

// siteV6 reports whether there is an IPv6 site rule: only then do the IPv6
// sets and accepts exist (an M7 table is unchanged).
func siteV6(rules []Rule) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.Dst.Addr().Is6() })
}

// siteElems renders the site rules of one family as "<lan prefix> . <site
// prefix>[ . <port>]" elements (disjoint, see disjointRects).
func siteElems(rules []Rule, v6 bool, now time.Time) (port, all []nftElem) {
	byPort, allR := map[uint16][]rect{}, []rect{}
	for _, r := range rules {
		if r.Dst.Addr().Is6() != v6 {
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
		rg := rect{r.SrcPrefix.Masked(), r.Dst.Masked(), ttl}
		if r.All {
			allR = append(allR, rg)
			continue
		}
		for _, p := range r.Ports {
			byPort[p] = append(byPort[p], rg)
		}
	}
	for p, rs := range byPort {
		port = rectElems(disjointRects(rs), p, port)
	}
	all = rectElems(disjointRects(allR), 0, nil)
	sortElems(port)
	sortElems(all)
	return port, all
}

// writeSiteSets renders the two site sets of one family.
func writeSiteSets(set func(name, typ, flags string, el []nftElem), f nftFam, rules []Rule, now time.Time) {
	port, all := siteElems(rules, f.sfx != "", now)
	set("site"+f.sfx+"_port", f.addrT+" . "+f.addrT+" . inet_service", "interval,timeout", port)
	set("site"+f.sfx+"_all", f.addrT+" . "+f.addrT, "interval,timeout", all)
}

// siteAccept are the forward rules that let a site flow from the mesh into
// the LAN.
func siteAccept(w func(string, ...any), f nftFam) {
	w("\t\tmeta l4proto { tcp, udp } %s saddr . %s daddr . th dport @site%s_port accept", f.ip, f.ip, f.sfx)
	w("\t\tmeta l4proto { tcp, udp } %s saddr . %s daddr @site%s_all accept", f.ip, f.ip, f.sfx)
}

// clampChain is the MSS clamp (SP3): TCP SYNs that cross ifname take the
// route's MTU as their MSS, in both directions.
func clampChain(w func(string, ...any), ifname string) {
	w("\tchain mss {")
	w("\t\ttype filter hook forward priority mangle; policy accept;")
	w("\t\tiifname %q tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu", ifname)
	w("\t\toifname %q tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu", ifname)
	w("\t}")
}

// siteTableScript renders a userspace router's own site table. mesh6 is the
// mesh's /48 (zero = the engine has no IPv6 yet, and drops all of it).
func siteTableScript(table, ifname string, rules []Rule, clamp bool, mesh6 netip.Prefix, now time.Time) string {
	v6 := siteV6(rules)
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("table inet %s", table)
	w("delete table inet %s", table)
	w("table inet %s {", table)
	writeSiteSets(setWriter(w), fam4, rules, now)
	if v6 {
		writeSiteSets(setWriter(w), fam6, rules, now)
	}
	w("\tchain forward {")
	w("\t\ttype filter hook forward priority filter; policy accept;")
	w("\t\tiifname != %q accept", ifname)
	w("\t\toifname %q drop", ifname) // never mesh → mesh
	switch {
	case mesh6.IsValid():
		// Like IPv4 below. The mesh's own /48 is nobody's LAN: only the
		// translator's interface takes a part of it (4via6).
		w("\t\tip6 daddr %s oifname != %q drop", mesh6, via.Ifname)
		w("\t\tip6 saddr %s accept", mesh6)
	case !v6:
		w("\t\tmeta nfproto ipv6 accept")
	}
	w("\t\tip saddr %s accept", meshPrefix) // mesh sources: the engine's (M5)
	w("\t\tct direction reply accept")
	siteAccept(w, fam4)
	if v6 {
		siteAccept(w, fam6)
	}
	w("\t\tdrop")
	w("\t}")
	if clamp {
		clampChain(w, ifname)
	}
	w("}")
	return b.String()
}
