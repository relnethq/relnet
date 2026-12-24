package acl

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"relnet/internal/policy"
)

// M5 subnet routes in the ACL (stream R; docs/PROTOCOL-M5.md
// "ACL M5" and "Routes"): hosts, CIDR and autogroup:internet destinations,
// auto_approvers.

// ExitRoute is the prefix an exit node advertises. ExitRoute6 (M6) is the
// IPv6 one (an IPv6 exit node, with the "ipv6" capability).
var (
	ExitRoute  = netip.MustParsePrefix("0.0.0.0/0")
	ExitRoute6 = netip.MustParsePrefix("::/0")
)

// Ranges no route, host or CIDR destination may overlap: the mesh itself
// (100.64.0.0/10), loopback, link-local and multicast. An overlapping
// prefix would let a router capture mesh traffic or never work at all.
// M6 (PROTOCOL-M6 "IPv6"): pathbind's virtual endpoints
// (fd52:4c4e:6574::/48), ::1, fe80::/10, ff00::/8 and the IPv4-mapped
// ::ffff:0:0/96. The mesh's own ULA /48 is per installation: the control
// checks it (Parse cannot know it).
var reserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("fd52:4c4e:6574::/48"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("::ffff:0:0/96"),
}

// IsExitRoute reports whether p is an exit node's prefix (0.0.0.0/0 or,
// M6, ::/0).
func IsExitRoute(p netip.Prefix) bool { return p == ExitRoute || p == ExitRoute6 }

// ParseRoutePrefix parses a subnet prefix as routes, hosts and CIDR
// destinations write it: canonical ("10.20.0.0/24", host bits zero; M6
// also IPv6, "fd00:20::/64"), not overlapping the reserved ranges above.
// 0.0.0.0/0 (ExitRoute) and ::/0 (ExitRoute6) are accepted only with exit
// (an exit node's advertisement); everywhere else they are
// autogroup:internet.
func ParseRoutePrefix(s string, exit bool) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("%q is not an IP prefix (e.g. 10.20.0.0/24 or fd00:20::/64)", s)
	case p.Masked() != p || p.String() != s:
		return netip.Prefix{}, fmt.Errorf("%q is not canonical: write %s", s, p.Masked())
	case IsExitRoute(p):
		if exit {
			return p, nil
		}
		return netip.Prefix{}, fmt.Errorf("%s is the Internet: use autogroup:internet and exit nodes", p)
	}
	for _, r := range reserved {
		if r.Overlaps(p) {
			return netip.Prefix{}, fmt.Errorf("%s overlaps %s (the mesh, loopback, link-local, multicast or IPv4-mapped)", p, r)
		}
	}
	return p, nil
}

// ParseLANSource parses a LAN source of an ACL rule (M6, PROTOCOL-M6 "LAN
// → malla"): a route prefix (ParseRoutePrefix), IPv4 or (M8, PROTOCOL-M8
// "IPv6 entre oficinas") IPv6. That it does not overlap the mesh's own ULA
// is the control's check, as for destinations.
func ParseLANSource(s string) (netip.Prefix, error) { return ParseRoutePrefix(s, false) }

// CutSite splits a selector that ends in SiteSuffix (M8, 4via6):
// "192.168.1.0/24@site:8" → "192.168.1.0/24", 8. ok is false for any other
// selector (idp: groups may contain anything, so they never have a site);
// err says why a site is not one.
func CutSite(s string) (base string, site uint32, ok bool, err error) {
	if strings.HasPrefix(s, IdPPrefix) {
		return s, 0, false, nil
	}
	base, num, ok := strings.Cut(s, SiteSuffix)
	if !ok {
		return s, 0, false, nil
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != num {
		return base, 0, true, fmt.Errorf("%q: a site is a number from 1 to 4294967295, without leading zeros", s)
	}
	return base, uint32(n), true, nil
}

// SiteTarget is what a site-qualified selector names: an IPv4 prefix of one
// site, from host:<name>@site:N, <IPv4 CIDR>@site:N or, with ip (tests and
// access/check), <IPv4>@site:N. ok is false without SiteSuffix.
func (d *Doc) SiteTarget(s string, ip bool) (sp policy.SitePrefix, ok bool, err error) {
	base, site, ok, err := CutSite(s)
	if !ok || err != nil {
		return policy.SitePrefix{}, ok, err
	}
	p, internet, isPrefix, err := d.destination(base, ip)
	switch {
	case err != nil:
		return policy.SitePrefix{}, true, err
	case !isPrefix && !ip && isIPv4(base):
		return policy.SitePrefix{}, true, fmt.Errorf("%q: write %s/32%s%d", s, base, SiteSuffix, site)
	case !isPrefix || internet:
		return policy.SitePrefix{}, true, fmt.Errorf("%q: only host:<name> and IPv4 prefixes take %sN", s, SiteSuffix)
	case !p.Addr().Is4():
		return policy.SitePrefix{}, true, fmt.Errorf("%s: %sN names an IPv4 network (an IPv6 one needs no site)", p, SiteSuffix)
	}
	return policy.SitePrefix{Site: site, Prefix: p}, true, nil
}

func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// Sites are the sites the rules of d name (dst "…@site:N"), each once,
// sorted: what the control checks before it takes the last router of a
// site away (site_conflict).
func Sites(d *Doc) []uint32 {
	if d == nil {
		return nil
	}
	var out []uint32
	for _, r := range d.Rules {
		for _, t := range r.Dst {
			if _, site, ok, err := CutSite(t); ok && err == nil {
				out = append(out, site)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// PlainDst is a prefix (host: or CIDR, no site) in a rule's dst, at Path
// ("rules[2].dst[1]").
type PlainDst struct {
	Path   string
	Prefix netip.Prefix
}

// PlainDsts are the prefixes the rules of d reach by their normal
// addresses (M8: what the control warns about when several sites offer
// them, routes_overlap_no_site), in rule order.
func PlainDsts(d *Doc) []PlainDst {
	if d == nil {
		return nil
	}
	var out []PlainDst
	for i, r := range d.Rules {
		for j, t := range r.Dst {
			if p, inet, ok, err := d.destination(t, false); ok && err == nil && !inet {
				out = append(out, PlainDst{Path: fmt.Sprintf("rules[%d].dst[%d]", i, j), Prefix: p})
			}
		}
	}
	return out
}

// destination is what a dst entry (or a test's "to") names beyond nodes:
// prefixes behind subnet routers or the Internet through exit nodes.
// ok is false for node selectors.
func (d *Doc) destination(s string, ip bool) (p netip.Prefix, internet, ok bool, err error) {
	switch {
	case strings.HasPrefix(s, IdPPrefix): // never a destination ("/" in Keycloak paths)
		return netip.Prefix{}, false, false, nil
	case s == Internet:
		return netip.Prefix{}, true, true, nil
	case strings.HasPrefix(s, HostPrefix):
		v, defined := d.Hosts[s]
		if !defined {
			return netip.Prefix{}, false, true, fmt.Errorf("undefined host %q (hosts)", s)
		}
		p, err := ParseRoutePrefix(v, false)
		return p, false, true, err
	case strings.Contains(s, "/"):
		p, err := ParseRoutePrefix(s, false)
		return p, false, true, err
	case ip && isAddr(s):
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false, true, fmt.Errorf("%q is not an IP address", s)
		}
		p, err := ParseRoutePrefix(netip.PrefixFrom(a, a.BitLen()).String(), false)
		return p, false, true, err
	}
	return netip.Prefix{}, false, false, nil
}

// isAddr: s is written as an IP address rather than a selector: no colon
// (an IPv4 address, or a typo), or M6 an IPv6 address (whose colons no
// "kind:name" selector parses as).
func isAddr(s string) bool {
	if s == "*" {
		return false
	}
	if !strings.Contains(s, ":") {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// lanSource is what a src entry (or, with ip, a test's "from") names
// beyond nodes (M6): a LAN prefix behind a router with lan_ingress, from
// host:<name>, a CIDR or (ip) an address. ok is false for node selectors.
func (d *Doc) lanSource(s string, ip bool) (p netip.Prefix, ok bool, err error) {
	switch {
	case strings.HasPrefix(s, IdPPrefix):
		return netip.Prefix{}, false, nil
	case strings.HasPrefix(s, HostPrefix):
		v, defined := d.Hosts[s]
		if !defined {
			return netip.Prefix{}, true, fmt.Errorf("undefined host %q (hosts)", s)
		}
		p, err := ParseLANSource(v)
		return p, true, err
	case strings.Contains(s, "/"):
		p, err := ParseLANSource(s)
		return p, true, err
	case ip:
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			p, err := ParseLANSource(netip.PrefixFrom(a, a.BitLen()).String())
			return p, true, err
		}
	}
	return netip.Prefix{}, false, nil
}

// LANSources are the LAN prefixes the rules of d name in src (M6), each
// once, sorted, with the path of its first mention: what the control
// checks is routable (lan_src_unroutable).
func LANSources(d *Doc) (prefixes []netip.Prefix, paths []string) {
	if d == nil {
		return nil, nil
	}
	seen := map[netip.Prefix]string{}
	for i, r := range d.Rules {
		for j, s := range r.Src {
			if p, ok, err := d.lanSource(s, false); ok && err == nil {
				if _, dup := seen[p]; !dup {
					seen[p] = fmt.Sprintf("rules[%d].src[%d]", i, j)
					prefixes = append(prefixes, p)
				}
			}
		}
	}
	prefixes = sortPrefixes(prefixes)
	for _, p := range prefixes {
		paths = append(paths, seen[p])
	}
	return prefixes, paths
}

// isRouteSelector reports whether s is a destination only dst (and tests'
// "to") may name: host:, a CIDR or autogroup:internet.
func isRouteSelector(s string) bool {
	if strings.HasPrefix(s, IdPPrefix) { // a provider group may contain "/" (Keycloak paths)
		return false
	}
	return s == Internet || strings.HasPrefix(s, HostPrefix) || strings.Contains(s, "/") || strings.HasPrefix(s, "autogroup:")
}

// checkRoutes validates hosts and auto_approvers.
func (c *checker) checkRoutes(d *Doc) {
	if len(d.Hosts) > MaxHosts {
		c.add("hosts", "at most %d hosts", MaxHosts)
		return
	}
	for _, h := range sortedKeys2(d.Hosts) {
		path := "hosts." + h
		if name, ok := strings.CutPrefix(h, HostPrefix); !ok || !labelRe.MatchString(name) {
			c.add(path, "a host is host:<lowercase DNS label>")
		}
		if _, err := ParseRoutePrefix(d.Hosts[h], false); err != nil {
			c.add(path, "%v", err)
		}
	}
	a := d.AutoApprovers
	if a == nil {
		return
	}
	checkTags := func(path string, tags []string) {
		for i, t := range tags {
			p := fmt.Sprintf("%s[%d]", path, i)
			switch name, ok := strings.CutPrefix(t, "tag:"); {
			case !ok:
				c.add(p, "auto_approvers only take tag:<tag> (never users or groups: Q5)")
			case !labelRe.MatchString(name):
				c.add(p, "tag must be a lowercase DNS label")
			}
		}
	}
	for _, k := range sortedKeys(a.Routes) {
		path := "auto_approvers.routes." + k
		if _, err := ParseRoutePrefix(k, false); err != nil {
			c.add(path, "%v (exit nodes go in auto_approvers.exit_node)", err)
		}
		checkTags(path, a.Routes[k])
	}
	checkTags("auto_approvers.exit_node", a.ExitNode)
}

func sortedKeys2(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// Approves implements ApprovesFunc: a node with tags (bare, as nodes carry
// them: "router") may have p approved by d.AutoApprovers. Only tags count;
// 0.0.0.0/0 (M6: and ::/0) is approved only through ExitNode.
func Approves(d *Doc, tags []string, p netip.Prefix) bool {
	_, ok := ApprovingTag(d, tags, p)
	return ok
}

// ApprovingTag is Approves that also says which selector approved it
// ("tag:router"; the first in sorted order), for approved_by
// ("auto:tag:router").
func ApprovingTag(d *Doc, tags []string, p netip.Prefix) (string, bool) {
	if d == nil || d.AutoApprovers == nil || !p.IsValid() || p.Masked() != p {
		return "", false
	}
	has := func(list []string) (string, bool) {
		best := ""
		for _, sel := range list {
			name, ok := strings.CutPrefix(sel, "tag:")
			if ok && slices.Contains(tags, name) && (best == "" || sel < best) {
				best = sel
			}
		}
		return best, best != ""
	}
	if IsExitRoute(p) {
		return has(d.AutoApprovers.ExitNode)
	}
	best := ""
	for k, list := range d.AutoApprovers.Routes {
		ap, err := netip.ParsePrefix(k)
		if err != nil || IsExitRoute(ap) || ap.Addr().Is4() != p.Addr().Is4() || ap.Bits() > p.Bits() || !ap.Contains(p.Addr()) {
			continue
		}
		if sel, ok := has(list); ok && (best == "" || sel < best) {
			best = sel
		}
	}
	return best, best != ""
}

// checkDestination validates a dst (or, with ip, a test's "to") that names
// prefixes or the Internet.
func (c *checker) checkDestination(d *Doc, path, s string, ip bool) {
	if strings.HasPrefix(s, "autogroup:") && s != Internet {
		c.add(path, "unknown autogroup %q (only %s)", s, Internet)
		return
	}
	if _, ok, err := d.SiteTarget(s, ip); ok { // M8: one site's network
		if err != nil {
			c.add(path, "%v", err)
		}
		return
	}
	if _, _, ok, err := d.destination(s, ip); err != nil {
		c.add(path, "%v", err)
	} else if !ok {
		c.add(path, "%q is not a destination", s)
	}
}

// checkSiteDestination validates a dst of a rule with LAN sources srcs
// (or, with ip, a test's "to" from a LAN machine): M7 site-to-site, a host:
// or CIDR (or an address). M8: IPv4 or IPv6, each family from its own LAN
// sources, and never @site:N (4via6 is mesh → site only). Whether a router
// other than the source's serves it is the control's check (the
// lan_src_unroutable regime), and overlapping the source is lan_overlap
// (LANOverlaps).
func (c *checker) checkSiteDestination(d *Doc, path, s string, srcs []netip.Prefix, ip bool) {
	if strings.HasPrefix(s, "autogroup:") {
		c.add(path, "from LAN sources a rule reaches nodes (*, tag:, node:, user:) or, site-to-site, prefixes behind another router (host: or a CIDR), not %q", s)
		return
	}
	if _, _, ok, _ := CutSite(s); ok {
		c.add(path, "%q: from LAN sources no rule reaches %sN (4via6 is only from nodes of the mesh: take the LAN out of src)", s, SiteSuffix)
		return
	}
	p, _, ok, err := d.destination(s, ip)
	switch {
	case err != nil:
		c.add(path, "%v", err)
	case !ok:
		c.add(path, "%q is not a destination", s)
	case len(srcs) > 0 && !slices.ContainsFunc(srcs, func(q netip.Prefix) bool { return sameFamily(p, q) }):
		mine, other := "IPv4", "IPv6"
		if p.Addr().Is6() {
			mine, other = other, mine
		}
		c.add(path, "%s: no %s LAN source here reaches it (an %s LAN never reaches an %s network)", p, mine, other, mine)
	}
}

// sameFamily: both IPv4 or both IPv6.
func sameFamily(p, q netip.Prefix) bool { return p.Addr().Is4() == q.Addr().Is4() }

// siteRule is the LAN sources and the prefix destinations of rule r (M7
// site-to-site; both nil when r has no LAN source), with the dst indexes.
func (d *Doc) siteRule(r Rule) (srcs []netip.Prefix, dsts []netip.Prefix, idx []int) {
	for _, s := range r.Src {
		if p, ok, err := d.lanSource(s, false); ok && err == nil {
			srcs = append(srcs, p)
		}
	}
	if len(srcs) == 0 {
		return nil, nil, nil
	}
	for j, t := range r.Dst {
		if p, inet, ok, err := d.destination(t, false); ok && err == nil && !inet {
			dsts, idx = append(dsts, p), append(idx, j)
		}
	}
	return srcs, dsts, idx
}

// SitePair is one site-to-site destination of a rule (M7): the prefix Dst
// at Path ("rules[2].dst[1]") and the LAN sources Srcs of the same rule
// and (M8) family.
type SitePair struct {
	Path string
	Srcs []netip.Prefix
	Dst  netip.Prefix
}

// SitePairs are the site-to-site destinations of d, in rule order: what
// the control checks another router serves (the lan_src_unroutable regime
// of LANSources).
func SitePairs(d *Doc) []SitePair {
	if d == nil {
		return nil
	}
	var out []SitePair
	for i, r := range d.Rules {
		srcs, dsts, idx := d.siteRule(r)
		for k, p := range dsts {
			var own []netip.Prefix
			for _, s := range srcs {
				if sameFamily(s, p) {
					own = append(own, s)
				}
			}
			out = append(out, SitePair{Path: fmt.Sprintf("rules[%d].dst[%d]", i, idx[k]), Srcs: own, Dst: p})
		}
	}
	return out
}

// SiteDestinations are the prefixes of SitePairs, each once, sorted.
func SiteDestinations(d *Doc) []netip.Prefix {
	var out []netip.Prefix
	for _, sp := range SitePairs(d) {
		out = append(out, sp.Dst)
	}
	return sortPrefixes(out)
}

// LANOverlaps are the site-to-site destinations of d that overlap a LAN
// source of the same rule (M7, Q12: two offices with the same network are
// not supported; the control answers 422 lan_overlap). Prefixes of
// different families never overlap. Compile never grants such a pair.
func LANOverlaps(d *Doc) []Problem {
	if d == nil {
		return nil
	}
	var ps []Problem
	for i, r := range d.Rules {
		srcs, dsts, idx := d.siteRule(r)
		for k, q := range dsts {
			for _, p := range srcs {
				if p.Overlaps(q) {
					ps = append(ps, Problem{Path: fmt.Sprintf("rules[%d].dst[%d]", i, idx[k]),
						Message: fmt.Sprintf("lan_overlap: %s overlaps the LAN source %s of the same rule (offices with overlapping networks are not supported)", q, p)})
					break
				}
			}
		}
	}
	return ps
}
