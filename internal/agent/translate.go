package agent

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/pathbind"
	"relnet/internal/via"
	"relnet/internal/wg"
)

// identity is who this agent is; a netmap must agree with it.
type identity struct {
	NodeID     string
	PrivateKey [32]byte
	PublicKey  [32]byte
	IP         netip.Addr
	ListenPort int
	// M5 (frozen in F0; stream C uses them in translate). AcceptRoutes:
	// install Peer.routes (Options.AcceptRoutes; off = /32s only).
	// ExitNode: the peer used as exit node (gets 0.0.0.0/0); zero = none.
	// routesOnMap sets ExitNode before reconcile.
	AcceptRoutes bool
	ExitNode     [32]byte
	// Router: this node advertises subnet routes (Options.AdvertiseRoutes):
	// the only kind of node, besides one with AcceptRoutes, that installs
	// site_routes (audit 1.4: PROTOCOL-M7 gives them to the source router).
	Router bool
	// Connected are the networks of this machine's other interfaces
	// (stream C): a route that overlaps one is never installed (Q6), it is
	// reported in desired.Skipped instead. routesOnMap keeps it current.
	Connected []netip.Prefix
	// Underlay are the addresses relnet itself talks to outside the mesh
	// (the control server): a route that covers one is skipped like a
	// connected network, as is one covering a peer's endpoint, or
	// WireGuard and the API would loop through the tunnel.
	Underlay []netip.Addr
	// Connected6 (M6, stream V) are the IPv6 networks of this machine's
	// other interfaces (link-local aside): an IPv6 route over one is
	// skipped like Connected. ipv6OnMap keeps it current.
	Connected6 []netip.Prefix
}

// desired is a netmap translated for the dataplane at a given instant.
type desired struct {
	Config wg.Config
	Routes []netip.Prefix
	Rules  []filter.Rule
	// Paths are the peers of Config as the NAT traversal Bind needs them
	// (same order): probe key (nil = legacy), usable candidates and how
	// many of them the peer advertised itself.
	Paths []pathbind.PeerInfo
	// Next is the earliest future instant at which the translation changes
	// on its own (a peer or rule expires, or the map's next_change_at).
	Next *time.Time
	// M5 (stream C). Accepted: the subnet routes of others installed (in
	// Routes and in their peer's AllowedIPs; only with AcceptRoutes).
	// Skipped: routes left out because they overlap a connected network.
	// Exit: the peer of identity.ExitNode carries 0.0.0.0/0 (never in
	// Routes: netcfg.SetExit sends the default route to the interface).
	Accepted []netip.Prefix
	Skipped  []netip.Prefix
	Exit     bool
	// M6 (stream V). Self6: this node's mesh IPv6 (/128; zero = none:
	// the network has IPv6 off, or this map is M5.1's). Net6: the
	// network's ULA /64 (zero = none). Exit6: the exit peer also carries
	// ::/0 (Peer.exit_node_v6; never in Routes: netcfg.SetExitWith V6).
	Self6 netip.Prefix
	Net6  netip.Prefix
	Exit6 bool
	// M7 (PROTOCOL-M7 "Rutas de vuelta", "Site-to-site"; frozen in F0).
	// Return: the return_routes installed (in their peer's AllowedIPs and
	// in Routes, whatever AcceptRoutes); ReturnSkipped: those left out
	// because they overlap a connected network, relnet's own path, or a
	// route (subnet, site or return) of another peer (the flows from them
	// fail closed; status says so). Site: the site_routes installed
	// (likewise, without -accept-routes; skipped ones go to Skipped).
	// SiteRules: allowed_in rules with src_lan and dst (mesh → LAN with the
	// real source, filter.Site), never in Rules.
	Return        []netip.Prefix
	ReturnSkipped []netip.Prefix
	Site          []netip.Prefix
	SiteRules     []filter.Rule
	// Refused (audit 1.4): site and return routes this node does not take
	// from the control whatever the map says: site routes on a node that
	// is neither a router nor started with -accept-routes, and, without
	// -accept-routes, any prefix outside the private ranges (lanRanges).
	// Never installed; logged (setWarning) and in status.
	Refused []netip.Prefix
	// M8: the /96 of this router's own site (filter.Self.Via; zero = none).
	// Via routes of peers are in Accepted and Skipped like subnet routes.
	Via netip.Prefix
}

// pickFunc chooses the endpoint of a peer among its usable candidates
// (possibly none).
type pickFunc func(peer [32]byte, candidates []netip.AddrPort) netip.AddrPort

// errBadMap wraps every validation failure: the whole map is rejected and
// the previous one stays in force.
var errBadMap = errors.New("invalid netmap")

func badMap(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errBadMap, fmt.Sprintf(format, args...))
}

// translate validates m against id and turns it into the dataplane state at
// now: peers and rules that expired by now are left out (fail closed even if
// the control server never sends the next map). It is pure: endpoint choice
// is delegated to pick.
func translate(m *cc.NetMap, id identity, now time.Time, pick pickFunc) (*desired, error) {
	if m == nil {
		return nil, badMap("empty")
	}
	cidr, err := netip.ParsePrefix(m.Network.CIDR)
	if err != nil || !cidr.Addr().Is4() || cidr.Bits() < 8 || cidr != cidr.Masked() {
		return nil, badMap("network cidr %q is not an IPv4 prefix of /8 or longer", m.Network.CIDR)
	}
	// M6: the network's IPv6 /64 (zero = none) and our address in it.
	net6, err := network6(m.Network.IPv6)
	if err != nil {
		return nil, badMap("%v", err)
	}
	// Self must be us.
	if m.Self.ID != id.NodeID {
		return nil, badMap("self is %q, not this node", m.Self.ID)
	}
	if k, err := parseKey(m.Self.PublicKey); err != nil || k != id.PublicKey {
		return nil, badMap("self public key does not match this node's key")
	}
	if ip, err := netip.ParseAddr(m.Self.IP); err != nil || ip != id.IP || !cidr.Contains(ip) {
		return nil, badMap("self ip %q does not match %s inside %s", m.Self.IP, id.IP, cidr)
	}

	var self6 netip.Addr
	if m.Self.IP6 != nil {
		if self6, err = meshIP6(*m.Self.IP6, net6, id.IP); err != nil {
			return nil, badMap("self ip6: %v", err)
		}
	}
	sp := space{v4: cidr, v6: net6}
	if net6.IsValid() {
		sp.v48 = netip.PrefixFrom(net6.Addr(), 48).Masked()
	}
	var own netip.Prefix // M8: this router's own site
	if sp.via, own, err = viaSpace(m, sp); err != nil {
		return nil, badMap("via: %v", err)
	}

	d := &desired{
		Config: wg.Config{PrivateKey: id.PrivateKey, ListenPort: id.ListenPort},
		Routes: []netip.Prefix{},
		Rules:  []filter.Rule{},
		Net6:   net6,
		Via:    own,
	}
	if self6.IsValid() {
		d.Self6 = netip.PrefixFrom(self6, 128)
	}
	next := func(t *time.Time) {
		if t != nil && t.After(now) && (d.Next == nil || t.Before(*d.Next)) {
			tt := *t
			d.Next = &tt
		}
	}
	next(m.NextChangeAt)
	selfExpired := m.Self.ExpiresAt != nil && !m.Self.ExpiresAt.After(now)
	next(m.Self.ExpiresAt)

	keys := map[[32]byte]bool{id.PublicKey: true}
	claimed := map[netip.Addr]string{id.IP: "self"} // mesh IP (v4 or v6) -> who claims it
	if self6.IsValid() {
		claimed[self6] = "self"
	}
	routeOwner := map[netip.Prefix]string{} // M5: subnet route -> peer (M7: and site routes)
	type item struct {
		peer     wg.Peer
		path     pathbind.PeerInfo
		ip       netip.Addr
		rules    []filter.Rule
		accepted []netip.Prefix
		skipped  []netip.Prefix
		exit     bool
		exit6    bool
		// M7
		ret, retSkipped, site []netip.Prefix
		refused               []netip.Prefix // audit 1.4
		siteRules             []filter.Rule
	}
	// M7: every prefix each peer claims (routes, site and return routes),
	// so a return route never lands over another peer's.
	claims := peerClaims(m.Peers)
	var items []item
	// M5: what an accepted route must not cover: relnet's own paths (the
	// control server and the peers' endpoints). M7: a peer's own endpoints
	// do not block the routes installed through that same peer: the
	// endpoint is dropped instead (below), as a router publishes its LAN
	// address inside the route it advertises.
	epOwner := map[netip.Addr][]string{} // endpoint address -> peers that list it
	for _, p := range m.Peers {
		for _, s := range p.Endpoints {
			if ap, err := netip.ParseAddrPort(s); err == nil {
				a := ap.Addr().Unmap()
				if !slices.Contains(epOwner[a], p.ID) {
					epOwner[a] = append(epOwner[a], p.ID)
				}
			}
		}
	}
	underlayFor := func(peerID string) []netip.Addr {
		u := slices.Clone(id.Underlay)
		for a, owners := range epOwner {
			if slices.ContainsFunc(owners, func(o string) bool { return o != peerID }) {
				u = append(u, a)
			}
		}
		return u
	}
	for _, p := range m.Peers {
		key, err := parseKey(p.PublicKey)
		if err != nil {
			return nil, badMap("peer %q: %v", p.ID, err)
		}
		if keys[key] {
			return nil, badMap("peer %q: duplicate public key", p.ID)
		}
		keys[key] = true
		ip, err := netip.ParseAddr(p.IP)
		if err != nil || !ip.Is4() || !cidr.Contains(ip) {
			return nil, badMap("peer %q: ip %q is not inside %s", p.ID, p.IP, cidr)
		}
		if who, ok := claimed[ip]; ok {
			return nil, badMap("peer %q: ip %s already belongs to %s", p.ID, ip, who)
		}
		claimed[ip] = p.ID
		// M6: its IPv6 mesh address, only if self has one too (double
		// gating: the control never sends one otherwise).
		var ip6 netip.Addr
		if p.IP6 != nil {
			if !self6.IsValid() {
				return nil, badMap("peer %q: ip6 while this node has none", p.ID)
			}
			if ip6, err = meshIP6(*p.IP6, net6, ip); err != nil {
				return nil, badMap("peer %q: ip6: %v", p.ID, err)
			}
			if who, ok := claimed[ip6]; ok {
				return nil, badMap("peer %q: ip6 %s already belongs to %s", p.ID, ip6, who)
			}
			claimed[ip6] = p.ID
		}
		// M5: the subnet routes reached through p (PROTOCOL-M5 §3.5), each
		// also in its allowed_ips and owned by one peer only.
		routes, err := peerRoutes(p.Routes, sp)
		if err != nil {
			return nil, badMap("peer %q: %v", p.ID, err)
		}
		for _, r := range routes {
			if who, ok := routeOwner[r]; ok {
				return nil, badMap("peer %q: route %s already belongs to %s", p.ID, r, who)
			}
			routeOwner[r] = p.ID
		}
		// M8: the sites reached through p; like its routes from here on
		// (only with AcceptRoutes), but never in its allowed_ips.
		viaRoutes, err := viaPrefixes(p.ViaRoutes, sp)
		if err != nil {
			return nil, badMap("peer %q: %v", p.ID, err)
		}
		for _, r := range viaRoutes {
			if who, ok := routeOwner[r]; ok {
				return nil, badMap("peer %q: via route %s already belongs to %s", p.ID, r, who)
			}
			routeOwner[r] = p.ID
		}
		// M7: site routes (each once; a peer's own route may repeat as a
		// site route) and return routes; M8: of both families.
		siteRoutes, err := lanPrefixes(p.SiteRoutes, sp)
		if err != nil {
			return nil, badMap("peer %q: site route %v", p.ID, err)
		}
		for _, r := range siteRoutes {
			if who, ok := routeOwner[r]; ok && (who != p.ID || !slices.Contains(routes, r)) {
				return nil, badMap("peer %q: site route %s already belongs to %s", p.ID, r, who)
			}
			routeOwner[r] = p.ID
		}
		returnRoutes, err := lanPrefixes(p.ReturnRoutes, sp)
		if err != nil {
			return nil, badMap("peer %q: return route %v", p.ID, err)
		}
		var allowed []netip.Prefix
		listed := map[netip.Prefix]bool{}
		for _, s := range p.AllowedIPs {
			pfx, err := netip.ParsePrefix(s)
			if err == nil && slices.Contains(routes, pfx) {
				listed[pfx] = true // a subnet route: installed below if accepted
				continue
			}
			if err == nil && ip6.IsValid() && pfx == netip.PrefixFrom(ip6, 128) {
				// M6: its own IPv6 /128 (claimed above).
				if !slices.Contains(allowed, pfx) {
					allowed = append(allowed, pfx)
				}
				continue
			}
			if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 32 || !cidr.Contains(pfx.Addr()) {
				return nil, badMap("peer %q: allowed_ip %q is neither a /32 inside %s, its ip6/128 nor one of its routes", p.ID, s, cidr)
			}
			if who, ok := claimed[pfx.Addr()]; ok && who != p.ID {
				return nil, badMap("peer %q: allowed_ip %s already belongs to %s", p.ID, pfx, who)
			}
			claimed[pfx.Addr()] = p.ID
			if !slices.Contains(allowed, pfx) {
				allowed = append(allowed, pfx)
			}
		}
		for _, r := range routes {
			if !listed[r] {
				return nil, badMap("peer %q: route %s is not in its allowed_ips", p.ID, r)
			}
		}
		in, err := liveRules(p.AllowedIn, sp, now, next)
		if err != nil {
			return nil, badMap("peer %q: allowed_in: %v", p.ID, err)
		}
		out, err := liveRules(p.AllowedOut, sp, now, next)
		if err != nil {
			return nil, badMap("peer %q: allowed_out: %v", p.ID, err)
		}
		next(p.ExpiresAt)
		if p.ExpiresAt != nil && !p.ExpiresAt.After(now) {
			continue // expired locally
		}
		if len(in) == 0 && len(out) == 0 {
			continue // nothing allowed either way any more
		}
		var rules, siteRules []filter.Rule
		for _, r := range in {
			// M7: a rule with src_lan is about the peer's LAN sources that
			// keep their real address: only those, only from the peer;
			// with dst it is forwarded on (site-to-site, filter.Site); never
			// to the Internet. M8: an IPv6 LAN comes with the peer's IPv6
			// address, and reaches only IPv6 destinations.
			if len(r.SrcLAN) > 0 {
				if r.Internet {
					continue
				}
				for _, s := range r.SrcLAN {
					fr := filter.Rule{Src: ip, All: r.All, SrcPrefix: netip.MustParsePrefix(s)} // validated by liveRules
					if fr.SrcPrefix.Addr().Is6() {
						if fr.Src = ip6; !ip6.IsValid() {
							continue
						}
					}
					for _, port := range r.Ports {
						fr.Ports = append(fr.Ports, uint16(port))
					}
					if r.ExpiresAt != nil {
						fr.Expires = *r.ExpiresAt
					}
					if len(r.Dst) == 0 {
						rules = append(rules, fr)
					}
					for _, ds := range r.Dst {
						dst := netip.MustParsePrefix(ds)
						if dst.Addr().Is4() != fr.Src.Is4() {
							continue
						}
						f := fr
						f.Ports = slices.Clone(fr.Ports)
						f.Dst = dst
						siteRules = append(siteRules, f)
					}
				}
				continue
			}
			// M6: the same rule for each address of the peer, IPv4 first;
			// a dst only for the source of its family.
			for _, src := range []netip.Addr{ip, ip6} {
				if !src.IsValid() {
					continue
				}
				fr := filter.Rule{Src: src, All: r.All}
				for _, port := range r.Ports {
					fr.Ports = append(fr.Ports, uint16(port))
				}
				if r.ExpiresAt != nil {
					fr.Expires = *r.ExpiresAt
				}
				// M5: to self (no dst), forwarded to each dst behind self, or
				// forwarded to the Internet (self is p's exit node).
				if len(r.Dst) == 0 && !r.Internet {
					rules = append(rules, fr)
				}
				for _, s := range r.Dst {
					dst := netip.MustParsePrefix(s) // validated by liveRules
					if dst.Addr().Is4() != src.Is4() {
						continue
					}
					f := fr
					f.Ports = slices.Clone(fr.Ports)
					f.Dst = dst
					rules = append(rules, f)
				}
				if r.Internet {
					f := fr
					f.Ports = slices.Clone(fr.Ports)
					f.Internet = true
					rules = append(rules, f)
				}
			}
		}
		it := item{ip: ip, rules: rules, siteRules: siteRules}
		underlay := underlayFor(p.ID)
		// M7: return and site routes, never over a connected network or
		// relnet's own path; a return route never over another peer's
		// prefix either. M8: the IPv6 ones need our own IPv6 mesh address,
		// as the subnet routes below.
		//
		// Audit 1.4: the control is only partly trusted, so what it may
		// install here without -accept-routes is bounded. Return routes
		// are needed on any node that receives LAN sources with their real
		// address (PROTOCOL-M7 "Rutas de vuelta": the destination D is
		// often a plain node without -accept-routes), so they stay, but
		// only inside the private ranges (lanRanges). Site routes are for
		// the source router (Q11): a node that is not a router takes them
		// only with -accept-routes, and then also only private ones. With
		// -accept-routes the owner already takes any subnet route the
		// control sends (Peer.routes), so the range limit adds nothing.
		noIP6 := func(r netip.Prefix) bool { return r.Addr().Is6() && !self6.IsValid() }
		blocked := func(r netip.Prefix) bool {
			return overlapsAny(r, id.Connected) || overlapsAny(r, id.Connected6) || slices.ContainsFunc(underlay, r.Contains)
		}
		refused := func(r netip.Prefix, site bool) bool {
			if id.AcceptRoutes {
				return false
			}
			return (site && !id.Router) || !insideAny(r, lanRanges)
		}
		for _, r := range returnRoutes {
			if noIP6(r) {
				continue
			}
			if refused(r, false) {
				it.refused = append(it.refused, r)
				continue
			}
			if blocked(r) || claims.others(p.ID, r) {
				it.retSkipped = append(it.retSkipped, r)
				continue
			}
			it.ret = append(it.ret, r)
			allowed = appendNew(allowed, r)
		}
		for _, r := range siteRoutes {
			if noIP6(r) {
				continue
			}
			if refused(r, true) {
				it.refused = append(it.refused, r)
				continue
			}
			if blocked(r) {
				it.skipped = append(it.skipped, r)
				continue
			}
			it.site = append(it.site, r)
		}
		if id.AcceptRoutes {
			for _, r := range slices.Concat(routes, viaRoutes) {
				if noIP6(r) {
					continue // M6: no IPv6 mesh address to reach it from
				}
				if blocked(r) {
					it.skipped = append(it.skipped, r) // Q6: never over a connected network nor relnet's own path
					continue
				}
				it.accepted = append(it.accepted, r)
			}
			allowed = append(allowed, it.accepted...)
		}
		for _, r := range it.site {
			allowed = appendNew(allowed, r)
		}
		slices.SortFunc(allowed, comparePrefix)
		if p.ExitNode && id.ExitNode != ([32]byte{}) && key == id.ExitNode {
			// The exit node routesOnMap chose: Internet comes back through
			// it. Not in Routes: the default route is netcfg.SetExit's.
			allowed = append(allowed, exitPrefix)
			it.exit = true
			// M6 (Q27): it also carries IPv6, which needs our own IPv6
			// mesh address (the exit only takes traffic from it).
			if p.ExitNodeV6 && self6.IsValid() {
				allowed = append(allowed, exitPrefix6)
				it.exit6 = true
			}
		}
		cands := endpoints(p.Endpoints, cidr)
		// M7: an endpoint of p inside a prefix installed through p itself
		// would send WireGuard into its own tunnel: the endpoint goes, the
		// route stays (a node that has that LAN connected does not install
		// the route, so it keeps the direct LAN endpoint).
		through := slices.Concat(it.accepted, it.site, it.ret)
		firstKept := len(cands) > 0 && !slices.ContainsFunc(through, func(r netip.Prefix) bool { return r.Contains(cands[0].Addr()) })
		cands = slices.DeleteFunc(cands, func(c netip.AddrPort) bool {
			return slices.ContainsFunc(through, func(r netip.Prefix) bool { return r.Contains(c.Addr()) })
		})
		it.path = pathbind.PeerInfo{Key: key, Probe: probeKeyOf(p), Candidates: cands}
		if p.DirectFirst && firstKept {
			it.path.Advertised = 1 // P23: the peer advertised its first endpoint
		}
		it.peer = wg.Peer{
			PublicKey:  key,
			Endpoint:   pick(key, cands),
			AllowedIPs: allowed,
			Keepalive:  Keepalive,
		}
		items = append(items, it)
	}
	if selfExpired {
		items = nil // our own node expired: nothing is allowed any more
	}
	slices.SortFunc(items, func(a, b item) int { return a.ip.Compare(b.ip) })
	for _, it := range items {
		d.Config.Peers = append(d.Config.Peers, it.peer)
		d.Paths = append(d.Paths, it.path)
		for _, a := range it.peer.AllowedIPs {
			if a != exitPrefix && a != exitPrefix6 {
				d.Routes = append(d.Routes, a)
			}
		}
		d.Rules = append(d.Rules, it.rules...)
		d.Accepted = append(d.Accepted, it.accepted...)
		d.Skipped = append(d.Skipped, it.skipped...)
		d.Exit = d.Exit || it.exit
		d.Exit6 = d.Exit6 || it.exit6
		d.Return = append(d.Return, it.ret...)
		d.ReturnSkipped = append(d.ReturnSkipped, it.retSkipped...)
		d.Refused = append(d.Refused, it.refused...)
		d.Site = append(d.Site, it.site...)
		d.SiteRules = append(d.SiteRules, it.siteRules...)
	}
	return d, nil
}

// lanRanges are the prefixes a site or return route must lie in when the
// node was not started with -accept-routes (audit 1.4): RFC 1918, shared
// address space (RFC 6598, the part outside the mesh: checkSubnet already
// refuses any overlap with it) and IPv6 unique local addresses (the mesh's
// own ULA is refused by checkSubnet too).
var lanRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// insideAny reports whether p lies entirely inside one of outer.
func insideAny(p netip.Prefix, outer []netip.Prefix) bool {
	return slices.ContainsFunc(outer, func(o netip.Prefix) bool {
		return o.Addr().Is4() == p.Addr().Is4() && o.Bits() <= p.Bits() && o.Contains(p.Addr())
	})
}

// appendNew appends p to ps unless it is there.
func appendNew(ps []netip.Prefix, p netip.Prefix) []netip.Prefix {
	if slices.Contains(ps, p) {
		return ps
	}
	return append(ps, p)
}

// lanPrefixes validates M7 LAN prefixes of a peer (return_routes,
// site_routes, src_lan): canonical subnets (M8: of both families) outside
// the mesh and notRoutable, each once.
func lanPrefixes(ss []string, sp space) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := checkSubnet(s, sp)
		if err != nil {
			return nil, err
		}
		if slices.Contains(out, p) {
			return nil, fmt.Errorf("%s listed twice", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// prefixClaims are the prefixes (routes, site and return routes) each peer
// of a map claims, by peer ID (M7). Unparsable ones are skipped: translate
// rejects them anyway.
type prefixClaims map[string][]netip.Prefix

func peerClaims(peers []cc.NetMapPeer) prefixClaims {
	c := prefixClaims{}
	for _, p := range peers {
		for _, l := range [][]string{p.Routes, p.SiteRoutes, p.ReturnRoutes, p.ViaRoutes} {
			for _, s := range l {
				if pfx, err := netip.ParsePrefix(s); err == nil {
					c[p.ID] = append(c[p.ID], pfx)
				}
			}
		}
	}
	return c
}

// others reports whether r overlaps a prefix claimed by a peer other than
// id.
func (c prefixClaims) others(id string, r netip.Prefix) bool {
	for pid, ps := range c {
		if pid != id && overlapsAny(r, ps) {
			return true
		}
	}
	return false
}

// exitPrefix is the default route an exit node carries (M5); exitPrefix6
// its IPv6 one (M6, Peer.exit_node_v6).
var (
	exitPrefix  = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	exitPrefix6 = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
)

// space is the mesh's own address space: the IPv4 network and (M6) the
// network's IPv6 /64 (zero = none).
//
// M8: v48 is the installation's whole ULA /48 (v6's; via lives in it too),
// which no ordinary route or dst may touch, and via the via /64 (zero = the
// map has no 4via6).
type space struct{ v4, v6, v48, via netip.Prefix }

// notRoutable are the IPv4 ranges a subnet route (or a forwarding rule's
// dst) never touches: "this network", the CGNAT range relnet lives in,
// loopback, link-local, multicast and reserved (PROTOCOL-M5 §3.2).
var notRoutable = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"), // multicast and 240.0.0.0/4
}

// notRoutable6 (M6) are the IPv6 ranges a route or dst never touches
// (PROTOCOL-M6 "IPv6"): unspecified, loopback, IPv4-mapped, link-local,
// multicast and pathbind's virtual endpoints (H16).
var notRoutable6 = []netip.Prefix{
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	pathbind.VirtualPrefix,
}

// checkSubnet validates a subnet prefix of the map: canonical IPv4, never
// /0 (exit nodes are Peer.exit_node), outside the mesh and notRoutable.
// M6: or canonical IPv6, never ::/0 (Peer.exit_node_v6), outside the
// network's /64 and notRoutable6. M8: outside the installation's whole /48
// (mesh.v48), where the other networks and the via /64 live.
func checkSubnet(s string, mesh space) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == "" {
		if p != p.Masked() || p.Bits() == 0 {
			return netip.Prefix{}, fmt.Errorf("%q is not a canonical IPv6 prefix", s)
		}
		if (mesh.v6.IsValid() && p.Overlaps(mesh.v6)) || (mesh.v48.IsValid() && p.Overlaps(mesh.v48)) || overlapsAny(p, notRoutable6) {
			return netip.Prefix{}, fmt.Errorf("%s overlaps the mesh or a reserved range", p)
		}
		return p, nil
	}
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("%q is not a canonical IPv4 prefix", s)
	}
	if p.Overlaps(mesh.v4) || overlapsAny(p, notRoutable) {
		return netip.Prefix{}, fmt.Errorf("%s overlaps the mesh or a reserved range", p)
	}
	return p, nil
}

// viaSpace is the via /64 of m (M8; zero = none), from NetMap.via or
// dns.via, and the /96 of this router's own site (zero = not a router with
// a site). It lies inside the /48 of the network's /64 and is not it.
func viaSpace(m *cc.NetMap, sp space) (via64, own netip.Prefix, err error) {
	var ss []string
	if m.Via != nil {
		ss = append(ss, m.Via.Prefix)
	}
	if m.DNS != nil && m.DNS.Via != nil {
		ss = append(ss, m.DNS.Via.Prefix)
	}
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() != 64 || p != p.Masked() || !sp.v48.IsValid() || !sp.v48.Contains(p.Addr()) || p == sp.v6 {
			return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("prefix %q is not another /64 of the mesh's /48", s)
		}
		if via64.IsValid() && p != via64 {
			return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("two prefixes, %s and %s", via64, p)
		}
		via64 = p
	}
	if m.Via == nil {
		return via64, netip.Prefix{}, nil
	}
	if m.Self.IP6 == nil {
		return netip.Prefix{}, netip.Prefix{}, errors.New("a site without an IPv6 address of its own")
	}
	own = via.SitePrefix(via64, m.Via.Site)
	if m.Via.Site == 0 || m.Via.Route != own.String() {
		return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("route %q is not the /96 of site %d", m.Via.Route, m.Via.Site)
	}
	return via64, own, nil
}

// viaPrefixes validates Peer.via_routes (M8): /96 to /128 of one site (not
// 0) inside the via /64, each once. Without NetMap.via and dns.via (a
// network without DNS) they give the /64 themselves.
func viaPrefixes(ss []string, sp space) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() || p.Addr().Zone() != "" || p.Bits() < 96 || p != p.Masked() ||
			!sp.v48.IsValid() || !sp.v48.Contains(p.Addr()) || sp.v6.Contains(p.Addr()) {
			return nil, fmt.Errorf("via route %q is not a site's prefix", s)
		}
		v64 := netip.PrefixFrom(p.Addr(), 64).Masked()
		if sp.via.IsValid() && v64 != sp.via {
			return nil, fmt.Errorf("via route %s is outside %s", p, sp.via)
		}
		if _, ok := via.RouteSite(v64, p); !ok {
			return nil, fmt.Errorf("via route %s has no site", p)
		}
		if slices.Contains(out, p) {
			return nil, fmt.Errorf("via route %s listed twice", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// checkDst is checkSubnet for a rule's dst, which may also be a network of a
// site (M8): viaPrefixes decides then.
func checkDst(s string, sp space) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil && sp.v48.IsValid() && p.Addr().Is6() && sp.v48.Contains(p.Addr()) {
		ps, err := viaPrefixes([]string{s}, sp)
		if err != nil {
			return netip.Prefix{}, err
		}
		return ps[0], nil
	}
	return checkSubnet(s, sp)
}

// network6 validates Network.ipv6 (M6): the zero prefix when absent or
// off; else a /64 inside fc00::/7 (ULA) outside pathbind's prefix.
func network6(n *cc.NetworkIPv6) (netip.Prefix, error) {
	if n == nil || !n.Enabled {
		return netip.Prefix{}, nil
	}
	if n.Prefix == nil {
		return netip.Prefix{}, errors.New("network ipv6 enabled without a prefix")
	}
	p, err := netip.ParsePrefix(*n.Prefix)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().Zone() != "" || p.Bits() != 64 || p != p.Masked() ||
		!p.Addr().IsPrivate() || p.Overlaps(pathbind.VirtualPrefix) {
		return netip.Prefix{}, fmt.Errorf("network ipv6 prefix %q is not a ULA /64 outside %s", *n.Prefix, pathbind.VirtualPrefix)
	}
	return p, nil
}

// meshIP6 parses the mesh IPv6 of the node whose IPv4 is ip4: it must be
// net6 with ip4 in its last 32 bits (PROTOCOL-M6 "IPv6", Q11).
func meshIP6(s string, net6 netip.Prefix, ip4 netip.Addr) (netip.Addr, error) {
	if !net6.IsValid() {
		return netip.Addr{}, errors.New("the network has no IPv6 prefix")
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv6 address", s)
	}
	want := net6.Addr().As16()
	v4 := ip4.As4()
	copy(want[12:], v4[:])
	if a != netip.AddrFrom16(want) {
		return netip.Addr{}, fmt.Errorf("%s is not %s with %s inside", a, net6, ip4)
	}
	return a, nil
}

// peerRoutes validates a peer's routes (each once).
func peerRoutes(rs []string, mesh space) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range rs {
		p, err := checkSubnet(s, mesh)
		if err != nil {
			return nil, fmt.Errorf("route %v", err)
		}
		if slices.Contains(out, p) {
			return nil, fmt.Errorf("route %s listed twice", p)
		}
		out = append(out, p)
	}
	return out, nil
}

func overlapsAny(p netip.Prefix, set []netip.Prefix) bool {
	for _, q := range set {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// liveRules validates rs (M5: each dst a subnet outside the mesh) and
// returns those not expired at now.
func liveRules(rs []cc.Rule, mesh space, now time.Time, next func(*time.Time)) ([]cc.Rule, error) {
	var out []cc.Rule
	for _, r := range rs {
		for _, p := range r.Ports {
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("port %d out of range", p)
			}
		}
		for _, s := range r.Dst {
			if _, err := checkDst(s, mesh); err != nil {
				return nil, fmt.Errorf("dst %v", err)
			}
		}
		// M6/M7: LAN sources are subnets outside the mesh.
		if _, err := lanPrefixes(r.SrcLAN, mesh); err != nil {
			return nil, fmt.Errorf("src_lan %v", err)
		}
		if r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			continue
		}
		next(r.ExpiresAt)
		out = append(out, r)
	}
	return out, nil
}

// endpoints keeps the usable candidates, in order: a valid ip:port, not
// unspecified, multicast or inside the mesh itself (that would loop).
// Unusable ones are skipped rather than rejecting the map: the control
// server reports them as advertised, best effort.
func endpoints(eps []string, mesh netip.Prefix) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range eps {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			continue
		}
		a := ap.Addr().Unmap()
		if a.IsUnspecified() || a.IsMulticast() || mesh.Contains(a) {
			continue
		}
		ap = netip.AddrPortFrom(a, ap.Port())
		if !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	return out
}

// probeKeyOf is p's probe key, nil if it has none (legacy peer: kernel
// WireGuard or an M2 agent) or it is malformed (treated as legacy too).
func probeKeyOf(p cc.NetMapPeer) *[32]byte {
	if p.ProbeKey == nil {
		return nil
	}
	k, err := parseKey(*p.ProbeKey)
	if err != nil {
		return nil
	}
	return &k
}

func parseKey(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, errors.New("public key must be 32 bytes of base64")
	}
	copy(k[:], b)
	return k, nil
}
