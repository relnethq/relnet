package dns

import (
	"net/netip"
	"strings"

	cc "relnet/internal/controlclient"
	"relnet/internal/via"
)

// ZoneFromNetMap builds the zone of m.DNS (an empty zone when it is nil).
// The agent derives nothing: names, aliases and reverse names come from
// the control server. Records it cannot use (unknown type, an A that is not
// an IPv4 address) are skipped. M6: AAAA records and the split DNS
// domains (dns.forward, through each router's resolver on port 53);
// Default is the agent's to set (it depends on the exit node in use).
func ZoneFromNetMap(m *cc.NetMap) Zone {
	z := Zone{TTL: TTL}
	if m == nil || m.DNS == nil {
		return z
	}
	z.Suffix = canon(m.DNS.Suffix)
	for _, d := range m.DNS.Domains {
		if d = canon(d); d != "" {
			z.Domains = append(z.Domains, d)
		}
	}
	z.A, z.CNAME, z.PTR = map[string][]netip.Addr{}, map[string]string{}, map[string]string{}
	z.AAAA = map[string][]netip.Addr{}
	for _, r := range m.DNS.Records {
		name, value := canon(r.Name), canon(r.Value)
		if name == "" || value == "" {
			continue
		}
		switch r.Type {
		case "A":
			ip, err := netip.ParseAddr(r.Value)
			if err != nil || !ip.Is4() {
				continue
			}
			z.A[name] = append(z.A[name], ip)
		case "AAAA":
			ip, err := netip.ParseAddr(r.Value)
			if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
				continue
			}
			z.AAAA[name] = append(z.AAAA[name], ip)
		case "CNAME":
			z.CNAME[name] = value
		case "PTR":
			z.PTR[name] = value
		}
	}
	for _, f := range m.DNS.Forward {
		d := canon(f.Domain)
		if d == "" {
			continue
		}
		fz := ForwardZone{Domain: d}
		for _, v := range f.Via {
			if ip, err := netip.ParseAddr(v); err == nil {
				fz.Via = append(fz.Via, netip.AddrPortFrom(ip.Unmap(), 53))
			}
		}
		if len(fz.Via) > 0 {
			z.Forward = append(z.Forward, fz)
		}
	}
	z.Via = viaZone(m)
	return z
}

// viaZone are the synthetic names of m (M8, dns.via): the sites of the via
// routes of its peers and, in a router, its own. Anything malformed means no such names.
func viaZone(m *cc.NetMap) ViaZone {
	if m.DNS.Via == nil {
		return ViaZone{}
	}
	p, err := netip.ParsePrefix(m.DNS.Via.Prefix)
	if err != nil || !p.Addr().Is6() || p.Bits() != 64 || p != p.Masked() {
		return ViaZone{}
	}
	z := ViaZone{Prefix: p, Suffix: canon(m.DNS.Via.Suffix), Sites: map[uint32]bool{}}
	if m.Via != nil && m.Via.Site != 0 {
		z.Sites[m.Via.Site] = true
	}
	for _, peer := range m.Peers {
		for _, s := range peer.ViaRoutes {
			if r, err := netip.ParsePrefix(s); err == nil {
				if site, ok := via.RouteSite(p, r); ok {
					z.Sites[site] = true
				}
			}
		}
	}
	return z
}

// canon is the zone's spelling of a name: lowercase, no trailing dot.
func canon(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
