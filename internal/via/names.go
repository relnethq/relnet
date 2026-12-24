package via

// Via addresses and names (docs/PROTOCOL-M8.md "4via6"), shared by the
// control (policy, DNS names), the agent and the translator.

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

// Addr is via64 + site + v4.
func Addr(via64 netip.Prefix, site uint32, v4 netip.Addr) netip.Addr {
	a := via64.Addr().As16()
	binary.BigEndian.PutUint32(a[8:12], site)
	b := v4.As4()
	copy(a[12:], b[:])
	return netip.AddrFrom16(a)
}

// SitePrefix is a site's /96 inside via64.
func SitePrefix(via64 netip.Prefix, site uint32) netip.Prefix {
	return netip.PrefixFrom(Addr(via64, site, netip.IPv4Unspecified()), 96)
}

// Route is IPv4 prefix p of site as clients route it: the site's /96 +
// p's address, 96 + p's length bits (192.168.1.0/24 of site 8 = a /120).
func Route(via64 netip.Prefix, site uint32, p netip.Prefix) netip.Prefix {
	return netip.PrefixFrom(Addr(via64, site, p.Addr()), 96+p.Bits())
}

// RouteSite is the site of a via route (Peer.via_routes, a rule's dst);
// ok = it is canonical, /96 or longer, inside via64 and its site is not 0.
func RouteSite(via64, r netip.Prefix) (site uint32, ok bool) {
	if !r.IsValid() || r.Bits() < 96 || r != r.Masked() {
		return 0, false
	}
	site, _, ok = Split(via64, r.Addr())
	return site, ok
}

// Split is Addr's reverse (ok=false outside via64 or site 0).
func Split(via64 netip.Prefix, a netip.Addr) (site uint32, v4 netip.Addr, ok bool) {
	if !a.Is6() || a.Is4In6() || !via64.Contains(a) {
		return 0, netip.Addr{}, false
	}
	b := a.As16()
	site = binary.BigEndian.Uint32(b[8:12])
	return site, netip.AddrFrom4([4]byte(b[12:16])), site != 0
}

// Name is the label of v4 in site: "192-168-1-10-via-8".
func Name(site uint32, v4 netip.Addr) string {
	b := v4.As4()
	return strconv.Itoa(int(b[0])) + "-" + strconv.Itoa(int(b[1])) + "-" + strconv.Itoa(int(b[2])) + "-" +
		strconv.Itoa(int(b[3])) + "-via-" + strconv.FormatUint(uint64(site), 10)
}

// ParseName parses a label written by Name (lowercase; canonical numbers
// only, so that every address has exactly one name and PTR ↔ AAAA agree).
func ParseName(label string) (site uint32, v4 netip.Addr, ok bool) {
	ip, s, found := strings.Cut(label, "-via-")
	if !found {
		return 0, netip.Addr{}, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
		return 0, netip.Addr{}, false
	}
	parts := strings.Split(ip, "-")
	if len(parts) != 4 {
		return 0, netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 8)
		if err != nil || strconv.FormatUint(v, 10) != p {
			return 0, netip.Addr{}, false
		}
		b[i] = byte(v)
	}
	return uint32(n), netip.AddrFrom4(b), true
}

// Reverse6 is the ip6.arpa name of a (no trailing dot).
func Reverse6(a netip.Addr) string {
	const hex = "0123456789abcdef"
	b := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0xf])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

// ParseReverse6 parses "<32 nibbles>.ip6.arpa" (no trailing dot).
func ParseReverse6(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(name, ".ip6.arpa")
	if !ok || len(rest) != 63 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := range 32 {
		c := rest[2*i]
		if i < 31 && rest[2*i+1] != '.' {
			return netip.Addr{}, false
		}
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		default:
			return netip.Addr{}, false
		}
		k := 15 - i/2
		if i%2 == 0 {
			b[k] |= v
		} else {
			b[k] |= v << 4
		}
	}
	return netip.AddrFrom16(b), true
}
