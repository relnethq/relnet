package dns

// The synthetic part of the zone (stream T, T3; docs/PROTOCOL-M8.md
// "DNS 4via6"). server.go and forward.go ask Answer before the records of
// the zone; what it claims is never forwarded.

import (
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"relnet/internal/via"
)

// Answer: ok=false when name is not a via name (the normal zone answers);
// else rcode and either aaaa (TypeAAAA), ptr (TypePTR) or neither (NODATA).
//
// Only the canonical spelling is a via name: a node called "gw-via-madrid"
// keeps its records, and any other misspelling is the zone's NXDOMAIN.
func (z ViaZone) Answer(name string, qt dnsmessage.Type) (rcode dnsmessage.RCode, aaaa netip.Addr, ptr string, ok bool) {
	if !z.Prefix.IsValid() {
		return 0, netip.Addr{}, "", false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if strings.HasSuffix(name, ".ip6.arpa") {
		return z.reverse(name, qt)
	}
	label, isSub := strings.CutSuffix(name, "."+z.Suffix)
	site, v4, valid := via.ParseName(label)
	if !isSub || !valid {
		return 0, netip.Addr{}, "", false
	}
	if !z.Sites[site] {
		return dnsmessage.RCodeNameError, netip.Addr{}, "", true
	}
	if qt != dnsmessage.TypeAAAA {
		return dnsmessage.RCodeSuccess, netip.Addr{}, "", true
	}
	return dnsmessage.RCodeSuccess, via.Addr(z.Prefix, site, v4), "", true
}

// reverse claims the whole ip6.arpa zone of the via /64. The names between
// its apex and an address (a resolver that minimises names asks for them)
// are NODATA, visible site or not: NXDOMAIN there would deny the addresses
// below (RFC 8020).
func (z ViaZone) reverse(name string, qt dnsmessage.Type) (rcode dnsmessage.RCode, aaaa netip.Addr, ptr string, ok bool) {
	apex := via.Reverse6(z.Prefix.Addr())[32:] // without the 16 host nibbles
	if name == apex {
		return dnsmessage.RCodeSuccess, netip.Addr{}, "", true
	}
	host, isSub := strings.CutSuffix(name, "."+apex)
	if !isSub {
		return 0, netip.Addr{}, "", false
	}
	if a, isAddr := via.ParseReverse6(name); isAddr {
		site, v4, _ := via.Split(z.Prefix, a)
		if !z.Sites[site] {
			return dnsmessage.RCodeNameError, netip.Addr{}, "", true
		}
		if qt == dnsmessage.TypePTR {
			ptr = via.Name(site, v4) + "." + z.Suffix
		}
		return dnsmessage.RCodeSuccess, netip.Addr{}, ptr, true
	}
	nibbles := strings.Split(host, ".")
	for _, n := range nibbles {
		if len(nibbles) > 15 || len(n) != 1 || !strings.Contains("0123456789abcdef", n) {
			return dnsmessage.RCodeNameError, netip.Addr{}, "", true
		}
	}
	return dnsmessage.RCodeSuccess, netip.Addr{}, "", true
}

// claims reports whether name belongs to the via zone (whatever the type),
// so that it is answered here and never forwarded.
func (z ViaZone) claims(name string) bool {
	_, _, _, ok := z.Answer(name, dnsmessage.TypeAAAA)
	return ok
}
