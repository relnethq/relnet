package dns

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	cc "relnet/internal/controlclient"
	"relnet/internal/dns/dnstest"
)

// D4 (Q29): AAAA for nodes with ip6 in the map, through aliases too; A of
// a node without ip6 stays NODATA for AAAA; ip6.arpa answered inside the
// mesh /64s only.
func TestDNS6_AAAA(t *testing.T) {
	m := testMap()
	m.DNS.Records = append(m.DNS.Records,
		cc.DNSRecord{Name: "db.mesh", Type: "AAAA", Value: "fd8a:1b2c:3d4e:7::6440:2"},
		cc.DNSRecord{Name: "v6only.mesh", Type: "AAAA", Value: "fd8a:1b2c:3d4e:7::6440:9"},
		cc.DNSRecord{Name: "bad.mesh", Type: "AAAA", Value: "100.64.0.9"}, // not IPv6: skipped
		cc.DNSRecord{Name: ReverseName6(netip6("fd8a:1b2c:3d4e:7::6440:2")), Type: "PTR", Value: "db.mesh"},
	)
	z := ZoneFromNetMap(m)
	if len(z.AAAA["bad.mesh"]) != 0 || len(z.AAAA["db.mesh"]) != 1 {
		t.Fatalf("zone AAAA %v", z.AAAA)
	}
	addr, _ := serve(t, z, nil)
	if r := ask(t, addr, "db.mesh", dnsmessage.TypeAAAA); r.RCode != dnsmessage.RCodeSuccess || !slices.Equal(dnstest.Addrs(r), []string{"fd8a:1b2c:3d4e:7::6440:2"}) {
		t.Fatalf("db AAAA %+v", r)
	}
	if r := ask(t, addr, "db.mesh", dnsmessage.TypeA); !slices.Equal(dnstest.Addrs(r), []string{"100.64.0.2"}) {
		t.Fatalf("db A %+v", r)
	}
	if r := ask(t, addr, "pg.mesh", dnsmessage.TypeAAAA); !slices.Contains(dnstest.Addrs(r), "fd8a:1b2c:3d4e:7::6440:2") {
		t.Fatalf("alias AAAA %+v", r)
	}
	if r := ask(t, addr, "ci.mesh", dnsmessage.TypeAAAA); r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) != 0 {
		t.Fatalf("ci (no ip6) AAAA: want NODATA, got %+v", r)
	}
	if r := ask(t, addr, "v6only.mesh", dnsmessage.TypeA); r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) != 0 {
		t.Fatalf("v6only A: want NODATA, got %+v", r)
	}
	rev := ReverseName6(netip6("fd8a:1b2c:3d4e:7::6440:2"))
	if r := ask(t, addr, rev, dnsmessage.TypePTR); r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) != 1 {
		t.Fatalf("ip6.arpa PTR %+v", r)
	}
	if r := ask(t, addr, ReverseName6(netip6("fd8a:1b2c:3d4e:7::6440:77")), dnsmessage.TypePTR); r.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("unknown mesh ip6.arpa: want NXDOMAIN, got %+v", r)
	}
	if r := ask(t, addr, ReverseName6(netip6("2001:db8::1")), dnsmessage.TypePTR); r.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("ip6.arpa outside the mesh: want REFUSED, got %+v", r)
	}
}

func netip6(s string) netip.Addr { return netip.MustParseAddr(s) }
