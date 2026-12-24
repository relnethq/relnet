package control_test

import (
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

func dnsRecordsOf(m *cc.NetMap, typ string) []string {
	var out []string
	if m.DNS == nil {
		return nil
	}
	for _, r := range m.DNS.Records {
		if r.Type == typ {
			out = append(out, r.Name+" "+r.Value)
		}
	}
	return out
}

// D4 (Q29): a node with the "ipv6" capability in a network with IPv6
// gets AAAA and ip6.arpa PTR for itself; an M5.1 node in the same
// network gets neither. (Peers' AAAA come with their ip6 from
// netmapIPv6, stream V.) The address is set in the
// database directly here because allocateIP6 is still V's stub.
func TestDNS6_SelfAAAA(t *testing.T) {
	e := newEnv(t)
	n := rtNet(t, e, "open")
	n.regDNS("a")
	n.regRT("old")
	before := dnsRecordsOf(n.netmap("old"), "A")
	if _, err := e.db.Exec(`UPDATE networks SET ipv6 = 1 WHERE name = ?`, "lab"); err != nil {
		t.Fatal(err)
	}
	for name, ip6 := range map[string]string{"a": "fd8a:1b2c:3d4e:7::6440:5", "old": "fd8a:1b2c:3d4e:7::6440:6"} {
		if _, err := e.db.Exec(`UPDATE nodes SET ip6 = ? WHERE name = ?`, ip6, name); err != nil {
			t.Fatal(err)
		}
	}
	m := n.netmap("a")
	if got, want := dnsRecordsOf(m, "AAAA"), []string{"a.mesh fd8a:1b2c:3d4e:7::6440:5", "a.lab.mesh fd8a:1b2c:3d4e:7::6440:5"}; !slices.Equal(got, want) {
		t.Fatalf("AAAA %q, want %q", got, want)
	}
	if !slices.Contains(dnsRecordsOf(m, "PTR"), "5.0.0.0.0.4.4.6.0.0.0.0.0.0.0.0.7.0.0.0.e.4.d.3.c.2.b.1.a.8.d.f.ip6.arpa a.mesh") {
		t.Fatalf("PTR %q", dnsRecordsOf(m, "PTR"))
	}
	old := n.netmap("old")
	if r := dnsRecordsOf(old, "AAAA"); len(r) != 0 {
		t.Fatalf("M5.1 node got AAAA %q", r)
	}
	for _, r := range dnsRecordsOf(old, "PTR") {
		if strings.Contains(r, ".ip6.arpa ") {
			t.Fatalf("M5.1 node got %q", r)
		}
	}
	if after := dnsRecordsOf(old, "A"); !slices.Equal(before, after) {
		t.Fatalf("M5.1 A records changed: %q → %q", before, after)
	}
}
