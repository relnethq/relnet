package control

import (
	"net/netip"
	"slices"
	"testing"
)

// D4: tag names and single-address ACL hosts get AAAA only for nodes
// whose ip6 the map carries and IPv6 hosts self reaches through an IPv6
// route; an IPv4-only zone is exactly M5.1's.
func TestDNS6_TagAndHostAAAA(t *testing.T) {
	s6 := "fd00:1::6440:1"
	p6 := "fd00:1::6440:2"
	self := &nodeRow{nodeJSON: nodeJSON{peerJSON: peerJSON{Name: "self", IP: "100.64.0.1", Tags: []string{"tag:db"}}}}
	peers := []netmapPeerJSON{
		{peerJSON: peerJSON{Name: "a", IP: "100.64.0.2", Tags: []string{"tag:db"}, IP6: &p6}, Routes: []string{"fd00:20::/64"}},
		{peerJSON: peerJSON{Name: "b", IP: "100.64.0.3", Tags: []string{"tag:db"}}},
	}
	var got []string
	for _, r := range tagRecords("mesh", "lab.mesh", self, &s6, peers) {
		if r.Name == "db.tag.mesh" {
			got = append(got, r.Type+" "+r.Value)
		}
	}
	want := []string{"A 100.64.0.1", "A 100.64.0.2", "A 100.64.0.3", "AAAA fd00:1::6440:1", "AAAA fd00:1::6440:2"}
	if !slices.Equal(got, want) {
		t.Fatalf("tag records %q, want %q", got, want)
	}
	// Without IPv6 anywhere: no AAAA at all.
	peers[0].IP6 = nil
	for _, r := range tagRecords("mesh", "lab.mesh", self, nil, peers) {
		if r.Type != "A" {
			t.Fatalf("IPv4-only zone got %+v", r)
		}
	}
	hosts := map[string]string{"host:v6db": "fd00:20::5/128", "host:v6far": "fd00:30::5/128", "host:v6net": "fd00:20::/64"}
	var hr []string
	for _, r := range hostRecords(hosts, "mesh", "lab.mesh", map[string]bool{}, peers) {
		hr = append(hr, r.Name+" "+r.Type+" "+r.Value)
	}
	if want := []string{"v6db.mesh AAAA fd00:20::5", "v6db.lab.mesh AAAA fd00:20::5"}; !slices.Equal(hr, want) {
		t.Fatalf("host records %q, want %q", hr, want)
	}
	if got := reverseName6(netip.MustParseAddr("2001:db8::567:89ab")); got != "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa" {
		t.Fatalf("reverse %s", got)
	}
}
