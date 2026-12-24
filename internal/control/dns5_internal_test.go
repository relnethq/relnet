package control

import (
	"slices"
	"testing"
)

// Q18 without the rest of the server: which ACL hosts get a name, from
// the peers' routes alone.
func TestDNS5_HostRecords(t *testing.T) {
	hosts := map[string]string{
		"host:billing-db": "10.20.0.5/32",
		"host:bare":       "10.20.0.6",    // a bare address is a /32 too
		"host:office":     "10.20.0.0/24", // several addresses: no name
		"host:far":        "10.30.0.7/32", // nobody routes it to self
		"host:db":         "10.20.0.8/32", // clashes with a node: the node wins
		"host:pg":         "10.20.0.9/32", // clashes with an alias
		"host:v6":         "fd00::1/128",
		"host:Bad_Name":   "10.20.0.10/32",
		"billing":         "10.20.0.11/32", // not host:
		"host:via-exit":   "192.0.2.1/32",  // only a default route covers it
	}
	peers := []netmapPeerJSON{
		{Routes: []string{"10.20.0.0/24"}},
		{Routes: []string{"0.0.0.0/0"}},
		{},
	}
	taken := map[string]bool{"db": true, "pg": true, "self": true}
	var got []string
	for _, r := range hostRecords(hosts, "mesh", "lab.mesh", taken, peers) {
		got = append(got, r.Name+" "+r.Type+" "+r.Value)
	}
	want := []string{
		"bare.mesh A 10.20.0.6", "bare.lab.mesh A 10.20.0.6",
		"billing-db.mesh A 10.20.0.5", "billing-db.lab.mesh A 10.20.0.5",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if r := hostRecords(hosts, "mesh", "lab.mesh", taken, nil); len(r) != 0 {
		t.Fatalf("no routes, yet %v", r)
	}
}
