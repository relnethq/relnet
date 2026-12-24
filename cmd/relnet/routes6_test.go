package main

import (
	"slices"
	"strings"
	"testing"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

// M6 stream A: IPv6 prefixes and lan_ingress in relnet routes / status.

func TestACL6_EditApprovedIPv6(t *testing.T) {
	cur := cc.NodeRoutes{Advertised: []string{"0.0.0.0/0", "::/0", "fd00:20::/64"}, Approved: []string{}}
	got, err := editApproved(cur, "approve", "exit6, fd00:20::/64,exit")
	if err != nil || !slices.Equal(got, []string{"0.0.0.0/0", "::/0", "fd00:20::/64"}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := editApproved(cur, "approve", "fd00:20::1/64"); err == nil || !strings.Contains(err.Error(), "invalid prefix") {
		t.Fatalf("non-canonical IPv6: %v", err)
	}
	if _, err := editApproved(cur, "approve", "fd00:21::/64"); err == nil || !strings.Contains(err.Error(), "does not advertise") {
		t.Fatalf("not advertised: %v", err)
	}
}

func TestACL6_PrintRoutesLAN(t *testing.T) {
	var b strings.Builder
	printRoutes(&b, []cc.Route{
		{Node: "router1", Prefix: "10.20.0.0/24", Approved: true, Primary: true, Online: true, LANIngress: true},
		{Node: "router1", Prefix: "::/0", Approved: true, Primary: true, ExitNode: true},
	})
	lines := strings.Split(b.String(), "\n")
	if !strings.HasSuffix(lines[0], "LAN INGRESS") || !strings.HasSuffix(strings.TrimSpace(lines[1]), "yes") ||
		!strings.Contains(lines[2], "exit") || strings.HasSuffix(strings.TrimSpace(lines[2]), "yes") {
		t.Fatalf("%q", b.String())
	}
}

func TestACL6_StatusLANIngress(t *testing.T) {
	var b strings.Builder
	writeStatusRoutes(&b, &agent.StatusRoutes{Advertised: []string{"10.20.0.0/24"}, Approved: []string{"10.20.0.0/24"},
		Primary: []string{"10.20.0.0/24"}, LANIngress: []string{"10.20.0.0/24"}})
	want := "routes   advertised 10.20.0.0/24; approved 10.20.0.0/24; primary 10.20.0.0/24\n" +
		"routes   lan ingress 10.20.0.0/24 (LAN hosts may open connections to mesh nodes the ACL allows)\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
}
