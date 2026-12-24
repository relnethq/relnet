package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/agent"
	cc "relnet/internal/controlclient"
)

func TestRoutes_EditApproved(t *testing.T) {
	cur := cc.NodeRoutes{Advertised: []string{"0.0.0.0/0", "10.20.0.0/24", "192.168.1.0/24"}, Approved: []string{"10.20.0.0/24"}}
	for _, tc := range []struct {
		op, prefixes string
		want         []string
		err          string
	}{
		{"approve", "192.168.1.0/24", []string{"10.20.0.0/24", "192.168.1.0/24"}, ""},
		{"approve", "10.20.0.0/24", []string{"10.20.0.0/24"}, ""},
		{"approve", "exit, 192.168.1.0/24", []string{"0.0.0.0/0", "10.20.0.0/24", "192.168.1.0/24"}, ""},
		{"approve", "10.30.0.0/24", nil, "does not advertise"},
		{"approve", "10.20.0.1/24", nil, "invalid prefix"},
		{"approve", "nonsense", nil, "invalid prefix"},
		{"unapprove", "10.20.0.0/24", []string{}, ""},
		{"revoke", "10.20.0.0/24", []string{}, ""},
		{"unapprove", "192.168.1.0/24", nil, "not approved"},
	} {
		got, err := editApproved(cur, tc.op, tc.prefixes)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s %s: err %v, want %q", tc.op, tc.prefixes, err, tc.err)
			}
			continue
		}
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s %s: %v %v, want %v", tc.op, tc.prefixes, got, err, tc.want)
		}
	}
	if !slices.Equal(cur.Approved, []string{"10.20.0.0/24"}) {
		t.Fatal("editApproved changed its input")
	}
}

// The demo greps `router1.*10.20.0.0/24.*approved.*primary`.
func TestRoutes_PrintRoutes(t *testing.T) {
	by := "auto:tag:router"
	var b strings.Builder
	printRoutes(&b, []cc.Route{
		{Node: "router1", Prefix: "10.20.0.0/24", Approved: true, ApprovedBy: &by, Primary: true, Online: true, AdvertisedAt: time.Now()},
		{Node: "router2", Prefix: "10.20.0.0/24", Approved: true, ApprovedBy: &by, Online: true},
		{Node: "evil", Prefix: "10.20.0.0/24"},
		{Node: "router1", Prefix: "0.0.0.0/0", Approved: true, Primary: true, ExitNode: true},
	})
	out := b.String()
	lines := strings.Split(out, "\n")
	if !regexp.MustCompile(`router1.*10.20.0.0/24.*approved.*primary`).MatchString(lines[1]) {
		t.Fatalf("%q", out)
	}
	for _, l := range lines[2:] {
		if regexp.MustCompile(`approved.*primary`).MatchString(l) {
			t.Fatalf("a standby, pending or exit line looks primary: %q", l)
		}
	}
	if !strings.Contains(lines[2], "standby") || !strings.Contains(lines[3], "pending") || !strings.Contains(lines[4], "exit") {
		t.Fatalf("%q", out)
	}
	b.Reset()
	printRoutes(&b, nil)
	if b.String() != "no advertised routes\n" {
		t.Fatalf("%q", b.String())
	}
}

// M7: the SNAT column (from Node.routes.snat) and the status lines.
func TestSITE_PrintRoutesSNAT(t *testing.T) {
	var b strings.Builder
	printRoutesSNAT(&b, []cc.Route{
		{NodeID: "n1", Node: "r1", Prefix: "10.1.0.0/24", Approved: true, Primary: true, Online: true, LANIngress: true},
		{NodeID: "n2", Node: "r2", Prefix: "10.2.0.0/24", Approved: true, Primary: true},
		{NodeID: "n2", Node: "r2", Prefix: "0.0.0.0/0", Approved: true, Primary: true, ExitNode: true},
		{NodeID: "n3", Node: "r3", Prefix: "10.3.0.0/24"},
	}, routersSNAT([]cc.Node{{ID: "n1", Routes: cc.NodeRoutes{SNAT: new(false)}}, {ID: "n2"}}))
	lines := strings.Split(b.String(), "\n")
	fields := func(i int) []string { return strings.Fields(lines[i]) }
	if !strings.Contains(lines[0], "SNAT") || fields(1)[6] != "no" || fields(1)[7] != "yes" || fields(2)[6] != "yes" ||
		fields(3)[6] != "-" || fields(4)[5] != "-" || fields(4)[6] != "-" {
		t.Fatalf("%q", b.String())
	}
	b.Reset()
	writeStatusRoutes(&b, &agent.StatusRoutes{Advertised: []string{"10.1.0.0/24"}, Approved: []string{"10.1.0.0/24"},
		Primary: []string{"10.1.0.0/24"}, SNAT: new(false), Site: []string{"10.2.0.0/24"}, Return: []string{"10.3.0.8/32"},
		ReturnWarnings: []string{"return route 192.168.1.0/24 overlaps a connected network: not installed"}})
	want := "routes   advertised 10.1.0.0/24; approved 10.1.0.0/24; primary 10.1.0.0/24\n" +
		"routes   snat off: the LAN sees mesh addresses and, with lan_src, mesh nodes see LAN addresses (the LAN needs a route back)\n" +
		"routes   site-to-site 10.2.0.0/24\n" +
		"routes   return 10.3.0.8/32 (answers to LAN sources that keep their address)\n" +
		"warning  return route 192.168.1.0/24 overlaps a connected network: not installed\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
}
