package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/agent"
)

// M5 stream C: relnet up's route flags and relnet status's routes block.

func TestCL_RouteFlags(t *testing.T) {
	got, err := routeFlags("linux", " 10.20.0.0/24,192.168.7.0/24,10.20.0.0/24", true, true, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("192.168.7.0/24")}; !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if got, err := routeFlags("darwin", "", false, false, "exit1", true); err != nil || got != nil {
		t.Fatalf("client flags on macOS: %v %v", got, err)
	}
	// M6: macOS routes and exits (beta, IPv4 only).
	if got, err := routeFlags("darwin", "192.168.50.0/24", true, false, "", false); err != nil || len(got) != 1 {
		t.Fatalf("router flags on macOS: %v %v", got, err)
	}
	var many []string
	for i := range 65 {
		many = append(many, fmt.Sprintf("10.%d.0.0/16", i))
	}
	bad := []struct {
		goos, adv    string
		advExit, lan bool
		exitNode     string
		strict       bool
		want         string
	}{
		{"linux", "10.20.0.1/24", false, false, "", false, "did you mean 10.20.0.0/24"},
		{"linux", "0.0.0.0/0", false, false, "", false, "-advertise-exit-node"},
		{"linux", "::/0", false, false, "", false, "-advertise-exit-node"},
		{"linux", "fd00::1/64", false, false, "", false, "did you mean fd00::/64"},
		{"linux", "fe80::/64", false, false, "", false, "overlaps"},
		{"linux", "fd52:4c4e:6574::/64", false, false, "", false, "overlaps"},
		{"linux", "::ffff:10.0.0.0/104", false, false, "", false, "not an IP prefix"},
		{"linux", "nope", false, false, "", false, "not an IP prefix"},
		{"linux", "100.64.0.0/16", false, false, "", false, "overlaps"},
		{"linux", "127.0.0.0/8", false, false, "", false, "overlaps"},
		{"linux", "169.254.1.0/24", false, false, "", false, "overlaps"},
		{"linux", "224.0.0.0/4", false, false, "", false, "overlaps"},
		{"linux", strings.Join(many, ","), false, false, "", false, "at most 64"},
		{"windows", "10.20.0.0/24", false, false, "", false, "only Linux and macOS"},
		{"windows", "", true, false, "", false, "only Linux and macOS"},
		{"darwin", "10.20.0.0/24,fd00:1::/64", false, false, "", false, "IPv6 routes need a Linux router"},
		{"linux", "", false, true, "", false, "-exit-node-allow-lan goes with"},
		{"linux", "", false, false, "", true, "-exit-node-strict goes with"},
		{"linux", "", true, false, "exit1", false, "cannot be used together"},
	}
	for _, b := range bad {
		_, err := routeFlags(b.goos, b.adv, b.advExit, b.lan, b.exitNode, b.strict)
		if err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%+v: got %v, want %q", b, err, b.want)
		}
	}
}

func TestCL_StatusRoutes(t *testing.T) {
	var b strings.Builder
	writeStatusRoutes(&b, nil)
	if b.Len() != 0 {
		t.Fatal("printed something for nil")
	}
	writeStatusRoutes(&b, &agent.StatusRoutes{
		Advertised: []string{"10.20.0.0/24"}, Approved: []string{}, Primary: []string{},
		Accepted: []string{"10.30.0.0/24"}, ExitNodeInUse: "exit1", Warning: "route 192.168.1.0/24 overlaps a connected network: not installed",
	})
	want := "routes   advertised 10.20.0.0/24; approved none; primary none\n" +
		"routes   accepted 10.30.0.0/24\n" +
		"exit     via exit1 (IPv6 Internet blocked; DNS still goes to this machine's resolver)\n" +
		"warning  route 192.168.1.0/24 overlaps a connected network: not installed\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
}

// M6: IPv6 routes, -lan-ingress and -exit-node-dns-upstream.
func TestCL_M6Flags(t *testing.T) {
	routes, err := routeFlags("linux", "10.20.0.0/24,fd00:1::/64", false, false, "", false)
	if err != nil || len(routes) != 2 || routes[1] != netip.MustParsePrefix("fd00:1::/64") {
		t.Fatalf("routes %v %v", routes, err)
	}
	lan, ups, err := m6Flags("linux", routes, "10.20.0.7/32, 10.20.0.0/24,10.20.0.7/32", true, "192.0.2.53,[2001:db8::53]:5353")
	if err != nil || len(lan) != 2 || len(ups) != 2 || ups[0] != netip.MustParseAddrPort("192.0.2.53:53") ||
		ups[1] != netip.MustParseAddrPort("[2001:db8::53]:5353") {
		t.Fatalf("m6 %v %v %v", lan, ups, err)
	}
	if lan, ups, err := m6Flags("darwin", nil, "", false, ""); err != nil || lan != nil || ups != nil {
		t.Fatalf("empty %v %v %v", lan, ups, err)
	}
	for _, b := range []struct{ goos, lan, ups, want string }{
		{"linux", "10.30.0.0/24", "", "not inside -advertise-routes"},
		{"linux", "10.20.0.0/16", "", "not inside -advertise-routes"},
		{"linux", "10.20.0.1/24", "", "did you mean"},
		{"linux", "x", "", "not an IP prefix"},
		{"darwin", "10.20.0.0/24", "", "only Linux"},
		{"linux", "", "nope", "not IP or IP:PORT"},
	} {
		if _, _, err := m6Flags(b.goos, routes, b.lan, true, b.ups); err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%+v: got %v", b, err)
		}
	}
	if _, _, err := m6Flags("linux", routes, "", false, "192.0.2.53"); err == nil || !strings.Contains(err.Error(), "goes with -advertise-exit-node") {
		t.Errorf("upstream without exit: %v", err)
	}
}

// M7 (Q14): -snat-subnet-routes=false only on Linux routers; without
// routes or with masquerade it is never an error.
func TestM7Flags(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}
	for _, c := range []struct {
		goos   string
		routes []netip.Prefix
		snat   bool
		ok     bool
	}{
		{"linux", routes, false, true},
		{"linux", routes, true, true},
		{"darwin", routes, true, true},
		{"darwin", nil, false, true},
		{"darwin", routes, false, false},
		{"windows", routes, false, false},
	} {
		err := m7Flags(c.goos, c.routes, c.snat)
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
		if err != nil && !strings.Contains(err.Error(), "-snat-subnet-routes=false") {
			t.Errorf("%+v: unclear error %v", c, err)
		}
	}
}
