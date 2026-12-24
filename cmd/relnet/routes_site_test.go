package main

import (
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

func TestVIA_ParseSite(t *testing.T) {
	if s, err := parseSite("off"); err != nil || !s.Set || !s.Null {
		t.Fatalf("off: %+v %v", s, err)
	}
	for in, want := range map[string]uint32{"1": 1, "8": 8, "4294967295": 4294967295} {
		if s, err := parseSite(in); err != nil || !s.Set || s.Null || s.V != want {
			t.Errorf("%s: %+v %v", in, s, err)
		}
	}
	for _, bad := range []string{"", "0", "08", "-1", "+1", "4294967296", "x", "none"} {
		if s, err := parseSite(bad); err == nil {
			t.Errorf("%q accepted: %+v", bad, s)
		}
	}
}

func TestVIA_PrintRoutesSite(t *testing.T) {
	warn := new("routes_overlap_no_site")
	route := func(node, prefix string, site *uint32, primary bool, w *string) cc.Route {
		return cc.Route{NodeID: "id-" + node, Node: node, Prefix: prefix, Approved: true, Online: true, SiteID: site, Primary: primary, Warning: w}
	}
	for _, c := range []struct {
		name  string
		list  []cc.Route
		lines []string // one substring per line after the header
	}{
		{"two sites", []cc.Route{route("r7", "192.168.1.0/24", new(uint32(7)), false, warn), route("r8", "192.168.1.0/24", new(uint32(8)), false, warn)},
			[]string{"site", "8", "nobody serves its normal addresses (M7 agents lose it), even while only one site is up"}},
		{"two without a site, and a disabled one with it", []cc.Route{route("a", "10.0.0.0/24", nil, true, warn), route("b", "10.0.0.0/24", nil, false, warn),
			route("r7", "10.0.0.0/24", new(uint32(7)), false, nil)}, []string{"primary", "standby", "7", "taken for high availability"}},
		{"site and no site", []cc.Route{route("r7", "192.168.1.0/24", new(uint32(7)), false, warn), route("r0", "192.168.1.0/24", nil, false, warn)},
			[]string{"7", "standby", "nobody serves"}},
		{"no site", []cc.Route{route("a", "10.0.0.0/24", nil, true, warn), route("b", "10.0.0.0/24", nil, false, warn)},
			[]string{"primary", "standby", "taken for high availability"}},
		{"two sites inside a wider route", []cc.Route{route("hq", "192.168.0.0/16", nil, true, nil),
			route("r7", "192.168.1.0/24", new(uint32(7)), false, warn), route("r8", "192.168.1.0/24", new(uint32(8)), false, warn)},
			[]string{"primary", "7", "8", "192.168.1.0/24 is in several sites: its normal addresses go to none of them but to hq, which offers 192.168.0.0/16"}},
		{"two sites and an exit node", []cc.Route{{NodeID: "x", Node: "x", Prefix: "0.0.0.0/0", Approved: true, Online: true, Primary: true, ExitNode: true},
			route("r7", "192.168.1.0/24", new(uint32(7)), false, warn), route("r8", "192.168.1.0/24", new(uint32(8)), false, warn)},
			[]string{"0.0.0.0/0", "7", "8", "nobody serves its normal addresses"}},
		{"one site", []cc.Route{route("a", "10.0.0.0/24", new(uint32(7)), true, nil), route("b", "10.0.0.0/24", new(uint32(7)), false, nil)},
			[]string{"primary", "standby"}},
	} {
		var b strings.Builder
		printRoutes(&b, c.list)
		lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
		if len(lines) != len(c.lines)+1 || strings.HasSuffix(lines[0], "SITE") != (c.name != "no site") {
			t.Fatalf("%s:\n%s", c.name, b.String())
		}
		for i, want := range c.lines {
			if !strings.Contains(lines[i+1], want) {
				t.Errorf("%s: line %d %q, want %q", c.name, i+1, lines[i+1], want)
			}
		}
	}
	var b strings.Builder
	printRouteWarnings(&b, []cc.Route{route("a", "10.0.0.0/24", nil, true, warn)}, "id-other")
	if b.String() != "" {
		t.Fatalf("another node's warning: %s", b.String())
	}
}
