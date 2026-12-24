package acl

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/policy"
)

// M6 (stream A, A1): IPv6 in hosts, dst and auto_approvers; LAN sources
// (host:/CIDR in src) towards nodes only (M7: also prefixes, acl7_test.go).

func TestACL6_ParseRoutePrefix(t *testing.T) {
	for _, s := range []string{"fd00:20::/64", "2001:db8::/32", "2001:db8::5/128", "fd8a:1b2c::/32", "10.20.0.0/24"} {
		if p, err := ParseRoutePrefix(s, false); err != nil || p.String() != s {
			t.Errorf("%s: %v %v", s, p, err)
		}
	}
	if p, err := ParseRoutePrefix("::/0", true); err != nil || p != ExitRoute6 {
		t.Fatalf("exit v6: %v %v", p, err)
	}
	bad := map[string]string{
		"::/0":                  "autogroup:internet",
		"fd52:4c4e:6574::/48":   "overlaps",
		"fd52:4c4e:6574:9::/64": "overlaps",
		"fd52::/16":             "overlaps", // contains pathbind's /48
		"fe80::/64":             "overlaps",
		"ff02::/16":             "overlaps",
		"::1/128":               "overlaps",
		"::/1":                  "overlaps",      // contains ::1
		"::ffff:0:0/96":         "not canonical", // Go writes ::ffff:0.0.0.0/96
		"::ffff:0.0.0.0/96":     "overlaps",
		"::ffff:10.0.0.0/104":   "overlaps",
		"fd00::1/64":            "not canonical",
		"FD00::/64":             "not canonical",
		"fd00:0::/64":           "not canonical",
		"fe80::1%eth0/128":      "not an IP prefix",
		"fd00::":                "not an IP prefix",
	}
	for s, msg := range bad {
		if _, err := ParseRoutePrefix(s, false); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v, want %q", s, err, msg)
		}
	}
	if !IsExitRoute(ExitRoute) || !IsExitRoute(ExitRoute6) || IsExitRoute(netip.MustParsePrefix("10.0.0.0/8")) {
		t.Fatal("IsExitRoute")
	}
}

func TestACL6_ParseValid(t *testing.T) {
	docs := []string{
		// IPv6 hosts, dst CIDR and auto_approvers.
		`{"hosts": {"host:v6net": "fd00:20::/64"}, "rules": [{"src": ["tag:ci"], "dst": ["host:v6net", "2001:db8::/32"], "ports": [443]}]}`,
		`{"auto_approvers": {"routes": {"fd00:20::/48": ["tag:router"]}, "exit_node": ["tag:exit"]}}`,
		// LAN sources: host:, CIDR, mixed with nodes, towards node selectors.
		`{"hosts": {"host:printer": "10.20.0.7/32"}, "rules": [{"src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]}]}`,
		`{"rules": [{"src": ["10.20.0.0/24"], "dst": ["*", "node:db", "user:a@x.com"], "all_ports": true}]}`,
		`{"hosts": {"host:p": "10.20.0.7/32"}, "rules": [{"src": ["tag:ci", "host:p"], "dst": ["tag:db"], "ports": [514]}]}`,
		// Tests from a LAN source and to IPv6.
		`{"hosts": {"host:p": "10.20.0.7/32"}, "tests": [{"from": "host:p", "to": "tag:db", "port": 514, "expect": "deny"},
		  {"from": "10.20.0.8", "to": "node:db", "port": 514, "expect": "deny"},
		  {"from": "10.20.0.0/24", "to": "*", "port": 514, "expect": "deny"},
		  {"from": "tag:ci", "to": "fd00:20::5", "port": 443, "expect": "deny"},
		  {"from": "tag:ci", "to": "fd00:20::/64", "port": 443, "expect": "deny"}]}`,
	}
	for i, doc := range docs {
		if d, ps := Parse([]byte(doc)); d == nil || len(ps) > 0 {
			t.Errorf("doc %d: %+v", i, ps)
		}
	}
}

func TestACL6_ParseErrors(t *testing.T) {
	cases := []struct{ name, doc, path, msg string }{
		{"lan src mesh", `{"rules": [{"src": ["100.64.0.0/24"], "dst": ["*"], "ports": [1]}]}`, "rules[0].src[0]", "overlaps"},
		{"lan src default", `{"rules": [{"src": ["0.0.0.0/0"], "dst": ["*"], "ports": [1]}]}`, "rules[0].src[0]", "autogroup:internet"},
		{"lan to internet", `{"rules": [{"src": ["10.20.0.0/24"], "dst": ["autogroup:internet"], "all_ports": true}]}`, "rules[0].dst[0]", "reaches nodes"},
		{"mixed src to internet", `{"rules": [{"src": ["tag:ci", "10.20.0.0/24"], "dst": ["autogroup:internet"], "all_ports": true}]}`, "rules[0].dst[0]", "reaches nodes"},
		{"dst v6 pathbind", `{"rules": [{"src": ["*"], "dst": ["fd52:4c4e:6574::/48"], "ports": [1]}]}`, "rules[0].dst[0]", "overlaps"},
		{"dst v6 default", `{"rules": [{"src": ["*"], "dst": ["::/0"], "ports": [1]}]}`, "rules[0].dst[0]", "autogroup:internet"},
		{"dst v6 bare", `{"rules": [{"src": ["*"], "dst": ["fd00::5"], "ports": [1]}]}`, "rules[0].dst[0]", "unknown selector"},
		{"approver v6 default", `{"auto_approvers": {"routes": {"::/0": ["tag:r"]}}}`, "auto_approvers.routes.::/0", "exit_node"},
		{"approver v6 link-local", `{"auto_approvers": {"routes": {"fe80::/10": ["tag:r"]}}}`, "auto_approvers.routes.fe80::/10", "overlaps"},
		{"test from lan to internet", `{"tests": [{"from": "10.20.0.7", "to": "autogroup:internet", "port": 1, "expect": "deny"}]}`, "tests[0].to", "reaches nodes"},
		{"test to v6 pathbind", `{"tests": [{"from": "*", "to": "fd52:4c4e:6574::1", "port": 1, "expect": "deny"}]}`, "tests[0].to", "overlaps"},
		{"test from bare name", `{"tests": [{"from": "db", "to": "*", "port": 1, "expect": "deny"}]}`, "tests[0].from", "not a selector"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, ps := Parse([]byte(tc.doc))
			if d != nil || len(ps) == 0 {
				t.Fatalf("accepted: %+v", d)
			}
			for _, p := range ps {
				if p.Path == tc.path && strings.Contains(p.Message, tc.msg) {
					return
				}
			}
			t.Fatalf("want %q at %q, got %+v", tc.msg, tc.path, ps)
		})
	}
}

func TestACL6_CompileLAN(t *testing.T) {
	d, ps := Parse([]byte(`{"groups": {"group:ops": ["user:a@x.com"]},
	  "hosts": {"host:printer": "10.20.0.7/32", "host:scanner": "10.20.0.7/32", "host:v6": "fd00:20::/64"},
	  "rules": [{"id": "print", "src": ["host:printer", "host:scanner", "10.20.1.0/24", "group:ops"], "dst": ["tag:syslog", "node:db"], "ports": [514]},
	            {"id": "v6", "src": ["tag:ci"], "dst": ["host:v6", "2001:db8::/32", "autogroup:internet"], "ports": [443]}]}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	var got []string
	for _, g := range Compile(d, 3) {
		s := g.ID + " " + g.Subject + " -> " + g.Target
		for _, p := range g.Dst {
			s += " " + p.String()
		}
		if g.Internet {
			s += " internet"
		}
		got = append(got, s)
	}
	want := []string{
		"v3:print lan:10.20.0.7/32 -> tag:syslog", "v3:print lan:10.20.0.7/32 -> node:db",
		"v3:print lan:10.20.1.0/24 -> tag:syslog", "v3:print lan:10.20.1.0/24 -> node:db",
		"v3:print user:a@x.com -> tag:syslog", "v3:print user:a@x.com -> node:db",
		"v3:v6 tag:ci ->  2001:db8::/32 fd00:20::/64", "v3:v6 tag:ci ->  internet",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, g := range Compile(d, 3) {
		if p, ok := policy.LANSource(g.Subject); ok && (!p.Addr().Is4() || len(g.Dst) > 0 || g.Internet || !g.Permanent) {
			t.Fatalf("LAN grant %+v", g)
		}
	}
	lan, paths := LANSources(d)
	if !slices.Equal(lan, []netip.Prefix{netip.MustParsePrefix("10.20.0.7/32"), netip.MustParsePrefix("10.20.1.0/24")}) ||
		!slices.Equal(paths, []string{"rules[0].src[0]", "rules[0].src[2]"}) {
		t.Fatalf("LANSources %v %v", lan, paths)
	}
	if l, _ := LANSources(nil); l != nil {
		t.Fatal("nil doc")
	}
}

func TestACL6_Approves(t *testing.T) {
	d := &Doc{AutoApprovers: &AutoApprovers{
		Routes:   map[string][]string{"fd00:20::/48": {"tag:router"}, "10.0.0.0/8": {"tag:v4"}},
		ExitNode: []string{"tag:exit"},
	}}
	p := netip.MustParsePrefix
	cases := []struct {
		tags []string
		pfx  string
		want bool
	}{
		{[]string{"router"}, "fd00:20::/48", true},
		{[]string{"router"}, "fd00:20:0:1::/64", true},
		{[]string{"router"}, "fd00:20:1::/64", false}, // outside the /48
		{[]string{"router"}, "fd00:21::/64", false},
		{[]string{"router"}, "fd00::/16", false}, // wider than the approver
		{[]string{"router"}, "10.1.0.0/16", false},
		{[]string{"v4"}, "fd00:20::/64", false},
		{[]string{"exit"}, "::/0", true},
		{[]string{"exit"}, "0.0.0.0/0", true},
		{[]string{"router"}, "::/0", false},
		{[]string{"router"}, "fd00:20::1/64", false}, // not canonical
	}
	for _, c := range cases {
		if got := Approves(d, c.tags, p(c.pfx)); got != c.want {
			t.Errorf("%v %s: %v", c.tags, c.pfx, got)
		}
	}
	if tag, ok := ApprovingTag(d, []string{"exit"}, ExitRoute6); !ok || tag != "tag:exit" {
		t.Fatalf("exit v6 approver %q %v", tag, ok)
	}
}

// Canonical keeps LAN sources and IPv6 as written (round trip).
func TestACL6_CanonicalRoundTrip(t *testing.T) {
	doc := `{"hosts": {"host:p": "10.20.0.7/32", "host:v6": "fd00:20::/64"}, "auto_approvers": {"routes": {"fd00:20::/48": ["tag:r"]}},
	  "rules": [{"src": ["host:p"], "dst": ["tag:db"], "ports": [514]}, {"src": ["*"], "dst": ["host:v6"], "ports": [443]}]}`
	d, ps := Parse([]byte(doc))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	c := Canonical(d)
	d2, ps := Parse(c)
	if len(ps) > 0 || string(Canonical(d2)) != string(c) {
		t.Fatalf("round trip: %s %+v", c, ps)
	}
}
