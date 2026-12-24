package acl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/policy"
)

// M5 (stream R, R1): hosts, dst host:/CIDR/autogroup:internet, tests
// towards prefixes, auto_approvers.

const routesDoc = `{
 "hosts": {"host:billing-db": "10.20.0.5/32", "host:office": "10.20.0.0/24"},
 "auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router"]}, "exit_node": ["tag:exit"]},
 "rules": [{"id": "ci-db", "src": ["tag:ci"], "dst": ["host:billing-db"], "ports": [5432]},
           {"id": "ops", "src": ["tag:ops"], "dst": ["10.30.0.0/16", "host:office", "tag:db"], "ports": [22]},
           {"id": "web", "src": ["tag:ci"], "dst": ["autogroup:internet"], "all_ports": true}],
 "tests": [{"from": "tag:ci", "to": "host:billing-db", "port": 5432, "expect": "allow"},
           {"from": "tag:ci", "to": "10.20.0.5", "port": 22, "expect": "deny"},
           {"from": "tag:ci", "to": "10.20.0.5/32", "port": 5432, "expect": "allow"},
           {"from": "tag:ci", "to": "10.20.0.0/24", "port": 5432, "expect": "deny"},
           {"from": "tag:ops", "to": "10.20.0.7", "port": 22, "expect": "allow"},
           {"from": "tag:ops", "to": "10.30.4.0/24", "port": 22, "expect": "allow"},
           {"from": "tag:ops", "to": "tag:db", "port": 22, "expect": "allow"},
           {"from": "tag:ci", "to": "autogroup:internet", "port": 443, "expect": "allow"},
           {"from": "tag:ops", "to": "autogroup:internet", "port": 443, "expect": "deny"},
           {"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "deny"}]}`

func TestParseRoutes(t *testing.T) {
	d := mustParse(t, routesDoc)
	if d.Hosts["host:billing-db"] != "10.20.0.5/32" || d.AutoApprovers == nil || len(d.AutoApprovers.ExitNode) != 1 {
		t.Fatalf("%+v", d)
	}
	for _, r := range RunTests(d, 1) {
		if !r.Passed {
			t.Errorf("test %d %+v: got %s", r.Index, d.Tests[r.Index], r.Got)
		}
	}
}

func TestParseRouteErrors(t *testing.T) {
	rule := func(r string) string { return `{"hosts": {"host:db": "10.20.0.5/32"}, "rules": [` + r + `]}` }
	cases := []struct {
		name, doc, path, msg string
	}{
		{"host bad key", `{"hosts": {"db": "10.0.0.0/8"}}`, "hosts.db", "host:<"},
		{"host bad label", `{"hosts": {"host:DB": "10.0.0.0/8"}}`, "hosts.host:DB", "host:<"},
		{"host not a prefix", `{"hosts": {"host:db": "db.example.com"}}`, "hosts.host:db", "not an IP prefix"},
		{"host bare address", `{"hosts": {"host:db": "10.20.0.5"}}`, "hosts.host:db", "not an IP prefix"},
		{"host ipv6 pathbind", `{"hosts": {"host:db": "fd52:4c4e:6574:1::/64"}}`, "hosts.host:db", "overlaps"},
		{"host not canonical", `{"hosts": {"host:db": "10.20.0.5/24"}}`, "hosts.host:db", "not canonical"},
		{"host in the mesh", `{"hosts": {"host:db": "100.64.0.5/32"}}`, "hosts.host:db", "overlaps 100.64.0.0/10"},
		{"host covering the mesh", `{"hosts": {"host:db": "64.0.0.0/2"}}`, "hosts.host:db", "overlaps 100.64.0.0/10"},
		{"host loopback", `{"hosts": {"host:db": "127.0.0.1/32"}}`, "hosts.host:db", "overlaps"},
		{"host link-local", `{"hosts": {"host:db": "169.254.169.254/32"}}`, "hosts.host:db", "overlaps"},
		{"host multicast", `{"hosts": {"host:db": "239.1.1.1/32"}}`, "hosts.host:db", "overlaps"},
		{"host default", `{"hosts": {"host:db": "0.0.0.0/0"}}`, "hosts.host:db", "autogroup:internet"},
		{"undefined host", rule(`{"src": ["*"], "dst": ["host:nope"], "ports": [1]}`), "rules[0].dst[0]", "undefined host"},
		{"dst not canonical", rule(`{"src": ["*"], "dst": ["10.20.0.1/24"], "ports": [1]}`), "rules[0].dst[0]", "not canonical"},
		{"dst default route", rule(`{"src": ["*"], "dst": ["0.0.0.0/0"], "ports": [1]}`), "rules[0].dst[0]", "autogroup:internet"},
		{"dst mesh cidr", rule(`{"src": ["*"], "dst": ["100.64.0.0/10"], "ports": [1]}`), "rules[0].dst[0]", "overlaps"},
		{"dst bare ip", rule(`{"src": ["*"], "dst": ["10.20.0.5"], "ports": [1]}`), "rules[0].dst[0]", "not a selector"},
		{"dst other autogroup", rule(`{"src": ["*"], "dst": ["autogroup:member"], "ports": [1]}`), "rules[0].dst[0]", "unknown autogroup"},
		{"src cidr not canonical", rule(`{"src": ["10.0.0.1/8"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "not canonical"},
		{"src undefined host", rule(`{"src": ["host:nope"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "undefined host"},
		{"src internet", rule(`{"src": ["autogroup:internet"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "only allowed in dst"},
		{"test from internet", `{"tests": [{"from": "autogroup:internet", "to": "*", "port": 1, "expect": "deny"}]}`, "tests[0].from", "only allowed in to"},
		{"test to bad ip", `{"tests": [{"from": "*", "to": "10.0.0.300", "port": 1, "expect": "deny"}]}`, "tests[0].to", "not an IP address"},
		{"test to mesh ip", `{"tests": [{"from": "*", "to": "100.64.0.1", "port": 1, "expect": "deny"}]}`, "tests[0].to", "overlaps"},
		{"test to undefined host", `{"tests": [{"from": "*", "to": "host:x", "port": 1, "expect": "deny"}]}`, "tests[0].to", "undefined host"},
		{"approver user", `{"auto_approvers": {"routes": {"10.0.0.0/8": ["user:a@x.com"]}}}`, "auto_approvers.routes.10.0.0.0/8[0]", "only take tag:"},
		{"approver group", `{"groups": {"group:g": []}, "auto_approvers": {"routes": {"10.0.0.0/8": ["group:g"]}}}`, "auto_approvers.routes.10.0.0.0/8[0]", "only take tag:"},
		{"approver star", `{"auto_approvers": {"exit_node": ["*"]}}`, "auto_approvers.exit_node[0]", "only take tag:"},
		{"exit approver user", `{"auto_approvers": {"exit_node": ["user:a@x.com"]}}`, "auto_approvers.exit_node[0]", "only take tag:"},
		{"approver bad tag", `{"auto_approvers": {"exit_node": ["tag:A"]}}`, "auto_approvers.exit_node[0]", "DNS label"},
		{"approver default route", `{"auto_approvers": {"routes": {"0.0.0.0/0": ["tag:r"]}}}`, "auto_approvers.routes.0.0.0.0/0", "exit_node"},
		{"approver bad prefix", `{"auto_approvers": {"routes": {"10.0.0.1/8": ["tag:r"]}}}`, "auto_approvers.routes.10.0.0.1/8", "not canonical"},
		{"approver unknown field", `{"auto_approvers": {"subnets": {}}}`, "", "unknown field"},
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
	big := map[string]string{}
	for i := range MaxHosts + 1 {
		big[fmt.Sprintf("host:h%d", i)] = "10.0.0.0/8"
	}
	b, _ := json.Marshal(Doc{Hosts: big})
	if _, ps := Parse(b); len(ps) != 1 || ps[0].Path != "hosts" {
		t.Fatalf("%d hosts: %+v", len(big), ps)
	}
}

func TestUndefinedTagsAutoApprovers(t *testing.T) {
	d := mustParse(t, `{"auto_approvers": {"routes": {"10.0.0.0/8": ["tag:router"]}, "exit_node": ["tag:exit", "tag:known"]}}`)
	ps := UndefinedTags(d, func(tag string) bool { return tag == "known" })
	var paths []string
	for _, p := range ps {
		paths = append(paths, p.Path)
	}
	if !slices.Equal(paths, []string{"auto_approvers.routes.10.0.0.0/8[0]", "auto_approvers.exit_node[0]"}) {
		t.Fatalf("%+v", ps)
	}
}

func TestCanonicalRoutes(t *testing.T) {
	// An M4 document keeps its bytes (no hosts, no auto_approvers).
	m4 := mustParse(t, `{"rules": [{"src": ["*"], "dst": ["tag:x"], "ports": [1]}], "hosts": {}, "auto_approvers": {}}`)
	if s := string(Canonical(m4)); strings.Contains(s, "hosts") || strings.Contains(s, "auto_approvers") {
		t.Fatalf("M4 canonical: %s", s)
	}
	a := mustParse(t, routesDoc)
	again := mustParse(t, string(Canonical(a)))
	if !bytes.Equal(Canonical(again), Canonical(a)) {
		t.Fatal("canonical does not round-trip")
	}
	if !strings.Contains(string(Canonical(a)), `"hosts":{"host:billing-db":"10.20.0.5/32","host:office":"10.20.0.0/24"}`) ||
		!strings.Contains(string(Canonical(a)), `"auto_approvers":{"routes":{"10.20.0.0/16":["tag:router"]},"exit_node":["tag:exit"]}`) {
		t.Fatalf("canonical: %s", Canonical(a))
	}
}

func TestCompileRoutes(t *testing.T) {
	d := mustParse(t, routesDoc)
	var got []string
	for _, g := range Compile(d, 3) {
		got = append(got, fmt.Sprintf("%s %s→%q dst=%v internet=%v %v all=%v", g.ID, g.Subject, g.Target, g.Dst, g.Internet, g.Ports, g.All))
	}
	want := []string{
		`v3:ci-db tag:ci→"" dst=[10.20.0.5/32] internet=false [5432] all=false`,
		`v3:ops tag:ops→"tag:db" dst=[] internet=false [22] all=false`,
		`v3:ops tag:ops→"" dst=[10.20.0.0/24 10.30.0.0/16] internet=false [22] all=false`,
		`v3:web tag:ci→"" dst=[] internet=true [] all=true`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A host that disappears (an unparsed document) never widens access.
	d.Hosts = nil
	for _, g := range Compile(d, 4) {
		if g.Target == "" && len(g.Dst) == 0 && !g.Internet {
			t.Fatalf("empty route grant %+v", g)
		}
	}
}

func TestApproves(t *testing.T) {
	d := mustParse(t, `{"auto_approvers": {"routes": {"10.20.0.0/16": ["tag:router", "tag:b"], "10.20.5.0/24": ["tag:a"]},
		"exit_node": ["tag:exit"]}}`)
	p := netip.MustParsePrefix
	cases := []struct {
		tags []string
		p    string
		want string
	}{
		{[]string{"router"}, "10.20.0.0/24", "tag:router"},
		{[]string{"router"}, "10.20.0.0/16", "tag:router"},
		{[]string{"router"}, "10.20.0.5/32", "tag:router"},
		{[]string{"router"}, "10.0.0.0/8", ""}, // wider than the approver
		{[]string{"router"}, "10.21.0.0/24", ""},
		{[]string{"router"}, "0.0.0.0/0", ""}, // exit only through exit_node
		{[]string{"exit"}, "0.0.0.0/0", "tag:exit"},
		{[]string{"exit"}, "10.20.0.0/24", ""},
		{[]string{"a"}, "10.20.5.128/25", "tag:a"},
		{[]string{"a"}, "10.20.6.0/24", ""},
		{[]string{"a", "router"}, "10.20.5.0/24", "tag:a"}, // sorted first
		{[]string{"b", "router"}, "10.20.1.0/24", "tag:b"},
		{nil, "10.20.0.0/24", ""},
		{[]string{"tag:router"}, "10.20.0.0/24", ""}, // node tags are bare
		{[]string{"router"}, "10.20.0.1/24", ""},     // not canonical
	}
	for _, tc := range cases {
		got, ok := ApprovingTag(d, tc.tags, p(tc.p))
		if got != tc.want || ok != (tc.want != "") || Approves(d, tc.tags, p(tc.p)) != ok {
			t.Errorf("%v %s: got %q %v, want %q", tc.tags, tc.p, got, ok, tc.want)
		}
	}
	if Approves(nil, []string{"router"}, p("10.20.0.0/24")) || Approves(&Doc{}, []string{"router"}, p("10.20.0.0/24")) {
		t.Fatal("no auto_approvers approves nothing")
	}
}

func TestParseRoutePrefix(t *testing.T) {
	for _, s := range []string{"10.0.0.0/8", "192.168.1.0/24", "10.20.0.5/32", "172.16.0.0/12", "8.8.8.8/32"} {
		if _, err := ParseRoutePrefix(s, false); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if p, err := ParseRoutePrefix("0.0.0.0/0", true); err != nil || p != ExitRoute {
		t.Fatalf("exit: %v %v", p, err)
	}
	for _, s := range []string{"0.0.0.0/0", "100.64.0.0/10", "100.100.0.0/16", "96.0.0.0/4", "127.0.0.0/8", "169.254.0.0/16",
		"224.0.0.0/4", "10.0.0.1/8", "10.0.0.0/08", "::/0", "fd00::/8", "", "10.0.0.0", "x"} {
		if _, err := ParseRoutePrefix(s, false); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// refRouteAllows is the plain reading of a test towards a prefix: some rule
// whose src names the from selector has a dst prefix containing all of
// "to" on port (or autogroup:internet for the Internet).
func refRouteAllows(d *Doc, t Test) bool {
	to, internet, _, _ := d.destination(t.To, true)
	var allowed []netip.Prefix
	for _, r := range d.Rules {
		src := slices.Contains(r.Src, "*") || slices.Contains(r.Src, t.From)
		if !src || !(r.AllPorts || slices.Contains(r.Ports, t.Port)) {
			continue
		}
		for _, s := range r.Dst {
			p, inet, ok, err := d.destination(s, false)
			if !ok || err != nil {
				continue
			}
			if internet && inet {
				return true
			}
			if !internet && !inet {
				allowed = append(allowed, p)
			}
		}
	}
	return !internet && policy.Covers(allowed, to)
}

// TestRunTestsRoutesMatchReference: tests towards prefixes and the
// Internet (through policy.Compute and a synthetic router) agree with the
// plain reading on random documents (property RunTests == Compute).
func TestRunTestsRoutesMatchReference(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	dsts := []string{"host:a", "host:b", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.128/25", "autogroup:internet", "tag:x"}
	tos := []string{"host:a", "host:b", "10.1.2.3", "10.1.2.0/24", "10.1.2.128/25", "10.1.0.0/16", "10.0.0.0/8",
		"10.200.0.0/16", "10.1.3.0/24", "autogroup:internet"}
	srcs := []string{"*", "tag:x", "tag:y", "node:n", "user:u@x.com"}
	for range 500 {
		d := &Doc{Hosts: map[string]string{"host:a": "10.1.2.0/25", "host:b": "10.1.2.7/32"}}
		for i := range 1 + r.IntN(4) {
			rule := Rule{ID: fmt.Sprintf("r%d", i), Src: []string{srcs[r.IntN(len(srcs))]}}
			for range 1 + r.IntN(3) {
				rule.Dst = append(rule.Dst, dsts[r.IntN(len(dsts))])
			}
			if r.IntN(3) == 0 {
				rule.AllPorts = true
			} else {
				rule.Ports = []int{1 + r.IntN(2)}
			}
			d.Rules = append(d.Rules, rule)
		}
		for range 10 {
			d.Tests = append(d.Tests, Test{From: srcs[r.IntN(len(srcs))], To: tos[r.IntN(len(tos))], Port: 1 + r.IntN(3), Expect: Allow})
		}
		b, _ := json.Marshal(d)
		if _, ps := Parse(b); len(ps) > 0 {
			t.Fatalf("random doc invalid: %+v\n%s", ps, b)
		}
		for i, res := range RunTests(d, 1) {
			want := Deny
			if refRouteAllows(d, d.Tests[i]) {
				want = Allow
			}
			if res.Got != want {
				t.Fatalf("test %+v: got %s want %s\n%s", d.Tests[i], res.Got, want, b)
			}
		}
	}
}

// A rule towards a prefix never reads as "to the node itself": a test to
// a node selector ignores it, and a node rule never reaches a prefix.
func TestRunTestsRoutesDoNotLeak(t *testing.T) {
	d := mustParse(t, `{"rules": [{"src": ["*"], "dst": ["10.0.0.0/8", "autogroup:internet"], "all_ports": true},
		{"src": ["*"], "dst": ["*"], "ports": [22]}],
		"tests": [{"from": "tag:a", "to": "tag:b", "port": 80, "expect": "deny"},
		          {"from": "tag:a", "to": "tag:b", "port": 22, "expect": "allow"},
		          {"from": "tag:a", "to": "11.0.0.1", "port": 22, "expect": "deny"},
		          {"from": "tag:a", "to": "10.9.9.9", "port": 80, "expect": "allow"}]}`)
	for _, r := range RunTests(d, 1) {
		if !r.Passed {
			t.Errorf("test %d %+v: got %s", r.Index, d.Tests[r.Index], r.Got)
		}
	}
}
