package acl

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/policy"
)

// M8 (stream A, A1): IPv6 LAN sources and site-to-site destinations, and
// the networks of one site ("…@site:N"), docs/PROTOCOL-M8.md §7 and §8.3.

func parse8(t *testing.T, doc string) *Doc {
	t.Helper()
	d, ps := Parse([]byte(doc))
	if d == nil || len(ps) > 0 {
		t.Fatalf("refused: %+v\n%s", ps, doc)
	}
	return d
}

func TestSITE6_ParseValid(t *testing.T) {
	for _, doc := range []string{
		`{"rules": [{"src": ["fd10:a::/64"], "dst": ["fd10:b::/64"], "ports": [443]}]}`,
		`{"hosts": {"host:p": "fd10:a::8/128"}, "rules": [{"src": ["host:p"], "dst": ["tag:logs", "*"], "ports": [514]}]}`,
		`{"rules": [{"src": ["10.1.0.0/24", "fd10:a::/64"], "dst": ["10.2.0.0/24", "fd10:b::/64"], "ports": [443]}]}`,
		`{"rules": [{"src": ["10.1.0.0/24", "fd10:a::/64"], "dst": ["10.2.0.0/24"], "ports": [443]}]}`,
		`{"tests": [{"from": "fd10:a::7", "to": "fd10:b::5", "port": 443, "expect": "deny"},
		            {"from": "fd10:a::/64", "to": "node:x", "port": 443, "expect": "deny"}]}`,
	} {
		parse8(t, doc)
	}
}

func TestVIA_ParseValid(t *testing.T) {
	for _, doc := range []string{
		`{"rules": [{"src": ["*"], "dst": ["192.168.1.0/24@site:1", "192.168.1.0/24@site:4294967295"], "ports": [80]}]}`,
		`{"hosts": {"host:p": "192.168.1.10/32"}, "rules": [{"src": ["tag:x"], "dst": ["host:p@site:8", "host:p", "tag:y"], "all_ports": true}]}`,
		`{"tests": [{"from": "*", "to": "192.168.1.10@site:8", "port": 80, "expect": "deny"},
		            {"from": "*", "to": "192.168.1.0/24@site:8", "port": 80, "expect": "deny"}]}`,
		// A provider group may hold anything, "@site:" too.
		`{"groups": {"group:g": ["idp:/ops@site:8"]}, "tests": [{"from": "idp:/ops@site:8", "to": "*", "port": 80, "expect": "deny"}]}`,
	} {
		parse8(t, doc)
	}
}

func TestVIA_ParseErrors(t *testing.T) {
	rule := func(src, dst string) string {
		return fmt.Sprintf(`{"hosts": {"host:p": "192.168.1.10/32", "host:v6": "fd00:20::/64"},
			"rules": [{"src": [%q], "dst": [%q], "ports": [80]}]}`, src, dst)
	}
	test := func(from, to string) string {
		return fmt.Sprintf(`{"hosts": {"host:p": "192.168.1.10/32"}, "tests": [{"from": %q, "to": %q, "port": 80, "expect": "deny"}]}`, from, to)
	}
	const dst, src, to, from = "rules[0].dst[0]", "rules[0].src[0]", "tests[0].to", "tests[0].from"
	for _, c := range []struct{ name, doc, path, msg string }{
		{"site 0", rule("*", "192.168.1.0/24@site:0"), dst, "1 to 4294967295"},
		{"leading zero", rule("*", "192.168.1.0/24@site:08"), dst, "leading zeros"},
		{"too big", rule("*", "192.168.1.0/24@site:4294967296"), dst, "1 to 4294967295"},
		{"empty", rule("*", "192.168.1.0/24@site:"), dst, "a site is a number"},
		{"sign", rule("*", "host:p@site:+8"), dst, "a site is a number"},
		{"two sites", rule("*", "host:p@site:8@site:9"), dst, "a site is a number"},
		{"v6 cidr", rule("*", "fd00:20::/64@site:8"), dst, "IPv4 network"},
		{"v6 host", rule("*", "host:v6@site:8"), dst, "IPv4 network"},
		{"tag", rule("*", "tag:x@site:8"), dst, "only host:<name>"},
		{"star", rule("*", "*@site:8"), dst, "only host:<name>"},
		{"internet", rule("*", "autogroup:internet@site:8"), dst, ""},
		{"undefined host", rule("*", "host:q@site:8"), dst, "undefined host"},
		{"not canonical", rule("*", "192.168.1.1/24@site:8"), dst, "canonical"},
		{"mesh", rule("*", "100.64.0.0/24@site:8"), dst, "overlaps"},
		{"all IPv4", rule("*", "0.0.0.0/0@site:8"), dst, "Internet"},
		{"bare address", rule("*", "192.168.1.10@site:8"), dst, "192.168.1.10/32@site:8"},
		{"src cidr", rule("192.168.1.0/24@site:8", "*"), src, "only allowed in dst"},
		{"src host", rule("host:p@site:8", "*"), src, "only allowed in dst"},
		{"lan src", rule("10.1.0.0/24", "host:p@site:8"), dst, "only from nodes"},
		{"lan src v6", rule("fd10:a::/64", "host:p@site:8"), dst, "only from nodes"},
		{"nodes and a lan src", `{"rules": [{"src": ["*", "tag:x", "10.1.0.0/24"], "dst": ["192.168.1.0/24@site:8"], "ports": [80]}]}`, dst, "take the LAN out of src"},
		{"test from", test("192.168.1.10@site:8", "*"), from, "only allowed in to"},
		{"test lan to site", test("10.1.0.7", "host:p@site:8"), to, "only from nodes"},
		{"test tag", test("*", "tag:x@site:8"), to, "only host:<name>"},
		{"hosts value", `{"hosts": {"host:p": "192.168.1.10/32@site:8"}}`, "hosts.host:p", "not an IP prefix"},
		{"hosts name", `{"hosts": {"host:p@site:8": "192.168.1.10/32"}}`, "hosts.host:p@site:8", "DNS label"},
		{"approver", `{"auto_approvers": {"routes": {"192.168.1.0/24@site:8": ["tag:r"]}}}`, "auto_approvers.routes.192.168.1.0/24@site:8", "not an IP prefix"},
		// Site-to-site stays inside one family.
		{"v6 lan to v4", rule("fd10:a::/64", "10.2.0.0/24"), dst, "never reaches an IPv4"},
		{"v4 lan to v6", rule("10.1.0.0/24", "fd10:b::/64"), dst, "never reaches an IPv6"},
		{"lan pathbind", rule("fd52:4c4e:6574::/64", "*"), src, "overlaps"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, ps := Parse([]byte(c.doc))
			if d != nil || !slices.ContainsFunc(ps, func(p Problem) bool { return p.Path == c.path && strings.Contains(p.Message, c.msg) }) {
				t.Fatalf("want %q at %q, got %+v", c.msg, c.path, ps)
			}
		})
	}
}

// "*" is every node and no LAN: such a rule towards a site is fine and gives
// the nodes their grant.
func TestVIA_StarReachesSite(t *testing.T) {
	d := parse8(t, `{"rules": [{"id": "s", "src": ["*", "tag:x"], "dst": ["192.168.1.0/24@site:8"], "ports": [80]}],
		"tests": [{"from": "tag:x", "to": "192.168.1.0/24@site:8", "port": 80, "expect": "allow"}]}`)
	if got, want := grant8Strings(Compile(d, 1)), []string{"v1:s * ->  192.168.1.0/24@8", "v1:s tag:x ->  192.168.1.0/24@8"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if rs := RunTests(d, 1); len(rs) != 1 || !rs[0].Passed {
		t.Fatalf("tests: %+v", rs)
	}
}

func grant8Strings(gs []policy.Grant) []string {
	out := grantStrings(gs)
	for i, g := range gs {
		for _, sp := range g.DstSite {
			out[i] += fmt.Sprintf(" %s@%d", sp.Prefix, sp.Site)
		}
	}
	return out
}

func TestVIA_Compile(t *testing.T) {
	d := parse8(t, `{"hosts": {"host:p": "192.168.1.10/32", "host:same": "192.168.1.10/32"},
	  "rules": [{"id": "v", "src": ["tag:a", "tag:b"], "dst": ["host:p@site:8", "host:same@site:8", "192.168.1.0/24@site:7", "192.168.1.0/24", "tag:t", "autogroup:internet"], "ports": [80]},
	            {"id": "s6", "src": ["10.1.0.0/24", "fd10:a::/64"], "dst": ["fd10:b::/64", "10.2.0.0/24", "fd10:a:0:0:1::/80", "tag:t"], "ports": [443]}]}`)
	want := []string{
		"v1:v tag:a -> tag:t", "v1:v tag:a ->  192.168.1.0/24", "v1:v tag:a ->  192.168.1.0/24@7 192.168.1.10/32@8", "v1:v tag:a ->  internet",
		"v1:v tag:b -> tag:t", "v1:v tag:b ->  192.168.1.0/24", "v1:v tag:b ->  192.168.1.0/24@7 192.168.1.10/32@8", "v1:v tag:b ->  internet",
		"v1:s6 lan:10.1.0.0/24 -> tag:t", "v1:s6 lan:10.1.0.0/24 ->  10.2.0.0/24",
		"v1:s6 lan:fd10:a::/64 -> tag:t", "v1:s6 lan:fd10:a::/64 ->  fd10:b::/64", // the overlapping one is never granted
	}
	if got := grant8Strings(Compile(d, 1)); !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := Sites(d); !slices.Equal(got, []uint32{7, 8}) || Sites(nil) != nil {
		t.Fatalf("Sites %v", got)
	}
	var plain []string
	for _, p := range PlainDsts(d) {
		plain = append(plain, p.Path+" "+p.Prefix.String())
	}
	if want := []string{"rules[0].dst[3] 192.168.1.0/24", "rules[1].dst[0] fd10:b::/64", "rules[1].dst[1] 10.2.0.0/24", "rules[1].dst[2] fd10:a:0:0:1::/80"}; !slices.Equal(plain, want) {
		t.Fatalf("PlainDsts %q", plain)
	}
}

// lan_overlap and the routable check go by family.
func TestSITE6_OverlapsAndPairs(t *testing.T) {
	d := parse8(t, `{"rules": [{"src": ["10.1.0.0/24", "fd10:a::/64"], "dst": ["fd10::/16", "10.2.0.0/24"], "ports": [1]},
	            {"src": ["fd10:a::7/128"], "dst": ["fd10:b::/64"], "ports": [1]}]}`)
	if ps := LANOverlaps(d); len(ps) != 1 || ps[0].Path != "rules[0].dst[0]" || !strings.Contains(ps[0].Message, "fd10:a::/64") {
		t.Fatalf("LANOverlaps %+v", ps)
	}
	pfx := netip.MustParsePrefix
	want := []SitePair{
		{"rules[0].dst[0]", []netip.Prefix{pfx("fd10:a::/64")}, pfx("fd10::/16")},
		{"rules[0].dst[1]", []netip.Prefix{pfx("10.1.0.0/24")}, pfx("10.2.0.0/24")},
		{"rules[1].dst[0]", []netip.Prefix{pfx("fd10:a::7/128")}, pfx("fd10:b::/64")},
	}
	if got := SitePairs(d); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("SitePairs %+v\nwant %+v", got, want)
	}
	if lan, _ := LANSources(d); len(lan) != 3 {
		t.Fatalf("LANSources %v", lan)
	}
}

// Tests of the document: IPv6 LANs and one site's networks.
func TestVIA_RunTests(t *testing.T) {
	d := parse8(t, `{"hosts": {"host:p": "192.168.1.10/32", "host:net": "192.168.1.0/24"},
	  "rules": [{"src": ["tag:a"], "dst": ["host:net@site:8"], "ports": [80]},
	            {"src": ["tag:b"], "dst": ["host:net"], "ports": [80]},
	            {"src": ["fd10:a::/64"], "dst": ["fd10:b::/64", "tag:logs"], "ports": [443]},
	            {"src": ["10.1.0.0/24"], "dst": ["tag:logs"], "ports": [514]}],
	  "tests": [{"from": "tag:a", "to": "host:p@site:8", "port": 80, "expect": "allow"},
	            {"from": "tag:a", "to": "192.168.1.10@site:8", "port": 80, "expect": "allow"},
	            {"from": "tag:a", "to": "192.168.1.0/24@site:8", "port": 80, "expect": "allow"},
	            {"from": "tag:a", "to": "192.168.0.0/16@site:8", "port": 80, "expect": "deny"},
	            {"from": "tag:a", "to": "host:p@site:7", "port": 80, "expect": "deny"},
	            {"from": "tag:a", "to": "host:p@site:8", "port": 22, "expect": "deny"},
	            {"from": "tag:a", "to": "host:p", "port": 80, "expect": "deny"},
	            {"from": "tag:b", "to": "host:p", "port": 80, "expect": "allow"},
	            {"from": "tag:b", "to": "host:p@site:8", "port": 80, "expect": "deny"},
	            {"from": "fd10:a::7", "to": "fd10:b::5", "port": 443, "expect": "allow"},
	            {"from": "fd10:a::/64", "to": "fd10:b::/64", "port": 443, "expect": "allow"},
	            {"from": "fd10:a::7", "to": "fd10:b::5", "port": 22, "expect": "deny"},
	            {"from": "fd10:c::7", "to": "fd10:b::5", "port": 443, "expect": "deny"},
	            {"from": "fd10:b::5", "to": "fd10:a::7", "port": 443, "expect": "deny"},
	            {"from": "fd10:a::7", "to": "tag:logs", "port": 443, "expect": "allow"},
	            {"from": "fd10:a::7", "to": "tag:logs", "port": 514, "expect": "deny"},
	            {"from": "10.1.0.7", "to": "tag:logs", "port": 514, "expect": "allow"}]}`)
	for _, r := range RunTests(d, 1) {
		if !r.Passed {
			t.Errorf("test %d %+v: got %s", r.Index, d.Tests[r.Index], r.Got)
		}
	}
}

// RunTests == Compute on random documents with sites, against an exhaustive
// reading: every address of "to" is named by a rule of the same site.
func TestVIA_RunTestsMatchReference(t *testing.T) {
	r := rand.New(rand.NewPCG(82, 83))
	sels := []string{"host:n", "192.168.1.0/29", "192.168.1.0/30", "192.168.1.4/30", "192.168.1.6/32"}
	tos := append([]string{"192.168.1.1", "192.168.1.6", "192.168.1.0/28"}, sels...)
	suffix := func() string { return []string{"", "@site:7", "@site:8"}[r.IntN(3)] }
	ref := func(d *Doc, t Test) bool {
		base, site, _, _ := CutSite(t.To)
		to, _, _, _ := d.destination(base, true)
		for _, a := range addrs(to) {
			ok := false
			for _, rl := range d.Rules {
				for _, dst := range rl.Dst {
					b, s, _, _ := CutSite(dst)
					p, _, _, _ := d.destination(b, false)
					ok = ok || (s == site && p.Contains(a) && slices.Contains(rl.Src, t.From) && slices.Contains(rl.Ports, t.Port))
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	allows := 0
	for range 800 {
		d := &Doc{Hosts: map[string]string{"host:n": "192.168.1.4/31"}}
		for i := range 1 + r.IntN(4) {
			rule := Rule{ID: fmt.Sprintf("r%d", i), Src: []string{[]string{"tag:a", "tag:b"}[r.IntN(2)]}, Ports: []int{1 + r.IntN(2)}}
			for range 1 + r.IntN(3) {
				rule.Dst = append(rule.Dst, sels[r.IntN(len(sels))]+suffix())
			}
			d.Rules = append(d.Rules, rule)
		}
		for range 10 {
			d.Tests = append(d.Tests, Test{From: "tag:a", To: tos[r.IntN(len(tos))] + suffix(), Port: 1 + r.IntN(2), Expect: Allow})
		}
		checkAgainst(t, d, ref)
		for _, res := range RunTests(d, 1) {
			if res.Got == Allow {
				allows++
			}
		}
	}
	if allows < 100 {
		t.Fatalf("only %d allowed tests: the generator is too sparse", allows)
	}
}
