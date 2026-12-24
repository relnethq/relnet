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

// M7 (stream A, A1): site-to-site rules, a LAN source towards IPv4
// prefixes behind another router (docs/PROTOCOL-M7.md "Site-to-site").

func TestACL7_ParseSiteValid(t *testing.T) {
	docs := []string{
		`{"hosts": {"host:oficina-a": "10.1.0.0/24", "host:oficina-b": "10.2.0.0/24"},
		  "rules": [{"src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443]}]}`,
		`{"rules": [{"src": ["10.1.0.0/24"], "dst": ["tag:db", "10.2.0.0/24", "10.3.0.5/32"], "ports": [443]}]}`,
		`{"rules": [{"src": ["tag:ci", "10.1.0.0/24"], "dst": ["10.2.0.0/24"], "all_ports": true}]}`,
		// Overlap is the control's 422 lan_overlap, not a parse error.
		`{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.1.0.128/25"], "ports": [1]}]}`,
		`{"hosts": {"host:a": "10.1.0.7/32"}, "tests": [{"from": "host:a", "to": "10.2.0.0/24", "port": 443, "expect": "deny"},
		  {"from": "10.1.0.7", "to": "10.2.0.5", "port": 443, "expect": "deny"},
		  {"from": "10.1.0.0/24", "to": "host:a", "port": 443, "expect": "deny"}]}`,
	}
	for i, doc := range docs {
		if d, ps := Parse([]byte(doc)); d == nil || len(ps) > 0 {
			t.Errorf("doc %d: %+v", i, ps)
		}
	}
}

func TestACL7_ParseSiteErrors(t *testing.T) {
	cases := []struct{ name, doc, path, msg string }{
		{"lan to internet", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["autogroup:internet"], "all_ports": true}]}`, "rules[0].dst[0]", "not \"autogroup:internet\""},
		{"lan to other autogroup", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["autogroup:self"], "all_ports": true}]}`, "rules[0].dst[0]", "autogroup:self"},
		{"lan to ipv6 cidr", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["fd00:20::/64"], "ports": [1]}]}`, "rules[0].dst[0]", "IPv4"},
		{"lan to ipv6 host", `{"hosts": {"host:v6": "fd00:20::/64"}, "rules": [{"src": ["10.1.0.0/24"], "dst": ["host:v6"], "ports": [1]}]}`, "rules[0].dst[0]", "IPv4"},
		{"lan to undefined host", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["host:nope"], "ports": [1]}]}`, "rules[0].dst[0]", "undefined host"},
		{"lan to mesh", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["100.64.0.0/24"], "ports": [1]}]}`, "rules[0].dst[0]", "overlaps"},
		{"lan to not canonical", `{"rules": [{"src": ["10.1.0.0/24"], "dst": ["10.2.0.1/24"], "ports": [1]}]}`, "rules[0].dst[0]", "canonical"},
		{"test lan to ipv6", `{"tests": [{"from": "10.1.0.7", "to": "fd00::5", "port": 1, "expect": "deny"}]}`, "tests[0].to", "IPv4"},
		{"test lan to internet", `{"tests": [{"from": "10.1.0.7", "to": "autogroup:internet", "port": 1, "expect": "deny"}]}`, "tests[0].to", "reaches nodes"},
		{"test lan to mesh", `{"tests": [{"from": "10.1.0.7", "to": "100.64.0.9", "port": 1, "expect": "deny"}]}`, "tests[0].to", "overlaps"},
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

func grantStrings(gs []policy.Grant) []string {
	var got []string
	for _, g := range gs {
		s := g.ID + " " + g.Subject + " -> " + g.Target
		for _, p := range g.Dst {
			s += " " + p.String()
		}
		if g.Internet {
			s += " internet"
		}
		got = append(got, s)
	}
	return got
}

func TestACL7_CompileSite(t *testing.T) {
	d, ps := Parse([]byte(`{"hosts": {"host:a": "10.1.0.0/24", "host:b": "10.2.0.0/24", "host:p": "10.1.0.7/32"},
	  "rules": [{"id": "s2s", "src": ["host:a", "tag:ci"], "dst": ["host:b", "tag:db", "10.3.0.0/16"], "ports": [443]},
	            {"id": "ov", "src": ["10.1.0.0/24", "10.9.0.0/24"], "dst": ["10.1.0.128/25", "10.2.0.0/24"], "all_ports": true},
	            {"id": "self", "src": ["host:p"], "dst": ["host:a"], "ports": [22]}]}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	want := []string{
		"v4:s2s lan:10.1.0.0/24 -> tag:db", "v4:s2s lan:10.1.0.0/24 ->  10.2.0.0/24 10.3.0.0/16",
		"v4:s2s tag:ci -> tag:db", "v4:s2s tag:ci ->  10.2.0.0/24 10.3.0.0/16",
		// The overlapping pair is never granted (lan_overlap).
		"v4:ov lan:10.1.0.0/24 ->  10.2.0.0/24",
		"v4:ov lan:10.9.0.0/24 ->  10.1.0.128/25 10.2.0.0/24",
	}
	if got := grantStrings(Compile(d, 4)); !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, g := range Compile(d, 4) {
		if !g.Permanent || g.Source != policy.SourceACL || !g.Active || g.Ports == nil && !g.All {
			t.Fatalf("grant %+v", g)
		}
	}
}

func TestACL7_LANOverlaps(t *testing.T) {
	d, ps := Parse([]byte(`{"hosts": {"host:a": "10.1.0.0/24", "host:b": "10.1.0.128/25", "host:c": "10.2.0.0/24"},
	  "rules": [{"src": ["host:a"], "dst": ["host:c", "host:b"], "ports": [443]},
	            {"src": ["10.2.0.5/32"], "dst": ["10.2.0.0/16", "tag:x"], "ports": [443]},
	            {"src": ["tag:x"], "dst": ["10.1.0.0/24"], "ports": [443]},
	            {"src": ["10.3.0.0/24"], "dst": ["10.4.0.0/24"], "ports": [443]}]}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	got := LANOverlaps(d)
	if len(got) != 2 || got[0].Path != "rules[0].dst[1]" || got[1].Path != "rules[1].dst[0]" ||
		!strings.Contains(got[0].Message, "10.1.0.128/25 overlaps the LAN source 10.1.0.0/24") {
		t.Fatalf("LANOverlaps %+v", got)
	}
	if LANOverlaps(nil) != nil {
		t.Fatal("nil doc")
	}
}

func TestACL7_SiteDestinations(t *testing.T) {
	d, ps := Parse([]byte(`{"hosts": {"host:b": "10.2.0.0/24"},
	  "rules": [{"src": ["tag:x"], "dst": ["10.9.0.0/24"], "ports": [1]},
	            {"src": ["10.1.0.0/24"], "dst": ["tag:db", "host:b", "10.3.0.5/32"], "ports": [1]},
	            {"src": ["10.1.0.7/32"], "dst": ["10.2.0.0/24"], "ports": [2]}]}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	if p := SiteDestinations(d); !slices.Equal(p, []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24"), netip.MustParsePrefix("10.3.0.5/32")}) {
		t.Fatalf("SiteDestinations %v", p)
	}
	sp := SitePairs(d)
	if len(sp) != 3 || sp[0].Path != "rules[1].dst[1]" || sp[1].Path != "rules[1].dst[2]" || sp[2].Path != "rules[2].dst[0]" ||
		!slices.Equal(sp[2].Srcs, []netip.Prefix{netip.MustParsePrefix("10.1.0.7/32")}) || sp[2].Dst != netip.MustParsePrefix("10.2.0.0/24") {
		t.Fatalf("SitePairs %+v", sp)
	}
	if SiteDestinations(nil) != nil || SitePairs(nil) != nil {
		t.Fatal("nil doc")
	}
}

// addrs enumerates the addresses of a small IPv4 prefix.
func addrs(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for a := p.Masked().Addr(); p.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	return out
}

// refSiteAllows is the plain reading of a test from a LAN machine to a
// prefix: every address of "from" may reach every address of "to" on
// port through one rule (a LAN source containing it, a destination
// containing the other, not overlapping each other).
func refSiteAllows(d *Doc, t Test) bool {
	from, _, _ := d.lanSource(t.From, true)
	to, _, _, _ := d.destination(t.To, true)
	for _, a := range addrs(from) {
		for _, b := range addrs(to) {
			ok := false
			for _, r := range d.Rules {
				if !(r.AllPorts || slices.Contains(r.Ports, t.Port)) {
					continue
				}
				srcs, dsts, _ := d.siteRule(r)
				for _, p := range srcs {
					for _, q := range dsts {
						ok = ok || (p.Contains(a) && q.Contains(b) && !p.Overlaps(q))
					}
				}
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

// RunTests == Compute on random site-to-site documents (through two
// synthetic routers that understand lan_src), against an exhaustive
// reference over small prefixes.
func TestACL7_RunTestsSiteMatchReference(t *testing.T) {
	r := rand.New(rand.NewPCG(70, 71))
	srcs := []string{"host:a", "10.1.0.0/29", "10.1.0.0/30", "10.1.0.4/30", "10.1.0.2/31", "10.1.0.5/32", "10.2.0.0/30", "tag:x"}
	dsts := []string{"host:b", "10.2.0.0/29", "10.2.0.0/30", "10.2.0.4/31", "10.2.0.6/32", "10.1.0.4/30", "tag:x"}
	froms := []string{"host:a", "10.1.0.0/29", "10.1.0.0/30", "10.1.0.1", "10.1.0.5", "10.1.0.4/31", "10.2.0.1", "10.1.0.0/28"}
	tos := []string{"host:b", "10.2.0.0/29", "10.2.0.0/30", "10.2.0.6", "10.2.0.4/31", "10.2.0.5", "10.1.0.4", "10.2.0.0/28"}
	allows := 0
	for range 800 {
		d := &Doc{Hosts: map[string]string{"host:a": "10.1.0.0/30", "host:b": "10.2.0.4/30"}}
		for i := range 1 + r.IntN(4) {
			rule := Rule{ID: fmt.Sprintf("r%d", i)}
			for range 1 + r.IntN(3) {
				rule.Src = append(rule.Src, srcs[r.IntN(len(srcs))])
			}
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
			d.Tests = append(d.Tests, Test{From: froms[r.IntN(len(froms))], To: tos[r.IntN(len(tos))], Port: 1 + r.IntN(3), Expect: Allow})
		}
		checkAgainst(t, d, refSiteAllows)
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

func TestACL7_RunTestsSite(t *testing.T) {
	d, ps := Parse([]byte(`{"hosts": {"host:oficina-a": "10.1.0.0/24", "host:oficina-b": "10.2.0.0/24", "host:web": "10.2.0.5/32"},
	  "rules": [{"src": ["host:oficina-a"], "dst": ["host:oficina-b"], "ports": [443]},
	            {"src": ["10.1.0.7/32"], "dst": ["10.3.0.0/25"], "ports": [22]},
	            {"src": ["10.1.0.7/32"], "dst": ["10.3.0.128/25"], "ports": [22]}],
	  "tests": [{"from": "host:oficina-a", "to": "host:web", "port": 443, "expect": "allow"},
	            {"from": "10.1.0.7", "to": "10.2.0.0/24", "port": 443, "expect": "allow"},
	            {"from": "10.1.0.7", "to": "10.2.0.0/23", "port": 443, "expect": "deny"},
	            {"from": "10.1.0.0/23", "to": "10.2.0.5", "port": 443, "expect": "deny"},
	            {"from": "host:oficina-a", "to": "host:web", "port": 22, "expect": "deny"},
	            {"from": "host:oficina-b", "to": "10.1.0.7", "port": 443, "expect": "deny"},
	            {"from": "10.1.0.7", "to": "10.3.0.0/24", "port": 22, "expect": "allow"},
	            {"from": "10.1.0.8", "to": "10.3.0.9", "port": 22, "expect": "deny"},
	            {"from": "10.1.0.7", "to": "tag:x", "port": 443, "expect": "deny"}]}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	for _, r := range RunTests(d, 1) {
		if !r.Passed {
			t.Errorf("test %d %+v: got %s", r.Index, d.Tests[r.Index], r.Got)
		}
	}
}
