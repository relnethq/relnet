package acl

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"relnet/internal/policy"
)

// refLANAllows is the plain reading of a test from a LAN machine: the
// union of the LAN sources of the rules that name "to" (or "*") in dst and
// allow port covers all of "from".
func refLANAllows(d *Doc, t Test) bool {
	from, _, _ := d.lanSource(t.From, true)
	var allowed []netip.Prefix
	for _, r := range d.Rules {
		if !(r.AllPorts || slices.Contains(r.Ports, t.Port)) || !(slices.Contains(r.Dst, "*") || slices.Contains(r.Dst, t.To)) {
			continue
		}
		for _, s := range r.Src {
			if p, ok, err := d.lanSource(s, false); ok && err == nil {
				allowed = append(allowed, p)
			}
		}
	}
	return policy.Covers(allowed, from)
}

func checkAgainst(t *testing.T, d *Doc, ref func(*Doc, Test) bool) {
	t.Helper()
	b, _ := json.Marshal(d)
	if _, ps := Parse(b); len(ps) > 0 {
		t.Fatalf("random doc invalid: %+v\n%s", ps, b)
	}
	for i, res := range RunTests(d, 1) {
		want := Deny
		if ref(d, d.Tests[i]) {
			want = Allow
		}
		if res.Got != want {
			t.Fatalf("test %+v: got %s want %s\n%s", d.Tests[i], res.Got, want, b)
		}
	}
}

// RunTests == Compute on random documents with LAN sources (through a
// synthetic router with lan_ingress) and with IPv6 destinations (through a
// synthetic IPv6 router).
func TestACL6_RunTestsMatchReference(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	lanSrcs := []string{"host:p", "host:lan", "10.20.0.0/24", "10.20.0.0/25", "10.20.0.7/32", "10.30.0.0/16", "tag:x", "*"}
	nodeDsts := []string{"*", "tag:x", "tag:y", "node:n"}
	froms := []string{"host:p", "host:lan", "10.20.0.7", "10.20.0.200", "10.20.0.0/24", "10.20.0.0/25", "10.30.1.1", "10.40.0.1", "10.20.0.0/23"}
	for range 500 {
		d := &Doc{Hosts: map[string]string{"host:p": "10.20.0.7/32", "host:lan": "10.20.0.0/24"}}
		for i := range 1 + r.IntN(4) {
			rule := Rule{ID: fmt.Sprintf("r%d", i)}
			for range 1 + r.IntN(3) {
				rule.Src = append(rule.Src, lanSrcs[r.IntN(len(lanSrcs))])
			}
			for range 1 + r.IntN(2) {
				rule.Dst = append(rule.Dst, nodeDsts[r.IntN(len(nodeDsts))])
			}
			if r.IntN(3) == 0 {
				rule.AllPorts = true
			} else {
				rule.Ports = []int{1 + r.IntN(2)}
			}
			d.Rules = append(d.Rules, rule)
		}
		for range 10 {
			d.Tests = append(d.Tests, Test{From: froms[r.IntN(len(froms))], To: nodeDsts[1+r.IntN(len(nodeDsts)-1)], Port: 1 + r.IntN(3), Expect: Allow})
		}
		checkAgainst(t, d, refLANAllows)
	}
	// IPv6 destinations, with the M5 reference (family-agnostic).
	dsts := []string{"host:v6", "fd00::/16", "fd00:1::/32", "fd00:1:2::/48", "2001:db8::/32", "autogroup:internet", "10.1.0.0/16", "tag:x"}
	tos := []string{"host:v6", "fd00:1:2::3", "fd00:1:2::/48", "fd00:1::/32", "fd00::/16", "fd00:9::1", "2001:db8::1", "10.1.2.3", "autogroup:internet"}
	srcs := []string{"*", "tag:x", "tag:y", "node:n"}
	for range 500 {
		d := &Doc{Hosts: map[string]string{"host:v6": "fd00:1:2::/64"}}
		for i := range 1 + r.IntN(4) {
			rule := Rule{ID: fmt.Sprintf("r%d", i), Src: []string{srcs[r.IntN(len(srcs))]}}
			for range 1 + r.IntN(3) {
				rule.Dst = append(rule.Dst, dsts[r.IntN(len(dsts))])
			}
			rule.Ports = []int{1 + r.IntN(2)}
			d.Rules = append(d.Rules, rule)
		}
		for range 10 {
			d.Tests = append(d.Tests, Test{From: srcs[r.IntN(len(srcs))], To: tos[r.IntN(len(tos))], Port: 1 + r.IntN(3), Expect: Allow})
		}
		checkAgainst(t, d, refRouteAllows)
	}
}

func TestACL6_RunTestsLAN(t *testing.T) {
	d, ps := Parse([]byte(`{"hosts": {"host:printer": "10.20.0.7/32"},
	  "rules": [{"src": ["host:printer"], "dst": ["tag:syslog"], "ports": [514]}, {"src": ["*"], "dst": ["tag:db"], "ports": [22]}],
	  "tests": [{"from": "host:printer", "to": "tag:syslog", "port": 514, "expect": "allow"},
	            {"from": "10.20.0.7", "to": "tag:syslog", "port": 22, "expect": "deny"},
	            {"from": "10.20.0.8", "to": "tag:syslog", "port": 514, "expect": "deny"},
	            {"from": "10.20.0.0/24", "to": "tag:syslog", "port": 514, "expect": "deny"},
	            {"from": "10.20.0.7", "to": "tag:db", "port": 22, "expect": "deny"},
	            {"from": "tag:a", "to": "tag:db", "port": 22, "expect": "allow"}]}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	for _, r := range RunTests(d, 1) {
		if !r.Passed {
			t.Errorf("test %d %+v: got %s", r.Index, d.Tests[r.Index], r.Got)
		}
	}
}
