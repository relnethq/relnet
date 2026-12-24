package policy

// M4 F0 spike SP6: what does an ACL cost? An ACL
// compiles to permanent grants evaluated by Compute, so the cost is Compute
// with ~1000 nodes and ~1000 grants. acl.Compile's output is modelled here
// by tag→tag grants (the common shape) with a single port. Budget at F0:
// < 50 ms per map; later tightened to < 200 ms of CPU to apply an ACL
// change to a whole large network.

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// spikeNet: n nodes over `tags` tags (2 tags each), g grants tag:i →
// tag:j. With 50 tags it is dense (each map ~1500 rules); with 500 it is
// closer to a real ACL (each map ~12 rules).
func spikeNet(n, g int) ([]Node, []Grant) { return spikeNetTags(n, g, 50) }

func spikeNetTags(n, g, tags int) ([]Node, []Grant) {
	nodes := make([]Node, n)
	for i := range nodes {
		nodes[i] = Node{
			ID: fmt.Sprintf("node_%d", i), Name: fmt.Sprintf("n%d", i),
			IP:   netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}),
			Tags: []string{fmt.Sprintf("t%d", i%tags), fmt.Sprintf("t%d", (i/tags+i)%tags)},
		}
	}
	grants := make([]Grant, g)
	for i := range grants {
		grants[i] = Grant{
			ID: fmt.Sprintf("v1:r%d", i), Subject: fmt.Sprintf("tag:t%d", i%tags), Target: fmt.Sprintf("tag:t%d", (i*7+3)%tags),
			Ports: []int{1000 + i}, ExpiresAt: now.Add(time.Hour), Active: true, Source: SourceACL, Permanent: true,
		}
	}
	return nodes, grants
}

// BenchmarkSpikeSP6Compute is one node's network map (one Compute call).
func BenchmarkSpikeSP6Compute(b *testing.B) {
	nodes, grants := spikeNet(1000, 1000)
	for b.Loop() {
		Compute(Grants, nodes[0], nodes, grants, now)
	}
}

// BenchmarkSpikeSP6AllNodes is every node's network map (a bump with 1000
// connected agents).
func BenchmarkSpikeSP6AllNodes(b *testing.B) {
	nodes, grants := spikeNet(1000, 1000)
	for b.Loop() {
		for _, self := range nodes {
			Compute(Grants, self, nodes, grants, now)
		}
	}
}

// BenchmarkSpikeSP6AllNodesSparse is BenchmarkSpikeSP6AllNodes with 500
// tags (each map ~12 rules instead of ~1500).
func BenchmarkSpikeSP6AllNodesSparse(b *testing.B) {
	nodes, grants := spikeNetTags(1000, 1000, 500)
	for b.Loop() {
		for _, self := range nodes {
			Compute(Grants, self, nodes, grants, now)
		}
	}
}

func BenchmarkSpikeSP6ComputeSparse(b *testing.B) {
	nodes, grants := spikeNetTags(1000, 1000, 500)
	for b.Loop() {
		Compute(Grants, nodes[0], nodes, grants, now)
	}
}

// TestSpikeSP6Shape checks the benchmark's networks are what the comments
// say (rules per map).
func TestSpikeSP6Shape(t *testing.T) {
	for _, tc := range []struct{ tags, min, max int }{{50, 1000, 10000}, {500, 5, 400}} {
		nodes, grants := spikeNetTags(1000, 1000, tc.tags)
		views, _ := Compute(Grants, nodes[0], nodes, grants, now)
		rules := 0
		for _, v := range views {
			rules += len(v.In) + len(v.Out)
		}
		t.Logf("%d tags: %d peers, %d rules in node 0's map", tc.tags, len(views), rules)
		if rules < tc.min || rules > tc.max {
			t.Fatalf("%d tags: %d rules, want %d..%d", tc.tags, rules, tc.min, tc.max)
		}
	}
}

// Results (Apple M4, go1.27). At F0: one map 2.9 ms dense / 0.11 ms
// sparse; every map of the network 1.9 s dense / 0.19 s sparse (CPU,
// sequential): the per-map gate (< 50 ms) passed, the full recompute did
// not. Stream A then made Compute index the grants by selector once per
// input (cached by content), so a bump costs O(nodes + grants + output)
// per map. At integration (2026-12-06, machine mostly idle):
// BenchmarkSpikeSP6AllNodes 56 ms dense / 18 ms sparse;
// BenchmarkACLChangeDense (a new ACL version and every map, each from its
// own copy of the input, as the control server reads it) 119 ms of CPU,
// sparse 19 ms; the control server builds the 1000 maps from one cached
// input (sharedPolicyInput, TestACLApplyCostDense).
