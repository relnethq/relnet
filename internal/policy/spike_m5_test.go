package policy_test

// M5 F0 spike SP11: what do subnet routes cost?
// 1000 nodes, an ACL of 1000 rules (800 tag→tag compiled by acl.Compile,
// 200 tag→CIDR), 50 routers × 200 approved prefixes (+ an overlapping /16
// on every 5th router, so "most specific wins" matters). Compute does not
// know routes yet (stream R, R2): the route part is a PROTOTYPE here, run
// after Compute for each self:
//   - index the approved prefixes once per input: map[prefix]router by
//     length (containment D ⊆ R: ≤ 33 lookups) and a slice sorted by
//     address (R ⊆ D: binary search of the range);
//   - for each self: CIDR rules whose src tag it has (index by tag) → for
//     each Dst, the most specific approved prefix that contains it plus
//     every approved prefix inside it, grouped by router;
//   - the routers' side (Rule{Src: client, Dst}) is the inverse, gathered
//     in the same loop.
// Target: < 200 ms of CPU to recompute every map of the network after a
// change (M4 objective).

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/policy"
)

var sp11Now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

const (
	sp11Nodes   = 1000
	sp11Routers = 50
	sp11PerRtr  = 200
	sp11Tags    = 500 // sparse, like a real ACL (50 = dense)
)

type sp11Route struct {
	p      netip.Prefix
	router int // node index
}

type sp11CIDRRule struct {
	srcTag string
	dst    []netip.Prefix
	ports  []int
}

type sp11Input struct {
	nodes  []policy.Node
	grants []policy.Grant
	routes []sp11Route
	cidr   []sp11CIDRRule
}

func sp11Build(tags int) sp11Input {
	var in sp11Input
	for i := range sp11Nodes {
		n := policy.Node{
			ID: fmt.Sprintf("node_%d", i), Name: fmt.Sprintf("n%d", i),
			IP:   netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}),
			Tags: []string{fmt.Sprintf("tag:t%d", i%tags), fmt.Sprintf("tag:t%d", (i/tags+i)%tags)},
		}
		if i < sp11Routers {
			n.Tags = append(n.Tags, "tag:router")
		}
		in.nodes = append(in.nodes, n)
	}
	// 50 routers × 200 /24 (10.<r>.<j>.0/24, then 10.<r+64>...), and every
	// 5th router a /16 that overlaps the next router's /24s.
	for r := range sp11Routers {
		for j := range sp11PerRtr {
			in.routes = append(in.routes, sp11Route{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(j), 0}), 24), r})
		}
		if r%5 == 0 && r+1 < sp11Routers {
			in.routes = append(in.routes, sp11Route{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r + 1), 0, 0}), 16), r})
		}
	}
	// ACL: 800 tag→tag rules through the real acl package.
	d := acl.Doc{}
	for i := range 800 {
		d.Rules = append(d.Rules, acl.Rule{
			ID:  fmt.Sprintf("r%d", i),
			Src: []string{fmt.Sprintf("tag:t%d", i%tags)}, Dst: []string{fmt.Sprintf("tag:t%d", (i*7+3)%tags)},
			Ports: []int{1000 + i},
		})
	}
	b, _ := json.Marshal(d)
	doc, probs := acl.Parse(b)
	if len(probs) > 0 {
		panic(fmt.Sprint(probs))
	}
	in.grants = acl.Compile(doc, 1)
	// 200 tag→CIDR rules: a /32, a /24 or a /20 (spanning 16 /24s).
	for i := range 200 {
		r := i % sp11Routers
		var dst netip.Prefix
		switch i % 3 {
		case 0:
			dst = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(i % 200), 5}), 32)
		case 1:
			dst = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(i % 200), 0}), 24)
		default:
			dst = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r), byte(i % 12 * 16), 0}), 20)
		}
		in.cidr = append(in.cidr, sp11CIDRRule{srcTag: fmt.Sprintf("tag:t%d", (i*13)%tags), dst: []netip.Prefix{dst}, ports: []int{5432}})
	}
	return in
}

// sp11Index is built once per input (cached like the M4 grant index).
type sp11Index struct {
	byLen  [33]map[netip.Prefix]int // approved prefix → router, by length
	sorted []sp11Route              // by address, then length
	byTag  map[string][]int         // src tag → CIDR rule indexes
}

func sp11NewIndex(in sp11Input) *sp11Index {
	x := &sp11Index{byTag: map[string][]int{}}
	for _, r := range in.routes {
		if x.byLen[r.p.Bits()] == nil {
			x.byLen[r.p.Bits()] = map[netip.Prefix]int{}
		}
		x.byLen[r.p.Bits()][r.p] = r.router
	}
	x.sorted = slices.Clone(in.routes)
	slices.SortFunc(x.sorted, func(a, b sp11Route) int {
		if c := a.p.Addr().Compare(b.p.Addr()); c != 0 {
			return c
		}
		return a.p.Bits() - b.p.Bits()
	})
	for i, r := range in.cidr {
		x.byTag[r.srcTag] = append(x.byTag[r.srcTag], i)
	}
	return x
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		a[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(a)
}

// routesFor returns, for self, router → prefixes it reaches through it
// (intersection of its CIDR rules and the approved routes, most specific
// approved prefix wins) and appends the routers' inbound rules to rin.
func (x *sp11Index) routesFor(in sp11Input, self int, rin map[int][]policy.Rule) map[int][]netip.Prefix {
	out := map[int][]netip.Prefix{}
	seen := map[int]bool{}
	for _, tag := range in.nodes[self].Tags {
		for _, ri := range x.byTag[tag] {
			if seen[ri] {
				continue
			}
			seen[ri] = true
			for _, d := range in.cidr[ri].dst {
				// D ⊆ R: most specific containing approved prefix.
				for bits := d.Bits(); bits >= 0; bits-- {
					m := x.byLen[bits]
					if m == nil {
						continue
					}
					if r, ok := m[netip.PrefixFrom(d.Addr(), bits).Masked()]; ok {
						out[r] = append(out[r], d)
						break
					}
				}
				// R ⊊ D: every approved prefix inside D.
				lo, hi := d.Masked().Addr(), lastAddr(d)
				i := sort.Search(len(x.sorted), func(i int) bool { return x.sorted[i].p.Addr().Compare(lo) >= 0 })
				for ; i < len(x.sorted) && x.sorted[i].p.Addr().Compare(hi) <= 0; i++ {
					if r := x.sorted[i]; r.p.Bits() > d.Bits() {
						out[r.router] = append(out[r.router], r.p)
					}
				}
			}
		}
	}
	for r, ps := range out {
		slices.SortFunc(ps, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		out[r] = slices.Compact(ps)
		for _, p := range out[r] {
			_ = p
			rin[r] = append(rin[r], policy.Rule{Ports: []int{5432}, Source: policy.SourceACL})
		}
	}
	return out
}

// sp11All recomputes every map (Compute + routes) from one input.
func sp11All(in sp11Input) (peerRoutes int) {
	x := sp11NewIndex(in)
	rin := map[int][]policy.Rule{}
	for i, self := range in.nodes {
		policy.Compute(policy.Grants, self, in.nodes, in.grants, sp11Now)
		for _, ps := range x.routesFor(in, i, rin) {
			peerRoutes += len(ps)
		}
	}
	return peerRoutes
}

func BenchmarkSP11OneMap(b *testing.B) {
	in := sp11Build(sp11Tags)
	x := sp11NewIndex(in)
	for b.Loop() {
		policy.Compute(policy.Grants, in.nodes[60], in.nodes, in.grants, sp11Now)
		x.routesFor(in, 60, map[int][]policy.Rule{})
	}
}

func BenchmarkSP11RoutesOnlyAll(b *testing.B) {
	in := sp11Build(sp11Tags)
	for b.Loop() {
		x := sp11NewIndex(in)
		rin := map[int][]policy.Rule{}
		for i := range in.nodes {
			x.routesFor(in, i, rin)
		}
	}
}

func BenchmarkSP11AllMapsSparse(b *testing.B) {
	in := sp11Build(sp11Tags)
	for b.Loop() {
		sp11All(in)
	}
}

func BenchmarkSP11AllMapsDense(b *testing.B) {
	in := sp11Build(50)
	for b.Loop() {
		sp11All(in)
	}
}

func TestSP11Shape(t *testing.T) {
	in := sp11Build(sp11Tags)
	t.Logf("%d nodes, %d grants, %d approved routes, %d CIDR rules; peer routes over all maps: %d",
		len(in.nodes), len(in.grants), len(in.routes), len(in.cidr), sp11All(in))
	// Most specific wins: 10.1.3.5/32 is inside router 0's 10.1.0.0/16 and
	// router 1's 10.1.3.0/24 → router 1.
	in.cidr = []sp11CIDRRule{{srcTag: in.nodes[100].Tags[0], dst: []netip.Prefix{netip.MustParsePrefix("10.1.3.5/32")}}}
	x := sp11NewIndex(in)
	got := x.routesFor(in, 100, map[int][]policy.Rule{})
	if len(got) != 1 || len(got[1]) != 1 {
		t.Fatalf("most specific: %v", got)
	}
}
