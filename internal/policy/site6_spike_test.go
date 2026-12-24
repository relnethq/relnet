package policy_test

// M8 A2 cost: what site6
// (site-to-site with IPv6 LANs), keep6 (real IPv6 LAN source, LAN6 → mesh),
// 4via6 and "different sites are not high availability" cost in the real
// Compute. SP9 measured a prototype; this is its input through the code
// that ships.
//
// M7 side: TestSITE_ComputeCost's input (1000 dense nodes, 50 routers, 200
// prefixes, 1000 ACL rules; + 200 v4 site grants, every node with lan_src,
// a third of the routers masquerading).
//
// M8 side: the same input, every node with lan_src6, via6 and IPv6, plus 20
// sites. Site s (1..20) has primary router s-1 (HA inside a site is the
// control's election: only the primary has the prefix) with
//   - an ULA-only LAN fd10:<s>::/64 in Routes and LANIngress,
//   - the same IPv4 LAN 192.168.1.0/24 in every site, in SiteRoutes and
//     (what H18 is about) also in Routes: Compute must find that nobody
//     serves it plain,
//
// and the ACL grows by
//   - 100 site6 grants lan:fd10:<s1>::<i>/128 → fd10:<s2>::/64 :443,
//   - 30 keep6 grants lan:fd10:<s>::8/128 → tag:t<k> :514 (LAN6 → mesh),
//   - 100 via grants tag:t<k> → 192.168.1.0/24@site:<s> :22,443,
//   - 10 plain grants tag:t<k> → 192.168.1.0/24 :80, which reach nobody.
//
// Gates: 1000 maps < 200 ms of CPU; one map against M7's
// input: any node ≤ ×1.10, a router ≤ ×1.35, a 4via6 router ≤ ×1.60.
// Enforced only with RELNET_SPIKE_GATE=1, on an idle machine; logged
// otherwise.

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"relnet/internal/policy"
)

const (
	sp9Sites      = 20
	sp9Site6Rules = 100
	sp9Keep6Rules = 30
	sp9ViaRules   = 100
	sp9PlainRules = 10
)

var sp9LAN4 = netip.MustParsePrefix("192.168.1.0/24")

func sp9LAN6(s int) netip.Prefix { return netip.MustParsePrefix(fmt.Sprintf("fd10:%x::/64", s)) }

func sp9Host6(s, h int) netip.Prefix {
	return netip.MustParsePrefix(fmt.Sprintf("fd10:%x::%x/128", s, h))
}

type sp9Input struct {
	m7Nodes, m8Nodes   []policy.Node
	m7Grants, m8Grants []policy.Grant
}

func sp9Build() sp9Input {
	m7 := siteCostInput()
	in := sp9Input{m7Nodes: m7.nodes, m7Grants: m7.grants}
	in.m8Nodes = make([]policy.Node, len(m7.nodes))
	for i, n := range m7.nodes {
		n.Routes, n.LANIngress = slices.Clone(n.Routes), slices.Clone(n.LANIngress)
		n.LANSrc6, n.Via6 = true, true
		n.IP6 = netip.MustParseAddr(fmt.Sprintf("fd8a:1b2c:3d4e:1::%x", i+1))
		if i < sp9Sites {
			s := i + 1
			n.Site, n.SiteRoutes = uint32(s), []netip.Prefix{sp9LAN4}
			n.Routes = append(n.Routes, sp9LAN6(s), sp9LAN4)
			n.LANIngress = append(n.LANIngress, sp9LAN6(s))
		}
		in.m8Nodes[i] = n
	}
	g := slices.Clone(m7.grants)
	acl := func(id string) policy.Grant {
		return policy.Grant{ID: id, Active: true, Permanent: true, Source: policy.SourceACL}
	}
	for i := range sp9Site6Rules {
		s1 := i%sp9Sites + 1
		s2 := (i*7+3)%sp9Sites + 1
		if s2 == s1 {
			s2 = s2%sp9Sites + 1
		}
		r := acl(fmt.Sprintf("v1:s6_%d", i))
		r.Subject, r.Dst, r.Ports = policy.LANSubject(sp9Host6(s1, 0x100+i)), []netip.Prefix{sp9LAN6(s2)}, []int{443}
		g = append(g, r)
	}
	for i := range sp9Keep6Rules {
		r := acl(fmt.Sprintf("v1:k6_%d", i))
		r.Subject, r.Target, r.Ports = policy.LANSubject(sp9Host6(i%sp9Sites+1, 8)), fmt.Sprintf("tag:t%d", (i*11)%sp10Tags), []int{514}
		g = append(g, r)
	}
	for i := range sp9ViaRules {
		r := acl(fmt.Sprintf("v1:via_%d", i))
		r.Subject = fmt.Sprintf("tag:t%d", (i*17)%sp10Tags)
		r.DstSite, r.Ports = []policy.SitePrefix{{Site: uint32(i%sp9Sites + 1), Prefix: sp9LAN4}}, []int{22, 443}
		g = append(g, r)
	}
	for i := range sp9PlainRules {
		r := acl(fmt.Sprintf("v1:plain_%d", i))
		r.Subject, r.Dst, r.Ports = fmt.Sprintf("tag:t%d", (i*13)%sp10Tags), []netip.Prefix{sp9LAN4}, []int{80}
		g = append(g, r)
	}
	in.m8Grants = g
	return in
}

type sp9Out struct {
	site6Out, site6Keep, site6In, ret6, siteRoutes6 int // routers' maps
	keep6In, via, viaIn, viaRoutes, plain           int // targets' and clients' maps
}

func sp9Count(nodes []policy.Node, grants []policy.Grant) (o sp9Out) {
	is6 := func(ps []netip.Prefix) bool { return len(ps) > 0 && ps[0].Addr().Is6() }
	for i := range nodes {
		vs, _ := policy.Compute(policy.Grants, nodes[i], nodes, grants, sp10Now)
		for _, v := range vs {
			for _, r := range v.Out {
				if is6(r.SrcLAN) && is6(r.Dst) {
					o.site6Out++
					if r.KeepSrc {
						o.site6Keep++
					}
				}
				if len(r.DstSite) > 0 {
					o.via++
				}
				if slices.Contains(r.Dst, sp9LAN4) {
					o.plain++
				}
			}
			for _, r := range v.In {
				switch {
				case len(r.DstSite) > 0:
					o.viaIn++
				case is6(r.Dst) && len(r.Ports) == 1 && r.Ports[0] == 443:
					o.site6In++
				case is6(r.SrcLAN) && len(r.Dst) == 0:
					o.keep6In++
				}
			}
			for _, p := range v.ReturnRoutes {
				if p.Addr().Is6() {
					o.ret6++
				}
			}
			for _, p := range v.SiteRoutes {
				if p.Addr().Is6() {
					o.siteRoutes6++
				}
			}
			o.viaRoutes += len(v.ViaRoutes)
		}
	}
	return o
}

// sp9Size counts what nodes[lo:hi]'s maps hold (rules, their prefixes and
// the view's prefixes): the per-map cost should follow it.
func sp9Size(nodes []policy.Node, grants []policy.Grant, lo, hi int) (n int) {
	for i := lo; i < hi; i++ {
		vs, _ := policy.Compute(policy.Grants, nodes[i], nodes, grants, sp10Now)
		for _, v := range vs {
			n += len(v.In) + len(v.Out) + len(v.Routes) + len(v.ReturnRoutes) + len(v.SiteRoutes) + len(v.ViaRoutes)
			for _, rs := range [][]policy.Rule{v.In, v.Out} {
				for _, r := range rs {
					n += len(r.SrcLAN) + len(r.Dst) + len(r.DstSite)
				}
			}
		}
	}
	return n
}

func TestSpikeSP9Site6Cost(t *testing.T) {
	in := sp9Build()

	var size7, size8 [3]int // all maps, routers, site routers
	got := sp9Count(in.m8Nodes, in.m8Grants)
	for k, hi := range [3]int{sp10Nodes, sp10Routers, sp9Sites} {
		size7[k] = sp9Size(in.m7Nodes, in.m7Grants, 0, hi)
		size8[k] = sp9Size(in.m8Nodes, in.m8Grants, 0, hi)
	}
	if got.site6Out != sp9Site6Rules || got.site6Keep == 0 || got.site6In == 0 || got.ret6 == 0 || got.siteRoutes6 == 0 ||
		got.keep6In == 0 || got.via == 0 || got.viaIn != got.via || got.viaRoutes == 0 || got.plain != 0 {
		t.Fatalf("M8 output: %+v", got)
	}
	t.Logf("SP9 output: site6 out %d (keep6 %d), site6 in %d, v6 return routes %d, v6 site routes %d, LAN6→mesh in %d, via out %d, via routes %d",
		got.site6Out, got.site6Keep, got.site6In, got.ret6, got.siteRoutes6, got.keep6In, got.via, got.viaRoutes)
	t.Logf("SP9 map size M8/M7: all ×%.3f, routers ×%.3f, site routers ×%.3f",
		float64(size8[0])/float64(size7[0]), float64(size8[1])/float64(size7[1]), float64(size8[2])/float64(size7[2]))
	if raceEnabled {
		t.Skip("SP9: timing skipped under -race")
	}

	// The two inputs, alternated in one process (best of N, CPU time).
	type side struct {
		nodes  []policy.Node
		grants []policy.Grant
	}
	sides := [2]side{{in.m7Nodes, in.m7Grants}, {in.m8Nodes, in.m8Grants}}
	stamp := 0
	all := func(s side) time.Duration {
		stamp++
		s.grants[0].Ports = []int{2000 + stamp} // index rebuilt
		runtime.GC()
		c := policy.CPUTime()
		for i := range s.nodes {
			policy.Compute(policy.Grants, s.nodes[i], s.nodes, s.grants, sp10Now)
		}
		return policy.CPUTime() - c
	}
	const n = 300
	one := func(s side, span int) time.Duration {
		policy.Compute(policy.Grants, s.nodes[0], s.nodes, s.grants, sp10Now) // index cached
		runtime.GC()
		c := policy.CPUTime()
		for i := range n {
			policy.Compute(policy.Grants, s.nodes[(i*37)%span], s.nodes, s.grants, sp10Now)
		}
		return (policy.CPUTime() - c) / n
	}
	const rounds = 7
	spans := [3]int{sp10Nodes, sp10Routers, sp9Sites} // any node, routers, site routers
	var allBest [2]time.Duration
	var oneBest [2][3]time.Duration // [side][span]
	for i := range sides {
		allBest[i] = time.Hour
		for k := range spans {
			oneBest[i][k] = time.Hour
		}
	}
	for range rounds {
		for i, s := range sides {
			allBest[i] = min(allBest[i], all(s))
		}
	}
	for range 3 * rounds {
		for k, span := range spans {
			for i, s := range sides {
				oneBest[i][k] = min(oneBest[i][k], one(s, span))
			}
		}
	}
	x := func(a, b time.Duration) float64 { return float64(a) / float64(b) }
	gate := !testing.Short() && os.Getenv("RELNET_SPIKE_GATE") == "1"
	check := func(ok bool, format string, a ...any) {
		t.Logf(format, a...)
		if !ok && gate {
			t.Errorf("above the gate: "+format, a...)
		}
	}
	t.Logf("SP9: %d nodes; grants M7 %d, M8 %d; %d sites", len(in.m8Nodes), len(in.m7Grants), len(in.m8Grants), sp9Sites)
	check(allBest[1] < 200*time.Millisecond, "SP9: 1000 maps (index rebuilt): M7 input %v | M8 %v (×%.3f), gate 200ms",
		allBest[0].Round(100*time.Microsecond), allBest[1].Round(100*time.Microsecond), x(allBest[1], allBest[0]))
	for k, g := range [3]struct {
		what string
		max  float64
	}{{"any node", 1.10}, {"router", 1.35}, {"4via6 router", 1.60}} {
		ratio := x(oneBest[1][k], oneBest[0][k])
		check(ratio <= g.max, "SP9: one map, %-12s: M7 input %v | M8 %v (×%.3f), gate ×%.2f", g.what, oneBest[0][k], oneBest[1][k], ratio, g.max)
	}
	if !gate {
		t.Log("SP9: gates not enforced (set RELNET_SPIKE_GATE=1)")
	}
}

func BenchmarkSP9_M7Map(b *testing.B)  { sp9Bench(b, false, sp10Nodes) }
func BenchmarkSP9_M8Map(b *testing.B)  { sp9Bench(b, true, sp10Nodes) }
func BenchmarkSP9_M7Site(b *testing.B) { sp9Bench(b, false, sp9Sites) }
func BenchmarkSP9_M8Site(b *testing.B) { sp9Bench(b, true, sp9Sites) }

func sp9Bench(b *testing.B, m8 bool, span int) {
	in := sp9Build()
	nodes, grants := in.m7Nodes, in.m7Grants
	if m8 {
		nodes, grants = in.m8Nodes, in.m8Grants
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		policy.Compute(policy.Grants, nodes[(i*37)%span], nodes, grants, sp10Now)
	}
}
