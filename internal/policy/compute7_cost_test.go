package policy_test

import (
	"os"
	"runtime"
	"testing"
	"time"

	"relnet/internal/policy"
)

// M7 A2 cost: SP8's input (SP10 of M6 + 200 site
// grants) with every node understanding lan_src and a third of the routers
// keeping the source, through the real Compute: the site rules, KeepSrc,
// ReturnRoutes and SiteRoutes are all produced. The 1000 maps < 200 ms of
// CPU is enforced with RELNET_SPIKE_GATE=1 (same reason as SP8: the dev
// Mac gives 145 or 232 ms for the same run depending on the cores).

func siteCostInput() sp8Input {
	in := sp8Build()
	for i := range in.nodes {
		in.nodes[i].LANSrc = true
		if i < sp10Routers {
			snat := in.snat[i]
			in.nodes[i].SNATRoutes = &snat
		}
	}
	return in
}

func TestSITE_ComputeCost(t *testing.T) {
	in := siteCostInput()
	var outs, ins, keep, ret, site int
	for i := range sp10Routers {
		vs, _ := policy.Compute(policy.Grants, in.nodes[i], in.nodes, in.grants, sp10Now)
		for _, v := range vs {
			for _, r := range v.Out {
				if len(r.SrcLAN) > 0 && len(r.Dst) > 0 {
					outs++
					if r.KeepSrc {
						keep++
					}
				}
			}
			for _, r := range v.In {
				if len(r.SrcLAN) > 0 && len(r.Dst) > 0 {
					ins++
				}
			}
			ret += len(v.ReturnRoutes)
			site += len(v.SiteRoutes)
		}
	}
	// Every site grant is served (sp8Index resolves all 200).
	if outs != sp8SiteRules || keep == 0 || ins != keep || ret == 0 || site == 0 {
		t.Fatalf("site output: out %d, in(src_lan) %d, keep %d, return %d, site %d", outs, ins, keep, ret, site)
	}
	if raceEnabled {
		t.Skip("timing skipped under -race")
	}
	all := func(grants []policy.Grant) time.Duration {
		grants[0].Ports = []int{int(time.Now().UnixNano() % 60000)} // index rebuilt
		runtime.GC()
		s := policy.CPUTime()
		for i := range in.nodes {
			policy.Compute(policy.Grants, in.nodes[i], in.nodes, grants, sp10Now)
		}
		return policy.CPUTime() - s
	}
	m6 := in.grants[:len(in.grants)-len(in.site)]
	best, bestM6 := time.Hour, time.Hour
	for range 5 {
		best, bestM6 = min(best, all(in.grants)), min(bestM6, all(m6))
	}
	t.Logf("1000 maps: with 200 site grants %v, without %v (×%.3f)", best.Round(time.Millisecond), bestM6.Round(time.Millisecond),
		float64(best)/float64(bestM6))
	if testing.Short() || os.Getenv("RELNET_SPIKE_GATE") != "1" {
		t.Log("absolute bound not enforced (set RELNET_SPIKE_GATE=1)")
		return
	}
	if best > 200*time.Millisecond {
		t.Errorf("%v ≥ 200 ms for every map", best)
	}
}

func BenchmarkSITE_ComputeRouter(b *testing.B) {
	in := siteCostInput()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		policy.Compute(policy.Grants, in.nodes[i%sp10Routers], in.nodes, in.grants, sp10Now)
	}
}
