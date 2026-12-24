package policy_test

// M6 SP10: what do IPv6, LAN → mesh
// rules (SrcLAN) and split DNS rights cost on top of M5.1's Compute? 1000
// dense nodes (50 tags, every node with an IPv6 mesh address), 50 routers
// (5 of them exits, IPv6 exits too) with 200 approved prefixes (100 IPv4 +
// 100 IPv6), each router offering LAN ingress on a /24 of its IPv4 LAN,
// and an ACL of 1000 rules compiled by acl.Compile: 800 tag→tag, 150
// tag→CIDR (30 of them to the DNS servers on :53, 30 to IPv6 prefixes), 20
// tag→autogroup:internet and 30 LAN → tag. Four split DNS upstreams.
//
// Since A2 the M6 side is the real thing: Compute + ComputeDNS (+
// DNSClients on routers) per map. The M5.1 side is M5.1's Compute frozen
// in m51_compute_test.go, on the same input and in the same process (it
// ignores what it does not know: IPv6 routes, LAN rules, DNS).
// Criterion (integration decision): the 1000 maps < 200 ms of CPU; one M6
// map ≤ 1.10 × one M5.1 map is the target (logged), the test fails only
// past 1.25.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"relnet/internal/acl"
	"relnet/internal/policy"
)

const (
	sp10Nodes   = 1000
	sp10Routers = 50
	sp10Exits   = 5
	sp10Tags    = 50 // dense
)

type sp10Input struct {
	nodes   []policy.Node
	grants  []policy.Grant
	routers []policy.Node
	up      []policy.DNSUpstream
}

func sp10Build() sp10Input {
	var in sp10Input
	ula := netip.MustParsePrefix("fd8a:1b2c:3d4e:7::/64").Addr().As16()
	for i := range sp10Nodes {
		ip := netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)})
		n := policy.Node{
			ID: fmt.Sprintf("node_%d", i), Name: fmt.Sprintf("n%d", i), IP: ip,
			// policy.Node tags go without "tag:" (the ACL selectors carry it).
			Tags: []string{fmt.Sprintf("t%d", i%sp10Tags), fmt.Sprintf("t%d", (i/sp10Tags+i)%sp10Tags)},
		}
		a, b := ula, ip.As4()
		copy(a[12:], b[:])
		n.IP6 = netip.AddrFrom16(a)
		if i < sp10Routers {
			n.Tags = append(n.Tags, "router")
			// 4 prefixes each = 200: 10.<i>.0.0/18 ×2 and fd00:<i>:<j>::/48 ×2.
			for j := range 2 {
				n.Routes = append(n.Routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), byte(j * 64), 0}), 18))
			}
			for j := range 2 {
				n.Routes = append(n.Routes, netip.MustParsePrefix(fmt.Sprintf("fd00:%x:%x::/48", i, j)))
			}
			n.LANIngress = []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 24)}
			n.ExitNode = i < sp10Exits
			n.ExitNodeV6, n.DNSForwarder = n.ExitNode, n.ExitNode
			in.routers = append(in.routers, n)
		}
		in.nodes = append(in.nodes, n)
	}
	var servers []netip.Addr
	for s := range 4 {
		srv := netip.AddrFrom4([4]byte{10, byte(s * 7), 0, 53})
		servers = append(servers, srv)
		in.up = append(in.up, policy.DNSUpstream{Domain: fmt.Sprintf("corp%d.example.com", s), Servers: []netip.Addr{srv}})
	}
	d := acl.Doc{}
	for i := range 800 {
		d.Rules = append(d.Rules, acl.Rule{ID: fmt.Sprintf("r%d", i),
			Src: []string{fmt.Sprintf("tag:t%d", i%sp10Tags)}, Dst: []string{fmt.Sprintf("tag:t%d", (i*7+3)%sp10Tags)},
			Ports: []int{1000 + i}})
	}
	for i := range 150 {
		r := i % sp10Routers
		dst := fmt.Sprintf("10.%d.%d.0/24", r, i%128)
		ports := []int{5432}
		switch {
		case i < 30: // DNS: tag → server:53
			dst = servers[i%4].String() + "/32"
			ports = []int{53}
		case i < 60: // IPv6
			dst = fmt.Sprintf("fd00:%x:%x:%x::/64", r, i%2, i)
		}
		d.Rules = append(d.Rules, acl.Rule{ID: fmt.Sprintf("c%d", i),
			Src: []string{fmt.Sprintf("tag:t%d", (i*13)%sp10Tags)}, Dst: []string{dst}, Ports: ports})
	}
	for i := range 20 {
		d.Rules = append(d.Rules, acl.Rule{ID: fmt.Sprintf("i%d", i),
			Src: []string{fmt.Sprintf("tag:t%d", (i*3)%sp10Tags)}, Dst: []string{"autogroup:internet"}, AllPorts: true})
	}
	for i := range 30 { // LAN → mesh
		r := i % sp10Routers
		d.Rules = append(d.Rules, acl.Rule{ID: fmt.Sprintf("l%d", i),
			Src: []string{fmt.Sprintf("10.%d.0.%d/32", r, i)}, Dst: []string{fmt.Sprintf("tag:t%d", (i*11)%sp10Tags)}, Ports: []int{514}})
	}
	b, _ := json.Marshal(d)
	doc, probs := acl.Parse(b)
	if len(probs) > 0 {
		panic(fmt.Sprint(probs))
	}
	in.grants = acl.Compile(doc, 1)
	return in
}

var sp10Now = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

// sp10Map computes one map: M6 (Compute + the DNS rights) or M5.1. It
// returns how many things it produced (so nothing is optimized away).
func sp10Map(in *sp10Input, self int, m6 bool) (n int) {
	if !m6 {
		vs, _ := policy.M51Compute(policy.Grants, in.nodes[self], in.nodes, in.grants, sp10Now)
		return len(vs)
	}
	vs, _ := policy.Compute(policy.Grants, in.nodes[self], in.nodes, in.grants, sp10Now)
	fw, sv := policy.ComputeDNS(in.nodes[self], vs, in.up, in.routers)
	n = len(vs) + len(fw) + len(sv)
	if len(in.nodes[self].Routes) > 0 {
		n += len(policy.DNSClients(in.nodes[self], vs, in.up, in.routers))
	}
	return n
}

func sp10All(in *sp10Input, m6 bool) (items int) {
	for i := range in.nodes {
		items += sp10Map(in, i, m6)
	}
	return items
}

// TestSpikeSP10Cost is SP10's criterion: on the same
// dense input, measured in the same process, one M6 map costs at most
// 1.10 × one M5.1 map (target since the integration: logged, fails only
// past 1.25), and recomputing the 1000 maps takes < 200 ms (gate, enforced
// only with RELNET_SPIKE_GATE=1 since M7). Under -race all timing is (the
// instrumentation distorts it). M5.1 and M6 are measured interleaved and the
// best of several rounds of each is compared.
func TestSpikeSP10Cost(t *testing.T) {
	in := sp10Build()
	if sp10All(&in, true) == 0 {
		t.Fatal("no peer in any map: the input selects nothing")
	}
	// What M6 adds is really there.
	var lan, v6, exit6, dns int
	for i := range in.nodes {
		vs, _ := policy.Compute(policy.Grants, in.nodes[i], in.nodes, in.grants, sp10Now)
		for _, v := range vs {
			for _, r := range v.Out {
				lan += len(r.SrcLAN)
				for _, p := range r.Dst {
					if p.Addr().Is6() {
						v6++
					}
				}
			}
			if v.ExitNodeV6 {
				exit6++
			}
		}
		fw, _ := policy.ComputeDNS(in.nodes[i], vs, in.up, in.routers)
		dns += len(fw)
	}
	if lan == 0 || v6 == 0 || exit6 == 0 || dns == 0 {
		t.Fatalf("M6 content missing: src_lan %d, v6 dst %d, exit6 %d, dns forward %d", lan, v6, exit6, dns)
	}
	if raceEnabled {
		// The race detector's instrumentation changes what costs what
		// (and this took 15 min of a -race suite): timing only without it.
		t.Skip("SP10: timing skipped under -race")
	}
	allMaps := func(m6 bool) time.Duration {
		// A change in the network: the index is rebuilt once, then every
		// map is recomputed (what a bump costs).
		in.grants[0].Ports = []int{int(time.Now().UnixNano() % 60000)}
		runtime.GC()
		s := policy.CPUTime()
		sp10All(&in, m6)
		return policy.CPUTime() - s
	}
	// One map: process CPU time (user + system, GC included), not wall
	// time, so other processes on a busy machine do not count; many short
	// interleaved rounds, best of each.
	const n = 300
	oneMap := func(m6 bool) time.Duration {
		runtime.GC()
		s := policy.CPUTime()
		for i := range n {
			sp10Map(&in, 60+i%900, m6)
		}
		return (policy.CPUTime() - s) / n
	}
	const rounds = 7
	baseAll, m6All, base, m6 := time.Hour, time.Hour, time.Hour, time.Hour
	for range rounds {
		baseAll, m6All = min(baseAll, allMaps(false)), min(m6All, allMaps(true))
	}
	for range 3 * rounds {
		base, m6 = min(base, oneMap(false)), min(m6, oneMap(true))
	}
	ratio := float64(m6) / float64(base)
	t.Logf("SP10: %d nodes, %d grants; per all maps: src_lan %d, IPv6 dst %d, IPv6 exit offers %d, dns forward %d",
		len(in.nodes), len(in.grants), lan, v6, exit6, dns)
	t.Logf("SP10: all maps M5.1 %v, M6 %v; one map (cached index) M5.1 %v, M6 %v (×%.3f)",
		baseAll.Round(time.Millisecond), m6All.Round(time.Millisecond), base, m6, ratio)
	// Integration decision: ≤ 1.10 is the
	// target, logged; the test fails only past 1.25 (a real regression, not
	// this laptop's noise: 1.09–1.17 measured at integration).
	switch {
	case ratio > 1.25:
		t.Errorf("SP10: one M6 map %v > 1.25 × M5.1 %v (×%.3f)", m6, base, ratio)
	case ratio > 1.10:
		t.Logf("SP10: above the 1.10 target (×%.3f; gate 1.25)", ratio)
	}
	// The absolute bound depends on which cores the scheduler picks and on
	// what else runs (133–239 ms with the same code on the dev Mac): enforced only on request, like SP8 and the §6 benchmark
	// gate, so it does not add a flake to go test ./....
	if raceEnabled || testing.Short() || os.Getenv("RELNET_SPIKE_GATE") != "1" {
		t.Log("SP10: absolute bound not enforced (set RELNET_SPIKE_GATE=1; never under -race or -short)")
		return
	}
	if m6All > 200*time.Millisecond {
		t.Errorf("SP10: %v ≥ 200 ms for every map", m6All)
	}
}

func BenchmarkSP10AllMapsM6(b *testing.B) {
	in := sp10Build()
	for b.Loop() {
		in.grants[0].Ports = []int{int(time.Now().UnixNano() % 60000)}
		sp10All(&in, true)
	}
}

func BenchmarkSP10AllMapsM51(b *testing.B) {
	in := sp10Build()
	for b.Loop() {
		in.grants[0].Ports = []int{int(time.Now().UnixNano() % 60000)}
		sp10All(&in, false)
	}
}

func BenchmarkSP10OneMapM6(b *testing.B) {
	in := sp10Build()
	for b.Loop() {
		sp10Map(&in, 60, true)
	}
}

func BenchmarkSP10OneMapM51(b *testing.B) {
	in := sp10Build()
	for b.Loop() {
		sp10Map(&in, 60, false)
	}
}
