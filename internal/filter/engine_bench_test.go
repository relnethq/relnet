package filter

import (
	"net/netip"
	"testing"
)

// The router's paths of the engine (M7 sites, M5 routes), IPv4: the M8 gate
// is ≤ ×1.05 of M7 on these and on the two of engine_test.go.

func benchForward(b *testing.B, e *engine, syn, out, in []byte) {
	b.Helper()
	if !e.inbound(syn) {
		b.Fatal("not forwarded")
	}
	b.ReportAllocs()
	for b.Loop() {
		if !e.outbound(out) || !e.inbound(in) {
			b.Fatal("dropped")
		}
	}
}

func BenchmarkForwardRoute(b *testing.B) {
	e := newEngine(nil)
	dst := netip.MustParseAddr("10.2.0.5")
	if err := e.Set(self, []Rule{{Src: peerA, Dst: netip.MustParsePrefix("10.2.0.0/24"), Ports: []uint16{443}}}); err != nil {
		b.Fatal(err)
	}
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		b.Fatal(err)
	}
	benchForward(b, e, tcp(peerA, dst, 40000, 443, tcpSYN), tcp(dst, peerA, 443, 40000, tcpACK), tcp(peerA, dst, 40000, 443, tcpACK))
}

func BenchmarkForwardSite(b *testing.B) {
	e := newEngine(nil)
	src, dst := netip.MustParseAddr("10.1.0.7"), netip.MustParseAddr("10.2.0.5")
	if err := e.Set(self, nil); err != nil {
		b.Fatal(err)
	}
	if err := e.SetForward(ForwardConfig{On: true, Exit: true, Routes: allRoutes}); err != nil {
		b.Fatal(err)
	}
	e.setLAN(nil, &[]Rule{{Src: peerA, SrcPrefix: netip.MustParsePrefix("10.1.0.0/24"), Dst: netip.MustParsePrefix("10.2.0.0/24"), Ports: []uint16{443}}})
	benchForward(b, e, tcp(src, dst, 40000, 443, tcpSYN), tcp(dst, src, 443, 40000, tcpACK), tcp(src, dst, 40000, 443, tcpACK))
}
