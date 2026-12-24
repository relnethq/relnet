package e2e

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// TestE8_ForwardedTTL: a router stack forwards IPv4 packets while other
// goroutines use gVisor's buffer pool, as every other stack of the test
// binary does. What leaves must carry the TTL that came in minus one. With
// a plain buffer.MakeWithData gVisor reads the TTL from a chunk it already
// gave back to the pool (see inboundPkt): a data race under -race, and a
// wrong TTL now and then without it.
func TestE8_ForwardedTTL(t *testing.T) {
	t.Parallel()
	s := m6Stack(t)
	in, out := channel.New(512, sp8MTU, ""), channel.New(512, sp8MTU, "")
	src, dst := netip.MustParseAddr("100.64.0.9"), netip.MustParseAddr("10.9.0.9")
	m6NIC(t, s, 1, "mesh", in, []netip.Addr{netip.MustParseAddr("100.64.0.1")}, meshV4)
	m6NIC(t, s, 2, "lan", out, []netip.Addr{netip.MustParseAddr("10.9.0.1")}, netip.MustParsePrefix("10.9.0.0/24"))
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatal(err)
	}

	p := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+32)
	ip := header.IPv4(p)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(p)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: sp8Addr(src), DstAddr: sp8Addr(dst)})
	ip.SetChecksum(^ip.CalculateChecksum())
	header.UDP(ip.Payload()).Encode(&header.UDPFields{SrcPort: 1000, DstPort: 2000, Length: uint16(len(p) - header.IPv4MinimumSize)})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for range 4 { // the rest of the process: buffers of the same size class
		wg.Go(func() {
			junk := make([]byte, len(p))
			for i := range junk {
				junk[i] = 0xee
			}
			for ctx.Err() == nil {
				buffer.NewViewWithData(junk).Release()
			}
		})
	}
	for i := range 3000 {
		inject(in, append([]byte(nil), p...))
		rctx, stop := context.WithTimeout(ctx, 10*time.Second)
		b := readPkt(rctx, out)
		stop()
		if b == nil {
			t.Fatalf("packet %d was not forwarded", i)
		}
		if got := header.IPv4(b).TTL(); got != 63 {
			t.Fatalf("packet %d left with TTL %d, want 63", i, got)
		}
	}
}
