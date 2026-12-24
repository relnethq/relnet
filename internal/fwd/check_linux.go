package fwd

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"
)

var _ CheckReturnFunc = CheckReturn

// CheckReturn sends up to checkTries ICMP echo requests from the local
// address from (the router's mesh IP) to the LAN host to and reports
// whether one is answered back to this host. A raw ICMP socket bound to
// from: root (CAP_NET_RAW), like relnet up. ctx bounds the whole check.
func CheckReturn(ctx context.Context, from, to netip.Addr) (bool, error) {
	if !from.Is4() || !to.Is4() {
		return false, fmt.Errorf("fwd: return check: IPv4 only (%v → %v)", from, to)
	}
	c, err := net.ListenPacket("ip4:icmp", from.String())
	if err != nil {
		return false, fmt.Errorf("fwd: return check needs root (raw ICMP socket on %v): %w", from, err)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	id := uint16(rand.Uint32())
	buf := make([]byte, 1500)
	dst := &net.IPAddr{IP: net.IP(to.AsSlice())}
	for seq := uint16(1); seq <= checkTries; seq++ {
		if _, err := c.WriteTo(echoRequest(id, seq), dst); err != nil {
			return false, fmt.Errorf("fwd: return check: sending to %v: %w", to, err)
		}
		deadline := time.Now().Add(checkWait)
		_ = c.SetReadDeadline(deadline)
		for {
			n, peer, err := c.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				break // this try timed out
			}
			if a, ok := peer.(*net.IPAddr); ok && a.IP.Equal(dst.IP) && isEchoReply(buf[:n], id, seq) {
				return true, nil
			}
		}
	}
	return false, nil
}
