package netmon

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/route"
)

func rt(flags, index int, dst, mask, gw route.Addr) *route.RouteMessage {
	addrs := make([]route.Addr, syscall.RTAX_MAX)
	addrs[syscall.RTAX_DST], addrs[syscall.RTAX_NETMASK], addrs[syscall.RTAX_GATEWAY] = dst, mask, gw
	return &route.RouteMessage{Flags: flags, Index: index, Addrs: addrs}
}

// The exit node's 0/1 and the scoped defaults are not "the" default route.
func TestMAC_DefaultRoute(t *testing.T) {
	up := syscall.RTF_UP | syscall.RTF_GATEWAY
	zero, half := &route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{128}}
	gw := &route.Inet4Addr{IP: [4]byte{192, 168, 1, 1}}
	msgs := []route.Message{
		rt(up, 9, zero, half, nil),
		rt(up|syscall.RTF_IFSCOPE, 7, zero, nil, gw),
		rt(up, 4, zero, zero, gw),
	}
	none := func(int) bool { return false }
	if idx, g := defaultRoute(msgs, none); idx != 4 || g != "192.168.1.1" {
		t.Fatalf("got %d %q", idx, g)
	}
	if idx, _ := defaultRoute(msgs[:1], none); idx != 0 {
		t.Fatalf("no default: %d", idx)
	}
	// M6 close-out: with the exit on, the utun (9) is primary and the
	// physical interface (7) keeps a scoped default: that is the network.
	utunGW := &route.Inet4Addr{IP: [4]byte{100, 64, 0, 1}}
	primary := []route.Message{rt(up, 9, zero, zero, utunGW), rt(up|syscall.RTF_IFSCOPE, 7, zero, nil, gw)}
	if idx, g := defaultRoute(primary, func(i int) bool { return i == 9 }); idx != 7 || g != "192.168.1.1" {
		t.Fatalf("utun primary: got %d %q", idx, g)
	}
	if !interesting([]byte{0, 0, 5, syscall.RTM_ADD}) || interesting([]byte{0, 0, 5, syscall.RTM_GET}) || interesting([]byte{1}) {
		t.Fatal("interesting")
	}
}

// The real routing socket opens without root and Watch ends with ctx.
func TestMAC_WatchRealSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := Watch(ctx, func() {}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Watch: %v", err)
	}
	t.Logf("fingerprint now: %q", fingerprint())
}
