package sockopt

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/net/route"
)

// M5 stream C (C4): the macOS Bypass. Binding with IP_BOUND_IF needs no
// root, so this runs on any Mac.

func rt(flags, index int, dst, mask route.Addr) *route.RouteMessage {
	addrs := make([]route.Addr, syscall.RTAX_MAX)
	addrs[syscall.RTAX_DST], addrs[syscall.RTAX_NETMASK] = dst, mask
	return &route.RouteMessage{Flags: flags, Index: index, Addrs: addrs}
}

func TestCL_PickDefault(t *testing.T) {
	up := syscall.RTF_UP | syscall.RTF_GATEWAY
	zero, half := &route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{128}}
	msgs := []route.Message{
		rt(up, 9, zero, half),                             // exit node's 0.0.0.0/1 via utun
		rt(up|syscall.RTF_IFSCOPE, 7, zero, nil),          // scoped default of another interface
		rt(0, 6, zero, nil),                               // down
		rt(up, 5, &route.Inet4Addr{IP: [4]byte{10}}, nil), // not a default
		rt(up, 4, zero, zero),                             // the default
	}
	none := func(int) bool { return false }
	if got := pickDefault(msgs, none); got != 4 {
		t.Fatalf("got %d", got)
	}
	if got := pickDefault(msgs[:4], none); got != 7 {
		t.Fatalf("only a scoped default: got %d", got)
	}
	if got := pickDefault(msgs[2:4], none); got != 0 {
		t.Fatalf("no default: got %d", got)
	}
	if got := pickDefault([]route.Message{rt(up, 3, zero, nil)}, none); got != 3 {
		t.Fatalf("default without mask: got %d", got)
	}
	// M6 close-out: the exit made utun 9 primary (unscoped default via
	// the utun); the physical interface 7 keeps a scoped default.
	utun := func(i int) bool { return i == 9 }
	primary := []route.Message{
		rt(up, 9, zero, zero),                                // unscoped default: the utun
		rt(syscall.RTF_UP|syscall.RTF_IFSCOPE, 8, zero, nil), // scoped, no gateway (another VPN's utun-like link)
		rt(up|syscall.RTF_IFSCOPE, 7, zero, nil),             // en0's scoped default
	}
	if got := pickDefault(primary, utun); got != 7 {
		t.Fatalf("utun primary: got %d", got)
	}
}

// The default route found in the real table is the one route(8) shows.
func TestCL_DefaultRouteIndexLive(t *testing.T) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	var name string
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "interface:" {
			name = f[1]
		}
	}
	idx, err := defaultRouteIndex()
	if err != nil {
		t.Fatal(err)
	}
	ifi, err := net.InterfaceByIndex(idx)
	if err != nil || ifi.Name != name {
		t.Fatalf("index %d (%v, %v), route(8) says %s", idx, ifi, err, name)
	}
}

func boundIf(t *testing.T, c syscall.Conn, v6 bool) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	_ = rc.Control(func(fd uintptr) {
		if v6 {
			v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF)
		} else {
			v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
		}
	})
	if gerr != nil {
		t.Fatal(gerr)
	}
	return v
}

func TestCL_BypassBindsDarwin(t *testing.T) {
	idx, err := defaultRouteIndex()
	if err != nil || idx == 0 {
		t.Skipf("no default route (%v)", err)
	}
	b := New(0xca6c)
	if b == nil {
		t.Fatal("no bypass")
	}
	lc := net.ListenConfig{Control: b}
	// pathbind's socket: dual stack (udp6 to Control).
	pc, err := lc.ListenPacket(context.Background(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := boundIf(t, pc.(*net.UDPConn), true); got != idx {
		t.Fatalf("dual-stack UDP bound to %d, want %d", got, idx)
	}
	pc4, err := lc.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc4.Close()
	if got := boundIf(t, pc4.(*net.UDPConn), false); got != idx {
		t.Fatalf("UDP4 bound to %d, want %d", got, idx)
	}
	// A dial to loopback (a control server on localhost) is not bound.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Control: b}
	conn, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := boundIf(t, conn.(*net.TCPConn), false); got != 0 {
		t.Fatalf("loopback dial bound to %d", got)
	}
}
