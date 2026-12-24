//go:build privileged && linux

package sockopt

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"
)

// Root only: Bypass marks TCP and UDP sockets with SO_MARK.
func TestPrivilegedBypassMarks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	b := New(0xca6c)
	lc := net.ListenConfig{Control: b}
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Control: b}
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for name, c := range map[string]syscall.Conn{"udp": pc.(syscall.Conn), "tcp dial": conn.(syscall.Conn)} {
		rc, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var mark int
		var gerr error
		_ = rc.Control(func(fd uintptr) { mark, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK) })
		if gerr != nil || mark != 0xca6c {
			t.Fatalf("%s: mark %#x %v", name, mark, gerr)
		}
	}
}
