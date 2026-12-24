package via

import (
	"context"
	"io"
	"os"
	"syscall"
	"unsafe"

	"relnet/internal/execx"
)

const (
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
	tunSetIff = 0x400454ca
)

// openTUN creates the TUN interface name, without packet info and
// non-blocking (Go's poller, so that Close ends a Read). It dies with the
// file.
func openTUN(name string) (io.ReadWriteCloser, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/dev/net/tun", Err: err}
	}
	var ifr [40]byte
	copy(ifr[:15], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTUN | iffNoPI
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIff, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		syscall.Close(fd)
		return nil, os.NewSyscallError("TUNSETIFF", e)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun:"+name), nil
}

// Open implements OpenFunc.
func Open(ctx context.Context, x execx.Runner, c DeviceConfig) (Device, error) {
	return openDevice(ctx, x, c, openTUN)
}
