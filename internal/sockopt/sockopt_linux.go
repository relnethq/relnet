package sockopt

import "syscall"

// newBypass (Linux): SO_MARK = mark on every socket, so the exit node's
// policy routing ("not fwmark mark → mesh table") leaves it on the main
// table [SP6]. Needs CAP_NET_ADMIN, which relnet up has. mark 0 = none.
func newBypass(mark uint32) Bypass {
	if mark == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		if serr != nil {
			return &opError{op: "SO_MARK", err: serr}
		}
		return nil
	}
}
