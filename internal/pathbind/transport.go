package pathbind

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// transport is the UDP socket of one Open: the real conn.StdNetBind
// (dual-stack, GSO/GRO on Linux) or a single net.PacketConn from
// Config.Listen (netsim in tests). WireGuard, STUN and probes share it.
type transport interface {
	open(port uint16) ([]conn.ReceiveFunc, uint16, error)
	close() error
	// endpoint is the endpoint to pass to send for a real address.
	endpoint(ap netip.AddrPort) conn.Endpoint
	send(bufs [][]byte, ep conn.Endpoint) error
	parse(s string) (conn.Endpoint, error)
	batchSize() int
	setMark(mark uint32) error
}

// addrOf is the remote address of a real (non-virtual) endpoint.
func addrOf(ep conn.Endpoint) netip.AddrPort {
	switch e := ep.(type) {
	case *conn.StdNetEndpoint:
		return unmap(e.AddrPort)
	case *realEndpoint:
		return e.ap
	}
	return netip.AddrPort{}
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// ---- conn.StdNetBind ----

type stdTransport struct{ b conn.Bind }

func newStdTransport() *stdTransport { return &stdTransport{b: conn.NewStdNetBind()} }

func (t *stdTransport) open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	return t.b.Open(port)
}
func (t *stdTransport) close() error { return t.b.Close() }
func (t *stdTransport) endpoint(ap netip.AddrPort) conn.Endpoint {
	return &conn.StdNetEndpoint{AddrPort: ap}
}
func (t *stdTransport) send(bufs [][]byte, ep conn.Endpoint) error { return t.b.Send(bufs, ep) }
func (t *stdTransport) parse(s string) (conn.Endpoint, error)      { return t.b.ParseEndpoint(s) }
func (t *stdTransport) batchSize() int                             { return t.b.BatchSize() }
func (t *stdTransport) setMark(m uint32) error                     { return t.b.SetMark(m) }

// ---- ListenFunc (one net.PacketConn, batches of 1) ----

type realEndpoint struct{ ap netip.AddrPort }

func (e *realEndpoint) ClearSrc()           {}
func (e *realEndpoint) SrcToString() string { return "" }
func (e *realEndpoint) DstToString() string { return e.ap.String() }
func (e *realEndpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e *realEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *realEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// pcTransport is one net.PacketConn from Config.Listen. Rebind (M6) swaps
// the socket under the same ReceiveFunc: wireguard-go keeps its receive
// goroutine, which moves to the new socket.
type pcTransport struct {
	listen ListenFunc

	mu      sync.Mutex
	pc      net.PacketConn // nil before open
	swapped chan struct{}  // closed when pc is replaced (rebind) or on close
	closed  bool
}

type addrPortReader interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
}

func (t *pcTransport) cur() (net.PacketConn, chan struct{}, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pc, t.swapped, t.closed
}

func (t *pcTransport) open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	pc, err := t.listen(port)
	if err != nil {
		return nil, 0, err
	}
	t.mu.Lock()
	t.pc, t.swapped = pc, make(chan struct{})
	t.mu.Unlock()
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(ua.Port)
	}
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			pc, swapped, _ := t.cur()
			n, src, err := readFrom(pc, bufs[0])
			if err == nil {
				sizes[0], eps[0] = n, &realEndpoint{unmap(src)}
				return 1, nil
			}
			if !errors.Is(err, net.ErrClosed) {
				return 0, err
			}
			// Closed: for good (Close), or replaced by rebind (read the
			// new one), or a rebind that could not reopen (wait for the
			// next one or Close).
			<-swapped
			if _, _, closed := t.cur(); closed {
				return 0, net.ErrClosed
			}
		}
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func readFrom(pc net.PacketConn, b []byte) (int, netip.AddrPort, error) {
	if r, ok := pc.(addrPortReader); ok {
		return r.ReadFromUDPAddrPort(b)
	}
	n, a, err := pc.ReadFrom(b)
	var src netip.AddrPort
	if ua, ok := a.(*net.UDPAddr); ok {
		src = ua.AddrPort()
	}
	return n, src, err
}

// rebind closes the socket and opens a new one through listen (the agent's
// Bypass runs again: IP_BOUND_IF to the new default route), on the same
// port if it can, else any. It returns the bound port. If no socket can
// be opened the receive goroutine waits for the next rebind.
func (t *pcTransport) rebind(port uint16) (uint16, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.pc == nil {
		return 0, net.ErrClosed
	}
	_ = t.pc.Close()
	pc, err := t.listen(port)
	if err != nil && port != 0 {
		pc, err = t.listen(0)
	}
	if err != nil {
		return 0, err
	}
	t.pc = pc
	close(t.swapped)
	t.swapped = make(chan struct{})
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(ua.Port)
	}
	return port, nil
}

func (t *pcTransport) close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	close(t.swapped)
	return t.pc.Close()
}

func (t *pcTransport) endpoint(ap netip.AddrPort) conn.Endpoint { return &realEndpoint{ap} }

func (t *pcTransport) send(bufs [][]byte, ep conn.Endpoint) error {
	pc, _, _ := t.cur()
	ua := net.UDPAddrFromAddrPort(addrOf(ep))
	for _, b := range bufs {
		if _, err := pc.WriteTo(b, ua); err != nil {
			return err
		}
	}
	return nil
}

func (t *pcTransport) parse(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &realEndpoint{unmap(ap)}, nil
}

func (t *pcTransport) batchSize() int       { return 1 }
func (t *pcTransport) setMark(uint32) error { return nil }
