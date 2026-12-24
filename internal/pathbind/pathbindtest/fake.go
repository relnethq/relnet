// Package pathbindtest provides Fake, a pathbind.Bind that moves no packets:
// it records what the agent tells it (SetPeers, SetSTUN, Open/Close,
// Shutdown) and returns programmable paths and candidates. For agent tests
// (stream C) with wgtest.Fake devices.
//
// Frozen in M3 F0 (only the integrator changes it). Test-only.
package pathbindtest

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/pathbind"
	"relnet/internal/pathsel"
)

// Fake is a programmable pathbind.Bind. The zero value is not usable: use New.
type Fake struct {
	mu        sync.Mutex
	peerSets  [][]pathbind.PeerInfo
	stun      [][]netip.AddrPort
	virt      map[[32]byte]netip.AddrPort
	nextIdx   uint64
	paths     map[[32]byte]pathsel.Route
	cands     []netip.AddrPort
	changes   chan struct{}
	open      bool
	opens     []uint16
	closed    chan struct{}
	shutdowns int
	sent      int
	rebinds   int // M6
}

func New() *Fake {
	return &Fake{virt: map[[32]byte]netip.AddrPort{}, paths: map[[32]byte]pathsel.Route{}, changes: make(chan struct{}, 1)}
}

var _ pathbind.Bind = (*Fake)(nil)

// Virtual returns the virtual endpoint of index idx (≥ 1), as the real Bind
// assigns them: [fd52:4c4e:6574::<idx>]:1.
func Virtual(idx uint64) netip.AddrPort {
	a := pathbind.VirtualPrefix.Addr().As16()
	binary.BigEndian.PutUint64(a[8:], idx)
	return netip.AddrPortFrom(netip.AddrFrom16(a), 1)
}

// ---- conn.Bind ----

type endpoint struct{ ap netip.AddrPort }

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return e.ap.String() }
func (e endpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e endpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// Open records port; the ReceiveFunc blocks until Close.
func (f *Fake) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if port == 0 {
		port = 51820
	}
	f.open, f.opens = true, append(f.opens, port)
	closed := make(chan struct{})
	f.closed = closed
	recv := func([][]byte, []int, []conn.Endpoint) (int, error) {
		<-closed
		return 0, net.ErrClosed
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (f *Fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open {
		close(f.closed)
		f.open = false
	}
	return nil
}

func (f *Fake) SetMark(uint32) error { return nil }
func (f *Fake) BatchSize() int       { return 1 }

func (f *Fake) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return endpoint{ap}, nil
}

// Send discards the packets (counted in Sent).
func (f *Fake) Send(bufs [][]byte, ep conn.Endpoint) error {
	if _, ok := ep.(endpoint); !ok {
		return conn.ErrWrongEndpointType
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.open {
		return net.ErrClosed
	}
	f.sent += len(bufs)
	return nil
}

// ---- pathbind.Bind ----

// SetPeers records ps and assigns virtual endpoints to new probe-capable
// peers (in order of first appearance; kept while the peer stays).
func (f *Fake) SetPeers(ps []pathbind.PeerInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peerSets = append(f.peerSets, slices.Clone(ps))
	keep := map[[32]byte]bool{}
	for _, p := range ps {
		if p.Probe == nil {
			continue
		}
		keep[p.Key] = true
		if _, ok := f.virt[p.Key]; !ok {
			f.nextIdx++
			f.virt[p.Key] = Virtual(f.nextIdx)
		}
	}
	for k := range f.virt {
		if !keep[k] {
			delete(f.virt, k)
			delete(f.paths, k)
		}
	}
}

func (f *Fake) SetSTUN(s []netip.AddrPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stun = append(f.stun, slices.Clone(s))
}

func (f *Fake) VirtualEndpoint(key [32]byte) netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.virt[key]
}

func (f *Fake) Paths() map[[32]byte]pathsel.Route {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[[32]byte]pathsel.Route, len(f.paths))
	for k, v := range f.paths {
		out[k] = v
	}
	return out
}

func (f *Fake) Candidates() []netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.cands)
}

func (f *Fake) Changes() <-chan struct{} { return f.changes }

func (f *Fake) Shutdown() error {
	f.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shutdowns++
	return nil
}

// ---- programming and inspection ----

// SetPath sets the route reported for key and signals Changes.
func (f *Fake) SetPath(key [32]byte, r pathsel.Route) {
	f.mu.Lock()
	f.paths[key] = r
	f.mu.Unlock()
	f.signal()
}

// SetCandidates sets Candidates and signals Changes.
func (f *Fake) SetCandidates(c []netip.AddrPort) {
	f.mu.Lock()
	f.cands = slices.Clone(c)
	f.mu.Unlock()
	f.signal()
}

func (f *Fake) signal() {
	select {
	case f.changes <- struct{}{}:
	default:
	}
}

// PeerSets returns every SetPeers call, oldest first.
func (f *Fake) PeerSets() [][]pathbind.PeerInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.peerSets)
}

// STUNSets returns every SetSTUN call, oldest first.
func (f *Fake) STUNSets() [][]netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.stun)
}

// Opens returns the ports of every Open; Shutdowns counts Shutdown calls;
// Sent counts packets passed to Send.
func (f *Fake) Opens() []uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.opens)
}

func (f *Fake) Shutdowns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shutdowns
}

func (f *Fake) Sent() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent
}

// Rebind records the call (M6).
func (f *Fake) Rebind() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rebinds++
	return nil
}

// Rebinds is how many times Rebind was called (M6).
func (f *Fake) Rebinds() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rebinds
}
