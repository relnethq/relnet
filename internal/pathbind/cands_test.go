package pathbind

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/netsim"
	"relnet/internal/stun"
)

// stunServer answers relnet Binding requests on h:3478 (a stand-in for
// stun.Serve, stream P). It counts requests.
type stunServer struct {
	addr     netip.AddrPort
	requests atomic.Int64
	pc       net.PacketConn
}

func newSTUNServer(t testing.TB, h *netsim.Host) *stunServer {
	t.Helper()
	pc, err := h.Listen(3478)
	if err != nil {
		t.Fatal(err)
	}
	s := &stunServer{addr: netip.AddrPortFrom(h.Addr(), 3478), pc: pc}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			if !stun.Is(b) || n < stun.RequestLen || b[0] != 0 || b[1] != 1 {
				continue
			}
			s.requests.Add(1)
			var id stun.TxID
			copy(id[:], b[8:20])
			pc.WriteTo(stun.Response(id, a.(*net.UDPAddr).AddrPort()), a)
		}
	}()
	return s
}

func TestLANCandidateFilter(t *testing.T) {
	for s, want := range map[string]bool{
		"10.1.2.3": true, "192.168.1.4": true, "203.0.113.5": true, "2001:db8::1": true, "fd00::1": true,
		"::ffff:10.0.0.1": true,
		"127.0.0.1":       false, "::1": false, "169.254.1.1": false, "fe80::1": false, "0.0.0.0": false, "::": false,
		"100.64.0.1": false, "100.127.255.254": false, "224.0.0.1": false, "ff02::1": false, "fd52:4c4e:6574::1": false,
	} {
		if got := lanCandidate(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

type candNode struct {
	b     *bind
	local atomic.Pointer[[]netip.Addr]
}

func newCandBind(t *testing.T, h *netsim.Host, c Config) *candNode {
	t.Helper()
	n := &candNode{}
	addrs := []netip.Addr{h.Addr(), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("100.64.0.9")}
	n.local.Store(&addrs)
	c.Listen = h.Listen
	c.LocalAddrs = func() []netip.Addr { return *n.local.Load() }
	// Poll local addresses often: the network-change step waits for the
	// next poll (5 s in production, longer than the test's patience).
	b, err := newBind(c, deps{localEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Shutdown() })
	n.b = b
	return n
}

// open opens the Bind and runs its ReceiveFuncs (as wireguard-go would).
func (n *candNode) open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := n.b.Open(port)
	pump(fns)
	return fns, p, err
}

// pump drains ReceiveFuncs until they fail.
func pump(fns []conn.ReceiveFunc) {
	for _, fn := range fns {
		go func() {
			bufs, sizes, eps := [][]byte{make([]byte, 2048)}, []int{0}, []conn.Endpoint{nil}
			for {
				if _, err := fn(bufs, sizes, eps); err != nil {
					return
				}
			}
		}()
	}
}

func waitChange(t *testing.T, b *bind, what string, cond func([]netip.AddrPort) bool) []netip.AddrPort {
	t.Helper()
	deadline := time.After(raceSlowdown(3 * time.Second))
	for {
		if c := b.Candidates(); cond(c) {
			return c
		}
		select {
		case <-b.Changes():
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatalf("%s: candidates %v", what, b.Candidates())
		}
	}
}

// TestSTUNCandidates: behind a port-restricted NAT the Bind learns its
// mapping by STUN from the WireGuard socket and offers it with its LAN
// address; a new port (reopen) and a network change refresh them.
func TestSTUNCandidates(t *testing.T) {
	in := newInternet()
	srv := newSTUNServer(t, in.Public(pubCtl))
	h := behind(in, pubA, lanA, netsim.PortRestricted)
	n := newCandBind(t, h, Config{STUN: []netip.AddrPort{srv.addr}})
	if _, _, err := n.open(4500); err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.AddrPortFrom(pubA, 4500), netip.AddrPortFrom(lanA, 4500)}
	waitChange(t, n.b, "mapping", func(c []netip.AddrPort) bool { return slices.Equal(c, want) })

	// Reopen on another port: new mapping.
	n.b.Close()
	n.open(4600)
	want = []netip.AddrPort{netip.AddrPortFrom(pubA, 4600), netip.AddrPortFrom(lanA, 4600)}
	waitChange(t, n.b, "new port", func(c []netip.AddrPort) bool { return slices.Equal(c, want) })

	// Network change (new LAN address): STUN again at once.
	before := srv.requests.Load()
	addrs := []netip.Addr{netip.MustParseAddr("10.9.9.9")}
	n.local.Store(&addrs)
	waitChange(t, n.b, "network change", func(c []netip.AddrPort) bool {
		return slices.Contains(c, netip.AddrPortFrom(addrs[0], 4600)) && !slices.Contains(c, netip.AddrPortFrom(lanA, 4600))
	})
	eventually(t, raceSlowdown(2*time.Second), "re-STUN after network change", func() bool { return srv.requests.Load() > before })
}

func TestSTUNSymmetricAndSetSTUN(t *testing.T) {
	in := newInternet()
	s1 := newSTUNServer(t, in.Public(pubCtl))
	s2 := newSTUNServer(t, in.Public(pubC))
	h := behind(in, pubA, lanA, netsim.Symmetric)
	n := newCandBind(t, h, Config{NoLAN: true})
	n.open(0)
	time.Sleep(100 * time.Millisecond)
	if c := n.b.Candidates(); len(c) != 0 {
		t.Fatalf("NoLAN and no STUN: %v", c)
	}
	n.b.SetSTUN([]netip.AddrPort{s1.addr, s2.addr})
	c := waitChange(t, n.b, "two mappings", func(c []netip.AddrPort) bool { return len(c) == 2 })
	if c[0].Addr() != pubA || c[1].Addr() != pubA || c[0].Port() == c[1].Port() {
		t.Fatalf("symmetric NAT should map per destination: %v", c)
	}
	n.b.SetSTUN([]netip.AddrPort{s1.addr})
	waitChange(t, n.b, "server removed", func(c []netip.AddrPort) bool { return len(c) == 1 })
}

// TestSTUNResponseChecks: answers must match a pending request and come
// from its server.
func TestSTUNResponseChecks(t *testing.T) {
	in := newInternet()
	srv := in.Public(pubCtl)
	pc, _ := srv.Listen(3478)
	defer pc.Close()
	h := in.Public(pubA)
	n := newCandBind(t, h, Config{NoLAN: true, STUN: []netip.AddrPort{netip.AddrPortFrom(pubCtl, 3478)}})
	_, port, _ := n.open(0)
	buf := make([]byte, 1500)
	nr, from, err := pc.ReadFrom(buf)
	if err != nil || nr != stun.RequestLen {
		t.Fatalf("request: %d %v", nr, err)
	}
	var id stun.TxID
	copy(id[:], buf[8:20])
	me := &net.UDPAddr{IP: net.IP(pubA.AsSlice()), Port: int(port)}
	// Wrong source, unknown txid: ignored.
	other, _ := in.Public(pubC).Listen(3478)
	defer other.Close()
	other.WriteTo(stun.Response(id, netip.MustParseAddrPort("6.6.6.6:6")), me)
	pc.WriteTo(stun.Response(stun.TxID{9}, netip.MustParseAddrPort("7.7.7.7:7")), me)
	time.Sleep(100 * time.Millisecond)
	if c := n.b.Candidates(); len(c) != 0 {
		t.Fatalf("forged answer accepted: %v", c)
	}
	pc.WriteTo(stun.Response(id, from.(*net.UDPAddr).AddrPort()), me)
	waitChange(t, n.b, "answer", func(c []netip.AddrPort) bool {
		return slices.Equal(c, []netip.AddrPort{netip.AddrPortFrom(pubA, port)})
	})
	// Replaying the same answer is ignored (no longer pending).
	pc.WriteTo(stun.Response(id, netip.MustParseAddrPort("8.8.8.8:8")), me)
	time.Sleep(100 * time.Millisecond)
	if c := n.b.Candidates(); len(c) != 1 || c[0].Addr() != pubA {
		t.Fatalf("replayed answer accepted: %v", c)
	}
}

func TestCandidatesCapped(t *testing.T) {
	in := newInternet()
	h := in.Public(pubA)
	n := newCandBind(t, h, Config{})
	var many []netip.Addr
	for i := range 12 {
		many = append(many, netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}))
	}
	n.local.Store(&many)
	n.open(0)
	waitChange(t, n.b, "cap", func(c []netip.AddrPort) bool { return len(c) == maxCandidates })
	time.Sleep(50 * time.Millisecond)
	if c := n.b.Candidates(); len(c) != maxCandidates {
		t.Fatalf("%d candidates", len(c))
	}
}

// TestChangesNonBlocking: Changes has capacity 1 and never blocks the Bind.
func TestChangesNonBlocking(t *testing.T) {
	in := newInternet()
	n := newCandBind(t, in.Public(pubA), Config{})
	var mu sync.Mutex
	for i := range 5 {
		mu.Lock()
		addrs := []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})}
		n.local.Store(&addrs)
		mu.Unlock()
		n.b.Close()
		n.open(uint16(5000 + i))
	}
	if len(n.b.Changes()) > 1 {
		t.Fatal("Changes over capacity")
	}
}
