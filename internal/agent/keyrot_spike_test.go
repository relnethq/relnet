package agent

// M4 F0 spike SP3: does replacing a node's
// WireGuard key (its private key on itself, its public key on the others)
// keep TCP connections alive, and how long is the gap? Three userspace
// nodes (netstack + pathbind + wireguard-go, the agent's real stack); a
// rotates while it has a TCP echo going to b and to c (one message every
// 50 ms each), so the rotation cuts every session of the node at once
// (H14). Run once with direct paths and once through a relay
// (relaytest.Hub), where a's relay connection is kicked by its old key and
// redialled with the new one, as the control server and pathbind will do.
//
// The order is the protocol's (PROTOCOL-M4 "Rotation"): the control server
// commits the new public key, the rotating node applies its new private
// key when the call returns, and the peers learn the new public key with
// their next network map (here 0 to 300 ms later).

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/clock"
	"relnet/internal/pathbind"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

type spikeNode struct {
	ip    netip.Addr
	priv  atomic.Pointer[[32]byte]
	probe *probe.Key
	port  atomic.Uint32
	bind  pathbind.Bind
	dev   wg.Device
	tnet  *netstack.Net
}

func (n *spikeNode) pub() [32]byte { return spikePub(*n.priv.Load()) }

func spikeKey(t *testing.T) [32]byte {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(k.Bytes())
}

func spikePub(priv [32]byte) [32]byte {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		panic(err)
	}
	return [32]byte(k.PublicKey().Bytes())
}

type spikeMesh struct {
	t     *testing.T
	hub   *relaytest.Hub
	nodes []*spikeNode
}

func newSpikeMesh(t *testing.T, force pathsel.Kind) *spikeMesh {
	m := &spikeMesh{t: t, hub: relaytest.NewHub()}
	t.Cleanup(m.hub.Close)
	for i := range 3 {
		n := &spikeNode{ip: netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 1)})}
		k := spikeKey(t)
		n.priv.Store(&k)
		pk, err := probe.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		n.probe = pk
		tdev, tnet, err := wgnetstack.New(n.ip, 1280)
		if err != nil {
			t.Fatal(err)
		}
		n.tnet = tnet
		n.bind, err = pathbind.New(pathbind.Config{
			Listen: func(port uint16) (net.PacketConn, error) {
				pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
				if err == nil {
					n.port.Store(uint32(pc.LocalAddr().(*net.UDPAddr).Port))
				}
				return pc, err
			},
			// The relay connection always authenticates with the current
			// key (H15: the agent's dialer reads the current credential).
			Relay: func(ctx context.Context) (relay.Conn, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return m.hub.Connect(n.pub()), nil
			},
			Probe:      pk,
			NoLAN:      true,
			LocalAddrs: func() []netip.Addr { return nil },
			Path:       pathsel.Config{DirectFirst: true, Force: force},
			Clock:      clock.Real(),
			Logf:       func(string, ...any) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		n.dev, err = wg.NewUserspaceBind(tdev, n.bind, func(string, ...any) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.dev.Close(); _ = n.bind.Shutdown() })
		if err := n.dev.Apply(wg.Config{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
		m.nodes = append(m.nodes, n)
	}
	for _, n := range m.nodes {
		if n.port.Load() == 0 {
			t.Fatal("bind did not open")
		}
	}
	m.allow()
	for _, n := range m.nodes {
		m.sync(n)
	}
	return m
}

// allow lets every pair see each other through the relay.
func (m *spikeMesh) allow() {
	for i, x := range m.nodes {
		for _, y := range m.nodes[i+1:] {
			m.hub.Auth.Allow(1, x.pub(), y.pub())
		}
	}
}

// sync gives n its current private key and the others' current public
// keys (what a network map does).
func (m *spikeMesh) sync(n *spikeNode) {
	var infos []pathbind.PeerInfo
	var peers []wg.Peer
	for _, p := range m.nodes {
		if p == n {
			continue
		}
		pub, pr := p.pub(), p.probe.Public()
		infos = append(infos, pathbind.PeerInfo{
			Key: pub, Probe: &pr, Advertised: 1,
			Candidates: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p.port.Load()))},
		})
	}
	n.bind.SetPeers(infos)
	for _, p := range m.nodes {
		if p == n {
			continue
		}
		pub := p.pub()
		peers = append(peers, wg.Peer{PublicKey: pub, Endpoint: n.bind.VirtualEndpoint(pub),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(p.ip, 32)}, Keepalive: 25 * time.Second})
	}
	if err := n.dev.Apply(wg.Config{PrivateKey: *n.priv.Load(), Peers: peers}); err != nil {
		m.t.Fatal(err)
	}
}

// echo runs a TCP echo from a to b:port, one message every 50 ms, and
// records the longest time between two answers.
type echo struct {
	mu     sync.Mutex
	maxGap time.Duration
	n      int
	err    error
	stop   chan struct{}
	done   chan struct{}
}

func startEcho(t *testing.T, from, to *spikeNode, port uint16) *echo {
	ln, err := to.tnet.ListenTCPAddrPort(netip.AddrPortFrom(to.ip, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := from.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.ip, port))
	if err != nil {
		t.Fatalf("dial %s: %v", to.ip, err)
	}
	e := &echo{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(e.done)
		defer c.Close()
		last, buf := time.Now(), make([]byte, 16)
		for i := 0; ; i++ {
			select {
			case <-e.stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			msg := fmt.Sprintf("m%08d", i)
			_, err := c.Write([]byte(msg))
			if err == nil {
				_, err = io.ReadFull(c, buf[:len(msg)])
			}
			if err == nil && string(buf[:len(msg)]) != msg {
				err = fmt.Errorf("echo %d: %q", i, buf[:len(msg)])
			}
			now := time.Now()
			e.mu.Lock()
			if err != nil {
				e.err = err
				e.mu.Unlock()
				return
			}
			e.maxGap, e.n = max(e.maxGap, now.Sub(last)), e.n+1
			e.mu.Unlock()
			last = now
		}
	}()
	return e
}

func (e *echo) reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.maxGap, e.n = 0, 0
}

func (e *echo) finish() (time.Duration, int, error) {
	close(e.stop)
	<-e.done
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.maxGap, e.n, e.err
}

func runSpikeSP3(t *testing.T, force pathsel.Kind, peerDelay time.Duration) {
	m := newSpikeMesh(t, force)
	a, b, c := m.nodes[0], m.nodes[1], m.nodes[2]
	ab, ac := startEcho(t, a, b, 7001), startEcho(t, a, c, 7002)
	time.Sleep(2 * time.Second) // settle the paths
	for _, n := range []*spikeNode{b, c} {
		if r := a.bind.Paths()[n.pub()]; r.Kind != force {
			t.Fatalf("a→%s path %s, want %s", n.ip, r.Kind, force)
		}
	}
	ab.reset()
	ac.reset()

	// Rotation: the control server commits pub' (relay visibility moves to
	// the new key and the old key's relay connection is kicked); a applies
	// priv'; b and c get the new map peerDelay later.
	old := a.pub()
	priv := spikeKey(t)
	a.priv.Store(&priv)
	m.allow()
	m.hub.Kick(old)
	start := time.Now()
	m.sync(a)
	time.Sleep(peerDelay)
	m.sync(b)
	m.sync(c)
	time.Sleep(8 * time.Second)

	for name, e := range map[string]*echo{"a→b": ab, "a→c": ac} {
		gap, n, err := e.finish()
		t.Logf("%s %s (peers %s later): %d echoes, max gap %s", force, name, peerDelay, n, gap.Round(time.Millisecond))
		if err != nil {
			t.Errorf("%s: TCP broke: %v", name, err)
		}
		// A missed handshake costs WireGuard's 5 s REKEY_TIMEOUT (+ jitter
		// and TCP's backed-off retransmission), so the bound is 6 s; under
		// -race netstack is so slow that this lands past 6 s now and then,
		// and the timing means nothing there (see TestKR_RotationHiccup).
		if gap > 6*time.Second && !krRace() {
			t.Errorf("%s: gap %s", name, gap)
		}
	}
	for _, n := range []*spikeNode{b, c} {
		if r := a.bind.Paths()[n.pub()]; r.Kind != force {
			t.Errorf("after rotating, a→%s path %s, want %s", n.ip, r.Kind, force)
		}
		if _, ok := n.bind.Paths()[old]; ok {
			t.Errorf("%s still has the old key", n.ip)
		}
	}
	t.Logf("rotation measured over %s", time.Since(start).Round(time.Millisecond))
}

func TestSpikeSP3KeyRotationKeepsTCP(t *testing.T) {
	if testing.Short() {
		t.Skip("spike: ~45 s")
	}
	for _, force := range []pathsel.Kind{pathsel.Direct, pathsel.Relay} {
		for _, delay := range []time.Duration{0, 300 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s/peers+%s", force, delay), func(t *testing.T) { runSpikeSP3(t, force, delay) })
		}
	}
}
