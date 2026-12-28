package pathbind

// Test harness: wireguard-go devices (netstack TUN, internal/wg userspace,
// so M2's deferKeepalives is in play) on top of real Binds, over netsim and
// relaytest.Hub.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/netsim"
	"relnet/internal/pathsel"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

const testNet = 1 // netPK of every test node in the hub

type node struct {
	t      testing.TB
	name   string
	priv   [32]byte
	pub    [32]byte
	probe  [32]byte // probe public key as published (fake unless real P)
	mesh   netip.Addr
	host   *netsim.Host
	bind   *bind
	dev    wg.Device
	tnet   *netstack.Net
	dials  atomic.Int64
	peers  []PeerInfo
	meshOf map[[32]byte]netip.Addr
	wgPort int
}

type nodeOpts struct {
	relay      bool          // dial the hub
	relayDelay time.Duration // before each dial
	deps       deps
	cfg        func(*Config)
	port       int // wg listen port
	probes     bool
	stun       []netip.AddrPort
}

func newKey(t testing.TB) (priv, pub [32]byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return
}

var meshSeq atomic.Int64

func newNode(t testing.TB, name string, host *netsim.Host, hub *relaytest.Hub, o nodeOpts) *node {
	t.Helper()
	n := &node{t: t, name: name, host: host, meshOf: map[[32]byte]netip.Addr{}}
	n.priv, n.pub = newKey(t)
	_, n.probe = newKey(t)
	if o.probes {
		probeDeps(t, &o, &n.probe)
	}
	i := meshSeq.Add(1)
	n.mesh = netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)})
	c := Config{STUN: o.stun, Logf: func(f string, a ...any) { t.Logf(name+": "+f, a...) }}
	if host != nil {
		c.Listen = host.Listen
		c.LocalAddrs = func() []netip.Addr { return []netip.Addr{host.Addr()} }
	}
	if o.relay {
		dial := hub.Dialer(n.pub)
		c.Relay = func(ctx context.Context) (relay.Conn, error) {
			n.dials.Add(1)
			if o.relayDelay > 0 {
				select {
				case <-time.After(o.relayDelay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return dial(ctx)
		}
	}
	if o.cfg != nil {
		o.cfg(&c)
	}
	if o.deps.self == nil {
		o.deps.self = &n.probe
	}
	b, err := newBind(c, o.deps)
	if err != nil {
		t.Fatal(err)
	}
	n.bind = b
	tdev, tnet, err := wgnetstack.New(n.mesh, 1280)
	if err != nil {
		t.Fatal(err)
	}
	n.tnet = tnet
	dev, err := wg.NewUserspaceBind(tdev, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	n.dev = dev
	n.wgPort = o.port
	if err := dev.Apply(wg.Config{PrivateKey: n.priv, ListenPort: o.port}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dev.Close()
		b.Shutdown()
	})
	return n
}

// info is how other nodes see n: probe-capable unless legacy, with cands.
func (n *node) info(legacy bool, cands ...netip.AddrPort) PeerInfo {
	pi := PeerInfo{Key: n.pub, Candidates: cands}
	if !legacy {
		k := n.probe
		pi.Probe = &k
	}
	return pi
}

// addPeer makes n talk to p (SetPeers, then wg Apply like the agent does).
func (n *node) addPeer(pi PeerInfo, mesh netip.Addr) {
	n.t.Helper()
	n.peers = append(n.peers, pi)
	n.meshOf[pi.Key] = mesh
	n.bind.SetPeers(n.peers)
	n.applyWG()
}

// applyWG converges the wg device to n.peers, as the agent's translate.
func (n *node) applyWG() {
	n.t.Helper()
	var ps []wg.Peer
	for _, pi := range n.peers {
		ep := n.bind.VirtualEndpoint(pi.Key)
		if pi.Probe == nil && len(pi.Candidates) > 0 {
			ep = pi.Candidates[0]
		}
		ps = append(ps, wg.Peer{PublicKey: pi.Key, Endpoint: ep,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(n.meshOf[pi.Key], 32)}, Keepalive: 25 * time.Second})
	}
	if err := n.dev.Apply(wg.Config{PrivateKey: n.priv, ListenPort: n.wgPort, Peers: ps}); err != nil {
		n.t.Fatal(err)
	}
}

// update replaces n's view of a peer (a network map update: candidates
// change, the virtual endpoint and wg config stay).
func (n *node) update(pi PeerInfo) {
	for i := range n.peers {
		if n.peers[i].Key == pi.Key {
			n.peers[i] = pi
		}
	}
	n.bind.SetPeers(n.peers)
}

// exchange plays the control: each node's Candidates (plus, as the
// control adds it, nothing else) become the other's view of it.
func exchange(a, b *node) {
	a.update(b.info(false, b.bind.Candidates()...))
	b.update(a.info(false, a.bind.Candidates()...))
}

// port is the bound UDP port of n's Bind.
func (n *node) port() uint16 {
	n.bind.omu.Lock()
	defer n.bind.omu.Unlock()
	return n.bind.port
}

func (n *node) lan() netip.AddrPort { return netip.AddrPortFrom(n.host.Addr(), n.port()) }

func (n *node) status(peer [32]byte) wg.PeerStatus {
	n.t.Helper()
	st, err := n.dev.Status()
	if err != nil {
		n.t.Fatal(err)
	}
	for _, s := range st {
		if s.PublicKey == peer {
			return s
		}
	}
	n.t.Fatalf("%s: no peer %x", n.name, peer[:4])
	return wg.PeerStatus{}
}

func (n *node) path(peer [32]byte) pathsel.Route { return n.bind.Paths()[peer] }

// pair connects a and b both ways (hub grant + peers).
func pair(hub *relaytest.Hub, a, b *node, ca, cb []netip.AddrPort) {
	if hub != nil {
		hub.Auth.Allow(testNet, a.pub, b.pub)
	}
	a.addPeer(b.info(false, cb...), b.mesh)
	b.addPeer(a.info(false, ca...), a.mesh)
}

// echoServer serves TCP echo on n's mesh IP:port.
func (n *node) echoServer(port uint16) {
	n.t.Helper()
	ln, err := n.tnet.ListenTCPAddrPort(netip.AddrPortFrom(n.mesh, port))
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
}

// dial opens TCP from n to to:port and returns how long it took.
func (n *node) dial(to *node, port uint16, timeout time.Duration) (net.Conn, time.Duration) {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	c, err := n.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.mesh, port))
	if err != nil {
		n.t.Fatalf("%s → %s: dial: %v", n.name, to.name, err)
	}
	n.t.Cleanup(func() { c.Close() })
	return c, time.Since(start)
}

// echo is a continuous TCP echo client that records the longest gap.
type echo struct {
	mu     sync.Mutex
	maxGap time.Duration
	n      int
	err    error
	stop   chan struct{}
	done   chan struct{}
}

func startEcho(c net.Conn) *echo {
	e := &echo{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(e.done)
		last := time.Now()
		buf := make([]byte, 64)
		for i := 0; ; i++ {
			select {
			case <-e.stop:
				return
			default:
			}
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			msg := fmt.Sprintf("ping %08d", i)
			if _, err := c.Write([]byte(msg)); err != nil {
				e.fail(err)
				return
			}
			if _, err := io.ReadFull(c, buf[:len(msg)]); err != nil || string(buf[:len(msg)]) != msg {
				e.fail(fmt.Errorf("echo %d: %q %v", i, buf[:len(msg)], err))
				return
			}
			now := time.Now()
			e.mu.Lock()
			e.maxGap, e.n = max(e.maxGap, now.Sub(last)), e.n+1
			e.mu.Unlock()
			last = now
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return e
}

func (e *echo) fail(err error) {
	e.mu.Lock()
	e.err = err
	e.mu.Unlock()
}

// finish stops the client and returns (echoes, max gap, error).
func (e *echo) finish() (int, time.Duration, error) {
	close(e.stop)
	<-e.done
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.n, e.maxGap, e.err
}

// eventually polls cond every 20 ms until it holds or d passes.
func eventually(t testing.TB, d time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > d {
			t.Fatalf("after %s: %s", d, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(start)
}

// raceSlowdown scales time bounds under -race.
func raceSlowdown(d time.Duration) time.Duration {
	if raceEnabled {
		return 3 * d
	}
	return d
}

// skipTimingOnMacRace skips a test that measures time on macOS with -race:
// on GitHub's runners the detector alone takes the handshakes past their
// bound and the bulk copies past the timeout. There they run without it: the
// handshakes in CI, the throughput on a dev Mac.
func skipTimingOnMacRace(t testing.TB) {
	t.Helper()
	if raceEnabled && runtime.GOOS == "darwin" {
		t.Skip("measures time: on macOS it runs without -race")
	}
}

// waitGoroutines waits until the goroutine count drops to base (+slack).
func waitGoroutines(t testing.TB, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			var ours []string
			for _, g := range strings.Split(string(buf), "\n\n") {
				if strings.Contains(g, "pathbind") {
					ours = append(ours, g)
				}
			}
			t.Fatalf("goroutines: %d > %d\n%s", n, base, strings.Join(ours, "\n\n"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
