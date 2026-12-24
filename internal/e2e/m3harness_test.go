package e2e

// M3 harness: the control server's STUN
// listens on a public netsim host, the relay is the control's own httptest
// server (TCP on loopback: outgoing TCP always gets through a NAT, so it
// stays outside the simulated UDP network), and agents run on netsim hosts
// behind NAT routers, with pathbind on the host's sockets. WireGuard, TCP
// and the relay are real; only the UDP network is simulated.
//
// Clocks: everything traversal does (relay, pathbind, pathsel, STUN) runs on
// real time; the harness's fake clock only drives expiries, and netsim's
// mapping timeouts with them (nothing advances it in the M3 scenarios, so
// NAT mappings live for the whole test).
//
// Until a stream lands, its scenarios skip with the missing blocks named
// (requireM3, needTraversal, waitPath).

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/agent"
	"relnet/internal/clock"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/netsim"
	"relnet/internal/pathbind"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/relay"
	"relnet/internal/stun"
)

// Addresses of the simulated internet, the same as the root NAT lab
// (scripts/nat-lab.sh): the control server's STUN at 198.51.100.1:3478,
// router k at 198.51.100.<10k> with LAN 10.<k>.0.0/24 and the node at .2.
var (
	stunIP   = netip.MustParseAddr("198.51.100.1")
	stunPort = uint16(3478)
)

// Real-time bounds of the M3 scenarios. A path appears within pathTimeout
// (wait_path 15 s, which includes one REKEY_TIMEOUT (5 s) of
// a first handshake over the relay); a direct path that dies is replaced by
// the relay within fallbackTimeout (PROTOCOL-M3 §2.6: ≤ ~5 s with traffic;
// B: < 10 s); a relay path must hold for holdFor (no flapping to direct).
const (
	pathTimeout     = 15 * time.Second * raceSlowdown
	fallbackTimeout = 10 * time.Second * raceSlowdown
	holdFor         = 3 * time.Second
)

// m3env is an env whose control server has the relay on and its STUN on
// the netsim internet.
type m3env struct {
	*env
	inet    *netsim.Internet
	stun    *netsim.Host
	routers int // routers created so far
	scratch int // scratch public hosts created so far (gate checks)
}

// scratchHost is a fresh public host 192.0.2.<n> (for gate checks).
func (m *m3env) scratchHost() *netsim.Host {
	m.scratch++
	if m.scratch > 250 {
		m.t.Fatal("netsim: too many scratch hosts")
	}
	return m.inet.Public(netip.AddrFrom4([4]byte{192, 0, 2, byte(m.scratch)}))
}

// m3Slots bounds how many M3 and M4 scenarios run at once under the race
// detector. Each one runs 2-4 netstack nodes, a relay and netsim, and
// raceSlowdown (echoTimeout = 3 s) is calibrated for one scenario per few
// cores: with all of them in parallel on every core (-parallel = GOMAXPROCS)
// the CPU is oversubscribed, a tunnelled round trip takes longer than
// echoTimeout every time and every relay scenario "never connects". With
// one scenario per 5 cores (2 on 10) successful echoes stay under ~2.5 s
// (measured: most under 1.5 s); with one per 3 cores some reached 2.6 s and
// a relay echo occasionally hit the 3 s bound. Without -race a scenario is
// cheap and there is no limit.
var m3Slots = func() chan struct{} {
	n := 1 << 10
	if raceSlowdown > 1 {
		n = max(1, runtime.GOMAXPROCS(0)/5)
	}
	return make(chan struct{}, n)
}()

// m3Slot takes one of m3Slots until t ends; a test that starts several
// scenarios one after another (TestM4HarnessGates) holds a single slot.
func m3Slot(t *testing.T) {
	m3SlotMu.Lock()
	held := m3SlotHeld[t]
	m3SlotHeld[t] = true
	m3SlotMu.Unlock()
	if held {
		return
	}
	m3Slots <- struct{}{}
	t.Cleanup(func() {
		<-m3Slots
		m3SlotMu.Lock()
		delete(m3SlotHeld, t)
		m3SlotMu.Unlock()
	})
}

var (
	m3SlotMu   sync.Mutex
	m3SlotHeld = map[*testing.T]bool{}
)

// newM3 starts a control server with the relay enabled (relay.Limits
// defaults) and its STUN on netsim host 198.51.100.1:3478. The netsim seed
// comes from RELNET_NETSIM_SEED (default 1) and is printed, with every
// router's mapping trace, when the test fails.
func newM3(t *testing.T) *m3env {
	t.Helper()
	m3Slot(t)
	seed := uint64(1)
	if s := os.Getenv("RELNET_NETSIM_SEED"); s != "" {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("RELNET_NETSIM_SEED: %v", err)
		}
		seed = v
	}
	m := &m3env{}
	e := newControlWith(t, func(e *env, c *control.Config) {
		m.inet = netsim.New(netsim.Config{Clock: e.clk, Seed: seed})
		m.stun = m.inet.Public(stunIP)
		pc, err := m.stun.Listen(stunPort)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		c.Relay = control.RelayConfig{Enabled: true}
		c.STUNConn = pc
	})
	m.env = e
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		t.Logf("netsim: seed %d (RELNET_NETSIM_SEED), stats %+v", m.inet.Seed(), m.inet.Stats())
	})
	return m
}

// router adds a NAT router with behaviour p: the k-th one is
// 198.51.100.<10k> with LAN 10.<k>.0.0/24.
func (m *m3env) router(p netsim.Preset) *netsim.Router {
	m.t.Helper()
	m.routers++
	k := m.routers
	if k > 25 {
		m.t.Fatal("netsim: too many routers")
	}
	r := m.inet.NATPreset(netip.AddrFrom4([4]byte{198, 51, 100, byte(10 * k)}), p)
	m.t.Cleanup(func() {
		if m.t.Failed() {
			m.t.Logf("netsim router %s (%s):\n  %s", r.PublicIP(), presetName(p), strings.Join(r.Trace(), "\n  "))
		}
	})
	return r
}

// upBehind starts an agent on a fresh host 10.<k>.0.2 behind a new router
// with behaviour p, with nothing advertised (-endpoint): it can only be
// reached by NAT traversal. It skips the test if the agent does not set up
// NAT traversal (stream C, block C1).
func (m *m3env) upBehind(name, authKey string, p netsim.Preset) *node {
	m.t.Helper()
	return m.upOn(name, authKey, m.router(p))
}

// upOn is upBehind on an existing router (made with m.router, e.g. to set
// SetConflictOnUnsolicited before the node starts): host 10.<k>.0.2.
func (m *m3env) upOn(name, authKey string, r *netsim.Router) *node {
	m.t.Helper()
	lan := r.PublicIP().As4()
	h := r.Host(netip.AddrFrom4([4]byte{10, lan[3] / 10, 0, 2}))
	n := m.upWith(name, authKey, upOpts{host: h})
	n.needTraversal()
	return n
}

// needTraversal waits for the node's dataplane and skips the test if the
// agent built it without NAT traversal (Dataplane.Paths) although the
// network map has a relay.
func (n *node) needTraversal() {
	n.e.t.Helper()
	select {
	case <-n.ready:
	case <-n.done:
		select {
		case <-n.ready:
		default:
			n.e.t.Fatalf("%s: agent.Run returned before its dataplane was up: %v", n.name, n.err)
		}
	case <-time.After(convergeTimeout):
		n.e.t.Fatalf("%s: dataplane not up after %s", n.name, convergeTimeout)
	}
	n.mu.Lock()
	missing := n.noTrav || n.paths == nil
	n.mu.Unlock()
	if missing {
		n.e.t.Skip("M3 not landed: stream C block C1 (the agent built a dataplane without DataplaneConfig.Traversal; it needs relays in the netmap, A2)")
	}
}

func presetName(p netsim.Preset) string {
	switch p {
	case netsim.FullCone:
		return "fullcone"
	case netsim.PortRestricted:
		return "port-restricted"
	case netsim.Symmetric:
		return "symmetric"
	case netsim.BlockUDP:
		return "block-udp"
	}
	return fmt.Sprintf("%s+%s block=%v", p.Mapping, p.Filtering, p.Block)
}

// ---- gates: which M3 blocks have landed ----

// Milestones. C1 and C2 are detected while the scenario runs
// (needTraversal, waitPath); B2 and B3 have no observable stub and show up
// as a scenario failure if they are missing once everything else is in.
var (
	m3a = []string{"A1", "A2", "P1", "B1"}
	m3b = []string{"A1", "A2", "P1", "P2", "P3", "B1"}
)

// m3Blocks says, for each block, whether it is still a stub.
var m3Blocks = map[string]struct {
	what    string
	missing func(m *m3env) bool
}{
	"A1": {"relay.Dial/relay.NewServer", func(*m3env) bool {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, err := relay.Dial(ctx, &http.Client{}, "http://127.0.0.1:1/v1/relay", "rln_x")
		if c != nil {
			c.Close()
		}
		return errors.Is(err, errors.ErrUnsupported)
	}},
	"A2": {"control relay glue (GET /v1/relay)", func(m *m3env) bool {
		// Relay on: the real handler checks the node key first (401); the
		// stub always answers 503.
		resp, err := http.Get(m.hs.URL + "/v1/relay")
		if err != nil {
			return true
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusServiceUnavailable
	}},
	"P1": {"stun.Serve", func(m *m3env) bool {
		pc, err := m.scratchHost().Listen(0)
		if err != nil {
			return true
		}
		defer pc.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := make(chan error, 1)
		go func() { done <- stun.Serve(ctx, pc, nil) }()
		select {
		case err := <-done:
			return errors.Is(err, errors.ErrUnsupported)
		case <-time.After(2 * time.Second):
			return false // serving: it is there (pc.Close stops it)
		}
	}},
	"P2": {"probe.NewKey/probe.NewBox", func(*m3env) bool {
		k, err := probe.NewKey()
		return errors.Is(err, errors.ErrUnsupported) || k == nil || probe.NewBox(k) == nil
	}},
	"P3": {"pathsel.New", func(*m3env) bool { return pathsel.New(pathsel.Config{}) == nil }},
	"B1": {"pathbind.New", func(m *m3env) bool {
		h := m.scratchHost()
		b, err := pathbind.New(pathbind.Config{
			Listen: func(port uint16) (net.PacketConn, error) { return h.Listen(port) },
			Clock:  clock.Real(),
			Logf:   func(string, ...any) {},
		})
		if b != nil {
			_ = b.Shutdown()
		}
		return errors.Is(err, errors.ErrUnsupported)
	}},
}

// requireM3 skips the test, naming them, if any of these blocks is still a
// stub. Call it right after newM3.
func (m *m3env) requireM3(blocks ...string) {
	m.t.Helper()
	var missing []string
	for _, id := range blocks {
		b, ok := m3Blocks[id]
		if !ok {
			m.t.Fatalf("requireM3: unknown block %q", id)
		}
		if b.missing(m) {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, b.what))
		}
	}
	if len(missing) > 0 {
		m.t.Skipf("M3 not landed: %s", strings.Join(missing, ", "))
	}
}

// ---- relnet status ----

// status reads the node's status.json, as `relnet status -json` does.
func (n *node) status() *agent.Status {
	n.e.t.Helper()
	st, _, err := agent.ReadStatus(n.stateDir)
	if err != nil {
		n.e.t.Fatalf("%s: status: %v", n.name, err)
	}
	if st == nil {
		return &agent.Status{}
	}
	return st
}

// peerStatus is peer's entry in n's status (false if n does not list it).
func (n *node) peerStatus(peer *node) (agent.StatusPeer, bool) {
	for _, p := range n.status().Peers {
		if p.Name == peer.name {
			return p, true
		}
	}
	return agent.StatusPeer{}, false
}

// path is n's path to peer: "" if n does not list peer. It skips the test
// if the agent does not report paths yet (stream C, block C2).
func (n *node) path(peer *node) pathsel.Kind {
	n.e.t.Helper()
	p, ok := n.peerStatus(peer)
	if !ok {
		return ""
	}
	if p.Path == "" {
		n.e.t.Skip("M3 not landed: stream C block C2 (relnet status has no path per peer)")
	}
	return pathsel.Kind(p.Path)
}

// waitPath waits until n's status shows want as its path to peer.
func (n *node) waitPath(peer *node, want pathsel.Kind, within time.Duration) {
	n.e.t.Helper()
	start := time.Now()
	var got pathsel.Kind
	for time.Since(start) < within {
		if got = n.path(peer); got == want {
			sp, _ := n.peerStatus(peer)
			n.e.t.Logf("%s → %s: %s after %s (endpoint %s, rtt %s)", n.name, peer.name, want,
				time.Since(start).Round(time.Millisecond), sp.Endpoint, rtt(sp))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	n.e.t.Fatalf("%s → %s: path %q after %s, want %q", n.name, peer.name, got, within, want)
}

// waitAnyPath waits until n's path to peer is one of want, and returns it.
func (n *node) waitAnyPath(peer *node, within time.Duration, want ...pathsel.Kind) pathsel.Kind {
	n.e.t.Helper()
	start := time.Now()
	var got pathsel.Kind
	for time.Since(start) < within {
		if got = n.path(peer); slices.Contains(want, got) {
			return got
		}
		time.Sleep(100 * time.Millisecond)
	}
	n.e.t.Fatalf("%s → %s: path %q after %s, want one of %q", n.name, peer.name, got, within, want)
	return ""
}

// holdPath asserts that n's path to peer stays want for d.
func (n *node) holdPath(peer *node, want pathsel.Kind, d time.Duration) {
	n.e.t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if got := n.path(peer); got != want {
			n.e.t.Fatalf("%s → %s: path changed to %q, want it to stay %q", n.name, peer.name, got, want)
		}
	}
}

// waitGone waits until n's status no longer lists peer.
func (n *node) waitGone(peer *node, within time.Duration) {
	n.e.t.Helper()
	start := time.Now()
	for time.Since(start) < within {
		if _, ok := n.peerStatus(peer); !ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	n.e.t.Fatalf("%s still lists %s %s later", n.name, peer.name, within)
}

func rtt(p agent.StatusPeer) string {
	if p.RTTMs == nil {
		return "-"
	}
	return fmt.Sprintf("%.1fms", *p.RTTMs)
}

// ---- raw relay clients ----

// rawNode is a node registered straight through the API (no agent, no
// WireGuard) that talks to the relay with its node key: it can send any
// frame, so it shows what the relay forwards and what it does not.
type rawNode struct {
	m       *m3env
	name    string
	id      string
	key     [32]byte // WireGuard public key (the relay's address)
	nodeKey string
}

func (m *m3env) rawNode(authKey, name string) *rawNode {
	m.t.Helper()
	pub := randomKey()
	c := &cc.Client{BaseURL: m.hs.URL, Token: authKey}
	r, err := c.Register(context.Background(), cc.RegisterRequest{PublicKey: pub, Name: name})
	if err != nil {
		m.t.Fatalf("register %s: %v", name, err)
	}
	n := &rawNode{m: m, name: name, id: r.Node.ID, nodeKey: r.NodeKey}
	b, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(b) != 32 {
		m.t.Fatalf("random key %q: %v", pub, err)
	}
	copy(n.key[:], b)
	return n
}

// relayConn is an open relay connection whose packets are read in the
// background.
type relayConn struct {
	n      *rawNode
	c      relay.Conn
	pkts   chan relayPkt
	closed chan struct{}
	err    error // set before closed is closed
}

type relayPkt struct {
	src [32]byte
	pkt []byte
}

func (n *rawNode) dial() *relayConn {
	n.m.t.Helper()
	url, err := cc.ResolveURL(n.m.hs.URL, "/v1/relay")
	if err != nil {
		n.m.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), convergeTimeout)
	defer cancel()
	c, err := relay.Dial(ctx, &http.Client{}, url, n.nodeKey)
	if err != nil {
		n.m.t.Fatalf("%s: relay dial: %v", n.name, err)
	}
	rc := &relayConn{n: n, c: c, pkts: make(chan relayPkt, 64), closed: make(chan struct{})}
	go func() {
		defer close(rc.closed)
		for {
			src, pkt, err := c.Recv()
			if err != nil {
				rc.err = err
				return
			}
			select {
			case rc.pkts <- relayPkt{src, pkt}:
			default: // the test is not reading: drop, like UDP
			}
		}
	}()
	n.m.t.Cleanup(func() {
		c.Close()
		select {
		case <-rc.closed:
		case <-time.After(exitTimeout):
			n.m.t.Errorf("%s: relay Recv still blocked %s after Close", n.name, exitTimeout)
		}
	})
	return rc
}

func (rc *relayConn) send(to *rawNode, payload string) {
	rc.n.m.t.Helper()
	if err := rc.c.Send(to.key, []byte(payload)); err != nil {
		rc.n.m.t.Fatalf("%s → %s: relay send: %v", rc.n.name, to.name, err)
	}
}

// next returns the next packet, or false if none arrives within d.
func (rc *relayConn) next(d time.Duration) (relayPkt, bool) {
	select {
	case p := <-rc.pkts:
		return p, true
	case <-time.After(d):
		return relayPkt{}, false
	}
}

// waitClosed asserts that the server closes the connection within d.
func (rc *relayConn) waitClosed(d time.Duration) {
	rc.n.m.t.Helper()
	select {
	case <-rc.closed:
		rc.n.m.t.Logf("%s: relay connection closed: %v", rc.n.name, rc.err)
	case <-time.After(d):
		rc.n.m.t.Fatalf("%s: relay connection still open %s later", rc.n.name, d)
	}
}

// ---- STUN ----

// stunMapping asks the STUN server srv from pc and returns the mapping it
// reports (false if no answer within d).
func stunMapping(t *testing.T, pc net.PacketConn, srv netip.AddrPort, d time.Duration) (netip.AddrPort, bool) {
	t.Helper()
	var id stun.TxID
	copy(id[:], fmt.Sprintf("%012d", time.Now().UnixNano()%1e12))
	if _, err := pc.WriteTo(stun.Request(id), net.UDPAddrFromAddrPort(srv)); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(d))
	defer pc.SetReadDeadline(time.Time{})
	buf := make([]byte, 1500)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return netip.AddrPort{}, false
		}
		got, mapped, err := stun.ParseResponse(buf[:n])
		if err == nil && got == id {
			return mapped, true
		}
	}
}

// TestM3HarnessSTUN checks the STUN wiring of the harness (D1): the
// control server answers on its netsim host (Config.STUNConn) and a host
// behind a NAT learns its router's public mapping, not a loopback address.
func TestM3HarnessSTUN(t *testing.T) {
	m := newM3(t)
	m.requireM3("A2", "P1")
	r := m.router(netsim.PortRestricted)
	h := r.Host(netip.MustParseAddr("10.1.0.2"))
	pc, err := h.Listen(agent.DefaultListenPort)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	got, ok := stunMapping(t, pc, netip.AddrPortFrom(stunIP, stunPort), 2*time.Second)
	if !ok {
		t.Fatal("no STUN answer from the control server on its netsim host")
	}
	want := netip.AddrPortFrom(r.PublicIP(), agent.DefaultListenPort) // EIM keeps the port, like MASQUERADE
	if got != want {
		t.Fatalf("STUN mapping %s, want %s", got, want)
	}
}
