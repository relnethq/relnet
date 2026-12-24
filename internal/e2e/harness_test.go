package e2e

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"relnet/internal/agent"
	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	netcfgfake "relnet/internal/netcfg/fake"
	"relnet/internal/netsim"
	"relnet/internal/pathbind"
	"relnet/internal/pgdb/pgdbtest"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

// epoch is where the shared fake clock starts.
var epoch = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// Real-time bounds of the scenarios (the WireGuard handshake, netstack TCP
// and the long-polls all run on real time; only domain time is fake).
//
// Under the race detector gVisor's netstack is ~1000x slower: its scheduler
// (pkg/sleep) parks and wakes goroutines through atomics that tsan
// instruments, and a bare two-device wireguard-go + netstack echo (no relnet
// code at all) measures 250-950 ms per round trip with -race against
// ~0.2 ms without. Every bound that times one packet exchange (an echo, a
// dial) is therefore scaled by raceSlowdown; a bound shorter than one round
// trip would make a working path look cut or blocked.
//
// cutWithin (a change must cut traffic within 2 s, §6) is scaled too, like
// aclWithin: under -race a single probe can take longer than 2 s, so an
// unscaled bound failed on timing alone (notably on PostgreSQL on a
// laptop). raceSlowdown is 1 without -race, so the non-race runs (go test
// ./..., the M4/M5 e2e jobs in CI) still enforce the 2 s guarantee; -race
// runs check the behaviour (the change does cut) and look for races.
const (
	convergeTimeout = 10 * time.Second * raceSlowdown       // a node comes up / a path opens
	cutWithin       = 2 * time.Second * raceSlowdown        // a change must cut traffic this fast (§6; 2 s without -race)
	blockedDial     = 1 * time.Second * raceSlowdown        // a blocked dial must not complete in this long
	probeDial       = 500 * time.Millisecond * raceSlowdown // one dial while waiting for a path to close
	echoTimeout     = 300 * time.Millisecond * raceSlowdown // round trip of one echo through the tunnel
	exitTimeout     = 5 * time.Second                       // an agent stops after being removed
)

// ---- logging ----

// tlog forwards to t.Logf until the test is over (agents and wireguard-go
// may still log from their goroutines while they shut down).
type tlog struct {
	mu   sync.Mutex
	t    testing.TB
	done bool
}

func (l *tlog) logf(prefix string) func(string, ...any) {
	return func(format string, args ...any) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !l.done {
			l.t.Logf(prefix+format, args...)
		}
	}
}

func (l *tlog) close() { l.mu.Lock(); l.done = true; l.mu.Unlock() }

type logWriter func(string, ...any)

func (w logWriter) Write(p []byte) (int, error) {
	w("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// ---- control server ----

type env struct {
	t     *testing.T
	clk   *fake.Clock
	srv   *control.Server
	hs    *httptest.Server
	admin *cc.Client
	log   *tlog
	down  atomic.Bool // the control server is unreachable
}

// newControl starts a control server (sweeper and webhook delivery running)
// on a fresh database with its own fake clock, and bootstraps a
// server-scoped API token.
func newControl(t *testing.T) *env { t.Helper(); return newControlWith(t, nil) }

// newControlWith is newControl with a hook that may change the server's
// Config before it starts (M3: relay and STUN, see newM3).
func newControlWith(t *testing.T, configure func(*env, *control.Config)) *env {
	t.Helper()
	l := &tlog{t: t}
	t.Cleanup(l.close) // registered first: runs last
	db, err := control.OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "control.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	e := &env{t: t, clk: fake.New(epoch), log: l}
	cfg := control.Config{
		DB:                  db,
		Clock:               e.clk,
		Logger:              log.New(logWriter(l.logf("control: ")), "", 0),
		WebhookAllowPrivate: true, // receivers are httptest servers on 127.0.0.1
		// Expiry scenarios jump the fake clock by minutes while long-polls
		// wait in real time: inactivity must not be what removes a node.
		Inactivity: 24 * time.Hour,
		SecretKey:  secret,
	}
	if configure != nil {
		configure(e, &cfg)
	}
	e.srv = control.New(cfg)
	h := e.srv.Handler()
	e.hs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.down.Load() {
			panic(http.ErrAbortHandler) // drop the connection: control unreachable
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(e.hs.Close)
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { defer close(runDone); e.srv.Run(ctx, 200*time.Millisecond) }()
	t.Cleanup(func() { cancel(); <-runDone })
	token, err := e.srv.Bootstrap(ctx)
	if err != nil || token == "" {
		t.Fatalf("bootstrap: %q %v", token, err)
	}
	e.admin = e.client(token)
	return e
}

func (e *env) client(token string) *cc.Client { return &cc.Client{BaseURL: e.hs.URL, Token: token} }

// setDown makes the control server unreachable (every request, including
// long-polls already waiting, loses its connection) or reachable again.
func (e *env) setDown(down bool) {
	e.down.Store(down)
	if down {
		e.hs.CloseClientConnections()
	}
}

// sweep runs the expiry pass now (the background sweeper also runs every
// 200 ms of real time, at the fake clock's time).
func (e *env) sweep() {
	e.t.Helper()
	if err := e.srv.Sweep(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// network creates a network; a policy other than open is set with PATCH,
// like `relnet network set-policy`.
func (e *env) network(name, policy string) *cc.Network {
	e.t.Helper()
	ctx := context.Background()
	n, err := e.admin.CreateNetwork(ctx, name)
	if err != nil {
		e.t.Fatal(err)
	}
	if policy != "" && policy != "open" {
		if n, err = e.admin.UpdateNetwork(ctx, name, cc.NetworkUpdate{Policy: policy}); err != nil {
			e.t.Fatal(err)
		}
	}
	return n
}

func (e *env) setPolicy(network, policy string) {
	e.t.Helper()
	if _, err := e.admin.UpdateNetwork(context.Background(), network, cc.NetworkUpdate{Policy: policy}); err != nil {
		e.t.Fatal(err)
	}
}

// authKey returns a reusable auth key of network.
func (e *env) authKey(network string, tags ...string) string {
	e.t.Helper()
	k, err := e.admin.CreateAuthKey(context.Background(), network, cc.AuthKeyCreate{Reusable: true, Tags: tags})
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Key
}

func (e *env) grant(network string, req cc.AccessCreate) *cc.Access {
	e.t.Helper()
	a, err := e.admin.CreateAccess(context.Background(), network, req)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) revoke(network, id string) {
	e.t.Helper()
	if err := e.admin.RevokeAccess(context.Background(), network, id); err != nil {
		e.t.Fatal(err)
	}
}

// nodeID finds a node of network by name.
func (e *env) nodeID(network, name string) string {
	e.t.Helper()
	nodes, err := e.admin.ListNodes(context.Background(), network)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Name == name {
			return n.ID
		}
	}
	e.t.Fatalf("no node %q in %s", name, network)
	return ""
}

// ---- agents ----

// node is one `relnet up` running in-process on a netstack dataplane.
type node struct {
	e        *env
	name     string
	port     int    // WireGuard UDP port (on 127.0.0.1, or on its netsim host)
	stateDir string // relnet up -state-dir (status.json, as relnet status reads it)

	// M3: host is the netsim host the node lives on (nil = 127.0.0.1) and
	// router the NAT in front of it (nil = none).
	host   *netsim.Host
	router *netsim.Router

	cancel context.CancelFunc
	done   chan struct{}
	err    error // Run's result, set before done is closed

	mu      sync.Mutex
	ip      netip.Addr
	tnet    *netstack.Net
	paths   pathbind.Bind // the NAT traversal Bind under the device (nil = none)
	noTrav  bool          // a netsim node was asked for a dataplane without Traversal
	ready   chan struct{}
	readyMu sync.Once
}

// upOpts are the knobs of upWith. The zero value is an M2 node: WireGuard
// on 127.0.0.1 at a free port, advertised as its endpoint.
type upOpts struct {
	// host puts the node on a netsim host: its WireGuard socket is pathbind
	// on host.Listen and its LAN address is host's. Such a node can only
	// get out through NAT traversal: if the agent builds its dataplane
	// without Traversal, NewDataplane fails and the node records it
	// (see needTraversal).
	host *netsim.Host
	// legacy never builds NAT traversal (Dataplane.Paths = nil) even when
	// the agent asks for it: a peer like an M2 agent or the kernel backend.
	legacy bool
	// endpoints are advertised with -endpoint; nil = 127.0.0.1:port on
	// loopback, none on netsim (behind a NAT nothing is advertised).
	endpoints []string
	port      int // -listen-port; 0 = a free port (loopback) or 51820 (netsim)
}

// up starts an agent that registers with authKey (an auth key or a join
// key). name may be empty (the agent/control server pick one).
func (e *env) up(name, authKey string) *node { e.t.Helper(); return e.upWith(name, authKey, upOpts{}) }

// upWith is up with options (M3: netsim hosts, legacy peers).
func (e *env) upWith(name, authKey string, o upOpts) *node {
	e.t.Helper()
	port := o.port
	switch {
	case port != 0:
	case o.host != nil:
		port = agent.DefaultListenPort
	default:
		port = freeUDPPort(e.t)
	}
	n := &node{e: e, name: name, port: port, stateDir: e.t.TempDir(), host: o.host,
		done: make(chan struct{}), ready: make(chan struct{})}
	if o.host != nil {
		n.router = o.host.Router()
	}
	endpoints := o.endpoints
	if endpoints == nil && o.host == nil {
		endpoints = []string{fmt.Sprintf("127.0.0.1:%d", port)}
	}
	label := name
	if label == "" {
		label = "anon"
	}
	logf := e.log.logf(label + ": ")
	wgLogf := func(string, ...any) {}
	if os.Getenv("RELNET_E2E_WGLOG") != "" {
		wgLogf = e.log.logf(label + " wg: ")
	}

	newDataplane := func(ctx context.Context, c agent.DataplaneConfig) (*agent.Dataplane, error) {
		self := c.Self
		trav := c.Traversal
		if o.legacy {
			trav = nil
		}
		if trav == nil && o.host != nil {
			n.mu.Lock()
			n.noTrav = true
			n.mu.Unlock()
			n.readyMu.Do(func() { close(n.ready) })
			return nil, errors.New("e2e: netsim node without DataplaneConfig.Traversal")
		}
		var bind pathbind.Bind
		if trav != nil {
			cfg := *trav
			if o.host != nil {
				cfg.Listen = func(port uint16) (net.PacketConn, error) { return o.host.Listen(port) }
				lan := o.host.Addr()
				cfg.LocalAddrs = func() []netip.Addr { return []netip.Addr{lan} }
			} else {
				// Real sockets on this machine: keep its LAN addresses out
				// of the test (hermetic candidates).
				cfg.LocalAddrs = func() []netip.Addr { return nil }
			}
			if cfg.Logf == nil {
				cfg.Logf = e.log.logf(label + " bind: ")
			}
			b, err := pathbind.New(cfg)
			if err != nil {
				return nil, fmt.Errorf("pathbind: %w", err)
			}
			bind = b
		}
		shutdown := func() {
			if bind != nil {
				_ = bind.Shutdown()
			}
		}
		ntdev, tnet, err := wgnetstack.New(self.Addr(), c.MTU)
		if err != nil {
			shutdown()
			return nil, err
		}
		tdev := quietClose(ntdev, tnet)
		dev, f := filter.Wrap(tdev, e.clk.Now)
		var wdev wg.Device
		if bind != nil {
			wdev, err = wg.NewUserspaceBind(dev, bind, wgLogf)
		} else {
			wdev, err = wg.NewUserspace(dev, wgLogf)
		}
		if err != nil {
			tdev.Close()
			shutdown()
			return nil, err
		}
		n.mu.Lock()
		n.ip, n.tnet, n.paths = self.Addr(), tnet, bind
		n.mu.Unlock()
		n.readyMu.Do(func() { close(n.ready) })
		dp := &agent.Dataplane{Dev: wdev, Net: &netcfgfake.Configurator{}, Filter: f, Ifname: "netstack-" + label}
		if bind != nil {
			dp.Paths = bind
		}
		return dp, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	opts := agent.Options{
		ControlURL: e.hs.URL,
		AuthKey:    authKey,
		Name:       name,
		StateDir:   n.stateDir,
		ListenPort: n.port,
		Endpoints:  endpoints,
		Insecure:   true,
		Backend:    wg.BackendUserspace,
	}
	deps := agent.Deps{
		Client:       &cc.Client{BaseURL: e.hs.URL},
		NewDataplane: newDataplane,
		Clock:        e.clk,
		Logf:         logf,
	}
	go func() {
		defer close(n.done)
		n.err = agent.Run(ctx, opts, deps)
		logf("agent.Run returned: %v", n.err)
	}()
	e.t.Cleanup(func() {
		cancel()
		select {
		case <-n.done:
		case <-time.After(exitTimeout):
			e.t.Errorf("%s: agent.Run did not return %s after cancel", label, exitTimeout)
		}
		// The Bind's own lifecycle (relay, probe loop, STUN) outlives the
		// device (wg.NewUserspaceBind): end it once the agent is gone.
		n.mu.Lock()
		b := n.paths
		n.mu.Unlock()
		if b != nil {
			_ = b.Shutdown()
		}
	})
	return n
}

// net waits until the agent built its dataplane and returns its netstack.
func (n *node) net() (*netstack.Net, netip.Addr) {
	n.e.t.Helper()
	// ready wins over done: an agent that has already exited (removed,
	// revoked) still had a dataplane, and select picks at random between
	// two ready cases.
	select {
	case <-n.ready:
	default:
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
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.tnet, n.ip
}

// IP is the node's mesh IP (waits for the dataplane).
func (n *node) IP() netip.Addr { _, ip := n.net(); return ip }

// listen serves a TCP echo on port of the node's mesh IP.
func (n *node) listen(port uint16) {
	n.e.t.Helper()
	tn, ip := n.net()
	ln, err := tn.ListenTCPAddrPort(netip.AddrPortFrom(ip, port))
	if err != nil {
		n.e.t.Fatalf("%s: listen %d: %v", n.name, port, err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() { _, _ = io.Copy(c, c) }()
		}
	}()
	n.e.t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
}

func (n *node) dial(to netip.Addr, port uint16, timeout time.Duration) (net.Conn, error) {
	tn, _ := n.net()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return tn.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to, port))
}

// connect waits until n opens a TCP connection to to:port and an echo round
// trip works, and returns that connection.
func (n *node) connect(to *node, port uint16) net.Conn {
	n.e.t.Helper()
	ip := to.IP()
	deadline := time.Now().Add(convergeTimeout)
	var last error
	for time.Now().Before(deadline) {
		c, err := n.dial(ip, port, 2*time.Second*raceSlowdown)
		if err == nil {
			if err = echoWithin(c, 4*echoTimeout); err == nil {
				n.e.t.Cleanup(func() { c.Close() })
				return c
			}
			c.Close()
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	n.e.t.Fatalf("%s → %s:%d never connected in %s: %v", n.name, to.name, port, convergeTimeout, last)
	return nil
}

// blocked asserts that a TCP connection from n to to:port cannot be opened.
// Call it once the path is known to be converged (e.g. after connect on an
// allowed port): a blocked port must never open, not even once.
func (n *node) blocked(to *node, port uint16) {
	n.e.t.Helper()
	c, err := n.dial(to.IP(), port, blockedDial)
	if err == nil {
		c.Close()
		n.e.t.Fatalf("%s → %s:%d is reachable, want blocked", n.name, to.name, port)
	}
}

// eventuallyBlocked waits (up to cutWithin) until new connections from n to
// to:port fail.
func (n *node) eventuallyBlocked(to *node, port uint16) {
	n.e.t.Helper()
	ip := to.IP()
	deadline := time.Now().Add(cutWithin)
	for {
		c, err := n.dial(ip, port, probeDial)
		if err != nil {
			return
		}
		c.Close()
		if time.Now().After(deadline) {
			n.e.t.Fatalf("%s → %s:%d still reachable %s after the change", n.name, to.name, port, cutWithin)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitExit waits for agent.Run to return and returns its error.
func (n *node) waitExit() error {
	n.e.t.Helper()
	select {
	case <-n.done:
		return n.err
	case <-time.After(exitTimeout):
		n.e.t.Fatalf("%s: agent.Run still running %s after the node was removed", n.name, exitTimeout)
		return nil
	}
}

// ---- traffic helpers ----

// echo does one round trip on a connection to an echo server.
func echo(c net.Conn) error { return echoWithin(c, echoTimeout) }

// echoWithin is echo with its own deadline. The convergence loops (connect,
// reach) give a fresh connection 4 × echoTimeout: over a relay under -race
// the first data segment can wait for a retransmission longer than one
// echoTimeout, and closing then retrying never got through (TestDemoM6).
func echoWithin(c net.Conn, d time.Duration) error {
	msg := []byte("relnet")
	_ = c.SetDeadline(time.Now().Add(d))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != string(msg) {
		return fmt.Errorf("echo returned %q", got)
	}
	return nil
}

// waitCut asserts that an open connection stops carrying traffic within
// cutWithin (revocation and expiry cut open connections, P5).
func waitCut(t *testing.T, c net.Conn, what string) {
	t.Helper()
	start := time.Now()
	for time.Since(start) < cutWithin {
		if echo(c) != nil {
			t.Logf("%s: connection cut after %s", what, time.Since(start).Round(time.Millisecond))
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: open connection still works %s later", what, cutWithin)
}

// freeUDPPort is a UDP port for an agent's WireGuard, which binds it
// itself (udp4 and udp6, every address) after this returns. To keep
// "address already in use" away (H16), the port is never one the kernel
// hands out on its own (below the ephemeral ranges of Linux, 32768+, and
// macOS, 49152+), never the same twice in this process (parallel tests),
// and free on both families when picked.
func freeUDPPort(t testing.TB) int {
	t.Helper()
	udpPorts.Lock()
	defer udpPorts.Unlock()
	if udpPorts.next == 0 {
		var b [2]byte
		_, _ = rand.Read(b[:])
		udpPorts.next = udpPortLo + int(binary.BigEndian.Uint16(b[:]))%(udpPortHi-udpPortLo)
	}
	for range udpPortHi - udpPortLo {
		p := udpPorts.next
		if udpPorts.next++; udpPorts.next >= udpPortHi {
			udpPorts.next = udpPortLo
		}
		if udpPortFree(p) {
			return p
		}
	}
	t.Fatal("e2e: no free UDP port")
	return 0
}

const udpPortLo, udpPortHi = 20000, 32000

var udpPorts struct {
	sync.Mutex
	next int
}

// udpPortFree reports whether port can be bound on every address, IPv4
// and (where there is IPv6) IPv6.
func udpPortFree(port int) bool {
	c4, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", port))
	if err != nil {
		return false
	}
	defer c4.Close()
	c6, err := net.ListenPacket("udp6", fmt.Sprintf("[::]:%d", port))
	if err != nil {
		return !errors.Is(err, syscall.EADDRINUSE)
	}
	c6.Close()
	return true
}

// randomKey is a WireGuard-shaped public key for nodes registered straight
// through the API (no agent behind them).
func randomKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// quietCloseTun is a wireguard-go netstack TUN whose Close stops handing
// packets to the gVisor stack and shuts the stack down before the TUN.
// netTun.Close closes the unbuffered channel WriteNotify sends to while the
// stack's TCP goroutines may still be answering segments queued for
// closing endpoints (an RST after stack.Close), and that panics the whole
// test binary ("send on closed channel", in the module; seen in
// TestM4bRotateRelay's teardown).
type quietCloseTun struct {
	tun.Device
	stack   *stack.Stack
	closing atomic.Bool
}

func quietClose(t tun.Device, n *netstack.Net) tun.Device {
	return &quietCloseTun{Device: t, stack: netstackStack(n)}
}

// netstackStack is the gVisor stack behind n. wireguard-go keeps it in an
// unexported field (Net is its netTun); the tests need it only to shut it
// down in order in quietCloseTun.Close.
func netstackStack(n *netstack.Net) *stack.Stack {
	f := reflect.ValueOf(n).Elem().FieldByName("stack")
	if !f.IsValid() || f.Type() != reflect.TypeFor[*stack.Stack]() {
		panic("e2e: wireguard-go's netstack.Net has no stack field of type *stack.Stack any more")
	}
	return (*stack.Stack)(f.UnsafePointer())
}

func (q *quietCloseTun) Write(bufs [][]byte, offset int) (int, error) {
	if q.closing.Load() {
		return len(bufs), nil // dropped: the node is going away
	}
	return q.Device.Write(bufs, offset)
}

func (q *quietCloseTun) Close() error {
	q.closing.Store(true)
	// Keep reading (and dropping) what the stack sends until Read reports
	// the TUN closed: wireguard no longer reads, and a send blocked on the
	// unbuffered channel would hold up the shutdown below.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		bufs, sizes := [][]byte{make([]byte, 1<<16)}, []int{0}
		for {
			if _, err := q.Device.Read(bufs, sizes, 0); errors.Is(err, os.ErrClosed) {
				return
			}
		}
	}()
	// Abort every endpoint and wait for the TCP processors and the NICs to
	// stop (Stack.Wait also removes the NICs): after that nothing in the
	// stack sends, so netTun.Close can close its channel. Its own
	// stack.Close and RemoveNIC are then no-ops.
	q.stack.Close()
	q.stack.Wait()
	err := q.Device.Close()
	<-drained
	return err
}
