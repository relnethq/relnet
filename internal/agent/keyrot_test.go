package agent

// Stream K: the gap a key rotation opens in the traffic
// between the rotating node and its peers. The bound: < 3 s in every
// case, the relay included, with peers that learn the new key late (SP3
// measured 5.2 s there). Real WireGuard (wireguard-go on netstack), real
// pathbind, the control server's real relay and STUN; the UDP network is
// netsim. Traffic both ways: a UDP ping (the raw tunnel gap) and a TCP
// echo (what an application sees, retransmission backoff included), with
// the rotating node as client and as server.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	netfake "relnet/internal/netcfg/fake"
	"relnet/internal/netsim"
	"relnet/internal/pathbind"
	"relnet/internal/relay"
	"relnet/internal/wg"
	"relnet/internal/wg/wgnetstack"
)

// krRace reports whether the test binary was built with -race.
func krRace() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

// krHiccupMax is the product bound.
const krHiccupMax = 3 * time.Second

// krWindow is how long traffic is watched after the switch.
var krWindow = 8 * time.Second

type krLab struct {
	t       *testing.T
	c       *ctl
	inet    *netsim.Internet
	routers int
}

func krNewLab(t *testing.T) *krLab {
	t.Helper()
	l := &krLab{t: t}
	l.c = newControl(t, func(cfg *control.Config) {
		l.inet = netsim.New(netsim.Config{Clock: cfg.Clock, Seed: 1})
		pc, err := l.inet.Public(netip.MustParseAddr("198.51.100.1")).Listen(3478)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		cfg.Relay = control.RelayConfig{Enabled: true}
		cfg.STUNConn = pc
		cfg.Inactivity = 1000 * time.Hour
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.c.srv.Run(ctx, 200*time.Millisecond) }()
	t.Cleanup(func() { cancel(); <-done })
	return l
}

// krLate delays the answers to GET /v1/self/netmap by its current value:
// the node learns every change that much later.
type krLate struct {
	d atomic.Int64
}

func (l *krLate) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && r.Method == "GET" && r.URL.Path == "/v1/self/netmap" {
		if d := time.Duration(l.d.Load()); d > 0 {
			time.Sleep(d)
		}
	}
	return resp, err
}

type krAgent struct {
	name  string
	dir   string
	late  krLate
	logs  logBuf
	cl    *cc.Client
	ready chan struct{}
	mu    sync.Mutex
	ip    netip.Addr
	tnet  *netstack.Net
	bind  pathbind.Bind
	// want, when set, makes the next generated key lower (or higher) than
	// another one.
	want atomic.Pointer[krKeyWant]
	stop func() // ends the agent and its Bind (once; also at cleanup)
}

type krKeyWant struct {
	than [32]byte
	low  bool
}

// keyGen is the agent's Deps.KeyGen.
func (a *krAgent) keyGen() (*ecdh.PrivateKey, error) {
	for {
		k, err := newPrivateKey()
		w := a.want.Load()
		if err != nil || w == nil {
			return k, err
		}
		if (bytes.Compare(k.PublicKey().Bytes(), w.than[:]) < 0) == w.low {
			return k, nil
		}
	}
}

// up runs an agent behind a full-cone NAT (both direct and relay work;
// force picks one) with real WireGuard on netstack.
func (l *krLab) up(name, authKey, force string) *krAgent {
	l.t.Helper()
	return l.upWith(name, authKey, force, filepath.Join(l.t.TempDir(), "state"), nil)
}

// upWith is up with the state directory dir (a restart reuses it) and a
// wrapper of its relay connections (nil = none).
func (l *krLab) upWith(name, authKey, force, dir string, wrap func(relay.Conn) relay.Conn) *krAgent {
	l.t.Helper()
	l.routers++
	k := l.routers
	r := l.inet.NATPreset(netip.AddrFrom4([4]byte{198, 51, 100, byte(10 * k)}), netsim.FullCone)
	h := r.Host(netip.AddrFrom4([4]byte{10, byte(k), 0, 2}))
	a := &krAgent{name: name, dir: dir, ready: make(chan struct{})}
	a.cl = &cc.Client{BaseURL: l.c.url, HTTP: &http.Client{Transport: &a.late}}
	nd := func(ctx context.Context, c DataplaneConfig) (*Dataplane, error) {
		if c.Traversal == nil {
			return nil, errors.New("no traversal")
		}
		cfg := *c.Traversal
		cfg.Listen = func(port uint16) (net.PacketConn, error) { return h.Listen(port) }
		lan := h.Addr()
		cfg.LocalAddrs = func() []netip.Addr { return []netip.Addr{lan} }
		cfg.Logf = func(string, ...any) {}
		if dial := cfg.Relay; wrap != nil {
			cfg.Relay = func(ctx context.Context) (relay.Conn, error) {
				c, err := dial(ctx)
				if err != nil {
					return nil, err
				}
				return wrap(c), nil
			}
		}
		b, err := pathbind.New(cfg)
		if err != nil {
			return nil, err
		}
		tdev, tnet, err := wgnetstack.New(c.Self.Addr(), c.MTU)
		if err != nil {
			_ = b.Shutdown()
			return nil, err
		}
		dev, ff := filter.Wrap(tdev, l.c.clk.Now)
		wdev, err := wg.NewUserspaceBind(dev, b, func(string, ...any) {})
		if err != nil {
			tdev.Close()
			_ = b.Shutdown()
			return nil, err
		}
		a.mu.Lock()
		a.ip, a.tnet, a.bind = c.Self.Addr(), tnet, b
		a.mu.Unlock()
		close(a.ready)
		return &Dataplane{Dev: wdev, Net: &netfake.Configurator{}, Filter: ff, Ifname: "ns-" + name, Paths: b}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	opts := Options{ControlURL: l.c.url, AuthKey: authKey, Name: name, StateDir: a.dir,
		ListenPort: DefaultListenPort, Insecure: true, Backend: wg.BackendUserspace, ForcePath: force}
	go func() {
		done <- Run(ctx, opts, Deps{Client: a.cl, NewDataplane: nd, Clock: l.c.clk, Logf: a.logs.logf, KeyGen: a.keyGen})
	}()
	a.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			l.t.Errorf("%s did not stop", name)
		}
		a.mu.Lock()
		b := a.bind
		a.mu.Unlock()
		if b != nil {
			_ = b.Shutdown()
		}
	})
	l.t.Cleanup(func() {
		a.stop()
		if l.t.Failed() {
			l.t.Logf("%s logs:\n%s", name, a.logs.String())
		}
	})
	select {
	case <-a.ready:
	case <-time.After(15 * time.Second):
		l.t.Fatalf("%s: no dataplane; logs:\n%s", name, a.logs.String())
	}
	return a
}

func (a *krAgent) net() (*netstack.Net, netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tnet, a.ip
}

func (a *krAgent) path(peer string) string {
	st, _, _ := ReadStatus(a.dir)
	if st == nil {
		return ""
	}
	for _, p := range st.Peers {
		if p.Name == peer {
			return p.Path
		}
	}
	return ""
}

// krArrivals records when each echo came back.
type krArrivals struct {
	mu sync.Mutex
	at []time.Time
}

func (r *krArrivals) add(t time.Time) { r.mu.Lock(); r.at = append(r.at, t); r.mu.Unlock() }

// gap is the longest interval without an arrival in [from, to].
func (r *krArrivals) gap(from, to time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	last, worst := from, time.Duration(0)
	for _, t := range r.at {
		if t.Before(from) || t.After(to) {
			continue
		}
		worst = max(worst, t.Sub(last))
		last = t
	}
	return max(worst, to.Sub(last))
}

// trace lists the gaps over 100 ms after start (for -v).
func (r *krArrivals) trace(start time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	last := start
	for _, t := range r.at {
		if t.Before(start) {
			continue
		}
		if d := t.Sub(last); d > 100*time.Millisecond {
			out = append(out, fmt.Sprintf("[%s +%s]", last.Sub(start).Round(time.Millisecond), d.Round(time.Millisecond)))
		}
		last = t
	}
	return fmt.Sprintf("%s last at %s", strings.Join(out, " "), last.Sub(start).Round(time.Millisecond))
}

// krServe answers UDP pings and echoes TCP on port 7000 of a's mesh IP.
func krServe(t *testing.T, a *krAgent) {
	t.Helper()
	tn, ip := a.net()
	pc, err := tn.ListenUDPAddrPort(netip.AddrPortFrom(ip, 7000))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tn.ListenTCPAddrPort(netip.AddrPortFrom(ip, 7000))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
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

// krTraffic pings and echoes from a to b's port 7000 every 10 ms until
// stop; tcpErr gets the TCP connection's error (a reset fails the test).
type krTraffic struct {
	udp, tcp krArrivals
	tcpErr   atomic.Pointer[error]
}

func krRun(t *testing.T, ctx context.Context, from, to *krAgent) *krTraffic {
	t.Helper()
	tn, _ := from.net()
	_, dst := to.net()
	tr := &krTraffic{}
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tc, err := tn.DialContextTCPAddrPort(dial, netip.AddrPortFrom(dst, 7000))
	if err != nil {
		t.Fatalf("%s → %s: tcp: %v", from.name, to.name, err)
	}
	uc, err := tn.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(dst, 7000))
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { tc.Close(); uc.Close() })
	go func() { // UDP: send every 10 ms, record answers
		b := make([]byte, 8)
		for ctx.Err() == nil {
			_, _ = uc.Write(b)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, 64)
		for {
			if _, err := uc.Read(b); err != nil {
				return
			}
			tr.udp.add(time.Now())
		}
	}()
	go func() { // TCP: 8-byte records, one every 10 ms
		var seq uint64
		b := make([]byte, 8)
		for ctx.Err() == nil {
			seq++
			binary.BigEndian.PutUint64(b, seq)
			if _, err := tc.Write(b); err != nil {
				if ctx.Err() == nil {
					tr.tcpErr.Store(&err)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, 8)
		for {
			if _, err := io.ReadFull(tc, b); err != nil {
				if ctx.Err() == nil {
					tr.tcpErr.Store(&err)
				}
				return
			}
			tr.tcp.add(time.Now())
		}
	}()
	return tr
}

type krResult struct {
	path         string
	late         time.Duration
	rotatorLow   bool
	udpAB, udpBA time.Duration
	tcpAB, tcpBA time.Duration
}

// worst is the raw tunnel gap (UDP). The TCP gaps are reported, not
// bounded: gVisor's TCP in this harness never recovers from a gap of
// ~1.5 s or more, with or without a rotation (the same stall follows a
// plain 1.5 s router block), while a new connection works at once; the
// test only requires that no connection is reset.
func (r krResult) worst() time.Duration { return max(r.udpAB, r.udpBA) }

func (r krResult) String() string {
	lo := "rotating node has the higher new key"
	if r.rotatorLow {
		lo = "rotating node has the lower new key"
	}
	return fmt.Sprintf("path=%-6s peer late=%-5s (%s): udp a→b %s b→a %s, tcp a→b %s b→a %s",
		r.path, r.late, lo, r.udpAB.Round(time.Millisecond), r.udpBA.Round(time.Millisecond),
		r.tcpAB.Round(time.Millisecond), r.tcpBA.Round(time.Millisecond))
}

// krHiccup: a and b on path; an admin asks a to rotate; b learns every
// map `late` late. Returns the gaps seen during the rotation.
func krHiccup(t *testing.T, path string, late time.Duration, wantLow bool) krResult {
	l := krNewLab(t)
	ctx := context.Background()
	l.c.network("lab")
	key := l.c.authKey("lab", cc.AuthKeyCreate{})
	a := l.up("a", key, path)
	b := l.up("b", key, path)
	krServe(t, a)
	krServe(t, b)
	deadline := time.Now().Add(30 * time.Second)
	for a.path("b") != path || b.path("a") != path {
		if time.Now().After(deadline) {
			t.Fatalf("paths a→b %q b→a %q, want %s", a.path("b"), b.path("a"), path)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The order of the keys decides which end restarts the handshake:
	// give a a new key that is lower (or higher) than b's.
	bPub := krAgentPub(t, b)
	var aID string
	for _, n := range l.c.nodes("lab") {
		if n.Name == "a" {
			aID = n.ID
		}
	}
	bk, _ := parseKey(bPub)
	a.want.Store(&krKeyWant{than: bk, low: wantLow})

	tctx, stop := context.WithCancel(ctx)
	defer stop()
	ab := krRun(t, tctx, a, b)
	ba := krRun(t, tctx, b, a)
	time.Sleep(time.Second) // traffic flowing

	oldPub := krAgentPub(t, a)
	b.late.d.Store(int64(late))
	start := time.Now()
	if _, err := l.c.admin.RotateNode(ctx, "lab", aID); err != nil {
		t.Fatal(err)
	}
	for krAgentPub(t, a) == oldPub {
		if time.Since(start) > 15*time.Second {
			t.Fatalf("a did not rotate; logs:\n%s", a.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(krWindow)
	end := time.Now()
	if testing.Verbose() {
		for _, x := range []struct {
			n string
			r *krArrivals
		}{{"udp a→b", &ab.udp}, {"tcp a→b", &ab.tcp}, {"udp b→a", &ba.udp}, {"tcp b→a", &ba.tcp}} {
			t.Logf("%s: %s", x.n, x.r.trace(start))
		}
	}
	stop()
	for _, tr := range []*krTraffic{ab, ba} {
		if e := tr.tcpErr.Load(); e != nil {
			t.Fatalf("tcp connection broke during the rotation: %v", *e)
		}
	}
	return krResult{path: path, late: late, rotatorLow: wantLow,
		udpAB: ab.udp.gap(start, end), udpBA: ba.udp.gap(start, end),
		tcpAB: ab.tcp.gap(start, end), tcpBA: ba.tcp.gap(start, end)}
}

// krAgentPub is the agent's current public key, from its state file.
func krAgentPub(t *testing.T, a *krAgent) string {
	t.Helper()
	st, err := LoadState(a.dir)
	if err != nil || st == nil {
		t.Fatalf("state: %v", err)
	}
	b, err := base64.StdEncoding.DecodeString(st.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return krB64(k.PublicKey().Bytes())
}

// TestKR_RotationHiccup measures the gap; it fails above krHiccupMax.
// Cases: direct and relay; the peer's netmap answers arrive at once,
// 300 ms late (SP3's case) or 1 s late (a rotation is two maps for the
// peer, the admin's request and the new key, so it learns the key ~2× that
// late); the rotating node's new key lower and higher than
// the peer's (which end restarts the handshake).
func TestKR_RotationHiccup(t *testing.T) {
	if testing.Short() {
		t.Skip("real WireGuard over netsim; slow")
	}
	type tc struct {
		path string
		late time.Duration
		low  bool
	}
	// Under the race detector the timings mean nothing (gVisor's netstack
	// is orders of magnitude slower, see e2e's raceSlowdown), and
	// wireguard-go's netstack TUN races with itself when it is closed while
	// gVisor still sends (netTun.Close closes the channel WriteNotify sends
	// on: TCP retransmissions in flight at teardown).
	if krRace() {
		t.Skip("timings under -race are meaningless; netstack's Close races with in-flight TCP")
	}
	lates := []time.Duration{0, 300 * time.Millisecond, time.Second}
	slots := make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/4))
	var cases []tc
	for _, p := range []string{"direct", "relay"} {
		for _, late := range lates {
			for _, low := range []bool{true, false} {
				cases = append(cases, tc{p, late, low})
			}
		}
	}
	var (
		mu  sync.Mutex
		out []string
	)
	t.Cleanup(func() {
		sort.Strings(out)
		t.Logf("rotation gaps (bound %s):\n  %s", krHiccupMax, strings.Join(out, "\n  "))
	})
	for _, c := range cases {
		name := fmt.Sprintf("%s/late=%s/low=%v", c.path, c.late, c.low)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			slots <- struct{}{}
			defer func() { <-slots }()
			r := krHiccup(t, c.path, c.late, c.low)
			mu.Lock()
			out = append(out, r.String())
			mu.Unlock()
			t.Log(r)
			if r.worst() >= krHiccupMax {
				t.Errorf("gap %s ≥ %s", r.worst(), krHiccupMax)
			}
		})
	}
}

// ---- the rotation state machine (fake dataplane, real control server) ----

// krSetup is a control server with network lab, a key-only peer b and an
// agent a.
func krSetup(t *testing.T, opts ...startOpt) (*ctl, *node, [32]byte) {
	t.Helper()
	c := newControl(t, func(cfg *control.Config) { cfg.Inactivity = 1000 * time.Hour })
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	_, bk := c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, Name: "a"}).start(c.clk, opts...)
	eventually(t, 5*time.Second, "peer applied", func() bool { return n.hasPeer(bk) })
	return c, n, bk
}

func krNodeID(t *testing.T, c *ctl, name string) string {
	t.Helper()
	for _, n := range c.nodes("lab") {
		if n.Name == name {
			return n.ID
		}
	}
	t.Fatalf("no node %s", name)
	return ""
}

func krPubOf(t *testing.T, priv string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return krB64(k.PublicKey().Bytes())
}

// An admin's request (key.rotate in the map) makes the agent rotate: new
// WireGuard key and node key, same identity, NextPrivateKey cleared,
// WireGuard on the new key, secrets never logged, and only once.
func TestKR_AgentRotatesOnRequest(t *testing.T) {
	c, n, bk := krSetup(t)
	ctx := context.Background()
	id := krNodeID(t, c, "a")
	st0 := n.state()
	if _, err := c.admin.RotateNode(ctx, "lab", id); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "rotated", func() bool { return n.state().PrivateKey != st0.PrivateKey })
	st := n.state()
	if st.NodeKey == st0.NodeKey || st.NextPrivateKey != "" || st.NodeID != st0.NodeID || st.IP != st0.IP {
		t.Fatalf("state after rotating: node key changed %v, next %v, id %s ip %s",
			st.NodeKey != st0.NodeKey, st.NextPrivateKey != "", st.NodeID, st.IP)
	}
	pub := krPubOf(t, st.PrivateKey)
	eventually(t, 5*time.Second, "server has the new key", func() bool {
		for _, nd := range c.nodes("lab") {
			if nd.ID == id {
				return nd.PublicKey == pub && nd.KeyRotatedAt != nil
			}
		}
		return false
	})
	eventually(t, 5*time.Second, "wireguard on the new key", func() bool {
		cfg, ok := n.dev.Last()
		return ok && krB64(cfg.PrivateKey[:]) == st.PrivateKey && n.hasPeer(bk)
	})
	eventually(t, 5*time.Second, "polling with the new node key", func() bool { return n.client.CurrentToken() == st.NodeKey })
	eventually(t, 5*time.Second, "status shows the rotation", func() bool {
		s, _, _ := ReadStatus(n.opts.StateDir)
		return s != nil && s.Key != nil && s.Key.RotatedAt != nil
	})
	// Once: the map no longer asks.
	time.Sleep(300 * time.Millisecond)
	if got := n.state().PrivateKey; got != st.PrivateKey {
		t.Fatal("rotated twice")
	}
	logs := n.logs.String()
	for _, secret := range []string{st0.PrivateKey, st.PrivateKey, st0.NodeKey, st.NodeKey, "rln_"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q.. in logs:\n%s", secret[:4], logs)
		}
	}
	// The old node key commits out after 5 min and is then reported.
	c.clk.Advance(6 * time.Minute)
	if err := c.srv.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := (&cc.Client{BaseURL: c.url, Token: st0.NodeKey}).Self(ctx)
	if !isCode(err, codeKeyReused) {
		t.Fatalf("old node key: %v", err)
	}
}

// The server refuses the rotation: the next key is forgotten and the node
// keeps its keys.
func TestKR_AgentRefusedRotationKeepsKeys(t *testing.T) {
	s := newStub(t)
	s.set(1)
	var calls atomic.Int32
	s.handle("POST /v1/self/rotate", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Idempotency-Key") == "" {
			t.Error("no Idempotency-Key")
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"status":409,"code":"conflict","detail":"no"}`)
	})
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	st0 := n.state()
	m := travMap(2)
	m.Key.Rotate = true
	m.Self.PublicKey = krPubOf(t, st0.PrivateKey)
	s.setMap(m)
	eventually(t, 3*time.Second, "rotation tried", func() bool { return calls.Load() > 0 })
	eventually(t, 3*time.Second, "next key forgotten", func() bool { return n.state().NextPrivateKey == "" })
	if st := n.state(); st.PrivateKey != st0.PrivateKey || st.NodeKey != st0.NodeKey {
		t.Fatal("keys changed after a refused rotation")
	}
	time.Sleep(200 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("%d attempts within the retry pause", calls.Load())
	}
}

// Crash after step 1 (NextPrivateKey on disk, the server never heard of
// it): the restart discards it and keeps the old keys.
func TestKR_ResumeDiscardsUnsentKey(t *testing.T) {
	c, n, bk := krSetup(t)
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	st := n.state()
	k, _ := newPrivateKey()
	st.NextPrivateKey = krB64(k.Bytes())
	if err := SaveState(n.opts.StateDir, st); err != nil {
		t.Fatal(err)
	}
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: n.opts.StateDir}).start(c.clk)
	eventually(t, 5*time.Second, "peer applied", func() bool { return n2.hasPeer(bk) })
	got := n2.state()
	if got.NextPrivateKey != "" || got.PrivateKey != st.PrivateKey || got.NodeKey != st.NodeKey {
		t.Fatal("unsent next key not discarded cleanly")
	}
}

// Crash after step 2 (the server rotated, its answer was lost): the
// restart replays the rotation with the old node key and switches.
func TestKR_ResumeReplaysLostAnswer(t *testing.T) {
	c, n, bk := krSetup(t)
	ctx := context.Background()
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	st := n.state()
	k, _ := newPrivateKey()
	st.NextPrivateKey = krB64(k.Bytes())
	if err := SaveState(n.opts.StateDir, st); err != nil {
		t.Fatal(err)
	}
	pub := krB64(k.PublicKey().Bytes())
	r, err := (&cc.Client{BaseURL: c.url, Token: st.NodeKey}).RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdempotencyKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: n.opts.StateDir}).start(c.clk)
	eventually(t, 5*time.Second, "peer applied", func() bool { return n2.hasPeer(bk) })
	got := n2.state()
	if got.NextPrivateKey != "" || got.PrivateKey != st.NextPrivateKey || got.NodeKey != r.NodeKey || got.IP != st.IP {
		t.Fatalf("after resume: next %v, private key switched %v, node key %v",
			got.NextPrivateKey != "", got.PrivateKey == st.NextPrivateKey, got.NodeKey == r.NodeKey)
	}
	cfg, _ := n2.dev.Last()
	if krB64(cfg.PrivateKey[:]) != got.PrivateKey {
		t.Fatal("wireguard not on the new key")
	}
}

// A node whose old key was already retired (it came back after the
// overlap): 401 key_reused, Run returns ErrKeyReused and the state stays.
func TestKR_ResumeAfterRetirementKeepsState(t *testing.T) {
	c, n, _ := krSetup(t)
	ctx := context.Background()
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	st := n.state()
	k, _ := newPrivateKey()
	st.NextPrivateKey = krB64(k.Bytes())
	if err := SaveState(n.opts.StateDir, st); err != nil {
		t.Fatal(err)
	}
	pub := krB64(k.PublicKey().Bytes())
	if _, err := (&cc.Client{BaseURL: c.url, Token: st.NodeKey}).RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdempotencyKey(pub)); err != nil {
		t.Fatal(err)
	}
	c.clk.Advance(25 * time.Hour)
	if err := c.srv.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: n.opts.StateDir}).start(c.clk)
	if err := n2.wait(5 * time.Second); !errors.Is(err, ErrKeyReused) {
		t.Fatalf("Run: %v, want ErrKeyReused", err)
	}
	if got, err := LoadState(n.opts.StateDir); err != nil || got == nil || got.NextPrivateKey != st.NextPrivateKey {
		t.Fatalf("state after key_reused: %v", err)
	}
}

// An expired machine: out of the peers' maps, 403 key_expired, waits with
// its state; renewed, it comes back with the same IP and name.
func TestKR_AgentExpiryAndRenew(t *testing.T) {
	c := newControl(t, func(cfg *control.Config) { cfg.Inactivity = 1000 * time.Hour })
	ctx := context.Background()
	c.network("lab")
	if _, err := c.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("1h")}); err != nil {
		t.Fatal(err)
	}
	key := c.authKey("lab", cc.AuthKeyCreate{})
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, Name: "a"}).start(c.clk)
	eventually(t, 5*time.Second, "running", func() bool { s, _, _ := ReadStatus(n.opts.StateDir); return s != nil && s.Phase == "running" })
	c.clk.Advance(30 * time.Minute)
	_, bk := c.peer(key, "b") // registered later: still valid when a expires
	eventually(t, 5*time.Second, "peer applied", func() bool { return n.hasPeer(bk) })
	st0 := n.state()
	eventually(t, 5*time.Second, "status has the expiry", func() bool {
		s, _, _ := ReadStatus(n.opts.StateDir)
		return s != nil && s.Key != nil && s.Key.ExpiresAt != nil && !s.Key.Expired
	})

	c.clk.Advance(30*time.Minute + time.Second)
	if err := c.srv.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "waiting for renewal", func() bool { return strings.Contains(n.logs.String(), "key expired") })
	if n.state() == nil {
		t.Fatal("state deleted")
	}
	id := krNodeID(t, c, "a")
	if _, err := c.admin.RenewNode(ctx, "lab", id); err != nil {
		t.Fatal(err)
	}
	// The agent checks again after keyExpiredMinWait.
	c.clk.Advance(keyExpiredMinWait + time.Second)
	t.Cleanup(func() {
		if t.Failed() {
			s, _, _ := ReadStatus(n.opts.StateDir)
			t.Logf("status %+v key %+v\nlogs:\n%s", s, s.Key, n.logs.String())
		}
	})
	eventually(t, 5*time.Second, "back with its peer", func() bool {
		s, _, _ := ReadStatus(n.opts.StateDir)
		return s != nil && s.Key != nil && !s.Key.Expired && len(s.Peers) == 1
	})
	if st := n.state(); st.IP != st0.IP || st.Name != st0.Name || st.NodeID != st0.NodeID {
		t.Fatalf("identity changed: %+v", st)
	}
}
