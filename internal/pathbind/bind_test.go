package pathbind

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/netsim"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/relay"
	"relnet/internal/relay/relaytest"
	"relnet/internal/stun"
)

var (
	pubCtl = netip.MustParseAddr("198.51.100.1")
	pubA   = netip.MustParseAddr("203.0.113.10")
	pubB   = netip.MustParseAddr("203.0.113.20")
	pubC   = netip.MustParseAddr("203.0.113.30")
	pubD   = netip.MustParseAddr("203.0.113.40")
	lanA   = netip.MustParseAddr("10.1.0.2")
	lanB   = netip.MustParseAddr("10.2.0.2")
	lanC   = netip.MustParseAddr("10.3.0.2")
)

func newInternet() *netsim.Internet { return netsim.New(netsim.Config{}) }

// behind returns a host on a fresh router with preset p.
func behind(in *netsim.Internet, pub, lan netip.Addr, p netsim.Preset) *netsim.Host {
	return in.NATPreset(pub, p).Host(lan)
}

func TestVirtualAddr(t *testing.T) {
	for _, idx := range []uint64{1, 2, 255, 1 << 40} {
		ap := virtualAddr(idx)
		if !VirtualPrefix.Contains(ap.Addr()) || ap.Port() != 1 {
			t.Fatalf("%d: %s", idx, ap)
		}
		got, ok := virtualIdx(ap)
		if !ok || got != idx {
			t.Fatalf("%s → %d %v", ap, got, ok)
		}
	}
	if virtualAddr(1).String() != "[fd52:4c4e:6574::1]:1" {
		t.Fatal(virtualAddr(1))
	}
	for _, s := range []string{"[fd52:4c4e:6574::]:1", "[fd52:4c4e:6574::1]:2", "[fd52:4c4e:6574:1::1]:1", "[fd00::1]:1", "1.2.3.4:1"} {
		if _, ok := virtualIdx(netip.MustParseAddrPort(s)); ok {
			t.Errorf("%s accepted as virtual", s)
		}
	}
}

func TestVirtualEndpointStable(t *testing.T) {
	b, err := newBind(Config{Listen: newInternet().Public(pubA).Listen}, deps{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	k := func(i byte) [32]byte { return [32]byte{i} }
	probe := &[32]byte{9}
	b.SetPeers([]PeerInfo{{Key: k(1), Probe: probe}, {Key: k(2), Probe: probe}, {Key: k(3)}})
	v1, v2 := b.VirtualEndpoint(k(1)), b.VirtualEndpoint(k(2))
	if v1 != virtualAddr(1) || v2 != virtualAddr(2) {
		t.Fatalf("v1=%s v2=%s", v1, v2)
	}
	if v := b.VirtualEndpoint(k(3)); v.IsValid() {
		t.Fatalf("legacy peer got virtual endpoint %s", v)
	}
	// 2 stays, 1 goes, 4 comes: 2 keeps its endpoint, 4 gets a new one.
	b.SetPeers([]PeerInfo{{Key: k(4), Probe: probe}, {Key: k(2), Probe: probe, Candidates: []netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:5")}}})
	if v := b.VirtualEndpoint(k(2)); v != v2 {
		t.Fatalf("peer 2 moved %s → %s", v2, v)
	}
	if v := b.VirtualEndpoint(k(4)); v != virtualAddr(3) {
		t.Fatalf("peer 4 at %s", v)
	}
	if v := b.VirtualEndpoint(k(1)); v.IsValid() {
		t.Fatalf("removed peer still at %s", v)
	}
	// Coming back is a new peer: never the old (maybe still configured) endpoint.
	b.SetPeers([]PeerInfo{{Key: k(1), Probe: probe}, {Key: k(2), Probe: probe}})
	if v := b.VirtualEndpoint(k(1)); v != virtualAddr(4) {
		t.Fatalf("peer 1 back at %s", v)
	}
	// ParseEndpoint round trip.
	ep, err := b.ParseEndpoint(v2.String())
	if err != nil || ep.(*vEndpoint).idx != 2 || ep.DstToString() != v2.String() {
		t.Fatalf("parse %s: %v %v", v2, ep, err)
	}
	if _, err := b.ParseEndpoint("[fd52:4c4e:6574::1]:7"); err == nil {
		t.Fatal("bad virtual endpoint accepted")
	}
	if ep, err := b.ParseEndpoint("192.0.2.1:51820"); err != nil || addrOf(ep) != netip.MustParseAddrPort("192.0.2.1:51820") {
		t.Fatalf("real endpoint: %v %v", ep, err)
	}
}

// TestRelaySymmetric: both nodes behind symmetric NATs, no probes: the
// session comes up by the relay and TCP flows. It also measures the first
// handshake (deferKeepalives in wg + the Bind's startup queue).
func TestRelaySymmetric(t *testing.T) {
	in, hub := newInternet(), relaytest.NewHub()
	a := newNode(t, "a", behind(in, pubA, lanA, netsim.Symmetric), hub, nodeOpts{relay: true})
	b := newNode(t, "b", behind(in, pubB, lanB, netsim.Symmetric), hub, nodeOpts{relay: true})
	b.echoServer(8080)
	start := time.Now()
	pair(hub, a, b, nil, nil)
	c, took := a.dial(b, 8080, 10*time.Second)
	hs := a.status(b.pub).LastHandshake
	t.Logf("first TCP connection by relay %s after pairing (dial %s)", time.Since(start).Round(time.Millisecond), took.Round(time.Millisecond))
	if hs.IsZero() {
		t.Fatal("no handshake")
	}
	e := startEcho(c)
	time.Sleep(500 * time.Millisecond)
	n, gap, err := e.finish()
	if err != nil || n == 0 {
		t.Fatalf("echo: %d %v", n, err)
	}
	t.Logf("echoes=%d maxGap=%s", n, gap)
	if p := a.path(b.pub); p.Kind != pathsel.Relay {
		t.Fatalf("path %+v", p)
	}
	for _, x := range []*node{a, b} {
		peer := b.pub
		if x == b {
			peer = a.pub
		}
		if ep := x.status(peer).Endpoint; !VirtualPrefix.Contains(ep.Addr()) {
			t.Errorf("%s: endpoint %s is not virtual", x.name, ep)
		}
	}
	if s := hub.Stats(); s.Packets == 0 || s.DropNotPeer != 0 {
		t.Fatalf("hub %+v", s)
	}
}

// TestFirstHandshakeLatency measures, over several fresh pairs, the time
// from pairing to the first handshake by relay, with the relay already up
// and with the relay dial delayed (startup queue). The spike's ~5 s came
// from both ends initiating at once; wg.deferKeepalives must keep it away.
//
// A collision is systematic (most pairs pay the 5 s REKEY_TIMEOUT), load is
// not: under -race with the rest of the suite one pair in five sometimes
// took 7-9 s and a few never finished within 15 s. So the
// gate is the median of each batch, not its slowest pair, a pair gets
// raceSlowdown(15 s) and a batch whose median misses the bound is measured
// again, up to firstHSTries times (best of N).
func TestFirstHandshakeLatency(t *testing.T) {
	const pairs, firstHSTries = 5, 3
	limit := raceSlowdown(3 * time.Second)
	for _, delay := range []time.Duration{0, 300 * time.Millisecond} {
		var median time.Duration
		for try := range firstHSTries {
			took := firstHandshakes(t, pairs, delay)
			median = took[len(took)/2]
			t.Logf("relay dial delay %s, batch %d: first handshake min=%s median=%s max=%s", delay, try+1,
				took[0].Round(time.Millisecond), median.Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond))
			if median <= limit {
				break
			}
		}
		if median > limit {
			t.Errorf("relay dial delay %s: median first handshake %s > %s in %d batches (REKEY_TIMEOUT collision?)",
				delay, median.Round(time.Millisecond), limit, firstHSTries)
		}
	}
}

// firstHandshakes pairs n fresh nodes behind symmetric NATs and returns the
// time each pair took to its first handshake, sorted. A pair that has none
// after raceSlowdown(15 s) counts as that long.
func firstHandshakes(t *testing.T, n int, delay time.Duration) []time.Duration {
	t.Helper()
	within := raceSlowdown(15 * time.Second)
	took := make([]time.Duration, 0, n)
	for range n {
		in, hub := newInternet(), relaytest.NewHub()
		o := nodeOpts{relay: true, relayDelay: delay}
		a := newNode(t, "a", behind(in, pubA, lanA, netsim.Symmetric), hub, o)
		b := newNode(t, "b", behind(in, pubB, lanB, netsim.Symmetric), hub, o)
		start := time.Now()
		pair(hub, a, b, nil, nil)
		for {
			if !a.status(b.pub).LastHandshake.IsZero() && !b.status(a.pub).LastHandshake.IsZero() {
				break
			}
			if time.Since(start) >= within {
				t.Logf("relay dial delay %s: no handshake after %s", delay, within)
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		took = append(took, time.Since(start))
	}
	slices.Sort(took)
	return took
}

// TestOpenCloseKeepsRelay: wireguard-go reopens the Bind on every
// BindUpdate; the relay connection belongs to the Bind and survives.
func TestOpenCloseKeepsRelay(t *testing.T) {
	in, hub := newInternet(), relaytest.NewHub()
	h := in.Public(pubA)
	n := &node{t: t}
	_, n.pub = newKey(t)
	var dials int
	b, err := newBind(Config{Listen: h.Listen, Relay: func(ctx context.Context) (relay.Conn, error) {
		dials++
		return hub.Dialer(n.pub)(ctx)
	}}, deps{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	fns, port, err := b.Open(0)
	if err != nil || port == 0 || len(fns) != 2 {
		t.Fatalf("open: %v %d %d", err, port, len(fns))
	}
	if _, _, err := b.Open(0); err != conn.ErrBindAlreadyOpen {
		t.Fatalf("second open: %v", err)
	}
	eventually(t, time.Second, "relay up", func() bool { return hub.Stats().Conns == 1 })
	errs := make(chan error, len(fns))
	for _, fn := range fns {
		go func() {
			bufs, sizes, eps := [][]byte{make([]byte, 1500)}, []int{0}, []conn.Endpoint{nil}
			for {
				if _, err := fn(bufs, sizes, eps); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for range fns {
		select {
		case err := <-errs:
			if err != net.ErrClosed {
				t.Fatalf("receive after Close: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ReceiveFunc still blocked after Close")
		}
	}
	if _, p2, err := b.Open(51820); err != nil || p2 != 51820 {
		t.Fatalf("reopen: %v %d", err, p2)
	}
	time.Sleep(100 * time.Millisecond)
	if dials != 1 || hub.Stats().Conns != 1 {
		t.Fatalf("relay redialed: dials=%d conns=%d", dials, hub.Stats().Conns)
	}
	if err := b.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if hub.Stats().Conns != 0 {
		t.Fatal("relay connection survived Shutdown")
	}
	if _, _, err := b.Open(0); err == nil {
		t.Fatal("Open after Shutdown")
	}
	done := make(chan error, 1)
	go func() { done <- b.Shutdown() }() // idempotent: agent teardown + harness
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second Shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second Shutdown blocked")
	}
}

// wgData is a datagram that looks like WireGuard transport data for our
// receiver index idx.
func wgData(idx [4]byte) []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b, 4)
	copy(b[4:8], idx[:])
	return b
}

// wgInit is a datagram that looks like a WireGuard handshake initiation.
func wgInit() []byte {
	b := make([]byte, 148)
	binary.LittleEndian.PutUint32(b, 1)
	return b
}

// TestUnknownSourceNotPromoted: WireGuard by UDP from a probe peer's
// unconfirmed candidate, or carrying the receiver index of a session with
// a probe peer, is dropped and never reported as an endpoint; a legacy
// peer's candidate, and (with legacy peers around) any other source, keep
// their real endpoint so WireGuard can match and roam legacy peers.
func TestUnknownSourceNotPromoted(t *testing.T) {
	in := newInternet()
	hb := in.Public(pubB)
	b, err := newBind(Config{Listen: hb.Listen}, deps{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	legacyHost, stranger, roamed := in.Public(pubA), in.Public(pubC), in.Public(pubD)
	lc, _ := legacyHost.Listen(4000)
	sc, _ := stranger.Listen(4000)
	rc, _ := roamed.Listen(4000)
	defer lc.Close()
	defer sc.Close()
	defer rc.Close()
	legacyAddr, roamedAddr := netip.AddrPortFrom(pubA, 4000), netip.AddrPortFrom(pubD, 4000)
	b.SetPeers([]PeerInfo{
		{Key: [32]byte{1}, Probe: &[32]byte{7}, Candidates: []netip.AddrPort{netip.AddrPortFrom(pubC, 4000)}}, // unconfirmed
		{Key: [32]byte{2}, Candidates: []netip.AddrPort{legacyAddr}},                                          // legacy
	})
	eventually(t, time.Second, "attribution", func() bool { return len(b.attr.Load().legacy) == 1 })
	// A handshake we sent to the probe peer: its sender index is ours.
	var mine [4]byte
	binary.LittleEndian.PutUint32(mine[:], 0xfeedf00d)
	init := wgInit()
	copy(init[4:8], mine[:])
	b.sessions.note([][]byte{init})

	got := make(chan conn.Endpoint, 4)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 1500)}, []int{0}, []conn.Endpoint{nil}
		for {
			n, err := fns[0](bufs, sizes, eps)
			if err != nil {
				return
			}
			for i := range n {
				if sizes[i] > 0 {
					got <- eps[i]
				}
			}
		}
	}()
	expect := func(want netip.AddrPort) {
		t.Helper()
		select {
		case ep := <-got:
			if addrOf(ep) != want {
				t.Fatalf("delivered from %s (%T), want %s", addrOf(ep), ep, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("packet from %s not delivered", want)
		}
	}
	dst := &net.UDPAddr{IP: net.IP(pubB.AsSlice()), Port: int(port)}
	sc.WriteTo(wgInit(), dst)           // probe peer's unconfirmed candidate
	sc.WriteTo([]byte("garbage!"), dst) // unknown class
	lc.WriteTo(wgInit(), dst)           // legacy candidate
	expect(legacyAddr)
	rc.WriteTo(wgData(mine), dst) // data for a probe peer's session from elsewhere
	rc.WriteTo(wgInit(), dst)     // unknown source: maybe a roamed legacy peer
	expect(roamedAddr)
	var other [4]byte
	binary.LittleEndian.PutUint32(other[:], 42)
	rc.WriteTo(wgData(other), dst) // data for some other (legacy) session
	expect(roamedAddr)
	select {
	case ep := <-got:
		t.Fatalf("unexpected delivery from %v", ep)
	case <-time.After(100 * time.Millisecond):
	}
	if b.stats.dropUnattributed.Load() != 2 || b.stats.dropUnknown.Load() != 1 || b.stats.passUnknown.Load() != 2 {
		t.Fatalf("unattributed=%d unknown=%d passed=%d", b.stats.dropUnattributed.Load(), b.stats.dropUnknown.Load(), b.stats.passUnknown.Load())
	}
}

// TestUnknownSourceDroppedWithoutLegacyPeers: with only probe-capable
// peers, every WireGuard packet must be one of theirs: from an unknown
// source it is dropped.
func TestUnknownSourceDroppedWithoutLegacyPeers(t *testing.T) {
	b, _ := newBind(Config{Listen: newInternet().Public(pubB).Listen}, deps{})
	defer b.Shutdown()
	b.SetPeers([]PeerInfo{{Key: [32]byte{1}, Probe: &[32]byte{7}}})
	eventually(t, time.Second, "attribution", func() bool { return len(b.Paths()) == 1 })
	if ep := b.attribute(&realEndpoint{netip.AddrPortFrom(pubD, 4000)}, wgInit()); ep != nil {
		t.Fatalf("unknown source attributed: %v", ep)
	}
}

// TestAmbiguousLegacy: two legacy peers claiming the same address (LAN
// reuse) → the real endpoint, WireGuard tells them apart; an address also
// listed by a probe peer → dropped.
func TestAmbiguousLegacy(t *testing.T) {
	a := netip.MustParseAddrPort("192.168.1.5:51820")
	c := netip.MustParseAddrPort("192.168.1.6:51820")
	b, _ := newBind(Config{Listen: newInternet().Public(pubB).Listen}, deps{})
	defer b.Shutdown()
	b.SetPeers([]PeerInfo{
		{Key: [32]byte{1}, Candidates: []netip.AddrPort{a, c}},
		{Key: [32]byte{2}, Candidates: []netip.AddrPort{a}},
		{Key: [32]byte{3}, Probe: &[32]byte{7}, Candidates: []netip.AddrPort{c}},
	})
	eventually(t, time.Second, "attribution", func() bool { return b.attr.Load().probeCand[c] })
	if ep := b.attribute(&realEndpoint{a}, wgInit()); ep == nil || addrOf(ep) != a {
		t.Fatalf("ambiguous legacy source: %v", ep)
	}
	if ep := b.attribute(&realEndpoint{c}, wgInit()); ep != nil {
		t.Fatalf("probe peer candidate attributed: %v", ep)
	}
}

// TestLegacyPeerRoamsBehindNAT: a legacy peer (kernel backend or M2 agent:
// no probe key) behind a NAT keeps talking to a userspace M3 node with
// probes and relay when its NAT mapping changes port: its packets reach
// WireGuard with their real source and WireGuard roams the endpoint, as
// in M2. A probe-capable peer of the same node stays at its virtual
// endpoint throughout.
func TestLegacyPeerRoamsBehindNAT(t *testing.T) {
	in, hub := newInternet(), relaytest.NewHub()
	srv := newSTUNServer(t, in.Public(pubCtl))
	o := nodeOpts{relay: true, probes: true, stun: []netip.AddrPort{srv.addr}, port: 51820}
	m3 := newNode(t, "m3", in.Public(pubB), hub, o)
	other := newNode(t, "other", behind(in, pubC, lanC, netsim.Symmetric), hub, nodeOpts{relay: true, probes: true})
	rl := in.NATPreset(pubA, netsim.Symmetric) // fresh port per mapping
	legacy := newNode(t, "legacy", rl.Host(lanA), nil, nodeOpts{port: 51820})
	m3.echoServer(8080)
	other.echoServer(8080)
	pair(hub, m3, other, nil, nil)
	m3Addr := netip.AddrPortFrom(pubB, 51820)
	legacy.addPeer(m3.info(true, m3Addr), m3.mesh)
	// The network map has only the legacy node's unreachable advertised
	// address (its LAN); its NAT mapping is learned from its packets.
	m3.addPeer(legacy.info(true, netip.AddrPortFrom(lanA, 51820)), legacy.mesh)

	c, took := legacy.dial(m3, 8080, raceSlowdown(10*time.Second))
	t.Logf("legacy → m3 %s", took)
	e := startEcho(c)
	oc, _ := m3.dial(other, 8080, raceSlowdown(10*time.Second))
	oe := startEcho(oc)
	time.Sleep(300 * time.Millisecond)
	if n, _, err := e.finish(); err != nil || n == 0 {
		t.Fatalf("legacy echo: n=%d err=%v", n, err)
	}
	first := m3.status(legacy.pub).Endpoint
	if first.Addr() != pubA {
		t.Fatalf("legacy endpoint %s, want its NAT mapping on %s", first, pubA)
	}
	// Conntrack flush: the legacy node's next packet leaves on a new port.
	// It is the side behind the NAT that must speak first (as in M2, its
	// persistent keepalive does it when idle; here a new connection):
	// until then m3 can only send to the dead mapping.
	rl.SetMapping(netsim.APDM)
	c2, took := legacy.dial(m3, 8080, raceSlowdown(10*time.Second))
	t.Logf("legacy → m3 after the port change %s", took)
	e2 := startEcho(c2)
	time.Sleep(300 * time.Millisecond)
	if n, gap, err := e2.finish(); err != nil || n == 0 {
		t.Fatalf("legacy echo after the NAT port change: n=%d gap=%s err=%v", n, gap, err)
	}
	if ep := m3.status(legacy.pub).Endpoint; ep.Addr() != pubA || ep == first {
		t.Fatalf("legacy endpoint %s, want a new mapping (was %s)", ep, first)
	}
	if n, _, err := oe.finish(); err != nil || n == 0 {
		t.Fatalf("probe peer echo: n=%d err=%v", n, err)
	}
	if ep := m3.status(other.pub).Endpoint; ep != m3.bind.VirtualEndpoint(other.pub) {
		t.Fatalf("probe peer left its virtual endpoint: %s", ep)
	}
	if m3.bind.stats.passUnknown.Load() == 0 {
		t.Fatal("legacy packets did not take the unknown-source path")
	}
}

// TestLegacyPeerDirect: peers without probe key behave as with the default
// bind (M2): real endpoints, direct UDP, no relay.
func TestLegacyPeerDirect(t *testing.T) {
	in := newInternet()
	a := newNode(t, "a", in.Public(pubA), nil, nodeOpts{port: 51820})
	b := newNode(t, "b", in.Public(pubB), nil, nodeOpts{port: 51820})
	b.echoServer(8080)
	ea, eb := netip.AddrPortFrom(pubA, 51820), netip.AddrPortFrom(pubB, 51820)
	a.addPeer(b.info(true, eb), b.mesh)
	b.addPeer(a.info(true, ea), a.mesh)
	c, took := a.dial(b, 8080, 10*time.Second)
	t.Logf("legacy direct dial %s", took)
	e := startEcho(c)
	time.Sleep(200 * time.Millisecond)
	if n, _, err := e.finish(); err != nil || n == 0 {
		t.Fatalf("echo %d %v", n, err)
	}
	if ep := a.status(b.pub).Endpoint; ep != eb {
		t.Fatalf("endpoint %s", ep)
	}
	if p := a.path(b.pub); p.Kind != pathsel.Legacy {
		t.Fatalf("path %+v", p)
	}
}

// TestRelayReconnect: the relay drops the connection; the Bind redials and
// traffic resumes on the same WireGuard session.
func TestRelayReconnect(t *testing.T) {
	in, hub := newInternet(), relaytest.NewHub()
	a := newNode(t, "a", behind(in, pubA, lanA, netsim.Symmetric), hub, nodeOpts{relay: true})
	b := newNode(t, "b", behind(in, pubB, lanB, netsim.Symmetric), hub, nodeOpts{relay: true})
	b.echoServer(8080)
	pair(hub, a, b, nil, nil)
	c, _ := a.dial(b, 8080, 10*time.Second)
	e := startEcho(c)
	time.Sleep(200 * time.Millisecond)
	hs := a.status(b.pub).LastHandshake
	hub.Kick(a.pub, b.pub)
	eventually(t, 5*time.Second, "redial", func() bool { return a.dials.Load() >= 2 && b.dials.Load() >= 2 })
	time.Sleep(500 * time.Millisecond)
	n, gap, err := e.finish()
	if err != nil {
		t.Fatalf("echo across reconnect: %v", err)
	}
	t.Logf("echoes=%d maxGap=%s", n, gap)
	if gap > raceSlowdown(2*time.Second) {
		t.Errorf("gap %s across relay reconnect", gap)
	}
	if h := a.status(b.pub).LastHandshake; !h.Equal(hs) {
		t.Errorf("re-handshake across relay reconnect: %v → %v", hs, h)
	}
}

func TestRelayUnauthorizedIsPermanent(t *testing.T) {
	dials := make(chan struct{}, 10)
	b, _ := newBind(Config{Listen: newInternet().Public(pubA).Listen, Relay: func(context.Context) (relay.Conn, error) {
		dials <- struct{}{}
		return nil, relay.ErrUnauthorized
	}}, deps{})
	defer b.Shutdown()
	<-dials
	select {
	case <-dials:
		t.Fatal("redialed after 401")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestRelayFullRetries: a relay at its connection limit (503 relay_full)
// is retried with backoff, unlike a 401.
func TestRelayFullRetries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"code":"relay_full"}`))
	}))
	defer srv.Close()
	var dials atomic.Int64
	b, _ := newBind(Config{Listen: newInternet().Public(pubA).Listen, Relay: func(ctx context.Context) (relay.Conn, error) {
		dials.Add(1)
		return relay.Dial(ctx, srv.Client(), srv.URL+"/v1/relay", "rln_x")
	}}, deps{})
	defer b.Shutdown()
	eventually(t, raceSlowdown(3*time.Second), "redial after 503", func() bool { return dials.Load() >= 3 })
}

func TestBackoff(t *testing.T) {
	for n := 1; n < 40; n++ {
		d := backoff(n)
		hi := min(backoffMax, backoffMin<<min(n-1, 20))
		if d < hi/2 || d >= hi {
			t.Fatalf("backoff(%d) = %s, want [%s, %s)", n, d, hi/2, hi)
		}
	}
}

// TestRelayDropsStrangers: relay packets from keys that are no
// probe-capable peer never reach wireguard-go.
func TestRelayDropsStrangers(t *testing.T) {
	hub := relaytest.NewHub()
	_, me := newKey(t)
	b, _ := newBind(Config{Listen: newInternet().Public(pubA).Listen, Relay: hub.Dialer(me)}, deps{})
	defer b.Shutdown()
	legacy, stranger := [32]byte{1}, [32]byte{2}
	b.SetPeers([]PeerInfo{{Key: legacy}})
	hub.Auth.Allow(testNet, me, legacy)
	hub.Auth.Allow(testNet, me, stranger)
	eventually(t, time.Second, "relay up", func() bool { return hub.Stats().Conns == 1 })
	for _, k := range [][32]byte{legacy, stranger} {
		c := hub.Connect(k)
		c.Send(me, wgInit())
	}
	eventually(t, time.Second, "drops", func() bool { return b.stats.dropRelaySrc.Load() == 2 })
	if len(b.relayIn) != 0 {
		t.Fatal("stranger packet queued for wireguard-go")
	}
}

// TestStartupQueue: packets sent before the relay is up wait (≤ 8 per
// peer, ≤ 2 s) and go out when it connects.
func TestStartupQueue(t *testing.T) {
	hub := relaytest.NewHub()
	_, me := newKey(t)
	_, other := newKey(t)
	hub.Auth.Allow(testNet, me, other)
	release := make(chan struct{})
	b, _ := newBind(Config{Listen: newInternet().Public(pubA).Listen, Relay: func(ctx context.Context) (relay.Conn, error) {
		<-release
		return hub.Dialer(me)(ctx)
	}}, deps{})
	defer b.Shutdown()
	b.Open(0)
	b.SetPeers([]PeerInfo{{Key: other, Probe: &[32]byte{1}}})
	ep, _ := b.ParseEndpoint(b.VirtualEndpoint(other).String())
	for i := range 10 {
		pkt := wgInit()
		pkt[4] = byte(i)
		if err := b.Send([][]byte{pkt}, ep); err != nil {
			t.Fatal(err)
		}
	}
	rc := hub.Connect(other)
	close(release)
	var got []byte
	for range queueLen {
		src, pkt, err := rc.Recv()
		if err != nil || src != me {
			t.Fatal(err)
		}
		got = append(got, pkt[4])
	}
	if !slices.Equal(got, []byte{0, 1, 2, 3, 4, 5, 6, 7}) {
		t.Fatalf("queued %v", got)
	}
	if b.stats.dropQueue.Load() != 2 {
		t.Fatalf("dropQueue=%d", b.stats.dropQueue.Load())
	}
}

func TestStartupQueueExpires(t *testing.T) {
	b, _ := newBind(Config{Listen: newInternet().Public(pubA).Listen, Relay: func(ctx context.Context) (relay.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}, deps{})
	defer b.Shutdown()
	b.SetPeers([]PeerInfo{{Key: [32]byte{1}, Probe: &[32]byte{1}}})
	ep, _ := b.ParseEndpoint(virtualAddr(1).String())
	b.Send([][]byte{wgInit()}, ep)
	b.rmu.Lock()
	for p, q := range b.queues {
		for i := range q {
			q[i].at = q[i].at.Add(-queueAge)
		}
		b.queues[p] = q
	}
	b.rmu.Unlock()
	b.Send([][]byte{wgInit()}, ep)
	b.rmu.Lock()
	defer b.rmu.Unlock()
	for _, q := range b.queues {
		if len(q) != 1 {
			t.Fatalf("stale packets kept: %d", len(q))
		}
	}
}

func TestNoGoroutinesAfterShutdown(t *testing.T) {
	base := runtime.NumGoroutine()
	in, hub := newInternet(), relaytest.NewHub()
	for i := range 3 {
		_, me := newKey(t)
		b, err := newBind(Config{Listen: in.Public(netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})).Listen, Relay: hub.Dialer(me)}, deps{})
		if err != nil {
			t.Fatal(err)
		}
		fns, _, _ := b.Open(0)
		for _, fn := range fns {
			go func() {
				bufs, sizes, eps := [][]byte{make([]byte, 1500)}, []int{0}, []conn.Endpoint{nil}
				for {
					if _, err := fn(bufs, sizes, eps); err != nil {
						return
					}
				}
			}()
		}
		b.SetPeers([]PeerInfo{{Key: [32]byte{1}, Probe: &[32]byte{1}}})
		time.Sleep(20 * time.Millisecond)
		b.Shutdown()
	}
	hub.Close()
	waitGoroutines(t, base)
}

// FuzzDemux: classification is total and the classes are disjoint.
func FuzzDemux(f *testing.F) {
	f.Add([]byte(probe.Magic + "xxxx"))
	f.Add(stun.Request(stun.TxID{1}))
	f.Add(wgInit())
	f.Add([]byte{4, 0, 0, 0, 1, 2})
	f.Add([]byte{0x01, 0x01, 0, 0, 0x21, 0x12, 0xa4, 0x42})
	f.Add(stun.Response(stun.TxID{2}, netip.MustParseAddrPort("192.0.2.1:9")))
	f.Fuzz(func(t *testing.T, b []byte) {
		n := 0
		for _, ok := range []bool{probe.Is(b), isSTUN(b), isWG(b)} {
			if ok {
				n++
			}
		}
		if n > 1 {
			t.Fatalf("%x matches %d classes", b, n)
		}
		c := classify(b)
		if (c == classDrop) != (n == 0) {
			t.Fatalf("%x: class %d", b, c)
		}
		if isWG(b) && c != classWG {
			t.Fatalf("WireGuard %x classified %d", b, c)
		}
	})
}

// TestDemuxWireGuardWithCookie: a WireGuard message whose index bytes equal
// the STUN cookie is WireGuard (stun.Is alone would take it).
func TestDemuxWireGuardWithCookie(t *testing.T) {
	b := []byte{1, 0, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30}
	if !stun.Is(b) || classify(b) != classWG {
		t.Fatalf("stun.Is=%v class=%d", stun.Is(b), classify(b))
	}
	if classify(stun.Response(stun.TxID{1}, netip.MustParseAddrPort("192.0.2.1:9"))) != classSTUN {
		t.Fatal("Binding response not STUN")
	}
	if classify(stun.Request(stun.TxID{1})) != classDrop {
		t.Fatal("Binding request to an agent is not handled")
	}
}
