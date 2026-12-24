package pathbind

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"relnet/internal/netsim"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/relay/relaytest"
)

// trav is a NAT traversal scenario: a control host with STUN, the relay
// hub and two nodes with probes behind the given routers.
type trav struct {
	in     *netsim.Internet
	hub    *relaytest.Hub
	stun   *stunServer
	a, b   *node
	ra, rb *netsim.Router
	// what each node had published when the candidates were exchanged
	aCands, bCands []netip.AddrPort
}

func newTrav(t *testing.T, pa, pb netsim.Preset) *trav {
	t.Helper()
	in, hub := newInternet(), relaytest.NewHub()
	srv := newSTUNServer(t, in.Public(pubCtl))
	x := &trav{in: in, hub: hub, stun: srv}
	x.ra, x.rb = in.NATPreset(pubA, pa), in.NATPreset(pubB, pb)
	o := nodeOpts{relay: true, probes: true, stun: []netip.AddrPort{srv.addr}}
	x.a = newNode(t, "a", x.ra.Host(lanA), hub, o)
	x.b = newNode(t, "b", x.rb.Host(lanB), hub, o)
	return x
}

// start pairs the nodes (relay first, no candidates yet), waits until both
// know their STUN mappings and hands them over as the control would.
func (x *trav) start(t *testing.T) {
	t.Helper()
	pair(x.hub, x.a, x.b, nil, nil)
	for _, n := range []*node{x.a, x.b} {
		eventually(t, raceSlowdown(3*time.Second), n.name+" STUN mapping", func() bool {
			return slices.ContainsFunc(n.bind.Candidates(), func(c netip.AddrPort) bool {
				return c.Addr() == pubA || c.Addr() == pubB
			})
		})
	}
	x.aCands, x.bCands = x.a.bind.Candidates(), x.b.bind.Candidates()
	exchange(x.a, x.b)
}

func (x *trav) waitPath(t *testing.T, k pathsel.Kind, d time.Duration) time.Duration {
	t.Helper()
	return eventually(t, raceSlowdown(d), "path "+string(k), func() bool {
		return x.a.path(x.b.pub).Kind == k && x.b.path(x.a.pub).Kind == k
	})
}

// TestPortRestrictedDirect: pr↔pr (Linux MASQUERADE) punches through to
// direct UDP in < 3 s once both know each other's mapping.
func TestPortRestrictedDirect(t *testing.T) {
	x := newTrav(t, netsim.PortRestricted, netsim.PortRestricted)
	x.b.echoServer(8080)
	x.start(t)
	took := x.waitPath(t, pathsel.Direct, 3*time.Second)
	t.Logf("pr↔pr direct %s after the candidates arrived (a→%s, b→%s)", took.Round(time.Millisecond), x.a.path(x.b.pub).Addr, x.b.path(x.a.pub).Addr)
	if got := x.a.path(x.b.pub).Addr; got.Addr() != pubB {
		t.Fatalf("a's direct path %s", got)
	}
	c, _ := x.a.dial(x.b, 8080, 10*time.Second)
	relayed := x.hub.Stats().Packets
	e := startEcho(c)
	time.Sleep(300 * time.Millisecond)
	if n, _, err := e.finish(); err != nil || n == 0 {
		t.Fatalf("echo %d %v", n, err)
	}
	if got := x.hub.Stats().Packets - relayed; got > 2 {
		t.Errorf("%d packets went by the relay on a direct path", got)
	}
}

// TestFullConeSymmetricDirect: the full-cone end learns the symmetric
// end's per-destination mapping from its pings (peer-reflexive).
func TestFullConeSymmetricDirect(t *testing.T) {
	x := newTrav(t, netsim.FullCone, netsim.Symmetric)
	x.start(t)
	took := x.waitPath(t, pathsel.Direct, 5*time.Second)
	t.Logf("fullcone↔sym direct after %s (a→%s)", took.Round(time.Millisecond), x.a.path(x.b.pub).Addr)
	if slices.Contains(x.bCands, x.a.path(x.b.pub).Addr) {
		t.Fatalf("a uses b's STUN mapping %s: should be the peer-reflexive address", x.a.path(x.b.pub).Addr)
	}
}

// TestPortRestrictedSymmetricRelay: pr↔sym cannot punch; the pair stays
// on the relay for 15 s with a bounded number of pings.
func TestPortRestrictedSymmetricRelay(t *testing.T) {
	t.Parallel()
	x := newTrav(t, netsim.PortRestricted, netsim.Symmetric)
	x.b.echoServer(8080)
	x.start(t)
	c, _ := x.a.dial(x.b, 8080, 10*time.Second)
	e := startEcho(c)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if pa, pb := x.a.path(x.b.pub), x.b.path(x.a.pub); pa.Kind != pathsel.Relay || pb.Kind != pathsel.Relay {
			t.Fatalf("left the relay: a=%+v b=%+v", pa, pb)
		}
		time.Sleep(100 * time.Millisecond)
	}
	n, gap, err := e.finish()
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	pings := x.a.pings() + x.b.pings()
	t.Logf("pr↔sym: relay for 15 s, echoes=%d maxGap=%s, %d pings in total", n, gap, pings)
	// With traffic: the start schedule (6) then every 2 s (≈ 6), per
	// candidate (≤ 2 here) and side, plus pings back on call-me/new addresses.
	if pings > 80 {
		t.Errorf("%d pings in 15 s", pings)
	}
}

// TestBlockUDPRelay: a router dropping all UDP leaves only the relay.
func TestBlockUDPRelay(t *testing.T) {
	in, hub := newInternet(), relaytest.NewHub()
	srv := newSTUNServer(t, in.Public(pubCtl))
	o := nodeOpts{relay: true, probes: true, stun: []netip.AddrPort{srv.addr}}
	a := newNode(t, "a", behind(in, pubA, lanA, netsim.BlockUDP), hub, o)
	b := newNode(t, "b", in.Public(pubB), hub, o)
	b.echoServer(8080)
	pair(hub, a, b, nil, nil)
	eventually(t, raceSlowdown(3*time.Second), "b STUN", func() bool { return len(b.bind.Candidates()) > 0 })
	exchange(a, b)
	c, _ := a.dial(b, 8080, 10*time.Second)
	e := startEcho(c)
	time.Sleep(2 * time.Second)
	if n, _, err := e.finish(); err != nil || n == 0 {
		t.Fatalf("echo %d %v", n, err)
	}
	if pa, pb := a.path(b.pub), b.path(a.pub); pa.Kind != pathsel.Relay || pb.Kind != pathsel.Relay {
		t.Fatalf("a=%+v b=%+v", pa, pb)
	}
	if c := a.bind.Candidates(); slices.ContainsFunc(c, func(x netip.AddrPort) bool { return x.Addr() == pubA }) {
		t.Fatalf("STUN through a UDP-blocking router: %v", c)
	}
}

// TestRelayToDirectKeepsSession: TCP keeps flowing while the pair moves
// from the relay to direct UDP, without a new handshake, and wireguard-go
// keeps the virtual endpoint although packets now come from a real one.
func TestRelayToDirectKeepsSession(t *testing.T) {
	x := newTrav(t, netsim.PortRestricted, netsim.PortRestricted)
	x.b.echoServer(8080)
	pair(x.hub, x.a, x.b, nil, nil)
	c, _ := x.a.dial(x.b, 8080, 10*time.Second)
	e := startEcho(c)
	time.Sleep(300 * time.Millisecond)
	hsA, hsB := x.a.status(x.b.pub).LastHandshake, x.b.status(x.a.pub).LastHandshake
	eventually(t, raceSlowdown(3*time.Second), "STUN", func() bool {
		return len(x.a.bind.Candidates()) > 1 && len(x.b.bind.Candidates()) > 1
	})
	exchange(x.a, x.b)
	x.waitPath(t, pathsel.Direct, 3*time.Second)
	relayed := x.hub.Stats().Packets
	time.Sleep(time.Second)
	n, gap, err := e.finish()
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	t.Logf("relay→direct: echoes=%d maxGap=%s", n, gap)
	if gap > raceSlowdown(time.Second) {
		t.Errorf("TCP stalled %s across the switch", gap)
	}
	if got := x.hub.Stats().Packets - relayed; got > 4 {
		t.Errorf("%d packets by relay after the switch", got)
	}
	if h := x.a.status(x.b.pub).LastHandshake; !h.Equal(hsA) {
		t.Errorf("a re-handshook: %v → %v", hsA, h)
	}
	if h := x.b.status(x.a.pub).LastHandshake; !h.Equal(hsB) {
		t.Errorf("b re-handshook: %v → %v", hsB, h)
	}
	if ep := x.a.status(x.b.pub).Endpoint; ep != x.a.bind.VirtualEndpoint(x.b.pub) {
		t.Errorf("a's wg endpoint %s, want the virtual one", ep)
	}
	if ep := x.b.status(x.a.pub).Endpoint; ep != x.b.bind.VirtualEndpoint(x.a.pub) {
		t.Errorf("b's wg endpoint %s, want the virtual one", ep)
	}
}

// TestDirectCutFallsBackToRelay: the direct path dies under traffic; the
// pair goes back to the relay in < 10 s and TCP survives.
func TestDirectCutFallsBackToRelay(t *testing.T) {
	for _, cut := range []string{"block", "partition"} {
		t.Run(cut, func(t *testing.T) {
			x := newTrav(t, netsim.PortRestricted, netsim.PortRestricted)
			x.b.echoServer(8080)
			x.start(t)
			x.waitPath(t, pathsel.Direct, 3*time.Second)
			c, _ := x.a.dial(x.b, 8080, 10*time.Second)
			e := startEcho(c)
			time.Sleep(500 * time.Millisecond)
			hs := x.a.status(x.b.pub).LastHandshake
			if cut == "block" {
				x.ra.Block(true)
			} else {
				x.in.Partition(x.a.host, x.b.host, true)
			}
			took := x.waitPath(t, pathsel.Relay, 10*time.Second)
			time.Sleep(time.Second)
			n, gap, err := e.finish()
			t.Logf("%s: relay after %s; echoes=%d maxGap=%s", cut, took.Round(time.Millisecond), n, gap)
			if err != nil {
				t.Fatalf("TCP lost: %v", err)
			}
			if h := x.a.status(x.b.pub).LastHandshake; !h.Equal(hs) {
				t.Errorf("re-handshake: %v → %v", hs, h)
			}
		})
	}
}

// TestForgedProbeIgnored: probes that do not open (forged sender, bad
// tag, replay) never change a path or make a source attributable.
func TestForgedProbeIgnored(t *testing.T) {
	x := newTrav(t, netsim.FullCone, netsim.FullCone)
	pair(x.hub, x.a, x.b, nil, nil)
	attacker := x.in.Public(pubC)
	pc, _ := attacker.Listen(4000)
	defer pc.Close()
	// a believes b may be at the attacker's address.
	x.a.update(x.b.info(false, netip.AddrPortFrom(pubC, 4000)))
	dst := &net.UDPAddr{IP: net.IP(pubA.AsSlice()), Port: int(x.a.port())}
	// The attacker answers a's pings with forged pongs and pings of its
	// own, all claiming b's probe key, and sends WireGuard.
	_, attackerPub := newKey(t)
	forger := newFakeBox(x.b.probe) // right sender key, wrong secret
	forger.SetPeers([][32]byte{x.a.probe, attackerPub})
	buf := make([]byte, 2048)
	pc.SetReadDeadline(time.Now().Add(raceSlowdown(2 * time.Second)))
	for range 3 {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("a did not ping the listed address: %v", err)
		}
		var id [12]byte
		copy(id[:], buf[probe.HeaderLen:n]) // garbage: the forger cannot read a's ping
		for _, k := range []probe.Kind{probe.Pong, probe.Ping} {
			pkt, _ := forger.Seal(attackerPub, probe.Msg{Kind: k, TxID: id, Observed: netip.AddrPortFrom(pubC, 4000)})
			pc.WriteTo(pkt, dst)
		}
		pc.WriteTo(wgInit(), dst)
	}
	time.Sleep(200 * time.Millisecond)
	if p := x.a.path(x.b.pub); p.Kind != pathsel.Relay {
		t.Fatalf("path moved to %+v", p)
	}
	if _, ok := x.a.bind.attr.Load().reflexive[netip.AddrPortFrom(pubC, 4000)]; ok {
		t.Fatal("forged probe made the attacker attributable")
	}
	if x.a.bind.stats.dropUnattributed.Load() < 3 {
		t.Fatalf("WireGuard from the attacker: unattributed=%d", x.a.bind.stats.dropUnattributed.Load())
	}
}

// TestFalseObservedNotPublished: a pong whose observed address is not on
// our STUN mapping's IP stays a local hint.
func TestFalseObservedNotPublished(t *testing.T) {
	in := newInternet()
	srv := newSTUNServer(t, in.Public(pubCtl))
	o := nodeOpts{probes: true, stun: []netip.AddrPort{srv.addr}}
	a := newNode(t, "a", behind(in, pubA, lanA, netsim.FullCone), nil, o)
	aSelf := a.probe
	eventually(t, raceSlowdown(3*time.Second), "STUN", func() bool { return len(a.bind.Candidates()) == 2 })
	before := a.bind.Candidates()

	// A fake peer b at pubB answers a's pings with lying pongs.
	bh := in.Public(pubB)
	pc, _ := bh.Listen(5000)
	defer pc.Close()
	bBox, bPub := peerBox(t, aSelf)
	_, bKey := newKey(t)
	a.bind.SetPeers([]PeerInfo{{Key: bKey, Probe: &bPub, Candidates: []netip.AddrPort{netip.AddrPortFrom(pubB, 5000)}}})
	lies := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.66:666"), netip.AddrPortFrom(pubA, 1)}
	buf := make([]byte, 2048)
	answered := 0
	pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	for answered < len(lies) {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no ping from a: %v", err)
		}
		_, m, err := bBox.Open(buf[:n])
		if err != nil || m.Kind != probe.Ping {
			continue
		}
		pkt, _ := bBox.Seal(aSelf, probe.Msg{Kind: probe.Pong, TxID: m.TxID, Observed: lies[answered]})
		pc.WriteTo(pkt, from)
		answered++
	}
	time.Sleep(300 * time.Millisecond)
	got := a.bind.Candidates()
	if slices.Contains(got, lies[0]) {
		t.Fatalf("observed address off the STUN IP published: %v", got)
	}
	if !slices.Contains(got, lies[1]) {
		t.Fatalf("observed address on the STUN IP not published: %v (before %v)", got, before)
	}
}

// TestCallMeFiltered: a call-me (by relay) only makes us probe
// candidates on IPs the control already lists for that peer.
func TestCallMeFiltered(t *testing.T) {
	in := newInternet()
	a := newNode(t, "a", in.Public(pubA), nil, nodeOpts{probes: true})
	bBox, bPub := peerBox(t, a.probe)
	_, bKey := newKey(t)
	known := netip.AddrPortFrom(pubB, 7000)
	a.bind.SetPeers([]PeerInfo{{Key: bKey, Probe: &bPub, Candidates: []netip.AddrPort{known}}})
	listen := func(h *netsim.Host, port uint16) net.PacketConn {
		pc, err := h.Listen(port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	victim := listen(in.Public(pubC), 9999)
	other := listen(in.Public(pubB), 7001)
	time.Sleep(raceSlowdown(500 * time.Millisecond)) // let the start schedule pass
	pkt, _ := bBox.Seal(a.probe, probe.Msg{Kind: probe.CallMe, TxID: [12]byte{1},
		Candidates: []netip.AddrPort{netip.AddrPortFrom(pubC, 9999), netip.AddrPortFrom(pubB, 7001)}})
	a.bind.mu.RLock()
	p := a.bind.peers[bKey]
	a.bind.mu.RUnlock()
	a.bind.post(event{kind: evProbeRelay, data: pkt, peer: p})
	other.SetReadDeadline(time.Now().Add(raceSlowdown(time.Second)))
	if _, _, err := other.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatalf("listed IP not probed after call-me: %v", err)
	}
	victim.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := victim.ReadFrom(make([]byte, 2048)); err == nil {
		t.Fatalf("a probed an IP the control never listed (%d bytes)", n)
	}
}

// peerBox returns a probe box and public key for a fake peer that talks to
// self .
func peerBox(t *testing.T, self [32]byte) (probe.Box, [32]byte) {
	t.Helper()
	k, err := probe.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	box, pub := probe.NewBox(k), k.Public()
	box.SetPeers([][32]byte{self})
	return box, pub
}

func (n *node) pings() uint64 { return n.bind.stats.pings.Load() }
