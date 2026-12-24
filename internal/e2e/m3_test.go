package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/netsim"
	"relnet/internal/pathsel"
	"relnet/internal/relay"
)

// M3 scenarios (matrix of §8). M3a = relay
// (A1, A2, P1, B1, C1); M3b = direct (+ P2, P3, B2, B3, C2). Every test
// builds its own control server and netsim internet, so they run in
// parallel.

// reportedPath is n's path to peer as relnet status shows it; false while
// the agent does not report paths (block C2 missing). Used by M3a
// scenarios, which hold before C2.
func (n *node) reportedPath(peer *node) (pathsel.Kind, bool) {
	p, ok := n.peerStatus(peer)
	if !ok || p.Path == "" {
		return "", false
	}
	return pathsel.Kind(p.Path), true
}

// ---- M3a: relay ----

// TestM3aSymmetricRelay: two nodes behind symmetric NATs (no direct path is
// possible) talk over the relay, in both directions.
func TestM3aSymmetricRelay(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3(m3a...)
	m.network("lab", "open")
	key := m.authKey("lab")
	a := m.upBehind("a", key, netsim.Symmetric)
	b := m.upBehind("b", key, netsim.Symmetric)
	a.listen(8080)
	b.listen(8080)
	c := a.connect(b, 8080)
	b.connect(a, 8080)
	if err := echo(c); err != nil {
		t.Fatalf("a → b over the relay: %v", err)
	}
	for _, s := range [][2]*node{{a, b}, {b, a}} {
		if p, ok := s[0].reportedPath(s[1]); ok && p != pathsel.Relay {
			t.Errorf("%s → %s: path %q, want relay (symmetric on both sides)", s[0].name, s[1].name, p)
		}
	}
}

// TestM3aRelayGrants: the relay forwards only between nodes that see each
// other in the network map. Two raw relay clients (node keys, no agent) in
// a grants network: nothing passes without a grant, packets pass (with the
// source stamped by the server) once a grant exists, and stop again within
// cutWithin of its revocation.
func TestM3aRelayGrants(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3("A1", "A2")
	m.network("lab", "grants")
	key := m.authKey("lab")
	d, x := m.rawNode(key, "d"), m.rawNode(key, "x")
	dc, xc := d.dial(), x.dial()

	// No grant: d and x do not see each other.
	dc.send(x, "no grant")
	xc.send(d, "no grant")
	if p, ok := xc.next(time.Second); ok {
		t.Fatalf("x got %q from %x through the relay without a grant", p.pkt, p.src[:4])
	}
	if p, ok := dc.next(100 * time.Millisecond); ok {
		t.Fatalf("d got %q from %x through the relay without a grant", p.pkt, p.src[:4])
	}

	acc := m.grant("lab", cc.AccessCreate{Subject: "node:d", Target: "node:x", Ports: []int{9}})
	deadline := time.Now().Add(convergeTimeout)
	for i := 0; ; i++ {
		msg := fmt.Sprintf("granted %d", i)
		dc.send(x, msg)
		if p, ok := xc.next(100 * time.Millisecond); ok {
			if p.src != d.key {
				t.Fatalf("x got a packet from %x, want d's key %x (src is stamped by the server)", p.src[:4], d.key[:4])
			}
			t.Logf("relay forwards d → x after the grant (%q)", p.pkt)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("d → x not forwarded %s after the grant", convergeTimeout)
		}
	}
	xc.send(d, "reply") // visibility works both ways (WireGuard needs both)
	if _, ok := dc.next(convergeTimeout); !ok {
		t.Fatal("x → d not forwarded with a d → x grant")
	}

	m.revoke("lab", acc.ID)
	time.Sleep(cutWithin)
	for drained := false; !drained; {
		_, ok := xc.next(50 * time.Millisecond)
		drained = !ok
	}
	for i := range 5 {
		dc.send(x, fmt.Sprintf("revoked %d", i))
		time.Sleep(100 * time.Millisecond)
	}
	if p, ok := xc.next(time.Second); ok {
		t.Fatalf("x still gets %q from d %s after the revocation", p.pkt, cutWithin)
	}
}

// TestM3aRelayRevokeCutsTCP: revoking the grant cuts an open TCP
// connection that runs over the relay within cutWithin.
func TestM3aRelayRevokeCutsTCP(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3(m3a...)
	m.network("lab", "grants")
	key := m.authKey("lab")
	a := m.upBehind("a", key, netsim.Symmetric)
	b := m.upBehind("b", key, netsim.Symmetric)
	b.listen(8080)
	acc := m.grant("lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{8080}})
	conn := a.connect(b, 8080)
	m.revoke("lab", acc.ID)
	waitCut(t, conn, "revoke over the relay")
	a.eventuallyBlocked(b, 8080)
}

// TestM3aRelayDeleteCloses: deleting a node closes its relay connection
// (and its node key no longer opens one); deleting the network closes the
// rest.
func TestM3aRelayDeleteCloses(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3("A1", "A2")
	ctx := context.Background()
	m.network("lab", "open")
	key := m.authKey("lab")
	d, x := m.rawNode(key, "d"), m.rawNode(key, "x")
	dc, xc := d.dial(), x.dial()
	deadline := time.Now().Add(convergeTimeout)
	for {
		dc.send(x, "hello")
		if _, ok := xc.next(100 * time.Millisecond); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("d → x not forwarded in an open network after %s", convergeTimeout)
		}
	}

	if err := m.admin.DeleteNode(ctx, "lab", d.id); err != nil {
		t.Fatal(err)
	}
	dc.waitClosed(cutWithin)
	url, _ := cc.ResolveURL(m.hs.URL, "/v1/relay")
	if c, err := relay.Dial(ctx, &http.Client{}, url, d.nodeKey); !errors.Is(err, relay.ErrUnauthorized) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("relay dial with a deleted node's key: %v, want relay.ErrUnauthorized", err)
	}

	if err := m.admin.DeleteNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	xc.waitClosed(cutWithin)
}

// TestM3MixedLegacy: an M3 node talks directly to a legacy peer (no probe
// key: an M2 agent or the kernel backend), which never publishes a probe
// key, while two M3 nodes with advertised endpoints go direct first (P21).
// Real UDP on 127.0.0.1: the legacy peer has no netsim socket.
func TestM3MixedLegacy(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3(m3a...)
	m.network("lab", "open")
	key := m.authKey("lab")
	x := m.upWith("x", key, upOpts{})
	x.needTraversal()
	y := m.upWith("y", key, upOpts{})
	y.needTraversal()
	l := m.upWith("l", key, upOpts{legacy: true})
	for _, n := range []*node{x, y, l} {
		n.listen(8080)
	}
	x.connect(l, 8080)
	l.connect(x, 8080)
	x.connect(y, 8080)
	y.connect(x, 8080)

	// Only nodes with a NAT traversal Bind publish a probe key (H17).
	deadline := time.Now().Add(convergeTimeout)
	for {
		nodes, err := m.admin.ListNodes(context.Background(), "lab")
		if err != nil {
			t.Fatal(err)
		}
		probe := map[string]bool{}
		for _, n := range nodes {
			probe[n.Name] = n.ProbeKey != nil
		}
		if probe["l"] {
			t.Fatal("the legacy node published a probe_key")
		}
		if probe["x"] && probe["y"] {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("x and y did not publish a probe_key in %s: %v", convergeTimeout, probe)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if _, ok := x.reportedPath(l); !ok {
		t.Log("paths not asserted: relnet status reports none yet (block C2)")
		return
	}
	x.waitPath(l, pathsel.Legacy, convergeTimeout)
	l.waitPath(x, pathsel.Legacy, convergeTimeout)
	x.waitPath(y, pathsel.Direct, pathTimeout)
	y.waitPath(x, pathsel.Direct, pathTimeout)
}

// ---- M3b: direct ----

// TestM3bPortRestrictedDirect: two nodes behind port-restricted NATs
// (Linux MASQUERADE) start on the relay and move to direct UDP by hole
// punching, without breaking an open connection; relnet status says so.
func TestM3bPortRestrictedDirect(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3(m3b...)
	m.network("lab", "open")
	key := m.authKey("lab")
	a := m.upBehind("a", key, netsim.PortRestricted)
	b := m.upBehind("b", key, netsim.PortRestricted)
	b.listen(8080)
	conn := a.connect(b, 8080)
	a.waitPath(b, pathsel.Direct, pathTimeout)
	b.waitPath(a, pathsel.Direct, pathTimeout)
	if err := echo(conn); err != nil {
		t.Fatalf("connection opened over the relay broke after going direct: %v", err)
	}
	if sp, _ := a.peerStatus(b); sp.RTTMs == nil {
		t.Error("a → b: status has no rtt_ms on a direct path")
	}
}

// TestM3bDirectCutFallsBack: when the direct path dies (a's router starts
// dropping all UDP) the pair falls back to the relay within
// fallbackTimeout and the open TCP connection survives; when UDP comes
// back, they go direct again.
func TestM3bDirectCutFallsBack(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3(m3b...)
	m.network("lab", "open")
	key := m.authKey("lab")
	a := m.upBehind("a", key, netsim.PortRestricted)
	b := m.upBehind("b", key, netsim.PortRestricted)
	b.listen(8080)
	conn := a.connect(b, 8080)
	a.waitPath(b, pathsel.Direct, pathTimeout)

	// Keep WireGuard traffic flowing: pings every 2 s, failure in ≤ ~5 s.
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				_ = echo(conn)
			}
		}
	}()
	defer func() { close(stop); <-done }()

	a.router.Block(true)
	a.waitPath(b, pathsel.Relay, fallbackTimeout)
	b.waitPath(a, pathsel.Relay, fallbackTimeout)
	a.connect(b, 8080) // the relay carries new connections

	a.router.Block(false)
	a.waitPath(b, pathsel.Direct, pathTimeout)
}

// TestM3Matrix is the NAT matrix (the pr↔pr row is
// TestM3bPortRestrictedDirect): direct where a punch can work, relay where
// it cannot, and pr↔pr with the conntrack collision of SP2 either way.
func TestM3Matrix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		a, b     netsim.Preset
		conflict bool
		want     []pathsel.Kind
	}{
		{"fullcone-sym", netsim.FullCone, netsim.Symmetric, false, []pathsel.Kind{pathsel.Direct}},
		{"fullcone-pr", netsim.FullCone, netsim.PortRestricted, false, []pathsel.Kind{pathsel.Direct}},
		{"pr-sym", netsim.PortRestricted, netsim.Symmetric, false, []pathsel.Kind{pathsel.Relay}},
		{"sym-sym", netsim.Symmetric, netsim.Symmetric, false, []pathsel.Kind{pathsel.Relay}},
		{"blockudp-pr", netsim.BlockUDP, netsim.PortRestricted, false, []pathsel.Kind{pathsel.Relay}},
		{"pr-pr-conntrack", netsim.PortRestricted, netsim.PortRestricted, true, []pathsel.Kind{pathsel.Direct, pathsel.Relay}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newM3(t)
			m.requireM3(m3b...)
			m.network("lab", "open")
			key := m.authKey("lab")
			ra, rb := m.router(tc.a), m.router(tc.b)
			ra.SetConflictOnUnsolicited(tc.conflict)
			rb.SetConflictOnUnsolicited(tc.conflict)
			a := m.upOn("a", key, ra)
			b := m.upOn("b", key, rb)
			b.listen(8080)
			conn := a.connect(b, 8080) // traffic: pings every 2 s

			switch {
			case len(tc.want) > 1:
				got := a.waitAnyPath(b, pathTimeout, tc.want...)
				t.Logf("%s: a → b settled on %s (direct or relay depending on the router)", tc.name, got)
			case tc.want[0] == pathsel.Direct:
				a.waitPath(b, pathsel.Direct, pathTimeout)
				b.waitPath(a, pathsel.Direct, pathTimeout)
			default:
				a.waitPath(b, pathsel.Relay, pathTimeout)
				b.waitPath(a, pathsel.Relay, pathTimeout)
				a.holdPath(b, pathsel.Relay, holdFor) // no flapping to a dead direct path
			}
			if err := echo(conn); err != nil {
				t.Fatalf("connection broke: %v", err)
			}
		})
	}
}

// TestDemoM3 is the rootless twin of scripts/demo-m3.sh: the
// same nodes, NATs, grants and assertions, on netsim.
func TestDemoM3(t *testing.T) {
	t.Parallel()
	m := newM3(t)
	m.requireM3(m3b...)
	// relnet network create lab && relnet network set-policy lab grants
	m.network("lab", "grants")
	key := m.authKey("lab")
	a := m.upBehind("a", key, netsim.PortRestricted) // NAT_A=pr
	b := m.upBehind("b", key, netsim.PortRestricted) // NAT_B=pr
	c := m.upBehind("c", key, netsim.Symmetric)      // NAT_C=sym
	d := m.upBehind("d", key, netsim.BlockUDP)       // rt-d drops all UDP
	m.grant("lab", cc.AccessCreate{Subject: "node:a", Target: "node:b", Ports: []int{8080}, TTL: "10m"})
	g := m.grant("lab", cc.AccessCreate{Subject: "node:c", Target: "node:a", Ports: []int{8080}, TTL: "10m"})

	a.waitPath(b, pathsel.Direct, pathTimeout) // wait_path a b direct 15
	c.waitPath(a, pathsel.Relay, pathTimeout)  // wait_path c a relay 10
	a.listen(8080)
	a.listen(22)
	conn := c.connect(a, 8080) // 8080 over the relay
	c.blocked(a, 22)           // 22 does not pass the relay without a grant
	if _, ok := d.peerStatus(a); ok {
		t.Fatal("d lists a without a grant")
	}

	m.revoke("lab", g.ID)
	waitCut(t, conn, "revoke c → a")
	c.waitGone(a, cutWithin) // wait_gone c a 2
	c.eventuallyBlocked(a, 8080)
}
