package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/netsim"
	"relnet/internal/pathsel"
)

// M4b scenarios (§0 goal 3): key rotation and
// key expiry (stream K).

// rotateLive rotates node a's keys (asked by an admin) while b and c each
// keep a TCP echo and a UDP echo going to it, and checks what PROTOCOL-M4
// "Rotation" promises: same node, IP and name; the agent's state holds the
// new key; no connection is reset and the tunnel is never down for
// rotationGap. It returns a's node key from before the rotation.
//
// The tunnel's gap is measured with the UDP echoes: UDP has no
// retransmission timer, so its silence is relnet's own. Without -race the
// TCP echoes must go on within rotationGap too. Under -race the old TCP
// connections must only not be reset, and a new TCP connection from each
// peer must work: there a round trip over the relay takes seconds, many
// segments are lost during the rotation, and the gVisor TCP of the test
// nodes can stall afterwards for longer than the whole test (traced in
// H16/B3: more segments outstanding than its window with the RTO backed off
// to seconds, or no retransmission at all) while the same tunnel carries
// the UDP echoes, the other side's data and every new connection. That is
// the test stack, not relnet; rotateOverRelay (M8) asks the same of -race.
func rotateLive(t *testing.T, m *m4env, a, b, c *m4node) (oldRLN string) {
	t.Helper()
	ctx := context.Background()
	const tcpPort, udpPort = 5432, 5433
	a.listen(tcpPort)
	a.udpEchoServe(udpPort)
	tcp := []*tcpStream{
		startStream(t, "b → a", b.connect(a.node, tcpPort)),
		startStream(t, "c → a", c.connect(a.node, tcpPort)),
	}
	udp := []*udpEcho{startUDPEcho(t, b, a, udpPort), startUDPEcho(t, c, a, udpPort)}
	for i, s := range tcp {
		s.waitFlowing(t, 10, convergeTimeout)
		udp[i].waitEchoes(t, s.name, 10, convergeTimeout)
		s.resetGap()
	}

	start := time.Now()
	before := m.apiNode("lab", "a")
	oldRLN = a.state().NodeKey
	if _, err := m.admin.RotateNode(ctx, "lab", before.ID); err != nil {
		t.Fatalf("rotate a: %v", err)
	}
	a.needKeyRot(convergeTimeout)
	rotating := time.Now()
	after := m.waitRotated("lab", "a", before.PublicKey, convergeTimeout)
	t.Logf("a's new public key is on the control server %s after the agent started rotating", time.Since(rotating).Round(time.Millisecond))
	if after.ID != before.ID || after.IP != before.IP || after.Name != before.Name {
		t.Fatalf("after rotation a is %s %s %s, want %s %s %s", after.ID, after.IP, after.Name, before.ID, before.IP, before.Name)
	}
	deadline := time.Now().Add(convergeTimeout)
	for {
		st := a.state()
		if st.NextPrivateKey == "" && pubOf(t, st.PrivateKey) == after.PublicKey && st.NodeKey != oldRLN {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a's state never settled on the new key (next set %t, node key changed %t)", st.NextPrivateKey != "", st.NodeKey != oldRLN)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Keep going until every peer has the new key and the echoes flow.
	for i, s := range tcp {
		udp[i].waitEchoes(t, s.name, 40, convergeTimeout)
		if raceSlowdown == 1 {
			s.waitFlowing(t, 40, convergeTimeout)
		}
	}
	if raceSlowdown > 1 {
		b.connect(a.node, tcpPort)
		c.connect(a.node, tcpPort)
	}
	for i, s := range tcp {
		gap := s.finish(t) // fails the test if the connection was reset
		ugap, _ := udp[i].gap(start)
		t.Logf("%s: longest UDP gap %s", s.name, ugap.Round(time.Millisecond))
		if ugap >= rotationGap {
			t.Errorf("%s: %s without a UDP echo during the rotation, want < %s", s.name, ugap.Round(time.Millisecond), rotationGap)
		}
		if raceSlowdown == 1 && gap >= rotationGap {
			t.Errorf("%s: %s without a TCP echo during the rotation, want < %s", s.name, gap.Round(time.Millisecond), rotationGap)
		}
	}
	select {
	case <-a.done:
		t.Fatalf("a's agent stopped during the rotation: %v", a.err)
	default:
	}
	return oldRLN
}

// udpEchoServe answers every UDP datagram to port with itself.
func (n *m4node) udpEchoServe(port uint16) {
	n.e.t.Helper()
	pc, err := n.tnet.ListenUDPAddrPort(netip.AddrPortFrom(n.IP(), port))
	if err != nil {
		n.e.t.Fatalf("%s: udp listen %d: %v", n.name, port, err)
	}
	n.e.t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:k], from)
		}
	}()
}

// waitEchoes waits until n more echoes arrive.
func (u *udpEcho) waitEchoes(t *testing.T, name string, n int, within time.Duration) {
	t.Helper()
	want := u.received() + n
	deadline := time.Now().Add(within)
	for u.received() < want {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d UDP echoes in %s, want %d more", name, u.received(), within, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestM4bRotateDirect: a node rotates its WireGuard key and node key with
// open TCP connections from two peers on direct paths. Afterwards its old
// node key, once the overlap is over, is refused as key_reused (with the
// event) and the node itself carries on.
func TestM4bRotateDirect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t)
	m.network("lab", "open")
	m.requireM4(m4bRot...)
	key := m.authKey("lab")
	a := m.up4("a", key, m4Opts{})
	b := m.up4("b", key, m4Opts{})
	c := m.up4("c", key, m4Opts{})
	oldRLN := rotateLive(t, m, a, b, c)

	// The first use of the new key commits it (prev_key_until ≤ now+5m);
	// after the overlap the sweep retires the old one.
	if _, err := m.client(a.state().NodeKey).Self(ctx); err != nil {
		t.Fatalf("GET /v1/self with the new node key: %v", err)
	}
	m.clk.Advance(6 * time.Minute)
	m.sweep()
	_, err := m.client(oldRLN).Self(ctx)
	if ce := apiErr(err); ce == nil || ce.Status != http.StatusUnauthorized || ce.Code != "key_reused" {
		t.Fatalf("GET /v1/self with the retired node key: %v, want 401 key_reused", err)
	}
	m.waitEvent("lab", "node.key_reuse_detected", 2*time.Second)
	b.connect(a.node, 5432) // the node is not blocked by the alarm (Q10)
}

// TestM4bRotateRelay is TestM4bRotateDirect over the relay: three nodes
// behind symmetric NATs; the rotating node's relay connection is kicked by
// its old key and redialled with the new one, and peers learn the new key
// with their next map.
func TestM4bRotateRelay(t *testing.T) {
	t.Parallel()
	m := newM4(t, m4Relay)
	m.m3.requireM3(m3a...)
	m.network("lab", "open")
	m.requireM4(m4bRot...)
	key := m.authKey("lab")
	a := m.up4Behind("a", key, netsim.Symmetric, m4Opts{})
	b := m.up4Behind("b", key, netsim.Symmetric, m4Opts{})
	c := m.up4Behind("c", key, netsim.Symmetric, m4Opts{})
	// When a stream stalls after the rotation,
	// what each agent saw of its peers (handshakes, paths) is the first
	// thing to look at.
	t.Cleanup(func() {
		if t.Failed() {
			for _, n := range []*m4node{a, b, c} {
				st, _ := json.Marshal(n.status().Peers)
				t.Logf("%s peers at the end: %s", n.name, st)
			}
		}
	})
	rotateLive(t, m, a, b, c)
	if p, ok := b.reportedPath(a.node); ok && p != pathsel.Relay {
		t.Errorf("b → a: path %q, want relay (symmetric NATs)", p)
	}
}

// TestM4bRotateLostAnswer: the answer to POST /v1/self/rotate is lost after
// the server committed the new key. The agent must not delete itself (H13):
// it finishes the rotation (replay with the same Idempotency-Key) and the
// open connection survives.
func TestM4bRotateLostAnswer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t, m4Front)
	m.network("lab", "open")
	m.requireM4(m4bRot...)
	key := m.authKey("lab")
	a := m.up4("a", key, m4Opts{})
	b := m.up4("b", key, m4Opts{})
	a.listen(5432)
	s := startStream(t, "b → a", b.connect(a.node, 5432))
	s.waitFlowing(t, 10, convergeTimeout)

	var lost atomic.Int32
	m.front.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/self/rotate" || !lost.CompareAndSwap(0, 1) {
			return false
		}
		body, _ := io.ReadAll(r.Body)
		status, _, err := m.front.upstream(r, body)
		t.Logf("front: lost the answer to POST /v1/self/rotate (%d %v)", status, err)
		panic(http.ErrAbortHandler)
	})
	before := m.apiNode("lab", "a")
	if _, err := m.admin.RotateNode(ctx, "lab", before.ID); err != nil {
		t.Fatalf("rotate a: %v", err)
	}
	a.needKeyRot(convergeTimeout)
	after := m.waitRotated("lab", "a", before.PublicKey, convergeTimeout)
	if lost.Load() == 0 {
		t.Fatal("the rotation went through without POST /v1/self/rotate passing the front proxy")
	}
	deadline := time.Now().Add(convergeTimeout)
	for {
		st := a.state()
		if st.NextPrivateKey == "" && pubOf(t, st.PrivateKey) == after.PublicKey {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a never finished the rotation whose answer was lost (next set %t)", st.NextPrivateKey != "")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after.ID != before.ID || after.IP != before.IP {
		t.Fatalf("a changed identity: %s %s → %s %s", before.ID, before.IP, after.ID, after.IP)
	}
	s.waitFlowing(t, 20, convergeTimeout)
	s.finish(t) // the gap depends on the retry; only a reset fails here
}

// TestM4bRotateCrash: the agent dies right after the server committed the
// rotation (its answer never arrives). Restarted from its state directory,
// it finishes the rotation (NextPrivateKey, GET /v1/self, replay) as the
// same node, IP and name, without registering again.
func TestM4bRotateCrash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t, m4Front)
	m.network("lab", "open")
	m.requireM4(m4bRot...)
	key := m.authKey("lab")
	a := m.up4("a", key, m4Opts{})
	b := m.up4("b", key, m4Opts{})
	b.listen(5432)
	a.connect(b.node, 5432)

	committed := make(chan struct{})
	var first sync.Once
	m.front.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/self/rotate" {
			return false
		}
		mine := false
		first.Do(func() { mine = true })
		if mine {
			body, _ := io.ReadAll(r.Body)
			status, _, err := m.front.upstream(r, body)
			t.Logf("front: POST /v1/self/rotate reached the server (%d %v); holding the answer", status, err)
			close(committed)
		}
		<-r.Context().Done() // nothing comes back until the agent dies
		return true
	})
	before := m.apiNode("lab", "a")
	if _, err := m.admin.RotateNode(ctx, "lab", before.ID); err != nil {
		t.Fatalf("rotate a: %v", err)
	}
	a.needKeyRot(convergeTimeout)
	select {
	case <-committed:
	case <-time.After(convergeTimeout):
		t.Fatalf("no POST /v1/self/rotate %s after the agent made its new key", convergeTimeout)
	}
	st := a.state()
	if st.NextPrivateKey == "" {
		t.Fatal("NextPrivateKey was not saved before POST /v1/self/rotate (PROTOCOL-M4 step 1)")
	}
	_ = a.stop() // the crash
	m.front.setHook(nil)
	if got := m.apiNode("lab", "a").PublicKey; got != pubOf(t, st.NextPrivateKey) {
		t.Fatalf("server has public key %s, want the committed next key %s", got, pubOf(t, st.NextPrivateKey))
	}

	a2 := m.up4("a", "", m4Opts{stateDir: a.stateDir})
	a2.waitRunning()
	st2 := a2.state()
	if st2.NextPrivateKey != "" || st2.PrivateKey != st.NextPrivateKey || st2.NodeKey == st.NodeKey || st2.NodeID != st.NodeID {
		t.Fatalf("after restart: next set %t, private key is the next one %t, node key changed %t, same node %t",
			st2.NextPrivateKey != "", st2.PrivateKey == st.NextPrivateKey, st2.NodeKey != st.NodeKey, st2.NodeID == st.NodeID)
	}
	if a2.IP().String() != before.IP {
		t.Fatalf("a came back as %s, want %s", a2.IP(), before.IP)
	}
	nodes, err := m.admin.ListNodes(ctx, "lab")
	if err != nil || len(nodes) != 2 {
		t.Fatalf("nodes after the restart: %d %v, want 2 (no new registration)", len(nodes), err)
	}
	a2.connect(b.node, 5432)
}

// TestM4bKeyExpiry: a machine's key expires (network key_expiry): it leaves
// every map but is not deleted, and its agent waits with its state intact;
// an admin's renew brings the same process back with the same IP and name.
func TestM4bKeyExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM4(t)
	m.network("lab", "open")
	m.requireM4("K3")
	key := m.authKey("lab")
	a := m.up4("a", key, m4Opts{})
	b := m.up4("b", key, m4Opts{})
	a.listen(5432)
	b.connect(a.node, 5432)

	// Turning key expiry on gives the nodes already there 7 days of grace;
	// changing it afterwards counts from when they joined.
	if _, err := m.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("2h")}); err != nil {
		t.Fatalf("network update -key-expiry 2h: %v", err)
	}
	if e := m.apiNode("lab", "a").KeyExpiresAt; e == nil || e.Before(m.clk.Now().Add(7*24*time.Hour-time.Minute)) {
		t.Fatalf("a's key_expires_at %v after turning expiry on, want a 7-day grace", e)
	}
	if _, err := m.admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{KeyExpiry: cc.Some("1h")}); err != nil {
		t.Fatalf("network update -key-expiry 1h: %v", err)
	}
	aAPI, bAPI := m.apiNode("lab", "a"), m.apiNode("lab", "b")
	if aAPI.KeyExpiresAt == nil || aAPI.KeyExpiresAt.After(m.clk.Now().Add(time.Hour)) {
		t.Fatalf("a's key_expires_at %v after key_expiry 1h", aAPI.KeyExpiresAt)
	}
	m.clk.Advance(30 * time.Minute)
	if _, err := m.admin.RenewNode(ctx, "lab", bAPI.ID); err != nil { // b: now + 1h
		t.Fatalf("renew b: %v", err)
	}
	m.clk.Advance(31 * time.Minute)
	m.sweep()

	deadline := time.Now().Add(convergeTimeout)
	for m.apiNode("lab", "a").KeyStatus != "expired" {
		if time.Now().After(deadline) {
			t.Fatalf("a's key_status is %q %s after its key expired", m.apiNode("lab", "a").KeyStatus, convergeTimeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
	m.waitEvent("lab", "node.key_expired", 2*time.Second)
	b.waitGone(a.node, convergeTimeout)
	b.eventuallyBlocked(a.node, 5432)
	select {
	case <-a.done:
		t.Fatalf("a's agent exited when its key expired: %v (it must wait for renew)", a.err)
	default:
	}
	oldState := a.state()

	if _, err := m.admin.RenewNode(ctx, "lab", aAPI.ID); err != nil {
		t.Fatalf("renew a: %v", err)
	}
	// The agent checks again at most every 30 s of its (fake) clock. b sees a
	// as soon as the renew bumps the map, but a itself only comes back on its
	// next check: wait for both sides.
	deadline = time.Now().Add(convergeTimeout)
	for {
		_, bSeesA := b.peerStatus(a.node)
		_, aSeesB := a.peerStatus(b.node)
		if bSeesA && aSeesB {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after renew: b sees a %t, a sees b %t (%s)", bSeesA, aSeesB, convergeTimeout)
		}
		m.clk.Advance(31 * time.Second)
		time.Sleep(200 * time.Millisecond)
	}
	b.connect(a.node, 5432)
	st := a.state()
	if st.NodeID != oldState.NodeID || st.NodeKey != oldState.NodeKey || st.IP != aAPI.IP {
		t.Fatalf("a after renew: node %s ip %s (key kept %t), want %s %s with the same key", st.NodeID, st.IP,
			st.NodeKey == oldState.NodeKey, oldState.NodeID, aAPI.IP)
	}
}
