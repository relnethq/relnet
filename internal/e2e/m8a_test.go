package e2e

// M8a scenarios (§0 goals 2-6): the control
// updates agents run as a service, with what must be refused, the way back
// and the rollout; and a key rotation that keeps the relay connection.
// Gated on R, U and K while those streams are apart.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	sigfake "relnet/internal/releasesig/fake"
	"relnet/internal/wg"
)

// updateLab is network lab with a laptop that reaches tag:db on 5432, and
// v0.8.1 as the current release.
func updateLab(t *testing.T) (*m8env, *m8node) {
	t.Helper()
	src := newReleaseSource(t)
	src.publish("v0.8.1")
	m := newM8(t, m8Config{src: src})
	m.network("lab", "grants")
	m.putACL("lab", officeACL8(aclRule{ID: "db", Src: []string{"tag:laptop"}, Dst: []string{"tag:db"}, Ports: []int{5432}}))
	m.waitStored("v0.8.1")
	lap := m.up8("laptop", m.authKey("lab", "laptop"), m8Opts{})
	lap.waitRunning()
	return m, lap
}

// trust is a machine on v0.8.0 that trusts the key of the source.
func (m *m8env) trust() *box { return newBox(m, m.src.signer.Verifier(), "v0.8.0") }

var dbServer = m8Opts{serves: []uint16{5432}}

// runs says which version the control shows for name.
func (m *m8env) runs(name string) string {
	m.t.Helper()
	if v := m.apiNode("lab", name).AgentVersion; v != nil {
		return *v
	}
	return ""
}

// failedWith waits until name's update failed and checks why.
func (m *m8env) failedWith(name, version, why string) {
	m.t.Helper()
	n := m.waitUpdate("lab", name, version, cc.UpdateFailed)
	if n.Update.Error == nil || !strings.HasPrefix(*n.Update.Error, why) {
		m.t.Fatalf("%s: %s; want an error that starts with %q", name, updateText(n), why)
	}
}

// TestM8aUpdate (§0.2, §0.3): the admin orders it and the agent comes back
// as the same node on the new version, with the binary of the manifest.
func TestM8aUpdate(t *testing.T) {
	t.Parallel()
	m, lap := updateLab(t)
	b := m.trust()
	db := m.upBox("db1", b, dbServer)
	lap.reach(db.IP(), 5432)
	before := m.waitNode8("db1", "update_available", func(n cc.Node) bool { return n.UpdateAvailable })
	if before.UpdateBlocked != nil {
		t.Fatalf("db1 is blocked: %s", *before.UpdateBlocked)
	}

	m.update("lab", "db1", "")
	after := m.waitUpdate("lab", "db1", "v0.8.1", cc.UpdateDone)
	if after.ID != before.ID || after.IP != before.IP || after.PublicKey != before.PublicKey || m.runs("db1") != "v0.8.1" || after.UpdateAvailable {
		t.Fatalf("after the update %+v, want the node of before on v0.8.1: %+v", after, before)
	}
	m.waitBoots(b, "v0.8.0", "v0.8.1")
	m.waitConfirmed(b, "v0.8.1")
	if b.fetches.Load() != 1 || !bytes.Equal(b.app.Binary(), fakeBinary("v0.8.1")) {
		t.Fatalf("%d downloads, %d bytes: want one of the published binary", b.fetches.Load(), len(b.app.Binary()))
	}
	db.waitRunning()
	lap.reach(db.IP(), 5432)

	if got := m.updateEvents(); !slices.Equal(got, []string{"requested db1", "updated db1"}) {
		t.Fatalf("events %q", got)
	}
	_, err := m.admin.RequestUpdate(context.Background(), "lab", before.ID, cc.NodeUpdateRequest{})
	if ce := apiErr(err); ce == nil || ce.Status != http.StatusConflict || ce.Code != "update_not_available" {
		t.Fatalf("again: %v, want 409 update_not_available", err)
	}
}

// waitConfirmed waits until the process in progress on b confirmed version.
func (m *m8env) waitConfirmed(b *box, version string) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		if p, _ := b.app.Pending(); p == nil && b.app.Confirms() > 0 && b.version() == version {
			return
		}
		if time.Now().After(deadline) {
			p, _ := b.app.Pending()
			m.t.Fatalf("%s never confirmed: runs %s, pending %+v, %d confirmations", version, b.version(), p, b.app.Confirms())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitNode8 is waitNode whose missing block is R3.
func (m *m8env) waitNode8(name, what string, cond func(cc.Node) bool) cc.Node {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		n := m.apiNode("lab", name)
		if cond(n) {
			return n
		}
		if time.Now().After(deadline) {
			m.need8("R3", false, "%s never showed %s: %s", name, what, updateText(n))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// updateEvents are the events of updates so far: "requested db1", "updated
// db1", "failed db1".
func (m *m8env) updateEvents() []string {
	m.t.Helper()
	l, err := m.admin.Events(context.Background(), cc.EventsQuery{Network: "lab", Limit: 100,
		Types: []string{"node.update_requested", "node.agent_updated", "node.update_failed"}})
	if err != nil {
		m.t.Fatal(err)
	}
	var out []string
	for _, e := range l.Data {
		var n struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(e.Data, &n)
		what := e.Type[strings.LastIndex(e.Type, "_")+1:]
		out = append(out, what+" "+n.Name)
	}
	return out
}

// TestM8aBadSignature (§0.3): the control is not trusted. A release signed
// by a key the agent does not know is refused without asking for a byte of
// it, and a binary that is not the signed one is never swapped in; the agent
// stays up on its version in both cases, and takes a good one later.
func TestM8aBadSignature(t *testing.T) {
	t.Parallel()
	m, lap := updateLab(t)
	stranger := newBox(m, sigfake.NewSigner().Verifier(), "v0.8.0")
	db1 := m.upBox("db1", stranger, dbServer)
	tampered := m.trust()
	tampered.corrupt.Store(true)
	db2 := m.upBox("db2", tampered, dbServer)

	m.update("lab", "db1", "")
	m.update("lab", "db2", "v0.8.1")
	m.failedWith("db1", "v0.8.1", "bad_signature")
	m.failedWith("db2", "v0.8.1", "bad_signature")
	if n := stranger.fetches.Load(); n != 0 {
		t.Fatalf("db1 asked for the binary %d times before verifying the signature", n)
	}
	if tampered.fetches.Load() == 0 {
		t.Fatal("db2 failed without downloading")
	}
	for _, x := range []struct {
		n *m8node
		b *box
	}{{db1, stranger}, {db2, tampered}} {
		if got := x.b.boots(); !slices.Equal(got, []string{"v0.8.0"}) || len(x.b.app.Binary()) != 0 || m.runs(x.n.name) != "v0.8.0" {
			t.Fatalf("%s started %v and has %d bytes of another binary", x.n.name, got, len(x.b.app.Binary()))
		}
		lap.reach(x.n.IP(), 5432)
	}

	// The order again, once the agent saw the failed one go away.
	tampered.corrupt.Store(false)
	m.waitMap(db2, "U2", "no update", func(nm *cc.NetMap) bool { return nm.Update == nil })
	m.waitNoUpdateInHand(db2)
	m.update("lab", "db2", "")
	m.waitUpdate("lab", "db2", "v0.8.1", cc.UpdateDone)
	lap.reach(db2.IP(), 5432)
}

// waitNoUpdateInHand waits until n applied a map of the version the control
// has now (there, without update).
func (m *m8env) waitNoUpdateInHand(n *m8node) {
	m.t.Helper()
	v := m.netmap(n.m5node).Version
	deadline := time.Now().Add(convergeTimeout)
	for {
		st := n.status6()
		if st != nil && st.Version >= v {
			return
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("%s never applied map %d: %+v", n.name, v, st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestM8aControlRefusesUnsigned (§0.1, §0.2): what the source offers is not
// signed by a key the control trusts: nothing is stored nor ordered.
func TestM8aControlRefusesUnsigned(t *testing.T) {
	t.Parallel()
	src := newReleaseSource(t)
	src.publishSignedBy(sigfake.NewSigner(), "v0.8.1")
	m := newM8(t, m8Config{src: src})
	m.network("lab", "grants")
	r := m.waitRelease8("an error", func(r *cc.Release) bool { return r.Error != nil })
	if !strings.Contains(*r.Error, "signature") || r.Verified || r.Cached {
		t.Fatalf("release %+v (error %s), want a signature error and nothing stored", r, *r.Error)
	}
	m.upBox("db1", m.trust(), dbServer)
	_, err := m.admin.RequestUpdate(context.Background(), "lab", m.nodeID("lab", "db1"), cc.NodeUpdateRequest{})
	if ce := apiErr(err); ce == nil || ce.Code != "bad_signature" {
		t.Fatalf("update: %v, want 409 bad_signature", err)
	}
}

// TestM8aRollback (§0.4): a binary that does not start, and one that starts
// but never gets a map, give way to the one before within 60 s.
func TestM8aRollback(t *testing.T) {
	for _, c := range []struct{ how, why string }{{crash, "crash_loop"}, {deaf, "deadline"}} {
		t.Run(c.why, func(t *testing.T) {
			t.Parallel()
			m, lap := updateLab(t)
			b := m.trust().makes("v0.8.1", c.how)
			db := m.upBox("db1", b, dbServer)
			lap.reach(db.IP(), 5432)
			m.update("lab", "db1", "")
			want := []string{"v0.8.0", "v0.8.1", "v0.8.1", "v0.8.1", "v0.8.0"}
			if c.how == deaf {
				want = []string{"v0.8.0", "v0.8.1"}
				m.waitBoots(b, want...)
				m.waitTimer(b)
				m.clk.Advance(59 * time.Second)
				time.Sleep(200 * time.Millisecond)
				m.waitBoots(b, want...) // not before its time
				m.clk.Advance(time.Second)
				want = append(want, "v0.8.0")
			}
			m.waitBoots(b, want...)
			m.failedWith("db1", "v0.8.1", "rolled_back: "+c.why)
			if v := m.runs("db1"); v != "v0.8.0" {
				t.Fatalf("db1 says it runs %s", v)
			}
			if o, _ := b.app.Outcome(); o != nil {
				m.waitForgotten(b)
			}
			db.waitRunning()
			lap.reach(db.IP(), 5432)
			if b.app.Confirms() != 0 {
				t.Fatal("somebody confirmed the bad binary")
			}
		})
	}
}

// waitTimer waits until the new process armed its watchdog: the first thing
// agent.Run does after writing its status.
func (m *m8env) waitTimer(b *box) {
	m.t.Helper()
	// The box called boot; the agent writes status "starting" and arms it.
	// Its first request, refused by the deaf control, comes after.
	deadline := time.Now().Add(convergeTimeout)
	for b.refused.Load() == 0 {
		if time.Now().After(deadline) {
			m.t.Fatal("the new binary never called the control")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitForgotten waits until the agent forgot the rollback it reported.
func (m *m8env) waitForgotten(b *box) {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		if o, _ := b.app.Outcome(); o == nil {
			return
		}
		if time.Now().After(deadline) {
			m.t.Fatal("the rollback was reported but never forgotten")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// autoUpdate is `relnet network update lab -auto-update how`.
func (m *m8env) autoUpdate(how string) {
	m.t.Helper()
	if _, err := m.admin.UpdateNetwork(context.Background(), "lab", cc.NetworkUpdate{AutoUpdate: how}); err != nil {
		m.need8("R3", false, "auto_update %s: %v", how, err)
	}
}

// TestM8aRollout (§0.5): with auto, one canary and then the rest, each batch
// after the one before is done. The agents that cannot be updated from here
// (by hand, M7) are only marked.
func TestM8aRollout(t *testing.T) {
	t.Parallel()
	m, _ := updateLab(t)
	names := []string{"db1", "db2", "db3"}
	for _, n := range names {
		m.upBox(n, m.trust(), m8Opts{})
	}
	var hand m8Opts
	hand.version = "v0.8.0"
	m.up8("byhand", m.authKey("lab", "db"), hand).waitRunning()
	m.up8("old", m.authKey("lab", "db"), m8Opts{m7: true}).waitRunning()

	m.autoUpdate("auto")
	m.tickUntil("every service on v0.8.1", func() bool {
		return !slices.ContainsFunc(names, func(n string) bool { return m.runs(n) != "v0.8.1" })
	})
	for _, n := range names {
		m.waitUpdate("lab", n, "v0.8.1", cc.UpdateDone)
	}
	// Three candidates: the canary, and 10 % of two is one at a time.
	ev := m.updateEvents()
	if len(ev) != 6 {
		t.Fatalf("events %q, want an order and an update of each", ev)
	}
	for i := 0; i < len(ev); i += 2 {
		n := strings.TrimPrefix(ev[i], "requested ")
		if n == ev[i] || ev[i+1] != "updated "+n {
			t.Fatalf("events %q: a batch started before the one before was done", ev)
		}
	}
	for name, why := range map[string]string{"byhand": "no_supervisor", "old": "no_capability"} {
		n := m.apiNode("lab", name)
		if !n.UpdateAvailable || n.UpdateBlocked == nil || *n.UpdateBlocked != why || n.Update.State != cc.UpdateNone {
			t.Errorf("%s: available %v, %s; want it only marked, blocked by %s", name, n.UpdateAvailable, updateText(n), why)
		}
	}
}

// tickUntil moves the domain clock 10 s at a time until ok (at most 10
// minutes of it).
func (m *m8env) tickUntil(what string, ok func() bool) {
	m.t.Helper()
	deadline := time.Now().Add(3 * convergeTimeout)
	for range 60 {
		if ok() {
			return
		}
		if time.Now().After(deadline) {
			break
		}
		m.tick("lab", 10*time.Second)
		m.settleUpdates()
	}
	if !ok() {
		m.t.Fatalf("never: %s; events %q", what, m.updateEvents())
	}
}

// settleUpdates lets the updates in progress end: they take real time, and
// the clock must not run into their deadlines meanwhile.
func (m *m8env) settleUpdates() {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for time.Now().Before(deadline) {
		nodes, err := m.admin.ListNodes(context.Background(), "lab")
		if err != nil {
			m.t.Fatal(err)
		}
		if !slices.ContainsFunc(nodes, func(n cc.Node) bool {
			return n.Update.State == cc.UpdatePending || n.Update.State == cc.UpdateDownloading || n.Update.State == cc.UpdateApplying
		}) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestM8aRolloutStops (§0.5): a canary that does not come back stops the
// rollout; nobody else is touched.
func TestM8aRolloutStops(t *testing.T) {
	t.Parallel()
	m, _ := updateLab(t)
	boxes := map[string]*box{}
	for _, n := range []string{"db1", "db2", "db3"} {
		boxes[n] = m.trust().makes("v0.8.1", crash)
		m.upBox(n, boxes[n], m8Opts{})
	}
	m.autoUpdate("auto")
	m.tickUntil("a failed canary", func() bool {
		return slices.ContainsFunc(m.updateEvents(), func(e string) bool { return strings.HasPrefix(e, "failed ") })
	})
	m.tick("lab", 2*time.Minute)
	touched := 0
	for name, b := range boxes {
		if len(b.boots()) > 1 {
			touched++
			m.failedWith(name, "v0.8.1", "rolled_back: crash_loop")
		} else if n := m.apiNode("lab", name); n.Update.State != cc.UpdateNone {
			t.Errorf("%s: %s, want nothing", name, updateText(n))
		}
	}
	if ev := m.updateEvents(); touched != 1 || len(ev) != 2 {
		t.Fatalf("%d agents touched, events %q; want only the canary", touched, ev)
	}
}

// relayConns counts the relay connections an agent opened and the ones that
// ended, whoever closed them.
type relayConns struct{ opened, closed atomic.Int32 }

// relayCounter is a proxy to target that counts the relay connections that
// go through it.
func relayCounter(t *testing.T, target string) (string, *relayConns) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	n := &relayConns{}
	rp := &httputil.ReverseProxy{FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u); pr.Out.Host = pr.In.Host }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/relay" {
			n.opened.Add(1)
			defer n.closed.Add(1) // ServeHTTP returns when the upgraded connection ends
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, n
}

// TestM8aRotateRelay (§0.6): a node that only has the relay rotates its key
// with an open connection: the relay connections of both ends stay as they
// were, and both ends reach each other (rotateOverRelay says what that means
// with and without -race). Twice, because the second rotation moves a
// connection that was moved already.
func TestM8aRotateRelay(t *testing.T) {
	t.Parallel()
	m := newM8(t, m8Config{relay: true})
	m.network("lab", "open")
	var conns [2]*relayConns
	var nodes [2]*m8node
	for i, name := range []string{"a", "b"} {
		var o m8Opts
		o.forcePath, o.endpoints, o.serves = "relay", []string{}, []uint16{5432}
		o.controlURL, conns[i] = relayCounter(t, m.url)
		nodes[i] = m.up8(name, m.authKey("lab"), o)
	}
	a, b := nodes[0], nodes[1]
	a.waitRunning()
	b.waitRunning()
	m.rotateOverRelay(a, b, conns, 2)
}

const (
	// rotationReach is how long after the control has the new key a new
	// connection must have carried an echo in both directions.
	rotationReach = 3 * time.Second * raceSlowdown
	// rotationUDPGap is the longest silence of a UDP echo during a rotation
	// (without -race only).
	rotationUDPGap = time.Second
)

// rotateOverRelay rotates a's key n times while b keeps a TCP and a UDP
// echo with it; a and b serve TCP 5432 and may reach each other there.
//
// Always: after each rotation a new connection works both ways within
// rotationReach, no relay connection is opened or closed, and the old TCP
// connection is not reset. Without -race, also: the UDP echo is never silent
// for rotationUDPGap and the old TCP connection goes on within rotationGap.
//
// Why the last two are not asked of -race (the criterion of stream K's own
// tests): there a round trip over the relay takes 2-5 s, so a handshake
// takes several and the packets lost meanwhile are many. What then decides
// when the old connection goes on is the retransmission timer of the test
// nodes' gVisor TCP, measured at 9-39 s, and not relnet: while it waited, 116
// of 116 new connections went through the same tunnel. UDP has no such timer, so its gap is relnet's own.
func (m *m8env) rotateOverRelay(a, b *m8node, conns [2]*relayConns, n int) {
	m.t.Helper()
	const port = 5432
	s := startStream(m.t, b.name+" → "+a.name, b.reach(a.IP(), port))
	s.waitFlowing(m.t, 10, convergeTimeout)
	a.udpListen(port)
	u := startUDPEcho(m.t, b.m4node, a.m4node, port)
	for deadline := time.Now().Add(convergeTimeout); u.received() < 10; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			m.t.Fatalf("%s → %s: %d UDP echoes in %s, want 10", b.name, a.name, u.received(), convergeTimeout)
		}
	}
	var before [2][2]int32
	for i, c := range conns {
		before[i] = [2]int32{c.opened.Load(), c.closed.Load()}
	}
	s.resetGap()
	start := time.Now()
	for range n {
		node := m.apiNode("lab", a.name)
		asked := time.Now()
		if _, err := m.admin.RotateNode(context.Background(), "lab", node.ID); err != nil {
			m.t.Fatalf("rotate %s: %v", a.name, err)
		}
		after := m.waitRotated("lab", a.name, node.PublicKey, convergeTimeout)
		m.newConnsWithin(a, b, port, after.PublicKey, asked, rotationReach)
		if raceSlowdown == 1 {
			s.waitFlowing(m.t, 40, convergeTimeout)
		}
	}
	udpGap, _ := u.gap(start)
	gap := s.finish(m.t)
	for i, c := range conns {
		name := []string{a.name, b.name}[i]
		opened, closed := c.opened.Load()-before[i][0], c.closed.Load()-before[i][1]
		m.need8("K1", opened == 0 && closed == 0, "%s: %d relay connections opened and %d closed during %d rotations, want none",
			name, opened, closed, n)
	}
	m.t.Logf("longest gap in %d rotations: UDP %s, TCP %s", n, udpGap.Round(time.Millisecond), gap.Round(time.Millisecond))
	if raceSlowdown > 1 {
		return
	}
	if udpGap >= rotationUDPGap {
		m.t.Errorf("%s without a UDP echo during %d rotations, want < %s", udpGap, n, rotationUDPGap)
	}
	if gap >= rotationGap {
		m.t.Errorf("%s without a TCP echo during %d rotations, want < %s", gap, n, rotationGap)
	}
}

// newConnsWithin asserts that a, whose key is now pub, and b each open a new
// connection to the other that carries an echo, all within one deadline. It
// first waits until b has a session with pub made after asked: just after
// the control has the new key the two agents may still use the old one, and
// a connection over that session would prove nothing.
func (m *m8env) newConnsWithin(a, b *m8node, port uint16, pub string, asked time.Time, within time.Duration) {
	m.t.Helper()
	start := time.Now()
	for !b.sessionWith(m.t, pub, asked) {
		if time.Since(start) > within {
			m.t.Fatalf("%s has no session with the new key of %s after %s", b.name, a.name, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
	session := time.Since(start)
	for _, p := range [][2]*m8node{{a, b}, {b, a}} {
		var err error
		for ok := false; !ok; {
			left := within - time.Since(start)
			if left <= 0 {
				m.t.Fatalf("%s → %s:%d: no new connection worked %s after the rotation: %v", p[0].name, p[1].name, port, within, err)
			}
			var c net.Conn
			if c, err = p[0].dialAddr(p[1].IP(), port, left); err == nil {
				err = echoWithin(c, max(within-time.Since(start), time.Millisecond))
				c.Close()
			}
			if ok = err == nil; !ok {
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	m.t.Logf("after the rotation: new session in %s, new connections both ways in %s", session.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
}

// received is how many echoes came back so far.
func (u *udpEcho) received() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.at) }

// sessionWith: n's WireGuard made a handshake with the peer of public key
// pub (base64) after since.
func (n *m8node) sessionWith(t *testing.T, pub string, since time.Time) bool {
	t.Helper()
	n.mu.Lock()
	dev := n.wgrec
	n.mu.Unlock()
	st, err := dev.Status()
	if err != nil {
		t.Fatalf("%s: WireGuard status: %v", n.name, err)
	}
	return slices.ContainsFunc(st, func(p wg.PeerStatus) bool {
		return base64.StdEncoding.EncodeToString(p.PublicKey[:]) == pub && p.LastHandshake.After(since)
	})
}
