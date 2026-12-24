package control

// M6 stream M3: the relay mesh in the control (modes, links between
// instances, events, GET /v1/server/relay). The cluster tests need
// PostgreSQL (scripts/pg-test.sh); the SQLite one runs always.
//
//	scripts/pg-test.sh go test ./internal/control -run TestMESH_

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
	"relnet/internal/relaymesh"
)

var meshTestSecret = func() []byte { k := make([]byte, 32); k[0] = 0x4d; return k }()

// meshDSN is the schema of the last meshStart (a later instance joins it).
var meshDSN string

func meshStart(t *testing.T, ids []string, mesh []bool) ([]*haNode, *cc.Client, string) {
	t.Helper()
	dsn := haDSN(t)
	meshDSN = dsn
	var ns []*haNode
	for i, id := range ids {
		ns = append(ns, haStart(t, dsn, Config{InstanceID: id, SecretKey: meshTestSecret, Relay: RelayConfig{Enabled: true}, RelayMesh: mesh[i]}, true))
	}
	haWait(t, "a leader", 10*time.Second, func() bool { return len(haLeaders(ns...)) == 1 })
	adm := haBootstrap(t, ns[0])
	ctx := context.Background()
	if _, err := adm.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "open"}); err != nil {
		t.Fatal(err)
	}
	ak, err := adm.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	return ns, adm, ak.Key
}

func meshUp(t *testing.T, ns ...*haNode) {
	t.Helper()
	haWait(t, "mesh mode and links up", 15*time.Second, func() bool {
		for _, n := range ns {
			if n.s.relayMode() != relayModeMesh || n.s.relayLinksUp() != len(ns)-1 {
				return false
			}
		}
		return true
	})
}

// stream sends x → y every 10 ms and records when y last got one.
type stream struct {
	got  atomic.Int64
	last atomic.Int64 // UnixNano
	gap  atomic.Int64 // longest gap seen (ns)
	stop chan struct{}
}

func startStream(t *testing.T, x relay.Conn, y *atomic.Pointer[relay.Conn], yKey [32]byte) *stream {
	st := &stream{stop: make(chan struct{})}
	st.last.Store(time.Now().UnixNano())
	go func() {
		for {
			select {
			case <-st.stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			_ = x.Send(yKey, []byte("s"))
		}
	}()
	go func() {
		for {
			c := y.Load()
			if c == nil {
				return
			}
			if _, _, err := (*c).Recv(); err != nil {
				select {
				case <-st.stop:
					return
				default:
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			now := time.Now().UnixNano()
			if g := now - st.last.Swap(now); g > st.gap.Load() {
				st.gap.Store(g)
			}
			st.got.Add(1)
		}
	}()
	t.Cleanup(func() {
		select {
		case <-st.stop:
		default:
			close(st.stop)
		}
	})
	return st
}

// Three instances: agents on two followers talk across the link; the
// leader dies and their traffic does not stop (nothing goes through the
// leader).
func TestMESH_KillLeaderKeepsRelay(t *testing.T) {
	ns, _, key := meshStart(t, []string{"a", "b", "c"}, []bool{true, true, true})
	meshUp(t, ns...)
	var leader *haNode
	var others []*haNode
	for _, n := range ns {
		if n.s.isLeader() {
			leader = n
		} else {
			others = append(others, n)
		}
	}
	reg := &cc.Client{BaseURL: others[0].url, Token: key}
	x, y := haRegister(t, reg, "x"), haRegister(t, reg, "y")
	xc, err := haDial(others[0].url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	yc, err := haDial(others[1].url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer yc.Close()
	if leader.s.relay.srv.Stats().Conns != 0 {
		t.Fatal("the leader serves agents of the followers")
	}
	var yp atomic.Pointer[relay.Conn]
	yp.Store(&yc)
	st := startStream(t, xc, &yp, y.wg)
	haWait(t, "traffic", 5*time.Second, func() bool { return st.got.Load() > 10 })
	leader.crash()
	before := st.got.Load()
	time.Sleep(leaseTTL + 2*time.Second) // a new leader is elected meanwhile
	if st.got.Load()-before < 100 {
		t.Fatalf("only %d packets after the leader died", st.got.Load()-before)
	}
	if g := time.Duration(st.gap.Load()); g > time.Second {
		t.Fatalf("traffic stopped for %v", g)
	}
	if len(haLeaders(others...)) != 1 {
		t.Fatal("no new leader")
	}
}

// An instance dies: its agents reconnect through the balancer (round
// robin over the live ones) and are reachable again in < 10 s.
func TestMESH_KillInstanceAgentsBackUnder10s(t *testing.T) {
	ns, _, key := meshStart(t, []string{"a", "b", "c"}, []bool{true, true, true})
	meshUp(t, ns...)
	victim, rest := ns[1], []*haNode{ns[0], ns[2]}
	reg := &cc.Client{BaseURL: rest[0].url, Token: key}
	x, y := haRegister(t, reg, "x"), haRegister(t, reg, "y")
	xc, err := haDial(victim.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	yc, err := haDial(rest[1].url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer yc.Close()
	time.Sleep(300 * time.Millisecond)
	haPass(t, yc, xc, x.wg, y.wg)
	killed := time.Now()
	victim.crash()
	var xc2 relay.Conn
	for n := 0; ; n++ {
		if time.Since(killed) > 10*time.Second {
			t.Fatal("x could not reconnect")
		}
		if xc2, err = haDial(rest[n%2].url, x, 2*time.Second); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer xc2.Close()
	back := make(chan struct{})
	go func() { // one reader: a timed-out Recv must not swallow the packet
		for {
			src, p, err := xc2.Recv()
			if err != nil {
				return
			}
			if src == y.wg && string(p) == "hi" {
				close(back)
				return
			}
		}
	}()
	for done := false; !done; {
		if time.Since(killed) > 10*time.Second {
			t.Fatal("y → x not back in 10 s")
		}
		_ = yc.Send(x.wg, []byte("hi"))
		select {
		case <-back:
			done = true
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Logf("x reachable again %v after its instance died", time.Since(killed).Round(time.Millisecond))
}

// relayRecvT is Recv with a timeout (a goroutine per call; fine in tests).
func relayRecvT(c relay.Conn, d time.Duration) ([32]byte, []byte, bool, error) {
	type r struct {
		s   [32]byte
		p   []byte
		err error
	}
	ch := make(chan r, 1)
	go func() { s, p, err := c.Recv(); ch <- r{s, p, err} }()
	select {
	case x := <-ch:
		return x.s, x.p, x.err == nil, x.err
	case <-time.After(d):
		return [32]byte{}, nil, false, nil
	}
}

// Links are events (once per change, from the dialing side), the status
// endpoint and the instance list show them, and an instance without the
// mesh joining makes everyone fall back to leader: the followers close
// their agents (CloseShutdown) and the links go down.
func TestMESH_EventsStatusAndFallback(t *testing.T) {
	ns, adm, key := meshStart(t, []string{"a", "b"}, []bool{true, true})
	a, b := ns[0], ns[1]
	meshUp(t, a, b)
	ctx := context.Background()
	st, err := adm.RelayStatus(ctx)
	if err != nil || st.Mode != relayModeMesh || len(st.Instances) != 2 {
		t.Fatalf("status %+v %v", st, err)
	}
	if self := st.Instances[0]; self.ID != "a" || len(self.Links) != 1 || !self.Links[0].Up || self.Links[0].Peer != "b" || self.Links[0].Since == nil {
		t.Fatalf("a's links %+v", st.Instances[0])
	}
	is, err := adm.ListInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range is {
		if len(in.Capabilities) != 1 || in.Capabilities[0] != capRelayMesh {
			t.Fatalf("instance %+v", in)
		}
	}
	linkEvents := func() []map[string]any {
		rows, err := a.db.Query(`SELECT data FROM events WHERE type = ? ORDER BY seq`, EventServerRelayLinkChanged)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []map[string]any
		for rows.Next() {
			var d string
			_ = rows.Scan(&d)
			var m map[string]any
			_ = json.Unmarshal([]byte(d), &m)
			out = append(out, m)
		}
		return out
	}
	haWait(t, "link event", 10*time.Second, func() bool { return len(linkEvents()) == 1 })
	if ev := linkEvents()[0]; ev["a"] != "a" || ev["b"] != "b" || ev["up"] != true {
		t.Fatalf("event %v", ev)
	}
	// An agent on the follower.
	follower := b
	if b.s.isLeader() {
		follower = a
	}
	reg := &cc.Client{BaseURL: a.url, Token: key}
	x := haRegister(t, reg, "x")
	xc, err := haDial(follower.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	// c (M5.1-like: no relay_mesh) joins.
	c := haStart(t, meshDSN, Config{InstanceID: "c", SecretKey: meshTestSecret, Relay: RelayConfig{Enabled: true}}, true)
	_ = c
	_, _, ok, err := relayRecvT(xc, 10*time.Second)
	var ce *relay.CloseError
	if ok || err == nil || !asCloseError(err, &ce) || ce.Reason != relay.CloseShutdown {
		t.Fatalf("agent on the follower: ok=%v err=%v", ok, err)
	}
	haWait(t, "leader mode, links down", 10*time.Second, func() bool {
		return a.s.relayMode() == relayModeLeader && b.s.relayMode() == relayModeLeader &&
			a.s.relayLinksUp() == 0 && b.s.relayLinksUp() == 0
	})
	haWait(t, "link down event", 10*time.Second, func() bool { return len(linkEvents()) == 2 })
	if ev := linkEvents()[1]; ev["up"] != false {
		t.Fatalf("event %v", ev)
	}
}

func asCloseError(err error, ce **relay.CloseError) bool {
	e, ok := err.(*relay.CloseError)
	*ce = e
	return ok
}

// SQLite: one instance, mode mesh, no links; the link endpoint refuses
// any credential (there is no cluster).
func TestMESH_SQLiteTrivialMesh(t *testing.T) {
	n := haStart(t, filepath.Join(t.TempDir(), "c.db"), Config{InstanceID: "solo", SecretKey: meshTestSecret,
		Relay: RelayConfig{Enabled: true}, RelayMesh: true}, true)
	adm := haBootstrap(t, n)
	st, err := adm.RelayStatus(context.Background())
	if err != nil || st.Mode != relayModeMesh || len(st.Instances) != 1 || st.Instances[0].ID != "solo" || len(st.Instances[0].Links) != 0 {
		t.Fatalf("status %+v %v", st, err)
	}
	req, _ := http.NewRequest("GET", n.url+"/v1/cluster/relay", nil)
	req.Header.Set("Authorization", relaymesh.Authorization(relaymesh.Key(meshTestSecret), "other", "solo", time.Now()))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cluster relay on SQLite: %d", resp.StatusCode)
	}
}

// Without -relay-mesh the relay server has no Remote at all (M5 exactly).
func TestMESH_OffIsM5(t *testing.T) {
	n := haStart(t, filepath.Join(t.TempDir(), "c.db"), Config{InstanceID: "solo", SecretKey: meshTestSecret,
		Relay: RelayConfig{Enabled: true}}, false)
	if n.s.relayRemote() != nil || n.s.relayMesh == nil || n.s.relayMesh.mesh != nil {
		t.Fatal("mesh state with -relay-mesh off")
	}
}
