package agent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func TestLocalExpiryWithoutServer(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	ttlKey := c.authKey("lab", cc.AuthKeyCreate{NodeTTL: "10m"})
	_, bk := c.peer(ttlKey, "b") // expires at epoch+10m
	_, ck := c.peer(key, "c")    // never expires
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "peers applied", func() bool { return n.hasPeer(bk) && n.hasPeer(ck) })

	// The control server goes away: nothing will tell the agent b expired.
	c.hs.CloseClientConnections()
	c.hs.Close()

	c.clk.Advance(10*time.Minute - time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	if !n.hasPeer(bk) {
		t.Fatal("peer removed before its expiry")
	}
	c.clk.Advance(time.Millisecond)
	eventually(t, 2*time.Second, "expired peer removed locally", func() bool { return !n.hasPeer(bk) })
	if !n.hasPeer(ck) {
		t.Fatal("non-expiring peer removed")
	}
	ifc, _ := n.net.Get(ifname)
	if len(ifc.Routes) != 1 {
		t.Fatalf("routes %v", ifc.Routes)
	}
	if sc, _ := n.filter.Last(); len(sc.Rules) != 1 {
		t.Fatalf("filter rules %+v", sc.Rules)
	}
}

// A grant's rule expires on the agent at its exact expires_at, with the
// control server gone (fail closed without the server's sweep).
func TestFilteringRuleExpiresLocally(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	if _, err := c.admin.UpdateNetwork(context.Background(), "lab", cc.NetworkUpdate{Policy: "grants"}); err != nil {
		t.Fatal(err)
	}
	key := c.authKey("lab", cc.AuthKeyCreate{})
	_, bk := c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, Name: "a"}).start(c.clk)
	eventually(t, 2*time.Second, "registered", func() bool { return strings.Contains(n.logs.String(), "netmap version") })

	// Not on a tick boundary, so only the precise local timer can catch it.
	acc, err := c.admin.CreateAccess(context.Background(), "lab", cc.AccessCreate{Subject: "node:b", Target: "node:a", Ports: []int{5432}, TTL: "92s"})
	if err != nil {
		t.Fatal(err)
	}
	exp := acc.ExpiresAt
	if !exp.Equal(epoch.Add(92 * time.Second)) {
		t.Fatalf("expires_at %v", exp)
	}
	eventually(t, 2*time.Second, "grant applied", func() bool { return n.hasPeer(bk) })
	sc, _ := n.filter.Last()
	if len(sc.Rules) != 1 || len(sc.Rules[0].Ports) != 1 || sc.Rules[0].Ports[0] != 5432 || !sc.Rules[0].Expires.Equal(exp) {
		t.Fatalf("filter %+v", sc)
	}

	c.hs.CloseClientConnections()
	c.hs.Close()
	c.clk.Set(epoch.Add(91 * time.Second)) // past the last tick before exp
	time.Sleep(50 * time.Millisecond)
	if !n.hasPeer(bk) {
		t.Fatal("grant removed before its expiry")
	}
	c.clk.Set(exp)
	eventually(t, 2*time.Second, "rule and peer gone at expiry", func() bool {
		sc, _ := n.filter.Last()
		return len(sc.Rules) == 0 && !n.hasPeer(bk)
	})
	if !c.clk.Now().Equal(exp) {
		t.Fatal("clock moved past the expiry")
	}
}

func TestStatusFile(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	b, bk := c.peer(key, "b")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "peer applied", func() bool { return n.hasPeer(bk) })
	var st *Status
	eventually(t, 2*time.Second, "status with the peer", func() bool {
		s, running, err := ReadStatus(n.opts.StateDir)
		st = s
		return err == nil && running && s != nil && len(s.Peers) == 1
	})
	self := n.state()
	if st.PID != os.Getpid() || st.Phase != "running" || st.Ifname != ifname || st.NodeID != self.NodeID || st.IP != self.IP || st.Version == 0 || st.Policy != "open" {
		t.Fatalf("status %+v", st)
	}
	if p := st.Peers[0]; p.ID != b.ID || p.IP != b.IP || p.LastHandshake != nil {
		t.Fatalf("peer %+v", p)
	}
	// Handshakes show up on the next tick.
	n.dev.SetHandshake(bk, c.clk.Now())
	c.clk.Advance(tickEvery)
	eventually(t, 2*time.Second, "handshake in status", func() bool {
		s, _, _ := ReadStatus(n.opts.StateDir)
		return s != nil && len(s.Peers) == 1 && s.Peers[0].LastHandshake != nil
	})
	raw, _ := os.ReadFile(n.opts.StateDir + "/" + statusFile)
	if strings.Contains(string(raw), self.PrivateKey) || strings.Contains(string(raw), "rln_") {
		t.Fatal("status.json holds a secret")
	}
	if fi, _ := os.Stat(n.opts.StateDir + "/" + statusFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("status mode %v", fi.Mode())
	}

	// A second agent on the same state dir is refused.
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: n.opts.StateDir}).start(c.clk)
	if err := n2.wait(5 * time.Second); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("got %v", err)
	}

	_ = n.stop()
	if s, _, _ := ReadStatus(n.opts.StateDir); s != nil {
		t.Fatal("status.json left after exit")
	}
}

func TestDown(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key}).start(c.clk)
	eventually(t, 2*time.Second, "running", func() bool {
		s, running, _ := ReadStatus(n.opts.StateDir)
		return running && s.Phase == "running"
	})
	// SIGTERM to our own test process would kill it: stand in for it.
	var signalled int
	old := signalProcess
	signalProcess = func(pid int, sig os.Signal) error { signalled = pid; n.cancel(); return nil }
	t.Cleanup(func() { signalProcess = old })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msg, err := Down(ctx, n.opts.StateDir, false, nil)
	if err != nil || msg != "stopped" || signalled != os.Getpid() {
		t.Fatalf("down: %q %v (signalled %d)", msg, err, signalled)
	}
	if !n.dev.Closed() {
		t.Fatal("device not closed")
	}
	// Plain down keeps the node and its state.
	if len(c.nodes("lab")) != 1 || n.state() == nil {
		t.Fatal("down without -leave removed the node")
	}
	if msg, err := Down(ctx, n.opts.StateDir, false, nil); err != nil || msg != "not running" {
		t.Fatalf("second down: %q %v", msg, err)
	}

	// down -leave deletes the node and the local state.
	msg, err = Down(ctx, n.opts.StateDir, true, nil)
	if err != nil || !strings.Contains(msg, "left the network") {
		t.Fatalf("down -leave: %q %v", msg, err)
	}
	if ns := c.nodes("lab"); len(ns) != 0 {
		t.Fatalf("node still there: %+v", ns)
	}
	if s, _ := LoadState(n.opts.StateDir); s != nil {
		t.Fatal("state kept after -leave")
	}
	if msg, err := Down(ctx, n.opts.StateDir, true, nil); err != nil || !strings.Contains(msg, "no node state") {
		t.Fatalf("idempotent -leave: %q %v", msg, err)
	}
}

func TestReadStatusDeadPID(t *testing.T) {
	dir := t.TempDir()
	if err := writeStatus(dir, &Status{PID: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	if _, running, err := ReadStatus(dir); err != nil || running {
		t.Fatalf("dead pid reported running (%v)", err)
	}
	msg, err := Down(context.Background(), dir, false, nil)
	if err != nil || msg != "not running" {
		t.Fatalf("%q %v", msg, err)
	}
}
