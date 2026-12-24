package control

// Stream H: several instances on one PostgreSQL
// database. The PostgreSQL cases skip without RELNET_TEST_PG
// (scripts/pg-test.sh); the SQLite ones check that one instance behaves as
// before. Lease time is driven with a fake cluster clock (clusterClock);
// the domain clock is left alone.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
	"relnet/internal/relay"
)

var haEpoch = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// haNode is one instance: its Server, HTTP server and Run.
type haNode struct {
	t      *testing.T
	s      *Server
	db     *sql.DB
	hs     *httptest.Server
	url    string
	cancel context.CancelFunc
	done   chan struct{}
}

func haLogger(t *testing.T) *log.Logger {
	if os.Getenv("RELNET_TEST_LOG") == "" {
		return log.New(io.Discard, "", 0)
	}
	return log.New(haLogWriter{t}, "", 0)
}

type haLogWriter struct{ t *testing.T }

func (w haLogWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// haDSN is a fresh PostgreSQL schema (skip without RELNET_TEST_PG).
func haDSN(t *testing.T) string {
	t.Helper()
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env + " (scripts/pg-test.sh)")
	}
	return pgdbtest.DSN(t)
}

// haClusterClock makes the lease time of the Servers created afterwards a
// fake clock.
func haClusterClock(t *testing.T) *fake.Clock {
	clk := fake.New(haEpoch)
	clusterClock = clk
	t.Cleanup(func() { clusterClock = nil })
	return clk
}

// haStart opens dsn, builds a Server with cfg (its ClusterURL is its own
// HTTP server) and, if run, runs it until the test ends.
func haStart(t *testing.T, dsn string, cfg Config, run bool) *haNode {
	t.Helper()
	db, err := OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	n := &haNode{t: t, db: db, done: make(chan struct{})}
	var h atomic.Pointer[http.Handler]
	n.hs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*h.Load()).ServeHTTP(w, r) }))
	n.url = n.hs.URL
	cfg.DB = db
	if cfg.Logger == nil {
		cfg.Logger = haLogger(t)
	}
	if cfg.ClusterURL == "" {
		cfg.ClusterURL = n.url
	}
	n.s = New(cfg)
	handler := n.s.Handler()
	h.Store(&handler)
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	if run {
		go func() {
			defer close(n.done)
			n.s.Run(ctx, 50*time.Millisecond)
		}()
	} else {
		close(n.done)
	}
	t.Cleanup(func() {
		n.stop()
		n.hs.Close()
		db.Close()
	})
	return n
}

// stop ends Run gracefully (the leader gives the lease up).
func (n *haNode) stop() {
	n.cancel()
	<-n.done
}

// crash stops the instance as a dead process would: its database goes
// away first, so it cannot give the lease up; its relay closes.
func (n *haNode) crash() {
	n.db.Close()
	n.stop()
	n.hs.Close()
}

func haWait(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !cond(); {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// haAdvanceUntil moves the cluster clock a second at a time (letting the
// lease loops run in between) until cond, at most max; it returns the
// cluster time that took.
func haAdvanceUntil(t *testing.T, clk *fake.Clock, max time.Duration, cond func() bool) time.Duration {
	t.Helper()
	start := clk.Now()
	for !cond() {
		if clk.Now().Sub(start) >= max {
			t.Fatalf("not after %v of cluster time", max)
		}
		clk.Advance(time.Second)
		time.Sleep(30 * time.Millisecond)
	}
	return clk.Now().Sub(start)
}

func haLeaders(ns ...*haNode) []*haNode {
	var out []*haNode
	for _, n := range ns {
		if n.s.isLeader() {
			out = append(out, n)
		}
	}
	return out
}

func haBootstrap(t *testing.T, n *haNode) *cc.Client {
	t.Helper()
	tok, err := n.s.Bootstrap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return &cc.Client{BaseURL: n.url, Token: tok}
}

// ---- H1: instances, meta, healthz ----

// SQLite: one instance, always the leader; nothing is written to the
// cluster tables.
func TestHA_SQLiteSingleInstance(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(Config{DB: db, Logger: haLogger(t), Clock: fake.New(haEpoch), InstanceID: "solo", Version: "1.2.3"})
	hs := httptest.NewServer(s.Handler())
	defer hs.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx, time.Hour) }()
	defer func() { cancel(); <-done }()
	ran := make(chan struct{})
	go s.leaderOnly(ctx, func(context.Context) { close(ran) })
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("leaderOnly did not run on SQLite")
	}

	h, err := (&cc.Client{BaseURL: hs.URL}).Health(ctx)
	if err != nil || *h != (cc.Health{Status: "ok", DB: "ok", InstanceID: "solo", Leader: true, Version: "1.2.3"}) {
		t.Fatalf("healthz %+v %v", h, err)
	}
	tok, _ := s.Bootstrap(ctx)
	is, err := (&cc.Client{BaseURL: hs.URL, Token: tok}).ListInstances(ctx)
	if err != nil || len(is) != 1 || is[0].ID != "solo" || !is[0].Leader || is[0].Schema != SchemaVersion || is[0].Version != "1.2.3" {
		t.Fatalf("instances %+v %v", is, err)
	}
	// M6: meta holds the network ULA /48 (schema v8) on every engine;
	// nothing of the cluster.
	for _, table := range []string{"instances", "leases", "meta WHERE key NOT IN ('ula48', 'via_subnet')"} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s has %d rows (%v): SQLite must not change", table, n, err)
		}
	}
	if s.leaderEpoch() != 0 || s.ClusterErr() != nil {
		t.Fatalf("epoch %d err %v", s.leaderEpoch(), s.ClusterErr())
	}
	if f, args := s.leaderFence(); f != "" || args != nil {
		t.Fatalf("fence on SQLite: %q", f)
	}
}

// A database that does not answer: 503 db_unavailable.
func TestHA_HealthzDBDown(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{DB: db, Logger: haLogger(t)})
	hs := httptest.NewServer(s.Handler())
	defer hs.Close()
	db.Close()
	resp, err := http.Get(hs.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var h healthJSON
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil || resp.StatusCode != 503 || h.Status != "db_unavailable" || h.DB != "unavailable" || h.Leader {
		t.Fatalf("%d %+v %v", resp.StatusCode, h, err)
	}
}

func TestHA_InstanceIDAndURLChecked(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, cfg := range []Config{{InstanceID: "has space"}, {InstanceID: strings.Repeat("x", 65)}, {ClusterURL: "ftp://x"}, {ClusterURL: "http://"}} {
		cfg.DB, cfg.Logger = db, haLogger(t)
		if New(cfg).ClusterErr() == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
	a, b := New(Config{DB: db, Logger: haLogger(t)}), New(Config{DB: db, Logger: haLogger(t)})
	if a.instanceID() == b.instanceID() || !instanceIDRe.MatchString(a.instanceID()) {
		t.Fatalf("default ids %q %q", a.instanceID(), b.instanceID())
	}
}

// Settings that differ from the cluster's: the instance does not run
// (cluster_config_mismatch, healthz 503, never the leader) unless
// -cluster-reconfigure; the message never shows the key.
func TestHA_ConfigMismatch(t *testing.T) {
	dsn := haDSN(t)
	key := func(b byte) []byte { k := make([]byte, 32); k[0] = b; return k }
	a := haStart(t, dsn, Config{InstanceID: "a", SecretKey: key(1), DNSSuffix: "corp"}, false)
	if err := a.s.ClusterErr(); err != nil || !a.s.isLeader() {
		t.Fatalf("first instance: %v leader=%v", err, a.s.isLeader())
	}
	for name, cfg := range map[string]Config{
		"suffix": {InstanceID: "b", SecretKey: key(1), DNSSuffix: "mesh"},
		"key":    {InstanceID: "b", SecretKey: key(2), DNSSuffix: "corp"},
		"relay":  {InstanceID: "b", SecretKey: key(1), DNSSuffix: "corp", Relay: RelayConfig{Enabled: true}},
	} {
		b := haStart(t, dsn, cfg, true)
		var ae *apiError
		if err := b.s.ClusterErr(); !errors.As(err, &ae) || ae.Code != "cluster_config_mismatch" {
			t.Fatalf("%s: ClusterErr %v", name, err)
		}
		if name == "key" && (!strings.Contains(ae.Detail, "secret key") || strings.Contains(ae.Detail, "fp")) {
			t.Fatalf("key mismatch message %q", ae.Detail)
		}
		resp, err := http.Get(b.url + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 503 || b.s.isLeader() {
			t.Fatalf("%s: healthz %d leader %v", name, resp.StatusCode, b.s.isLeader())
		}
		b.stop()
	}
	// Same settings: fine. Reconfigure: rewritten, and the old one no
	// longer matches.
	if err := haStart(t, dsn, Config{InstanceID: "c", SecretKey: key(1), DNSSuffix: "corp"}, false).s.ClusterErr(); err != nil {
		t.Fatal(err)
	}
	if err := haStart(t, dsn, Config{InstanceID: "d", SecretKey: key(1), DNSSuffix: "mesh", ClusterReconfigure: true}, false).s.ClusterErr(); err != nil {
		t.Fatal(err)
	}
	var suffix string
	if err := a.db.QueryRow(`SELECT value FROM meta WHERE key = 'dns_suffix'`).Scan(&suffix); err != nil || suffix != "mesh" {
		t.Fatalf("meta dns_suffix %q %v", suffix, err)
	}
	if err := haStart(t, dsn, Config{InstanceID: "e", SecretKey: key(1), DNSSuffix: "corp"}, false).s.ClusterErr(); err == nil {
		t.Fatal("old settings accepted after reconfigure")
	}
}

// Instances list: every live instance with its schema, one leader;
// healthz agrees.
func TestHA_InstancesAndHealthz(t *testing.T) {
	dsn := haDSN(t)
	haClusterClock(t)
	a := haStart(t, dsn, Config{InstanceID: "a", Version: "9.9"}, true)
	b := haStart(t, dsn, Config{InstanceID: "b", Version: "9.9"}, true)
	adm := haBootstrap(t, a)
	is, err := (&cc.Client{BaseURL: b.url, Token: adm.Token}).ListInstances(context.Background())
	if err != nil || len(is) != 2 || is[0].ID != "a" || is[1].ID != "b" {
		t.Fatalf("instances %+v %v", is, err)
	}
	for i, in := range is {
		if in.Schema != SchemaVersion || in.Version != "9.9" || in.URL != []string{a.url, b.url}[i] {
			t.Fatalf("instance %+v", in)
		}
	}
	if !is[0].Leader || is[1].Leader {
		t.Fatalf("leader flags %+v", is)
	}
	for _, n := range []*haNode{a, b} {
		h, err := (&cc.Client{BaseURL: n.url}).Health(context.Background())
		if err != nil || h.Leader != (n == a) || h.InstanceID != n.s.instanceID() {
			t.Fatalf("healthz %s: %+v %v", n.url, h, err)
		}
	}
	// Pagination: one per page.
	p1, err := (&cc.Client{BaseURL: a.url, Token: adm.Token}).ListInstances(context.Background())
	if err != nil || len(p1) != 2 {
		t.Fatal(p1, err)
	}
	var page struct {
		Data       []instanceJSON `json:"data"`
		NextCursor *string        `json:"next_cursor"`
	}
	if _, err := adm.Do(context.Background(), "GET", "/v1/server/instances?limit=1", nil, &page, nil); err != nil ||
		len(page.Data) != 1 || page.Data[0].ID != "a" || page.NextCursor == nil {
		t.Fatalf("page 1 %+v %v", page, err)
	}
	if _, err := adm.Do(context.Background(), "GET", "/v1/server/instances?limit=1&cursor="+*page.NextCursor, nil, &page, nil); err != nil ||
		len(page.Data) != 1 || page.Data[0].ID != "b" || page.NextCursor != nil {
		t.Fatalf("page 2 %+v %v", page, err)
	}
}

// A second live process with the same instance ID stays out of the
// cluster (it would share the lease); once the first is silent for
// instanceLive it may take the ID.
func TestHA_DuplicateInstanceID(t *testing.T) {
	dsn := haDSN(t)
	clk := haClusterClock(t)
	a := haStart(t, dsn, Config{InstanceID: "same"}, true)
	clk.Advance(time.Millisecond) // another started_at
	b := haStart(t, dsn, Config{InstanceID: "same"}, false)
	if !a.s.isLeader() {
		t.Fatal("first not leader")
	}
	b.s.cluster.mu.Lock()
	joined := b.s.cluster.joined
	b.s.cluster.mu.Unlock()
	if joined || b.s.isLeader() {
		t.Fatal("duplicate joined")
	}
	a.crash()
	clk.Advance(instanceLive + time.Second)
	if !b.s.isLeader() { // standalone: tries again when asked
		t.Fatal("did not take the ID over")
	}
}

// ---- H2: leader lease, fencing ----

// Three instances: one leader. The leader becomes a zombie (no database):
// it stops its leader tasks before its lease ends, and another instance
// takes over within the lease time, with a new epoch, a
// server.leader_changed event, and the zombie's fence no longer passes.
func TestHA_LeaderFailover(t *testing.T) {
	dsn := haDSN(t)
	clk := haClusterClock(t)
	var ns []*haNode
	for _, id := range []string{"a", "b", "c"} {
		ns = append(ns, haStart(t, dsn, Config{InstanceID: id}, true))
	}
	haWait(t, "one leader", 5*time.Second, func() bool { return len(haLeaders(ns...)) == 1 })
	old := haLeaders(ns...)[0]
	oldEpoch := old.s.leaderEpoch()

	// Leader tasks, timed on the cluster clock.
	var mu sync.Mutex
	active := map[*haNode]int{}
	var oldStopped, newStarted time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, n := range ns {
		go n.s.leaderOnly(ctx, func(lctx context.Context) {
			mu.Lock()
			active[n]++
			if n != old && newStarted.IsZero() {
				newStarted = clk.Now()
			}
			mu.Unlock()
			<-lctx.Done()
			mu.Lock()
			active[n]--
			if n == old && oldStopped.IsZero() {
				oldStopped = clk.Now()
			}
			mu.Unlock()
		})
	}
	haWait(t, "the leader's task", 2*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return active[old] == 1 })
	for _, n := range ns {
		if n != old && active[n] != 0 {
			t.Fatal("a follower runs leader tasks")
		}
	}
	fence, args := old.s.leaderFence()

	old.db.Close() // zombie: alive, but cannot renew
	took := haAdvanceUntil(t, clk, 20*time.Second, func() bool {
		var others []*haNode
		for _, n := range ns {
			if n != old {
				others = append(others, n)
			}
		}
		return len(haLeaders(others...)) == 1
	})
	if took > leaseTTL+leaseRenew {
		t.Fatalf("failover took %v of cluster time", took)
	}
	haWait(t, "the new leader's task", 2*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return !newStarted.IsZero() })
	mu.Lock()
	if oldStopped.IsZero() || active[old] != 0 || oldStopped.After(newStarted) {
		t.Fatalf("old leader stopped at %v, new started at %v (old active %d)", oldStopped, newStarted, active[old])
	}
	mu.Unlock()
	if old.s.isLeader() {
		t.Fatal("zombie still thinks it leads")
	}
	var nl *haNode
	for _, n := range haLeaders(ns...) {
		nl = n
	}
	if nl.s.leaderEpoch() <= oldEpoch {
		t.Fatalf("epoch %d after %d", nl.s.leaderEpoch(), oldEpoch)
	}
	// The zombie's fenced write does nothing; the new leader's does.
	res, err := nl.db.Exec(`UPDATE meta SET value = value WHERE key = 'dns_suffix'`+fence, args...)
	if n, _ := res.RowsAffected(); err != nil || n != 0 {
		t.Fatalf("stale fence passed: %d %v", n, err)
	}
	f2, a2 := nl.s.leaderFence()
	res, err = nl.db.Exec(`UPDATE meta SET value = value WHERE key = 'dns_suffix'`+f2, a2...)
	if n, _ := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("current fence failed: %d %v", n, err)
	}
	haWait(t, "server.leader_changed", 3*time.Second, func() bool {
		var data string
		err := nl.db.QueryRow(`SELECT data FROM events WHERE type = ? AND network_id IS NULL ORDER BY seq DESC LIMIT 1`,
			EventServerLeaderChanged).Scan(&data)
		var d struct {
			InstanceID string `json:"instance_id"`
			Epoch      int64  `json:"epoch"`
		}
		return err == nil && json.Unmarshal([]byte(data), &d) == nil && d.InstanceID == nl.s.instanceID() && d.Epoch == nl.s.leaderEpoch()
	})
}

// A leader that shuts down gives the lease up: another instance leads at
// once, without waiting for the lease to end.
func TestHA_ShutdownHandsOver(t *testing.T) {
	dsn := haDSN(t)
	haClusterClock(t) // never advanced
	a := haStart(t, dsn, Config{InstanceID: "a"}, true)
	b := haStart(t, dsn, Config{InstanceID: "b"}, true)
	haWait(t, "a leads", 3*time.Second, func() bool { return a.s.isLeader() && !b.s.isLeader() })
	a.stop()
	haWait(t, "b leads", 3*time.Second, func() bool { return b.s.isLeader() })
}

// ---- H3: bus ----

// The LISTEN connection is killed: the instance reconnects and wakes every
// local waiter (it may have missed notifications meanwhile).
func TestHA_BusReconnectWakesAll(t *testing.T) {
	dsn := haDSN(t)
	a := haStart(t, dsn, Config{InstanceID: "a"}, true)
	haWait(t, "LISTEN up", 5*time.Second, func() bool { return a.s.cluster.busUps.Load() == 1 })
	waiter := a.s.notify.wait(424242)
	evWaiter := a.s.evNotify.wait(evAny)
	if _, err := a.db.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE pid <> pg_backend_pid() AND query LIKE 'LISTEN%' AND query LIKE ?`, "%"+a.s.cluster.channel+"%"); err != nil {
		t.Fatal(err)
	}
	haWait(t, "LISTEN again", 5*time.Second, func() bool { return a.s.cluster.busUps.Load() == 2 })
	for _, w := range []<-chan struct{}{waiter, evWaiter} {
		select {
		case <-w:
		case <-time.After(time.Second):
			t.Fatal("waiter not woken after the reconnect")
		}
	}
}

// Topics cross instances (netmap, events) but an instance never acts on
// its own notifications twice; a topic for one schema's cluster does not
// reach another's.
func TestHA_BusTopics(t *testing.T) {
	dsn := haDSN(t)
	a := haStart(t, dsn, Config{InstanceID: "a"}, true)
	b := haStart(t, dsn, Config{InstanceID: "b"}, true)
	other := haStart(t, haDSN(t), Config{InstanceID: "b"}, true)
	for _, n := range []*haNode{a, b, other} {
		haWait(t, "LISTEN up", 5*time.Second, func() bool { return n.s.cluster.busUps.Load() >= 1 })
	}
	wb, wo := b.s.notify.wait(7), other.s.notify.wait(7)
	ctx := context.Background()
	if err := a.s.tx(ctx, func(tx *sql.Tx, ch *txState) error { ch.publish(topicNetmap + "7"); return nil }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wb:
	case <-time.After(time.Second):
		t.Fatal("b not woken")
	}
	select {
	case <-wo:
		t.Fatal("another schema's cluster woken")
	case <-time.After(200 * time.Millisecond):
	}
	// Rolled back: nothing.
	wb = b.s.notify.wait(8)
	_ = a.s.tx(ctx, func(tx *sql.Tx, ch *txState) error { ch.publish(topicNetmap + "8"); return errors.New("no") })
	select {
	case <-wb:
		t.Fatal("rolled-back topic delivered")
	case <-time.After(300 * time.Millisecond):
	}
	// Outside a transaction (broadcast).
	a.s.broadcast(ctx, topicNetmap+"8")
	select {
	case <-wb:
	case <-time.After(time.Second):
		t.Fatal("broadcast not delivered")
	}
}

// ---- H4: relay on the leader ----

type haPeer struct {
	key string
	wg  [32]byte
}

func haRegister(t *testing.T, c *cc.Client, name string) haPeer {
	t.Helper()
	var k, probe [32]byte
	_, _ = rand.Read(k[:])
	_, _ = rand.Read(probe[:])
	r, err := c.Register(context.Background(), cc.RegisterRequest{PublicKey: base64.StdEncoding.EncodeToString(k[:]), Name: name,
		ProbeKey: base64.StdEncoding.EncodeToString(probe[:])})
	if err != nil {
		t.Fatal(err)
	}
	return haPeer{key: r.NodeKey, wg: k}
}

func haDial(url string, p haPeer, wait time.Duration) (relay.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return relay.Dial(ctx, &http.Client{}, url+"/v1/relay", p.key)
}

// haPass checks that a packet from x reaches y.
func haPass(t *testing.T, x, y relay.Conn, yKey [32]byte, xKey [32]byte) {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		src, p, err := y.Recv()
		if err == nil && (src != xKey || string(p) != "hi") {
			err = errors.New("wrong packet")
		}
		got <- err
	}()
	if err := x.Send(yKey, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packet not relayed")
	}
}

// Nodes connected through different instances talk through the leader's
// relay (the follower proxies); a node deleted through the follower is
// kicked from the leader's relay (bus); the leader dies: the follower
// holds the reconnection until it leads and serves it.
func TestHA_RelayOnLeader(t *testing.T) {
	dsn := haDSN(t)
	clk := haClusterClock(t)
	rc := RelayConfig{Enabled: true}
	a := haStart(t, dsn, Config{InstanceID: "a", Relay: rc}, true)
	b := haStart(t, dsn, Config{InstanceID: "b", Relay: rc}, true)
	haWait(t, "a leads", 3*time.Second, func() bool { return a.s.isLeader() && !b.s.isLeader() })
	for _, n := range []*haNode{a, b} {
		haWait(t, "LISTEN up", 5*time.Second, func() bool { return n.s.cluster.busUps.Load() >= 1 })
	}
	adm := haBootstrap(t, a)
	ctx := context.Background()
	if _, err := adm.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "open"}); err != nil {
		t.Fatal(err)
	}
	ak, err := adm.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	reg := &cc.Client{BaseURL: b.url, Token: ak.Key}
	x, y, z := haRegister(t, reg, "x"), haRegister(t, reg, "y"), haRegister(t, reg, "z")

	xc, err := haDial(a.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	yc, err := haDial(b.url, y, 3*time.Second) // proxied to a
	if err != nil {
		t.Fatalf("through the follower: %v", err)
	}
	if b.s.relay.srv.Stats().Conns != 0 || a.s.relay.srv.Stats().Conns != 2 {
		t.Fatalf("conns a=%d b=%d", a.s.relay.srv.Stats().Conns, b.s.relay.srv.Stats().Conns)
	}
	haPass(t, xc, yc, y.wg, x.wg)
	haPass(t, yc, xc, x.wg, y.wg)

	// Kick through the bus: z, on a's relay, deleted through b.
	zc, err := haDial(b.url, z, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := (&cc.Client{BaseURL: b.url, Token: adm.Token}).ListNodes(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	for _, nd := range nodes {
		if nd.Name == "z" {
			if err := (&cc.Client{BaseURL: b.url, Token: adm.Token}).DeleteNode(ctx, "lab", nd.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	zerr := make(chan error, 1)
	go func() { _, _, err := zc.Recv(); zerr <- err }()
	select {
	case <-zerr:
	case <-time.After(2 * time.Second):
		t.Fatal("z not kicked from the leader's relay")
	}

	// Without a valid node key the follower answers 401 at once: nothing
	// is held or proxied for an unauthenticated caller.
	for _, bearer := range []string{"", "Bearer nk_nope"} {
		req, _ := http.NewRequest("GET", b.url+"/v1/relay", nil)
		if bearer != "" {
			req.Header.Set("Authorization", bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated relay through the follower: %v %v", resp, err)
		}
		resp.Body.Close()
	}

	// A request another instance proxied is never proxied again.
	req, _ := http.NewRequest("GET", b.url+"/v1/relay", nil)
	req.Header.Set(hdrProxied, "a")
	req.Header.Set("Authorization", "Bearer "+x.key)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 503 {
		t.Fatalf("proxied twice: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}

	// The leader dies without giving the lease up; its relay connections
	// close. Reconnections through b wait for b to lead.
	a.crash()
	type dialed struct {
		c   relay.Conn
		err error
	}
	redial := make(chan dialed, 2)
	for _, p := range []haPeer{x, y} {
		go func() {
			c, err := haDial(b.url, p, 15*time.Second)
			redial <- dialed{c, err}
		}()
	}
	time.Sleep(300 * time.Millisecond) // both held
	if len(redial) != 0 {
		t.Fatal("relay answered with no leader")
	}
	took := haAdvanceUntil(t, clk, 20*time.Second, func() bool { return b.s.isLeader() })
	if took > leaseTTL+leaseRenew {
		t.Fatalf("b took %v of cluster time to lead", took)
	}
	var cs []relay.Conn
	for range 2 {
		d := <-redial
		if d.err != nil {
			t.Fatalf("reconnect: %v", d.err)
		}
		cs = append(cs, d.c)
	}
	if b.s.relay.srv.Stats().Conns != 2 {
		t.Fatalf("b serves %d conns", b.s.relay.srv.Stats().Conns)
	}
	_ = cs
}

// An instance that stops leading closes its relay connections (its agents
// reconnect through the new leader).
func TestHA_LostLeaseClosesRelay(t *testing.T) {
	dsn := haDSN(t)
	clk := haClusterClock(t)
	a := haStart(t, dsn, Config{InstanceID: "a", Relay: RelayConfig{Enabled: true}}, true)
	haWait(t, "a leads", 3*time.Second, func() bool { return a.s.isLeader() })
	adm := haBootstrap(t, a)
	ctx := context.Background()
	if _, err := adm.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab"}); err != nil {
		t.Fatal(err)
	}
	ak, err := adm.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})
	if err != nil {
		t.Fatal(err)
	}
	x := haRegister(t, &cc.Client{BaseURL: a.url, Token: ak.Key}, "x")
	xc, err := haDial(a.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Someone else takes the lease (as after a long pause of a).
	if _, err := a.db.Exec(`UPDATE leases SET holder = 'other', epoch = epoch + 1, until_ms = ? WHERE name = 'leader'`,
		ms(clk.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	clk.Advance(leaseRenew)
	errc := make(chan error, 1)
	go func() { _, _, err := xc.Recv(); errc <- err }()
	select {
	case <-errc:
	case <-time.After(3 * time.Second):
		t.Fatal("relay connection kept after losing the lease")
	}
	if a.s.isLeader() {
		t.Fatal("still leader")
	}
}

// ---- H5: idempotency owner, key reuse ----

func TestHA_IdempotencyTakeOver(t *testing.T) {
	for _, pg := range []bool{false, true} {
		name := map[bool]string{false: "sqlite", true: "postgres"}[pg]
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.db")
			if pg {
				path = haDSN(t)
			}
			db, err := OpenDB(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			clk := fake.New(haEpoch)
			s := New(Config{DB: db, Clock: clk, Logger: haLogger(t), InstanceID: "me"})
			now := ms(clk.Now())
			hash := []byte{1, 2, 3}
			live := ms(s.cluster.clk.Now())
			if _, err := db.Exec(`INSERT INTO instances (id, url, version, started_at, seen_at) VALUES ('alive', '', '', ?, ?)`, live, live); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				key, owner string
				age        time.Duration
				status     int
				hash       []byte
				want       bool
			}{
				{"mine-young", "me", time.Second, 0, hash, false},
				{"alive-young", "alive", time.Second, 0, hash, false},
				{"legacy-young", "", time.Second, 0, hash, false},
				{"dead-young", "dead", time.Second, 0, hash, true},
				{"alive-old", "alive", 61 * time.Second, 0, hash, true},
				{"mine-old", "me", 61 * time.Second, 0, hash, true},
				{"legacy-old", "", 61 * time.Second, 0, hash, true},
				{"dead-done", "dead", time.Second, 201, hash, false},
				{"dead-other-body", "dead", time.Second, 0, []byte{9}, false},
			} {
				var owner any
				if c.owner != "" {
					owner = c.owner
				}
				if _, err := db.Exec(`INSERT INTO idempotency (scope, key, req_hash, created_at, status, owner) VALUES ('sc', ?, ?, ?, ?, ?)`,
					c.key, c.hash, now-c.age.Milliseconds(), c.status, owner); err != nil {
					t.Fatal(err)
				}
				got, err := s.idempotencyTakeOver(context.Background(), "sc", c.key, hash)
				if err != nil || got != c.want {
					t.Errorf("%s: %v %v, want %v", c.key, got, err, c.want)
				}
				if got {
					var o string
					var created int64
					_ = db.QueryRow(`SELECT owner, created_at FROM idempotency WHERE scope = 'sc' AND key = ?`, c.key).Scan(&o, &created)
					if o != "me" || created != now {
						t.Errorf("%s: owner %q created %d", c.key, o, created)
					}
					if again, _ := s.idempotencyTakeOver(context.Background(), "sc", c.key, hash); again {
						t.Errorf("%s: taken over twice", c.key)
					}
				}
			}
		})
	}
}

// node.key_reuse_detected at most once a minute per key in the whole
// cluster, whichever instance sees the reuse.
func TestHA_ReuseDueShared(t *testing.T) {
	for _, pg := range []bool{false, true} {
		name := map[bool]string{false: "sqlite", true: "postgres"}[pg]
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.db")
			if pg {
				path = haDSN(t)
			}
			db, err := OpenDB(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			a := New(Config{DB: db, Logger: haLogger(t), InstanceID: "a"})
			b := New(Config{DB: db, Logger: haLogger(t), InstanceID: "b"})
			ctx := context.Background()
			h1, h2 := []byte("key-1"), []byte("key-2")
			due := func(s *Server, h []byte, at time.Duration) bool {
				t.Helper()
				ok, err := s.reuseDueShared(ctx, h, haEpoch.Add(at))
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			if !due(a, h1, 0) || due(b, h1, time.Second) || due(a, h1, 59*time.Second) || !due(b, h2, time.Second) {
				t.Fatal("first minute")
			}
			if !due(b, h1, reuseEventEvery) || due(a, h1, reuseEventEvery+time.Second) {
				t.Fatal("next minute")
			}
			var n int
			// key-2's row ended at 61 s and went with the last call.
			if err := db.QueryRow(`SELECT count(*) FROM leases WHERE name LIKE 'reuse:%'`).Scan(&n); err != nil || n != 1 {
				t.Fatalf("%d reuse rows %v", n, err)
			}
			due(a, []byte("key-3"), 10*time.Minute) // prunes the expired ones
			if err := db.QueryRow(`SELECT count(*) FROM leases WHERE name LIKE 'reuse:%'`).Scan(&n); err != nil || n != 1 {
				t.Fatalf("%d reuse rows after prune %v", n, err)
			}
		})
	}
}
